//! Runs a batch of tool calls: gating, execution, results and metrics.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use akmon_core::{AgentError, AgentEvent, AgentState, InteractivePolicyReply};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::{Message, MessageRole, ModelToolCall};
use akmon_tools::{Tool, ToolContext, ToolOutput};
use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::AgentSession;
use super::gating::ApprovedSlot;

/// One model tool call after policy approval, ready for [`execute_single_tool_call`].
#[derive(Debug, Clone)]
pub struct PendingToolCall {
    /// Tool call id from the model.
    pub id: String,
    /// Registered tool name.
    pub name: String,
    /// JSON arguments object.
    pub arguments: Value,
}

/// Structured outcome from [`execute_single_tool_call`] (and policy-denied synthetic rows).
#[derive(Debug, Clone)]
pub struct ToolCallResult {
    /// Same id as the model tool call.
    pub call_id: String,
    /// Tool name.
    pub tool_name: String,
    /// Raw tool output for the transcript.
    pub output: ToolOutput,
    /// Whether the tool reported success.
    pub success: bool,
    /// Arguments the model supplied (for post-hooks such as auto-commit).
    pub arguments: Value,
    /// Wall-clock duration of this tool call in milliseconds.
    pub latency_ms: u64,
}

/// Runs one tool after policy approval (no events; used for parallel [`Tool::execute`]).
pub async fn execute_single_tool_call(
    call: &PendingToolCall,
    tool: &dyn Tool,
    ctx: &ToolContext,
) -> ToolCallResult {
    let arguments = call.arguments.clone();
    let started = Instant::now();
    let output = tool.execute(call.arguments.clone(), ctx).await;
    let elapsed_ms_u128 = started.elapsed().as_millis();
    let latency_ms = u64::try_from(elapsed_ms_u128).unwrap_or(u64::MAX);
    let (success, _) = summarize_tool_output(&output);
    ToolCallResult {
        call_id: call.id.clone(),
        tool_name: call.name.clone(),
        output,
        success,
        arguments,
        latency_ms,
    }
}

pub(super) fn tool_output_is_timeout(output: &ToolOutput) -> bool {
    if let ToolOutput::Error { message, .. } = output {
        let lower = message.to_ascii_lowercase();
        return lower.contains("timed out") || lower.contains("timeout");
    }
    false
}

pub(super) fn summarize_tool_output(output: &ToolOutput) -> (bool, String) {
    match output {
        ToolOutput::Success { content } => (true, content.clone()),
        ToolOutput::Error { message, .. } => (false, message.clone()),
        ToolOutput::Question { question, .. } => (false, question.clone()),
    }
}

impl<S, G> AgentSession<S, G>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    /// Policy + optional parallel execution for one model turn's tool calls.
    pub(super) async fn dispatch_tool_calls_batch(
        &mut self,
        tool_calls: Vec<ModelToolCall>,
        event_tx: &mpsc::Sender<AgentEvent>,
        task: &str,
        interactive_policy_rx: &mut Option<mpsc::Receiver<InteractivePolicyReply>>,
        question_answer_rx: &mut Option<mpsc::Receiver<String>>,
    ) -> Result<(), AgentError> {
        self.parallel_tool_batch_remaining = 0;
        let n = tool_calls.len();
        let mut slots: Vec<Option<ToolCallResult>> = vec![None; n];

        let playback = self.dispatch_playback.clone();
        if let Some(playback) = &playback {
            playback.begin_batch(&tool_calls);
        }
        let mut approved = self
            .gate_tool_calls(
                &tool_calls,
                &mut slots,
                playback.as_deref(),
                event_tx,
                task,
                interactive_policy_rx,
            )
            .await?;

        if let Some(playback) = &playback {
            approved.sort_by_cached_key(|a| playback.execution_rank(&a.name, &a.arguments));
        }

        for a in &approved {
            if let Some(ctx) = &a.mcp_context {
                self.mcp_call_context_by_id
                    .insert(a.id.clone(), ctx.clone());
            }
            self.apply_event(
                event_tx,
                AgentEvent::ToolCallDispatched {
                    id: a.id.clone(),
                    name: a.name.clone(),
                    arguments: a.arguments.clone(),
                },
                task,
            )
            .await?;
        }

        if !approved.is_empty() {
            self.execute_approved_calls(
                approved,
                &mut slots,
                playback.is_some(),
                event_tx,
                task,
                question_answer_rx,
            )
            .await?;
        }

        for slot in slots.iter().take(n) {
            let r = match slot {
                Some(v) => v,
                None => {
                    return self
                        .fail_tool_batch(event_tx, "internal: missing tool result slot", task)
                        .await;
                }
            };
            self.record_tool_completion_metrics(r);
            self.append_tool_message(&r.call_id, &r.tool_name, r.output.clone())?;
        }

        Ok(())
    }

    /// Second phase of a batch: runs the approved calls and stores their results in `slots`.
    ///
    /// `is_playback` keeps the given order, one call at a time, and commits nothing.
    pub(super) async fn execute_approved_calls(
        &mut self,
        approved: Vec<ApprovedSlot>,
        slots: &mut [Option<ToolCallResult>],
        is_playback: bool,
        event_tx: &mpsc::Sender<AgentEvent>,
        task: &str,
        question_answer_rx: &mut Option<mpsc::Receiver<String>>,
    ) -> Result<(), AgentError> {
        let batch_n = approved.len() as u32;
        self.parallel_tool_batch_remaining = batch_n;

        let sandbox = Arc::clone(&self.sandbox);
        let policy = Arc::clone(&self.policy);
        let session_id = self.config.session_id;
        let interactive_tools = question_answer_rx.is_some();

        let mut unordered: FuturesUnordered<_> = FuturesUnordered::new();
        let mut collected: Vec<(usize, ToolCallResult)> = Vec::new();
        for a in approved {
            let tool = Arc::clone(&self.tools[a.tool_idx]);
            let args = a.arguments;
            let orig = a.original_index;
            let pending = PendingToolCall {
                id: a.id.clone(),
                name: a.name.clone(),
                arguments: args,
            };
            let sandbox_c = Arc::clone(&sandbox);
            let policy_c = Arc::clone(&policy);
            unordered.push(async move {
                let ctx = ToolContext::new((*sandbox_c).clone(), policy_c)
                    .with_session(session_id, interactive_tools);
                let result = execute_single_tool_call(&pending, tool.as_ref(), &ctx).await;
                (orig, result)
            });
            // Playback follows the recorded completion order, so nothing runs concurrently.
            if is_playback {
                collected.extend(unordered.next().await);
            }
        }

        while let Some(pair) = unordered.next().await {
            collected.push(pair);
        }
        collected.sort_by_key(|(i, _)| *i);

        for (orig_idx, mut tool_result) in collected {
            *self
                .tool_call_counts
                .entry(tool_result.tool_name.clone())
                .or_insert(0) += 1;

            if let ToolOutput::Question {
                question,
                suggestions,
            } = &tool_result.output
            {
                let q = question.clone();
                let sug = suggestions.clone();
                if let Some(rx) = question_answer_rx.as_mut() {
                    self.apply_event(
                        event_tx,
                        AgentEvent::QuestionRequired {
                            id: tool_result.call_id.clone(),
                            question: q,
                            suggestions: sug,
                        },
                        task,
                    )
                    .await?;
                    let answer = match rx.recv().await {
                        Some(a) => a,
                        None => {
                            return self
                                .fail_tool_batch(event_tx, "question answer channel closed", task)
                                .await;
                        }
                    };
                    tool_result.output = ToolOutput::Success { content: answer };
                    tool_result.success = true;
                } else {
                    tool_result.output = ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::PermissionDenied,
                        message:
                            "ask_followup requires an interactive session with a TUI answer channel"
                                .into(),
                    };
                    tool_result.success = false;
                }
            }

            self.note_successful_file_tool_for_handoff(&tool_result);
            let message = match &tool_result.output {
                ToolOutput::Success { content } => content.clone(),
                ToolOutput::Error { message, .. } => message.clone(),
                ToolOutput::Question { .. } => {
                    return self
                        .fail_tool_batch(
                            event_tx,
                            "internal: unresolved Question tool output",
                            task,
                        )
                        .await;
                }
            };
            self.apply_event(
                event_tx,
                AgentEvent::ToolCallCompleted {
                    id: tool_result.call_id.clone(),
                    name: tool_result.tool_name.clone(),
                    success: tool_result.success,
                    message,
                },
                task,
            )
            .await?;
            if self.config.auto_commit
                && !is_playback
                && self.sandbox.has_git_root
                && tool_result.success
                && let Some(ev) = akmon_tools::try_auto_commit_after_file_tool(
                    self.sandbox.as_ref(),
                    &self.config.session_id.to_string(),
                    &tool_result.tool_name,
                    &tool_result.arguments,
                )
                .await
            {
                self.audit_log.push(ev);
            }
            slots[orig_idx] = Some(tool_result);
        }

        Ok(())
    }

    /// Resets parallel-tool state and transitions to [`AgentState::Failed`] before returning `Err`.
    pub(super) async fn fail_tool_batch<T>(
        &mut self,
        event_tx: &mpsc::Sender<AgentEvent>,
        message: impl Into<String>,
        task: &str,
    ) -> Result<T, AgentError> {
        let error = AgentError::SessionFailed {
            message: message.into(),
        };
        self.parallel_tool_batch_remaining = 0;
        if matches!(
            self.state,
            AgentState::Thinking { .. }
                | AgentState::ToolExecution { .. }
                | AgentState::AwaitingConfirmation { .. }
        ) {
            self.apply_event(
                event_tx,
                AgentEvent::Error {
                    error: error.clone(),
                    recoverable: false,
                },
                task,
            )
            .await?;
        } else {
            self.state = AgentState::Failed {
                error: error.clone(),
                recoverable: false,
            };
        }
        Err(error)
    }

    pub(super) fn append_tool_message(
        &mut self,
        tool_call_id: &str,
        tool_name: &str,
        output: ToolOutput,
    ) -> Result<(), AgentError> {
        let payload = json!({
            "tool_call_id": tool_call_id,
            "tool_name": tool_name,
            "output": output,
        });
        let content = serde_json::to_string(&payload).map_err(|e| AgentError::SessionFailed {
            message: format!("tool result json: {e}"),
        })?;
        self.context.push(Message {
            role: MessageRole::Tool,
            content,
        });
        Ok(())
    }

    pub(super) fn note_successful_file_tool_for_handoff(&mut self, r: &ToolCallResult) {
        if !r.success {
            return;
        }
        let rel: Option<PathBuf> = match r.tool_name.as_str() {
            "write_file" | "edit" => r
                .arguments
                .get("path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from),
            "apply_patch" => r
                .arguments
                .get("file_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from),
            _ => None,
        };
        if let Some(pb) = rel
            && !self.modified_paths.contains(&pb)
        {
            self.modified_paths.push(pb);
        }
    }

    pub(super) fn record_tool_completion_metrics(&mut self, result: &ToolCallResult) {
        self.reliability_metrics.tool_calls_total =
            self.reliability_metrics.tool_calls_total.saturating_add(1);
        if result.success {
            self.reliability_metrics.tool_calls_success = self
                .reliability_metrics
                .tool_calls_success
                .saturating_add(1);
        } else {
            self.reliability_metrics.tool_calls_failure = self
                .reliability_metrics
                .tool_calls_failure
                .saturating_add(1);
        }
        self.reliability_metrics.tool_latency_ms_total = self
            .reliability_metrics
            .tool_latency_ms_total
            .saturating_add(result.latency_ms);
        self.tool_latency_samples_ms.push(result.latency_ms);

        let total = self.reliability_metrics.tool_calls_total;
        self.reliability_metrics.tool_latency_ms_avg = if total == 0 {
            0
        } else {
            self.reliability_metrics.tool_latency_ms_total / total
        };
        self.reliability_metrics.tool_latency_ms_p95 = None;

        if matches!(&result.output, ToolOutput::Error { .. })
            && tool_output_is_timeout(&result.output)
        {
            self.reliability_metrics.timeouts_total =
                self.reliability_metrics.timeouts_total.saturating_add(1);
        }
    }

    pub(super) fn record_policy_denial(&mut self) {
        self.reliability_metrics.policy_denials_total = self
            .reliability_metrics
            .policy_denials_total
            .saturating_add(1);
    }
}
