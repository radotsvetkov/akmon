//! Keeps the prompt within the model's context window: assembly, trimming and summarization.

use akmon_core::{AgentError, AgentEvent, AgentState};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::{
    CompletionConfig, Message, MessageRole, ModelError, StopReason, StreamEvent,
    approximate_tokens, looks_like_ollama_model, max_tokens_for_model,
};
use futures::stream::StreamExt;
use tokio::sync::mpsc;

use super::AgentSession;
use crate::context::{
    build_followup_messages, build_messages, build_subagent_followup_messages,
    build_subagent_task_messages, context_limit_for_model,
};
use crate::specs_and_handoff;

/// Keeps all leading system messages and only the last `context_limit_for_model` non-system rows.
pub(super) fn trim_messages_for_model(model_id: &str, messages: Vec<Message>) -> Vec<Message> {
    if looks_like_ollama_model(model_id) {
        let mut out: Vec<Message> = Vec::new();
        if let Some(first_system) = messages.iter().find(|m| m.role == MessageRole::System) {
            out.push(first_system.clone());
        }
        let non_system: Vec<Message> = messages
            .iter()
            .filter(|m| m.role != MessageRole::System)
            .cloned()
            .collect();
        let keep = 6usize;
        let start = non_system.len().saturating_sub(keep);
        out.extend(non_system[start..].iter().cloned());
        return out;
    }
    let limit = context_limit_for_model(model_id);
    if limit == usize::MAX {
        return messages;
    }
    let n_system = messages
        .iter()
        .take_while(|m| m.role == MessageRole::System)
        .count();
    if n_system >= messages.len() {
        return messages;
    }
    let prefix: Vec<Message> = messages[..n_system].to_vec();
    let rest = &messages[n_system..];
    if rest.len() <= limit {
        return messages;
    }
    let mut out = prefix;
    out.extend_from_slice(&rest[rest.len() - limit..]);
    out
}

impl<S, G> AgentSession<S, G>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    pub(super) fn compose_model_messages(
        &self,
        task: &str,
        user_line_committed: bool,
        project_root: &str,
        tool_names: &[&str],
        model_id: &str,
    ) -> Vec<Message> {
        let root_path = self.sandbox.primary_root();
        let specs_owned = specs_and_handoff::load_specs_block_for_prompt(root_path);
        let handoff_owned = if self.config.subagent_style {
            None
        } else {
            specs_and_handoff::load_handoff_block_for_prompt(root_path)
        };
        let specs_ref = specs_owned.as_deref();
        let handoff_ref = handoff_owned.as_deref();
        let extras: Vec<String> = {
            let mut v = Vec::new();
            if let Some(s) = akmon_tools::format_active_tasks_block(root_path) {
                v.push(s);
            }
            if let Some(s) = akmon_tools::format_relevant_memories_block(root_path, task) {
                v.push(s);
            }
            v
        };
        if self.config.subagent_style {
            if user_line_committed {
                build_subagent_followup_messages(
                    self.akmon_md.as_deref(),
                    &self.context,
                    project_root,
                    tool_names,
                    specs_ref,
                    model_id,
                )
            } else {
                build_subagent_task_messages(
                    self.akmon_md.as_deref(),
                    task,
                    project_root,
                    tool_names,
                    specs_ref,
                    model_id,
                )
            }
        } else if user_line_committed {
            build_followup_messages(
                self.akmon_md.as_deref(),
                &self.context,
                project_root,
                tool_names,
                self.plan_mode,
                model_id,
                specs_ref,
                handoff_ref,
                &extras,
            )
        } else {
            build_messages(
                self.akmon_md.as_deref(),
                &self.context,
                task,
                project_root,
                tool_names,
                self.plan_mode,
                model_id,
                specs_ref,
                handoff_ref,
                &extras,
            )
        }
    }

    /// Runs one compaction: model-summary of old turns, then folds them into [`Self::context`].
    pub(super) async fn run_context_summarization_pass(
        &mut self,
        messages_full: &[Message],
        event_tx: &mpsc::Sender<AgentEvent>,
        task: &str,
        user_line_committed: bool,
    ) -> Result<(), AgentError> {
        let main_end = if !user_line_committed {
            messages_full.len().saturating_sub(1)
        } else {
            messages_full.len()
        };
        let head = &messages_full[..main_end];
        let (to_s, _to_k) = self.context_manager.messages_to_summarize(head);
        if to_s.is_empty() {
            // Do not eprintln here: the interactive TUI uses the same terminal as stderr, and a
            // line on every turn corrupts the layout (text appears over the compose area).
            self.trim_oldest_non_system_fraction_of_context(0.2);
            return Ok(());
        }

        let resume = match &self.state {
            AgentState::Planning { task: t, iteration } => AgentState::Planning {
                task: t.clone(),
                iteration: *iteration,
            },
            AgentState::Thinking { iteration } => AgentState::Thinking {
                iteration: *iteration,
            },
            _ => {
                return Err(AgentError::SessionFailed {
                    message: "context summarization requires Planning or Thinking state".into(),
                });
            }
        };
        self.post_summary_resume = Some(resume);
        self.apply_event(event_tx, AgentEvent::SummarizationStarted, task)
            .await?;

        let tokens_before = approximate_tokens(to_s);
        let instruct = "Summarize the following conversation history concisely. Preserve key decisions, file paths mentioned, and technical context. Output only the summary, no preamble.";
        let mut summary_msgs = vec![Message {
            role: MessageRole::System,
            content: instruct.into(),
        }];
        summary_msgs.extend(to_s.iter().cloned());

        let sum_config = CompletionConfig {
            tools: Vec::new(),
            max_tokens: max_tokens_for_model(self.provider.completion_model_id()),
            ..CompletionConfig::default()
        };

        let mut stream = match self.provider.complete(&summary_msgs, &sum_config).await {
            Ok(s) => s,
            Err(e) => {
                if matches!(e, ModelError::RateLimited { .. }) {
                    match self.handle_model_error_for_run(event_tx, task, e).await? {
                        Some(ae) => return Err(ae),
                        None => return Ok(()),
                    }
                }
                self.restore_state_after_summarization_abort();
                self.trim_oldest_non_system_fraction_of_context(0.2);
                return Ok(());
            }
        };

        let mut summary_text = String::new();
        loop {
            let Some(item) = stream.next().await else {
                if summary_text.is_empty() {
                    self.restore_state_after_summarization_abort();
                    self.trim_oldest_non_system_fraction_of_context(0.2);
                    return Ok(());
                }
                break;
            };
            match item {
                Err(e) => {
                    if matches!(e, ModelError::RateLimited { .. }) {
                        match self.handle_model_error_for_run(event_tx, task, e).await? {
                            Some(ae) => return Err(ae),
                            None => return Ok(()),
                        }
                    }
                    self.restore_state_after_summarization_abort();
                    self.trim_oldest_non_system_fraction_of_context(0.2);
                    return Ok(());
                }
                Ok(StreamEvent::TextDelta { text }) => summary_text.push_str(&text),
                Ok(StreamEvent::UsageReport(_)) => {}
                Ok(StreamEvent::ProviderReady { .. }) => {}
                Ok(StreamEvent::StatusHint { .. }) => {}
                Ok(StreamEvent::Error { error }) => {
                    if matches!(error, ModelError::RateLimited { .. }) {
                        match self
                            .handle_model_error_for_run(event_tx, task, error)
                            .await?
                        {
                            Some(ae) => return Err(ae),
                            None => return Ok(()),
                        }
                    }
                    self.restore_state_after_summarization_abort();
                    self.trim_oldest_non_system_fraction_of_context(0.2);
                    return Ok(());
                }
                Ok(StreamEvent::Done {
                    stop_reason,
                    tool_calls,
                }) => {
                    if matches!(stop_reason, StopReason::MaxTokens) {
                        self.restore_state_after_summarization_abort();
                        self.trim_oldest_non_system_fraction_of_context(0.2);
                        return Ok(());
                    }
                    if !tool_calls.is_empty() {
                        self.restore_state_after_summarization_abort();
                        self.trim_oldest_non_system_fraction_of_context(0.2);
                        return Ok(());
                    }
                    break;
                }
            }
        }

        let summary_msg = Message {
            role: MessageRole::System,
            content: format!("<<<SUMMARY_START>>>\n{summary_text}\n<<<SUMMARY_END>>>"),
        };
        let tokens_after = approximate_tokens(std::slice::from_ref(&summary_msg));
        let tokens_freed = tokens_before.saturating_sub(tokens_after);

        if self
            .apply_folded_summary_to_context(to_s, head, summary_msg)
            .is_err()
        {
            self.restore_state_after_summarization_abort();
            self.trim_oldest_non_system_fraction_of_context(0.2);
            return Ok(());
        }

        self.apply_event(
            event_tx,
            AgentEvent::ContextSummarized {
                messages_replaced: to_s.len(),
                tokens_freed,
            },
            task,
        )
        .await?;
        Ok(())
    }

    pub(super) fn apply_folded_summary_to_context(
        &mut self,
        to_s: &[Message],
        head: &[Message],
        summary: Message,
    ) -> Result<(), AgentError> {
        let n_fixed = self.context_manager.fixed_system_messages.min(head.len());
        let body = &head[n_fixed..];
        if body.len() != self.context.len() {
            return Err(AgentError::SessionFailed {
                message: "summary fold: context length mismatch".into(),
            });
        }
        let mut j = 0usize;
        while j < body.len() && body[j].role == MessageRole::System {
            j += 1;
        }
        if j + to_s.len() > self.context.len() {
            return Err(AgentError::SessionFailed {
                message: "summary fold: context shorter than expected".into(),
            });
        }
        if body.get(j..j + to_s.len()) != Some(to_s) {
            return Err(AgentError::SessionFailed {
                message: "summary fold: slice mismatch".into(),
            });
        }
        let suffix_from = j + to_s.len();
        let suffix = self.context[suffix_from..].to_vec();
        self.context.truncate(j);
        self.context.push(summary);
        self.context.extend(suffix);
        Ok(())
    }

    pub(super) fn restore_state_after_summarization_abort(&mut self) {
        if let Some(s) = self.post_summary_resume.take() {
            self.state = s;
        }
    }

    pub(super) fn trim_oldest_non_system_fraction_of_context(&mut self, frac: f64) {
        let non_sys: Vec<usize> = self
            .context
            .iter()
            .enumerate()
            .filter(|(_, m)| m.role != MessageRole::System)
            .map(|(i, _)| i)
            .collect();
        let n_drop = ((non_sys.len() as f64) * frac).ceil() as usize;
        if n_drop == 0 {
            return;
        }
        let drop: std::collections::HashSet<usize> = non_sys.iter().take(n_drop).copied().collect();
        let mut idx = 0usize;
        self.context.retain(|_| {
            let this = idx;
            idx += 1;
            !drop.contains(&this)
        });
    }
}
