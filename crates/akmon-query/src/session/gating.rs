//! Validates requested tool calls and resolves policy for them.

use std::io::ErrorKind;
use std::path::Path;

use akmon_core::{
    AgentError, AgentEvent, ConfirmationRequest, InteractivePolicyReply, Permission,
    PolicyDecision, PolicyEngineError, PolicyEngineMode, PolicyVerdict, Sandbox, SandboxError,
    escape_inline,
};
use akmon_journal::{ObjectStore, SessionGraph};
use akmon_models::{ModelToolCall, invalid_tool_arguments};
use akmon_tools::{McpPolicyContext, ToolOutput, memory_write_path, unified_diff_text};
use serde_json::Value;
use tokio::sync::mpsc;

use super::permissions::{concrete_permissions, evaluate_tool_name_gate};
use super::{AgentSession, ToolCallResult};
use crate::dispatch_playback::DispatchPlayback;

#[derive(Debug, Clone)]
pub(super) struct McpAuditContext {
    pub(super) server: String,
    pub(super) tool: String,
}

/// A call that passed validation and policy.
pub(super) struct ApprovedSlot {
    pub(super) original_index: usize,
    pub(super) id: String,
    pub(super) name: String,
    pub(super) arguments: Value,
    pub(super) tool_idx: usize,
    pub(super) mcp_context: Option<McpAuditContext>,
}

/// What a prompt shows besides the permission subject, so that nothing is approved unseen: a diff
/// for file changes, the text of a memory, and the arguments of any tool whose permission does not
/// already say all of it. Only for display.
async fn call_preview(sandbox: &Sandbox, tool_name: &str, args: &Value) -> Option<String> {
    let arguments = || {
        let json = serde_json::to_string_pretty(args).unwrap_or_else(|_| args.to_string());
        format!("Tool: {}\nArguments: {json}", escape_inline(tool_name))
    };
    match tool_name {
        // The request itself holds the whole command, path or URL.
        "shell" | "git" | "read_file" | "list_directory" | "search" | "web_fetch" => None,
        "memory_write" => match (args["title"].as_str(), args["content"].as_str()) {
            (Some(title), Some(content)) => {
                let note = replaced_memory_note(sandbox, args).await;
                let preview = format!("Title: {}\n\n{content}", escape_inline(title));
                Some(with_note(note.as_deref(), &preview))
            }
            _ => Some(arguments()),
        },
        // Without a diff the call would most likely fail, but the file may change before it runs.
        _ => file_change_diff(sandbox, tool_name, args)
            .await
            .or_else(|| Some(arguments())),
    }
}

/// Diff of a file-changing call. The path is escaped in the headers, so that it cannot add lines.
async fn file_change_diff(sandbox: &Sandbox, tool_name: &str, args: &Value) -> Option<String> {
    match tool_name {
        "write_file" => {
            let path = args.get("path").and_then(|v| v.as_str())?;
            let new_c = args.get("content").and_then(|v| v.as_str())?;
            let (note, old) = match sandbox.resolve(path) {
                Ok(full) => existing_text(&full).await,
                // A new file: all of its content is shown as added.
                Err(SandboxError::Canonicalize(e)) if e.kind() == ErrorKind::NotFound => {
                    (None, String::new())
                }
                Err(SandboxError::Canonicalize(e)) => (Some(unreadable_note(&e)), String::new()),
                Err(SandboxError::PathEscape { .. }) => return None,
            };
            let diff = unified_diff_text(&old, new_c, &escape_inline(path));
            Some(with_note(note.as_deref(), &diff))
        }
        "edit" => {
            let path = args.get("path").and_then(|v| v.as_str())?;
            let old_str = args.get("old_str").and_then(|v| v.as_str())?;
            let new_str = args.get("new_str").and_then(|v| v.as_str())?;
            let full = sandbox.resolve(path).ok()?;
            let bytes = tokio::fs::read(&full).await.ok()?;
            let content = String::from_utf8(bytes).ok()?;
            if occurrences_of(&content, old_str) != 1 {
                return None;
            }
            let new_content = content.replacen(old_str, new_str, 1);
            Some(unified_diff_text(
                &content,
                &new_content,
                &escape_inline(path),
            ))
        }
        "patch" | "apply_patch" => args
            .get("patch")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        _ => None,
    }
}

/// Text that a write would replace. When it cannot be shown, a note says what is there instead, so
/// that the diff does not look like the one of a new file.
async fn existing_text(path: &Path) -> (Option<String>, String) {
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            let size = bytes.len();
            match String::from_utf8(bytes) {
                Ok(text) => (None, text),
                Err(_) => {
                    let note = format!(
                        "Replaces an existing file of {size} bytes that is not UTF-8 text. Its content is not shown."
                    );
                    (Some(note), String::new())
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (None, String::new()),
        Err(e) => (Some(unreadable_note(&e)), String::new()),
    }
}

fn unreadable_note(error: &std::io::Error) -> String {
    format!(
        "This path could not be read ({}), so it may hold a file that is replaced. Its content is not shown.",
        error.kind()
    )
}

/// `preview` with `note` before and after it: a terminal shows the last rows, a window the first.
fn with_note(note: Option<&str>, preview: &str) -> String {
    match note {
        Some(note) => format!("{note}\n\n{}\n\n{note}", preview.trim_end_matches('\n')),
        None => preview.to_owned(),
    }
}

/// Says that `memory_write` with `args` replaces a memory. Similar titles share a file.
async fn replaced_memory_note(sandbox: &Sandbox, args: &Value) -> Option<String> {
    let path = memory_write_path(sandbox.primary_root(), args)?;
    match tokio::fs::symlink_metadata(&path).await {
        Ok(existing) => Some(format!(
            "Replaces an existing memory of {} bytes. Its content is not shown.",
            existing.len()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => Some(unreadable_note(&e)),
    }
}

/// `decision` value of a journaled permission gate.
fn decision_label(decision: &PolicyDecision) -> &'static str {
    if decision.allowed {
        "allowed"
    } else {
        "denied"
    }
}

fn invalid_arguments_message(raw: &str) -> String {
    let detail = match serde_json::from_str::<Value>(raw) {
        Err(e) => format!(": {e}"),
        Ok(_) => String::new(),
    };
    format!(
        "tool arguments are not valid JSON{detail}. The tool did not run. Send the call again with one complete JSON object."
    )
}

fn occurrences_of(haystack: &str, needle: &str) -> usize {
    haystack.match_indices(needle).count()
}

impl<S, G> AgentSession<S, G>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    /// First phase of a batch: rejects malformed calls and resolves policy for the rest.
    ///
    /// Results of rejected calls go to `slots`; the returned calls may run.
    pub(super) async fn gate_tool_calls(
        &mut self,
        tool_calls: &[ModelToolCall],
        slots: &mut [Option<ToolCallResult>],
        playback: Option<&dyn DispatchPlayback>,
        event_tx: &mpsc::Sender<AgentEvent>,
        task: &str,
        interactive_policy_rx: &mut Option<mpsc::Receiver<InteractivePolicyReply>>,
    ) -> Result<Vec<ApprovedSlot>, AgentError> {
        let mut approved: Vec<ApprovedSlot> = Vec::new();
        let mut write_file_calls_this_message: u32 = 0;

        for (idx, call) in tool_calls.iter().enumerate() {
            let id = call.id.clone();
            let name = call.name.clone();
            let args = call.arguments.clone();

            let matching_tool_indices: Vec<usize> = self
                .tools
                .iter()
                .enumerate()
                .filter_map(|(i, t)| (t.as_ref().name() == name).then_some(i))
                .collect();
            let Some(tool_idx) = matching_tool_indices.first().copied() else {
                let msg = format!("tool not found: {name}");
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        success: false,
                        message: msg.clone(),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id.clone(),
                    tool_name: name.clone(),
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::InvalidArgs,
                        message: msg,
                    },
                    success: false,
                    arguments: args.clone(),
                    latency_ms: 0,
                });
                continue;
            };
            if matching_tool_indices.len() > 1 {
                let matching_mcp_contexts: Vec<McpPolicyContext> = matching_tool_indices
                    .iter()
                    .filter_map(|i| self.tools[*i].mcp_policy_context())
                    .collect();
                if matching_mcp_contexts.len() > 1 {
                    let msg = format!(
                        "policy denied for tool `{name}`: ambiguous MCP context (multiple servers expose the same tool name)"
                    );
                    self.record_policy_denial();
                    self.apply_event(
                        event_tx,
                        AgentEvent::ToolCallCompleted {
                            id: id.clone(),
                            name: name.clone(),
                            success: false,
                            message: msg.clone(),
                        },
                        task,
                    )
                    .await?;
                    slots[idx] = Some(ToolCallResult {
                        call_id: id.clone(),
                        tool_name: name.clone(),
                        output: ToolOutput::Error {
                            code: akmon_tools::ToolErrorCode::PermissionDenied,
                            message: msg,
                        },
                        success: false,
                        arguments: args.clone(),
                        latency_ms: 0,
                    });
                    continue;
                }
            }

            let checked = match invalid_tool_arguments(&args) {
                Some(raw) => Err(invalid_arguments_message(raw)),
                None => akmon_tools::validate_tool_arguments(
                    &self.tools[tool_idx].parameters_schema(),
                    &args,
                ),
            };
            if let Err(msg) = checked {
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        success: false,
                        message: msg.clone(),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id.clone(),
                    tool_name: name.clone(),
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::InvalidArgs,
                        message: msg,
                    },
                    success: false,
                    arguments: args.clone(),
                    latency_ms: 0,
                });
                continue;
            }

            const MAX_WRITE_FILE_CALLS_PER_ASSISTANT_MESSAGE: u32 = 2;
            if name == "write_file" {
                write_file_calls_this_message += 1;
                if write_file_calls_this_message > MAX_WRITE_FILE_CALLS_PER_ASSISTANT_MESSAGE {
                    let msg = "Only two write_file calls per assistant message, please. \
Complete and verify the current file(s), then continue in the next turn.";
                    self.apply_event(
                        event_tx,
                        AgentEvent::ToolCallCompleted {
                            id: id.clone(),
                            name: name.clone(),
                            success: false,
                            message: msg.to_string(),
                        },
                        task,
                    )
                    .await?;
                    slots[idx] = Some(ToolCallResult {
                        call_id: id.clone(),
                        tool_name: name.clone(),
                        output: ToolOutput::Error {
                            code: akmon_tools::ToolErrorCode::InvalidArgs,
                            message: msg.to_string(),
                        },
                        success: false,
                        arguments: args.clone(),
                        latency_ms: 0,
                    });
                    continue;
                }
            }

            const TOOL_REPEAT_LIMIT: u32 = 5;
            if (name == "list_directory" || name == "read_file")
                && self
                    .tool_call_counts
                    .get(name.as_str())
                    .copied()
                    .unwrap_or(0)
                    >= TOOL_REPEAT_LIMIT
            {
                let call_count = self
                    .tool_call_counts
                    .get(name.as_str())
                    .copied()
                    .unwrap_or(0);
                let msg = format!(
                    "You have called {name} {call_count} times already. \
                     Stop exploring and start building. \
                     Use write_file to create the files needed \
                     for this task. Make your best attempt now."
                );
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        // false: tool never dispatched; Thinking + success:true is illegal FSM.
                        success: false,
                        message: msg.clone(),
                    },
                    task,
                )
                .await?;
                self.apply_event(
                    event_tx,
                    AgentEvent::StatusInfo {
                        message: format!(
                            "─ {name} called {call_count} times, nudging agent to act ─"
                        ),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id.clone(),
                    tool_name: name.clone(),
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::InvalidArgs,
                        message: msg.clone(),
                    },
                    success: false,
                    arguments: args.clone(),
                    latency_ms: 0,
                });
                continue;
            }

            if let Some(playback) = playback {
                let mut denied_by: Option<String> = None;
                for gate in playback.gates_for_call(&name, &args) {
                    self.warn_emit_permission_gate(
                        &gate.policy_id,
                        &gate.decision,
                        name.as_str(),
                        &args,
                        &gate.decision_path,
                    );
                    if !gate.is_allowed() {
                        denied_by = Some(gate.policy_id);
                        break;
                    }
                }
                let Some(policy_id) = denied_by else {
                    approved.push(ApprovedSlot {
                        original_index: idx,
                        id,
                        name,
                        arguments: args,
                        tool_idx,
                        mcp_context: None,
                    });
                    continue;
                };
                let msg = format!("recorded decision denied tool `{name}` ({policy_id})");
                self.record_policy_denial();
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        success: false,
                        message: msg.clone(),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id,
                    tool_name: name,
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::PermissionDenied,
                        message: msg,
                    },
                    success: false,
                    arguments: args,
                    latency_ms: 0,
                });
                continue;
            }

            // Resolve policy before dispatch so confirmations stay in Thinking and parallel
            // batches do not emit completions while `parallel_tool_batch_remaining` is unset.
            let perms = concrete_permissions(
                self.tools[tool_idx].as_ref(),
                &name,
                &args,
                self.sandbox.primary_root(),
            );
            let session_id = self.config.session_id.to_string();
            let mut policy_denial_message: Option<String> = None;
            let mcp_policy_context =
                self.tools[tool_idx]
                    .mcp_policy_context()
                    .map(|ctx| McpAuditContext {
                        server: ctx.server,
                        tool: ctx.tool,
                    });
            let preview = call_preview(self.sandbox.as_ref(), &name, &args).await;
            // Every git call has the same permission subject, `.`: the command tells them apart.
            let git_command = (name == "git").then(|| akmon_tools::git_command_line(&args));
            if let Some(ctx) = &mcp_policy_context {
                let configured = self.tools[tool_idx].mcp_configured_server();
                let decision = self.policy.evaluate_mcp_automatic_recorded_as(
                    session_id.as_str(),
                    Some(name.as_str()),
                    configured.unwrap_or(ctx.server.as_str()),
                    ctx.server.as_str(),
                    ctx.tool.as_str(),
                );
                self.audit_log.push(decision.audit.clone());
                self.warn_emit_permission_gate(
                    "mcp:auto",
                    decision_label(&decision),
                    name.as_str(),
                    &args,
                    "evaluate_mcp_automatic (MCP server/tool context)",
                );
                if !decision.allowed {
                    policy_denial_message = Some(format!(
                        "policy denied for MCP tool `{name}` (server=`{}`, tool=`{}`): {}",
                        ctx.server, ctx.tool, decision.reason
                    ));
                }
            } else if name == "mcp_tool" {
                let decision = self.policy.evaluate_mcp_automatic(
                    session_id.as_str(),
                    Some(name.as_str()),
                    None,
                    None,
                );
                self.audit_log.push(decision.audit.clone());
                self.warn_emit_permission_gate(
                    "mcp:auto",
                    decision_label(&decision),
                    name.as_str(),
                    &args,
                    "evaluate_mcp_automatic (mcp_tool without MCP context)",
                );
                if !decision.allowed {
                    policy_denial_message = Some(format!(
                        "policy denied for MCP tool `{name}` due to malformed context: {}",
                        decision.reason
                    ));
                }
            }
            if policy_denial_message.is_some() {
                let deny_message = policy_denial_message
                    .clone()
                    .unwrap_or_else(|| "policy denied".to_string());
                self.record_policy_denial();
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        success: false,
                        message: deny_message.clone(),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id.clone(),
                    tool_name: name.clone(),
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::PermissionDenied,
                        message: deny_message,
                    },
                    success: false,
                    arguments: args.clone(),
                    latency_ms: 0,
                });
                continue;
            }

            if mcp_policy_context.is_none()
                && name != "mcp_tool"
                && let Some(decision) = evaluate_tool_name_gate(
                    &self.policy,
                    session_id.as_str(),
                    name.as_str(),
                    &perms,
                    self.sandbox.primary_root(),
                )
            {
                self.audit_log.push(decision.audit.clone());
                self.warn_emit_permission_gate(
                    "tool:name",
                    decision_label(&decision),
                    name.as_str(),
                    &args,
                    "evaluate_tool_name_gate (tool-name policy, once per call)",
                );
                if !decision.allowed {
                    policy_denial_message = Some(format!(
                        "policy denied for tool `{name}`: {}",
                        decision.reason
                    ));
                }
            }
            let perms = if policy_denial_message.is_some() {
                Vec::new()
            } else {
                perms
            };

            for perm in perms {
                // Approval of all file writes does not cover git, which can discard or commit work.
                if self.permission_allow_all_writes
                    && git_command.is_none()
                    && matches!(perm, Permission::WriteFile { .. })
                {
                    let decision = self.policy.resolve_interactive(
                        session_id.as_str(),
                        perm.clone(),
                        PolicyVerdict::Allow,
                        "allow all writes for session",
                    );
                    let decision = match decision {
                        Ok(d) => d,
                        Err(e) => {
                            return self.fail_tool_batch(event_tx, e.to_string(), task).await;
                        }
                    };
                    self.audit_log.push(decision.audit.clone());
                    self.warn_emit_permission_gate(
                        "remembered:write",
                        decision_label(&decision),
                        name.as_str(),
                        &args,
                        "allow-all-writes session shortcut (resolve_interactive Allow)",
                    );
                    if !decision.allowed {
                        policy_denial_message = Some(format!(
                            "policy denied for tool `{name}` permission `{perm:?}`: {}",
                            decision.reason
                        ));
                        break;
                    }
                    continue;
                }
                if let Permission::ExecuteCommand { command, .. } = &perm
                    && self
                        .permission_shell_prefixes
                        .iter()
                        .any(|pfx| akmon_core::shell_prefix_matches(command, pfx))
                {
                    let decision = self.policy.resolve_interactive(
                        session_id.as_str(),
                        perm.clone(),
                        PolicyVerdict::Allow,
                        "shell command prefix allowed for session",
                    );
                    let decision = match decision {
                        Ok(d) => d,
                        Err(e) => {
                            return self.fail_tool_batch(event_tx, e.to_string(), task).await;
                        }
                    };
                    self.audit_log.push(decision.audit.clone());
                    self.warn_emit_permission_gate(
                        "remembered:shell-prefix",
                        decision_label(&decision),
                        name.as_str(),
                        &args,
                        "shell command prefix session shortcut (resolve_interactive Allow)",
                    );
                    if !decision.allowed {
                        policy_denial_message = Some(format!(
                            "policy denied for tool `{name}` permission `{perm:?}`: {}",
                            decision.reason
                        ));
                        break;
                    }
                    continue;
                }
                let remembered = (perm.clone(), git_command.clone());
                if self.permission_session_allowlist.contains(&remembered) {
                    let decision = self.policy.resolve_interactive(
                        session_id.as_str(),
                        perm.clone(),
                        PolicyVerdict::Allow,
                        "session remembered approval for identical permission",
                    );
                    let decision = match decision {
                        Ok(d) => d,
                        Err(e) => {
                            return self.fail_tool_batch(event_tx, e.to_string(), task).await;
                        }
                    };
                    self.audit_log.push(decision.audit.clone());
                    self.warn_emit_permission_gate(
                        "remembered:session",
                        decision_label(&decision),
                        name.as_str(),
                        &args,
                        "session allowlist identical permission (resolve_interactive Allow)",
                    );
                    if !decision.allowed {
                        policy_denial_message = Some(format!(
                            "policy denied for tool `{name}` permission `{perm:?}`: {}",
                            decision.reason
                        ));
                        break;
                    }
                    continue;
                }

                let decision = match self.policy.mode() {
                    PolicyEngineMode::Interactive
                    | PolicyEngineMode::AutoApproveReads { .. }
                    | PolicyEngineMode::AutoApproveReadsAndFetch { .. } => {
                        match self.policy.evaluate_automatic_for_tool(
                            session_id.as_str(),
                            perm.clone(),
                            Some(name.as_str()),
                        ) {
                            Ok(decision) => {
                                self.audit_log.push(decision.audit.clone());
                                self.warn_emit_permission_gate(
                                    "tool:auto",
                                    decision_label(&decision),
                                    name.as_str(),
                                    &args,
                                    "evaluate_automatic_for_tool (interactive or auto-read modes)",
                                );
                                decision
                            }
                            Err(PolicyEngineError::InteractiveRequiresCaller) => {
                                self.apply_event(
                                    event_tx,
                                    AgentEvent::ConfirmationRequired {
                                        request: match &git_command {
                                            Some(command) => ConfirmationRequest::Git {
                                                command: command.clone(),
                                                cwd: self
                                                    .sandbox
                                                    .primary_root()
                                                    .display()
                                                    .to_string(),
                                            },
                                            None => ConfirmationRequest::for_permission(&perm),
                                        },
                                        diff_preview: preview.clone(),
                                    },
                                    task,
                                )
                                .await?;
                                let Some(rx) = interactive_policy_rx.as_mut() else {
                                    return self
                                        .fail_tool_batch(
                                            event_tx,
                                            "interactive policy requires a verdict channel",
                                            task,
                                        )
                                        .await;
                                };
                                let reply = match rx.recv().await {
                                    Some(v) => v,
                                    None => {
                                        return self
                                            .fail_tool_batch(
                                                event_tx,
                                                "policy verdict channel closed",
                                                task,
                                            )
                                            .await;
                                    }
                                };
                                let (gate, reason) = match (reply.verdict, &reply.denial_reason) {
                                    (PolicyVerdict::Allow, _) if reply.remember_for_session => (
                                        "interactive",
                                        "user approved; remembered for this session".to_string(),
                                    ),
                                    (PolicyVerdict::Allow, _) => {
                                        ("interactive", "user approved (interactive)".to_string())
                                    }
                                    (PolicyVerdict::Deny, None) => {
                                        ("interactive", "user denied (interactive)".to_string())
                                    }
                                    (PolicyVerdict::Deny, Some(why)) => {
                                        ("unattended", format!("denied: {why}"))
                                    }
                                };
                                let decision_path = if gate == "unattended" {
                                    reason.clone()
                                } else {
                                    "resolve_interactive after user confirmation".to_string()
                                };
                                let decision = self.policy.resolve_interactive(
                                    session_id.as_str(),
                                    perm.clone(),
                                    reply.verdict,
                                    reason,
                                );
                                let decision = match decision {
                                    Ok(d) => d,
                                    Err(e) => {
                                        return self
                                            .fail_tool_batch(event_tx, e.to_string(), task)
                                            .await;
                                    }
                                };
                                self.audit_log.push(decision.audit.clone());
                                self.warn_emit_permission_gate(
                                    gate,
                                    decision_label(&decision),
                                    name.as_str(),
                                    &args,
                                    &decision_path,
                                );
                                if reply.remember_for_session
                                    && decision.allowed
                                    && !self.permission_session_allowlist.contains(&remembered)
                                {
                                    self.permission_session_allowlist.push(remembered);
                                }
                                if reply.allow_all_writes_session && decision.allowed {
                                    self.permission_allow_all_writes = true;
                                }
                                if decision.allowed
                                    && let Some(prefix) = reply.shell_allow_prefix.clone()
                                    && !prefix.trim().is_empty()
                                {
                                    self.permission_shell_prefixes.push(prefix);
                                }
                                self.apply_event(
                                    event_tx,
                                    AgentEvent::TextDelta {
                                        text: String::new(),
                                    },
                                    task,
                                )
                                .await?;
                                decision
                            }
                            Err(e) => {
                                return self.fail_tool_batch(event_tx, e.to_string(), task).await;
                            }
                        }
                    }
                    _ => {
                        let decision = match self.policy.evaluate_automatic_for_tool(
                            session_id.as_str(),
                            perm.clone(),
                            Some(name.as_str()),
                        ) {
                            Ok(d) => d,
                            Err(e) => {
                                return self.fail_tool_batch(event_tx, e.to_string(), task).await;
                            }
                        };
                        self.audit_log.push(decision.audit.clone());
                        self.warn_emit_permission_gate(
                            "tool:auto",
                            decision_label(&decision),
                            name.as_str(),
                            &args,
                            "evaluate_automatic_for_tool (configured or deny-all mode)",
                        );
                        decision
                    }
                };

                if !decision.allowed {
                    policy_denial_message = Some(format!(
                        "policy denied for tool `{name}` permission `{perm:?}`: {}",
                        decision.reason
                    ));
                    break;
                }
            }

            if let Some(msg) = policy_denial_message {
                self.record_policy_denial();
                self.apply_event(
                    event_tx,
                    AgentEvent::ToolCallCompleted {
                        id: id.clone(),
                        name: name.clone(),
                        success: false,
                        message: msg.clone(),
                    },
                    task,
                )
                .await?;
                slots[idx] = Some(ToolCallResult {
                    call_id: id.clone(),
                    tool_name: name.clone(),
                    output: ToolOutput::Error {
                        code: akmon_tools::ToolErrorCode::PermissionDenied,
                        message: msg,
                    },
                    success: false,
                    arguments: args.clone(),
                    latency_ms: 0,
                });
                continue;
            }

            approved.push(ApprovedSlot {
                original_index: idx,
                id,
                name,
                arguments: args,
                tool_idx,
                mcp_context: mcp_policy_context,
            });
        }

        Ok(approved)
    }
}
