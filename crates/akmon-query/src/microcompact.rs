//! Replace stale [`MessageRole::Tool`] bodies with a short placeholder to trim prompt size.

use akmon_models::{Message, MessageRole, estimate_tokens_for_content};
use serde_json::Value;

/// Default: tool results older than the last N non-system messages may be cleared.
pub const MICROCOMPACT_KEEP_RECENT_DEFAULT: usize = 20;
/// Groq has no prompt cache — shrink stale tool output sooner.
pub const MICROCOMPACT_KEEP_RECENT_GROQ: usize = 12;

/// Clear shell output only when serialized tool output exceeds this many characters.
const SHELL_OUTPUT_CLEAR_MIN_CHARS: usize = 500;

const CLEARED: &str = "[Old tool result content cleared]";

fn never_clear_tool(name: &str) -> bool {
    matches!(
        name,
        "write_file" | "edit" | "patch" | "apply_patch" | "edit_file"
    )
}

fn clearable_explore_tool(name: &str) -> bool {
    matches!(
        name,
        "read_file"
            | "list_directory"
            | "search"
            | "web_fetch"
            | "WebFetch"
            | "grep"
            | "Grep"
            | "glob"
            | "Glob"
            | "web_search"
            | "WebSearch"
    )
}

/// Clears eligible tool payloads in `messages` (mutates in place). Returns estimated tokens reclaimed.
#[must_use]
pub fn apply_microcompact_context(messages: &mut [Message], keep_recent_non_system: usize) -> u32 {
    let n_sys = messages
        .iter()
        .take_while(|m| m.role == MessageRole::System)
        .count();
    let body = &mut messages[n_sys..];
    if body.len() <= keep_recent_non_system {
        return 0;
    }
    let clear_prefix_len = body.len().saturating_sub(keep_recent_non_system);

    let mut saved_tokens: usize = 0;
    for msg in body.iter_mut().take(clear_prefix_len) {
        if msg.role != MessageRole::Tool {
            continue;
        }
        let Ok(mut v) = serde_json::from_str::<Value>(&msg.content) else {
            continue;
        };
        let Some(name) = v.get("tool_name").and_then(|x| x.as_str()) else {
            continue;
        };
        if never_clear_tool(name) {
            continue;
        }

        let clear = if name == "shell" {
            let out_len = v
                .get("output")
                .map(|o| serde_json::to_string(o).unwrap_or_default().len())
                .unwrap_or(0);
            out_len > SHELL_OUTPUT_CLEAR_MIN_CHARS
        } else {
            clearable_explore_tool(name)
        };

        if !clear {
            continue;
        }

        let old_est = estimate_tokens_for_content(&msg.content);
        // Only the text goes: a denied or failed call must not read as a successful one later.
        let text = match v.pointer("/output/status").and_then(Value::as_str) {
            Some("success") => v.pointer_mut("/output/content"),
            Some("error") => v.pointer_mut("/output/message"),
            _ => None,
        };
        let Some(text) = text else {
            continue;
        };
        *text = Value::from(CLEARED);
        let Some(new_s) = serde_json::to_string(&v).ok() else {
            continue;
        };
        msg.content = new_s;
        let new_est = estimate_tokens_for_content(&msg.content);
        saved_tokens = saved_tokens.saturating_add(old_est.saturating_sub(new_est));
    }

    u32::try_from(saved_tokens).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_tools::{ToolErrorCode, ToolOutput};
    use serde_json::json;

    #[test]
    fn a_cleared_denial_still_reads_as_a_denial() {
        for tool in ["read_file", "shell"] {
            let output = ToolOutput::Error {
                code: ToolErrorCode::PermissionDenied,
                message: "policy denied ".repeat(100),
            };
            let mut messages = [Message {
                role: MessageRole::Tool,
                content: json!({"tool_name": tool, "output": output}).to_string(),
            }];
            let _ = apply_microcompact_context(&mut messages, 0);
            let sent: Value = serde_json::from_str(&messages[0].content).unwrap();
            assert_eq!(
                sent["output"],
                json!({"status": "error", "code": "permission_denied", "message": CLEARED})
            );
        }
    }

    fn cleared(tool: &str) -> bool {
        let output = ToolOutput::Success {
            content: "result ".repeat(200),
        };
        let mut messages = [Message {
            role: MessageRole::Tool,
            content: json!({"tool_name": tool, "output": output}).to_string(),
        }];
        let _ = apply_microcompact_context(&mut messages, 0);
        messages[0].content.contains(CLEARED)
    }

    /// `semantic_search` was removed in 3.0; a tool that reuses the name gets no special case.
    #[test]
    fn only_current_read_only_tools_are_cleared() {
        assert!(cleared("read_file"));
        assert!(cleared("search"));
        assert!(!cleared("semantic_search"));
        assert!(!cleared("write_file"));
    }
}
