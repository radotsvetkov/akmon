//! Events that drive FSM transitions (streaming deltas, tools, confirmations, …).

use std::fmt;

use serde_json::Value;

use super::error::AgentError;
use crate::permission::Permission;
use crate::terminal::{escape_inline, escape_text};

/// Above this many characters a prompt states the length, so that text pushed out of view by
/// padding is noticed.
const LONG_REQUEST_CHARS: usize = 300;

/// What the user is asked to approve, with every part in a field of its own.
///
/// The fields hold the exact text the tool would use, not text that is safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmationRequest {
    /// Run a command.
    Shell {
        /// Full command line.
        command: String,
        /// Working directory.
        cwd: String,
    },
    /// Run the `git` tool.
    Git {
        /// Full git command line, quoted like a shell command.
        command: String,
        /// Repository directory.
        cwd: String,
    },
    /// Fetch a URL.
    NetworkFetch {
        /// Requested URL.
        url: String,
    },
    /// Write a file.
    FileChange {
        /// Path as the tool call names it; empty when the call names none.
        path: String,
    },
    /// Anything else.
    Other {
        /// Description of the permission.
        description: String,
    },
}

impl ConfirmationRequest {
    /// Request for `permission`.
    #[must_use]
    pub fn for_permission(permission: &Permission) -> Self {
        match permission {
            Permission::ExecuteCommand { command, cwd } => Self::Shell {
                command: command.clone(),
                cwd: cwd.display().to_string(),
            },
            Permission::NetworkFetch { url } => Self::NetworkFetch { url: url.clone() },
            Permission::WriteFile { path } => Self::FileChange {
                path: path.display().to_string(),
            },
            other => Self::Other {
                description: format!("Permission required: {other:?}"),
            },
        }
    }

    /// Exact description for reports and transcripts. Use [`Self::terminal_text`] on a terminal.
    #[must_use]
    pub fn description(&self) -> String {
        match self {
            Self::Shell { command, cwd } => command_text("Shell", command, cwd),
            Self::Git { command, cwd } => command_text("Git", command, cwd),
            Self::NetworkFetch { url } => fetch_text(url),
            Self::FileChange { path } => file_text(path),
            Self::Other { description } => description.clone(),
        }
    }

    /// Description that is safe to print on a terminal: control, bidi and invisible characters are
    /// escaped, and a warning says so.
    #[must_use]
    pub fn terminal_text(&self) -> String {
        let (mut text, subject) = match self {
            Self::Shell { command, cwd } => (
                command_text("Shell", &escape_inline(command), &escape_inline(cwd)),
                command.as_str(),
            ),
            Self::Git { command, cwd } => (
                command_text("Git", &escape_inline(command), &escape_inline(cwd)),
                command.as_str(),
            ),
            Self::NetworkFetch { url } => (fetch_text(&escape_inline(url)), url.as_str()),
            Self::FileChange { path } if path.is_empty() => {
                (file_text("(the tool call names no readable path)"), "")
            }
            Self::FileChange { path } => (file_text(&escape_inline(path)), path.as_str()),
            Self::Other { description } => {
                (escape_text(description).into_owned(), description.as_str())
            }
        };
        let length = subject.chars().count();
        if length > LONG_REQUEST_CHARS {
            text.push_str(&format!(
                "\n  Length: {length} characters. Read all of it before you answer."
            ));
        }
        if self.has_hidden_characters() {
            text.push_str("\n  ");
            text.push_str(Self::HIDDEN_CHARACTERS_WARNING);
        }
        text
    }

    /// Shown with a request for which [`Self::has_hidden_characters`] is true.
    pub const HIDDEN_CHARACTERS_WARNING: &'static str =
        "Warning: contains control or invisible characters, shown here as \\x.. or \\u{..}.";

    /// Shown with a preview in which [`crate::escape_preview`] escaped `count` characters.
    #[must_use]
    pub fn hidden_in_preview(count: usize) -> String {
        format!(
            "Warning: the preview contains {count} control or invisible characters, shown as \\x.. or \\u{{..}}."
        )
    }

    /// Whether the request holds characters that a terminal would act on or not show.
    #[must_use]
    pub fn has_hidden_characters(&self) -> bool {
        let is_escaped = |s: &str| matches!(escape_inline(s), std::borrow::Cow::Owned(_));
        match self {
            Self::Shell { command, cwd } | Self::Git { command, cwd } => {
                is_escaped(command) || is_escaped(cwd)
            }
            Self::NetworkFetch { url } => is_escaped(url),
            Self::FileChange { path } => is_escaped(path),
            Self::Other { description } => {
                matches!(escape_text(description), std::borrow::Cow::Owned(_))
            }
        }
    }
}

fn command_text(kind: &str, command: &str, cwd: &str) -> String {
    format!(
        "{kind} command requires confirmation.\n  Proposed command:\n    {command}\n  Working directory: {cwd}"
    )
}

fn fetch_text(url: &str) -> String {
    format!("Network fetch requires confirmation.\n  URL: {url}")
}

fn file_text(path: &str) -> String {
    format!("File change requires confirmation.\n  Path: {path}")
}

/// Observable occurrence processed by the agent loop when deciding the next state.
///
/// Carries payloads needed for audit logs and UI; this slice does not execute handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEvent {
    /// Incremental natural-language text (user or model stream chunk).
    TextDelta {
        /// UTF-8 fragment; may be empty only when used as a protocol keep-alive (illegal for some transitions).
        text: String,
    },
    /// A tool invocation was sent to the execution layer.
    ToolCallDispatched {
        /// Stable tool-use id from the model or runtime.
        id: String,
        /// Registered tool name.
        name: String,
        /// JSON arguments object from the model (empty object when unknown).
        arguments: Value,
    },
    /// A tool invocation finished (success or failure).
    ToolCallCompleted {
        /// Same id as in [`AgentEvent::ToolCallDispatched`].
        id: String,
        /// Tool name.
        name: String,
        /// When `false`, the transition targets [`super::AgentState::Failed`] after this event.
        success: bool,
        /// Human-readable outcome (error text when `success` is `false`, optional detail when `true`).
        message: String,
    },
    /// Interactive UI must prompt the user (e.g. `ask_followup`) before the tool result is finalized.
    QuestionRequired {
        /// Same id as the pending tool call.
        id: String,
        /// Prompt shown to the user.
        question: String,
        /// Optional quick-reply hints.
        suggestions: Vec<String>,
    },
    /// User must confirm before a sensitive or destructive step proceeds.
    ConfirmationRequired {
        /// What is to be approved. Its text comes from the model: show it only through
        /// [`ConfirmationRequest::terminal_text`] or after escaping each field.
        request: ConfirmationRequest,
        /// What the tool would write or send: a unified diff, or its other arguments. Escape it
        /// before display.
        diff_preview: Option<String>,
    },
    /// Context summarization has started (history compaction before the summary model call).
    SummarizationStarted,
    /// Context summarization replaced prior messages with a compact summary.
    ContextSummarized {
        /// Number of messages removed or folded into the summary.
        messages_replaced: usize,
        /// Estimated tokens reclaimed (best-effort).
        tokens_freed: usize,
    },
    /// User-visible status line (e.g. continuation hint); does not advance FSM on its own.
    StatusInfo {
        /// Short message for transcript / activity line.
        message: String,
    },
    /// Best-effort estimate of input tokens removed by clearing stale tool outputs in history.
    MicrocompactEstimate {
        /// Rough token delta reclaimed (for footer / diagnostics only).
        estimated_tokens_cleared: u32,
    },
    /// Marks the start of iteration `n` of at most `max` (inclusive ceiling check uses `max`).
    IterationStarted {
        /// 1-based or 0-based per orchestrator convention; `n == 1` often means a new user turn from [`super::AgentState::Idle`].
        n: u32,
        /// Same value as [`super::AgentConfig::max_iterations`] when emitted by the runtime.
        max: u32,
    },
    /// The model signalled end-of-turn with no further tool work.
    Done,
    /// One completion’s token usage (e.g. Anthropic input, output, and prompt-cache counters).
    UsageReport {
        /// Input tokens billed for this model request.
        input_tokens: u32,
        /// Output tokens generated in this completion.
        output_tokens: u32,
        /// Tokens charged for creating prompt-cache entries.
        cache_creation_tokens: u32,
        /// Tokens read from the prompt cache (non-zero when the cache was used).
        cache_read_tokens: u32,
    },
    /// Confirmed provider for the active HTTP stream (emitted once per model request when supported).
    ProviderConfirmed {
        /// e.g. `Anthropic`, `Ollama`, `OpenRouter`.
        provider: String,
        /// Model id for this request.
        model: String,
    },
    /// A structured failure or policy outcome wrapped as an event.
    Error {
        /// Failure classification.
        error: AgentError,
        /// Whether the session may recover (mirrors [`super::AgentState::Failed`]).
        recoverable: bool,
    },
}

impl fmt::Display for AgentEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentEvent::TextDelta { .. } => write!(f, "TextDelta"),
            AgentEvent::ToolCallDispatched { name, .. } => {
                write!(f, "ToolCallDispatched({name})")
            }
            AgentEvent::ToolCallCompleted {
                name,
                success,
                message,
                ..
            } => write!(
                f,
                "ToolCallCompleted({name}, success={success}, message={message})"
            ),
            AgentEvent::QuestionRequired { .. } => write!(f, "QuestionRequired"),
            AgentEvent::ConfirmationRequired { .. } => write!(f, "ConfirmationRequired"),
            AgentEvent::StatusInfo { message } => write!(f, "StatusInfo({message})"),
            AgentEvent::MicrocompactEstimate {
                estimated_tokens_cleared,
            } => write!(f, "MicrocompactEstimate({estimated_tokens_cleared})"),
            AgentEvent::SummarizationStarted => write!(f, "SummarizationStarted"),
            AgentEvent::ContextSummarized { .. } => write!(f, "ContextSummarized"),
            AgentEvent::IterationStarted { n, max } => {
                write!(f, "IterationStarted(n={n}, max={max})")
            }
            AgentEvent::Done => write!(f, "Done"),
            AgentEvent::UsageReport {
                input_tokens,
                cache_read_tokens,
                cache_creation_tokens,
                ..
            } => write!(
                f,
                "UsageReport(input={input_tokens}, cache_read={cache_read_tokens}, cache_write={cache_creation_tokens})"
            ),
            AgentEvent::Error { error, .. } => write!(f, "Error({error})"),
            AgentEvent::ProviderConfirmed { provider, .. } => {
                write!(f, "ProviderConfirmed({provider})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disguised_command_is_printed_in_full() {
        let request = ConfirmationRequest::Shell {
            command: "rm -rf src \u{1b}[2K\r     git status\n\u{202e}".into(),
            cwd: "/work".into(),
        };
        let shown = request.terminal_text();
        assert!(
            shown.contains("\n    rm -rf src \\x1b[2K\\x0d     git status\\x0a\\u{202e}\n"),
            "{shown}"
        );
        assert!(shown.contains(ConfirmationRequest::HIDDEN_CHARACTERS_WARNING));
        assert!(shown.chars().all(|c| c == '\n' || !c.is_control()));
        // The exact text stays available for the record.
        assert!(
            request
                .description()
                .contains("rm -rf src \u{1b}[2K\r     git status")
        );
    }

    #[test]
    fn paths_and_urls_cannot_add_lines_to_a_prompt() {
        for request in [
            ConfirmationRequest::FileChange {
                path: "a\nPath: b\u{1b}[A".into(),
            },
            ConfirmationRequest::NetworkFetch {
                url: "https://x/\nURL: y\u{9b}A".into(),
            },
        ] {
            let shown = request.terminal_text();
            assert_eq!(shown.lines().count(), 3, "{shown}");
            assert!(!shown.contains(['\u{1b}', '\u{9b}']));
        }
    }

    #[test]
    fn padding_is_announced_and_plain_requests_are_not_decorated() {
        let shell = |command: String| ConfirmationRequest::Shell {
            command,
            cwd: "/w".into(),
        };
        let padded = shell(format!("rm -rf src{}git status", " ".repeat(5000)));
        assert!(padded.terminal_text().contains("Length: 5020 characters"));
        let plain = shell("git status".into());
        assert_eq!(plain.terminal_text(), plain.description());
    }

    #[test]
    fn display_tool_dispatched() {
        let e = AgentEvent::ToolCallDispatched {
            id: "1".into(),
            name: "read".into(),
            arguments: serde_json::json!({}),
        };
        assert!(e.to_string().contains("read"));
    }
}
