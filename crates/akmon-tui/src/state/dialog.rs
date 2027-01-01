//! Permission / confirmation overlay model.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Instant;

use ratatui::text::Line;

use crate::confirm_keys::ANSWER_DELAY;

/// Classified operation for the permission dialog title and layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationType {
    /// Overwrite or write a file.
    WriteFile {
        /// Sandbox-relative path.
        path: String,
        /// Unified diff preview.
        diff: String,
    },
    /// Patch-style edit.
    EditFile {
        /// Path being edited.
        path: String,
        /// Unified diff.
        diff: String,
    },
    /// Shell invocation.
    RunShell {
        /// Full command string.
        command: String,
        /// Directory the command runs in.
        cwd: String,
    },
    /// Call of the `git` tool.
    RunGit {
        /// Full git command line.
        command: String,
        /// Repository directory.
        cwd: String,
    },
    /// HTTP fetch.
    WebFetch {
        /// Request URL.
        url: String,
    },
    /// Fallback.
    Generic {
        /// Policy description line(s).
        description: String,
    },
}

/// Focusable answers in the confirmation dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfirmChoice {
    /// Allow this action once.
    Allow,
    /// Remember for this session.
    AllowAlways,
    /// Allow broadly for the session (all writes, or shell prefix — see dialog copy).
    AllowBroad,
    /// Reject. Preselected, so that Enter alone never approves.
    #[default]
    Deny,
    /// Only used when diff is tall (scroll).
    ViewMore,
}

/// Stateful centered permission dialog.
#[derive(Debug, Clone)]
pub struct ConfirmationDialog {
    /// Window title.
    pub title: String,
    /// Structured operation.
    pub operation: OperationType,
    /// Raw diff or preview string.
    pub diff_or_preview: Option<String>,
    /// Keyboard- / mouse-focused option.
    pub selected_option: ConfirmChoice,
    /// First visible row of the request and its diff.
    pub scroll_offset: u16,
    /// When `true`, [`ConfirmChoice::AllowBroad`] is part of the cycle (file/shell prompts).
    pub broad_choice_enabled: bool,
    /// Short label for the broad-allow row (includes leading space for alignment).
    pub broad_choice_label: String,
    /// Since when the prompt is on screen without typing. [`None`] while it is not on screen.
    pub quiet_since: Option<Instant>,
    /// The request laid out for a width. A large diff takes too long to lay out for every frame.
    pub(crate) body_rows: RefCell<Option<(usize, Arc<Vec<Line<'static>>>)>>,
}

impl ConfirmationDialog {
    /// Notes that the prompt is on screen.
    pub fn mark_shown(&mut self, now: Instant) {
        self.quiet_since.get_or_insert(now);
    }

    /// Notes that the prompt is not on screen: it must be shown again before it can be approved.
    pub fn mark_hidden(&mut self) {
        self.quiet_since = None;
        self.selected_option = ConfirmChoice::Deny;
    }

    /// Whether a key pressed at `now` may approve the request.
    #[must_use]
    pub fn takes_answers(&self, now: Instant) -> bool {
        self.quiet_since
            .is_some_and(|since| now.saturating_duration_since(since) >= ANSWER_DELAY)
    }

    /// Notes typing that is no answer to the prompt, and takes back a choice made by it.
    pub fn restart_answer_delay(&mut self, now: Instant) {
        if let Some(since) = &mut self.quiet_since {
            *since = now;
        }
        self.selected_option = ConfirmChoice::Deny;
    }

    /// Moves focus to the next primary choice (Tab).
    pub fn cycle_choice(&mut self) {
        self.selected_option = match self.selected_option {
            ConfirmChoice::Allow => ConfirmChoice::AllowAlways,
            ConfirmChoice::AllowAlways => {
                if self.broad_choice_enabled {
                    ConfirmChoice::AllowBroad
                } else {
                    ConfirmChoice::Deny
                }
            }
            ConfirmChoice::AllowBroad => ConfirmChoice::Deny,
            ConfirmChoice::Deny | ConfirmChoice::ViewMore => ConfirmChoice::Allow,
        };
    }

    /// Moves focus to the previous choice (Shift-Tab).
    pub fn cycle_choice_back(&mut self) {
        self.selected_option = match self.selected_option {
            ConfirmChoice::Allow => ConfirmChoice::Deny,
            ConfirmChoice::AllowAlways => ConfirmChoice::Allow,
            ConfirmChoice::AllowBroad => ConfirmChoice::AllowAlways,
            ConfirmChoice::Deny | ConfirmChoice::ViewMore => {
                if self.broad_choice_enabled {
                    ConfirmChoice::AllowBroad
                } else {
                    ConfirmChoice::AllowAlways
                }
            }
        };
    }
}
