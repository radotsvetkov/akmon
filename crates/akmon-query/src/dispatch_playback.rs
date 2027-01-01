//! Hook that lets session replay drive tool dispatch from recorded decisions.

use akmon_models::ModelToolCall;
use serde_json::Value;

/// A permission decision read back from a recorded
/// [`PermissionGate`](akmon_journal::EventKind::PermissionGate) event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedGate {
    /// Recorded `policy_id` (for example `tool:auto` or `interactive`).
    pub policy_id: String,
    /// Recorded decision, `allowed` or `denied`.
    pub decision: String,
    /// Recorded explanation of which path decided.
    pub decision_path: String,
}

impl RecordedGate {
    /// Whether the recorded decision let the call continue. Anything but `allowed` does not.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.decision == "allowed"
    }
}

/// Recorded outcomes for the tool calls of a session being replayed.
///
/// While installed with [`crate::AgentSession::set_dispatch_playback`], the session evaluates no
/// policy and asks no user. It emits the recorded gates for each call and dispatches the calls
/// that were not denied, one at a time in recorded order. A session that replays must therefore be
/// given only tools that return recorded output, never ones that act.
pub trait DispatchPlayback: Send + Sync {
    /// Starts one model turn's batch of tool calls. Called before any other method for that batch.
    fn begin_batch(&self, calls: &[ModelToolCall]);

    /// Gates recorded for the next call of this batch with this tool and these arguments, in
    /// order. Empty when the recorded session decided nothing for it.
    fn gates_for_call(&self, tool_name: &str, arguments: &Value) -> Vec<RecordedGate>;

    /// Position of this call in the recorded execution order of the batch; calls sort by it.
    /// Asked exactly once per dispatched call, after every call of the batch was gated.
    /// Return [`usize::MAX`] for a call the recorded session did not execute.
    fn execution_rank(&self, tool_name: &str, arguments: &Value) -> usize;
}
