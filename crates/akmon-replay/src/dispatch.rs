//! Plays back recorded permission decisions and tool execution order.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

use akmon_journal::{Event, EventKind, Hash, ObjectStore};
use akmon_models::ModelToolCall;
use akmon_query::{DispatchPlayback, RecordedGate};
use serde::Deserialize;
use serde_json::Value;

use crate::tool::input_hash;
use crate::{ReplayDivergence, ReplayDivergenceCollector, ReplayDivergenceKind};

/// Recorded `PermissionGate.context_hash` object.
#[derive(Debug, Deserialize)]
struct GateContext {
    tool_name: String,
    tool_input: Value,
    decision_path: String,
}

#[derive(Debug, Clone)]
struct SourceGate {
    tool_name: String,
    tool_input: Value,
    gate: RecordedGate,
}

/// What the source session recorded between two provider calls: one batch of tool calls. All gates
/// of a batch precede its first execution.
#[derive(Debug, Clone, Default)]
struct SourceBatch {
    gates: VecDeque<SourceGate>,
    executions: Vec<Option<(String, Hash)>>,
}

#[derive(Default)]
struct BatchState {
    batch: SourceBatch,
    /// Requested calls that were not yet asked about, in request order.
    pending: VecDeque<(String, Value)>,
}

/// [`DispatchPlayback`] over the source history.
pub(crate) struct SourceDispatch<S> {
    store: std::sync::Arc<S>,
    /// Indexed by the number of provider calls that precede the batch.
    batches: Vec<SourceBatch>,
    /// Number of provider calls replayed so far, which identifies the current batch.
    provider_calls: Box<dyn Fn() -> usize + Send + Sync>,
    state: Mutex<BatchState>,
}

impl<S: ObjectStore> SourceDispatch<S> {
    /// Indexes the gates and tool calls of `history`.
    ///
    /// A gate whose context object cannot be decoded (for example, a redacted one) cannot be tied
    /// to a call; it is reported in `divergences` and left out.
    pub(crate) fn from_history(
        history: &[(Hash, Event)],
        store: std::sync::Arc<S>,
        provider_calls: Box<dyn Fn() -> usize + Send + Sync>,
        divergences: &ReplayDivergenceCollector,
    ) -> Self {
        let mut batches = vec![SourceBatch::default()];
        for (_, event) in history {
            let batch = match &event.kind {
                EventKind::ProviderCall { .. } => {
                    batches.push(SourceBatch::default());
                    continue;
                }
                _ => match batches.last_mut() {
                    Some(batch) => batch,
                    None => continue,
                },
            };
            match &event.kind {
                EventKind::PermissionGate {
                    policy_id,
                    decision,
                    context_hash,
                } => match gate_context(store.as_ref(), context_hash) {
                    Some(context) => batch.gates.push_back(SourceGate {
                        tool_name: context.tool_name,
                        tool_input: context.tool_input,
                        gate: RecordedGate {
                            policy_id: policy_id.clone(),
                            decision: decision.clone(),
                            decision_path: context.decision_path,
                        },
                    }),
                    None => divergences.lock().unwrap_or_else(|p| p.into_inner()).push(
                        ReplayDivergence {
                            event_seq: Some(event.sequence),
                            kind: ReplayDivergenceKind::ContentReferenceMismatch,
                            expected: "decodable PermissionGate context".to_owned(),
                            actual: format!("context object {context_hash} cannot be decoded"),
                        },
                    ),
                },
                EventKind::ToolCall {
                    tool_id,
                    input_hash,
                    ..
                } => batch
                    .executions
                    .push(Some((tool_id.clone(), input_hash.clone()))),
                _ => {}
            }
        }
        Self {
            store,
            batches,
            provider_calls,
            state: Mutex::new(BatchState::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, BatchState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Names of the tools `history` recorded a decision for, whether or not they then ran.
pub(crate) fn gated_tool_names<S: ObjectStore>(
    history: &[(Hash, Event)],
    store: &S,
) -> Vec<String> {
    history
        .iter()
        .filter_map(|(_, event)| match &event.kind {
            EventKind::PermissionGate { context_hash, .. } => {
                gate_context(store, context_hash).map(|c| c.tool_name)
            }
            _ => None,
        })
        .collect()
}

fn gate_context<S: ObjectStore>(store: &S, hash: &Hash) -> Option<GateContext> {
    let bytes = store.get(hash).ok()??;
    ciborium::de::from_reader(bytes.as_ref()).ok()
}

impl<S: ObjectStore> DispatchPlayback for SourceDispatch<S> {
    fn begin_batch(&self, calls: &[ModelToolCall]) {
        let batch = self
            .batches
            .get((self.provider_calls)())
            .cloned()
            .unwrap_or_default();
        *self.state() = BatchState {
            batch,
            pending: calls
                .iter()
                .map(|c| (c.name.clone(), c.arguments.clone()))
                .collect(),
        };
    }

    fn gates_for_call(&self, tool_name: &str, arguments: &Value) -> Vec<RecordedGate> {
        let mut state = self.state();
        let same = |name: &str, args: &Value| name == tool_name && args == arguments;
        // Calls rejected before policy (unknown tool, invalid arguments) are skipped over here.
        if let Some(at) = state.pending.iter().position(|(n, a)| same(n, a)) {
            state.pending.drain(..=at);
        }
        let identical_calls = 1 + state.pending.iter().filter(|(n, a)| same(n, a)).count();
        let run: Vec<bool> = state
            .batch
            .gates
            .iter()
            .take_while(|g| same(&g.tool_name, &g.tool_input))
            .map(|g| g.gate.is_allowed())
            .collect();
        let take = gates_of_first_call(&run, identical_calls);
        state.batch.gates.drain(..take).map(|g| g.gate).collect()
    }

    fn execution_rank(&self, tool_name: &str, arguments: &Value) -> usize {
        let Ok(hash) = input_hash(self.store.as_ref(), arguments) else {
            return usize::MAX;
        };
        let mut state = self.state();
        let executions = &mut state.batch.executions;
        let found = executions
            .iter()
            .position(|e| matches!(e, Some((name, input)) if name == tool_name && *input == hash));
        match found {
            Some(at) => {
                executions[at] = None;
                at
            }
            None => usize::MAX,
        }
    }
}

/// How many gates of `run` belong to the first of `calls` identical calls.
///
/// `run` holds the recorded decisions (`true` = allowed) for up to `calls` calls with the same tool
/// and arguments. A call has one gate per permission and stops at the first denial, and identical
/// calls need the same number of permissions, so the smallest per-call count that accounts for the
/// whole run within `calls` calls is the recorded one.
fn gates_of_first_call(run: &[bool], calls: usize) -> usize {
    let first_call_len = |rest: &[bool], per_call: usize| {
        let len = rest.len().min(per_call);
        rest[..len].iter().position(|ok| !ok).map_or(len, |i| i + 1)
    };
    let fits = |per_call: usize| {
        let (mut rest, mut used) = (run, 0);
        while !rest.is_empty() {
            rest = &rest[first_call_len(rest, per_call)..];
            used += 1;
        }
        used <= calls
    };
    let per_call = (1..=run.len()).find(|p| fits(*p)).unwrap_or(run.len());
    first_call_len(run, per_call)
}

#[cfg(test)]
mod tests {
    use super::gates_of_first_call;

    #[test]
    fn gates_are_split_between_identical_calls() {
        const A: bool = true;
        const D: bool = false;
        for (run, calls, expected) in [
            (&[][..], 1, 0),
            (&[A][..], 1, 1),
            (&[A, A][..], 1, 2),
            (&[A, A][..], 2, 1),
            (&[A, A, A, A][..], 2, 2),
            (&[D, A][..], 2, 1),
            (&[A, D, A, A][..], 2, 2),
            (&[A, A, D][..], 1, 3),
            // Three requested, the third rejected before policy: two single-gate calls.
            (&[A, A][..], 3, 1),
        ] {
            assert_eq!(
                gates_of_first_call(run, calls),
                expected,
                "{run:?} x{calls}"
            );
        }
    }
}
