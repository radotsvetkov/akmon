//! Journal handle and default on-disk journal wiring for [`crate::session::AgentSession`].

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use akmon_core::{AgentConfig, AgentError};
use akmon_journal::{
    EventKind, HashAlgorithm, JournalDirOwner, JournalError, ObjectStore, RedbObjectStore,
    RedbSessionGraph, SessionGraph, open_or_create_journal_store, session_head_row_exists,
};
use akmon_models::ModelToolCall;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

/// Shared object store and mutex-protected session graph for one agent session.
pub struct JournalHandle<S, G>
where
    S: ObjectStore,
    G: SessionGraph,
{
    /// Content-addressed object store for journal blobs.
    pub store: Arc<S>,
    /// Merkle session graph; mutex matches [`akmon_models::journaling::JournalingProvider`] patterns.
    pub graph: Arc<Mutex<G>>,
    /// When true, the graph was reopened for resume and [`emit_session_start`] must be skipped.
    pub resumed: bool,
    /// Set when this is a new journal session that goes on from an ended one: the id of that one.
    ///
    /// An ended session is closed evidence: exactly one `SessionEnd`, as its last event, so nothing
    /// can be appended to it. [`crate::AgentSession`] then takes its id from [`Self::graph`] and
    /// records this one in the session config object.
    pub continues: Option<Uuid>,
}

impl<S, G> JournalHandle<S, G>
where
    S: ObjectStore,
    G: SessionGraph,
{
    /// Creates a handle from an existing store and graph mutex.
    pub fn new(store: Arc<S>, graph: Arc<Mutex<G>>) -> Self {
        Self {
            store,
            graph,
            resumed: false,
            continues: None,
        }
    }

    /// Like [`Self::new`] but marks the handle as a resumed session (skip [`emit_session_start`]).
    pub fn resumed(store: Arc<S>, graph: Arc<Mutex<G>>) -> Self {
        Self {
            store,
            graph,
            resumed: true,
            continues: None,
        }
    }
}

fn canonical_cbor_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, AgentError> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).map_err(|e| AgentError::SessionFailed {
        message: format!("canonical CBOR: {e}"),
    })?;
    Ok(bytes)
}

/// Resolves the per-user journal directory (Decision D-04).
pub fn default_journal_dir() -> Result<PathBuf, AgentError> {
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA").map_err(|_| AgentError::SessionFailed {
            message: "LOCALAPPDATA is unset; cannot resolve journal directory".into(),
        })?;
        Ok(PathBuf::from(base).join("akmon").join("journal"))
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_STATE_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .ok_or_else(|| AgentError::SessionFailed {
                message: "cannot resolve journal directory (set XDG_STATE_HOME or HOME)".into(),
            })?;
        Ok(base.join("akmon").join("journal"))
    }
}

/// Resolves the journal database file path inside a journal directory.
///
/// Delegates to [`akmon_journal::journal_db_path`]; kept here for API compatibility.
#[must_use]
pub fn journal_db_path(journal_dir: &std::path::Path) -> PathBuf {
    akmon_journal::journal_db_path(journal_dir)
}

/// Opens the per-user default journal (D-04) and creates a new session graph for `session_id`.
pub fn open_default_journal_handle(
    session_id: Uuid,
) -> Result<JournalHandle<RedbObjectStore, RedbSessionGraph>, AgentError> {
    open_or_resume_default_journal_handle(session_id, false)
}

/// Opens the default journal, creating a new session graph or reopening an existing one when `resume`.
///
/// When `resume` is true and `session_id` exists without a `SessionEnd` (the process died), the graph
/// is reopened and the returned handle has [`JournalHandle::resumed`] set. When it has ended, the
/// handle holds a new session with its own id and [`JournalHandle::continues`] set. When `resume` is false, [`RedbSessionGraph::open_new`]
/// is used (fails if the session already exists).
pub fn open_or_resume_default_journal_handle(
    session_id: Uuid,
    resume: bool,
) -> Result<JournalHandle<RedbObjectStore, RedbSessionGraph>, AgentError> {
    open_or_resume_journal_in(&default_journal_dir()?, session_id, resume)
}

/// [`open_or_resume_default_journal_handle`] for an explicit Akmon-owned journal directory.
fn open_or_resume_journal_in(
    dir: &std::path::Path,
    session_id: Uuid,
    resume: bool,
) -> Result<JournalHandle<RedbObjectStore, RedbSessionGraph>, AgentError> {
    let store = open_or_create_journal_store(dir, HashAlgorithm::Sha256, JournalDirOwner::Akmon)
        .map_err(|e| AgentError::SessionFailed {
            message: format!("journal {}: {e}", dir.display()),
        })?;
    let store = Arc::new(store);
    let exists = session_head_row_exists(store.as_ref(), session_id).map_err(journal_err)?;
    if resume && exists {
        let graph =
            RedbSessionGraph::reopen(Arc::clone(&store), session_id).map_err(journal_err)?;
        let history = graph.history().map_err(journal_err)?;
        let ended = history
            .iter()
            .any(|(_, event)| matches!(event.kind, EventKind::SessionEnd { .. }));
        if !ended {
            return Ok(JournalHandle::resumed(store, Arc::new(Mutex::new(graph))));
        }
        let graph =
            RedbSessionGraph::open_new(Arc::clone(&store), Uuid::new_v4()).map_err(journal_err)?;
        let mut handle = JournalHandle::new(store, Arc::new(Mutex::new(graph)));
        handle.continues = Some(session_id);
        Ok(handle)
    } else {
        let graph =
            RedbSessionGraph::open_new(Arc::clone(&store), session_id).map_err(journal_err)?;
        Ok(JournalHandle::new(store, Arc::new(Mutex::new(graph))))
    }
}

/// Opens an existing journal + session graph for read-only operations by `session_id`.
///
/// This function never creates a journal or session. It returns an error when the database file is
/// missing/unreadable or when `session_id` is not present in the session graph. Delegates to
/// [`akmon_journal::open_journal_read_only`].
pub fn open_journal_read_only(
    journal_dir: &std::path::Path,
    session_id: Uuid,
) -> Result<JournalHandle<RedbObjectStore, RedbSessionGraph>, AgentError> {
    let (store, graph) =
        akmon_journal::open_journal_read_only(journal_dir, session_id).map_err(journal_err)?;
    Ok(JournalHandle::new(store, Arc::new(Mutex::new(graph))))
}

/// Returns whether `session_id` has a row in the journal database `session_heads` table.
///
/// When `journal.redb` is missing, returns `Ok(false)` (no session can exist). Delegates to
/// [`akmon_journal::journal_contains_session`].
pub fn journal_contains_session(
    journal_dir: &std::path::Path,
    session_id: Uuid,
) -> Result<bool, AgentError> {
    akmon_journal::journal_contains_session(journal_dir, session_id).map_err(journal_err)
}

fn journal_err(e: JournalError) -> AgentError {
    AgentError::SessionFailed {
        message: e.to_string(),
    }
}

/// Key of a `SessionStart` config object that marks the session as captured natively by Akmon, with
/// the value `true`.
///
/// Same key as `akmon_bundle::NATIVE_CONFIG_MARKER`, which readers use to tell a native capture from
/// an import. Objects written up to 3.0.0 do not have it.
pub const NATIVE_CONFIG_MARKER: &str = "akmon_native_config";

/// Key of a `SessionStart` config object holding the id of the ended session this one goes on from.
pub const CONTINUES_SESSION_KEY: &str = "akmon_continues_session";

/// Encodes `config` as the config object of a natively captured session: a canonical CBOR map of its
/// fields plus [`NATIVE_CONFIG_MARKER`], and [`CONTINUES_SESSION_KEY`] when `continues` is set. It
/// still decodes as an [`AgentConfig`].
pub fn native_session_config_cbor(
    config: &AgentConfig,
    continues: Option<Uuid>,
) -> Result<Vec<u8>, AgentError> {
    let failed = |message: String| AgentError::SessionFailed { message };
    let encoded = ciborium::Value::serialized(config)
        .map_err(|e| failed(format!("session config CBOR: {e}")))?;
    let ciborium::Value::Map(mut entries) = encoded else {
        return Err(failed("session config is not a CBOR map".into()));
    };
    entries.push((NATIVE_CONFIG_MARKER.into(), true.into()));
    if let Some(id) = continues {
        entries.push((CONTINUES_SESSION_KEY.into(), id.to_string().into()));
    }
    canonical_cbor_bytes(&ciborium::Value::Map(entries))
}

/// Writes [`SessionStart`](EventKind::SessionStart) evidence objects and appends the event.
pub(crate) fn emit_session_start<S, G>(
    journal: &JournalHandle<S, G>,
    config: &AgentConfig,
) -> Result<(), AgentError>
where
    S: ObjectStore,
    G: SessionGraph,
{
    let cwd = std::env::current_dir().map_err(|e| AgentError::SessionFailed {
        message: format!("current_dir: {e}"),
    })?;
    let cwd_bytes = cwd.to_string_lossy().as_bytes().to_vec();
    let cwd_hash = journal.store.put(&cwd_bytes).map_err(journal_err)?;
    let config_bytes = native_session_config_cbor(config, journal.continues)?;
    let config_hash = journal.store.put(&config_bytes).map_err(journal_err)?;
    let mut guard = journal
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .append(EventKind::SessionStart {
            cwd_hash,
            config_hash,
        })
        .map_err(journal_err)?;
    Ok(())
}

/// Stores `prompt` as raw UTF-8 bytes and appends [`UserTurn`](EventKind::UserTurn).
///
/// The blob is hashed from UTF-8 octets only (no CBOR envelope): the content address is the
/// literal task bytes, which is deterministic and matches “hash what the model saw as user text”.
pub(crate) fn emit_user_turn<S, G>(
    journal: &JournalHandle<S, G>,
    prompt: &str,
) -> Result<(), AgentError>
where
    S: ObjectStore,
    G: SessionGraph,
{
    let prompt_bytes = prompt.as_bytes().to_vec();
    let prompt_hash = journal.store.put(&prompt_bytes).map_err(journal_err)?;
    let mut guard = journal
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .append(EventKind::UserTurn { prompt_hash })
        .map_err(journal_err)?;
    Ok(())
}

/// CBOR-backed permission decision context (minimal v2.0.0 shape: tool id, args, human-readable path).
#[derive(Serialize)]
struct PermissionGateContext<'a> {
    tool_name: &'a str,
    tool_input: &'a Value,
    decision_path: &'a str,
}

/// Serializes [`PermissionGateContext`] to canonical CBOR for [`emit_permission_gate`].
pub(crate) fn permission_gate_context_cbor(
    tool_name: &str,
    tool_input: &Value,
    decision_path: &str,
) -> Result<Vec<u8>, AgentError> {
    canonical_cbor_bytes(&PermissionGateContext {
        tool_name,
        tool_input,
        decision_path,
    })
}

/// Appends [`EventKind::PermissionGate`] after storing `context_bytes` in the journal object store.
pub(crate) fn emit_permission_gate<S, G>(
    journal: &JournalHandle<S, G>,
    policy_id: &str,
    decision: &str,
    context_bytes: &[u8],
) -> Result<(), AgentError>
where
    S: ObjectStore,
    G: SessionGraph,
{
    let context_hash = journal.store.put(context_bytes).map_err(journal_err)?;
    let mut guard = journal
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .append(EventKind::PermissionGate {
            policy_id: policy_id.to_owned(),
            decision: decision.to_owned(),
            context_hash,
        })
        .map_err(journal_err)?;
    Ok(())
}

/// Canonical CBOR of model-requested tool calls for [`emit_assistant_turn`] `tool_calls_hash`.
pub(crate) fn assistant_tool_calls_cbor(calls: &[ModelToolCall]) -> Result<Vec<u8>, AgentError> {
    canonical_cbor_bytes(calls)
}

/// Stores `message_bytes` as raw UTF-8 (parallel to [`emit_user_turn`]: assistant text only; role is implied by [`EventKind::AssistantTurn`]) and appends [`EventKind::AssistantTurn`].
pub(crate) fn emit_assistant_turn<S, G>(
    journal: &JournalHandle<S, G>,
    message_bytes: &[u8],
    tool_calls_bytes: Option<&[u8]>,
) -> Result<(), AgentError>
where
    S: ObjectStore,
    G: SessionGraph,
{
    let message_hash = journal.store.put(message_bytes).map_err(journal_err)?;
    let tool_calls_hash = match tool_calls_bytes {
        Some(b) => Some(journal.store.put(b).map_err(journal_err)?),
        None => None,
    };
    let mut guard = journal
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .append(EventKind::AssistantTurn {
            message_hash,
            tool_calls_hash,
        })
        .map_err(journal_err)?;
    Ok(())
}

/// Appends [`SessionEnd`](EventKind::SessionEnd).
pub(crate) fn append_session_end<S, G>(
    journal: &JournalHandle<S, G>,
    summary_hash: Option<akmon_journal::Hash>,
) -> Result<(), AgentError>
where
    S: ObjectStore,
    G: SessionGraph,
{
    let mut guard = journal
        .graph
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .append(EventKind::SessionEnd { summary_hash })
        .map_err(journal_err)?;
    Ok(())
}

#[cfg(test)]
mod journal_contains_session_tests {
    use super::*;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn journal_contains_session_false_when_database_missing() {
        let tmp = tempdir().unwrap();
        let sid = Uuid::new_v4();
        assert!(
            !journal_contains_session(tmp.path(), sid).expect("probe"),
            "missing journal.redb implies no session rows"
        );
    }

    /// First run on a machine with no journal: nothing may be pre-created by another command.
    #[test]
    fn default_journal_opens_on_a_fresh_machine_and_again_afterwards() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("akmon").join("journal");
        for resume in [false, true] {
            let sid = Uuid::new_v4();
            let handle = open_or_resume_journal_in(&dir, sid, resume).expect("first open");
            assert!(!handle.resumed);
            drop(handle);
            let handle = open_or_resume_journal_in(&dir, sid, true).expect("resume");
            assert!(handle.resumed);
        }
    }

    /// Releases up to 3.0.0 failed after creating the database without session tables.
    #[test]
    fn journal_left_half_created_by_an_earlier_release_is_usable() {
        let tmp = tempdir().unwrap();
        drop(RedbObjectStore::create(&journal_db_path(tmp.path()), HashAlgorithm::Sha256).unwrap());
        open_or_resume_journal_in(tmp.path(), Uuid::new_v4(), false).expect("open");
    }

    #[cfg(unix)]
    #[test]
    fn default_journal_is_owner_only_and_existing_loose_modes_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("akmon").join("journal");
        drop(open_or_resume_journal_in(&dir, Uuid::new_v4(), false).unwrap());
        assert_eq!((mode(&dir), mode(&journal_db_path(&dir))), (0o700, 0o600));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            journal_db_path(&dir),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        drop(open_or_resume_journal_in(&dir, Uuid::new_v4(), false).unwrap());
        assert_eq!((mode(&dir), mode(&journal_db_path(&dir))), (0o700, 0o600));
    }

    #[test]
    fn native_config_is_marked_recognised_and_still_an_agent_config() {
        assert_eq!(NATIVE_CONFIG_MARKER, akmon_bundle::NATIVE_CONFIG_MARKER);
        let config = AgentConfig {
            max_iterations: 7,
            max_budget_usd: Some(1.5),
            ..AgentConfig::default()
        };
        let bytes = native_session_config_cbor(&config, None).expect("encode");
        assert!(akmon_bundle::is_native_config(&bytes));
        let value: ciborium::Value = ciborium::de::from_reader(bytes.as_slice()).expect("cbor");
        let marker = (NATIVE_CONFIG_MARKER.into(), true.into());
        assert!(value.as_map().expect("map").contains(&marker));
        let decoded: AgentConfig = ciborium::de::from_reader(bytes.as_slice()).expect("config");
        assert_eq!(decoded.max_iterations, 7);
        assert_eq!(decoded.max_budget_usd, Some(1.5));
        assert_eq!(decoded.session_id, config.session_id);
    }

    fn session(
        handle: JournalHandle<RedbObjectStore, RedbSessionGraph>,
        session_id: Uuid,
    ) -> crate::DefaultAgentSession {
        let root = tempdir().unwrap();
        crate::AgentSession::new(
            AgentConfig {
                session_id,
                ..AgentConfig::default()
            },
            Arc::new(akmon_core::PolicyEngine::new(
                akmon_core::PolicyEngineMode::DenyAll,
            )),
            Arc::new(NoModel),
            vec![],
            Arc::new(akmon_core::Sandbox::new(root.path())),
            None,
            false,
            handle,
        )
        .expect("session")
    }

    struct NoModel;

    #[async_trait::async_trait]
    impl akmon_models::LlmProvider for NoModel {
        fn name(&self) -> &str {
            "none"
        }
        fn context_window_tokens(&self) -> usize {
            100_000
        }
        fn completion_model_id(&self) -> &str {
            "none"
        }
        async fn complete(
            &self,
            _messages: &[akmon_models::Message],
            _config: &akmon_models::CompletionConfig,
        ) -> Result<akmon_models::CompletionStream, akmon_models::ModelError> {
            Ok(Box::pin(futures::stream::iter(vec![Ok(
                akmon_models::StreamEvent::Done {
                    stop_reason: akmon_models::StopReason::EndTurn,
                    tool_calls: vec![],
                },
            )])))
        }
    }

    fn history(
        dir: &std::path::Path,
        id: Uuid,
    ) -> (
        akmon_journal::VerificationReport,
        Vec<akmon_journal::Event>,
        Vec<u8>,
    ) {
        let handle = open_journal_read_only(dir, id).expect("read");
        let graph = handle.graph.lock().unwrap();
        let events: Vec<_> = graph
            .history()
            .expect("history")
            .into_iter()
            .map(|(_, e)| e)
            .collect();
        let EventKind::SessionStart { config_hash, .. } = &events[0].kind else {
            panic!("{events:?}");
        };
        let config = handle.store.get(config_hash).unwrap().unwrap().to_vec();
        (graph.verify().expect("verify"), events, config)
    }

    /// Appending to an ended session gave it a second `SessionEnd`, which `akmon verify` rejects.
    #[tokio::test]
    async fn resuming_an_ended_session_starts_a_new_one_that_names_it() {
        let tmp = tempdir().unwrap();
        let first = Uuid::new_v4();
        let handle = open_or_resume_journal_in(tmp.path(), first, false).expect("open");
        session(handle, first).end(None).expect("end");
        let before = history(tmp.path(), first).1;

        let handle = open_or_resume_journal_in(tmp.path(), first, true).expect("resume");
        let mut resumed = session(handle, first);
        let second = resumed.session_id();
        assert_ne!(second, first);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        for _ in 0..2 {
            resumed
                .run("go on".into(), tx.clone(), &mut None, &mut None, None)
                .await
                .expect("run");
        }
        resumed.end(None).expect("end");
        drop(resumed);
        let mut notices = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let akmon_core::AgentEvent::StatusInfo { message } = event {
                notices.push(message);
            }
        }
        let notices: Vec<_> = notices
            .iter()
            .filter(|m| m.contains(&second.to_string()))
            .collect();
        assert_eq!(notices.len(), 1, "the new id is told once");

        assert_eq!(history(tmp.path(), first).1, before, "closed evidence");
        for (id, continues) in [(first, None), (second, Some(first.to_string()))] {
            let (report, _, config) = history(tmp.path(), id);
            assert!(report.is_clean(), "{report:?}");
            assert!(akmon_bundle::is_native_config(&config));
            let config: ciborium::Value = ciborium::de::from_reader(config.as_slice()).unwrap();
            let entry = |key: &str| {
                let entries = config.as_map().expect("map");
                let found = entries.iter().find(|(k, _)| k.as_text() == Some(key));
                found.map(|(_, value)| value.clone())
            };
            assert_eq!(entry(NATIVE_CONFIG_MARKER), Some(true.into()));
            assert_eq!(entry(CONTINUES_SESSION_KEY), continues.map(Into::into));
        }
    }

    /// A process that died left no `SessionEnd`: the same session goes on and ends once.
    #[test]
    fn resuming_an_interrupted_session_continues_it_in_place() {
        let tmp = tempdir().unwrap();
        let sid = Uuid::new_v4();
        let handle = open_or_resume_journal_in(tmp.path(), sid, false).expect("open");
        emit_session_start(&handle, &AgentConfig::default()).expect("start");
        drop(handle);
        let handle = open_or_resume_journal_in(tmp.path(), sid, true).expect("resume");
        let resumed = session(handle, sid);
        assert_eq!(resumed.session_id(), sid);
        resumed.end(None).expect("end");
        drop(resumed);
        let (report, events, _) = history(tmp.path(), sid);
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(events.len(), 2);
    }
}
