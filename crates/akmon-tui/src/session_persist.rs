//! Persist TUI transcripts under `~/.akmon/sessions/` for later resume (slice 4).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use akmon_core::UtcTimestamp;
use akmon_core::timestamp::parse_rfc3339;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::TuiApp;
use crate::config::TuiLaunchConfig;
use crate::message::TuiMessage;
use crate::session_index::{SessionEntry, SessionIndex};

#[derive(Debug, Serialize)]
struct PersistedSession {
    session_id: String,
    project_root: String,
    model: String,
    started_at: String,
    messages: Vec<PersistedMessage>,
    total_input_tokens: u32,
    total_cache_read_tokens: u32,
    total_output_tokens: u32,
}

#[derive(Debug, Serialize)]
struct PersistedMessage {
    role: String,
    content: String,
}

/// Summary row for `/sessions` and session-picker overlays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    /// Full session UUID string from the saved JSON.
    pub session_id: String,
    /// RFC3339 `started_at` from file.
    pub started_at: String,
    /// First user message preview (up to 60 characters).
    pub first_message: String,
    /// Number of transcript rows stored (user + assistant).
    pub message_count: usize,
}

#[derive(Debug, Deserialize)]
struct SessionFile {
    session_id: String,
    project_root: String,
    model: String,
    started_at: String,
    messages: Vec<SessionFileMsg>,
    #[serde(default)]
    total_input_tokens: u32,
    #[serde(default)]
    total_cache_read_tokens: u32,
    #[serde(default)]
    total_output_tokens: u32,
}

#[derive(Debug, Deserialize)]
struct SessionFileMsg {
    role: String,
    content: String,
}

/// Default JSONL audit path under `project_root`: `.akmon/audit/{session_id}.jsonl`.
pub fn default_audit_log_path(project_root: &Path, session_id: Uuid) -> PathBuf {
    project_root
        .join(".akmon")
        .join("audit")
        .join(format!("{session_id}.jsonl"))
}

/// Reads `*.json` session snapshots from `dir`, newest-first by `started_at` (best-effort).
///
/// Unreadable or invalid files are skipped without error.
pub fn load_session_summaries(dir: &Path) -> Vec<SessionSummary> {
    let mut out: Vec<SessionSummary> = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if !is_json {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<SessionFile>(&raw) else {
            continue;
        };
        let first_message = doc
            .messages
            .iter()
            .find(|m| m.role == "user")
            .map(|m| m.content.chars().take(60).collect::<String>())
            .unwrap_or_default();
        out.push(SessionSummary {
            session_id: doc.session_id,
            started_at: doc.started_at,
            first_message,
            message_count: doc.messages.len(),
        });
    }
    out.sort_by(|a, b| {
        let ta = parse_rfc3339(&a.started_at).ok();
        let tb = parse_rfc3339(&b.started_at).ok();
        match (ta, tb) {
            (Some(aa), Some(bb)) => bb.cmp(&aa),
            _ => b.started_at.cmp(&a.started_at),
        }
    });
    out
}

/// Resolves a session id string, allowing a unique UUID prefix match against known summaries.
pub fn resolve_session_id(input: &str, summaries: &[SessionSummary]) -> Option<String> {
    let needle = input.trim();
    if needle.is_empty() {
        return None;
    }
    if let Ok(u) = Uuid::parse_str(needle) {
        return Some(u.to_string());
    }
    let matches: Vec<&SessionSummary> = summaries
        .iter()
        .filter(|s| s.session_id.starts_with(needle))
        .collect();
    if matches.len() == 1 {
        return Some(matches[0].session_id.clone());
    }
    None
}

/// Loaded session snapshot for `/resume` (transcript + metadata from JSON).
#[derive(Debug, Clone)]
pub struct LoadedSession {
    /// Session id from the snapshot file.
    pub session_id: Uuid,
    /// Project root path stored in the snapshot.
    pub project_root: PathBuf,
    /// Model identifier from the snapshot.
    pub model_name: String,
    /// Parsed `started_at` timestamp from the snapshot (falls back to “now” if invalid).
    pub started_at: UtcTimestamp,
    /// Transcript rows deserialized into UI messages.
    pub messages: Vec<TuiMessage>,
    /// Cumulative billed input tokens from the saved snapshot.
    pub total_input_tokens: u32,
    /// Cumulative prompt-cache read tokens from the saved snapshot.
    pub total_cache_read_tokens: u32,
    /// Cumulative output tokens from the saved snapshot.
    pub total_output_tokens: u32,
}

/// Loads a session JSON file into UI messages and metadata.
pub fn load_session_file(path: &Path) -> Result<LoadedSession, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let doc: SessionFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let session_id = Uuid::parse_str(&doc.session_id).map_err(|e| e.to_string())?;
    let mut messages = Vec::new();
    for m in doc.messages {
        match m.role.as_str() {
            "user" => messages.push(TuiMessage::User { content: m.content }),
            "assistant" => messages.push(TuiMessage::Assistant {
                content: m.content,
                complete: true,
            }),
            _ => {}
        }
    }
    let started_at = UtcTimestamp::parse(&doc.started_at).unwrap_or_else(|_| UtcTimestamp::now());
    Ok(LoadedSession {
        session_id,
        project_root: PathBuf::from(doc.project_root),
        model_name: doc.model,
        started_at,
        messages,
        total_input_tokens: doc.total_input_tokens,
        total_cache_read_tokens: doc.total_cache_read_tokens,
        total_output_tokens: doc.total_output_tokens,
    })
}

/// Returns `~/.akmon/sessions` when `HOME` / `USERPROFILE` is set.
pub fn sessions_directory() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(sessions_directory_under_home(&home))
}

/// Joins `.akmon/sessions` under `home` (used by tests and [`sessions_directory`]).
pub fn sessions_directory_under_home(home: &std::path::Path) -> PathBuf {
    home.join(".akmon").join("sessions")
}

/// Writes `app` + `config` to `~/.akmon/sessions/{session_id}.json`.
///
/// When `dir_override` is [`Some`], that directory is used instead of resolving `HOME`.
pub fn save_session_snapshot(
    app: &TuiApp,
    config: &TuiLaunchConfig,
    started_at: UtcTimestamp,
    dir_override: Option<&std::path::Path>,
) -> io::Result<PathBuf> {
    let dir = match dir_override {
        Some(d) => d.to_path_buf(),
        None => sessions_directory().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HOME or USERPROFILE not set; cannot save session",
            )
        })?,
    };
    let path = dir.join(format!("{}.json", config.session_id));
    let messages = transcript_messages(app);
    let doc = PersistedSession {
        session_id: config.session_id.to_string(),
        project_root: config.project_root.display().to_string(),
        model: config.model_name.clone(),
        started_at: started_at.to_rfc3339(),
        messages,
        total_input_tokens: app.telemetry.total_input_tokens,
        total_cache_read_tokens: app.telemetry.total_cache_read_tokens,
        total_output_tokens: app.telemetry.total_output_tokens,
    };
    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("session json: {e}")))?;
    akmon_config::write_user_file(&path, json.as_bytes())?;
    Ok(path)
}

/// Saves the transcript after a turn and makes this session the one `akmon --continue` picks up.
///
/// Only turns count as the last conversation: saving on exit must not replace the session of a
/// run that happened meanwhile in the same project.
pub(crate) fn save_finished_turn(
    app: &TuiApp,
    config: &TuiLaunchConfig,
    started_at: UtcTimestamp,
) -> io::Result<()> {
    save_session_snapshot(app, config, started_at, None)?;
    let user_turns = app
        .messages
        .iter()
        .filter(|m| matches!(m, TuiMessage::User { .. }))
        .count();
    SessionIndex::load().record(
        &config.project_root,
        SessionEntry {
            session_id: config.session_id.to_string(),
            model: config.model_name.clone(),
            started_at: started_at.to_rfc3339(),
            turn_count: u32::try_from(user_turns).unwrap_or(u32::MAX),
        },
    );
    Ok(())
}

/// Expected snapshot path for tests when `HOME` is set.
pub fn session_file_path_for(session_id: Uuid) -> Option<PathBuf> {
    Some(sessions_directory()?.join(format!("{session_id}.json")))
}

/// `true` when `dir` is missing, unreadable, or contains no `.json` files.
pub fn saved_sessions_dir_has_no_json(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return true;
    };
    !rd.flatten()
        .any(|e| e.path().extension().is_some_and(|x| x == "json"))
}

/// `true` when `~/.akmon/sessions` is missing or contains no `.json` snapshots.
pub fn saved_sessions_directory_empty() -> bool {
    let Some(dir) = sessions_directory() else {
        return true;
    };
    saved_sessions_dir_has_no_json(&dir)
}

/// Newest `*.md` under `project_root/.akmon/plans` by filesystem modified time.
pub fn latest_dot_akmon_plan(project_root: &Path) -> Option<PathBuf> {
    // The newest plan becomes part of a prompt, so neither the directory nor the plan may be a link
    // that leads out of the project.
    let dir = akmon_core::project_dir(project_root, ".akmon/plans").ok()?;
    let rd = std::fs::read_dir(&dir).ok()?;
    let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let replace = match &newest {
            None => true,
            Some((t, _)) => modified > *t,
        };
        if replace {
            newest = Some((modified, p));
        }
    }
    newest.map(|(_, p)| p)
}

fn transcript_messages(app: &TuiApp) -> Vec<PersistedMessage> {
    let mut out = Vec::new();
    for m in &app.messages {
        match m {
            TuiMessage::User { content } => out.push(PersistedMessage {
                role: "user".into(),
                content: content.clone(),
            }),
            TuiMessage::Assistant { content, complete } => {
                if *complete {
                    out.push(PersistedMessage {
                        role: "assistant".into(),
                        content: content.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn sessions_directory_under_home_shape() {
        let p = sessions_directory_under_home(Path::new("/tmp/fakehome"));
        assert!(p.ends_with(".akmon/sessions"));
        assert!(p.starts_with("/tmp/fakehome"));
    }

    #[test]
    fn save_session_snapshot_writes_uuid_json() {
        let dir = tempdir().expect("tempdir");
        let sessions = dir.path().join("sessions");
        let app = crate::TuiApp::new(crate::TuiLaunchConfig {
            version: "t".into(),
            project_root: Path::new("/p").to_path_buf(),
            model_name: "m".into(),
            mode_label: "INTERACTIVE".into(),
            session_id: uuid::Uuid::nil(),
            max_iterations: 5,
            anthropic_key: None,
            openrouter_key: None,
            openai_key: None,
            groq_key: None,
            azure_endpoint: None,
            azure_key: None,
            azure_api_version: "2024-02-01".into(),
            bedrock: false,
            aws_region: "us-east-1".into(),
            openai_compatible_url: None,
            openai_compatible_key: None,
            ollama_url: "http://x".into(),
            shell_allow: Vec::new(),
            web_fetch: false,
            policy: akmon_core::PolicyEngine::new(akmon_core::PolicyEngineMode::Interactive),
            policy_notice: None,
            mcp_servers: Vec::new(),
            audit_log_path: Path::new("/a").to_path_buf(),
            akmon_md: None,
            has_akmon_md: false,
            sandbox_has_git_root: true,
            auto_commit: false,
            planner_model: "llama3.2".into(),
            display_theme: akmon_config::TerminalTheme::default(),
            session_display_name: None,
            resume_messages: None,
            journal_resume: false,
            model_estimates: Vec::new(),
        });
        let cfg = crate::TuiLaunchConfig {
            version: "t".into(),
            project_root: Path::new("/p").to_path_buf(),
            model_name: "m".into(),
            mode_label: "INTERACTIVE".into(),
            session_id: uuid::Uuid::nil(),
            max_iterations: 5,
            anthropic_key: None,
            openrouter_key: None,
            openai_key: None,
            groq_key: None,
            azure_endpoint: None,
            azure_key: None,
            azure_api_version: "2024-02-01".into(),
            bedrock: false,
            aws_region: "us-east-1".into(),
            openai_compatible_url: None,
            openai_compatible_key: None,
            ollama_url: "http://x".into(),
            shell_allow: Vec::new(),
            web_fetch: false,
            policy: akmon_core::PolicyEngine::new(akmon_core::PolicyEngineMode::Interactive),
            policy_notice: None,
            mcp_servers: Vec::new(),
            audit_log_path: Path::new("/a").to_path_buf(),
            akmon_md: None,
            has_akmon_md: false,
            sandbox_has_git_root: true,
            auto_commit: false,
            planner_model: "llama3.2".into(),
            display_theme: akmon_config::TerminalTheme::default(),
            session_display_name: None,
            resume_messages: None,
            journal_resume: false,
            model_estimates: Vec::new(),
        };
        let path =
            save_session_snapshot(&app, &cfg, UtcTimestamp::now(), Some(&sessions)).expect("save");
        assert_eq!(
            path,
            sessions.join("00000000-0000-0000-0000-000000000000.json")
        );
        let raw = std::fs::read_to_string(&path).expect("read");
        assert!(raw.contains("\"session_id\""));
        assert!(raw.contains("00000000-0000-0000-0000-000000000000"));
    }

    #[test]
    fn saved_sessions_dir_empty_until_json_exists() {
        let dir = tempdir().expect("tempdir");
        assert!(saved_sessions_dir_has_no_json(dir.path()));
        fs::write(dir.path().join("snap.json"), "{}").expect("write");
        assert!(!saved_sessions_dir_has_no_json(dir.path()));
    }

    #[test]
    fn latest_plan_prefers_newer_mtime() {
        let root = tempdir().expect("tempdir");
        let plans = root.path().join(".akmon").join("plans");
        fs::create_dir_all(&plans).expect("mkdir");
        fs::write(plans.join("old.md"), "a").expect("w");
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(plans.join("new.md"), "b").expect("w");
        let p = latest_dot_akmon_plan(root.path()).expect("plan");
        assert!(p.ends_with("new.md"));
    }

    #[test]
    fn v3_0_0_snapshot_keeps_its_start_time_when_saved_again() {
        let dir = tempdir().expect("tempdir");
        // `started_at` texts as v3.0.0 stored them.
        for started_at in [
            "2026-03-01T08:05:09+00:00",
            "2026-03-01T08:05:09.120+00:00",
            "2026-03-01T08:05:09.123450+00:00",
            "2026-03-01T08:05:09.123456700+00:00",
        ] {
            let path = dir.path().join("snap.json");
            fs::write(
                &path,
                format!(
                    r#"{{"session_id":"11111111-1111-1111-1111-111111111111","project_root":"/p","model":"m","started_at":"{started_at}","messages":[{{"role":"user","content":"hi"}}],"total_input_tokens":0,"total_cache_read_tokens":0,"total_output_tokens":0}}"#
                ),
            )
            .expect("write");
            let loaded = load_session_file(&path).expect("load");
            let config = crate::app::tests::sample_config();
            let app = TuiApp::new(config.clone());
            let saved = save_session_snapshot(&app, &config, loaded.started_at, Some(dir.path()))
                .expect("save");
            let raw: serde_json::Value =
                serde_json::from_slice(&fs::read(saved).expect("read")).expect("json");
            assert_eq!(raw["started_at"], started_at);
        }
    }
}
