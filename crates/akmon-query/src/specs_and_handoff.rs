//! Load `.akmon/specs` and `HANDOFF.md` into prompts; write handoff on session end.

use std::path::{Path, PathBuf};

use akmon_journal::{ObjectStore, SessionGraph};

use crate::session::AgentSession;

const SPECS_DIR: &str = ".akmon/specs";
const HANDOFF_FILE: &str = ".akmon/HANDOFF.md";

/// Path to `.akmon/HANDOFF.md`.
#[must_use]
pub fn handoff_path(project_root: &Path) -> PathBuf {
    project_root.join(HANDOFF_FILE)
}

/// Markdown block listing every `*.md` in `.akmon/specs/` for system injection.
#[must_use]
pub fn load_specs_block_for_prompt(project_root: &Path) -> Option<String> {
    let mut entries: Vec<PathBuf> = akmon_core::list_project_dir(project_root, SPECS_DIR)
        .into_iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort();
    let mut out = String::from("## Saved specs (.akmon/specs)\n\n");
    for p in entries {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        let body = akmon_core::read_project_file(project_root, Path::new(SPECS_DIR).join(name))
            .unwrap_or_else(|e| format!("(not loaded: {e})"));
        let trimmed = body.trim_end();
        out.push_str(&format!("### {name}\n\n{trimmed}\n\n"));
    }
    Some(out)
}

/// Handoff preamble for system injection (first lines of [`HANDOFF_FILE`] if present).
#[must_use]
pub fn load_handoff_block_for_prompt(project_root: &Path) -> Option<String> {
    let s = akmon_core::read_project_file(project_root, HANDOFF_FILE).ok()?;
    if s.trim().is_empty() {
        return None;
    }
    let trimmed = s.trim_end();
    Some(format!(
        "## Previous session handoff (.akmon/HANDOFF.md)\n\n{trimmed}\n",
    ))
}

/// Minimum completed user turns (`AgentSession::run` calls) before writing handoff.
pub const MIN_USER_TURNS_FOR_HANDOFF: u32 = 2;

/// Whether [`write_handoff_file`] should emit a file for this session state.
#[must_use]
pub fn should_write_handoff<S, G>(session: &AgentSession<S, G>) -> bool
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    session.user_turns_finished >= MIN_USER_TURNS_FOR_HANDOFF
        && (!session.modified_paths.is_empty() || session.last_assistant_snippet.is_some())
}

/// Replaces `.akmon/HANDOFF.md`.
pub(crate) fn save_handoff(project_root: &Path, body: &str) -> std::io::Result<()> {
    akmon_core::write_project_file(project_root, HANDOFF_FILE, body).map(drop)
}

/// Writes `.akmon/HANDOFF.md` when [`should_write_handoff`] is true.
pub fn write_handoff_file<S, G>(
    session: &AgentSession<S, G>,
    project_root: &Path,
    model_label: &str,
) -> std::io::Result<()>
where
    S: ObjectStore + Send + Sync + 'static,
    G: SessionGraph + Send + 'static,
{
    if !should_write_handoff(session) {
        return Ok(());
    }
    let mut body = String::new();
    body.push_str(&format!("**Model:** {model_label}\n\n"));
    let user_turns = session.user_turns_finished;
    body.push_str(&format!(
        "**Completed user turns this session:** {user_turns}\n\n",
    ));
    if !session.modified_paths.is_empty() {
        body.push_str("**Files touched:**\n");
        for p in &session.modified_paths {
            let path = p.display();
            body.push_str(&format!("- {path}\n"));
        }
        body.push('\n');
    }
    if let Some(snippet) = &session.last_assistant_snippet {
        body.push_str("**Last assistant summary:**\n\n");
        body.push_str(snippet);
        body.push('\n');
    }
    save_handoff(project_root, &body)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn load_specs_joins_markdown_files() {
        let root = tempdir().expect("tmp");
        let specs = root.path().join(".akmon/specs");
        fs::create_dir_all(&specs).expect("mkdir");
        fs::write(specs.join("a.md"), "line a").expect("w");
        fs::write(specs.join("b.md"), "line b").expect("w");

        let block = load_specs_block_for_prompt(root.path()).expect("specs");
        assert!(block.contains("a.md"));
        assert!(block.contains("line a"));
        assert!(block.contains("b.md"));
    }

    #[test]
    fn load_handoff_trimmed() {
        let root = tempdir().expect("tmp");
        fs::create_dir_all(root.path().join(".akmon")).expect("d");
        let p = handoff_path(root.path());
        fs::write(&p, "handoff body\n").expect("w");
        let h = load_handoff_block_for_prompt(root.path()).expect("h");
        assert!(h.contains("handoff body"));
        assert!(h.contains("Previous session handoff"));
    }
}
