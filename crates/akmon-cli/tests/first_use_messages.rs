//! Typical mistakes of a first-time user must be answered with what to do instead.

use std::path::Path;
use std::process::{Command, Stdio};

use uuid::Uuid;

#[allow(dead_code)]
mod common;
use common::{akmon_bin_path, create_clean_session};

/// Runs `akmon` without a terminal; returns the exit code, stdout and stderr.
fn akmon(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(akmon_bin_path())
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run akmon");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn no_arguments_without_a_terminal_names_the_alternatives() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (code, _, stderr) = akmon(tmp.path(), &[]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("needs a terminal"), "{stderr}");
    assert!(stderr.contains("akmon --task"), "{stderr}");
    assert!(stderr.contains("akmon seal --help"), "{stderr}");
}

#[test]
fn a_bundle_given_as_session_id_points_to_bundle_verify() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("audit.akmon"), "x").expect("write");
    for command in ["verify", "inspect", "replay"] {
        let (code, _, stderr) = akmon(tmp.path(), &[command, "audit.akmon"]);
        assert_eq!(code, Some(2), "{command}");
        assert!(
            stderr.contains("akmon bundle verify audit.akmon"),
            "{command}: {stderr}"
        );
        let (code, _, stderr) = akmon(tmp.path(), &[command, "1234"]);
        assert_eq!(code, Some(2), "{command}");
        assert!(
            stderr.contains("expected a session id such as"),
            "{command}: {stderr}"
        );
    }
}

#[test]
fn a_missing_signing_key_option_names_keygen() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for args in [
        &["seal", "trace.json"][..],
        &["bundle", "sign", "a.akmon"],
        &["bundle", "attest", "a.akmon", "--operator-id", "alice"],
    ] {
        let (code, _, stderr) = akmon(tmp.path(), args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(stderr.contains("akmon bundle keygen"), "{args:?}: {stderr}");
    }
    let (_, _, stderr) = akmon(tmp.path(), &["seal", "--key", "k"]);
    assert!(!stderr.contains("keygen"), "{stderr}");
}

#[test]
fn a_missing_session_or_journal_is_named_plainly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    create_clean_session(&tmp.path().join("state/akmon/journal"), Uuid::new_v4());
    let id = Uuid::new_v4().to_string();
    for command in ["verify", "inspect", "replay"] {
        let (code, _, stderr) = akmon(tmp.path(), &[command, &id]);
        assert_eq!(code, Some(3), "{command}");
        assert!(
            stderr.contains(&format!("session {id} not found in journal")),
            "{command}: {stderr}"
        );
        let (_, stdout, _) = akmon(tmp.path(), &[command, &id, "--format", "json"]);
        assert!(stdout.contains("session_not_found"), "{command}: {stdout}");

        let args = [command, &id, "--journal", "nowhere"];
        let (code, _, stderr) = akmon(tmp.path(), &args);
        assert_eq!(code, Some(3), "{command}");
        assert!(
            stderr.contains("cannot open journal nowhere") && stderr.contains("does not exist"),
            "{command}: {stderr}"
        );
        let (_, stdout, _) = akmon(tmp.path(), &[&args[..], &["--format", "json"]].concat());
        assert!(stdout.contains("journal_not_found"), "{command}: {stdout}");
    }
}
