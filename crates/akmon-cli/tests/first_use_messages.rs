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

/// A trace that `akmon seal` accepts.
const TRACE: &str = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{
    "traceId":"4bf92f3577b34da6a3ce929d0e0e4736","spanId":"00f067aa0ba902b7",
    "startTimeUnixNano":"1748000000000000000","endTimeUnixNano":"1748000001000000000",
    "attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}}]}]}]}]}"#;

/// A directory with two key pairs (`a`, `b`), `trace.json`, and `sealed.akmon` signed with `a`.
fn sealed_dir() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("trace.json"), TRACE).expect("write");
    for args in [
        &[
            "bundle",
            "keygen",
            "--out",
            "a.pk8",
            "--public-out",
            "a.pub",
        ][..],
        &[
            "bundle",
            "keygen",
            "--out",
            "b.pk8",
            "--public-out",
            "b.pub",
        ],
        &[
            "seal",
            "trace.json",
            "--key",
            "a.pk8",
            "--output",
            "sealed.akmon",
        ],
    ] {
        let (code, _, stderr) = akmon(tmp.path(), args);
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
    }
    tmp
}

#[test]
fn swapped_key_files_are_named_as_such() {
    let tmp = sealed_dir();
    for args in [
        &["bundle", "verify", "sealed.akmon", "--verify-key", "a.pk8"][..],
        &[
            "bundle",
            "verify",
            "sealed.akmon",
            "--operator-key",
            "a.pk8",
        ],
        &[
            "bundle",
            "verify",
            "sealed.akmon",
            "--require-operator-key",
            "a.pk8",
        ],
        &[
            "bundle",
            "prove-openssl",
            "sealed.akmon",
            "--verify-key",
            "a.pk8",
        ],
    ] {
        let (code, _, stderr) = akmon(tmp.path(), args);
        assert_eq!(code, Some(3), "{args:?}: {stderr}");
        assert!(
            stderr.contains("this is a private key"),
            "{args:?}: {stderr}"
        );
    }
    for args in [
        &["seal", "trace.json", "--key", "a.pub"][..],
        &["bundle", "sign", "sealed.akmon", "--key", "a.pub"],
        &[
            "bundle",
            "attest",
            "sealed.akmon",
            "--operator-id",
            "x",
            "--key",
            "a.pub",
        ],
    ] {
        let (code, _, stderr) = akmon(tmp.path(), args);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("this is a public key"),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains("akmon bundle keygen"), "{args:?}: {stderr}");
    }
    let (code, _, stderr) = akmon(tmp.path(), &["seal", "trace.json", "--key", "none.pk8"]);
    assert_eq!(code, Some(3));
    assert!(stderr.contains("keygen --out none.pk8"), "{stderr}");
}

#[test]
fn sealing_a_bundle_points_to_verify_and_sign() {
    let tmp = sealed_dir();
    let args = ["seal", "sealed.akmon", "--key", "a.pk8"];
    let (code, _, stderr) = akmon(tmp.path(), &args);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("already a bundle"), "{stderr}");
    assert!(
        stderr.contains("akmon bundle verify sealed.akmon"),
        "{stderr}"
    );
    assert!(
        stderr.contains("akmon bundle sign sealed.akmon"),
        "{stderr}"
    );
}

#[test]
fn a_file_that_is_no_bundle_or_is_missing_is_named_plainly() {
    let tmp = sealed_dir();
    for args in [
        &["bundle", "verify", "trace.json"][..],
        &["bundle", "import", "trace.json"],
        &["bundle", "sign", "trace.json", "--key", "a.pk8"],
    ] {
        let (code, _, stderr) = akmon(tmp.path(), args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("not an AGEF bundle"), "{args:?}: {stderr}");
    }
    let id = Uuid::new_v4().to_string();
    let (code, _, stderr) = akmon(tmp.path(), &["bundle", "verify", &id]);
    assert_eq!(code, Some(3));
    assert!(stderr.contains(&format!("akmon verify {id}")), "{stderr}");
    let (code, _, stderr) = akmon(tmp.path(), &["bundle", "verify", "none.akmon"]);
    assert_eq!(code, Some(3));
    assert!(stderr.contains("cannot open bundle none.akmon"), "{stderr}");
    assert!(!stderr.contains("session id"), "{stderr}");
}

#[test]
fn export_redact_diff_and_seal_explain_a_wrong_session() {
    let tmp = sealed_dir();
    let id = Uuid::new_v4().to_string();
    let redact = ["--output", "r.akmon", "--object", "00", "--reason", "r"];
    let with = |command: &[&str], extra: &[&str]| -> Vec<String> {
        command
            .iter()
            .chain(extra)
            .map(|s| (*s).to_owned())
            .collect()
    };
    let run = |args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        akmon(tmp.path(), &args)
    };
    for args in [
        with(&["bundle", "export", "sealed.akmon"], &[]),
        with(&["redact", "sealed.akmon"], &redact),
        with(&["diff", "sealed.akmon", &id], &[]),
        with(&["diff", &id, "sealed.akmon"], &[]),
    ] {
        let (code, _, stderr) = run(&args);
        assert_eq!(code, Some(2), "{args:?}");
        let hint = "akmon bundle verify sealed.akmon";
        assert!(stderr.contains(hint), "{args:?}: {stderr}");
    }
    let missing = format!("session {id} not found in journal");
    for (args, expected) in [
        (with(&["bundle", "export", &id], &[]), 3),
        (with(&["redact", &id], &redact), 3),
        (with(&["diff", &id, &id], &[]), 3),
        (with(&["seal", &id, "--key", "a.pk8"], &[]), 2),
    ] {
        let (code, _, stderr) = run(&args);
        assert_eq!(code, Some(expected), "{args:?}: {stderr}");
        assert!(stderr.contains(&missing), "{args:?}: {stderr}");
        let (_, stdout, _) = run(&[args, vec!["--format".into(), "json".into()]].concat());
        assert!(stdout.contains("session_not_found"), "{stdout}");
    }
    for args in [
        with(&["bundle", "export", &id, "--journal", "nowhere"], &[]),
        with(&["redact", &id, "--journal", "nowhere"], &redact),
        with(
            &["seal", &id, "--key", "a.pk8", "--journal", "nowhere"],
            &[],
        ),
    ] {
        let (_, _, stderr) = run(&args);
        assert!(
            stderr.contains("cannot open journal nowhere"),
            "{args:?}: {stderr}"
        );
        let (_, stdout, _) = run(&[args, vec!["--format".into(), "json".into()]].concat());
        assert!(stdout.contains("\"journal_not_found\""), "{stdout}");
    }
}

#[test]
fn a_locked_journal_is_explained_by_seal_and_export() {
    let tmp = sealed_dir();
    let id = Uuid::new_v4();
    let journal = tmp.path().join("locked");
    create_clean_session(&journal, id);
    // Holds redb's exclusive lock, as a running agent does.
    let _lock = akmon_query::open_journal_read_only(&journal, id).expect("open journal");
    let id = id.to_string();
    for command in [
        &["seal", &id, "--key", "a.pk8"][..],
        &["bundle", "export", &id],
    ] {
        let args = [command, &["--journal", "locked"]].concat();
        let (code, _, stderr) = akmon(tmp.path(), &args);
        assert_eq!(code, Some(3), "{args:?}: {stderr}");
        assert!(
            stderr.contains("Cannot acquire lock. The journal is single-writer"),
            "{args:?}: {stderr}"
        );
        let (_, stdout, _) = akmon(tmp.path(), &[&args[..], &["--format", "json"]].concat());
        assert!(stdout.contains("\"journal_locked\""), "{args:?}: {stdout}");
    }
}

#[test]
fn a_supplied_key_that_did_not_sign_is_said_in_the_headline_and_keeps_exit_0() {
    let tmp = sealed_dir();
    let args = ["bundle", "verify", "sealed.akmon", "--verify-key", "b.pub"];
    let expected = "the supplied --verify-key did NOT sign this bundle";
    let (code, _, stderr) = akmon(tmp.path(), &args);
    assert_eq!(code, Some(0), "{stderr}");
    let headline = stderr.lines().next().expect("headline");
    assert!(headline.contains(expected), "{headline}");
    assert!(!headline.contains("verified bundle"), "{headline}");
    let (code, stdout, _) = akmon(tmp.path(), &[&args[..], &["--format", "markdown"]].concat());
    assert_eq!(code, Some(0));
    let verdict = stdout
        .lines()
        .find(|l| l.starts_with("## VERDICT"))
        .expect("verdict");
    assert!(
        verdict.contains(expected) && !verdict.contains("PASSED"),
        "{verdict}"
    );
    let (_, stdout, _) = akmon(tmp.path(), &[&args[..], &["--format", "json"]].concat());
    assert!(stdout.contains("\"verify_key_did_not_sign\""), "{stdout}");
    let (code, _, _) = akmon(tmp.path(), &[&args[..], &["--require-signature"]].concat());
    assert_eq!(code, Some(1));
}
