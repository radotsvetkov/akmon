//! Parsing of the root flags and of the session subcommands.

use clap::CommandFactory;

use super::*;

#[test]
fn t_verify_subcommand_parses_session_id() {
    let cli = Cli::try_parse_from(["akmon", "verify", "550e8400-e29b-41d4-a716-446655440000"])
        .expect("parse verify");
    match cli.command {
        Some(Commands::Verify {
            session_id,
            journal,
            format,
            verbose,
        }) => {
            assert_eq!(
                session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert!(journal.is_none());
            assert_eq!(format, VerifyFormat::Human);
            assert!(!verbose);
        }
        other => panic!("expected verify command, got {other:?}"),
    }
}

#[test]
fn t_replay_subcommand_parses_session_id() {
    let cli = Cli::try_parse_from(["akmon", "replay", "550e8400-e29b-41d4-a716-446655440000"])
        .expect("parse replay");
    match cli.command {
        Some(Commands::Replay(args)) => {
            assert_eq!(
                args.session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert!(args.journal.is_none());
            assert_eq!(args.mode, ReplayModeArg::Default);
            assert!(!args.persist);
            assert!(args.persist_to.is_none());
            assert_eq!(args.format, ReplayFormat::Human);
        }
        other => panic!("expected replay command, got {other:?}"),
    }
}

#[test]
fn t_replay_subcommand_parses_all_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "replay",
        "550e8400-e29b-41d4-a716-446655440000",
        "--journal",
        "/tmp/source-journal",
        "--mode",
        "strict",
        "--persist",
        "--persist-to",
        "/tmp/replay-journal",
        "--format",
        "json",
    ])
    .expect("parse replay flags");
    match cli.command {
        Some(Commands::Replay(args)) => {
            assert_eq!(args.journal, Some(PathBuf::from("/tmp/source-journal")));
            assert_eq!(args.mode, ReplayModeArg::Strict);
            assert!(args.persist);
            assert_eq!(args.persist_to, Some(PathBuf::from("/tmp/replay-journal")));
            assert_eq!(args.format, ReplayFormat::Json);
        }
        other => panic!("expected replay command, got {other:?}"),
    }
}

#[test]
fn t_replay_subcommand_rejects_persist_to_without_persist() {
    let err = Cli::try_parse_from([
        "akmon",
        "replay",
        "550e8400-e29b-41d4-a716-446655440000",
        "--persist-to",
        "/tmp/replay-journal",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("--persist") && rendered.contains("--persist-to"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_replay_subcommand_rejects_persist_without_persist_to() {
    let err = Cli::try_parse_from([
        "akmon",
        "replay",
        "550e8400-e29b-41d4-a716-446655440000",
        "--persist",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("--persist") && rendered.contains("--persist-to"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_replay_subcommand_rejects_invalid_mode() {
    let err = Cli::try_parse_from([
        "akmon",
        "replay",
        "550e8400-e29b-41d4-a716-446655440000",
        "--mode",
        "aggressive",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value") || rendered.contains("possible values"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_verify_subcommand_parses_optional_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "verify",
        "550e8400-e29b-41d4-a716-446655440000",
        "--journal",
        "/tmp/journal.redb",
        "--format",
        "json",
        "--verbose",
    ])
    .expect("parse verify flags");
    match cli.command {
        Some(Commands::Verify {
            session_id,
            journal,
            format,
            verbose,
        }) => {
            assert_eq!(
                session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert_eq!(journal, Some(PathBuf::from("/tmp/journal.redb")));
            assert_eq!(format, VerifyFormat::Json);
            assert!(verbose);
        }
        other => panic!("expected verify command, got {other:?}"),
    }
}

#[test]
fn t_verify_subcommand_rejects_invalid_uuid() {
    let err = Cli::try_parse_from(["akmon", "verify", "not-a-uuid"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value")
            || rendered.contains("invalid character")
            || rendered.contains("UUID"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_inspect_subcommand_parses_session_id() {
    let cli = Cli::try_parse_from(["akmon", "inspect", "550e8400-e29b-41d4-a716-446655440000"])
        .expect("parse inspect");
    match cli.command {
        Some(Commands::Inspect {
            session_id,
            journal,
            format,
            verbose,
            resolve,
            binary,
        }) => {
            assert_eq!(
                session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert!(journal.is_none());
            assert_eq!(format, InspectFormat::Human);
            assert!(!verbose);
            assert!(!resolve);
            assert_eq!(binary, BinaryMode::Meta);
        }
        other => panic!("expected inspect command, got {other:?}"),
    }
}

#[test]
fn t_inspect_subcommand_parses_optional_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "inspect",
        "550e8400-e29b-41d4-a716-446655440000",
        "--journal",
        "/tmp/journal.redb",
        "--format",
        "json",
        "--verbose",
        "--resolve",
        "--binary",
        "hex",
    ])
    .expect("parse inspect flags");
    match cli.command {
        Some(Commands::Inspect {
            session_id,
            journal,
            format,
            verbose,
            resolve,
            binary,
        }) => {
            assert_eq!(
                session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert_eq!(journal, Some(PathBuf::from("/tmp/journal.redb")));
            assert_eq!(format, InspectFormat::Json);
            assert!(verbose);
            assert!(resolve);
            assert_eq!(binary, BinaryMode::Hex);
        }
        other => panic!("expected inspect command, got {other:?}"),
    }
}

#[test]
fn t_inspect_subcommand_rejects_invalid_uuid() {
    let err = Cli::try_parse_from(["akmon", "inspect", "not-a-uuid"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value")
            || rendered.contains("invalid character")
            || rendered.contains("UUID"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_inspect_subcommand_rejects_invalid_format() {
    let err = Cli::try_parse_from([
        "akmon",
        "inspect",
        "550e8400-e29b-41d4-a716-446655440000",
        "--format",
        "yaml",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value") || rendered.contains("possible values"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_inspect_subcommand_rejects_invalid_binary_mode() {
    let err = Cli::try_parse_from([
        "akmon",
        "inspect",
        "550e8400-e29b-41d4-a716-446655440000",
        "--binary",
        "raw",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value") || rendered.contains("possible values"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_parses_required_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
    ])
    .expect("parse redact");
    match cli.command {
        Some(Commands::Redact(args)) => {
            assert_eq!(
                args.session_id.to_string(),
                "550e8400-e29b-41d4-a716-446655440000"
            );
            assert_eq!(args.output, PathBuf::from("out.akmon"));
            assert_eq!(args.object, vec!["abc".to_owned()]);
            assert_eq!(args.reason, "test");
            assert!(args.journal.is_none());
            assert_eq!(args.format, redact_cmd::RedactFormat::Human);
        }
        other => panic!("expected redact command, got {other:?}"),
    }
}

#[test]
fn t_redact_subcommand_parses_repeatable_objects() {
    let cli = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--object",
        "def",
        "--reason",
        "test",
    ])
    .expect("parse redact");
    match cli.command {
        Some(Commands::Redact(args)) => {
            assert_eq!(args.object, vec!["abc".to_owned(), "def".to_owned()]);
        }
        other => panic!("expected redact command, got {other:?}"),
    }
}

#[test]
fn t_redact_subcommand_parses_optional_journal() {
    let cli = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
        "--journal",
        "/tmp/journal.redb",
    ])
    .expect("parse redact");
    match cli.command {
        Some(Commands::Redact(args)) => {
            assert_eq!(args.journal, Some(PathBuf::from("/tmp/journal.redb")));
        }
        other => panic!("expected redact command, got {other:?}"),
    }
}

#[test]
fn t_redact_subcommand_rejects_missing_session_id() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("<SESSION_ID>")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_rejects_missing_output() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--object",
        "abc",
        "--reason",
        "test",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("--output")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_rejects_missing_object() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--reason",
        "test",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("--object")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_rejects_missing_reason() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("--reason")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_rejects_invalid_uuid() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "not-a-uuid",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value")
            || rendered.contains("invalid character")
            || rendered.contains("UUID"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_rejects_invalid_format() {
    let err = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
        "--format",
        "yaml",
    ])
    .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value") || rendered.contains("possible values"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_redact_subcommand_accepts_default_format() {
    let cli = Cli::try_parse_from([
        "akmon",
        "redact",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "out.akmon",
        "--object",
        "abc",
        "--reason",
        "test",
    ])
    .expect("parse redact");
    match cli.command {
        Some(Commands::Redact(args)) => {
            assert_eq!(args.format, redact_cmd::RedactFormat::Human)
        }
        other => panic!("expected redact command, got {other:?}"),
    }
}

#[test]
fn agent_flags_are_global_and_parse_after_the_subcommand() {
    // F-6: documented as global, so they must work after `chat` as well as before it.
    let cli = Cli::try_parse_from([
        "akmon",
        "chat",
        "--web-fetch",
        "--yes-web",
        "--shell-allow",
        "cargo *",
        "--mcp-server",
        "http://127.0.0.1:9/mcp",
        "--audit-log",
        "a.jsonl",
        "--evidence-path",
        "e.json",
    ])
    .expect("global agent flags after the subcommand");
    assert!(cli.web_fetch && cli.yes_web);
    assert_eq!(cli.shell_allow, vec!["cargo *".to_owned()]);
    assert_eq!(cli.mcp_server, vec!["http://127.0.0.1:9/mcp".to_owned()]);
    assert_eq!(cli.audit_log, Some(PathBuf::from("a.jsonl")));
    assert_eq!(cli.evidence_path, Some(PathBuf::from("e.json")));
}

#[test]
fn cli_definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn evidence_commands_accept_but_do_not_show_agent_flags() {
    cli_command().debug_assert();
    let parsed = |args: &[&str]| {
        let matches = cli_command()
            .try_get_matches_from(args)
            .expect("evidence command with agent flags");
        Cli::from_arg_matches(&matches).expect("cli")
    };
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let cli = parsed(&["akmon", "verify", sid, "--model", "m", "--plan"]);
    assert_eq!(cli.model, "m");
    assert!(cli.plan);
    let cli = parsed(&["akmon", "--model", "m", "bundle", "export", sid, "-y"]);
    assert_eq!(cli.model, "m");
    assert!(cli.yes);
    assert!(
        cli_command()
            .try_get_matches_from(["akmon", "verify", sid, "--continue", "--session", "x"])
            .is_err(),
        "flag conflicts still apply"
    );
}
