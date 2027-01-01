//! Parsing of `akmon bundle export` and `akmon bundle import`.

use super::*;

#[test]
fn t_bundle_export_subcommand_parses_session_id() {
    let cli = Cli::try_parse_from([
        "akmon",
        "bundle",
        "export",
        "550e8400-e29b-41d4-a716-446655440000",
    ])
    .expect("parse bundle export");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Export(args) => {
                assert_eq!(
                    args.session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert!(args.output.is_none());
                assert!(args.journal.is_none());
                assert_eq!(args.format, bundle_cmd::BundleExportFormat::Human);
            }
            _ => panic!("expected bundle export command"),
        },
        other => panic!("expected bundle export command, got {other:?}"),
    }
}

#[test]
fn t_bundle_export_subcommand_parses_optional_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "bundle",
        "export",
        "550e8400-e29b-41d4-a716-446655440000",
        "--output",
        "/tmp/session.akmon",
        "--journal",
        "/tmp/journal.redb",
        "--format",
        "json",
    ])
    .expect("parse bundle export flags");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Export(args) => {
                assert_eq!(
                    args.session_id.to_string(),
                    "550e8400-e29b-41d4-a716-446655440000"
                );
                assert_eq!(args.output, Some(PathBuf::from("/tmp/session.akmon")));
                assert_eq!(args.journal, Some(PathBuf::from("/tmp/journal.redb")));
                assert_eq!(args.format, bundle_cmd::BundleExportFormat::Json);
            }
            _ => panic!("expected bundle export command"),
        },
        other => panic!("expected bundle export command, got {other:?}"),
    }
}

#[test]
fn t_bundle_export_subcommand_rejects_invalid_uuid() {
    let err =
        Cli::try_parse_from(["akmon", "bundle", "export", "not-a-uuid"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value")
            || rendered.contains("invalid character")
            || rendered.contains("UUID"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_bundle_export_subcommand_rejects_missing_uuid() {
    let err = Cli::try_parse_from(["akmon", "bundle", "export"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("<SESSION_ID>")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_bundle_subcommand_without_subcommand_rejected() {
    let err = Cli::try_parse_from(["akmon", "bundle"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("subcommand")
            || rendered.contains("required")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_bundle_export_format_invalid_value_rejected() {
    let err = Cli::try_parse_from([
        "akmon",
        "bundle",
        "export",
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
fn t_bundle_subcommand_lists_export_and_import() {
    let mut cmd = Cli::command();
    let bundle_cmd = cmd
        .find_subcommand_mut("bundle")
        .expect("bundle subcommand");
    let names: std::collections::HashSet<String> = bundle_cmd
        .get_subcommands()
        .map(|s| s.get_name().to_owned())
        .collect();
    assert!(names.contains("export"));
    assert!(names.contains("import"));
}

#[test]
fn t_bundle_import_subcommand_parses_bundle_path() {
    let cli = Cli::try_parse_from(["akmon", "bundle", "import", "test.akmon"]).expect("parse");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Import(args) => {
                assert_eq!(args.bundle, PathBuf::from("test.akmon"));
                assert!(args.journal.is_none());
                assert_eq!(args.format, bundle_cmd::BundleImportFormat::Human);
                assert!(!args.verify_only);
                assert!(!args.allow_extra_files);
                assert!(args.rename_to.is_none());
            }
            _ => panic!("expected bundle import command"),
        },
        other => panic!("expected bundle import command, got {other:?}"),
    }
}

#[test]
fn t_bundle_import_subcommand_parses_optional_flags() {
    let cli = Cli::try_parse_from([
        "akmon",
        "bundle",
        "import",
        "audit.akmon",
        "--journal",
        "/data/journal",
        "--format",
        "json",
        "--verify-only",
        "--allow-extra-files",
        "--rename-to",
        "7c9e6679-7425-40de-944b-e07fc1f90ae7",
    ])
    .expect("parse import flags");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Import(args) => {
                assert_eq!(args.bundle, PathBuf::from("audit.akmon"));
                assert_eq!(args.journal, Some(PathBuf::from("/data/journal")));
                assert_eq!(args.format, bundle_cmd::BundleImportFormat::Json);
                assert!(args.verify_only);
                assert!(args.allow_extra_files);
                assert_eq!(
                    args.rename_to,
                    Some(uuid::Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").unwrap())
                );
            }
            _ => panic!("expected bundle import command"),
        },
        other => panic!("expected bundle import command, got {other:?}"),
    }
}

#[test]
fn t_bundle_import_subcommand_rejects_missing_bundle_path() {
    let err = Cli::try_parse_from(["akmon", "bundle", "import"]).expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("required arguments were not provided")
            || rendered.contains("<BUNDLE>")
            || rendered.contains("Usage:"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_bundle_import_subcommand_rejects_invalid_rename_uuid() {
    let err = Cli::try_parse_from([
        "akmon",
        "bundle",
        "import",
        "x.akmon",
        "--rename-to",
        "invalid_value",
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
fn t_bundle_import_format_invalid_value_rejected() {
    let err = Cli::try_parse_from(["akmon", "bundle", "import", "x.akmon", "--format", "yaml"])
        .expect_err("must fail");
    let rendered = err.to_string();
    assert!(
        rendered.contains("invalid value") || rendered.contains("possible values"),
        "unexpected clap error: {rendered}"
    );
}

#[test]
fn t_bundle_import_verify_only_flag_default_false() {
    let cli = Cli::try_parse_from(["akmon", "bundle", "import", "b.akmon"]).expect("parse");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Import(args) => assert!(!args.verify_only),
            _ => panic!("expected import"),
        },
        _ => panic!("expected bundle import"),
    }
}

#[test]
fn t_bundle_import_allow_extra_files_flag_default_false() {
    let cli = Cli::try_parse_from(["akmon", "bundle", "import", "b.akmon"]).expect("parse");
    match cli.command {
        Some(Commands::Bundle(bundle)) => match bundle.command {
            bundle_cmd::BundleCommands::Import(args) => assert!(!args.allow_extra_files),
            _ => panic!("expected import"),
        },
        _ => panic!("expected bundle import"),
    }
}
