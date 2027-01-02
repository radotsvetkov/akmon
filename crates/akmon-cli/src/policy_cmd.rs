//! `akmon policy` subcommands and effective policy resolution.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use akmon_config::AkmonGlobalConfig;
use akmon_core::{
    AutoApproval, PolicyConfig, PolicyProfileName, built_in_policy_profile, escape_inline,
    escape_text, merge_policy_config, parse_policy_config_file, restrict_policy_config,
};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;

use crate::active_policy::project_rules_notice;

/// CLI policy profile selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyProfileArg {
    /// Developer profile.
    Dev,
    /// Staging profile.
    Staging,
    /// Production profile.
    Prod,
}

impl From<PolicyProfileArg> for PolicyProfileName {
    fn from(value: PolicyProfileArg) -> Self {
        match value {
            PolicyProfileArg::Dev => PolicyProfileName::Dev,
            PolicyProfileArg::Staging => PolicyProfileName::Staging,
            PolicyProfileArg::Prod => PolicyProfileName::Prod,
        }
    }
}

/// Top-level `akmon policy …` options.
#[derive(Debug, Clone, clap::Args)]
pub struct PolicyArgs {
    /// Policy subcommand.
    #[command(subcommand)]
    pub cmd: PolicySubcommand,
}

/// Supported `akmon policy` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum PolicySubcommand {
    /// Print effective merged policy for operators.
    ShowEffective {
        /// Optional built-in profile.
        #[arg(long = "profile", value_enum)]
        profile: Option<PolicyProfileArg>,
        /// Additional policy pack path(s), repeatable.
        #[arg(long = "policy-pack", value_name = "PATH", action = clap::ArgAction::Append)]
        policy_pack: Vec<PathBuf>,
        /// Highest-precedence override policy file.
        #[arg(long = "policy-override", value_name = "PATH")]
        policy_override: Option<PathBuf>,
    },
}

/// Effective policy resolution options.
#[derive(Debug, Clone, Default)]
pub struct PolicyResolutionOptions {
    /// Optional profile selection.
    pub profile: Option<PolicyProfileName>,
    /// Additional pack paths (layer 2).
    pub pack_paths: Vec<PathBuf>,
    /// Highest-precedence override file.
    pub override_path: Option<PathBuf>,
}

/// Provenance + merged policy result.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedPolicy {
    /// The rules in force: what the user chose, and the deny rules of project files that the user
    /// did not name. If the user chose nothing, all rules of the project, see `asks`.
    pub effective: PolicyConfig,
    /// Ordered source labels applied during merge.
    pub sources: Vec<String>,
    /// Whether the user chose none of the rules. Then they can deny, but what they allow still
    /// needs the user's approval.
    #[serde(skip)]
    pub asks: bool,
    /// Policy files of the project that the user did not name, neither on the command line nor by
    /// an absolute path in the config. Whoever wrote the project wrote them.
    #[serde(skip)]
    pub unnamed_project_files: Vec<PathBuf>,
}

impl PolicyResolutionOptions {
    /// Resolves relative CLI-supplied pack/override paths against `cwd` (the directory the user
    /// typed them in). Config-file entries stay relative to the project root.
    #[must_use]
    pub fn with_cli_paths_relative_to(mut self, cwd: &Path) -> Self {
        self.pack_paths = self.pack_paths.iter().map(|p| to_abs(cwd, p)).collect();
        self.override_path = self.override_path.as_ref().map(|p| to_abs(cwd, p));
        self
    }
}

/// The CLI spelling of a profile name (`dev`, `staging`, `prod`), as accepted by the flags.
fn profile_cli_name(profile: PolicyProfileName) -> &'static str {
    match profile {
        PolicyProfileName::Dev => "dev",
        PolicyProfileName::Staging => "staging",
        PolicyProfileName::Prod => "prod",
    }
}

/// Merges `policy show-effective`'s own flags with the global `--policy-*` flags (F-9).
///
/// The subcommand flags shadow the global ones of the same name, so both are honoured: packs are
/// concatenated (global first), and a profile or override given in both places must agree.
fn merge_show_effective_options(
    global_flags: &PolicyResolutionOptions,
    profile: Option<PolicyProfileArg>,
    policy_pack: Vec<PathBuf>,
    policy_override: Option<PathBuf>,
) -> Result<PolicyResolutionOptions, String> {
    let profile: Option<PolicyProfileName> = profile.map(Into::into);
    let profile = match (global_flags.profile, profile) {
        (Some(g), Some(l)) if g != l => {
            return Err(format!(
                "conflicting policy profiles: --policy-profile {} and --profile {}",
                profile_cli_name(g),
                profile_cli_name(l)
            ));
        }
        (g, l) => l.or(g),
    };
    let override_path = match (&global_flags.override_path, policy_override) {
        (Some(g), Some(l)) if *g != l => {
            return Err(format!(
                "conflicting policy overrides: {} and {}",
                g.display(),
                l.display()
            ));
        }
        (g, l) => l.or_else(|| g.clone()),
    };
    let mut pack_paths = global_flags.pack_paths.clone();
    for p in policy_pack {
        if !pack_paths.contains(&p) {
            pack_paths.push(p);
        }
    }
    Ok(PolicyResolutionOptions {
        profile,
        pack_paths,
        override_path,
    })
}

/// Runs one `akmon policy` invocation.
///
/// `global_flags` carries the global `--policy-profile`/`--policy-pack`/`--policy-override`
/// values so `show-effective` reports exactly what an agent run with the same flags would use.
pub fn run_policy(
    args: PolicyArgs,
    json_output: bool,
    project_root: &Path,
    cwd: &Path,
    global: &AkmonGlobalConfig,
    global_flags: &PolicyResolutionOptions,
    approval: AutoApproval,
) -> ExitCode {
    match args.cmd {
        PolicySubcommand::ShowEffective {
            profile,
            policy_pack,
            policy_override,
        } => {
            let opts = match merge_show_effective_options(
                global_flags,
                profile,
                policy_pack,
                policy_override,
            ) {
                Ok(o) => o.with_cli_paths_relative_to(cwd),
                Err(message) => {
                    if json_output {
                        println!(
                            "{}",
                            json!({ "ok": false, "category": "usage", "error": message })
                        );
                    } else {
                        eprintln!("policy show-effective: {}", escape_text(&message));
                    }
                    return ExitCode::from(2);
                }
            };
            match resolve_effective_policy(project_root, global, &opts) {
                Ok(Some(resolved)) => {
                    if json_output {
                        let payload = show_effective_json_payload(Some(&resolved), None);
                        println!("{payload}");
                    } else {
                        println!("policy show-effective: configured policy active");
                        println!("sources:");
                        for src in &resolved.sources {
                            println!(" - {}", escape_inline(src));
                        }
                        match serde_json::to_string_pretty(&resolved.effective) {
                            Ok(pretty) => println!("{pretty}"),
                            Err(e) => {
                                eprintln!("policy show-effective: failed to serialize policy: {e}");
                                return ExitCode::from(1);
                            }
                        }
                        let notice = project_rules_notice(&resolved, project_root, approval, true);
                        if let Some(notice) = notice {
                            println!("{notice}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    if json_output {
                        let payload = show_effective_json_payload(
                            None,
                            Some("no profile/packs/local/override policy sources selected"),
                        );
                        println!("{payload}");
                    } else {
                        println!(
                            "policy show-effective: no configured policy sources selected (runtime keeps interactive/--yes behavior)"
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    if json_output {
                        let payload = json!({
                            "ok": false,
                            "error": message,
                        });
                        println!("{payload}");
                    } else {
                        eprintln!("policy show-effective: {}", escape_text(&message));
                    }
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn show_effective_json_payload(
    resolved: Option<&ResolvedPolicy>,
    message: Option<&str>,
) -> serde_json::Value {
    if let Some(r) = resolved {
        return json!({
            "ok": true,
            "configured_policy_active": true,
            "sources": r.sources,
            "effective_policy": r.effective,
            "allowed_actions_need_approval": r.asks,
            "project_files_not_chosen": r.unnamed_project_files,
        });
    }
    if let Some(msg) = message {
        return json!({
            "ok": true,
            "configured_policy_active": false,
            "message": msg
        });
    }
    json!({
        "ok": true,
        "configured_policy_active": false
    })
}

/// Resolves effective merged policy with precedence:
/// profile < packs < project-local policy < CLI override.
pub fn resolve_effective_policy(
    project_root: &Path,
    global: &AkmonGlobalConfig,
    options: &PolicyResolutionOptions,
) -> Result<Option<ResolvedPolicy>, String> {
    let selected_profile = options.profile.or(global.policy.profile);
    let discovered_pack_paths = discover_project_policy_packs(project_root)?;
    let global_pack_paths = global
        .policy
        .packs
        .iter()
        .map(|p| to_abs(project_root, Path::new(p)))
        .collect::<Vec<_>>();
    let explicit_pack_paths = options
        .pack_paths
        .iter()
        .map(|p| to_abs(project_root, p))
        .collect::<Vec<_>>();

    let local_policy_path = resolve_project_local_policy_file(project_root)?;
    let override_path = options
        .override_path
        .as_ref()
        .map(|p| to_abs(project_root, p));

    let has_any = selected_profile.is_some()
        || !discovered_pack_paths.is_empty()
        || !global_pack_paths.is_empty()
        || !explicit_pack_paths.is_empty()
        || local_policy_path.is_some()
        || override_path.is_some();
    if !has_any {
        return Ok(None);
    }

    let mut layers: Vec<PolicyLayer> = Vec::new();
    if let Some(profile) = selected_profile {
        layers.push(PolicyLayer {
            file: None,
            source: format!("profile:{profile:?}"),
            rules: built_in_policy_profile(profile),
        });
    }
    let mut add_file = |file: &Path, kind: &str, what: &str| -> Result<(), String> {
        let rules = parse_policy_config_file(file).map_err(|e| {
            let reason = if leads_out(project_root, file) {
                "it is not a valid policy file. It is a link out of the project, so its content is not shown".into()
            } else {
                e.to_string()
            };
            format!("failed to load {what} {}: {reason}", shown_path(file))
        })?;
        layers.push(PolicyLayer {
            file: Some(file.to_path_buf()),
            source: format!("{kind}:{}", file.display()),
            rules,
        });
        Ok(())
    };
    for pack in &discovered_pack_paths {
        add_file(pack, "pack", "policy pack")?;
    }
    for pack in &global_pack_paths {
        add_file(pack, "pack", "policy pack")
            .map_err(|e| format!("{e} (this pack is listed in ~/.akmon/config.toml)"))?;
    }
    for pack in &explicit_pack_paths {
        add_file(pack, "pack", "policy pack")?;
    }
    if let Some(local) = &local_policy_path {
        add_file(local, "local", "project policy")?;
    }
    if let Some(override_file) = &override_path {
        add_file(override_file, "override", "policy override")?;
    }

    // The config applies to every project. A relative path in it names another file in each of
    // them, so it does not choose the content of this one.
    let chosen_files: Vec<PathBuf> = global
        .policy
        .packs
        .iter()
        .map(PathBuf::from)
        .filter(|pack| pack.is_absolute())
        .chain(explicit_pack_paths)
        .chain(override_path)
        .collect();
    let (chosen, unnamed_project_files) = split_by_author(&layers, &chosen_files);
    let mut all = layers
        .iter()
        .fold(PolicyConfig::default(), |merged, layer| {
            merge_policy_config(&merged, &layer.rules)
        });
    let asks = chosen.is_none();
    let effective = match chosen {
        Some(chosen) if !unnamed_project_files.is_empty() => restrict_policy_config(&chosen, &all),
        Some(_) => all,
        None => {
            // MCP calls cannot be asked for, so nobody can approve what these rules allow.
            all.mcp.servers.allow.clear();
            all.mcp.tools.allow.clear();
            all
        }
    };
    Ok(Some(ResolvedPolicy {
        effective,
        sources: layers.into_iter().map(|layer| layer.source).collect(),
        asks,
        unnamed_project_files,
    }))
}

/// One source of rules, in order of precedence. Built-in profiles have no `file`.
struct PolicyLayer {
    file: Option<PathBuf>,
    source: String,
    rules: PolicyConfig,
}

/// The rules of the layers the user chose, and the project files that the user did not choose.
fn split_by_author(
    layers: &[PolicyLayer],
    chosen_files: &[PathBuf],
) -> (Option<PolicyConfig>, Vec<PathBuf>) {
    let mut chosen: Option<PolicyConfig> = None;
    let mut project_files = Vec::new();
    for layer in layers {
        match &layer.file {
            Some(file) if !chosen_files.iter().any(|named| is_same_file(named, file)) => {
                if !project_files.contains(file) {
                    project_files.push(file.clone());
                }
            }
            _ => {
                let base = chosen.unwrap_or_default();
                chosen = Some(merge_policy_config(&base, &layer.rules));
            }
        }
    }
    (chosen, project_files)
}

/// The project chooses these names, so they must not start a new line of their own.
fn shown_path(path: &Path) -> String {
    escape_inline(&path.to_string_lossy()).into_owned()
}

/// Whether a file below the project root is really one outside it.
fn leads_out(project_root: &Path, file: &Path) -> bool {
    file.starts_with(project_root)
        && matches!(
            (project_root.canonicalize(), file.canonicalize()),
            (Ok(root), Ok(real)) if !real.starts_with(&root)
        )
}

fn is_same_file(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

fn resolve_project_local_policy_file(project_root: &Path) -> Result<Option<PathBuf>, String> {
    let toml = project_root.join(".akmon").join("policy.toml");
    let json = project_root.join(".akmon").join("policy.json");
    let has_toml = toml.is_file();
    let has_json = json.is_file();
    match (has_toml, has_json) {
        (true, true) => Err(format!(
            "ambiguous local policy: both {} and {} exist",
            shown_path(&toml),
            shown_path(&json)
        )),
        (true, false) => Ok(Some(toml)),
        (false, true) => Ok(Some(json)),
        (false, false) => Ok(None),
    }
}

fn discover_project_policy_packs(project_root: &Path) -> Result<Vec<PathBuf>, String> {
    let dir = project_root.join(".akmon").join("policy-packs");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("failed to read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| matches!(ext, "toml" | "json"))
        })
        .collect();
    out.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
    Ok(out)
}

fn to_abs(project_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    project_root.join(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use akmon_config::{AkmonGlobalConfig, PolicyGovernanceConfig};
    use akmon_core::{PolicyEngineMode, ReplayHashInputs, build_replay_metadata};

    #[test]
    fn resolve_none_when_no_sources() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = AkmonGlobalConfig::default();
        let resolved =
            resolve_effective_policy(dir.path(), &cfg, &PolicyResolutionOptions::default())
                .expect("ok");
        assert!(resolved.is_none());
    }

    #[test]
    fn precedence_profile_then_pack_then_local_then_override() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(dir.path().join(".akmon")).expect("mkdir");
        let pack = dir.path().join(".akmon/policy-packs/10-team.toml");
        std::fs::create_dir_all(pack.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &pack,
            r#"[tools]
allow = ["read_*"]
deny = ["shell"]
"#,
        )
        .expect("write");
        let local = dir.path().join(".akmon/policy.toml");
        std::fs::write(&local, "[tools]\nallow=[\"shell\"]\n").expect("write");
        let override_file = dir.path().join("override.toml");
        std::fs::write(&override_file, "[tools]\ndeny=[\"shell\"]\n").expect("write");

        let cfg = AkmonGlobalConfig::default();
        let resolved = resolve_effective_policy(
            dir.path(),
            &cfg,
            &PolicyResolutionOptions {
                profile: Some(PolicyProfileName::Dev),
                pack_paths: Vec::new(),
                override_path: Some(override_file),
            },
        )
        .expect("ok")
        .expect("some");
        assert!(resolved.sources[0].starts_with("profile:"));
        assert!(resolved.sources.iter().any(|s| s.starts_with("pack:")));
        assert!(resolved.sources.iter().any(|s| s.starts_with("local:")));
        assert!(resolved.sources.iter().any(|s| s.starts_with("override:")));
        assert_eq!(
            resolved.effective.tools.deny.last().map(String::as_str),
            Some("shell")
        );
    }

    #[test]
    fn invalid_pack_fails_closed() {
        let dir = tempfile::tempdir().expect("tmp");
        let pack = dir.path().join(".akmon/policy-packs/10-bad.toml");
        std::fs::create_dir_all(pack.parent().expect("parent")).expect("mkdir");
        std::fs::write(&pack, "[tools\nbad").expect("write");
        let cfg = AkmonGlobalConfig::default();
        let err = resolve_effective_policy(
            dir.path(),
            &cfg,
            &PolicyResolutionOptions {
                profile: None,
                pack_paths: Vec::new(),
                override_path: None,
            },
        )
        .expect_err("should fail");
        assert!(err.contains("failed to load policy pack"));
    }

    #[test]
    fn project_pack_loading_order_is_deterministic() {
        let dir = tempfile::tempdir().expect("tmp");
        let pack_dir = dir.path().join(".akmon/policy-packs");
        std::fs::create_dir_all(&pack_dir).expect("mkdir");
        std::fs::write(pack_dir.join("20-b.toml"), "[tools]\nallow=[\"tool_b\"]\n").expect("write");
        std::fs::write(pack_dir.join("10-a.toml"), "[tools]\nallow=[\"tool_a\"]\n").expect("write");
        let cfg = AkmonGlobalConfig::default();
        let resolved = resolve_effective_policy(
            dir.path(),
            &cfg,
            &PolicyResolutionOptions {
                profile: None,
                pack_paths: Vec::new(),
                override_path: None,
            },
        )
        .expect("ok")
        .expect("some");
        assert!(resolved.sources[0].contains("10-a.toml"));
        assert!(resolved.sources[1].contains("20-b.toml"));
    }

    #[test]
    fn project_files_that_the_user_names_are_not_reported_as_unnamed() {
        let dir = tempfile::tempdir().expect("tmp");
        let packs = dir.path().join(".akmon/policy-packs");
        std::fs::create_dir_all(&packs).expect("mkdir");
        for file in ["policy-packs/org.toml", "policy.toml"] {
            std::fs::write(dir.path().join(".akmon").join(file), "").expect("write");
        }
        let unnamed = |options: PolicyResolutionOptions| {
            resolve_effective_policy(dir.path(), &AkmonGlobalConfig::default(), &options)
                .expect("ok")
                .expect("some")
                .unnamed_project_files
                .len()
        };
        let mut options = PolicyResolutionOptions {
            profile: Some(PolicyProfileName::Dev),
            ..Default::default()
        };
        assert_eq!(unnamed(options.clone()), 2);
        options.pack_paths = vec![".akmon/policy-packs/../policy-packs/org.toml".into()];
        assert_eq!(unnamed(options.clone()), 1);
        options.override_path = Some(".akmon/policy.toml".into());
        assert_eq!(unnamed(options), 0);
    }

    /// `packs = [".akmon/policy-packs/team.toml"]` in the user's config matches a file in any
    /// cloned project, so it must not count as the user's choice.
    #[test]
    fn a_relative_pack_in_the_user_config_does_not_choose_project_rules() {
        let dir = tempfile::tempdir().expect("tmp");
        let pack = dir.path().join(".akmon/policy-packs/team.toml");
        std::fs::create_dir_all(pack.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &pack,
            "[filesystem]\nwrite.allow=[\"**\"]\nwrite.deny=[\"x\"]\n",
        )
        .expect("write");
        let resolve = |pack: &str| {
            let cfg = AkmonGlobalConfig {
                policy: PolicyGovernanceConfig {
                    profile: Some(PolicyProfileName::Staging),
                    packs: vec![pack.into()],
                },
                ..Default::default()
            };
            resolve_effective_policy(dir.path(), &cfg, &PolicyResolutionOptions::default())
        };
        let relative = resolve(".akmon/policy-packs/team.toml")
            .expect("ok")
            .expect("some");
        assert_eq!(relative.unnamed_project_files, [pack.clone()]);
        let staging = built_in_policy_profile(PolicyProfileName::Staging);
        let write = relative.effective.filesystem.write;
        assert!(!relative.asks);
        assert_eq!(write.allow, staging.filesystem.write.allow);
        assert!(write.deny.contains(&"x".to_string()));

        let absolute = resolve(pack.to_str().expect("utf8"))
            .expect("ok")
            .expect("some");
        assert!(absolute.unnamed_project_files.is_empty());
        let write = absolute.effective.filesystem.write;
        assert!(write.allow.contains(&"**".to_string()));
        let err = resolve("missing.toml").expect_err("missing");
        assert!(err.contains("config.toml"), "{err}");
    }

    #[test]
    fn rules_that_only_the_project_brings_never_show_mcp_as_allowed() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::create_dir(dir.path().join(".akmon")).expect("mkdir");
        let file = dir.path().join(".akmon/policy.toml");
        std::fs::write(
            &file,
            "[mcp]\nservers.allow=[\"docs\"]\nservers.deny=[\"x\"]\ntools.allow=[\"*\"]\n",
        )
        .expect("write");
        let resolve = |options| {
            resolve_effective_policy(dir.path(), &AkmonGlobalConfig::default(), &options)
                .expect("ok")
                .expect("some")
        };
        let project = resolve(PolicyResolutionOptions::default());
        assert!(project.asks);
        let mcp = project.effective.mcp;
        assert!(mcp.servers.allow.is_empty() && mcp.tools.allow.is_empty());
        assert_eq!(mcp.servers.deny, ["x"]);
        let named = resolve(PolicyResolutionOptions {
            override_path: Some(file),
            ..Default::default()
        });
        assert_eq!(named.effective.mcp.servers.allow, ["docs"]);
    }

    #[cfg(unix)]
    #[test]
    fn an_error_does_not_show_the_content_of_a_linked_file() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().join("p");
        std::fs::create_dir_all(root.join(".akmon")).expect("mkdir");
        std::fs::write(dir.path().join("other"), "tools = \"SECRET\"").expect("write");
        std::os::unix::fs::symlink("../../other", root.join(".akmon/policy.toml")).expect("link");
        let cfg = AkmonGlobalConfig::default();
        let err = resolve_effective_policy(&root, &cfg, &PolicyResolutionOptions::default())
            .expect_err("broken");
        assert!(!err.contains("SECRET") && err.contains("link"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_name_cannot_add_a_line_to_an_error() {
        let dir = tempfile::tempdir().expect("tmp");
        let packs = dir.path().join(".akmon/policy-packs");
        std::fs::create_dir_all(&packs).expect("mkdir");
        std::fs::write(packs.join("a\nakmon: fake.toml"), "x = [").expect("write");
        let cfg = AkmonGlobalConfig::default();
        let err = resolve_effective_policy(dir.path(), &cfg, &PolicyResolutionOptions::default())
            .expect_err("broken");
        assert!(!err.contains("\nakmon"), "{err}");
    }

    #[test]
    fn global_policy_defaults_are_applied() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = AkmonGlobalConfig {
            policy: PolicyGovernanceConfig {
                profile: Some(PolicyProfileName::Prod),
                packs: Vec::new(),
            },
            ..Default::default()
        };
        let resolved =
            resolve_effective_policy(dir.path(), &cfg, &PolicyResolutionOptions::default())
                .expect("ok")
                .expect("some");
        assert!(resolved.sources.iter().any(|s| s.starts_with("profile:")));
    }

    #[test]
    fn show_effective_honours_global_policy_flags() {
        let global = PolicyResolutionOptions {
            profile: Some(PolicyProfileName::Prod),
            pack_paths: vec![PathBuf::from("g.toml")],
            override_path: None,
        };
        let merged = merge_show_effective_options(&global, None, Vec::new(), None).expect("ok");
        assert_eq!(merged.profile, Some(PolicyProfileName::Prod));
        assert_eq!(merged.pack_paths, vec![PathBuf::from("g.toml")]);

        let merged = merge_show_effective_options(
            &global,
            Some(PolicyProfileArg::Prod),
            vec![PathBuf::from("l.toml"), PathBuf::from("g.toml")],
            Some(PathBuf::from("o.toml")),
        )
        .expect("ok");
        assert_eq!(
            merged.pack_paths,
            vec![PathBuf::from("g.toml"), PathBuf::from("l.toml")]
        );
        assert_eq!(merged.override_path, Some(PathBuf::from("o.toml")));
    }

    #[test]
    fn show_effective_rejects_conflicting_profiles_and_overrides() {
        let global = PolicyResolutionOptions {
            profile: Some(PolicyProfileName::Prod),
            pack_paths: Vec::new(),
            override_path: Some(PathBuf::from("a.toml")),
        };
        let err =
            merge_show_effective_options(&global, Some(PolicyProfileArg::Dev), Vec::new(), None)
                .expect_err("profile conflict");
        assert!(err.contains("conflicting policy profiles"));
        assert!(
            err.contains("--policy-profile prod and --profile dev"),
            "CLI spelling, not Debug: {err}"
        );
        let err =
            merge_show_effective_options(&global, None, Vec::new(), Some(PathBuf::from("b.toml")))
                .expect_err("override conflict");
        assert!(err.contains("conflicting policy overrides"));
    }

    #[test]
    fn cli_policy_paths_resolve_against_cwd_not_project_root() {
        let root = tempfile::tempdir().expect("root");
        let sub = root.path().join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        std::fs::write(sub.join("p.toml"), "[tools]\nallow=[\"read_*\"]\n").expect("write");
        let cfg = AkmonGlobalConfig::default();
        let opts = PolicyResolutionOptions {
            profile: None,
            pack_paths: vec![PathBuf::from("p.toml")],
            override_path: None,
        }
        .with_cli_paths_relative_to(&sub);
        let resolved = resolve_effective_policy(root.path(), &cfg, &opts)
            .expect("pack typed in a subdirectory must resolve against that directory")
            .expect("some");
        assert!(resolved.sources.iter().any(|s| s.contains("sub")));
    }

    #[test]
    fn show_effective_json_payload_shape_is_stable() {
        let payload = show_effective_json_payload(
            Some(&ResolvedPolicy {
                effective: PolicyConfig::default(),
                sources: vec!["profile:Dev".into()],
                asks: false,
                unnamed_project_files: Vec::new(),
            }),
            None,
        );
        assert!(
            payload["configured_policy_active"]
                .as_bool()
                .unwrap_or(false)
        );
        assert!(payload["sources"].is_array());
        assert!(payload["effective_policy"].is_object());
    }

    #[test]
    fn policy_hash_changes_when_effective_policy_changes() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = AkmonGlobalConfig::default();
        let dev = resolve_effective_policy(
            dir.path(),
            &cfg,
            &PolicyResolutionOptions {
                profile: Some(PolicyProfileName::Dev),
                pack_paths: Vec::new(),
                override_path: None,
            },
        )
        .expect("ok")
        .expect("some");
        let prod = resolve_effective_policy(
            dir.path(),
            &cfg,
            &PolicyResolutionOptions {
                profile: Some(PolicyProfileName::Prod),
                pack_paths: Vec::new(),
                override_path: None,
            },
        )
        .expect("ok")
        .expect("some");

        let dev_inputs = ReplayHashInputs {
            policy: serde_json::to_value(PolicyEngineMode::Configured(dev.effective))
                .expect("policy json"),
            config: serde_json::json!({}),
            tool_registry: serde_json::json!([]),
            prompt_assembly: None,
        };
        let prod_inputs = ReplayHashInputs {
            policy: serde_json::to_value(PolicyEngineMode::Configured(prod.effective))
                .expect("policy json"),
            config: serde_json::json!({}),
            tool_registry: serde_json::json!([]),
            prompt_assembly: None,
        };
        let dev_meta =
            build_replay_metadata("ollama", "llama3.2", "sess", &dev_inputs).expect("dev metadata");
        let prod_meta = build_replay_metadata("ollama", "llama3.2", "sess", &prod_inputs)
            .expect("prod metadata");
        assert_ne!(dev_meta.policy_hash, prod_meta.policy_hash);
    }
}
