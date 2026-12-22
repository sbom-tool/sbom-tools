//! End-to-end tests for the global `--config` / `--no-config` flags and the
//! `config check` action. Exercises the real binary via `CARGO_BIN_EXE` so the
//! full clap -> EffectiveConfig -> per-command seeding path is covered.

use super::sandbox::{LODASH, LOG4J, Sandbox};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

fn sbom_tools_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbom-tools"))
}

fn base_command() -> Command {
    let mut cmd = Command::new(sbom_tools_bin());
    cmd.arg("--no-color");
    cmd.env("RUST_LOG", "error");
    cmd.env("RUST_LOG_STYLE", "never");
    cmd
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be utf-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be utf-8")
}

/// Write a config file inside a fresh temp dir and return its path.
fn write_config(contents: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join(".sbom-tools.yaml");
    std::fs::write(&path, contents).expect("write config");
    (dir, path)
}

#[test]
fn config_file_output_format_takes_effect_on_diff() {
    // The non-TTY auto default is `summary`, so a config value of `Json` is
    // observable: it can only come from the config file.
    let (_dir, cfg) = write_config("output:\n  format: Json\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "diff"])
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .output()
        .expect("diff should run");

    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.trim_start().starts_with('{'),
        "config output.format=Json should produce JSON, got:\n{text}"
    );
}

#[test]
fn explicit_cli_flag_overrides_config_file_value() {
    // File says Json, but an explicit `-o summary` on the CLI must win.
    let (_dir, cfg) = write_config("output:\n  format: Json\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "diff"])
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "summary"])
        .output()
        .expect("diff should run");

    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("SBOM Diff Summary"),
        "explicit -o summary should override config Json, got:\n{text}"
    );
    assert!(
        !text.trim_start().starts_with('{'),
        "output should not be JSON when -o summary is passed"
    );
}

#[test]
fn config_file_fail_on_change_changes_exit_code() {
    // demo-old vs demo-new differ, so `fail_on_change: true` from the file must
    // flip the exit code from 0 to 1.
    let (_dir, cfg) = write_config("behavior:\n  fail_on_change: true\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "diff"])
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "summary"])
        .output()
        .expect("diff should run");

    assert_eq!(
        output.status.code(),
        Some(1),
        "config fail_on_change should yield exit 1; stderr:\n{}",
        stderr(&output)
    );
}

#[test]
fn no_config_ignores_discovered_file() {
    // A `.sbom-tools.yaml` sits in the cwd with fail_on_change: true. Running
    // with --no-config must skip discovery entirely, so the differing diff
    // still exits 0.
    let (dir, cfg) = write_config("behavior:\n  fail_on_change: true\n");

    let output = base_command()
        .arg("--no-config")
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "summary"])
        .current_dir(dir.path())
        .output()
        .expect("diff should run");
    let _ = &cfg;

    assert_eq!(
        output.status.code(),
        Some(0),
        "--no-config should ignore the .sbom-tools.yaml in cwd; stderr:\n{}",
        stderr(&output)
    );
}

#[test]
fn discovered_config_in_cwd_applies_without_explicit_flag() {
    // Sanity check the discovery path (no --config): a fail_on_change file in
    // the cwd must flip the exit code to 1.
    let (dir, cfg) = write_config("behavior:\n  fail_on_change: true\n");

    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "summary"])
        .current_dir(dir.path())
        .output()
        .expect("diff should run");
    let _ = &cfg;

    assert_eq!(
        output.status.code(),
        Some(1),
        "discovered config fail_on_change should yield exit 1; stderr:\n{}",
        stderr(&output)
    );
}

#[test]
fn config_check_prints_and_validates_effective_config() {
    let (_dir, cfg) = write_config("matching:\n  fuzzy_preset: strict\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "config", "check"])
        .output()
        .expect("config check should run");

    assert!(output.status.success(), "{}", stderr(&output));
    // The validated source is reported on stderr, the merged YAML on stdout.
    assert!(
        stderr(&output).contains("Valid."),
        "config check should report validity; stderr:\n{}",
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(
        text.contains("fuzzy_preset: strict"),
        "config check should print the merged config; got:\n{text}"
    );
}

#[test]
fn config_check_rejects_invalid_config() {
    // threshold out of range -> validation failure -> non-zero exit.
    let (_dir, cfg) = write_config("matching:\n  threshold: 5.0\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "config", "check"])
        .output()
        .expect("config check should run");

    assert!(
        !output.status.success(),
        "invalid config should fail config check"
    );
    assert!(
        stderr(&output).contains("matching.threshold"),
        "error should name the offending field; stderr:\n{}",
        stderr(&output)
    );
}

/// The config file and the commands take the same severity thresholds. The
/// file's check accepted `info`, which no command takes: the run then
/// stopped with a message about `--severity`, a flag nobody had passed.
#[test]
fn a_severity_no_command_takes_is_refused_as_a_config_error() {
    for (value, accepted) in [
        ("critical", true),
        ("High", true),
        ("medium", true),
        ("low", true),
        ("info", false),
        ("none", false),
        ("unknown", false),
    ] {
        let (_dir, config) = write_config(&format!("filtering:\n  min_severity: {value}\n"));
        for command in ["diff", "view"] {
            let mut run = base_command();
            run.arg("--config").arg(&config).arg(command);
            if command == "diff" {
                run.arg(fixture_path("demo-old.cdx.json"));
            }
            let output = run
                .arg(fixture_path("demo-new.cdx.json"))
                .args(["-o", "summary"])
                .output()
                .expect("the command runs");
            let err = stderr(&output);
            if accepted {
                assert!(
                    matches!(output.status.code(), Some(0 | 1)),
                    "{command} with min_severity {value}: {err}"
                );
            } else {
                assert_eq!(output.status.code(), Some(3), "{command} {value}: {err}");
                assert!(
                    err.contains("invalid config file")
                        && err.contains("filtering.min_severity")
                        && err.contains("critical, high, medium, low")
                        && !err.contains("low, info")
                        && !err.contains("--severity"),
                    "{command} with min_severity {value} must name the key and the values it takes: {err}"
                );
            }
        }
    }

    // What `config init` writes offers the same values.
    let project = tempfile::tempdir().expect("project");
    let init = base_command()
        .current_dir(project.path())
        .args(["config", "init"])
        .output()
        .expect("config init runs");
    assert!(init.status.success(), "{}", stderr(&init));
    let scaffold = std::fs::read_to_string(project.path().join(".sbom-tools.yaml"))
        .expect("the file config init wrote");
    let line = scaffold
        .lines()
        .find(|line| line.contains("Minimum severity filter"))
        .unwrap_or_else(|| panic!("the scaffold describes min_severity: {scaffold}"));
    assert!(
        line.ends_with("critical, high, medium, low"),
        "the scaffold offers a value that does not load: {line}"
    );
}

#[test]
fn explicit_missing_config_path_is_an_error() {
    let output = base_command()
        .args([
            "--config",
            "/nonexistent/sbom-tools.yaml",
            "config",
            "check",
        ])
        .output()
        .expect("command should run");

    assert!(
        !output.status.success(),
        "a missing explicit --config path should be a hard error"
    );
    assert!(
        stderr(&output).contains("not found"),
        "stderr should explain the missing file; got:\n{}",
        stderr(&output)
    );
}

// ---------------------------------------------------------------------------
// `compliance:` config section (validate / quality defaults)
// ---------------------------------------------------------------------------

#[test]
fn config_compliance_standards_takes_effect_on_validate() {
    // Default standard is ntia; a config value of [cra] is observable in the
    // summary JSON's "standard" field.
    let (_dir, cfg) = write_config("compliance:\n  standards: [cra]\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("demo-new.cdx.json"))
        .arg("--summary")
        .output()
        .expect("validate should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    assert!(
        json["standard"]
            .as_str()
            .unwrap_or_default()
            .contains("CRA"),
        "config compliance.standards=[cra] should select CRA, got: {json}"
    );
}

#[test]
fn explicit_standard_flag_overrides_config_compliance_standards() {
    let (_dir, cfg) = write_config("compliance:\n  standards: [cra]\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .output()
        .expect("validate should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    assert_eq!(
        json["standard"], "NTIA Minimum Elements",
        "explicit --standard ntia must override the config file: {json}"
    );
}

#[test]
fn config_compliance_profile_takes_effect_on_quality() {
    // Config profile accepts the same aliases as the CLI flag.
    let (_dir, cfg) = write_config("compliance:\n  profile: cyber-resilience\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "quality"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json"])
        .output()
        .expect("quality should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("quality output should be JSON");
    assert_eq!(
        json["profile"], "cra",
        "config compliance.profile=cyber-resilience should select the cra profile: {json}"
    );
}

#[test]
fn explicit_profile_flag_overrides_config_compliance_profile() {
    let (_dir, cfg) = write_config("compliance:\n  profile: cra\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "quality"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "security", "-o", "json"])
        .output()
        .expect("quality should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("quality output should be JSON");
    assert_eq!(
        json["profile"], "security",
        "explicit --profile security must override the config file: {json}"
    );
}

#[test]
fn config_compliance_min_score_gates_quality_exit_code() {
    // No CLI --min-score; the config's min_score: 100 must flip the exit code.
    let (_dir, cfg) = write_config("compliance:\n  min_score: 100\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "quality"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json"])
        .output()
        .expect("quality should run");

    assert_eq!(
        output.status.code(),
        Some(1),
        "config compliance.min_score=100 must gate the exit code; stderr:\n{}",
        stderr(&output)
    );
}

#[test]
fn config_sarif_max_results_caps_validate_and_the_flag_overrides_it() {
    let (_dir, cfg) = write_config("output:\n  sarif_max_results: 2\n");
    let results = |extra: &[&str]| {
        let output = base_command()
            .args(["--config", cfg.to_str().unwrap(), "validate"])
            .arg(fixture_path("demo-new.cdx.json"))
            .args(["--standard", "ntia,cra", "-o", "sarif"])
            .args(extra)
            .output()
            .expect("validate should run");
        let json: serde_json::Value =
            serde_json::from_str(stdout(&output).trim()).expect("SARIF should be JSON");
        json["runs"][0]["results"].as_array().map_or(0, Vec::len)
    };
    assert_eq!(results(&[]), 2, "output.sarif_max_results: 2 caps the run");
    assert!(
        results(&["--sarif-max-results", "0"]) > 2,
        "an explicit --sarif-max-results 0 lifts the cap"
    );
}

#[test]
fn config_compliance_fail_on_warning_takes_effect_on_validate() {
    // ntia-warnings-only has warnings but no errors, so exit code 2 can only
    // come from the config's fail_on_warning.
    let (_dir, cfg) = write_config("compliance:\n  fail_on_warning: true\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("cyclonedx/ntia-warnings-only.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .output()
        .expect("validate should run");

    assert_eq!(
        output.status.code(),
        Some(2),
        "config compliance.fail_on_warning must flip the exit code; stderr:\n{}",
        stderr(&output)
    );
}

#[test]
fn invalid_compliance_section_fails_config_check_with_field_name() {
    let (_dir, cfg) =
        write_config("compliance:\n  standards: [not-a-standard]\n  profile: bogus\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "config", "check"])
        .output()
        .expect("config check should run");

    assert!(
        !output.status.success(),
        "invalid compliance section should fail config check"
    );
    let err = stderr(&output);
    assert!(
        err.contains("compliance.standards[0]") && err.contains("compliance.profile"),
        "error should name the offending fields; stderr:\n{err}"
    );
}

#[test]
fn config_compliance_cra_sidecar_is_explicit_and_hard_errors_when_broken() {
    // A sidecar configured in the file is treated like an explicit flag: a
    // broken path aborts the command instead of being silently ignored.
    let (_dir, cfg) = write_config("compliance:\n  cra_sidecar: /nonexistent/side.cra.json\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra", "--summary"])
        .output()
        .expect("validate should run");

    assert!(
        !output.status.success(),
        "a configured broken sidecar must abort validate"
    );
    assert!(
        stderr(&output).contains("Failed to load CRA sidecar"),
        "{}",
        stderr(&output)
    );
}

// ---------------------------------------------------------------------------
// Config `output.format` vs per-command supported sets (P2-review fixes)
// ---------------------------------------------------------------------------

#[test]
fn config_output_format_for_diff_does_not_break_bare_validate_and_quality() {
    // Regression: a global `output.format` aimed at diff/view (Tui) used to
    // hard-fail every bare validate/quality invocation. Config-sourced
    // formats a command doesn't support now degrade to the command default;
    // only explicit -o flags hard-error.
    let (_dir, cfg) = write_config("output:\n  format: Tui\n");

    let validate = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .output()
        .expect("validate should run");
    let err = stderr(&validate);
    assert!(
        !err.contains("not supported by"),
        "config format Tui must not break bare validate: {err}"
    );
    serde_json::from_str::<serde_json::Value>(stdout(&validate).trim())
        .expect("validate --summary should still emit JSON");

    let quality = base_command()
        .args(["--config", cfg.to_str().unwrap(), "quality"])
        .arg(fixture_path("demo-new.cdx.json"))
        .output()
        .expect("quality should run");
    assert_eq!(
        quality.status.code(),
        Some(0),
        "config format Tui must not break bare quality; stderr:\n{}",
        stderr(&quality)
    );
}

#[test]
fn explicit_unsupported_output_flag_still_hard_errors_despite_config() {
    // The config fallback only applies to config-sourced formats; a user who
    // explicitly types `-o tui` must still get the hard error.
    let (_dir, cfg) = write_config("output:\n  format: Tui\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "validate"])
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "-o", "tui"])
        .output()
        .expect("validate should run");

    assert!(
        !output.status.success(),
        "explicit -o tui must stay a hard error"
    );
    assert!(
        stderr(&output).contains("not supported by `sbom-tools validate`"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn config_output_format_accepts_lowercase_kebab_case_values() {
    // Hand-written lowercase values (matching the CLI spellings) must load;
    // only PascalCase used to deserialize.
    let (_dir, cfg) = write_config("output:\n  format: json\n");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "diff"])
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .output()
        .expect("diff should run");

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).trim_start().starts_with('{'),
        "config output.format=json should produce JSON, got:\n{}",
        stdout(&output)
    );
}

#[test]
fn config_init_generates_a_config_that_config_check_accepts() {
    // Round-trip regression: `config init` used to emit `format: auto`, which
    // the strict loader rejected — the tool's own scaffold bricked every
    // subsequent command in that directory.
    let dir = TempDir::new().expect("temp dir");

    let init = base_command()
        .args(["config", "init"])
        .current_dir(dir.path())
        .output()
        .expect("config init should run");
    assert!(init.status.success(), "{}", stderr(&init));
    assert!(dir.path().join(".sbom-tools.yaml").exists());

    let check = base_command()
        .args(["config", "check"])
        .current_dir(dir.path())
        .output()
        .expect("config check should run");
    assert!(
        check.status.success(),
        "the generated config must pass config check; stderr:\n{}",
        stderr(&check)
    );
    assert!(
        stderr(&check).contains("Valid."),
        "config check should report validity; stderr:\n{}",
        stderr(&check)
    );

    // And a consuming command must run under the generated config.
    let validate = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .current_dir(dir.path())
        .output()
        .expect("validate should run");
    assert!(
        !stderr(&validate).contains("Failed to parse config file"),
        "the generated config must load for consuming commands; stderr:\n{}",
        stderr(&validate)
    );
}

// ---------------------------------------------------------------------------
// cra-docs honors the `compliance:` config section like validate/quality/view
// ---------------------------------------------------------------------------

#[test]
fn cra_docs_honors_config_compliance_sidecar_and_product_class() {
    let dir = TempDir::new().expect("temp dir");
    let sidecar = dir.path().join("app.cra.json");
    std::fs::write(&sidecar, r#"{"manufacturerName": "ConfigCorp GmbH"}"#).expect("write sidecar");
    let cfg = dir.path().join(".sbom-tools.yaml");
    std::fs::write(
        &cfg,
        format!(
            "compliance:\n  cra_sidecar: {}\n  cra_product_class: critical\n",
            sidecar.display()
        ),
    )
    .expect("write config");
    let out_dir = dir.path().join("dossier");

    let output = base_command()
        .args(["--config", cfg.to_str().unwrap(), "cra-docs"])
        .arg(fixture_path("demo-new.cdx.json"))
        .arg("--output")
        .arg(&out_dir)
        .output()
        .expect("cra-docs should run");
    assert!(output.status.success(), "{}", stderr(&output));

    let doc = std::fs::read_to_string(out_dir.join("eu-declaration-of-conformity.md"))
        .expect("DoC generated");
    assert!(
        doc.contains("ConfigCorp GmbH"),
        "config-supplied sidecar must fill the dossier: {doc}"
    );
    assert!(
        doc.contains("Critical (Annex IV)"),
        "config-supplied product class must be applied: {doc}"
    );
}

// ---------------------------------------------------------------------------
// One configured format for every command
// ---------------------------------------------------------------------------

/// `output.format` holds for every command, and no value but `json` is a
/// format of all of them. `format: html`, set for `diff`, ended `query`,
/// `watch` and the multi-SBOM commands with exit 3; `oscal-json` and
/// `sbomqs-json` ended `diff` and `view` too, and so did `tui` in a pipe.
#[test]
fn a_configured_format_never_stops_a_command() {
    let sandbox = Sandbox::new();
    sandbox.sbom("a.cdx.json", &[LODASH], "");
    sandbox.sbom("b.cdx.json", &[LODASH, LOG4J], "");
    let commands: [&[&str]; 9] = [
        &["diff", "a.cdx.json", "b.cdx.json"],
        &["view", "b.cdx.json"],
        &["validate", "b.cdx.json"],
        &["quality", "b.cdx.json"],
        &["query", "lodash", "b.cdx.json"],
        &["diff-multi", "a.cdx.json", "b.cdx.json"],
        &["timeline", "a.cdx.json", "b.cdx.json"],
        &["matrix", "a.cdx.json", "b.cdx.json"],
        &["watch", "--dir", ".", "--dry-run"],
    ];
    for format in [
        "auto",
        "tui",
        "side-by-side",
        "json",
        "sarif",
        "oscal-json",
        "markdown",
        "html",
        "summary",
        "table",
        "csv",
        "ndjson",
        "sbomqs-json",
    ] {
        sandbox.write(".sbom-tools.yaml", format!("output:\n  format: {format}\n"));
        for args in commands {
            let run = sandbox.run(args);
            assert_ne!(run.code, Some(3), "{format}: {args:?}: {}", run.stderr);
            // `-v` says that the format is not used, and why.
            if format == "html" && args[0] == "query" {
                let verbose = sandbox.run(&[&["-v"], args].concat());
                assert!(
                    verbose
                        .stderr
                        .contains("'html' is not supported by `sbom-tools query`"),
                    "{}",
                    verbose.stderr
                );
            }
        }
    }
    // The commands that have the format use it.
    sandbox.write(".sbom-tools.yaml", "output:\n  format: html\n");
    for args in &commands[..2] {
        let run = sandbox.run(args);
        assert!(run.stdout.contains("<html"), "{args:?}: {}", run.stdout);
    }
    // One that was typed is refused as before.
    for args in &commands[4..] {
        let run = sandbox.run(&[*args, &["-o", "html"]].concat());
        assert_eq!(run.code, Some(3), "{args:?} -o html: {}", run.stderr);
    }
}

// ---------------------------------------------------------------------------
// Which config file is in use
// ---------------------------------------------------------------------------

/// A config file is found from a folder below it, up to the root of the
/// repository, and can change a verdict from there. No command named the file
/// it used, and `config path` left the root of the repository out of the
/// folders it listed.
#[test]
fn the_config_file_in_use_is_named() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.path().join("the-repo/.git")).expect("a repository");
    sandbox.write(
        "the-repo/.sbom-tools.yaml",
        "behavior:\n  fail_on_change: true\n",
    );
    sandbox.sbom("the-repo/below/a.cdx.json", &[LODASH], "");
    sandbox.sbom("the-repo/below/b.cdx.json", &[LODASH, LOG4J], "");
    let run = |args: &[&str]| -> crate::sandbox::Run {
        sandbox
            .command()
            .current_dir(sandbox.path().join("the-repo").join("below"))
            .args(args)
            .output()
            .expect("run sbom-tools")
            .into()
    };
    let diff = ["diff", "a.cdx.json", "b.cdx.json", "-o", "summary"];

    let found = run(&diff);
    assert_eq!(found.code, Some(1), "{}", found.stderr);
    let named = |stderr: &str| {
        stderr
            .lines()
            .any(|line| line.contains("Config file: ") && line.contains("the-repo"))
    };
    assert!(named(&found.stderr), "{}", found.stderr);
    let ignored = run(&[&["--no-config"], diff.as_slice()].concat());
    assert_eq!(ignored.code, Some(0), "{}", ignored.stderr);
    assert!(!named(&ignored.stderr), "{}", ignored.stderr);

    // `config path` is asked for this, so `-q` does not hide the answer.
    for args in [&["config", "path"][..], &["-q", "config", "path"]] {
        let path = run(args);
        assert_eq!(path.code, Some(0), "{}", path.stderr);
        let lines: Vec<&str> = path.stderr.lines().collect();
        let position = |end: &str| lines.iter().position(|line| line.ends_with(end));
        let (here, root) = (position("below"), position("the-repo"));
        assert!(here.is_some() && here < root, "{args:?}: {}", path.stderr);
        let active = lines.last().copied().unwrap_or_default();
        assert!(
            active.starts_with("Active config file: ") && active.contains("the-repo"),
            "{args:?}: {}",
            path.stderr
        );
    }
    let path = run(&["--no-config", "config", "path"]);
    assert!(!path.stderr.contains("Active"), "{}", path.stderr);
    assert!(path.stderr.contains("--no-config"), "{}", path.stderr);
}

/// The file `config init` writes says that a global one goes to
/// `~/.config/sbom-tools`, and macOS did not look there. (On Windows the home
/// folder cannot be changed for a test.)
#[cfg(unix)]
#[test]
fn a_global_config_file_is_found_in_dot_config() {
    let sandbox = Sandbox::new();
    sandbox.sbom("a.cdx.json", &[LODASH], "");
    sandbox.sbom("b.cdx.json", &[LODASH, LOG4J], "");
    let diff = ["diff", "a.cdx.json", "b.cdx.json", "-o", "summary"];
    assert_eq!(sandbox.run(&diff).code, Some(0));
    sandbox.write(
        "home/.config/sbom-tools/sbom-tools.yaml",
        "behavior:\n  fail_on_change: true\n",
    );
    let run = sandbox.run(&diff);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
}

/// `config show` said "failed to load config" about a file it had found
/// itself.
#[test]
fn config_show_names_the_file_it_cannot_load() {
    let sandbox = Sandbox::new();
    sandbox.write(".sbom-tools.yaml", "outptu:\n  format: json\n");
    for args in [["config", "show"], ["config", "check"]] {
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        // The error is all there is to say: the log does not say it as well.
        let error = run.stderr.strip_prefix("Error: ").unwrap_or_default();
        assert!(
            error.contains(".sbom-tools.yaml"),
            "{args:?}: {}",
            run.stderr
        );
        assert!(error.contains("outptu"), "{args:?}: {}", run.stderr);
    }
    // A command that only reads `quiet` and `offline` from it goes on.
    let run = sandbox.run(&["config", "path"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(run.stderr.contains("WARN"), "{}", run.stderr);
    assert!(run.stderr.contains("outptu"), "{}", run.stderr);
}
