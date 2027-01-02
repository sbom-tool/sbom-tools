//! CLI contract tests: per-command exit codes, typed value-enum parse
//! validation, NDJSON output wiring, and the `validate -o json` envelope.

use crate::json_schema;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

fn base_command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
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

#[test]
fn validate_fail_on_warning_returns_exit_code_2() {
    // ntia-warnings-only.cdx.json has 0 NTIA errors but dependency-coverage
    // warnings (sparse graph), so --fail-on-warning must exit with code 2.
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("cyclonedx/ntia-warnings-only.cdx.json"))
        .args(["--standard", "ntia", "--summary", "--fail-on-warning"])
        .output()
        .expect("validate command should run");

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

#[test]
fn validate_without_fail_on_warning_returns_exit_code_0_when_warnings_only() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("cyclonedx/ntia-warnings-only.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .output()
        .expect("validate command should run");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

#[test]
fn validate_with_errors_returns_exit_code_1() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("showcase/supply-chain-incident.cdx.json"))
        .args(["--standard", "ntia", "--summary"])
        .output()
        .expect("validate command should run");

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn quality_below_min_score_returns_exit_code_1() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--min-score", "100", "-o", "json"])
        .output()
        .expect("quality command should run");

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn quality_meeting_min_score_returns_exit_code_0() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--min-score", "0", "-o", "json"])
        .output()
        .expect("quality command should run");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

#[test]
fn query_no_match_returns_exit_code_1() {
    let output = base_command()
        .arg("query")
        .arg("zzz-no-such-component-zzz")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json"])
        .output()
        .expect("query command should run");

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn query_match_returns_exit_code_0() {
    let output = base_command()
        .arg("query")
        .arg("lodash")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json"])
        .output()
        .expect("query command should run");

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

// ---------------------------------------------------------------------------
// Usage errors exit 3 in every command; --help and --version exit 0
// ---------------------------------------------------------------------------

fn run(args: &[&str]) -> Output {
    base_command()
        .args(args)
        .output()
        .expect("sbom-tools should run")
}

fn fixture_arg(name: &str) -> String {
    fixture_path(name)
        .to_str()
        .expect("fixture paths are UTF-8")
        .to_string()
}

fn assert_usage_error(args: &[&str], output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(3),
        "{args:?} must be a usage error (exit 3): {}",
        stderr(output)
    );
    assert!(stdout(output).is_empty(), "{args:?} wrote to stdout");
    assert!(
        stderr(output).starts_with("error:") || stderr(output).contains("Usage:"),
        "{args:?} must keep clap's message: {}",
        stderr(output)
    );
}

/// Exit 2 used to mean both "warnings found" and "clap rejected the command
/// line", so a pipeline that tolerated warnings also passed a mistyped
/// standard.
#[test]
fn mistyped_standard_or_flag_value_exits_3_in_validate_and_diff() {
    let new = fixture_arg("demo-new.cdx.json");
    let old = fixture_arg("demo-old.cdx.json");
    let (new, old) = (new.as_str(), old.as_str());
    let cases = [
        vec!["validate", new, "--standard", "ntai"],
        vec!["validate", new, "--standard", "ntai", "--fail-on-warning"],
        vec!["validate", new, "--standard", "ntia,cra-phase3"],
        vec!["validate", new, "--json-schema", "v3"],
        // `diff` takes no --standard, so passing one is an unknown argument.
        vec!["diff", old, new, "--standard", "ntia"],
        vec!["diff", old, new, "--fuzzy-preset", "balancd"],
        vec!["diff", old, new, "--graph-impact-threshold", "hgh"],
    ];
    for args in &cases {
        assert_usage_error(args, &run(args));
    }
}

#[test]
fn unknown_flag_exits_3_in_every_command() {
    let sbom = fixture_arg("demo-new.cdx.json");
    let sbom = sbom.as_str();
    let commands = [
        vec![],
        vec!["validate", sbom],
        vec!["diff", sbom, sbom],
        vec!["view", sbom],
        vec!["quality", sbom],
        vec!["query", "lodash", sbom],
        vec!["diff-multi", sbom, sbom],
        vec!["timeline", sbom, sbom],
        vec!["matrix", sbom, sbom],
        vec!["license-check", sbom],
        vec!["vex", "status", sbom],
        vec!["verify", "hash", sbom],
        vec!["merge", sbom, sbom],
        vec!["convert", sbom, "--to", "spdx"],
        vec!["tailor", sbom],
        vec!["cra-docs", sbom],
        vec!["cra-standards-watch"],
        vec!["rules"],
        vec!["rules", "explain", "SBOM-CRA-ART-24"],
        vec!["watch", "--dir", "."],
        vec!["config", "show"],
        vec!["config-schema"],
        vec!["completions", "bash"],
        vec!["man"],
    ];
    for command in commands {
        let mut args = command;
        args.push("--no-such-flag");
        let output = run(&args);
        assert_usage_error(&args, &output);
        assert!(
            stderr(&output).contains("unexpected argument '--no-such-flag'"),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn help_and_version_exit_0_on_stdout() {
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["--version"],
        vec!["-V"],
        vec!["help"],
        vec!["help", "validate"],
        vec!["validate", "--help"],
        vec!["diff", "-h"],
        vec!["vex", "help", "status"],
        vec!["rules", "explain", "-h"],
    ] {
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            !stdout(&output).trim().is_empty(),
            "{args:?} printed nothing"
        );
        assert!(stderr(&output).is_empty(), "{args:?}: {}", stderr(&output));
    }
}

/// Help printed because a required argument or subcommand is missing is a
/// usage error, not a help request.
#[test]
fn missing_arguments_exit_3_even_when_clap_prints_help() {
    let old = fixture_arg("demo-old.cdx.json");
    for args in [
        vec![],
        vec!["vex"],
        vec!["verify"],
        vec!["validate"],
        vec!["diff", old.as_str()],
        vec!["query"],
        vec!["rules", "explain"],
    ] {
        assert_usage_error(&args, &run(&args));
    }
    // With no argument at all (not even the `--no-color` every other run
    // passes), clap prints the full help, to stderr, and it still fails.
    let bare = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .output()
        .expect("sbom-tools should run");
    assert_usage_error(&[], &bare);
    assert!(
        stderr(&bare).contains("Commands:"),
        "a bare invocation still shows the help: {}",
        stderr(&bare)
    );
}

// ---------------------------------------------------------------------------
// validate --require-applicable
// ---------------------------------------------------------------------------

#[test]
fn require_applicable_makes_a_not_applicable_standard_exit_1() {
    // demo-new has no ML components, so both AI readiness profiles are N/A.
    let plain = fixture_arg("demo-new.cdx.json");
    let plain = plain.as_str();
    for standard in ["ai-act", "bsi-ai"] {
        let args = ["validate", plain, "--standard", standard, "--summary"];
        let without = run(&args);
        assert_eq!(
            without.status.code(),
            Some(0),
            "{standard}: N/A exits 0 by default: {}",
            stderr(&without)
        );
        let json: Value = serde_json::from_str(stdout(&without).trim()).expect("summary JSON");
        assert_eq!(
            json["applicable"], false,
            "{standard} must be N/A for this fixture: {json}"
        );

        let with = run(&[&args[..], &["--require-applicable"][..]].concat());
        assert_eq!(
            with.status.code(),
            Some(1),
            "{standard}: N/A is non-compliant under --require-applicable: {}",
            stderr(&with)
        );
        assert_eq!(
            stdout(&with),
            stdout(&without),
            "the flag changes the exit code, not the report"
        );
    }

    // With several standards, one N/A standard is enough; ntia alone only
    // has warnings here, so it passes without --fail-on-warning.
    let warnings_only = fixture_arg("cyclonedx/ntia-warnings-only.cdx.json");
    let warnings_only = warnings_only.as_str();
    let both = [
        "validate",
        warnings_only,
        "--standard",
        "ntia,ai-act",
        "--summary",
    ];
    assert_eq!(run(&both).status.code(), Some(0));
    assert_eq!(
        run(&[&both[..], &["--require-applicable"][..]].concat())
            .status
            .code(),
        Some(1)
    );
    // An applicable standard is unaffected by the flag.
    let ntia = [
        "validate",
        warnings_only,
        "--standard",
        "ntia",
        "--require-applicable",
    ];
    assert_eq!(run(&ntia).status.code(), Some(0));
}

// ---------------------------------------------------------------------------
// validate -o json: envelope v2
// ---------------------------------------------------------------------------

/// Pinned evaluation instant, so every run sees the same deadlines.
const AS_OF: &str = "2026-10-12T00:00:00Z";

const CANONICAL_STANDARDS: [&str; 16] = [
    "ntia",
    "fda",
    "cra",
    "cra-phase1",
    "ssdf",
    "eo14028",
    "cnsa2",
    "pqc",
    "bsi",
    "oss-steward",
    "eucc",
    "ai-act",
    "bsi-ai",
    "cisa-2026",
    "pci-dss",
    "fsct",
];

fn compliance_schema() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/schemas/compliance/v2.schema.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("schema readable"))
        .expect("schema is JSON")
}

/// `stdout` of a `validate -o json` run, validated against the published
/// schema and against a strict copy that rejects undeclared fields.
fn validated_envelope(args: &[&str]) -> Value {
    let output = run(args);
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{args:?} must complete a validation: {}",
        stderr(&output)
    );
    let json: Value = serde_json::from_str(&stdout(&output))
        .unwrap_or_else(|e| panic!("{args:?}: stdout is not JSON: {e}"));
    let schema = compliance_schema();
    for (kind, schema) in [
        ("schema", schema.clone()),
        ("strict schema", json_schema::strict_copy(&schema)),
    ] {
        if let Err(errors) = json_schema::validate(&schema, &json) {
            panic!("{args:?} violates the {kind}:\n{}", errors.join("\n"));
        }
    }
    json
}

fn standards_of(json: &Value) -> Vec<String> {
    json["results"]
        .as_array()
        .expect("results array")
        .iter()
        .map(|r| r["standard"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn validate_json_is_one_schema_valid_envelope_for_every_standard() {
    let plain = fixture_arg("demo-new.cdx.json");
    for standard in CANONICAL_STANDARDS {
        let json = validated_envelope(&[
            "validate",
            plain.as_str(),
            "--standard",
            standard,
            "-o",
            "json",
            "--as-of",
            AS_OF,
        ]);
        assert_eq!(json["schema"], "sbom-tools/compliance/v2");
        assert_eq!(standards_of(&json), [standard], "{standard}");
    }

    let all = CANONICAL_STANDARDS.join(",");
    for fixture in [
        "demo-new.cdx.json",
        "cyclonedx/aibom-complete.cdx.json",
        "cyclonedx/cbom-1.7.cdx.json",
        "spdx/minimal.spdx.json",
        // Auto-discovers a sidecar that pins a product class, so the CRA
        // results carry `conformity_summary`.
        "cra/cra-compliant.cdx.json",
    ] {
        let path = fixture_arg(fixture);
        let json = validated_envelope(&[
            "validate",
            path.as_str(),
            "--standard",
            all.as_str(),
            "-o",
            "json",
            "--as-of",
            AS_OF,
        ]);
        assert_eq!(standards_of(&json), CANONICAL_STANDARDS, "{fixture}");
        if fixture.starts_with("cra/") {
            assert!(
                json["results"][2]["conformity_summary"].is_object(),
                "{fixture}: cra must carry the conformity summary"
            );
        }
    }

    // SBOM text with line breaks and control characters stays valid JSON.
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, hostile) = write_hostile_pair(dir.path());
    let hostile = hostile.to_str().expect("utf-8");
    validated_envelope(&[
        "validate",
        hostile,
        "--standard",
        all.as_str(),
        "-o",
        "json",
    ]);
}

/// `--json-schema v1`, the layout `validate -o json` had before v0.4, was
/// deprecated in v0.4 with its removal announced for v0.5.0. It is gone:
/// asking for it is a usage error that names the layout there is, and `v2`
/// named outright is the default.
#[test]
fn json_schema_v1_is_gone() {
    let path = fixture_arg("demo-new.cdx.json");
    let validate = |schema: &[&str]| {
        let mut args = vec![
            "validate",
            path.as_str(),
            "--standard",
            "ntia",
            "-o",
            "json",
            "--as-of",
            AS_OF,
        ];
        args.extend(schema);
        (args.join(" "), run(&args))
    };

    let (args, v1) = validate(&["--json-schema", "v1"]);
    assert_usage_error(&[args.as_str()], &v1);
    assert!(
        stderr(&v1).contains("invalid value 'v1'") && stderr(&v1).contains("possible values: v2"),
        "{}",
        stderr(&v1)
    );

    let (_, v2) = validate(&["--json-schema", "v2"]);
    let (_, default) = validate(&[]);
    assert_eq!(v2.status.code(), Some(1), "{}", stderr(&v2));
    assert_eq!(stdout(&v2), stdout(&default));
    let json: Value = serde_json::from_str(&stdout(&v2)).expect("the envelope is JSON");
    assert_eq!(json["schema"], "sbom-tools/compliance/v2");

    // Nothing in the help says the layout can still be had.
    let help = stdout(&run(&["validate", "--help"]));
    assert!(help.contains("[default: v2]"), "{help}");
    for stale in ["- v1:", "stays available", "until v0.5.0"] {
        assert!(
            !help.contains(stale),
            "the help still says {stale:?}: {help}"
        );
    }
}

/// A pass is no finding: `-o sarif` reports none by default, and
/// `--sarif-include-passes` reports each as a `kind: "pass"` result at level
/// `none`. cbom-quantum-ready passes eight NIST PQC checks and has no Info.
#[test]
fn sarif_reports_passes_only_on_request() {
    let path = fixture_arg("cyclonedx/cbom-quantum-ready.cdx.json");
    let sarif = |extra: &[&str]| -> Value {
        let mut args = vec![
            "validate",
            path.as_str(),
            "--standard",
            "pqc",
            "-o",
            "sarif",
            "--as-of",
            AS_OF,
        ];
        args.extend_from_slice(extra);
        let output = run(&args);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        serde_json::from_str(&stdout(&output)).expect("SARIF is JSON")
    };
    let results = |sarif: &Value| -> Vec<Value> {
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results array")
            .clone()
    };

    let plain = sarif(&[]);
    assert!(
        results(&plain).is_empty(),
        "no SARIF result may describe a pass: {plain}"
    );

    let with_passes = sarif(&["--sarif-include-passes"]);
    let passes = results(&with_passes);
    assert_eq!(passes.len(), 8, "{with_passes}");
    for pass in &passes {
        assert_eq!(pass["kind"], "pass", "{pass}");
        assert_eq!(pass["level"], "none", "{pass}");
        assert_eq!(pass["ruleId"], "SBOM-PQC-009", "{pass}");
    }

    // The JSON envelope agrees: 0 Info, 8 passed.
    let json = validated_envelope(&[
        "validate",
        path.as_str(),
        "--standard",
        "pqc",
        "-o",
        "json",
        "--as-of",
        AS_OF,
    ]);
    let entry = &json["results"][0];
    assert_eq!(entry["counts"]["info"], 0, "{entry}");
    assert_eq!(entry["counts"]["passed"], 8, "{entry}");
    assert_eq!(entry["passed"].as_array().map(Vec::len), Some(8), "{entry}");
}

#[test]
fn invalid_fuzzy_preset_is_rejected_at_parse() {
    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--fuzzy-preset", "not-a-preset"])
        .output()
        .expect("diff command should run");

    // Argument parse errors are usage errors: exit 3, never a gate code.
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let err = stderr(&output);
    assert!(
        err.contains("invalid value 'not-a-preset'"),
        "stderr should explain the invalid value: {err}"
    );
    assert!(
        err.contains("possible values"),
        "stderr should list the valid presets (did-you-mean hint): {err}"
    );
}

#[test]
fn invalid_merge_dedup_strategy_is_rejected_at_parse() {
    let output = base_command()
        .arg("merge")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--dedup", "not-a-strategy"])
        .output()
        .expect("merge command should run");

    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let err = stderr(&output);
    assert!(
        err.contains("invalid value 'not-a-strategy'"),
        "stderr should explain the invalid value: {err}"
    );
    assert!(
        err.contains("name") && err.contains("purl"),
        "stderr should list valid dedup strategies: {err}"
    );
}

/// Standard output ends with one newline, whatever the format. A report that
/// ends its last line itself got a second one: `-o ndjson` ended with an
/// empty line, which a reader that takes every line for a record refuses,
/// and `-o csv` with an empty row.
#[test]
fn standard_output_ends_with_one_newline() {
    let old = fixture_arg("demo-old.cdx.json");
    let new = fixture_arg("demo-new.cdx.json");
    let (old, new) = (old.as_str(), new.as_str());
    let diff_and_view = [
        "json",
        "ndjson",
        "sarif",
        "markdown",
        "html",
        "csv",
        "summary",
        "table",
        "side-by-side",
    ];
    let mut cases: Vec<Vec<&str>> = Vec::new();
    for format in diff_and_view {
        cases.push(vec!["diff", old, new, "-o", format]);
        cases.push(vec!["view", new, "-o", format]);
    }
    for format in ["summary", "json", "sarif", "sbomqs-json"] {
        cases.push(vec!["quality", new, "-o", format]);
    }
    for format in ["summary", "json", "sarif", "oscal-json"] {
        cases.push(vec!["validate", new, "-o", format]);
    }
    for format in ["table", "json", "csv"] {
        cases.push(vec!["query", new, "--name", "lodash", "-o", format]);
    }
    cases.push(vec!["rules", "-o", "json"]);
    cases.push(vec!["rules", "-o", "markdown"]);

    let mut wrong = Vec::new();
    for args in &cases {
        let output = base_command()
            .arg("--no-config")
            .args(args)
            .output()
            .expect("the command runs");
        assert!(
            matches!(output.status.code(), Some(0..=2)),
            "{args:?}: {}",
            stderr(&output)
        );
        let text = stdout(&output);
        assert!(!text.trim().is_empty(), "{args:?} printed nothing");
        if !text.ends_with('\n') || text.ends_with("\n\n") {
            let end: String = text
                .chars()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            wrong.push(format!(
                "{} {} ends with {end:?}",
                args[0],
                args[args.len() - 1]
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn diff_ndjson_output_emits_one_json_object_per_line() {
    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "ndjson"])
        .output()
        .expect("diff command should run");

    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);

    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 2, "expected multiple NDJSON lines: {text}");

    // Every line must be a standalone JSON object: no empty line, the last
    // included.
    for line in &lines {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("line is not valid json: {line}: {e}"));
        assert!(
            value.is_object(),
            "each NDJSON line should be an object: {line}"
        );
    }

    // The first record is the metadata header; a summary record follows.
    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("first line json");
    assert_eq!(first["type"], "metadata");
    assert!(
        lines
            .iter()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|v| v["type"] == "summary"),
        "expected a summary NDJSON record: {text}"
    );
}

// ---------------------------------------------------------------------------
// Typed --standard / --profile parsing (P2-D CLI & config coherence)
// ---------------------------------------------------------------------------

/// Every canonical `--standard` value must be enumerated in `validate --help`
/// (clap generates the list from the ValueEnum, so this guards the wiring).
#[test]
fn validate_help_enumerates_every_canonical_standard() {
    let output = base_command()
        .args(["validate", "--help"])
        .output()
        .expect("validate --help should run");

    assert!(output.status.success(), "{}", stderr(&output));
    let help = stdout(&output);
    for canonical in [
        "ntia",
        "fda",
        "cra",
        "cra-phase1",
        "ssdf",
        "eo14028",
        "cnsa2",
        "pqc",
        "bsi",
        "oss-steward",
        "eucc",
        "ai-act",
        "bsi-ai",
        "cisa-2026",
        "pci-dss",
        "fsct",
    ] {
        assert!(
            help.contains(canonical),
            "validate --help must list standard '{canonical}':\n{help}"
        );
    }
}

/// Every canonical `--profile` value must be enumerated in `quality --help`.
#[test]
fn quality_help_enumerates_every_canonical_profile() {
    let output = base_command()
        .args(["quality", "--help"])
        .output()
        .expect("quality --help should run");

    assert!(output.status.success(), "{}", stderr(&output));
    let help = stdout(&output);
    for canonical in [
        "minimal",
        "standard",
        "security",
        "license-compliance",
        "cra",
        "bsi",
        "comprehensive",
        "cbom",
        "ai-readiness",
    ] {
        assert!(
            help.contains(canonical),
            "quality --help must list profile '{canonical}':\n{help}"
        );
    }
}

#[test]
fn invalid_standard_is_rejected_at_parse_with_possible_values() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "not-a-standard"])
        .output()
        .expect("validate command should run");

    // A usage error, not the warnings gate (2) a pipeline may tolerate.
    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let err = stderr(&output);
    assert!(
        err.contains("invalid value 'not-a-standard'"),
        "stderr should explain the invalid value: {err}"
    );
    assert!(
        err.contains("possible values"),
        "stderr should list valid standards: {err}"
    );
}

#[test]
fn invalid_profile_is_rejected_at_parse_with_possible_values() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "not-a-profile"])
        .output()
        .expect("quality command should run");

    assert_eq!(output.status.code(), Some(3), "{}", stdout(&output));
    let err = stderr(&output);
    assert!(
        err.contains("invalid value 'not-a-profile'"),
        "stderr should explain the invalid value: {err}"
    );
    assert!(
        err.contains("possible values"),
        "stderr should list valid profiles: {err}"
    );
}

/// CraPhase1 is reachable from the CLI: `--standard cra-phase1` selects the
/// Phase 1 (2026) profile, while plain `cra` keeps meaning Phase 2 (2027).
#[test]
fn validate_standard_cra_phase1_is_reachable_and_cra_means_phase2() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra-phase1,cra", "--summary"])
        .output()
        .expect("validate command should run");

    // Exit code depends on the fixture's compliance; only the parse/report
    // wiring is asserted here.
    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    let standards: Vec<String> = json["results"]
        .as_array()
        .expect("an entry per standard")
        .iter()
        .map(|s| s["standard"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        standards.iter().any(|s| s.contains("Phase 1")),
        "cra-phase1 must select the Phase 1 profile: {standards:?}"
    );
    assert!(
        standards.iter().any(|s| s.contains("Phase 2")),
        "plain cra must keep meaning Phase 2: {standards:?}"
    );
}

/// Alias spellings and case-insensitivity work end-to-end through clap.
#[test]
fn validate_standard_aliases_parse_through_clap() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "NIST-SSDF,cra-2026,Tr03183", "--summary"])
        .output()
        .expect("validate command should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    assert_eq!(
        json["results"].as_array().map(Vec::len),
        Some(3),
        "three aliased standards must produce three results: {json}"
    );
}

/// Regression: the pre-typed hand parser split on ',' and trimmed, so quoted
/// lists with spaces (`--standard "ntia, cra"`) parsed. The typed parser must
/// keep accepting them instead of failing with a usage error.
#[test]
fn validate_standard_list_with_spaces_after_commas_parses() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia, cra", "--summary"])
        .output()
        .expect("validate command should run");

    let err = stderr(&output);
    assert_ne!(
        output.status.code(),
        Some(3),
        "'ntia, cra' must not be a usage error: {err}"
    );
    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    let standards: Vec<String> = json["results"]
        .as_array()
        .expect("an entry per standard")
        .iter()
        .map(|s| s["standard"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(standards.len(), 2, "both standards must run: {standards:?}");
    assert!(
        standards.iter().any(|s| s.contains("NTIA")) && standards.iter().any(|s| s.contains("CRA")),
        "expected NTIA + CRA results: {standards:?}"
    );
}

// ---------------------------------------------------------------------------
// --summary overrides --output (documented), so the format gate is skipped
// ---------------------------------------------------------------------------

#[test]
fn validate_summary_overrides_unsupported_output_format() {
    // `--summary` is documented as "(overrides --output)"; a stray `-o html`
    // must not hard-error and the compact JSON summary must be emitted.
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "--summary", "-o", "html"])
        .output()
        .expect("validate command should run");

    let err = stderr(&output);
    assert!(
        !err.contains("not supported by"),
        "--summary must skip the format gate: {err}"
    );
    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    assert!(
        json["standard"].is_string(),
        "expected the compact summary JSON: {json}"
    );
}

// ---------------------------------------------------------------------------
// Typo'd --cra-product-class is a hard error at every accepting command
// ---------------------------------------------------------------------------

fn assert_rejects_typod_product_class(output: &Output, command: &str) {
    assert!(
        !output.status.success(),
        "{command}: a typo'd --cra-product-class must be a hard error"
    );
    let err = stderr(output);
    assert!(
        err.contains("critcal"),
        "{command}: error must name the bad value: {err}"
    );
    for valid in [
        "default",
        "important-class-1",
        "important-class-2",
        "critical",
    ] {
        assert!(
            err.contains(valid),
            "{command}: error must list '{valid}': {err}"
        );
    }
}

#[test]
fn validate_rejects_typod_cra_product_class() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra", "--cra-product-class", "critcal"])
        .arg("--summary")
        .output()
        .expect("validate command should run");
    assert_rejects_typod_product_class(&output, "validate");
}

#[test]
fn quality_rejects_typod_cra_product_class() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "cra", "--cra-product-class", "critcal"])
        .output()
        .expect("quality command should run");
    assert_rejects_typod_product_class(&output, "quality");
}

#[test]
fn view_rejects_typod_cra_product_class() {
    let output = base_command()
        .arg("view")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json", "--cra-product-class", "critcal"])
        .output()
        .expect("view command should run");
    assert_rejects_typod_product_class(&output, "view");
}

#[test]
fn cra_docs_rejects_typod_cra_product_class() {
    let dir = tempfile::tempdir().expect("temp dir");
    let output = base_command()
        .arg("cra-docs")
        .arg(fixture_path("demo-new.cdx.json"))
        .arg("--output")
        .arg(dir.path().join("dossier"))
        .args(["--cra-product-class", "critcal"])
        .output()
        .expect("cra-docs command should run");
    assert_rejects_typod_product_class(&output, "cra-docs");
}

#[test]
fn diff_rejects_typod_cra_product_class() {
    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json", "--cra-product-class", "critcal"])
        .output()
        .expect("diff command should run");
    assert_rejects_typod_product_class(&output, "diff");
}

#[test]
fn validate_accepts_valid_cra_product_class() {
    // Accepting case for the strict parser: a canonical spelling still runs
    // (exit code reflects compliance, not a parse failure).
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra", "--cra-product-class", "critical"])
        .arg("--summary")
        .output()
        .expect("validate command should run");

    let err = stderr(&output);
    assert!(
        !err.contains("Invalid product class"),
        "valid class must parse: {err}"
    );
    serde_json::from_str::<serde_json::Value>(stdout(&output).trim())
        .expect("summary should be JSON");
}

// ---------------------------------------------------------------------------
// quality gates are N/A-aware and its compliance clock is pinnable
// ---------------------------------------------------------------------------

#[test]
fn quality_fail_on_noncompliant_exits_0_on_na_ai_readiness_run() {
    // Regression: an N/A AI-readiness run (non-ML SBOM) used to exit 1 on a
    // hidden Comprehensive-level check that no renderer displays.
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "ai-readiness", "--fail-on-noncompliant"])
        .output()
        .expect("quality command should run");

    assert_eq!(
        output.status.code(),
        Some(0),
        "N/A run must not trip --fail-on-noncompliant; stderr:\n{}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("N/A"),
        "the rendered report should say N/A: {}",
        stdout(&output)
    );
}

#[test]
fn quality_accepts_as_of_like_validate() {
    // `quality --as-of` pins the embedded compliance clock (parity with
    // validate); the offset-less spelling is taken as UTC.
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "cra", "--as-of", "2027-01-01T00:00:00"])
        .output()
        .expect("quality command should run");

    assert_eq!(
        output.status.code(),
        Some(0),
        "quality --as-of must parse and run; stderr:\n{}",
        stderr(&output)
    );
}

/// Every compliance-checking command takes `validate`'s `--as-of` (one
/// shared definition and parser): `view` and `diff` (and their TUIs) and
/// `cra-docs` pin the clock of their compliance checks with it.
#[test]
fn every_compliance_command_parses_as_of_like_validate() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = fixture_arg("demo-old.cdx.json");
    let new = fixture_arg("demo-new.cdx.json");
    let dossier = dir.path().join("dossier");
    let dossier = dossier.to_str().expect("UTF-8 temp path");
    let commands: [&[&str]; 4] = [
        &["validate", &new, "--standard", "cra", "--summary"],
        &["view", &new, "-o", "json"],
        &["diff", &old, &new, "-o", "json"],
        &["cra-docs", &new, "--output-dir", dossier, "--force"],
    ];
    for args in commands {
        let ok = base_command()
            .args(args)
            .args(["--as-of", "2027-01-01"])
            .output()
            .expect("command should run");
        assert_ne!(
            ok.status.code(),
            Some(3),
            "{}: --as-of 2027-01-01 must parse; stderr:\n{}",
            args[0],
            stderr(&ok)
        );
        let bad = base_command()
            .args(args)
            .args(["--as-of", "not-a-date"])
            .output()
            .expect("command should run");
        assert_eq!(bad.status.code(), Some(3), "{}", args[0]);
        let err = stderr(&bad);
        assert!(
            err.contains("invalid --as-of") && err.contains("RFC 3339"),
            "{}: error must explain the accepted forms: {err}",
            args[0]
        );
    }
}

/// `--standard cra,cra-phase2` names CRA Phase 2 twice: it is checked once,
/// with a warning on stderr naming the repeat.
#[test]
fn validate_checks_a_twice_selected_standard_once() {
    let output = base_command()
        .env("RUST_LOG", "warn")
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra,cra-phase2", "--summary"])
        .output()
        .expect("validate command should run");

    let json: serde_json::Value =
        serde_json::from_str(stdout(&output).trim()).expect("summary should be JSON");
    assert_eq!(
        json["results"].as_array().map(Vec::len),
        Some(1),
        "one standard checked, one entry: {json}"
    );
    let err = stderr(&output);
    assert!(
        err.contains("standard cra") && err.contains("selected more than once"),
        "the dropped repeat must be named on stderr: {err}"
    );
}

#[test]
fn quality_rejects_invalid_as_of_with_a_clear_error() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--profile", "cra", "--as-of", "not-a-date"])
        .output()
        .expect("quality command should run");

    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("invalid --as-of") && err.contains("RFC 3339"),
        "error must explain the accepted forms: {err}"
    );
}

// ---------------------------------------------------------------------------
// Unsupported (command, format) combinations are rejected, not substituted
// ---------------------------------------------------------------------------

#[test]
fn diff_rejects_oscal_json_output() {
    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "oscal-json"])
        .output()
        .expect("diff command should run");

    assert!(
        !output.status.success(),
        "diff -o oscal-json must fail instead of emitting plain JSON"
    );
    let err = stderr(&output);
    assert!(
        err.contains("not supported by `sbom-tools diff`"),
        "stderr should name the unsupported combination: {err}"
    );
}

#[test]
fn view_rejects_oscal_json_output() {
    let output = base_command()
        .arg("view")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "oscal-json"])
        .output()
        .expect("view command should run");

    assert!(
        !output.status.success(),
        "view -o oscal-json must fail instead of emitting plain JSON"
    );
    let err = stderr(&output);
    assert!(
        err.contains("not supported by `sbom-tools view`"),
        "stderr should name the unsupported combination: {err}"
    );
}

#[test]
fn validate_rejects_html_output_and_lists_supported_formats() {
    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "ntia", "-o", "html"])
        .output()
        .expect("validate command should run");

    assert!(
        !output.status.success(),
        "validate -o html must fail instead of silently emitting text"
    );
    let err = stderr(&output);
    assert!(
        err.contains("not supported by `sbom-tools validate`"),
        "stderr should name the unsupported combination: {err}"
    );
    assert!(
        err.contains("oscal-json"),
        "stderr should list the formats validate does support: {err}"
    );
}

#[test]
fn quality_rejects_oscal_json_output() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "oscal-json"])
        .output()
        .expect("quality command should run");

    assert!(
        !output.status.success(),
        "quality -o oscal-json must fail instead of silently emitting text"
    );
    let err = stderr(&output);
    assert!(
        err.contains("not supported by `sbom-tools quality`"),
        "stderr should name the unsupported combination: {err}"
    );
}

// ---------------------------------------------------------------------------
// Explicit --cra-sidecar failures are hard errors; sidecar typos are named
// ---------------------------------------------------------------------------

#[test]
fn quality_explicit_missing_sidecar_is_hard_error() {
    let output = base_command()
        .arg("quality")
        .arg(fixture_path("demo-new.cdx.json"))
        .args([
            "--profile",
            "cra",
            "--cra-sidecar",
            "/nonexistent/side.cra.json",
        ])
        .output()
        .expect("quality command should run");

    assert!(
        !output.status.success(),
        "an explicitly passed broken sidecar must abort quality"
    );
    assert!(
        stderr(&output).contains("Failed to load CRA sidecar"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn view_explicit_missing_sidecar_is_hard_error() {
    let output = base_command()
        .arg("view")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "json", "--cra-sidecar", "/nonexistent/side.cra.json"])
        .output()
        .expect("view command should run");

    assert!(
        !output.status.success(),
        "an explicitly passed broken sidecar must abort view"
    );
    assert!(
        stderr(&output).contains("Failed to load CRA sidecar"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn validate_sidecar_with_snake_case_typo_names_key_and_hints_camel_case() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sidecar = dir.path().join("typo.cra.json");
    std::fs::write(&sidecar, r#"{"security_contact": "security@example.com"}"#)
        .expect("write sidecar");

    let output = base_command()
        .arg("validate")
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["--standard", "cra", "--summary"])
        .arg("--cra-sidecar")
        .arg(&sidecar)
        .output()
        .expect("validate command should run");

    assert!(
        !output.status.success(),
        "a typo'd sidecar key must fail loudly instead of deserializing to all-None"
    );
    let err = stderr(&output);
    assert!(
        err.contains("security_contact"),
        "error must name the offending key: {err}"
    );
    assert!(
        err.contains("camelCase"),
        "error must hint at camelCase keys: {err}"
    );
}

/// `--no-color` must suppress ANSI escapes in EVERY colored format.
///
/// The side-by-side reporter honoured its own `no_colors()` builder, but the
/// reporter factory never called it for this format, so redirected/CI-captured
/// side-by-side output was polluted with escape sequences.
#[test]
fn side_by_side_honours_no_color_flag() {
    let output = base_command()
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "side-by-side"])
        .output()
        .expect("diff command should run");

    let rendered = stdout(&output);
    // Guard against a vacuous pass: the report must actually have rendered.
    assert!(
        rendered.contains("lodash"),
        "expected side-by-side content, got:\n{rendered}\n{}",
        stderr(&output)
    );
    assert!(
        !rendered.contains('\u{1b}'),
        "--no-color must suppress ANSI escapes in side-by-side output:\n{}",
        stderr(&output)
    );
}

/// The `NO_COLOR` convention is honoured for side-by-side too (the flag and
/// the environment variable resolve through the same helper).
#[test]
fn side_by_side_honours_no_color_env() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    cmd.env("RUST_LOG", "error");
    cmd.env("NO_COLOR", "1");
    let output = cmd
        .arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg(fixture_path("demo-new.cdx.json"))
        .args(["-o", "side-by-side"])
        .output()
        .expect("diff command should run");

    let rendered = stdout(&output);
    assert!(
        rendered.contains("lodash"),
        "expected side-by-side content, got:\n{rendered}\n{}",
        stderr(&output)
    );
    assert!(
        !rendered.contains('\u{1b}'),
        "NO_COLOR=1 must suppress ANSI escapes in side-by-side output:\n{}",
        stderr(&output)
    );
}

/// `-o sbomqs-json` is a `quality` renderer. `diff` and `view` used to accept
/// it and silently emit ordinary JSON — the caller asked for one format and
/// got another, the same defect the `oscal-json` guard beside it prevents.
#[test]
fn sbomqs_json_is_rejected_by_diff_and_view() {
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");

    let diff = base_command()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "sbomqs-json"])
        .output()
        .expect("diff should run");
    assert!(
        !diff.status.success(),
        "diff must reject sbomqs-json instead of emitting diff JSON: {}",
        stdout(&diff)
    );
    assert!(
        stderr(&diff).contains("quality -o sbomqs-json"),
        "the error should point at the command that renders it: {}",
        stderr(&diff)
    );

    let view = base_command()
        .arg("view")
        .arg(&new)
        .args(["-o", "sbomqs-json"])
        .output()
        .expect("view should run");
    assert!(
        !view.status.success(),
        "view must reject sbomqs-json: {}",
        stdout(&view)
    );
}

/// An empty `NO_COLOR=` means "not set" per the convention. Reports treated
/// it as set and stripped color while logs and the TUI kept it, so a single
/// invocation disagreed with itself.
#[test]
fn empty_no_color_env_is_treated_as_unset() {
    // Colour also requires a TTY, which the test harness does not provide, so
    // assert on the resolver rather than on rendered bytes.
    unsafe { std::env::set_var("NO_COLOR", "") };
    let empty = sbom_tools::pipeline::should_use_color(false);
    unsafe { std::env::set_var("NO_COLOR", "1") };
    let set = sbom_tools::pipeline::should_use_color(false);
    unsafe { std::env::remove_var("NO_COLOR") };
    let unset = sbom_tools::pipeline::should_use_color(false);

    assert_eq!(
        empty, unset,
        "an empty NO_COLOR= must behave exactly like an unset one"
    );
    assert!(!set, "a non-empty NO_COLOR must disable colour");
}

// ---------------------------------------------------------------------------
// Untrusted SBOM text in line-oriented output (review S1)
// ---------------------------------------------------------------------------

/// A component name built to forge a GitHub Actions annotation, plus an ANSI
/// colour sequence, a bell and a right-to-left override.
const HOSTILE_NAME: &str =
    "lib\\n::error file=src/main.rs,line=1::FORGED\\u001b[31m\\u0007\\u202ered";

fn write_hostile_sbom(dir: &Path, file: &str, with_hostile: bool) -> PathBuf {
    let extra = if with_hostile {
        format!(r#",{{"type":"library","name":"{HOSTILE_NAME}"}}"#)
    } else {
        String::new()
    };
    let json = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
        "metadata":{{"timestamp":"2026-01-01T00:00:00Z","authors":[{{"name":"Example"}}]}},
        "components":[{{"type":"library","name":"base","version":"1.0.0",
        "purl":"pkg:npm/base@1.0.0","supplier":{{"name":"Example"}}}}{extra}]}}"#
    );
    let path = dir.join(file);
    std::fs::write(&path, json).expect("write fixture");
    path
}

fn assert_no_injected_lines(text: &str) {
    for line in text.lines() {
        assert!(
            !line.trim_start().starts_with("::"),
            "a line starts a workflow command: {line:?}\n---\n{text}"
        );
    }
    for (needle, what) in [('\u{1b}', "ESC"), ('\u{7}', "BEL"), ('\u{202E}', "RLO")] {
        assert!(!text.contains(needle), "{what} reached the output:\n{text}");
    }
}

/// The default `validate` text output used to print element and message
/// verbatim, so a newline in a component name produced a line that GitHub
/// Actions renders as an `::error` annotation.
#[test]
fn validate_text_output_cannot_forge_ci_annotations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sbom = write_hostile_sbom(dir.path(), "hostile.cdx.json", true);

    let output = base_command()
        .arg("validate")
        .arg(&sbom)
        .args(["--standard", "ntia"])
        .output()
        .expect("validate should run");
    let text = stdout(&output);

    assert!(
        text.contains("lib\\n::error"),
        "the hostile name must still be visible, escaped:\n{text}"
    );
    assert_no_injected_lines(&text);

    // JSON output keeps the exact value (serde escapes it).
    let json_out = base_command()
        .arg("validate")
        .arg(&sbom)
        .args(["--standard", "ntia", "-o", "json"])
        .output()
        .expect("validate -o json should run");
    let value: serde_json::Value =
        serde_json::from_str(&stdout(&json_out)).expect("validate -o json is JSON");
    assert!(
        value.to_string().contains("::error file=src/main.rs"),
        "JSON must carry the original text: {value}"
    );
}

/// A value a check read is SBOM text: `-o json` carries it as read, like the
/// message and the element, and the text report neutralizes it.
#[test]
fn observed_values_are_raw_in_json_and_neutralized_in_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    // A component whose bom-ref is its name reads as missing a bom-ref, and
    // the finding observes the bom-ref.
    let crafted = "::warning::forged\u{1b}[31m\u{7}\nx";
    let document = serde_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z", "authors": [{"name": "Example"}]},
        "components": [{"type": "library", "bom-ref": crafted, "name": crafted,
                        "version": "1.0.0", "purl": "pkg:npm/x@1.0.0",
                        "supplier": {"name": "Example"}}]
    });
    let sbom = dir.path().join("crafted.cdx.json");
    std::fs::write(&sbom, document.to_string()).expect("write fixture");
    let validate = |extra: &[&str]| {
        base_command()
            .arg("validate")
            .arg(&sbom)
            .args(["--standard", "ntia", "--as-of", AS_OF])
            .args(extra)
            .output()
            .expect("validate should run")
    };

    let json: Value = serde_json::from_str(&stdout(&validate(&["-o", "json"])))
        .expect("validate -o json is JSON");
    let observed: Vec<&str> = json["results"][0]["violations"]
        .as_array()
        .expect("violations")
        .iter()
        .filter(|v| v["rule_id"] == "SBOM-NTIA-ELEMENT-ID")
        .filter_map(|v| v["observed"].as_str())
        .collect();
    assert_eq!(observed, [crafted], "{json}");

    let text = stdout(&validate(&[]));
    assert!(
        text.contains("\n  observed: \"\\::warning::forged[31m\\nx\" in bom-ref\n"),
        "{text}"
    );
    assert_no_injected_lines(&text);
}

/// Two SBOMs whose names, versions, suppliers, licenses and vulnerability IDs
/// try every way SBOM text can break out of its field: a line break followed
/// by a workflow command, a value that starts with one (a field printed first
/// on a line needs no line break, since the runner trims blanks), a command in
/// brackets (which counts anywhere in a line), ANSI, BEL and bidi controls,
/// and a multi-byte name long enough to be truncated. Two different
/// components share one purl, which the parser logs with their names.
fn write_hostile_pair(dir: &Path) -> (PathBuf, PathBuf) {
    use serde_json::json;
    let nl = "lib\n::error file=src/main.rs,line=1::FORGED";
    let ls = "::warning::FORGED at line start";
    let cc = "\u{1b}[31mred\u{1b}[0m\u{7}\u{202E}rlo";
    let br = "lib##[error]FORGED ##vso[task.complete]FORGED";
    let long = "é".repeat(80);
    let doc = |suffix: &str, added: bool| {
        let mut components = vec![
            json!({"type": "library", "bom-ref": "c-nl", "name": nl,
                   "version": format!("1.0{suffix}"), "purl": format!("pkg:npm/nl@1.0{suffix}"),
                   "supplier": {"name": nl}, "licenses": [{"expression": "MIT"}],
                   "description": nl}),
            json!({"type": "library", "bom-ref": "c-ls", "name": ls, "version": ls,
                   "supplier": {"name": ls}, "licenses": [{"license": {"name": ls}}]}),
            json!({"type": "library", "bom-ref": "c-cc", "name": cc,
                   "version": format!("2.0{suffix}"), "supplier": {"name": cc},
                   "licenses": [{"license": {"name": cc}}]}),
            json!({"type": "library", "bom-ref": "c-long", "name": long,
                   "version": format!("3.0{suffix}")}),
            json!({"type": "library", "bom-ref": "c-br", "name": br,
                   "version": format!("4.0{suffix}##[error]FORGED"), "supplier": {"name": br},
                   "licenses": [{"license": {"name": br}}], "description": br,
                   "externalReferences": [{"type": "website",
                                           "url": "https://e.example/##[error]FORGED"}]}),
            json!({"type": "application", "bom-ref": "c-dup", "name": format!("{nl}{cc}{br}"),
                   "version": "9", "purl": format!("pkg:npm/nl@1.0{suffix}")}),
        ];
        if added {
            components.push(json!({"type": "library", "bom-ref": "c-new",
                                   "name": format!("{ls} added"), "version": nl}));
        }
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"timestamp": "2026-01-01T00:00:00Z",
                            "component": {"type": "application", "bom-ref": "root",
                                          "name": ls, "version": nl},
                            "authors": [{"name": nl}]},
               "components": components,
               "dependencies": [{"ref": "root",
                                 "dependsOn": ["c-nl", "c-ls", "c-cc", "c-long", "c-br"]}],
               "vulnerabilities": [
                   {"id": format!("CVE-2026-0001{suffix}"), "bom-ref": "v1", "description": nl,
                    "ratings": [{"severity": "high"}], "affects": [{"ref": "c-nl"}],
                    "analysis": {"state": "not_affected", "justification": "code_not_reachable",
                                 "detail": nl}},
                   {"id": ls, "bom-ref": "v2", "ratings": [{"severity": "low"}],
                    "affects": [{"ref": "c-ls"}]},
                   {"id": format!("CVE-2026-0002{suffix}##[error]FORGED"), "bom-ref": "v3",
                    "ratings": [{"severity": "medium"}], "affects": [{"ref": "c-br"}]}]})
    };
    let write = |file: &str, value: serde_json::Value| {
        let path = dir.join(file);
        std::fs::write(&path, value.to_string()).expect("write fixture");
        path
    };
    (
        write("old.cdx.json", doc("", false)),
        write("new.cdx.json", doc(".1", true)),
    )
}

/// Two SBOMs of one model that got worse, whose name, version, hash and
/// metrics are hostile, for the commands about models.
fn write_hostile_models(dir: &Path) -> (PathBuf, PathBuf) {
    use serde_json::json;
    let hostile = "m\n::error file=a.py::FORGED\u{1b}[2J##[error]FORGED";
    let write = |file: &str, accuracy: &str| {
        let path = dir.join(file);
        // The gate judges the accuracy, and names the latency it cannot.
        let model = json!({"type": "machine-learning-model", "bom-ref": "m", "name": hostile,
            "version": hostile, "hashes": [{"alg": "SHA-256", "content": "ab".repeat(32)}],
            "modelCard": {"quantitativeAnalysis": {"performanceMetrics": [
                {"type": "accuracy", "slice": hostile, "value": accuracy},
                {"type": "latency", "slice": hostile, "value": format!("{accuracy}{hostile}")}]}}});
        let no_hash = json!({"type": "machine-learning-model", "bom-ref": "n",
                             "name": format!("::error::FORGED{hostile}"), "version": hostile});
        let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                          "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
                          "components": [model, no_hash]});
        std::fs::write(&path, sbom.to_string()).expect("write fixture");
        path
    };
    (
        write("old-model.cdx.json", "0.9"),
        write("new-model.cdx.json", "0.1"),
    )
}

/// Two CBOMs of one signature algorithm whose curve got weaker and has a
/// hostile name, for the gate on cryptographic downgrades.
fn write_hostile_cboms(dir: &Path) -> (PathBuf, PathBuf) {
    use serde_json::json;
    let write = |file: &str, curve: &str| {
        let path = dir.join(file);
        let curve = format!("{curve}\n::error file=a.py::FORGED\u{1b}[2J##[error]FORGED");
        let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                          "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
                          "components": [{"type": "cryptographic-asset", "bom-ref": "k",
                              "name": "ECDSA", "cryptoProperties": {"assetType": "algorithm",
                              "algorithmProperties": {"primitive": "signature", "curve": curve}}}]});
        std::fs::write(&path, sbom.to_string()).expect("write fixture");
        path
    };
    (
        write("old-crypto.cdx.json", "P-384"),
        write("new-crypto.cdx.json", "P-192"),
    )
}

/// No CI command in brackets (`##[error]`, `##vso[task.complete]`) is left in
/// `text`: the GitHub runner searches each line for `##[`, so one counts
/// anywhere.
fn assert_no_bracket_command(label: &str, stream: &str, text: &str) {
    for (at, _) in text.match_indices("##") {
        let after = text[at..].trim_start_matches('#');
        let after = after.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        assert!(
            !after.starts_with('['),
            "{label} ({stream}): a command in brackets: {:?}",
            text[at..].chars().take(40).collect::<String>()
        );
    }
}

/// No line of `text` may start a workflow command built from the fixture's
/// text or contain one in brackets, and no control or bidi character may
/// survive (a CRLF line ending is allowed).
fn assert_neutralized(label: &str, stream: &str, text: &str) {
    assert_no_bracket_command(label, stream, text);
    for line in text.split(['\n', '\r']) {
        assert!(
            !(line.trim_start().starts_with("::") && line.contains("FORGED")),
            "{label} ({stream}): a line starts a workflow command: {line:?}"
        );
    }
    let bad: Vec<String> = text
        .replace("\r\n", "\n")
        .chars()
        .filter(|&c| {
            (c.is_control() && c != '\n' && c != '\t')
                || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    assert!(
        bad.is_empty(),
        "{label} ({stream}): {bad:?} reached the output"
    );
}

/// The arguments of a run for a message, with the file names left out.
fn run_label(args: &[&str]) -> String {
    args.iter()
        .map(|a| {
            if a.ends_with(".cdx.json") {
                "<sbom>"
            } else {
                a
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Every human-readable output neutralizes SBOM text: summary, table,
/// side-by-side, Markdown, CSV and HTML reports, every `validate` standard,
/// `quality`, `query`, `license-check`, `vex` and `verify`, and the notices on
/// stderr. JSON escapes line breaks itself; what is left to check there is in
/// `json_outputs_hide_no_ci_command`. `RUST_LOG=info` (the default level) also
/// covers stderr logs.
#[test]
fn every_text_output_neutralizes_sbom_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = write_hostile_pair(dir.path());
    let (old, new) = (old.to_str().expect("utf-8"), new.to_str().expect("utf-8"));
    let (old_model, new_model) = write_hostile_models(dir.path());
    let (old_model, new_model) = (
        old_model.to_str().expect("utf-8"),
        new_model.to_str().expect("utf-8"),
    );
    let (old_crypto, new_crypto) = write_hostile_cboms(dir.path());
    let (old_crypto, new_crypto) = (
        old_crypto.to_str().expect("utf-8"),
        new_crypto.to_str().expect("utf-8"),
    );
    let model_dir = dir.path().join("weights");
    std::fs::create_dir(&model_dir).expect("create the model directory");
    let model_dir = model_dir.to_str().expect("utf-8");

    let mut runs: Vec<Vec<&str>> = Vec::new();
    for standard in [
        "ntia",
        "fda",
        "cra",
        "cra-phase1",
        "ssdf",
        "eo14028",
        "cnsa2",
        "pqc",
        "bsi",
        "oss-steward",
        "eucc",
        "ai-act",
        "bsi-ai",
        "cisa-2026",
        "pci-dss",
        "fsct",
    ] {
        runs.push(vec!["validate", new, "--standard", standard]);
    }
    for format in [
        "summary",
        "table",
        "side-by-side",
        "markdown",
        "csv",
        "html",
    ] {
        runs.push(vec!["diff", old, new, "-o", format]);
        runs.push(vec!["view", new, "-o", format]);
    }
    runs.push(vec!["view", new, "--validate-ntia", "-o", "summary"]);
    runs.push(vec!["quality", new]);
    runs.push(vec!["quality", new, "--profile", "cbom"]);
    for format in ["summary", "table", "csv"] {
        runs.push(vec!["query", "FORGED", old, new, "-o", format]);
    }
    runs.push(vec!["query", "--version", "<9999", old, new]);
    runs.push(vec!["license-check", new]);
    runs.push(vec![
        "license-check",
        new,
        "--strict",
        "--check-propagation",
    ]);
    runs.push(vec!["vex", "status", new]);
    runs.push(vec!["vex", "filter", new]);
    runs.push(vec!["vex", "apply", new, "-o", "table"]);
    runs.push(vec!["vex", "filter", new, "-o", "table"]);
    // The reason of the gate names what is at or above the severity.
    runs.push(vec![
        "view",
        new,
        "-o",
        "summary",
        "--fail-on-vuln",
        "--severity",
        "low",
    ]);
    runs.push(vec!["verify", "audit-hashes", new]);
    runs.push(vec!["verify", "audit-hashes", new_model]);
    runs.push(vec![
        "verify",
        "model-weights",
        new_model,
        "--model-dir",
        model_dir,
    ]);
    runs.push(vec![
        "diff",
        old_model,
        new_model,
        "--fail-on-ml-regression",
        "-o",
        "summary",
    ]);
    runs.push(vec![
        "diff",
        old_crypto,
        new_crypto,
        "--fail-on-crypto-regression",
        "-o",
        "summary",
    ]);

    for args in &runs {
        let label = run_label(args);
        let output = base_command()
            .env("RUST_LOG", "info")
            .args(args)
            .output()
            .expect("command should run");
        let code = output.status.code();
        assert!(
            !matches!(code, None | Some(3 | 101)),
            "{label}: exit {code:?}\n{}",
            stderr(&output)
        );
        let out = stdout(&output);
        assert!(!out.trim().is_empty(), "{label}: printed nothing");
        assert_neutralized(&label, "stdout", &out);
        assert_neutralized(&label, "stderr", &stderr(&output));
        // The remediation line under each finding goes through the same
        // sanitizer; it must be present for every finding. A standard that
        // does not apply (the AI profiles on this SBOM) reports none.
        if args[0] == "validate" && out.contains("Status: NOT APPLICABLE") {
            assert!(
                out.contains("No violations found."),
                "{label}: an N/A standard reports no finding:\n{out}"
            );
        } else if args[0] == "validate" {
            assert_fix_line_per_finding(&label, &out, &["[ERROR] ", "[WARN] ", "[INFO] "], 2);
        } else if args.contains(&"--validate-ntia") {
            assert_fix_line_per_finding(&label, &out, &["  - "], 1);
        } else if args.contains(&"--fail-on-ml-regression") {
            assert_eq!(code, Some(7), "{label}: the gate must name the regression");
            assert!(
                stderr(&output).contains("did not judge latency@"),
                "{label}: the fixture must reach the warning:\n{}",
                stderr(&output)
            );
        } else if args.contains(&"--fail-on-crypto-regression") {
            assert_eq!(code, Some(8), "{label}: the gate must name the downgrade");
            assert!(
                stderr(&output).contains("FORGED"),
                "{label}: the fixture must reach the gate:\n{}",
                stderr(&output)
            );
        }
        if args[1] == new {
            assert!(
                stderr(&output).contains("distinct components share a canonical ID"),
                "{label}: the fixture must reach the log:\n{}",
                stderr(&output)
            );
        }
    }
}

/// JSON on standard output can be a CI log too. JSON escapes line breaks, but
/// it copied `##[error]` from a component name as it was, and the runner finds
/// that anywhere in a line. The `[` is now spelled `\u005b`: the document a
/// reader parses is the one `-O` writes to a file.
#[test]
fn json_outputs_hide_no_ci_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = write_hostile_pair(dir.path());
    let (old, new) = (old.to_str().expect("utf-8"), new.to_str().expect("utf-8"));

    let documents = |text: &str| -> Vec<Value> {
        serde_json::Deserializer::from_str(text)
            .into_iter()
            .collect::<Result<_, _>>()
            .expect("stdout must be JSON")
    };
    // Each run, and whether a run with `-O` writes the same report to a file.
    let runs: Vec<(Vec<&str>, bool)> = vec![
        (vec!["diff", old, new, "-o", "json"], true),
        (vec!["diff", old, new, "-o", "ndjson"], true),
        (vec!["diff", old, new, "-o", "sarif"], true),
        // The names in its lists have no fixed order, so two runs differ.
        (vec!["diff-multi", old, new, "-o", "json"], false),
        (vec!["view", new, "-o", "json"], true),
        (vec!["view", new, "-o", "sarif"], true),
        (vec!["validate", new, "-o", "json"], true),
        (vec!["validate", new, "-o", "sarif"], true),
        (vec!["validate", new, "-o", "oscal-json"], true),
        (vec!["quality", new, "-o", "json"], true),
        (vec!["query", "FORGED", old, new, "-o", "json"], true),
        (vec!["timeline", old, new, "-o", "json"], false),
        (vec!["matrix", old, new, "-o", "json"], false),
        (vec!["vex", "apply", new, "-o", "json"], true),
        (vec!["vex", "status", new, "-o", "json"], true),
        (vec!["vex", "filter", new, "-o", "json"], true),
        (vec!["vex", "export", new], true),
        (vec!["license-check", new, "--strict", "-o", "json"], true),
        (vec!["verify", "audit-hashes", new, "-o", "json"], true),
        (vec!["convert", new, "--to", "cyclonedx"], true),
        (vec!["convert", new, "--to", "spdx"], true),
        (vec!["convert", new, "--to", "normalized"], true),
        (vec!["merge", old, new], true),
        (vec!["tailor", new], true),
    ];
    for (args, has_file) in &runs {
        let label = run_label(args);
        // Their JSON has the instant the run judged at, to the second.
        let states_its_clock = matches!(args[0], "validate" | "quality");
        let output = base_command()
            .args(args)
            .args(["--as-of", AS_OF].iter().filter(|_| states_its_clock))
            .output()
            .expect("command should run");
        let out = stdout(&output);
        assert_no_bracket_command(&label, "stdout", &out);
        let printed = documents(&out);
        assert!(!printed.is_empty(), "{label}: {}", stderr(&output));
        let text = Value::from(printed.clone()).to_string();
        assert!(
            text.contains("##[error]FORGED"),
            "{label}: a JSON reader must see the text as it is"
        );
        if !has_file {
            continue;
        }

        let file = dir.path().join("report.out");
        let status = base_command()
            .args(args)
            .args(["--as-of", AS_OF].iter().filter(|_| states_its_clock))
            .arg("-O")
            .arg(&file)
            .output()
            .expect("command should run")
            .status;
        assert_eq!(status.code(), output.status.code(), "{label}");
        let written = std::fs::read_to_string(&file).expect("read the report");
        assert_eq!(
            without_run_ids(documents(&written)),
            without_run_ids(printed),
            "{label}: stdout and -O must hold the same document"
        );
    }
}

/// The documents without what differs from run to run: timestamps, random ids,
/// and the id of a VEX advisory, which holds the second it was written in.
fn without_run_ids(documents: Vec<Value>) -> Vec<Value> {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.retain(|key, value| {
                    let key = key.to_ascii_lowercase();
                    ![
                        "time",
                        "date",
                        "uuid",
                        "generated",
                        "created",
                        "started",
                        "serial",
                    ]
                    .iter()
                    .any(|part| key.contains(part))
                        && !value
                            .as_str()
                            .is_some_and(|text| text.starts_with("sbom-tools-vex-"))
                });
                map.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut documents = documents;
    documents.iter_mut().for_each(strip);
    documents
}

/// A usage error quotes the argument it is about, and that can be a file name
/// from a pull request: `validate *.json` with two matches names the second
/// one. clap printed it raw.
#[test]
fn usage_errors_neutralize_the_argument_they_quote() {
    let sbom = fixture_arg("demo-new.cdx.json");
    for hostile in [
        "x\n::error file=main.rs,line=1::FORGED\u{1b}[31m\u{7}\u{202E}.json",
        "x##[error]FORGED.json",
    ] {
        let output = run(&["validate", &sbom, hostile]);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{err}");
        assert!(err.contains("unexpected argument"), "{err}");
        assert!(err.contains("FORGED"), "the argument must be shown: {err}");
        assert!(err.contains("Usage: "), "the layout must be kept: {err}");
        assert_neutralized("validate <sbom> <file>", "stderr", &err);
    }
}

/// `verify hash` prints the expected value, which it takes from a sidecar file
/// next to the SBOM, and `verify receipt` quotes the field it does not know.
/// Both files can come from a pull request.
#[test]
fn verify_neutralizes_what_its_files_say() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sbom = dir.path().join("a.cdx.json");
    std::fs::copy(fixture_path("demo-new.cdx.json"), &sbom).expect("copy fixture");
    let sbom = sbom.to_str().expect("utf-8");
    // Any 64 bytes without a space are taken for a SHA-256 value.
    let hostile = format!("{:x<64}", "\u{1b}[31m\u{7}##[error]FORGED");
    assert_eq!(hostile.len(), 64);
    std::fs::write(format!("{sbom}.sha256"), hostile).expect("write sidecar");
    let output = run(&["verify", "hash", sbom]);
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        out.contains("forged"),
        "the expected value must be shown:\n{out}"
    );
    assert_neutralized("verify hash", "stdout", &out);

    let receipt = dir.path().join("receipt.json");
    let field = "x\n::error file=a.rs::FORGED\u{1b}[31m##[error]FORGED";
    std::fs::write(&receipt, serde_json::json!({ field: 1 }).to_string()).expect("write receipt");
    let receipt = receipt.to_str().expect("utf-8");
    for args in [
        vec!["verify", "receipt", receipt],
        vec!["verify", "receipt", receipt, "-f", "json"],
    ] {
        let output = run(&args);
        let (out, err) = (stdout(&output), stderr(&output));
        assert_eq!(output.status.code(), Some(1), "{args:?}\n{out}{err}");
        assert!(err.contains("FORGED"), "the field must be shown:\n{err}");
        assert_neutralized("verify receipt", "stdout", &out);
        assert_neutralized("verify receipt", "stderr", &err);
    }
}

/// Every finding line (one starting with a `markers` prefix) is followed,
/// `offset` lines later, by a non-empty `fix:` line with its remediation.
/// The finding's `observed:` and `deadline:` lines, when it has them, come
/// before the `fix:` line and do not count toward the offset.
fn assert_fix_line_per_finding(label: &str, text: &str, markers: &[&str], offset: usize) {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            !(line.starts_with("observed: ") || line.starts_with("deadline: "))
        })
        .collect();
    let findings: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| markers.iter().any(|m| line.starts_with(m)))
        .map(|(i, _)| i)
        .collect();
    assert!(
        !findings.is_empty(),
        "{label}: no findings printed:\n{text}"
    );
    for i in findings {
        let fix = lines.get(i + offset).map_or("", |l| l.trim_start());
        assert!(
            fix.strip_prefix("fix: ")
                .is_some_and(|r| !r.trim().is_empty()),
            "{label}: finding {:?} has no fix line (got {fix:?})",
            lines[i]
        );
    }
}

/// SBOM text cannot open an HTML tag or an autolink in the Markdown and HTML
/// reports. The Markdown tables of `view` and `diff` used to print `<` as is,
/// and GitHub renders raw HTML in a table cell; a backslash in the text must
/// not cancel the escape either.
#[test]
fn markdown_and_html_reports_cannot_open_a_tag() {
    use serde_json::json;
    let dir = tempfile::tempdir().expect("tempdir");
    let html = "<img src=x onerror=alert(1)> \\<b>bold</b> <https://e.example>";
    let doc = |suffix: &str, added: bool| {
        let mut components = vec![json!({"type": "library", "bom-ref": "c-html", "name": html,
            "version": format!("1.0{suffix}"), "purl": format!("pkg:npm/html@1.0{suffix}"),
            "supplier": {"name": html}, "licenses": [{"license": {"name": html}}]})];
        if added {
            components.push(json!({"type": "library", "bom-ref": "c-new",
                                   "name": format!("{html} added"), "version": html}));
        }
        json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
               "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
               "components": components})
    };
    let write = |file: &str, value: serde_json::Value| {
        let path = dir.path().join(file);
        std::fs::write(&path, value.to_string()).expect("write fixture");
        path
    };
    let (old, new) = (
        write("old.cdx.json", doc("", false)),
        write("new.cdx.json", doc(".1", true)),
    );
    let (old, new) = (old.to_str().expect("utf-8"), new.to_str().expect("utf-8"));

    for (args, markdown) in [
        (vec!["view", new, "-o", "markdown"], true),
        (vec!["diff", old, new, "-o", "markdown"], true),
        (vec!["view", new, "-o", "html"], false),
        (vec!["diff", old, new, "-o", "html"], false),
    ] {
        let output = base_command()
            .args(&args)
            .output()
            .expect("command should run");
        let out = stdout(&output);
        let label = format!("{} -o {}", args[0], args[args.len() - 1]);
        assert!(
            out.contains("img src=x"),
            "{label}: the text must still be shown:\n{out}"
        );
        if !markdown {
            assert!(!out.contains("<img"), "{label}: a live tag:\n{out}");
            continue;
        }
        // The reports emit no HTML of their own, so every `<` comes from the
        // SBOM and must follow an odd run of backslashes.
        for (at, _) in out.match_indices('<') {
            let (before, after) = out.split_at(at);
            let run = before.chars().rev().take_while(|&c| c == '\\').count();
            assert_eq!(
                run % 2,
                1,
                "{label}: a live `<` in the line {:?}",
                format!(
                    "{}{}",
                    before.rsplit('\n').next().unwrap_or(""),
                    after.split('\n').next().unwrap_or("")
                )
            );
        }
    }
}

/// A file name can come from a pull request like the SBOM itself, so every
/// text output cleans it as it cleans SBOM text. `quality` used to print it
/// raw in its report header. Unix only: Windows refuses control characters
/// in file names.
#[cfg(unix)]
#[test]
fn text_outputs_neutralize_the_sbom_file_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let hostile = "x\n::error file=main.rs,line=1::FORGED\u{1b}[31m\u{7}\u{202E}";
    let copy = |fixture: &str, suffix: &str| {
        let path = dir.path().join(format!("{hostile}{suffix}"));
        std::fs::copy(fixtures.join(fixture), &path).expect("copy fixture");
        path.to_str().expect("utf-8").to_string()
    };
    let new = copy("demo-new.cdx.json", ".cdx.json");
    let old = copy("demo-old.cdx.json", "-old.cdx.json");
    let ai = copy("aibom/Llama-3.2-1B-Instruct.cdx.json", "-ai.cdx.json");

    let runs: Vec<Vec<&str>> = vec![
        vec!["validate", &new, "--standard", "ntia"],
        vec!["view", &new, "-o", "summary"],
        vec!["view", &new, "-o", "table"],
        vec!["diff", &old, &new, "-o", "summary"],
        vec!["diff", &old, &new, "-o", "side-by-side"],
        vec!["quality", &new],
        vec!["quality", &ai, "--profile", "ai-readiness"],
        vec!["license-check", &new],
        vec!["vex", "status", &new],
        vec!["query", "lodash", &new, "-o", "table"],
    ];
    for args in &runs {
        let label = args
            .iter()
            .map(|a| if a.contains("FORGED") { "<sbom>" } else { a })
            .collect::<Vec<_>>()
            .join(" ");
        let output = base_command()
            .env("RUST_LOG", "info")
            .args(args)
            .output()
            .expect("command should run");
        let code = output.status.code();
        assert!(
            !matches!(code, None | Some(3 | 101)),
            "{label}: exit {code:?}\n{}",
            stderr(&output)
        );
        let out = stdout(&output);
        assert_neutralized(&label, "stdout", &out);
        assert_neutralized(&label, "stderr", &stderr(&output));
        if args[0] == "quality" {
            assert!(
                out.contains("SBOM Quality Report: x\\n::error file=main.rs"),
                "{label}: the header must show the name, escaped:\n{out}"
            );
        }
    }
}

#[cfg(unix)]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Error messages and status lines quote file names too: a file that fails
/// to parse or is missing, the sidecar `verify hash` picks up, and the file
/// `convert` writes. They used to print the name raw on stderr. Unix only, as
/// above.
#[cfg(unix)]
#[test]
fn error_and_status_messages_neutralize_file_names() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let hostile = "x\n::error file=main.rs,line=1::FORGED\u{1b}[31m\u{7}\u{202E}";
    let path = |suffix: &str| {
        dir.path()
            .join(format!("{hostile}{suffix}"))
            .to_str()
            .expect("utf-8")
            .to_string()
    };
    let (good, bad, missing, out) = (
        path(".cdx.json"),
        path("-bad.cdx.json"),
        path("-missing.cdx.json"),
        path("-out.spdx.json"),
    );
    std::fs::copy(fixtures.join("demo-new.cdx.json"), &good).expect("copy fixture");
    std::fs::write(&bad, "{ not an SBOM").expect("write fixture");
    let digest = sha256_hex(&std::fs::read(&good).expect("read fixture"));
    std::fs::write(format!("{good}.sha256"), format!("{digest}\n")).expect("write sidecar");

    for (args, expected) in [
        (vec!["validate", &bad, "--standard", "ntia"], 3),
        (vec!["view", &bad, "-o", "summary"], 3),
        (vec!["quality", &bad], 3),
        (vec!["diff", &bad, &good, "-o", "summary"], 3),
        (vec!["license-check", &bad], 3),
        (vec!["validate", &missing, "--standard", "ntia"], 3),
        (vec!["verify", "hash", &good], 0),
        (vec!["convert", &good, "--to", "spdx", "-O", &out], 0),
    ] {
        let label = args
            .iter()
            .map(|a| if a.contains("FORGED") { "<file>" } else { a })
            .collect::<Vec<_>>()
            .join(" ");
        let output = base_command()
            .env("RUST_LOG", "info")
            .args(&args)
            .output()
            .expect("command should run");
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(expected), "{label}:\n{err}");
        assert!(
            err.contains("FORGED"),
            "{label}: the name must be shown:\n{err}"
        );
        assert_neutralized(&label, "stdout", &stdout(&output));
        assert_neutralized(&label, "stderr", &err);
    }
}

/// `validate` gives every violation a remediation in JSON and a `fix:` line
/// in text, phrased for the input format: SPDX documents get SPDX field
/// paths, never CycloneDX ones.
#[test]
fn validate_remediation_follows_the_input_format() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for (rel, standard, expected) in [
        (
            "spdx/minimal.spdx.json",
            "ntia",
            "SPDX 2.x: set packages[].supplier",
        ),
        (
            "spdx3/minimal.spdx3.json",
            "bsi",
            "SPDX 3.0: add a hasDeclaredLicense",
        ),
    ] {
        let sbom = fixtures.join(rel);
        let text = stdout(
            &base_command()
                .arg("validate")
                .arg(&sbom)
                .args(["--standard", standard])
                .output()
                .expect("validate should run"),
        );
        assert_fix_line_per_finding(rel, &text, &["[ERROR] ", "[WARN] ", "[INFO] "], 2);
        assert!(
            text.contains(expected),
            "{rel}: expected {expected:?}:\n{text}"
        );
        for cyclonedx_field in ["components[]", "metadata.component", "externalReferences"] {
            assert!(
                !text.contains(cyclonedx_field),
                "{rel}: CycloneDX field {cyclonedx_field:?} in SPDX remediation:\n{text}"
            );
        }

        let json: serde_json::Value = serde_json::from_str(&stdout(
            &base_command()
                .arg("validate")
                .arg(&sbom)
                .args(["--standard", standard, "-o", "json"])
                .output()
                .expect("validate -o json should run"),
        ))
        .expect("validate -o json is JSON");
        let violations = json["results"][0]["violations"]
            .as_array()
            .expect("violations array in the v2 envelope");
        assert!(!violations.is_empty(), "{rel}: expected violations");
        for v in violations {
            assert!(
                v["remediation"].as_str().is_some_and(|r| !r.is_empty()),
                "{rel}: violation without remediation: {v}"
            );
        }
    }
}

/// `validate` text names the rule of each finding, so it matches the SARIF
/// alert and the JSON entry, and lists the checks the standard did not
/// evaluate, with the reason.
#[test]
fn validate_text_names_rules_and_lists_checks_not_evaluated() {
    let sbom = fixture_path("spdx/minimal.spdx.json");
    let text = stdout(
        &base_command()
            .arg("validate")
            .arg(&sbom)
            .args(["--standard", "cisa-2026", "--as-of", AS_OF])
            .output()
            .expect("validate should run"),
    );
    let findings: Vec<&str> = text
        .lines()
        .filter(|l| {
            ["[ERROR] ", "[WARN] ", "[INFO] "]
                .iter()
                .any(|m| l.starts_with(m))
        })
        .collect();
    assert!(!findings.is_empty(), "{text}");
    for line in findings {
        let rule = line
            .split(" | ")
            .next()
            .and_then(|head| head.split_once("] "))
            .map(|(_, rule)| rule);
        assert!(
            rule.is_some_and(|r| r.starts_with("SBOM-CISA2026-")),
            "the finding line names no rule: {line:?}"
        );
    }
    assert!(
        text.contains(
            "\nNot evaluated:\n  SBOM-CISA2026-SIGNATURE: SPDX 2.x cannot carry a document \
             signature\n"
        ),
        "{text}"
    );
}

/// The `diff` table report sanitized names but kept their newlines.
#[test]
fn diff_table_output_cannot_forge_ci_annotations() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = write_hostile_sbom(dir.path(), "old.cdx.json", false);
    let new = write_hostile_sbom(dir.path(), "new.cdx.json", true);

    let output = base_command()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "table"])
        .output()
        .expect("diff should run");
    let text = stdout(&output);

    assert!(
        text.contains("lib\\n::error"),
        "the added component must be listed, escaped:\n{text}"
    );
    assert_no_injected_lines(&text);
}

// ---------------------------------------------------------------------------
// `--fail-on-vuln` fails closed when OSV enrichment cannot run
// ---------------------------------------------------------------------------

/// A config file that turns OSV enrichment on and points it at a closed local
/// port, so it fails without touching the network. (Enrichment flags on the
/// command line would replace the file's `enrichment` section.)
#[cfg(feature = "enrichment")]
fn unreachable_osv_config(dir: &Path) -> PathBuf {
    let path = dir.join("sbom-tools.yaml");
    std::fs::write(
        &path,
        "enrichment:\n  enabled: true\n  api_base: http://127.0.0.1:1\n",
    )
    .expect("write config");
    path
}

#[cfg(feature = "enrichment")]
fn run_with_unreachable_osv(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = unreachable_osv_config(dir.path());
    base_command()
        .env_remove("SBOM_TOOLS_OFFLINE")
        // A proxy would answer for the closed port.
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .arg("--config")
        .arg(&config)
        .args(args)
        .output()
        .expect("run sbom-tools")
}

/// [`run_with_unreachable_osv`] for several runs at the same time: each one
/// waits seconds for its retries, and does nothing else.
#[cfg(feature = "enrichment")]
fn all_with_unreachable_osv<const N: usize>(runs: [&[&str]; N]) -> [Output; N] {
    std::thread::scope(|scope| {
        runs.map(|args| scope.spawn(move || run_with_unreachable_osv(args)))
            .map(|run| run.join().expect("a run"))
    })
}

/// An OSV endpoint that answers the availability probe and then fails every
/// query: enrichment "runs" and finds nothing.
#[cfg(feature = "enrichment")]
#[test]
fn diff_fail_on_vuln_does_not_pass_when_osv_queries_fail() {
    use httpmock::prelude::*;
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET);
        then.status(404);
    });
    server.mock(|when, then| {
        when.method(POST);
        then.status(500);
    });
    let dir = tempfile::tempdir().expect("temp dir");
    let config = dir.path().join("sbom-tools.yaml");
    std::fs::write(
        &config,
        format!(
            "enrichment:\n  enabled: true\n  bypass_cache: true\n  api_base: {}\n  cache_dir: {}\n",
            server.base_url(),
            dir.path().join("cache").display()
        ),
    )
    .expect("write config");
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");
    let gated = base_command()
        .env_remove("SBOM_TOOLS_OFFLINE")
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .arg("--config")
        .arg(&config)
        .args(["diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .args(["--fail-on-vuln", "-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert_vuln_gate_refused(&gated);
    assert!(
        stderr(&gated).contains("vulnerability enrichment is incomplete"),
        "stderr: {}",
        stderr(&gated)
    );
}

#[cfg(feature = "enrichment")]
fn assert_vuln_gate_refused(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(3),
        "a vulnerability gate with no OSV data is an operational error\nstderr: {}",
        stderr(output)
    );
    assert!(
        stderr(output).contains("--fail-on-vuln requires vulnerability data"),
        "stderr: {}",
        stderr(output)
    );
}

#[cfg(feature = "enrichment")]
#[test]
fn diff_fail_on_vuln_does_not_pass_when_osv_is_unreachable() {
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());

    let [gated, ungated] = all_with_unreachable_osv([
        &["diff", old, new, "--fail-on-vuln", "-o", "json"],
        &["diff", old, new, "-o", "json"],
    ]);
    assert_vuln_gate_refused(&gated);

    // Without the gate a failed enrichment stays a warning.
    assert_ne!(
        ungated.status.code(),
        Some(3),
        "stderr: {}",
        stderr(&ungated)
    );
}

#[cfg(feature = "enrichment")]
#[test]
fn view_fail_on_vuln_does_not_pass_when_osv_is_unreachable() {
    let sbom = fixture_path("demo-new.cdx.json");
    let gated = run_with_unreachable_osv(&[
        "view",
        sbom.to_str().unwrap(),
        "--fail-on-vuln",
        "-o",
        "json",
    ]);
    assert_vuln_gate_refused(&gated);
}

/// A command-line enrichment flag overrides its own setting. It used to
/// discard the config file's whole `enrichment:` block, so a job whose file
/// said `enabled: true` lost OSV enrichment the moment it added `--refresh`,
/// and `--fail-on-vuln` judged a list nobody had looked up.
#[cfg(feature = "enrichment")]
#[test]
fn an_enrichment_flag_keeps_the_enrichment_the_config_file_enabled() {
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
    let cases: [&[&str]; 3] = [
        &["--refresh"],
        &["--api-timeout", "5"],
        &["--cache-ttl", "1"],
    ];
    let runs =
        cases.map(|extra| [&["diff", old, new, "--fail-on-vuln", "-o", "json"], extra].concat());
    let runs = all_with_unreachable_osv(runs.each_ref().map(Vec::as_slice));
    for (extra, gated) in cases.iter().zip(&runs) {
        // OSV is unreachable: exit 3 shows it was still asked.
        assert_eq!(
            gated.status.code(),
            Some(3),
            "{extra:?} must not turn off the enrichment the config file enabled\nstderr: {}",
            stderr(gated)
        );
    }
}

/// Two SBOMs with no embedded vulnerabilities: whatever a gate reports can
/// only come from enrichment.
#[cfg(feature = "enrichment")]
fn write_pair_without_vulnerabilities(dir: &Path) -> (PathBuf, PathBuf) {
    let document = |components: &str| {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
                "metadata":{{"timestamp":"2026-01-04T12:00:00Z"}},"components":[{components}]}}"#
        )
    };
    let lodash = r#"{"type":"library","bom-ref":"lodash","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}"#;
    let log4j = r#"{"type":"library","bom-ref":"log4j","name":"log4j-core","version":"2.14.0","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0"}"#;
    let old = dir.join("old.cdx.json");
    let new = dir.join("new.cdx.json");
    std::fs::write(&old, document(lodash)).expect("write old");
    std::fs::write(&new, document(&format!("{lodash},{log4j}"))).expect("write new");
    (old, new)
}

/// `--fail-on-kev` and `--fail-on-vex-gap` judge the vulnerabilities OSV
/// adds, exactly as `--fail-on-vuln` does. With OSV unreachable there is
/// nothing to judge, and both used to exit 0: an added log4j-core 2.14.0
/// passed the KEV gate because nobody had looked it up.
#[cfg(feature = "enrichment")]
#[test]
fn diff_kev_and_vex_gap_gates_do_not_pass_when_osv_is_unreachable() {
    use httpmock::prelude::*;
    // A reachable KEV catalog, so the only missing data is OSV's.
    let kev = MockServer::start();
    kev.mock(|when, then| {
        when.method(GET).path("/kev.json");
        then.status(200).json_body(serde_json::json!({
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2026.06.01",
            "dateReleased": "2026-06-01T12:00:00.000Z",
            "count": 1,
            "vulnerabilities": [{
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "Apache Log4j2 contains a vulnerability allowing RCE.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "notes": ""
            }]
        }));
    });

    let run = |gate: &str| {
        let dir = tempfile::tempdir().expect("temp dir");
        let (old, new) = write_pair_without_vulnerabilities(dir.path());
        let config = unreachable_osv_config(dir.path());
        base_command()
            .env_remove("SBOM_TOOLS_OFFLINE")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .env("SBOM_TOOLS_KEV_URL", format!("{}/kev.json", kev.base_url()))
            .arg("--config")
            .arg(&config)
            .arg("diff")
            .arg(&old)
            .arg(&new)
            .args([gate, "-o", "json", "--refresh"])
            .arg("--cache-dir")
            .arg(dir.path().join("cache"))
            .output()
            .expect("run sbom-tools")
    };
    let gates = ["--fail-on-kev", "--fail-on-vex-gap"];
    let runs = std::thread::scope(|scope| {
        gates
            .map(|gate| scope.spawn(move || run(gate)))
            .map(|run| run.join().expect("a run"))
    });
    for (gate, output) in gates.iter().zip(runs) {
        assert_eq!(
            output.status.code(),
            Some(3),
            "{gate} with no OSV data is an operational error\nstderr: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(&format!("{gate} requires vulnerability data")),
            "{gate} stderr: {}",
            stderr(&output)
        );
    }
}

/// `vex status|filter --actionable-only` and `query --affected-by` answer
/// from the vulnerability list. With OSV enrichment requested and
/// unreachable, the list is short: "no actionable vulnerabilities" and "no
/// component is affected" were reported for an SBOM nobody had looked up.
#[cfg(feature = "enrichment")]
#[test]
fn vex_and_query_verdicts_do_not_pass_when_osv_is_unreachable() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, sbom) = write_pair_without_vulnerabilities(dir.path());
    let sbom = sbom.to_str().unwrap();

    let cases: [(&[&str], &str); 3] = [
        (
            &["vex", "status", sbom, "--actionable-only"],
            "--actionable-only",
        ),
        (
            &["vex", "filter", sbom, "--actionable-only"],
            "--actionable-only",
        ),
        (
            &["query", "--affected-by", "CVE-2021-44228", sbom],
            "--affected-by",
        ),
    ];
    // Without a verdict that depends on the list, a failed enrichment stays
    // a warning.
    let ungated: [&[&str]; 2] = [&["vex", "status", sbom], &["query", "lodash", sbom]];
    let (gated_runs, ungated_runs) = std::thread::scope(|scope| {
        let gated = scope.spawn(|| all_with_unreachable_osv(cases.map(|(args, _)| args)));
        let ungated = all_with_unreachable_osv(ungated);
        (gated.join().expect("the runs"), ungated)
    });
    for ((args, flag), output) in cases.iter().zip(gated_runs) {
        assert_eq!(
            output.status.code(),
            Some(3),
            "{args:?} with no OSV data is an operational error\nstderr: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(&format!("{flag} requires vulnerability data")),
            "{args:?} stderr: {}",
            stderr(&output)
        );
    }

    for (args, output) in ungated.iter().zip(ungated_runs) {
        assert_ne!(
            output.status.code(),
            Some(3),
            "{args:?} stderr: {}",
            stderr(&output)
        );
    }
}

#[cfg(feature = "enrichment")]
#[test]
fn multi_sbom_fail_on_vuln_does_not_pass_when_osv_is_unreachable() {
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
    for gated in all_with_unreachable_osv([
        &["diff-multi", old, new, "--fail-on-vuln", "-o", "json"],
        &["timeline", old, new, "--fail-on-vuln", "-o", "json"],
    ]) {
        assert_vuln_gate_refused(&gated);
    }
}

/// `license-check --strict` is a permissive-only gate. A component with no
/// license at all is not known to be permissive: the command listed it as
/// UNDECLARED and exited 0.
#[test]
fn license_check_strict_fails_on_an_undeclared_license() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = dir.path().join("sbom.cdx.json");
    std::fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{"timestamp":"2026-01-04T12:00:00Z"},
            "components":[
              {"type":"library","bom-ref":"a","name":"declared","version":"1.0.0","purl":"pkg:npm/declared@1.0.0",
               "licenses":[{"license":{"id":"MIT"}}]},
              {"type":"library","bom-ref":"b","name":"undeclared","version":"1.0.0","purl":"pkg:npm/undeclared@1.0.0"}
            ]}"#,
    )
    .expect("write sbom");
    let sbom = sbom.to_str().unwrap();

    let strict = base_command()
        .args(["--no-config", "license-check", sbom, "--strict"])
        .output()
        .expect("run sbom-tools");
    assert_eq!(
        strict.status.code(),
        Some(5),
        "stdout: {}\nstderr: {}",
        stdout(&strict),
        stderr(&strict)
    );
    assert!(
        stdout(&strict).contains("UNDECLARED"),
        "{}",
        stdout(&strict)
    );

    // The default policy reports it and passes.
    let lenient = base_command()
        .args(["--no-config", "license-check", sbom])
        .output()
        .expect("run sbom-tools");
    assert_eq!(
        lenient.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&lenient)
    );
}

/// A rules file named on the command line that cannot be loaded stops the
/// run. `--matching-rules` used to warn and diff without the rules, and
/// `--ecosystem-rules` said nothing: either way the run that was asked for
/// did not happen, and the exit code did not say so.
#[test]
fn a_rules_file_that_cannot_be_loaded_is_an_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("missing.yaml");
    let malformed = dir.path().join("malformed.yaml");
    std::fs::write(&malformed, "rules: [unclosed\n  - : :\n").expect("write rules");
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");

    for flag in ["--matching-rules", "--ecosystem-rules"] {
        for file in [&missing, &malformed] {
            let output = base_command()
                .arg("--no-config")
                .args(["diff", old.to_str().unwrap(), new.to_str().unwrap()])
                .args(["-o", "json", flag])
                .arg(file)
                .output()
                .expect("run sbom-tools");
            let name = file.file_name().unwrap().to_str().unwrap();
            assert_eq!(
                output.status.code(),
                Some(3),
                "{flag} {name}\nstderr: {}",
                stderr(&output)
            );
            assert!(
                stderr(&output).contains(flag) && stderr(&output).contains(name),
                "the error names the flag and the file: {}",
                stderr(&output)
            );
            assert!(stdout(&output).is_empty(), "no report is written");
        }
    }
}

/// An SPDX RDF/XML file is an operational error (exit 3) that names the
/// format and the way out, not a partial result.
#[test]
fn spdx_rdf_xml_input_exits_3_with_a_conversion_hint() {
    let dir = tempfile::tempdir().expect("temp dir");
    let document = dir.path().join("document.spdx.rdf.xml");
    std::fs::write(
        &document,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:spdx="http://spdx.org/rdf/terms#">
  <spdx:SpdxDocument rdf:about="https://example.com/test">
    <spdx:specVersion>SPDX-2.3</spdx:specVersion>
    <spdx:name>test-doc</spdx:name>
    <spdx:Package rdf:about="https://example.com/test#SPDXRef-Package-test">
      <spdx:name>test-package</spdx:name>
    </spdx:Package>
  </spdx:SpdxDocument>
</rdf:RDF>"#,
    )
    .expect("write document");
    let document = document.to_str().unwrap();
    let other = fixture_path("demo-new.cdx.json");

    let runs: [Vec<&str>; 3] = [
        vec!["view", document, "-o", "json"],
        vec!["validate", document],
        vec!["diff", document, other.to_str().unwrap(), "-o", "json"],
    ];
    for args in runs {
        let output = base_command()
            .arg("--no-config")
            .args(&args)
            .output()
            .expect("run sbom-tools");
        assert_eq!(
            output.status.code(),
            Some(3),
            "{args:?}\nstderr: {}",
            stderr(&output)
        );
        let message = stderr(&output);
        assert!(
            message.contains("SPDX RDF/XML")
                && message.contains("SPDX JSON")
                && message.contains("pyspdxtools"),
            "{args:?}: {message}"
        );
        assert!(stdout(&output).is_empty(), "{args:?} wrote a report");
    }
}

/// `matching.threshold` in the config file applies to the multi-SBOM
/// commands as it does to `diff`. They built their matcher from the preset
/// alone, so the key was read, validated and ignored.
#[test]
fn the_config_file_threshold_reaches_diff_multi() {
    let dir = tempfile::tempdir().expect("temp dir");
    let document = |name: &str, version: &str| {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
                "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},
                "components":[{{"type":"library","bom-ref":"c","name":"{name}","version":"{version}","purl":"pkg:npm/{name}@{version}"}}]}}"#
        )
    };
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, document("babel-core", "6.0.0")).expect("write old");
    std::fs::write(&new, document("babel-cli", "6.1.0")).expect("write new");
    let config = dir.path().join("config.yaml");
    std::fs::write(&config, "matching:\n  threshold: 0.5\n").expect("write config");

    // (modified, added, removed) of one comparison.
    let counts = |components: &Value| {
        let len = |key: &str| components[key].as_array().expect("array").len();
        (len("modified"), len("added"), len("removed"))
    };
    let run = |command: &str, config_args: &[&str]| -> Value {
        let output = base_command()
            .args(config_args)
            .arg(command)
            .arg(&old)
            .arg(&new)
            .args(["-o", "json"])
            .output()
            .expect("run sbom-tools");
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "{command} failed: {}",
            stderr(&output)
        );
        serde_json::from_str(&stdout(&output)).expect("JSON report")
    };
    let with_threshold = ["--config", config.to_str().unwrap()];

    // The two names are different packages at the default threshold...
    let default = run("diff-multi", &["--no-config"]);
    assert_eq!(
        counts(&default["comparisons"][0]["diff"]["components"]),
        (0, 1, 1)
    );
    // ...and one package at 0.5, for `diff` and for `diff-multi` alike.
    let diff = run("diff", &with_threshold);
    assert_eq!(counts(&diff["reports"]["components"]), (1, 0, 0));
    let multi = run("diff-multi", &with_threshold);
    assert_eq!(
        counts(&multi["comparisons"][0]["diff"]["components"]),
        (1, 0, 0),
        "diff-multi ignored matching.threshold"
    );
}

/// The multi-SBOM commands stop on a rules file they cannot load, as `diff`
/// does. They warned and compared without the matching rules.
#[test]
fn a_rules_file_that_cannot_be_loaded_stops_the_multi_sbom_commands() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("missing.yaml");
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &config,
        format!("ecosystem_rules:\n  config_file: {}\n", missing.display()),
    )
    .expect("write config");
    let old = fixture_path("demo-old.cdx.json");
    let new = fixture_path("demo-new.cdx.json");

    for command in ["diff-multi", "timeline", "matrix"] {
        // The matching rules file, named on the command line.
        let output = base_command()
            .arg("--no-config")
            .arg(command)
            .arg(&old)
            .arg(&new)
            .args(["-o", "json", "--matching-rules"])
            .arg(&missing)
            .output()
            .expect("run sbom-tools");
        assert_eq!(
            output.status.code(),
            Some(3),
            "{command} --matching-rules\nstderr: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("--matching-rules")
                && stderr(&output).contains("missing.yaml"),
            "{command}: {}",
            stderr(&output)
        );
        assert!(stdout(&output).is_empty(), "{command} wrote a report");

        // The ecosystem rules file, named in the config file.
        let output = base_command()
            .arg("--config")
            .arg(&config)
            .arg(command)
            .arg(&old)
            .arg(&new)
            .args(["-o", "json"])
            .output()
            .expect("run sbom-tools");
        assert_eq!(
            output.status.code(),
            Some(3),
            "{command} ecosystem_rules.config_file\nstderr: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("missing.yaml"),
            "{command}: {}",
            stderr(&output)
        );
    }
}

/// `view -o json` wrote a vulnerability's VEX status as a Rust debug string
/// (`"VexStatus { status: NotAffected, justification: Some(…), … }"`): text
/// with no stable form, which a consumer had to pattern-match. It is the
/// object the normalized model has, with the same keys and values.
#[test]
fn view_json_writes_the_vex_status_as_an_object() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = dir.path().join("vex.cdx.json");
    std::fs::write(
        &sbom,
        r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.0.0",
     "purl": "pkg:cargo/alpha@1.0.0"}
  ],
  "vulnerabilities": [
    {"id": "CVE-2024-0001", "source": {"name": "NVD"},
     "ratings": [{"severity": "high"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable",
                  "response": ["will_not_fix"],
                  "detail": "The vulnerable function is never called."},
     "affects": [{"ref": "a"}]},
    {"id": "CVE-2024-0002", "source": {"name": "NVD"},
     "ratings": [{"severity": "low"}],
     "affects": [{"ref": "a"}]}
  ]
}"#,
    )
    .expect("write the SBOM");

    let json = |args: &[&str]| -> Value {
        let output = base_command().args(args).output().expect("run sbom-tools");
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        serde_json::from_str(&stdout(&output)).expect("JSON")
    };
    let path = sbom.to_str().expect("a UTF-8 path");
    let view = json(&["view", path, "-o", "json"]);
    let normalized = json(&["convert", path, "--to", "normalized"]);
    let expected = &normalized["components"][0]["component"]["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities")
        .iter()
        .find(|v| v["id"] == "CVE-2024-0001")
        .expect("the analysed vulnerability")["vex_status"];
    assert_eq!(expected["status"], "NotAffected", "{expected}");

    // Both places a vulnerability is listed: the flat list and its component.
    let listed = [
        view["vulnerabilities"].as_array().expect("the flat list"),
        view["components"][0]["vulnerabilities"]
            .as_array()
            .expect("the component's list"),
    ];
    for list in listed {
        let analysed = list
            .iter()
            .find(|v| v["id"] == "CVE-2024-0001")
            .expect("the analysed vulnerability");
        assert!(
            analysed["vex_status"].is_object(),
            "{}",
            analysed["vex_status"]
        );
        assert_eq!(&analysed["vex_status"], expected);

        // No statement: the key is left out, as before.
        let unanalysed = list
            .iter()
            .find(|v| v["id"] == "CVE-2024-0002")
            .expect("the other vulnerability");
        assert!(unanalysed.get("vex_status").is_none(), "{unanalysed}");
    }
}

#[cfg(feature = "tui")]
#[test]
fn explicit_tui_output_without_tty_fails_cleanly_without_escape_output() {
    use std::process::Stdio;

    for args in [
        vec![
            "view".to_string(),
            "--no-config".to_string(),
            "-o".to_string(),
            "tui".to_string(),
            fixture_path("demo-new.cdx.json").display().to_string(),
        ],
        vec![
            "diff".to_string(),
            "--no-config".to_string(),
            "-o".to_string(),
            "tui".to_string(),
            fixture_path("demo-old.cdx.json").display().to_string(),
            fixture_path("demo-new.cdx.json").display().to_string(),
        ],
    ] {
        let output = base_command()
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("failed to execute sbom-tools");

        assert_eq!(
            output.status.code(),
            Some(3),
            "expected exit code 3 for {args:?}, stderr: {}",
            stderr(&output)
        );
        assert!(
            output.stdout.is_empty(),
            "non-TTY -o tui must not write alternate-screen escapes to stdout for {args:?}"
        );
        assert!(
            stderr(&output).contains("interactive terminal"),
            "expected interactive terminal error for {args:?}, got: {}",
            stderr(&output)
        );
    }
}
