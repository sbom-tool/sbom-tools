//! What a run says on stderr: with `--quiet`, only warnings, errors and the
//! reason a gate failed.
//!
//! `view`, `quality`, `validate`, `query` and the multi-SBOM commands went on
//! logging under `-q`. And `--fail-on-vuln`, `--fail-on-change` and most other
//! gates ended a run with their exit code and no word about what they found.

use super::sandbox::{LODASH, LOG4J, LOG4SHELL, Sandbox};

/// `quality` has a tip for an SBOM with a model.
const MODEL: &str =
    r#"{"type":"machine-learning-model","bom-ref":"model","name":"model","version":"1.0"}"#;

fn sandbox() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.sbom_of("2026-01-01", "a.cdx.json", &[LODASH], "");
    sandbox.sbom_of("2026-02-01", "b.cdx.json", &[LODASH, LOG4J], LOG4SHELL);
    sandbox.sbom("models/model.cdx.json", &[MODEL], "");
    sandbox
}

/// Commands that report on SBOMs, and log while they do.
const LOGGING: &[&[&str]] = &[
    &["diff", "a.cdx.json", "b.cdx.json", "-o", "summary"],
    &["view", "b.cdx.json", "-o", "summary"],
    &["view", "b.cdx.json", "-o", "json", "-O", "view.json"],
    &["quality", "b.cdx.json"],
    &["quality", "models/model.cdx.json"],
    &["query", "lodash", "a.cdx.json", "b.cdx.json"],
    &["diff-multi", "a.cdx.json", "b.cdx.json", "-o", "json"],
    &["timeline", "a.cdx.json", "b.cdx.json", "-o", "json"],
    &["matrix", "a.cdx.json", "b.cdx.json", "-o", "json"],
    &["convert", "a.cdx.json", "--to", "spdx", "-O", "a.spdx.json"],
    &["cra-docs", "b.cdx.json", "-O", "dossier", "--force"],
    &["watch", "--dir", ".", "--dry-run"],
];

/// Commands that only confirm what they wrote.
const CONFIRMING: &[&[&str]] = &[
    &["tailor", "a.cdx.json", "-O", "tailored.json"],
    &["merge", "a.cdx.json", "b.cdx.json", "-O", "merged.json"],
    &["config-schema", "-O", "schema.json"],
    &["config", "show"],
    &["config", "check"],
];

#[test]
fn a_quiet_run_says_nothing_on_stderr() {
    let sandbox = sandbox();
    for args in LOGGING.iter().chain(CONFIRMING) {
        let normal = sandbox.run(args);
        assert_eq!(normal.code, Some(0), "{args:?}: {}", normal.stderr);
        assert!(!normal.stderr.is_empty(), "{args:?} has nothing to hide");

        let quiet = sandbox.run(&[&["-q"], *args].concat());
        assert_eq!(quiet.code, Some(0), "{args:?}: {}", quiet.stderr);
        assert_eq!(quiet.stderr, "", "{args:?}");
    }
}

/// `behavior.quiet` in the config file is the same as `-q`, and `-v` on the
/// command line wins over it.
#[test]
fn quiet_in_the_config_file_is_quiet_and_verbose_wins() {
    let sandbox = sandbox();
    sandbox.write(".sbom-tools.yaml", "behavior:\n  quiet: true\n");
    for args in LOGGING {
        assert_eq!(sandbox.run(args).stderr, "", "{args:?}");
        let verbose = sandbox.run(&[&["-v"], *args].concat());
        assert!(!verbose.stderr.is_empty(), "{args:?} -v");
    }
    // A file must not hide that it is the one in use.
    let show = sandbox.run(&["config", "show"]);
    assert!(show.stderr.contains(".sbom-tools.yaml"), "{}", show.stderr);
}

/// A result that can be wrong is no progress message.
#[test]
fn a_quiet_run_still_warns() {
    let sandbox = sandbox();
    let run = sandbox.run(&["-q", "timeline", "b.cdx.json", "a.cdx.json", "-o", "json"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stderr
            .contains("Warning: SBOM document timestamps are not in chronological order"),
        "{}",
        run.stderr
    );
}

/// Every gate says which one it is and what it found, in one line, whatever
/// the report is and also under `-q`.
#[test]
fn a_gate_that_fails_says_why() {
    let sandbox = sandbox();
    let log4shell = "CVE-2021-44228 in log4j-core 2.14.1";
    let (a, b) = ("a.cdx.json", "b.cdx.json");
    let gates: &[(&[&str], i32, &str)] = &[
        (
            &["diff", a, b, "-o", "json", "--fail-on-vuln"],
            2,
            &format!("Vulnerability gate: 1 vulnerability introduced: {log4shell}"),
        ),
        (
            &["diff", a, b, "-o", "json", "--fail-on-change"],
            1,
            "Change gate: 2 changes: 1 component added, 1 metadata change",
        ),
        (
            &["diff", a, b, "-o", "json", "--fail-on-vex-gap"],
            4,
            &format!(
                "VEX gap: 1 vulnerability has no VEX statement (1 introduced, 0 persistent): \
                 {log4shell}"
            ),
        ),
        (
            &["view", b, "-o", "json", "--fail-on-vuln"],
            2,
            &format!("Vulnerability gate: the SBOM lists 1 vulnerability: {log4shell}"),
        ),
        (
            &["diff-multi", a, b, b, "-o", "json", "--fail-on-vuln"],
            2,
            &format!(
                "Vulnerability gate: 2 vulnerabilities introduced across 2 comparisons: \
                 {log4shell}"
            ),
        ),
        (
            &["timeline", a, b, "-o", "json", "--fail-on-change"],
            1,
            "Change gate: 2 changes: 1 component added, 1 metadata change",
        ),
        (
            &["matrix", b, a, "-o", "json", "--fail-on-vuln"],
            2,
            &format!(
                "Vulnerability gate: 1 vulnerability in one SBOM of a pair and not in the \
                 other: {log4shell}"
            ),
        ),
        (
            &["quality", b, "-o", "json", "--min-score", "100"],
            1,
            "Quality gate: the score ",
        ),
        (
            &["validate", b, "--standard", "ntia", "-o", "json"],
            1,
            "Compliance gate: ",
        ),
        (
            &["vex", "status", b, "--actionable-only"],
            1,
            &format!("VEX gate: 1 actionable vulnerability: {log4shell}"),
        ),
        (
            &["verify", "audit-hashes", b, "-o", "json"],
            1,
            "Hash gate: 2 of 2 components have no strong hash",
        ),
        (
            &["license-check", b, "--strict"],
            5,
            "License gate: 2 policy violations: ",
        ),
    ];
    for (args, code, reason) in gates {
        let run = sandbox.run(&[&["-q"], *args].concat());
        assert_eq!(run.code, Some(*code), "{args:?}: {}", run.stderr);
        assert!(run.stderr.starts_with(reason), "{args:?}: {}", run.stderr);
        assert_eq!(run.stderr.lines().count(), 1, "{args:?}: {}", run.stderr);

        // In a normal run the reason comes last, after the log.
        let run = sandbox.run(args);
        let last = run.stderr.lines().last().unwrap_or_default();
        assert!(last.starts_with(reason), "{args:?}: {}", run.stderr);
    }
}
