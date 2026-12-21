//! The same two SBOMs give the same report on every run.
//!
//! The pair here has what the earlier determinism test had not: dependency
//! edges that move, and vulnerabilities in each of the four VEX states. Both
//! reach the reports through hash maps and hash sets, whose iteration order
//! differs from one map to the next and from one process to the next.

use regex::Regex;
use sbom_tools::reports::{ReportConfig, ReportFormat, create_reporter_with_options};
use sbom_tools::{DiffEngine, GraphDiffConfig, parse_sbom_str};
use std::process::Command;

const OLD: &str = r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "shop", "version": "1.0.0"}},
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.0.0", "purl": "pkg:cargo/alpha@1.0.0",
     "licenses": [{"license": {"id": "MIT"}}]},
    {"type": "library", "bom-ref": "b", "name": "beta", "version": "2.0.0", "purl": "pkg:cargo/beta@2.0.0",
     "licenses": [{"license": {"id": "Apache-2.0"}}]},
    {"type": "library", "bom-ref": "c", "name": "gamma", "version": "3.0.0", "purl": "pkg:cargo/gamma@3.0.0"},
    {"type": "library", "bom-ref": "d", "name": "delta", "version": "4.0.0", "purl": "pkg:cargo/delta@4.0.0"},
    {"type": "library", "bom-ref": "f", "name": "zeta", "version": "6.0.0", "purl": "pkg:cargo/zeta@6.0.0"}
  ],
  "dependencies": [
    {"ref": "app", "dependsOn": ["a", "f"]},
    {"ref": "a", "dependsOn": ["b", "c"]},
    {"ref": "b", "dependsOn": ["d"]},
    {"ref": "f", "dependsOn": ["d"]}
  ],
  "vulnerabilities": [
    {"id": "CVE-2024-1001", "source": {"name": "NVD"}, "ratings": [{"severity": "high"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable"}, "affects": [{"ref": "b"}]},
    {"id": "CVE-2024-1002", "source": {"name": "NVD"}, "ratings": [{"severity": "medium"}],
     "analysis": {"state": "in_triage"}, "affects": [{"ref": "c"}]},
    {"id": "CVE-2024-1003", "source": {"name": "NVD"}, "ratings": [{"severity": "critical"}],
     "analysis": {"state": "exploitable"}, "affects": [{"ref": "d"}]},
    {"id": "CVE-2024-1004", "source": {"name": "NVD"}, "ratings": [{"severity": "low"}],
     "analysis": {"state": "resolved"}, "affects": [{"ref": "f"}]}
  ]
}"#;

/// `gamma` leaves `alpha` for two parents: `beta`, which was there, and
/// `eta`, which is new.
const NEW: &str = r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "shop", "version": "1.1.0"}},
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.1.0", "purl": "pkg:cargo/alpha@1.1.0",
     "licenses": [{"license": {"id": "MIT"}}]},
    {"type": "library", "bom-ref": "b", "name": "beta", "version": "2.0.0", "purl": "pkg:cargo/beta@2.0.0",
     "licenses": [{"license": {"id": "GPL-3.0-only"}}]},
    {"type": "library", "bom-ref": "c", "name": "gamma", "version": "3.0.0", "purl": "pkg:cargo/gamma@3.0.0"},
    {"type": "library", "bom-ref": "e", "name": "epsilon", "version": "5.0.0", "purl": "pkg:cargo/epsilon@5.0.0"},
    {"type": "library", "bom-ref": "f", "name": "zeta", "version": "6.0.0", "purl": "pkg:cargo/zeta@6.0.0"},
    {"type": "library", "bom-ref": "g", "name": "eta", "version": "7.0.0", "purl": "pkg:cargo/eta@7.0.0"}
  ],
  "dependencies": [
    {"ref": "app", "dependsOn": ["a", "f", "g"]},
    {"ref": "a", "dependsOn": ["b"]},
    {"ref": "b", "dependsOn": ["c", "e"]},
    {"ref": "f", "dependsOn": ["e"]},
    {"ref": "g", "dependsOn": ["c"]}
  ],
  "vulnerabilities": [
    {"id": "CVE-2024-1001", "source": {"name": "NVD"}, "ratings": [{"severity": "high"}],
     "analysis": {"state": "not_affected", "justification": "code_not_reachable"}, "affects": [{"ref": "b"}]},
    {"id": "CVE-2024-1002", "source": {"name": "NVD"}, "ratings": [{"severity": "medium"}],
     "analysis": {"state": "in_triage"}, "affects": [{"ref": "c"}]},
    {"id": "CVE-2024-1004", "source": {"name": "NVD"}, "ratings": [{"severity": "low"}],
     "analysis": {"state": "resolved"}, "affects": [{"ref": "f"}]},
    {"id": "CVE-2024-1005", "source": {"name": "NVD"}, "ratings": [{"severity": "critical"}],
     "analysis": {"state": "exploitable"}, "affects": [{"ref": "e"}]},
    {"id": "CVE-2024-1006", "source": {"name": "NVD"}, "ratings": [{"severity": "high"}],
     "affects": [{"ref": "g"}]}
  ]
}"#;

/// The formats `diff` writes a report in.
const FORMATS: [(ReportFormat, &str); 9] = [
    (ReportFormat::Json, "json"),
    (ReportFormat::Ndjson, "ndjson"),
    (ReportFormat::Sarif, "sarif"),
    (ReportFormat::Markdown, "markdown"),
    (ReportFormat::Html, "html"),
    (ReportFormat::Csv, "csv"),
    (ReportFormat::Summary, "summary"),
    (ReportFormat::Table, "table"),
    (ReportFormat::SideBySide, "side-by-side"),
];

/// A report without the time it was made at.
fn without_clock(report: &str) -> String {
    let timestamp =
        Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}| UTC)?")
            .expect("a valid pattern");
    timestamp.replace_all(report, "[TIME]").into_owned()
}

/// Parse both SBOMs and compare them, from nothing: every map is new.
fn report(format: ReportFormat) -> String {
    let old = parse_sbom_str(OLD).expect("the old SBOM");
    let new = parse_sbom_str(NEW).expect("the new SBOM");
    let diff = DiffEngine::new()
        .with_graph_diff(GraphDiffConfig::default())
        .diff(&old, &new)
        .expect("the diff");
    let report = create_reporter_with_options(format, false)
        .generate_diff_report(&diff, &old, &new, &ReportConfig::all())
        .expect("the report");
    without_clock(&report)
}

#[test]
fn every_format_gives_the_same_report_on_every_run() {
    for (format, name) in FORMATS {
        let first = report(format);
        assert!(!first.is_empty(), "{name}");
        for run in 1..12 {
            assert_eq!(report(format), first, "{name}: run {run} differs");
        }
    }
}

/// Each process has its own hash seed, so this is the check that covers the
/// maps one run builds only once.
#[test]
fn the_command_gives_the_same_report_in_every_process() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");

    let run = |format: &str| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
            .args(["--no-color", "--no-config", "diff"])
            .arg(&old)
            .arg(&new)
            .args(["-o", format, "--graph-diff"])
            .env("RUST_LOG", "error")
            .output()
            .expect("diff runs");
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "{format}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        without_clock(&String::from_utf8(output.stdout).expect("UTF-8"))
    };

    for (_, format) in FORMATS {
        let first = run(format);
        assert!(!first.is_empty(), "{format}");
        for attempt in 1..6 {
            assert_eq!(run(format), first, "{format}: run {attempt} differs");
        }
    }
}

/// The states of the VEX table, most pressing first, as the TUI lists them.
#[test]
fn the_markdown_vex_table_lists_the_states_in_one_order() {
    let report = report(ReportFormat::Markdown);
    let table: Vec<&str> = report
        .lines()
        .skip_while(|line| !line.starts_with("### VEX Coverage"))
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with("| "))
        .collect();
    let states: Vec<&str> = table
        .iter()
        .filter_map(|row| row.split('|').nth(1).map(str::trim))
        .filter(|label| !matches!(*label, "Metric" | "Coverage" | "Actionable"))
        .collect();

    assert_eq!(
        states,
        ["Affected", "Under Investigation", "Not Affected", "Fixed"],
        "{table:#?}"
    );
}

/// `gamma` moved to a parent that was there (`beta`) and to a new one
/// (`eta`). The reparenting names `beta`, whose edge it replaces, so the
/// number of changes does not depend on which of the two came first.
#[test]
fn a_child_with_two_new_parents_is_counted_once() {
    let report = report(ReportFormat::Markdown);
    let reparented: Vec<&str> = report
        .lines()
        .filter(|line| line.contains("| Reparented | gamma"))
        .collect();
    assert_eq!(reparented.len(), 1, "{report}");
    assert!(reparented[0].contains("beta"), "{}", reparented[0]);
    assert!(!report.contains("+ gamma"), "{report}");
}
