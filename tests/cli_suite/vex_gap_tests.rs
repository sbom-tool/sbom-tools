//! A VEX statement covers the vulnerability it names, and no other.
//!
//! The parsers keep a copy of a vulnerability's VEX statement on its
//! component, and the diff used to fall back to that copy for every
//! vulnerability on the component that had no statement of its own. One
//! analysed CVE therefore covered all the others: `--fail-on-vex-gap` exited
//! 0 with an unanalysed vulnerability, and the report showed that
//! vulnerability with the other one's state.

use sbom_tools::diff::DiffEngine;
use sbom_tools::model::VexState;
use sbom_tools::parsers::parse_sbom_str;
use std::process::Command;

const OLD: &str = r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
  "components": [
    {"type": "library", "bom-ref": "express", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2"}
  ]
}"#;

/// Adds `lodash` with two vulnerabilities. Only the first has been analysed.
const NEW: &str = r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
  "components": [
    {"type": "library", "bom-ref": "express", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2"},
    {"type": "library", "bom-ref": "lodash", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}
  ],
  "vulnerabilities": [
    {
      "id": "CVE-2021-23337", "source": {"name": "NVD"},
      "ratings": [{"score": 7.2, "severity": "high", "method": "CVSSv31"}],
      "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
      "affects": [{"ref": "lodash"}]
    },
    {
      "id": "CVE-2020-28500", "source": {"name": "NVD"},
      "ratings": [{"score": 5.3, "severity": "medium", "method": "CVSSv31"}],
      "affects": [{"ref": "lodash"}]
    }
  ]
}"#;

#[test]
fn a_vulnerability_does_not_inherit_another_vulnerabilitys_vex_state() {
    let old = parse_sbom_str(OLD).expect("old parses");
    let new = parse_sbom_str(NEW).expect("new parses");
    let result = DiffEngine::new().diff(&old, &new).expect("diff succeeds");

    let state_of = |id: &str| {
        result
            .vulnerabilities
            .introduced
            .iter()
            .find(|vuln| vuln.id == id)
            .unwrap_or_else(|| panic!("{id} is introduced"))
            .vex_state
            .clone()
    };
    assert_eq!(state_of("CVE-2021-23337"), Some(VexState::NotAffected));
    assert_eq!(
        state_of("CVE-2020-28500"),
        None,
        "nobody has analysed this vulnerability"
    );

    let summary = result.vulnerabilities.vex_summary();
    assert_eq!(summary.introduced_without_vex, 1);
    assert_eq!(summary.actionable, 1, "the unanalysed one is actionable");
}

#[test]
fn fail_on_vex_gap_trips_when_one_of_two_vulnerabilities_has_no_statement() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, OLD).unwrap();
    std::fs::write(&new, NEW).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "diff"])
        .arg(&old)
        .arg(&new)
        .args(["-o", "summary", "--no-config", "-q", "--fail-on-vex-gap"])
        .env("RUST_LOG", "error")
        .output()
        .expect("diff runs");
    assert_eq!(
        output.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
