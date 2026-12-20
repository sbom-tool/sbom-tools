//! "Introduced" means new to a component.
//!
//! The diff used to classify a vulnerability by its id alone: introduced if
//! the id was absent from the old SBOM, resolved if absent from the new one,
//! persistent otherwise. A newly added component that carried a CVE the SBOM
//! already had somewhere else was therefore reported as persistent, and
//! `--fail-on-vuln` exited 0 for a build that had just gained a vulnerable
//! package.
//!
//! Each (vulnerability, component) pair is now classified against the
//! component the diff paired it with. `new_to_sbom` on introduced entries and
//! `gone_from_sbom` on resolved ones keep the SBOM-wide view.

use sbom_tools::diff::{DiffEngine, DiffResult, VulnerabilityDetail};
use sbom_tools::parsers::parse_sbom_str;
use std::process::Command;

/// A vulnerability record: id, the bom-refs it affects, and other ids it is
/// known by.
struct Vuln {
    id: &'static str,
    affects: &'static [&'static str],
    aliases: &'static [&'static str],
}

fn vuln(id: &'static str, affects: &'static [&'static str]) -> Vuln {
    Vuln {
        id,
        affects,
        aliases: &[],
    }
}

/// A CycloneDX document. Components are (bom-ref, name, version).
fn document(components: &[(&str, &str, &str)], vulns: &[Vuln]) -> String {
    let components: Vec<serde_json::Value> = components
        .iter()
        .map(|(reference, name, version)| {
            serde_json::json!({
                "type": "library",
                "bom-ref": reference,
                "name": name,
                "version": version,
                "purl": format!("pkg:npm/{name}@{version}"),
            })
        })
        .collect();
    let vulnerabilities: Vec<serde_json::Value> = vulns
        .iter()
        .map(|vuln| {
            serde_json::json!({
                "id": vuln.id,
                "source": {"name": "NVD"},
                "references": vuln.aliases.iter()
                    .map(|alias| serde_json::json!({"id": alias, "source": {"name": "NVD"}}))
                    .collect::<Vec<_>>(),
                "ratings": [{"score": 9.8, "severity": "critical", "method": "CVSSv31"}],
                "affects": vuln.affects.iter()
                    .map(|reference| serde_json::json!({"ref": reference}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": components,
        "vulnerabilities": vulnerabilities,
    })
    .to_string()
}

fn diff(old: &str, new: &str) -> DiffResult {
    let old = parse_sbom_str(old).expect("old parses");
    let new = parse_sbom_str(new).expect("new parses");
    DiffEngine::new().diff(&old, &new).expect("diff succeeds")
}

/// (vulnerability id, component name) of each entry, sorted.
fn pairs(entries: &[VulnerabilityDetail]) -> Vec<(&str, &str)> {
    let mut pairs: Vec<(&str, &str)> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.component_name.as_str()))
        .collect();
    pairs.sort_unstable();
    pairs
}

fn entry<'a>(
    entries: &'a [VulnerabilityDetail],
    id: &str,
    component: &str,
) -> &'a VulnerabilityDetail {
    entries
        .iter()
        .find(|entry| entry.id == id && entry.component_name == component)
        .unwrap_or_else(|| panic!("no entry for {id} on {component}"))
}

const LODASH: (&str, &str, &str) = ("lodash", "lodash", "4.17.20");
const EXPRESS: (&str, &str, &str) = ("express", "express", "4.18.2");

/// The defect: a component is added, and it carries a CVE that another
/// component already had. The build gained a vulnerable package.
#[test]
fn a_known_cve_on_an_added_component_is_introduced() {
    let old = document(&[LODASH], &[vuln("CVE-2021-23337", &["lodash"])]);
    let new = document(
        &[LODASH, ("lodash-es", "lodash-es", "4.17.20")],
        &[vuln("CVE-2021-23337", &["lodash", "lodash-es"])],
    );
    let result = diff(&old, &new);

    assert_eq!(
        pairs(&result.vulnerabilities.introduced),
        [("CVE-2021-23337", "lodash-es")]
    );
    assert_eq!(
        pairs(&result.vulnerabilities.persistent),
        [("CVE-2021-23337", "lodash")]
    );
    assert!(result.vulnerabilities.resolved.is_empty());
    assert_eq!(result.summary.vulnerabilities_introduced, 1);

    let introduced = entry(
        &result.vulnerabilities.introduced,
        "CVE-2021-23337",
        "lodash-es",
    );
    assert_eq!(
        introduced.new_to_sbom,
        Some(false),
        "the SBOM already had this CVE on another component"
    );
}

#[test]
fn a_cve_the_sbom_never_had_is_introduced_and_new_to_the_sbom() {
    let old = document(&[LODASH], &[]);
    let new = document(&[LODASH, EXPRESS], &[vuln("CVE-2024-29041", &["express"])]);
    let result = diff(&old, &new);

    let introduced = entry(
        &result.vulnerabilities.introduced,
        "CVE-2024-29041",
        "express",
    );
    assert_eq!(introduced.new_to_sbom, Some(true));
}

/// A version bump that does not fix the CVE: nothing was introduced.
#[test]
fn a_bumped_component_keeps_its_cve_as_persistent() {
    let old = document(&[LODASH], &[vuln("CVE-2021-23337", &["lodash"])]);
    let new = document(
        &[("lodash", "lodash", "4.17.21")],
        &[vuln("CVE-2021-23337", &["lodash"])],
    );
    let result = diff(&old, &new);

    assert!(result.vulnerabilities.introduced.is_empty());
    assert!(result.vulnerabilities.resolved.is_empty());
    assert_eq!(
        pairs(&result.vulnerabilities.persistent),
        [("CVE-2021-23337", "lodash")]
    );
    let persistent = &result.vulnerabilities.persistent[0];
    assert_eq!(
        persistent.new_to_sbom, None,
        "the flag is for introduced entries"
    );
    assert_eq!(
        persistent.gone_from_sbom, None,
        "the flag is for resolved entries"
    );
}

/// A component the diff kept gains a CVE that another component already had.
#[test]
fn a_known_cve_newly_reported_on_a_kept_component_is_introduced() {
    let old = document(&[LODASH, EXPRESS], &[vuln("CVE-2021-23337", &["lodash"])]);
    let new = document(
        &[LODASH, EXPRESS],
        &[vuln("CVE-2021-23337", &["lodash", "express"])],
    );
    let result = diff(&old, &new);

    assert_eq!(
        pairs(&result.vulnerabilities.introduced),
        [("CVE-2021-23337", "express")]
    );
    assert_eq!(
        entry(
            &result.vulnerabilities.introduced,
            "CVE-2021-23337",
            "express"
        )
        .new_to_sbom,
        Some(false)
    );
    assert_eq!(
        pairs(&result.vulnerabilities.persistent),
        [("CVE-2021-23337", "lodash")]
    );
}

/// Resolved is per component too: removing one of two affected components
/// resolves the CVE for that component only.
#[test]
fn a_cve_is_resolved_per_component() {
    let old = document(
        &[LODASH, ("lodash-es", "lodash-es", "4.17.20"), EXPRESS],
        &[
            vuln("CVE-2021-23337", &["lodash", "lodash-es"]),
            vuln("CVE-2024-29041", &["express"]),
        ],
    );
    let new = document(&[LODASH], &[vuln("CVE-2021-23337", &["lodash"])]);
    let result = diff(&old, &new);

    assert_eq!(
        pairs(&result.vulnerabilities.resolved),
        [
            ("CVE-2021-23337", "lodash-es"),
            ("CVE-2024-29041", "express")
        ]
    );
    assert_eq!(
        entry(
            &result.vulnerabilities.resolved,
            "CVE-2021-23337",
            "lodash-es"
        )
        .gone_from_sbom,
        Some(false),
        "lodash still has it"
    );
    assert_eq!(
        entry(
            &result.vulnerabilities.resolved,
            "CVE-2024-29041",
            "express"
        )
        .gone_from_sbom,
        Some(true)
    );
    assert_eq!(
        pairs(&result.vulnerabilities.persistent),
        [("CVE-2021-23337", "lodash")]
    );
}

/// The same vulnerability under another id is the same vulnerability: an
/// SBOM that starts naming a CVE by its GHSA id has not gained or lost one.
#[test]
fn a_vulnerability_renamed_to_an_alias_is_persistent() {
    let old = document(&[LODASH], &[vuln("CVE-2021-23337", &["lodash"])]);
    let new = document(
        &[LODASH],
        &[Vuln {
            id: "GHSA-35jh-r3h4-6jhm",
            affects: &["lodash"],
            aliases: &["CVE-2021-23337"],
        }],
    );
    let result = diff(&old, &new);

    assert!(
        result.vulnerabilities.introduced.is_empty(),
        "introduced: {:?}",
        pairs(&result.vulnerabilities.introduced)
    );
    assert!(
        result.vulnerabilities.resolved.is_empty(),
        "resolved: {:?}",
        pairs(&result.vulnerabilities.resolved)
    );
    assert_eq!(
        pairs(&result.vulnerabilities.persistent),
        [("GHSA-35jh-r3h4-6jhm", "lodash")]
    );
    assert_eq!(
        result.vulnerabilities.persistent[0].aliases,
        ["CVE-2021-23337"],
        "the entry lists the other ids"
    );
}

/// The gate: `--fail-on-vuln` must trip when an added component brings a CVE
/// the SBOM already had. It exited 0.
#[test]
fn fail_on_vuln_trips_on_a_known_cve_on_an_added_component() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(
        &old,
        document(&[LODASH], &[vuln("CVE-2021-23337", &["lodash"])]),
    )
    .unwrap();
    std::fs::write(
        &new,
        document(
            &[LODASH, ("lodash-es", "lodash-es", "4.17.20")],
            &[vuln("CVE-2021-23337", &["lodash", "lodash-es"])],
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "diff"])
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--no-config", "-q", "--fail-on-vuln"])
        .env("RUST_LOG", "error")
        .output()
        .expect("diff runs");
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON on stdout");
    let introduced = json["reports"]["vulnerabilities"]["introduced"]
        .as_array()
        .expect("introduced list");
    assert_eq!(introduced.len(), 1);
    assert_eq!(introduced[0]["id"], "CVE-2021-23337");
    assert_eq!(introduced[0]["component_name"], "lodash-es");
    assert_eq!(introduced[0]["new_to_sbom"], false);
}

/// A document with one `lodash` component and one CVE carrying a CycloneDX
/// analysis state.
fn document_with_analysis(version: &str, state: &str) -> String {
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [{
            "type": "library", "bom-ref": "lodash", "name": "lodash", "version": version,
            "purl": format!("pkg:npm/lodash@{version}"),
        }],
        "vulnerabilities": [{
            "id": "CVE-2021-23337",
            "source": {"name": "NVD"},
            "analysis": {"state": state},
            "ratings": [{"score": 7.2, "severity": "high", "method": "CVSSv31"}],
            "affects": [{"ref": "lodash"}],
        }],
    })
    .to_string()
}

/// The VEX status of a persistent vulnerability is compared with the paired
/// component's. It used to be looked up under the new component's id, which
/// includes the version, so a status change that came with a version bump
/// was not reported.
#[test]
fn a_vex_status_change_is_reported_across_a_version_bump() {
    use sbom_tools::model::VexState;

    for new_version in ["4.17.20", "4.17.21"] {
        let result = diff(
            &document_with_analysis("4.17.20", "not_affected"),
            &document_with_analysis(new_version, "exploitable"),
        );
        assert_eq!(
            pairs(&result.vulnerabilities.persistent),
            [("CVE-2021-23337", "lodash")],
            "new version {new_version}"
        );
        let changes = &result.vulnerabilities.vex_changes;
        assert_eq!(changes.len(), 1, "new version {new_version}: {changes:?}");
        assert_eq!(changes[0].old_state, Some(VexState::NotAffected));
        assert_eq!(changes[0].new_state, Some(VexState::Affected));
    }
}
