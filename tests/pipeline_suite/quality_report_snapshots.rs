//! Characterization of the quality report: what every scoring profile makes
//! of a few representative SBOMs, at a pinned instant.
//!
//! One snapshot per SBOM holds the serialized [`QualityReport`] of every
//! profile, field by field in the order of their names. A value several
//! profiles agree on is written once, under the profiles that have it, so
//! the metrics (which no profile changes) do not repeat nine times and a
//! change shows which profiles it moved.
//!
//! The embedded compliance result is reduced to its verdict, its counts and
//! its applicability. Its findings are those of the profile's standard,
//! which [`reports`] checks, and `tests/compliance_snapshots.rs` pins them
//! for the fixtures at the same instant.
//!
//! Accept intended changes with `cargo insta review`.

use std::fmt::Write as _;
use std::path::Path;

use sbom_tools::model::{
    DependencyEdge, DependencyType, EolInfo, EolStatus, NormalizedSbom, StalenessInfo,
    StalenessLevel,
};
use sbom_tools::parsers::parse_sbom;
use sbom_tools::quality::{ComplianceRunConfig, QualityReport, QualityScorer, ScoringProfile};
use serde_json::Value;

use crate::clock::as_of;

/// Every scoring profile, in the order `--profile` lists them.
const PROFILES: [ScoringProfile; 9] = [
    ScoringProfile::Minimal,
    ScoringProfile::Standard,
    ScoringProfile::Security,
    ScoringProfile::LicenseCompliance,
    ScoringProfile::Cra,
    ScoringProfile::BsiTr03183_2,
    ScoringProfile::Comprehensive,
    ScoringProfile::Cbom,
    ScoringProfile::AiReadiness,
];

fn fixture(rel: &str) -> NormalizedSbom {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel);
    parse_sbom(&path).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The report of every profile, in the order of [`PROFILES`]. The findings
/// of the embedded compliance result are the ones the profile's standard has
/// on its own.
fn reports(sbom: &NormalizedSbom) -> Vec<(ScoringProfile, QualityReport)> {
    PROFILES
        .into_iter()
        .map(|profile| {
            let report = QualityScorer::new(profile).with_as_of(as_of()).score(sbom);
            let standard = ComplianceRunConfig::new()
                .with_as_of(as_of())
                .check(profile.compliance_level(), sbom);
            assert_eq!(
                serde_json::to_value(&report.compliance).expect("serializes"),
                serde_json::to_value(&standard).expect("serializes"),
                "{profile}: the embedded compliance result is not the standard's"
            );
            (profile, report)
        })
        .collect()
}

/// The serialized report with each list of compliance entries replaced by
/// its length. It goes through the JSON text, so a number has the digits a
/// JSON report prints.
fn fields(report: &QualityReport) -> serde_json::Map<String, Value> {
    let text = serde_json::to_string(report).expect("the report serializes");
    let Ok(Value::Object(mut fields)) = serde_json::from_str(&text) else {
        panic!("a report is a JSON object");
    };
    for list in ["violations", "passed", "evaluated"] {
        if let Some(entries) = fields["compliance"].get_mut(list) {
            *entries = Value::from(entries.as_array().map_or(0, Vec::len));
        }
    }
    fields
}

/// `value` under `name`: an object one key per line, a list of objects one
/// entry per line, anything else as JSON on the line.
fn write_value(out: &mut String, indent: usize, name: &str, value: &Value) {
    match value {
        Value::Object(entries) if !entries.is_empty() => {
            writeln!(out, "{:indent$}{name}:", "").expect("write");
            for (key, entry) in entries {
                write_value(out, indent + 2, key, entry);
            }
        }
        Value::Array(entries) if entries.iter().any(Value::is_object) => {
            writeln!(out, "{:indent$}{name}:", "").expect("write");
            for entry in entries {
                writeln!(out, "{:indent$}  - {entry}", "").expect("write");
            }
        }
        _ => writeln!(out, "{:indent$}{name}: {value}", "").expect("write"),
    }
}

fn assert_reports(name: &str, source: &str, sbom: &NormalizedSbom) {
    let reports: Vec<(String, serde_json::Map<String, Value>)> = reports(sbom)
        .iter()
        .map(|(profile, report)| (profile.to_string(), fields(report)))
        .collect();

    let mut out = format!("sbom: {source}\nas_of: {}\n", as_of());
    for field in reports[0].1.keys() {
        let mut values: Vec<(&Value, Vec<&str>)> = Vec::new();
        for (profile, fields) in &reports {
            let value = &fields[field];
            match values.iter_mut().find(|(seen, _)| *seen == value) {
                Some((_, profiles)) => profiles.push(profile),
                None => values.push((value, vec![profile])),
            }
        }
        out.push('\n');
        for (value, profiles) in values {
            let profiles = if profiles.len() == reports.len() {
                "every profile".to_string()
            } else {
                profiles.join(", ")
            };
            write_value(&mut out, 0, &format!("{field} [{profiles}]"), value);
        }
    }

    let mut settings = insta::Settings::clone_current();
    settings.set_prepend_module_to_snapshot(true);
    settings.set_omit_expression(true);
    settings.bind(|| insta::assert_snapshot!(name, out));
}

fn assert_fixture_reports(name: &str, rel: &str) {
    assert_reports(name, rel, &fixture(rel));
}

/// A profile added to the scorer is added here too.
#[test]
fn every_profile_is_named() {
    let named: Vec<String> = PROFILES.iter().map(ToString::to_string).collect();
    assert_eq!(named.join(", "), ScoringProfile::valid_values());
}

/// A package inventory with licenses, hashes and disclosed vulnerabilities.
/// It has no models and no cryptographic assets, so AI readiness is not
/// applicable and the CBOM profile scores its package categories.
#[test]
fn software_cyclonedx() {
    assert_fixture_reports(
        "software_cyclonedx",
        "showcase/supply-chain-incident.cdx.json",
    );
}

/// An SPDX package inventory: the provenance checks only CycloneDX can pass
/// are not asked of it.
#[test]
fn software_spdx() {
    assert_fixture_reports("software_spdx", "spdx/dev-dependencies.spdx.json");
}

/// Packages whose only hashes are MD5 and SHA-1.
#[test]
fn software_weak_hashes() {
    assert_fixture_reports(
        "software_weak_hashes",
        "cra/cra-noncompliant-weak-hashes.cdx.json",
    );
}

/// What only enrichment gives (end of life, staleness), and a dependency
/// cycle, in an SBOM that scores well without them: the lifecycle category
/// applies, and the caps of the security and CRA profiles hold.
#[test]
fn software_enriched_with_a_cycle() {
    let rel = "cra/cra-compliant.cdx.json";
    let mut sbom = fixture(rel);
    let ids: Vec<_> = sbom.components.keys().cloned().collect();
    let [first, second, third] = ids.as_slice() else {
        panic!("{rel} has three components");
    };

    sbom.components[first].eol = Some(EolInfo {
        status: EolStatus::EndOfLife,
        product: "example".to_string(),
        cycle: "1".to_string(),
        eol_date: None,
        support_end_date: None,
        is_lts: false,
        latest_in_cycle: None,
        latest_release_date: None,
        days_until_eol: None,
    });
    let mut stale = StalenessInfo::new(StalenessLevel::Stale);
    stale.latest_version = Some("9.0.0".to_string());
    sbom.components[second].staleness = Some(stale);
    let mut deprecated = StalenessInfo::new(StalenessLevel::Deprecated);
    deprecated.is_deprecated = true;
    sbom.components[third].staleness = Some(deprecated);

    for (from, to) in [(second, third), (third, second)] {
        sbom.add_edge(DependencyEdge::new(
            from.clone(),
            to.clone(),
            DependencyType::DependsOn,
        ));
    }
    assert_reports(
        "software_enriched_with_a_cycle",
        &format!("{rel}, with lifecycle data and a dependency cycle"),
        &sbom,
    );
}

/// An SBOM that lists no component.
#[test]
fn empty_inventory() {
    assert_fixture_reports(
        "empty_inventory",
        "compliance/regressions/v3-empty-inventory.cdx.json",
    );
}

/// A CBOM with algorithms (broken ones among them), keys, certificates and
/// protocols.
#[test]
fn cbom() {
    assert_fixture_reports("cbom", "cyclonedx/cbom-weak-crypto.cdx.json");
}

/// A CBOM that declares no algorithm: PQC readiness is not applicable and
/// its weight goes to the other categories.
#[test]
fn cbom_without_algorithms() {
    assert_fixture_reports(
        "cbom_without_algorithms",
        "cyclonedx/cbom-unclassifiable-refs.cdx.json",
    );
}

/// An AI-BOM of two models, documented in part.
#[test]
fn aibom() {
    assert_fixture_reports("aibom", "cyclonedx/minimal-mlbom.cdx.json");
}
