//! The `sbom-tools/quality/v1` document against its published schema.
//!
//! Every scoring profile is rendered for every SBOM fixture and validated
//! twice: against `schemas/quality/v1.schema.json` as published, and against
//! a strict copy that rejects undeclared fields, so a field the document
//! starts emitting cannot ship without a schema entry. Documents that break
//! the contract are refused, and the bytes of a few are pinned. The CLI and
//! the C ABI are compared in tests/ffi_compliance.rs.

use crate::json_schema;

use std::path::{Path, PathBuf};

use sbom_tools::model::{CraSidecarMetadata, NormalizedSbom};
use sbom_tools::parse_sbom_str;
use sbom_tools::pipeline::EnrichmentSource;
use sbom_tools::quality::{ComplianceRunConfig, QualityReport, QualityScorer, ScoringProfile};
use sbom_tools::reports::{
    AssessedSbom, QUALITY_JSON_SCHEMA, generate_quality_json, generate_quality_json_at,
};
use serde_json::{Value, json};

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const SCHEMA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/quality/v1.schema.json"
);

/// Fixture directories that hold SBOMs.
const SBOM_DIRS: &[&str] = &[
    "aibom",
    "compliance/regressions",
    "cra",
    "cyclonedx",
    "showcase",
    "spdx",
    "spdx3",
];

const PROFILES: &[ScoringProfile] = &[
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

fn schema() -> Value {
    let text = std::fs::read_to_string(SCHEMA_PATH).expect("schema readable");
    serde_json::from_str(&text).expect("schema is JSON")
}

fn as_of() -> jiff::Timestamp {
    sbom_tools::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant")
}

/// Every parseable SBOM fixture: its path, text, document and sidecar.
fn fixtures() -> Vec<(String, String, NormalizedSbom, Option<CraSidecarMetadata>)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("fixture directory").flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let root = Path::new(FIXTURES_DIR);
    let mut paths = Vec::new();
    for dir in SBOM_DIRS {
        walk(&root.join(dir), &mut paths);
    }
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let rel = path.strip_prefix(root).ok()?.to_string_lossy().into_owned();
            let raw = std::fs::read_to_string(&path).ok()?;
            let sbom = parse_sbom_str(&raw).ok()?;
            let sidecar = CraSidecarMetadata::discover_for_sbom(&path).expect("sidecar loads");
            Some((rel, raw, sbom, sidecar))
        })
        .collect()
}

fn score(
    sbom: &NormalizedSbom,
    profile: ScoringProfile,
    sidecar: Option<&CraSidecarMetadata>,
) -> QualityReport {
    let mut run = ComplianceRunConfig::new().with_as_of(as_of());
    if let Some(sidecar) = sidecar {
        run = run.with_sidecar(sidecar.clone());
    }
    QualityScorer::new(profile).with_compliance(run).score(sbom)
}

/// The document `quality <rel> --profile <profile> -o json` prints.
fn document(rel: &str, raw: &str, sbom: &NormalizedSbom, report: &QualityReport) -> String {
    let assessed = AssessedSbom::new(sbom, raw.as_bytes()).with_file_name(rel);
    generate_quality_json_at(report, &assessed, as_of(), &[]).expect("serializes")
}

fn value(json: &str) -> Value {
    serde_json::from_str(json).expect("JSON")
}

fn assert_valid(schema: &Value, document: &Value, label: &str) {
    if let Err(errors) = json_schema::validate(schema, document) {
        panic!(
            "{label}: {} schema violation(s):\n{}",
            errors.len(),
            errors.join("\n")
        );
    }
}

#[test]
fn every_profile_on_every_fixture_matches_the_schema_and_its_strict_copy() {
    let schema = schema();
    let strict = json_schema::strict_copy(&schema);
    let fixtures = fixtures();
    assert!(fixtures.len() > 50, "fixture walk found {}", fixtures.len());
    let (mut scored, mut not_applicable) = (0, 0);
    for (rel, raw, sbom, sidecar) in &fixtures {
        for profile in PROFILES {
            let label = format!("{rel} --profile {profile}");
            let report = score(sbom, *profile, sidecar.as_ref());
            let document = value(&document(rel, raw, sbom, &report));
            assert_valid(&schema, &document, &label);
            assert_valid(&strict, &document, &format!("{label} (strict)"));
            assert_eq!(document["schema"], QUALITY_JSON_SCHEMA, "{label}");
            assert_eq!(document["profile"], profile.to_string(), "{label}");
            if document["applicable"] == true {
                scored += 1;
                // As the `f32` it is: serde_json reads a number back to
                // within one unit in the last place.
                let score = document["report"]["overall_score"].as_f64();
                let score = score.expect("a score") as f32;
                assert_eq!(score, report.overall_score, "{label}");
            } else {
                // Only the AI-readiness profile can find nothing to score.
                assert_eq!(*profile, ScoringProfile::AiReadiness, "{label}");
                not_applicable += 1;
            }
        }
    }
    assert!(
        scored > 400 && not_applicable > 20,
        "{scored} {not_applicable}"
    );
}

/// What the library writes without the SBOM's bytes is valid, and bound to
/// no input: it claims no digest and no instant.
#[test]
fn a_document_without_a_subject_is_valid_and_unbound() {
    let sbom = NormalizedSbom::new(sbom_tools::model::DocumentMetadata::default());
    let report = score(&sbom, ScoringProfile::Standard, None);
    let document = value(&generate_quality_json(&report, Path::new("a.json")).expect("renders"));
    assert_valid(&schema(), &document, "unbound");
    for key in ["subject", "as_of", "enriched_by"] {
        assert!(document.get(key).is_none(), "{key}");
    }
}

/// Every source has a key of its own, and the schema names it.
#[test]
fn the_schema_names_every_enrichment_source() {
    let sbom = NormalizedSbom::new(sbom_tools::model::DocumentMetadata::default());
    let report = score(&sbom, ScoringProfile::Standard, None);
    let assessed = AssessedSbom::new(&sbom, b"");
    let all = EnrichmentSource::ALL;
    let json = generate_quality_json_at(&report, &assessed, as_of(), &all).expect("renders");
    let (schema, document) = (schema(), value(&json));
    assert_valid(&schema, &document, "every source");
    let keys: Vec<&str> = all.iter().map(|source| source.key()).collect();
    assert_eq!(document["enriched_by"], json!(keys));
    let description = schema["properties"]["enriched_by"]["description"]
        .as_str()
        .expect("described");
    assert!(description.contains(&keys.join(", ")), "{description}");
}

/// Documents that break the contract are refused.
#[test]
fn malformed_documents_are_refused() {
    let schema = schema();
    let raw = std::fs::read_to_string(Path::new(FIXTURES_DIR).join("cyclonedx/minimal.cdx.json"))
        .expect("fixture");
    let sbom = parse_sbom_str(&raw).expect("parses");
    let render = |profile| {
        value(&document(
            "minimal.cdx.json",
            &raw,
            &sbom,
            &score(&sbom, profile, None),
        ))
    };
    let scored = render(ScoringProfile::Standard);
    let unscored = render(ScoringProfile::AiReadiness);
    assert_valid(&schema, &scored, "scored");
    assert_valid(&schema, &unscored, "not applicable");

    let refuse = |document: &Value, label: &str| {
        assert!(
            json_schema::validate(&schema, document).is_err(),
            "{label} was accepted"
        );
    };
    // Every field the schema requires, missing.
    for required in [&schema, &schema["$defs"]["report"]] {
        for key in required["required"].as_array().expect("required") {
            let key = key.as_str().expect("a name");
            let mut document = scored.clone();
            let holder = if required == &schema {
                &mut document
            } else {
                &mut document["report"]
            };
            assert!(
                holder
                    .as_object_mut()
                    .expect("object")
                    .remove(key)
                    .is_some()
            );
            refuse(&document, &format!("a document without {key}"));
        }
    }
    // A field with a value it cannot have. A missing score is `null`, and
    // only where the profile did not apply.
    for (pointer, wrong) in [
        ("/schema", json!("sbom-tools/quality/v2")),
        ("/applicable", json!("yes")),
        ("/applicable", json!(false)),
        ("/as_of", json!("yesterday")),
        ("/subject/sha256", json!("ABC")),
        ("/subject/sha256", Value::Null),
        ("/report/overall_score", Value::Null),
        ("/report/overall_score", json!("80")),
        ("/report/overall_score", json!(101)),
        ("/report/grade", json!("N/A")),
        ("/report/grade", json!("E")),
        ("/report/completeness_score", Value::Null),
        ("/report/completeness_metrics/total_components", json!(-1)),
        ("/report/compliance/is_compliant", Value::Null),
        ("/report/recommendations", Value::Null),
    ] {
        let mut document = scored.clone();
        *document.pointer_mut(pointer).expect(pointer) = wrong.clone();
        refuse(&document, &format!("{pointer} = {wrong}"));
    }
    for (pointer, wrong) in [
        ("/applicable", json!(true)),
        ("/report/overall_score", json!(0.0)),
        ("/report/grade", json!("F")),
    ] {
        let mut document = unscored.clone();
        *document.pointer_mut(pointer).expect(pointer) = wrong.clone();
        refuse(&document, &format!("not applicable, {pointer} = {wrong}"));
    }
}

/// The documents whose bytes are pinned: software, a CBOM, an AI-BOM, and a
/// profile that does not apply.
const PINNED: &[(&str, ScoringProfile)] = &[
    ("cyclonedx/minimal.cdx.json", ScoringProfile::Standard),
    ("spdx/minimal.spdx.json", ScoringProfile::Security),
    ("cyclonedx/cbom-1.7.cdx.json", ScoringProfile::Cbom),
    (
        "cyclonedx/aibom-complete.cdx.json",
        ScoringProfile::AiReadiness,
    ),
    ("cyclonedx/minimal.cdx.json", ScoringProfile::AiReadiness),
];

/// The same document, profile and instant give the same bytes, and these
/// bytes. A change here is a change of what consumers read: of the layout
/// (see docs/quality-output.md, "Versions") or of a score.
#[test]
fn documents_are_deterministic_and_their_bytes_are_pinned() {
    let mut settings = insta::Settings::clone_current();
    settings.set_omit_expression(true);
    let _guard = settings.bind_to_scope();
    for (rel, profile) in PINNED {
        // A Windows checkout has other line endings, so other digests.
        let raw = std::fs::read_to_string(Path::new(FIXTURES_DIR).join(rel))
            .expect("fixture")
            .replace("\r\n", "\n");
        let render = || {
            let sbom = parse_sbom_str(&raw).expect("parses");
            let report = score(&sbom, *profile, None);
            document(rel, &raw, &sbom, &report)
        };
        let first = render();
        for _ in 0..3 {
            assert_eq!(first, render(), "{rel} {profile}: differs between runs");
        }
        let version = format!("\"{}\"", env!("CARGO_PKG_VERSION"));
        let name = rel.replace(['/', '.'], "_");
        insta::assert_snapshot!(
            format!("quality_v1__{name}__{profile}"),
            first.replace(&version, "\"[VERSION]\"")
        );
    }
}
