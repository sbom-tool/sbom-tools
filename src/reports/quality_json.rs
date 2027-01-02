//! The `sbom-tools/quality/v1` JSON document `sbom-tools quality -o json`
//! prints, which the C ABI's `sbom_tools_score_sbom_with_options_json`
//! returns too.
//!
//! One object: the tool and its version, the SBOM (`subject`, and its file
//! name as `sbom`), the instant it was judged at, the sources that enriched
//! it, the profile (as `--profile` names it), whether the profile applied,
//! and the [`QualityReport`]'s own serialization under `report`. The schema
//! is published at `schemas/quality/v1.schema.json`; docs/quality-output.md
//! describes it, and which of its versions means what.
//!
//! Keys are sorted, at every level, so the same report gives the same
//! bytes.

use super::ReportError;
use super::audit::{AssessedSbom, Subject, instant_text};
use crate::pipeline::{EnrichmentSource, STDIN_PATH};
use crate::quality::{AiReadinessMetrics, QualityReport};
use jiff::Timestamp;
use serde_json::{Map, Value, json};
use std::path::Path;

/// The document's `schema` value: the version of its layout, which is
/// neither the release of the tool (`version`) nor the revision of the
/// scoring rules (`report.scoring_engine_version`).
pub const QUALITY_JSON_SCHEMA: &str = "sbom-tools/quality/v1";

/// Render `report` as a `sbom-tools/quality/v1` document that names the SBOM
/// by the file name of `sbom_path` (`-` for standard input) and by nothing
/// else.
///
/// The writer is given neither the bytes of the SBOM nor the instant of the
/// run, so the document has no `subject` and no `as_of`: nothing in it says
/// which document was scored. [`generate_quality_json_at`] adds them.
///
/// An AI-readiness report on an SBOM without ML components did not apply:
/// its `applicable` is `false`, and its `overall_score` is `null` and its
/// `grade` `N/A`, so a consumer does not read the 0.0 and F the scorer
/// leaves as a failing score (the 8-category pipeline did not run).
pub fn generate_quality_json(
    report: &QualityReport,
    sbom_path: &Path,
) -> Result<String, ReportError> {
    let name = sbom_path.file_name().unwrap_or_default().to_string_lossy();
    render(report, &name, Map::new())
}

/// Render `report` as the `sbom-tools/quality/v1` document about `assessed`,
/// the SBOM it scores, judged at `as_of`. `sbom-tools quality -o json` and
/// the C ABI write this.
///
/// `subject` is the one of the compliance envelope: the SHA-256 of the bytes
/// the SBOM was read from, before anything normalized or enriched it, its
/// format, specification version and file name, and how it was read. `sbom`
/// is the file name again, `-` for standard input. `enriched_by` lists the
/// sources whose data was added to the SBOM before it was scored, since the
/// digest does not show them; it is left out when there are none.
pub fn generate_quality_json_at(
    report: &QualityReport,
    assessed: &AssessedSbom<'_>,
    as_of: Timestamp,
    enriched_by: &[EnrichmentSource],
) -> Result<String, ReportError> {
    let mut run = Map::new();
    run.insert("as_of".to_string(), instant_text(as_of).into());
    run.insert("subject".to_string(), to_value(&Subject::of(assessed))?);
    if !enriched_by.is_empty() {
        let keys = enriched_by.iter().map(|source| source.key());
        run.insert("enriched_by".to_string(), keys.collect());
    }
    render(report, assessed.file_name().unwrap_or(STDIN_PATH), run)
}

/// The document of `report` on the SBOM called `sbom`, with the keys of
/// `run` beside its own.
fn render(
    report: &QualityReport,
    sbom: &str,
    run: Map<String, Value>,
) -> Result<String, ReportError> {
    let not_applicable = report
        .ai_readiness_metrics
        .as_ref()
        .is_some_and(AiReadinessMetrics::is_not_applicable);

    let mut report_value = to_value(report)?;
    if not_applicable && let Some(obj) = report_value.as_object_mut() {
        obj.insert("overall_score".to_string(), Value::Null);
        obj.insert("grade".to_string(), Value::String("N/A".to_string()));
    }

    let mut output = json!({
        "schema": QUALITY_JSON_SCHEMA,
        "tool": "sbom-tools",
        "version": env!("CARGO_PKG_VERSION"),
        "sbom": sbom,
        "profile": report.profile.to_string(),
        "applicable": !not_applicable,
        "report": report_value,
    });
    if let Some(obj) = output.as_object_mut() {
        obj.extend(run);
    }
    serde_json::to_string_pretty(&output)
        .map_err(|e| ReportError::SerializationError(e.to_string()))
}

fn to_value<T: serde::Serialize>(value: &T) -> Result<Value, ReportError> {
    serde_json::to_value(value).map_err(|e| ReportError::SerializationError(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DocumentMetadata, NormalizedSbom};
    use crate::quality::{QualityScorer, ScoringProfile};

    fn as_of() -> Timestamp {
        crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant")
    }

    fn report(sbom: &NormalizedSbom, profile: ScoringProfile) -> QualityReport {
        QualityScorer::new(profile).with_as_of(as_of()).score(sbom)
    }

    fn render(profile: ScoringProfile, path: &str) -> Value {
        let sbom = NormalizedSbom::new(DocumentMetadata::default());
        let json = generate_quality_json(&report(&sbom, profile), Path::new(path));
        serde_json::from_str(&json.expect("renders")).expect("JSON")
    }

    #[test]
    fn names_the_tool_the_sbom_and_the_profile() {
        let value = render(ScoringProfile::LicenseCompliance, "dir/app.cdx.json");
        assert_eq!(value["schema"], "sbom-tools/quality/v1");
        assert_eq!(value["tool"], "sbom-tools");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["sbom"], "app.cdx.json");
        assert_eq!(value["profile"], "license-compliance");
        assert_eq!(value["applicable"], true);
        assert!(value["report"]["overall_score"].is_number());
        assert_eq!(render(ScoringProfile::Standard, "-")["sbom"], "-");
    }

    /// An AI-readiness run without ML components is N/A, not a failing 0.
    #[test]
    fn a_not_applicable_ai_readiness_run_has_no_score() {
        let value = render(ScoringProfile::AiReadiness, "model.cdx.json");
        assert_eq!(value["applicable"], false);
        assert!(value["report"]["overall_score"].is_null());
        assert_eq!(value["report"]["grade"], "N/A");
    }

    /// A writer that is not given the bytes claims no digest, and one that
    /// is not told the instant no clock.
    #[test]
    fn a_report_without_its_sbom_is_bound_to_none() {
        let value = render(ScoringProfile::Standard, "app.cdx.json");
        for key in ["subject", "as_of", "enriched_by"] {
            assert!(value.get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn states_the_bytes_the_instant_and_the_sources() {
        let sbom = NormalizedSbom::new(DocumentMetadata::default());
        let report = report(&sbom, ScoringProfile::Standard);
        let render = |assessed: &AssessedSbom<'_>, sources: &[EnrichmentSource]| -> Value {
            let json = generate_quality_json_at(&report, assessed, as_of(), sources);
            serde_json::from_str(&json.expect("renders")).expect("JSON")
        };

        let named = AssessedSbom::new(&sbom, b"abc").with_file_name("dir/app.cdx.json");
        let value = render(&named, &[EnrichmentSource::Osv, EnrichmentSource::Vex]);
        // SHA-256 of "abc" (FIPS 180-2, appendix B.1).
        assert_eq!(
            value["subject"]["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(value["subject"]["file_name"], "app.cdx.json");
        assert_eq!(value["sbom"], "app.cdx.json");
        assert_eq!(value["as_of"], "2026-10-12T00:00:00Z");
        assert_eq!(value["enriched_by"], json!(["osv", "vex"]));

        let piped = render(&AssessedSbom::new(&sbom, b"abc"), &[]);
        assert_eq!(piped["sbom"], "-");
        assert!(piped["subject"].get("file_name").is_none());
        assert!(piped.get("enriched_by").is_none());
    }
}
