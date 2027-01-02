//! AI-readiness facts: which components of an SBOM are machine-learning
//! models, and which of the checks AI-001 to AI-011 each of them passes.
//!
//! What a check weighs, the score, the grade and the recommendations are
//! the scorer's (`quality/scorer.rs`), which also names the checks and fills
//! in [`AiReadinessMetrics`].

use crate::model::{Component, NormalizedSbom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Returns true if any of the JSON pointers resolves to a non-empty value in `raw`.
/// Used by the AI-readiness profile to inspect model-card fields preserved in
/// `Component.extensions.raw` that are not surfaced into the typed model.
fn has_non_empty_pointer(raw: Option<&Value>, pointers: &[&str]) -> bool {
    pointers
        .iter()
        .filter_map(|pointer| raw.and_then(|value| value.pointer(pointer)))
        .any(|value| match value {
            Value::Null => false,
            Value::Array(items) => !items.is_empty(),
            Value::Object(entries) => !entries.is_empty(),
            Value::String(text) => !text.trim().is_empty(),
            _ => true,
        })
}

/// Single AI-readiness check result
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AiCheck {
    /// Machine-readable ID, e.g. "AI-001"
    pub id: String,
    /// Human-readable name
    pub name: String,
    /// Whether the check passed for every ML component
    pub passed: bool,
    /// Optional detail message (per-component pass/fail)
    pub detail: Option<String>,
    /// Relative weight of this check (0.0–1.0)
    pub weight: f32,
}

impl AiCheck {
    /// Extract `(passed, total)` component counts from `detail` when formatted
    /// with the standard `"X/Y components passed..."` prefix.
    #[must_use]
    pub fn pass_fraction(&self) -> Option<(u32, u32)> {
        let detail = self.detail.as_deref()?;
        let fraction = detail.split_whitespace().next()?;
        let (passed_s, total_s) = fraction.split_once('/')?;
        let passed = passed_s.parse::<u32>().ok()?;
        let total = total_s.parse::<u32>().ok()?;
        (total > 0).then_some((passed.min(total), total))
    }

    /// Pass rate (`0.0..=100.0`) for this check, reflecting partial multi-model
    /// pass counts when present and falling back to `100.0` / `0.0`.
    #[must_use]
    pub fn pass_rate_pct(&self) -> f32 {
        if let Some((passed, total)) = self.pass_fraction() {
            return (passed as f32 / total as f32) * 100.0;
        }
        if self.passed { 100.0 } else { 0.0 }
    }
}

/// AI/ML model-card completeness metrics (populated only for the `AiReadiness` profile)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AiReadinessMetrics {
    /// Number of ML model components found
    pub ml_component_count: usize,
    /// True when no ML components were found — the score is N/A
    pub not_applicable: bool,
    /// Human-readable reason for N/A (when `not_applicable` is true)
    pub na_reason: Option<String>,
    /// Per-check results
    pub checks: Vec<AiCheck>,
    /// Number of ML components that passed every check
    pub components_fully_documented: usize,
}

impl AiReadinessMetrics {
    /// Whether AI readiness is not applicable to this SBOM (no ML components).
    #[must_use]
    pub const fn is_not_applicable(&self) -> bool {
        self.not_applicable
    }
}

/// The components the checks judge, in inventory order: the models, then
/// the untyped suspects.
pub(in crate::quality) fn ai_readiness_components(sbom: &NormalizedSbom) -> Vec<&Component> {
    // Shared AI-BOM scope (same classification as `validate --standard
    // ai-act/bsi-ai`): ML components by type OR parsed ML-model metadata,
    // and untyped ML suspects. Suspects are scored rather than exempted —
    // they carry no model card, so they score what they document — which
    // keeps the profile applicable exactly when the compliance profiles
    // consider the SBOM to contain ML content. Dataset-evidenced
    // components are neither models nor suspects and are never scored.
    let scope = crate::quality::compliance::ai_shared::ai_bom_scope(sbom);
    scope
        .ml_components
        .iter()
        .chain(scope.untyped_ml_components.iter())
        .copied()
        .collect()
}

/// Whether `component` passes each check, in the order of their numbers:
/// AI-001 to AI-011.
pub(in crate::quality) fn ai_readiness_results(
    sbom: &NormalizedSbom,
    component: &Component,
) -> [bool; 11] {
    use crate::quality::compliance::ai_shared::{
        declares_training_datasets, has_model_card_ref, is_meaningful_text,
        ml_has_exploitability_reference,
    };
    let ml = component.ml_model.as_ref();
    let raw = component.extensions.raw.as_ref();

    [
        // AI-001: model card URL — inline modelCard URL OR spec-valid
        // `model-card` external reference (matching BSI-AI / EU AI Act).
        ml.and_then(|m| m.model_card_url.as_deref())
            .is_some_and(is_meaningful_text)
            || has_model_card_ref(component),
        // AI-002: architecture declared — family or name (matching compliance
        // evidence and rejecting placeholders like TBD/N/A).
        ml.is_some_and(|m| {
            m.architecture_family
                .as_deref()
                .is_some_and(is_meaningful_text)
                || m.architecture_name
                    .as_deref()
                    .is_some_and(is_meaningful_text)
        }),
        // AI-003: training datasets — modelParameters.datasets, or
        // dataset-evidenced components nested under the model.
        declares_training_datasets(sbom, component),
        // AI-004: quantitative analysis — typed performance metrics, with
        // a raw-pointer fallback for SBOMs parsed before typed extraction.
        ml.is_some_and(|m| !m.performance_metrics.is_empty())
            || has_non_empty_pointer(
                raw,
                &[
                    "/modelCard/quantitativeAnalysis",
                    "/mlModel/modelCard/quantitativeAnalysis",
                ],
            ),
        // AI-005: fairness assessments. Fallback pointer corrected to the
        // spec path `fairnessAssessments` (was the non-spec ...Considerations).
        ml.is_some_and(|m| !m.fairness.is_empty())
            || has_non_empty_pointer(
                raw,
                &[
                    "/modelCard/considerations/fairnessAssessments",
                    "/mlModel/modelCard/considerations/fairnessAssessments",
                    "/mlModel/considerations/fairnessAssessments",
                    // Legacy non-spec key, retained for back-compat.
                    "/modelCard/considerations/fairnessConsiderations",
                    "/mlModel/modelCard/considerations/fairnessConsiderations",
                    "/mlModel/considerations/fairnessConsiderations",
                ],
            ),
        // AI-006: energy consumption
        ml.and_then(|m| m.energy_kwh_training).is_some(),
        // AI-007: use-cases
        ml.is_some_and(|m| m.use_cases.iter().any(|u| is_meaningful_text(u)))
            || has_non_empty_pointer(
                raw,
                &[
                    "/modelCard/considerations/useCases",
                    "/mlModel/modelCard/considerations/useCases",
                    "/mlModel/considerations/useCases",
                ],
            ),
        // AI-008: limitations (rejecting empty/placeholder values)
        ml.and_then(|m| m.limitations.as_deref())
            .is_some_and(is_meaningful_text),
        // AI-009: ethical considerations
        ml.is_some_and(|m| !m.ethical_considerations.is_empty())
            || has_non_empty_pointer(
                raw,
                &[
                    "/modelCard/considerations/ethicalConsiderations",
                    "/mlModel/modelCard/considerations/ethicalConsiderations",
                    "/mlModel/considerations/ethicalConsiderations",
                ],
            ),
        // AI-010: model weight hashes present. Integrity check — requires a
        // plausible NIST-approved digest (SHA-256 or stronger), matching
        // SBOM-AIBOM-010 and BSI-AI SBOM-BSIAI-MODEL-HASH-ALGO.
        crate::quality::compliance::has_plausible_nist_hash(&component.hashes),
        // AI-011: exploitability/advisory reference present. The model is
        // only connected to the cybersecurity tooling stack (OSV/KEV/EPSS
        // /VEX) when it carries at least one vulnerability reference OR a
        // security/advisory external reference an analyst can pivot on.
        ml_has_exploitability_reference(component),
    ]
}
