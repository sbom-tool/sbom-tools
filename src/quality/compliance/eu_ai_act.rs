//! EU AI Act (Regulation (EU) 2024/1689, as amended by Regulation (EU)
//! 2026/1744, the Digital Omnibus on AI) Annex IV technical-documentation
//! READINESS checks. The amendment moved when the high-risk obligations
//! apply; the profile checks documentation only and has no dates, so it
//! checks the same either way (see docs/STANDARDS_VERSIONS.md).
//!
//! Annex IV of the AI Act enumerates the technical documentation a provider of
//! a high-risk AI system must draw up. Several of those items are, in practice,
//! an AI-BOM mandate: a general description of the model (§1), the
//! characteristics of the training data (§2(d)), and the validation/testing
//! metrics used (§2(g)). This module maps those Annex IV items onto the
//! AI-BOM metadata sbom-tools already parses ([`MlModelInfo`], [`DatasetInfo`])
//! and reports which are present.
//!
//! Scope and framing:
//! - This is a *documentation-readiness* assessment, not a legal-conformity
//!   guarantee. Passing every check does not make a system AI-Act compliant,
//!   and the tool does not itself classify a system as high-risk.
//! - When the SBOM carries no ML-model or dataset metadata the profile is
//!   *not applicable*: the result's applicability says so, with the reason,
//!   and no finding is reported, rather than failing every non-AI SBOM
//!   (mirrors the EUCC reference-only precedent in `compliance/eucc.rs`).
//! - When the CRA sidecar `is_high_risk_ai` flag is set, missing-documentation
//!   findings escalate from Info/Warning to Error: Annex IV is mandatory for
//!   high-risk systems, so gaps are blocking rather than advisory.

use super::ai_shared::push_untyped_ml_warning;
use super::evidence::ComponentView;
use super::*;

/// Why the profile does not apply to an SBOM without AI/ML content: the
/// result's not-applicable reason.
const NOT_APPLICABLE_REASON: &str = "[AI-Act] Not applicable: SBOM contains no \
     machine-learning-model components, ML-model metadata, or AI-dataset evidence, so EU AI Act \
     Annex IV technical-documentation readiness cannot be assessed (readiness profile, not a \
     legal-conformity guarantee)";

impl ComplianceChecker {
    // ════════════════════════════════════════════════════════════════════
    // EU AI Act Annex IV technical-documentation readiness (AI3)
    // ════════════════════════════════════════════════════════════════════

    pub(crate) fn check_eu_ai_act(&self, ctx: &ComplianceContext<'_, '_>, findings: &mut Findings) {
        let high_risk = self.sidecar.as_ref().is_some_and(|s| s.is_high_risk_ai);

        // ML-model and dataset components drive the readiness checks. The
        // classification and the N/A gate are shared with the BSI/G7
        // SBOM-for-AI profile (the evidence's AI-BOM scope, which
        // compliance/ai_shared.rs derives) so the two profiles scope
        // identically by construction: ML components are recognised by
        // type OR parsed modelCard/AI-profile metadata, and datasets require
        // real dataset evidence (a bare `type: data` config bundle is not an
        // AI dataset).
        let scope = ctx.ev.ai();

        // N/A gate: no AI/ML content at all → the profile does not apply,
        // never a failure (a non-AI SBOM is simply out of scope here).
        if !scope.applicable {
            findings.not_applicable(NOT_APPLICABLE_REASON);
            return;
        }
        let violations = &mut findings.violations;

        // The severity a missing-documentation finding takes. For declared
        // high-risk systems every Annex IV gap is blocking (Error); otherwise
        // gaps are surfaced as readiness Warnings.
        let missing_severity = if high_risk {
            ViolationSeverity::Error
        } else {
            ViolationSeverity::Warning
        };

        // Evasion guard: ML-looking components (pkg:huggingface PURL or
        // model-card reference) that are neither typed machine-learning-model
        // nor carry ML metadata keep the profile applicable and are surfaced,
        // so untyping a model cannot dodge the assessment. Escalated to Error
        // for declared high-risk systems so an untyped model cannot pass as
        // COMPLIANT.
        push_untyped_ml_warning(
            ctx.ev
                .components_at(&scope.untyped_models)
                .map(|c| c.name()),
            missing_severity,
            "AI-Act",
            "EU AI Act Annex IV: applicability (mistyped ML content)",
            "SBOM-AIACT-UNTYPED-ML",
            violations,
        );

        let ml_components: Vec<_> = ctx.ev.components_at(&scope.models).collect();
        let dataset_components: Vec<_> = ctx.ev.components_at(&scope.datasets).collect();

        self.check_ai_act_general_description(&ml_components, missing_severity, violations);
        self.check_ai_act_training_data(
            &ml_components,
            &dataset_components,
            missing_severity,
            violations,
        );
        self.check_ai_act_validation_metrics(&ml_components, missing_severity, violations);
        self.check_ai_act_limitations(&ml_components, high_risk, violations);
        self.check_ai_act_personal_data(&dataset_components, high_risk, violations);
        self.check_ai_act_energy(&ml_components, violations);
    }

    /// Annex IV §1 — general description of the AI system: architecture and the
    /// intended purpose / use-cases, ideally with a model card to point at.
    fn check_ai_act_general_description(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        missing_severity: ViolationSeverity,
        violations: &mut Vec<Violation>,
    ) {
        let mut without_description = Vec::new();
        let mut without_use_cases = Vec::new();
        for c in ml_components {
            // A component-level description or a model-card external
            // reference satisfies §1 on its own — independently of whether a
            // structured modelCard block was parsed into `ml_model` (the
            // parser only sets `model_card_url` when a modelCard object
            // exists, so `externalReferences[{type:"model-card"}]` must be
            // credited here directly; see `has_general_description`).
            if !c.has_general_description() {
                without_description.push(c.name().to_string());
            }
            if !c.declares_use_cases() {
                without_use_cases.push(c.name().to_string());
            }
        }

        if !without_description.is_empty() {
            violations.push(Violation {
                severity: missing_severity,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[AI-Act] Annex IV §1 readiness: {} model component(s) lack a general \
                     description (architecture / model-card): {}",
                    without_description.len(),
                    truncate_list(&without_description, 5)
                ),
                element: without_description.first().cloned(),
                requirement: "EU AI Act Annex IV §1: general description of the AI system"
                    .to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-1-DESCRIPTION",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_description.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        if !without_use_cases.is_empty() {
            violations.push(Violation {
                severity: missing_severity,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[AI-Act] Annex IV §1 readiness: {} model component(s) declare no intended \
                     purpose / use-cases: {}",
                    without_use_cases.len(),
                    truncate_list(&without_use_cases, 5)
                ),
                element: without_use_cases.first().cloned(),
                requirement: "EU AI Act Annex IV §1: intended purpose / use-cases".to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-1-PURPOSE",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_use_cases.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// Annex IV §2(d) — training-data characteristics: which datasets a model
    /// was trained on, and whether datasets carry sensitivity classifications.
    fn check_ai_act_training_data(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        dataset_components: &[ComponentView<'_, '_>],
        missing_severity: ViolationSeverity,
        violations: &mut Vec<Violation>,
    ) {
        // Every model should reference the dataset(s) it was trained on:
        // modelCard.modelParameters.datasets (SPDX 3.0 trainedOn), or
        // dataset-evidenced components nested under the model. The shared
        // fact keeps this rule, SBOM-BSIAI-MODEL-DATASETS and quality check
        // AI-003 (`ai_shared::declares_training_datasets`) in agreement on
        // what counts.
        let mut without_datasets = Vec::new();
        for c in ml_components {
            if !c.declares_training_datasets() {
                without_datasets.push(c.name().to_string());
            }
        }
        if !without_datasets.is_empty() {
            violations.push(Violation {
                severity: missing_severity,
                category: ViolationCategory::DependencyInfo,
                message: format!(
                    "[AI-Act] Annex IV §2(d) readiness: {} model component(s) reference no \
                     training datasets: {}",
                    without_datasets.len(),
                    truncate_list(&without_datasets, 5)
                ),
                element: without_datasets.first().cloned(),
                requirement: "EU AI Act Annex IV §2(d): training-data provenance".to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-2D-DATASETS",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_datasets.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Datasets should declare a sensitivity classification so a
        // personal-data / GDPR overlap can be reasoned about (§2(d) data
        // characteristics). A classification of "none" still counts as a
        // declaration.
        let mut undeclared_sensitivity = Vec::new();
        for c in dataset_components {
            if !c.classifies_sensitivity() {
                undeclared_sensitivity.push(c.name().to_string());
            }
        }
        if !undeclared_sensitivity.is_empty() {
            // Sensitivity classification is informative readiness; never harder
            // than the base missing-severity.
            violations.push(Violation {
                severity: missing_severity,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[AI-Act] Annex IV §2(d) readiness: {} dataset component(s) declare no \
                     sensitivity classification (e.g. personal-data / PII disclosure): {}",
                    undeclared_sensitivity.len(),
                    truncate_list(&undeclared_sensitivity, 5)
                ),
                element: undeclared_sensitivity.first().cloned(),
                requirement: "EU AI Act Annex IV §2(d): training-data sensitivity classification"
                    .to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-2D-SENSITIVITY",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: undeclared_sensitivity.len(),
                    total: dataset_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// Annex IV §2(g) — validation and testing procedures and the metrics used
    /// to measure accuracy/robustness. Reads AI1's typed `performance_metrics`
    /// with a raw-pointer fallback for SBOMs parsed before typed extraction.
    fn check_ai_act_validation_metrics(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        missing_severity: ViolationSeverity,
        violations: &mut Vec<Violation>,
    ) {
        let mut without_metrics = Vec::new();
        for c in ml_components {
            // Typed metrics, or the raw-pointer fallback: quantitative
            // analysis preserved in Component.extensions.raw but not surfaced
            // into the typed model (see `declares_validation_metrics`).
            if !c.declares_validation_metrics() {
                without_metrics.push(c.name().to_string());
            }
        }
        if !without_metrics.is_empty() {
            violations.push(Violation {
                severity: missing_severity,
                category: ViolationCategory::SecurityInfo,
                message: format!(
                    "[AI-Act] Annex IV §2(g) readiness: {} model component(s) provide no \
                     quantitative validation/testing metrics (accuracy / robustness): {}",
                    without_metrics.len(),
                    truncate_list(&without_metrics, 5)
                ),
                element: without_metrics.first().cloned(),
                requirement: "EU AI Act Annex IV §2(g): validation/testing metrics".to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-2G-METRICS",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_metrics.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// Annex IV §3 — foreseeable limitations / risks. Surfaced from the typed
    /// `limitations` field and any ethical considerations declared.
    fn check_ai_act_limitations(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        high_risk: bool,
        violations: &mut Vec<Violation>,
    ) {
        let mut without_limitations = Vec::new();
        for c in ml_components {
            if !c.states_limitations_or_considerations() {
                without_limitations.push(c.name().to_string());
            }
        }
        if !without_limitations.is_empty() {
            // Limitations are advisory readiness for non-high-risk systems;
            // blocking for declared high-risk systems.
            let severity = if high_risk {
                ViolationSeverity::Error
            } else {
                ViolationSeverity::Info
            };
            violations.push(Violation {
                severity,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[AI-Act] Annex IV §3 readiness: {} model component(s) state no foreseeable \
                     limitations / ethical or fairness considerations: {}",
                    without_limitations.len(),
                    truncate_list(&without_limitations, 5)
                ),
                element: without_limitations.first().cloned(),
                requirement: "EU AI Act Annex IV §3: foreseeable limitations and risks".to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-3-LIMITATIONS",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_limitations.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// Personal-data disclosure (Annex IV §2(d) + GDPR overlap). When a dataset
    /// is classified as carrying personal data / PII, that fact is surfaced as
    /// an informational readiness note so the provider documents the GDPR
    /// interaction; escalated to a Warning for declared high-risk systems.
    fn check_ai_act_personal_data(
        &self,
        dataset_components: &[ComponentView<'_, '_>],
        high_risk: bool,
        violations: &mut Vec<Violation>,
    ) {
        let mut personal_data = Vec::new();
        for c in dataset_components {
            if c.classifies_personal_data() {
                personal_data.push(c.name().to_string());
            }
        }
        // Sidecar-level personal-data flag also raises the disclosure note even
        // when no per-dataset classification is set.
        let sidecar_personal = self
            .sidecar
            .as_ref()
            .is_some_and(|s| s.processes_personal_data);

        if !personal_data.is_empty() || sidecar_personal {
            let severity = if high_risk {
                ViolationSeverity::Warning
            } else {
                ViolationSeverity::Info
            };
            let detail = if personal_data.is_empty() {
                "CRA sidecar declares the product processes personal data".to_string()
            } else {
                format!(
                    "dataset(s) classified as personal/sensitive: {}",
                    truncate_list(&personal_data, 5)
                )
            };
            violations.push(Violation {
                severity,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[AI-Act] Annex IV §2(d) readiness: training data involves personal data — \
                     document the GDPR interaction and lawful basis ({detail})"
                ),
                element: personal_data.first().cloned(),
                requirement: "EU AI Act Annex IV §2(d): personal-data disclosure".to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-2D-PERSONAL-DATA",
                component_id: None,
                // Counts only apply when per-dataset classifications drove
                // the note (the sidecar flag has no component cohort).
                counts: (!personal_data.is_empty()).then_some(ViolationCounts {
                    affected: personal_data.len(),
                    total: dataset_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// Energy / environmental disclosure (Annex IV §2(c): the computational
    /// resources used to develop, train, test and validate the AI system;
    /// explicit energy-consumption reporting is the GPAI technical
    /// documentation, Annex XI). Informational: checked per ML component so a
    /// single documented model does not mask undocumented models in multi-model
    /// AI-BOMs, and silent on dataset-only SBOMs.
    fn check_ai_act_energy(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        violations: &mut Vec<Violation>,
    ) {
        if ml_components.is_empty() {
            return;
        }
        let without_energy: Vec<String> = ml_components
            .iter()
            .filter(|c| !c.declares_training_energy())
            .map(|c| c.name().to_string())
            .collect();
        if !without_energy.is_empty() {
            let message = if without_energy.len() == ml_components.len() {
                "[AI-Act] Annex IV §2(c) readiness: no training energy consumption is \
                 modeled (computational-resources disclosure recommended)"
                    .to_string()
            } else {
                format!(
                    "[AI-Act] Annex IV §2(c) readiness: {}/{} ML component(s) omit training \
                     energy consumption (computational-resources disclosure recommended): {}",
                    without_energy.len(),
                    ml_components.len(),
                    truncate_list(&without_energy, 5)
                )
            };
            violations.push(Violation {
                severity: ViolationSeverity::Info,
                category: ViolationCategory::DocumentMetadata,
                message,
                element: if without_energy.len() == ml_components.len() && ml_components.len() == 1
                {
                    None
                } else {
                    without_energy.first().cloned()
                },
                requirement: "EU AI Act Annex IV §2(c): computational resources / energy"
                    .to_string(),
                rule_id: "SBOM-AIACT-ANNEX-IV-2C-ENERGY",
                component_id: None,
                counts: Some(ViolationCounts {
                    affected: without_energy.len(),
                    total: ml_components.len(),
                }),
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Component, ComponentType, CraSidecarMetadata, DatasetInfo, DatasetRef, MetricEntry,
        MlModelInfo,
    };

    /// Pinned to the shared test clock (tests/common/clock.rs).
    fn checker(level: ComplianceLevel) -> ComplianceChecker {
        let as_of =
            crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant");
        ComplianceChecker::new(level).with_as_of(as_of)
    }

    fn full_ml_component(name: &str) -> Component {
        let mut c =
            Component::new(name.to_string(), name.to_string()).with_version("1.0.0".to_string());
        c.component_type = ComponentType::MachineLearningModel;
        c.description = Some("A documented model".to_string());
        c.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            model_card_url: Some("https://example.test/card".to_string()),
            use_cases: vec!["sentiment-analysis".to_string()],
            training_datasets: vec![DatasetRef {
                reference: Some("data-1".to_string()),
                name: Some("reviews".to_string()),
                purl: None,
            }],
            performance_metrics: vec![MetricEntry {
                metric_type: Some("accuracy".to_string()),
                value: Some("0.97".to_string()),
                slice: None,
            }],
            limitations: Some("English only".to_string()),
            energy_kwh_training: Some(1500.0),
            ..MlModelInfo::default()
        }));
        c
    }

    fn bare_ml_component(name: &str) -> Component {
        let mut c =
            Component::new(name.to_string(), name.to_string()).with_version("1.0.0".to_string());
        c.component_type = ComponentType::MachineLearningModel;
        c.ml_model = Some(Box::new(MlModelInfo::default()));
        c
    }

    fn dataset_component(name: &str, sensitivity: &[&str]) -> Component {
        let mut c = Component::new(name.to_string(), name.to_string());
        c.component_type = ComponentType::Data;
        c.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            sensitivity_classifications: sensitivity.iter().map(|s| (*s).to_string()).collect(),
            governance_owners: Vec::new(),
            ..DatasetInfo::default()
        });
        c
    }

    fn add(sbom: &mut NormalizedSbom, c: Component) {
        sbom.components.insert(c.canonical_id.clone(), c);
    }

    #[test]
    fn non_ai_sbom_returns_not_applicable_and_does_not_fail() {
        let mut sbom = NormalizedSbom::default();
        let mut sw =
            Component::new("lib".to_string(), "lib".to_string()).with_version("1.0.0".to_string());
        sw.component_type = ComponentType::Library;
        add(&mut sbom, sw);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(result.is_compliant, "non-AI SBOM must not fail AI-Act");
        assert!(
            result.violations.is_empty(),
            "N/A is the result's applicability, not a finding: {:?}",
            result.violations
        );
        assert_eq!(
            result.applicability,
            Applicability::NotApplicable(NOT_APPLICABLE_REASON.to_string())
        );
    }

    #[test]
    fn fully_documented_ai_sbom_has_no_readiness_warnings() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, full_ml_component("model-a"));
        add(&mut sbom, dataset_component("data-1", &["none"]));

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(result.is_compliant);
        assert_eq!(
            result.warning_count, 0,
            "fully documented AI SBOM should raise no Annex IV warnings, got {:?}",
            result.violations
        );
    }

    #[test]
    fn bare_ai_sbom_flags_specific_annex_iv_checks() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, bare_ml_component("model-a"));

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        let ids: Vec<_> = result.violations.iter().map(|v| v.rule_id).collect();
        assert!(ids.contains(&"SBOM-AIACT-ANNEX-IV-1-DESCRIPTION"));
        assert!(ids.contains(&"SBOM-AIACT-ANNEX-IV-1-PURPOSE"));
        assert!(ids.contains(&"SBOM-AIACT-ANNEX-IV-2D-DATASETS"));
        assert!(ids.contains(&"SBOM-AIACT-ANNEX-IV-2G-METRICS"));
        assert!(ids.contains(&"SBOM-AIACT-ANNEX-IV-3-LIMITATIONS"));
    }

    #[test]
    fn high_risk_flag_escalates_findings_to_error() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, bare_ml_component("model-a"));

        // Without the flag: §1/§2 gaps are Warnings (not blocking).
        let baseline = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(baseline.is_compliant, "non-high-risk gaps are advisory");
        assert!(baseline.warning_count > 0);

        // With is_high_risk_ai: the same gaps become Errors.
        let sidecar = CraSidecarMetadata {
            is_high_risk_ai: true,
            ..Default::default()
        };
        let escalated = checker(ComplianceLevel::EuAiAct)
            .with_sidecar(sidecar)
            .check(&sbom);
        assert!(
            !escalated.is_compliant,
            "high-risk AI SBOM with Annex IV gaps must fail"
        );
        assert!(escalated.error_count > 0);
        // Limitations check (Info → Error under high-risk) should now be an Error.
        assert!(
            escalated.violations.iter().any(|v| {
                v.rule_id == "SBOM-AIACT-ANNEX-IV-3-LIMITATIONS"
                    && v.severity == ViolationSeverity::Error
            }),
            "limitations gap should escalate to Error under high-risk"
        );
    }

    #[test]
    fn personal_data_sensitivity_raises_disclosure_note() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, full_ml_component("model-a"));
        add(&mut sbom, dataset_component("data-1", &["pii"]));

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-2D-PERSONAL-DATA"),
            "PII-classified dataset should raise the personal-data disclosure note"
        );
    }

    #[test]
    fn validation_metrics_raw_pointer_fallback() {
        // A model with no typed performance_metrics but quantitativeAnalysis
        // preserved in extensions.raw must satisfy the §2(g) metrics check.
        let mut sbom = NormalizedSbom::default();
        let mut c = bare_ml_component("model-a");
        c.extensions.raw = Some(serde_json::json!({
            "modelCard": {
                "quantitativeAnalysis": {
                    "performanceMetrics": [{ "type": "accuracy", "value": "0.9" }]
                }
            }
        }));
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-2G-METRICS"),
            "raw-pointer quantitativeAnalysis should satisfy the metrics check"
        );
    }

    #[test]
    fn data_component_without_dataset_evidence_is_not_applicable() {
        // A `type: data` config bundle with no dataset struct must not make
        // the profile applicable (previously every Data component counted).
        let mut sbom = NormalizedSbom::default();
        let mut lib =
            Component::new("lib".to_string(), "lib".to_string()).with_version("1.0.0".to_string());
        lib.component_type = ComponentType::Library;
        add(&mut sbom, lib);
        let mut cfg = Component::new("app-config".to_string(), "app-config".to_string());
        cfg.component_type = ComponentType::Data;
        add(&mut sbom, cfg);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(result.is_compliant);
        assert!(!result.is_applicable());
        assert!(result.violations.is_empty(), "{:?}", result.violations);
    }

    #[test]
    fn mistyped_component_with_ml_metadata_is_applicable() {
        // application-typed component carrying parsed modelCard metadata must
        // be visible to the profile (previously "Not applicable").
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("sentiment-model".to_string(), "sentiment-model".to_string())
            .with_version("1.0.0".to_string());
        c.component_type = ComponentType::Application;
        c.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            ..MlModelInfo::default()
        }));
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert_eq!(
            result.applicability,
            Applicability::Applicable,
            "SBOM with ML metadata must not be N/A"
        );
        // The model checks actually ran (no use-cases declared).
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-1-PURPOSE"),
            "model checks should run on the mistyped model"
        );
    }

    #[test]
    fn component_description_counts_without_ml_model_struct() {
        // A MachineLearningModel component with a textual description but no
        // MlModelInfo must satisfy the §1 general-description element.
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("model-a".to_string(), "model-a".to_string())
            .with_version("1.0.0".to_string());
        c.component_type = ComponentType::MachineLearningModel;
        c.description = Some("Transformer encoder for English text classification".to_string());
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-1-DESCRIPTION"),
            "component description must satisfy §1 without an ml_model struct; got {:?}",
            result.violations
        );
    }

    #[test]
    fn untyped_huggingface_component_is_applicable_with_warning() {
        let mut sbom = NormalizedSbom::default();
        let c = Component::new("bert-base-uncased".to_string(), "bert".to_string())
            .with_version("1.0.0".to_string())
            .with_purl("pkg:huggingface/google-bert/bert-base-uncased@1.0.0".to_string());
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert_eq!(
            result.applicability,
            Applicability::Applicable,
            "huggingface PURL must keep the profile applicable"
        );
        assert!(
            result.violations.iter().any(|v| {
                v.rule_id == "SBOM-AIACT-UNTYPED-ML" && v.severity == ViolationSeverity::Warning
            }),
            "mistyped-ML warning should fire; got {:?}",
            result.violations
        );
    }

    #[test]
    fn energy_info_absent_when_sbom_has_no_ml_models() {
        // Dataset-only SBOM: applicable, but the model-energy recommendation
        // is about models that do not exist here and must not fire.
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, dataset_component("data-1", &["none"]));

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-2C-ENERGY"),
            "energy Info must not fire with zero ML models; got {:?}",
            result.violations
        );
        assert_eq!(
            result.applicability,
            Applicability::Applicable,
            "dataset evidence keeps the profile applicable"
        );
    }

    #[test]
    fn all_emitted_rule_ids_are_registered() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, bare_ml_component("model-a"));
        add(&mut sbom, dataset_component("data-1", &[]));
        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        for v in &result.violations {
            assert!(
                super::rule_meta(v.rule_id).is_some(),
                "rule_id {:?} must be registered",
                v.rule_id
            );
            assert!(
                v.rule_id.starts_with("SBOM-AIACT-"),
                "all AI-Act rule ids start with SBOM-AIACT-, got {:?}",
                v.rule_id
            );
        }
    }

    #[test]
    fn high_risk_sidecar_escalates_untyped_hf_model_to_non_compliant_error() {
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("bert-base".to_string(), "bert-base".to_string());
        c.component_type = ComponentType::Library;
        c.identifiers.purl = Some("pkg:huggingface/google-bert/bert-base-uncased@1.0".to_string());
        add(&mut sbom, c);

        let sidecar = CraSidecarMetadata {
            is_high_risk_ai: true,
            ..Default::default()
        };
        let result = checker(ComplianceLevel::EuAiAct)
            .with_sidecar(sidecar)
            .check(&sbom);
        assert!(
            !result.is_compliant,
            "untyped HuggingFace model in declared high-risk AI system must be NON-COMPLIANT"
        );
        assert!(
            result.violations.iter().any(|v| {
                v.rule_id == "SBOM-AIACT-UNTYPED-ML" && v.severity == ViolationSeverity::Error
            }),
            "SBOM-AIACT-UNTYPED-ML must escalate to Error under is_high_risk_ai; got {:?}",
            result.violations
        );
    }

    #[test]
    fn energy_info_checks_every_model_in_multi_model_sbom() {
        let mut sbom = NormalizedSbom::default();
        let mut documented = bare_ml_component("model-documented");
        documented.ml_model = Some(Box::new(MlModelInfo {
            energy_kwh_training: Some(120.0),
            ..Default::default()
        }));
        let undocumented = bare_ml_component("model-undocumented");
        add(&mut sbom, documented);
        add(&mut sbom, undocumented);

        let result = checker(ComplianceLevel::EuAiAct).check(&sbom);
        let energy = result
            .violations
            .iter()
            .find(|v| v.rule_id == "SBOM-AIACT-ANNEX-IV-2C-ENERGY")
            .expect("missing energy on 1 of 2 models must still emit energy finding");
        assert_eq!(
            energy.counts,
            Some(ViolationCounts {
                affected: 1,
                total: 2,
            })
        );
        assert_eq!(energy.element.as_deref(), Some("model-undocumented"));
    }
}
