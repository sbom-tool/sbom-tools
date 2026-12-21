//! BSI/G7 "SBOM for AI — Minimum Elements" (Feb 2026) minimum-elements
//! READINESS checks.
//!
//! The BSI/G7 guidance enumerates the minimum elements an AI-BOM should carry,
//! grouped into seven clusters: document **Metadata**, **System-Level**
//! description, **Models**, **Datasets**, **Infrastructure**, and **Security**.
//! This module maps each minimum element onto the AI-BOM metadata sbom-tools
//! already parses ([`MlModelInfo`], [`DatasetInfo`], [`DocumentMetadata`]) and
//! reports, element-by-element, which are present.
//!
//! Scope and framing:
//! - This is a *minimum-elements readiness* assessment, not a legal-conformity
//!   guarantee. Passing every check does not certify an AI-BOM as BSI/G7
//!   conformant; it reports which minimum elements are declared.
//! - When the SBOM carries no ML-model or dataset metadata the profile is
//!   *not applicable*: the result's applicability says so, with the reason,
//!   and no finding is reported, rather than failing every non-AI SBOM
//!   (mirrors the EU-AI-Act non-AI guard exactly).
//! - Some clusters (data-flow, AI-specific security controls, exploitability
//!   references) have no home in the model yet; those elements emit an
//!   informational "not declared" finding so the readiness scorecard stays
//!   complete rather than silently omitting them.
//!
//! Severity is tuned to the BSI/G7 normative language: MUST elements are
//! Errors, SHOULD elements are Warnings, and discretionary / not-yet-modeled
//! elements are informational.

use super::ai_shared::push_untyped_ml_warning;
use super::evidence::ComponentView;
use super::shared::{invalid_digest_note_of, unparseable_timestamp_of};
use super::*;
use crate::model::ComponentType;

/// Why the profile does not apply to an SBOM without AI/ML content: the
/// result's not-applicable reason.
const NOT_APPLICABLE_REASON: &str = "[BSI-AI] Not applicable: SBOM contains no \
     machine-learning-model components, ML-model metadata, or AI-dataset evidence, so BSI/G7 \
     SBOM-for-AI minimum-elements readiness cannot be assessed (readiness profile, not a \
     legal-conformity guarantee)";

impl ComplianceChecker {
    // ════════════════════════════════════════════════════════════════════
    // BSI/G7 SBOM-for-AI Minimum Elements readiness
    // ════════════════════════════════════════════════════════════════════

    pub(crate) fn check_bsi_sbom_for_ai(
        &self,
        ctx: &ComplianceContext<'_, '_>,
        findings: &mut Findings,
    ) {
        // ML-model and dataset components drive the readiness checks. The
        // classification and the N/A gate are shared with the EU-AI-Act
        // profile (the evidence's AI-BOM scope, which compliance/ai_shared.rs
        // derives) so the two profiles scope identically by construction:
        // ML components are recognised by type OR parsed modelCard/AI-profile
        // metadata, and datasets require real dataset evidence (a bare
        // `type: data` config bundle is not an AI dataset and must not fail
        // the MUST dataset elements).
        let scope = ctx.ev.ai();

        // N/A gate: no AI/ML content at all → the profile does not apply,
        // never a failure (a non-AI SBOM is simply out of scope here).
        // Mirrors the EU-AI-Act non-AI guard exactly.
        if !scope.applicable {
            findings.not_applicable(NOT_APPLICABLE_REASON);
            return;
        }
        let violations = &mut findings.violations;

        // Evasion guard: ML-looking components (pkg:huggingface PURL or
        // model-card reference) that are neither typed machine-learning-model
        // nor carry ML metadata keep the profile applicable and are surfaced,
        // so untyping a model cannot dodge the assessment.
        push_untyped_ml_warning(
            ctx.ev
                .components_at(&scope.untyped_models)
                .map(|c| c.name()),
            ViolationSeverity::Warning,
            "BSI-AI",
            "BSI/G7 SBOM-for-AI: applicability (mistyped ML content)",
            "SBOM-BSIAI-UNTYPED-ML",
            violations,
        );

        let ml_components: Vec<_> = ctx.ev.components_at(&scope.models).collect();
        let dataset_components: Vec<_> = ctx.ev.components_at(&scope.datasets).collect();

        self.check_bsiai_metadata_cluster(ctx, violations);
        self.check_bsiai_system_level_cluster(ctx, &ml_components, violations);
        self.check_bsiai_models_cluster(&ml_components, violations);
        self.check_bsiai_datasets_cluster(&dataset_components, violations);
        self.check_bsiai_infrastructure_cluster(&ml_components, violations);
        self.check_bsiai_security_cluster(&ml_components, &dataset_components, violations);
    }

    /// Metadata cluster — the document-level minimum elements: author/creator,
    /// data-format name + version, timestamp, ≥1 tool creator, and a signature
    /// (informational when absent).
    fn check_bsiai_metadata_cluster(
        &self,
        ctx: &ComplianceContext<'_, '_>,
        violations: &mut Vec<Violation>,
    ) {
        let doc = ctx.ev.document();

        // Author / creator present (MUST).
        if doc.creators.is_empty() {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::DocumentMetadata,
                message: "[BSI-AI] Metadata readiness: SBOM declares no author/creator".to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Metadata / Author".to_string(),
                rule_id: "SBOM-BSIAI-META-AUTHOR",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Data-format name + version present (MUST). NormalizedSbom always knows
        // its format; the practical gap is a missing format_version string.
        if doc.format_version.is_empty() && doc.spec_version_raw.is_empty() {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::DocumentMetadata,
                message: format!(
                    "[BSI-AI] Metadata readiness: SBOM data-format version is not declared \
                     (format: {})",
                    doc.format
                ),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Metadata / Data format name + version"
                    .to_string(),
                rule_id: "SBOM-BSIAI-META-FORMAT",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Timestamp present (MUST). DocumentMetadata::created is Timestamp,
        // always ISO-8601; the risk is the source SBOM not carrying one, which
        // parsers surface as the UNIX_EPOCH sentinel (see
        // DocumentMetadata::has_known_timestamp).
        if !doc.has_known_timestamp {
            let message = unparseable_timestamp_of(doc.created_unparsed).map_or_else(
                || {
                    "[BSI-AI] Metadata readiness: SBOM creation timestamp missing or invalid"
                        .to_string()
                },
                |gap| format!("[BSI-AI] Metadata readiness: SBOM has {gap}"),
            );
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::DocumentMetadata,
                message,
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Metadata / Timestamp".to_string(),
                rule_id: "SBOM-BSIAI-META-TIMESTAMP",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: doc.created_unparsed.and_then(observed),
            });
        }

        // At least one tool creator (SHOULD).
        if !doc.has_tool_creator {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::DocumentMetadata,
                message: "[BSI-AI] Metadata readiness: SBOM does not identify the generation tool"
                    .to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Metadata / Generation tool".to_string(),
                rule_id: "SBOM-BSIAI-META-TOOL",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Signature present (informational when absent — discretionary
        // element). An entry without a value is no signature, as for the
        // CRA, CISA 2026 and FSCT checks (`document_signed`).
        if !doc.signed {
            violations.push(Violation {
                severity: ViolationSeverity::Info,
                category: ViolationCategory::IntegrityInfo,
                message: "[BSI-AI] Metadata readiness: SBOM carries no document signature \
                          (integrity attestation recommended)"
                    .to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Metadata / Signature".to_string(),
                rule_id: "SBOM-BSIAI-META-SIGNATURE",
                component_id: None,
                counts: None,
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

    /// System-Level cluster — a primary AI-system component must be
    /// identifiable, and a producer/supplier should be declared. Data-flow /
    /// usage / I/O elements have no model home yet → informational.
    fn check_bsiai_system_level_cluster(
        &self,
        ctx: &ComplianceContext<'_, '_>,
        ml_components: &[ComponentView<'_, '_>],
        violations: &mut Vec<Violation>,
    ) {
        // A primary AI-system component is identifiable when either the SBOM's
        // primary component is an ML model / application, or — failing an
        // explicit primary — at least one ML component exists to anchor the
        // system description.
        let primary = ctx.ev.primary();
        let primary_is_ai_system = primary.is_some_and(|c| {
            matches!(
                c.component_type(),
                ComponentType::MachineLearningModel | ComponentType::Application
            )
        });
        let has_ai_anchor = primary_is_ai_system || !ml_components.is_empty();
        if !has_ai_anchor {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::ComponentIdentification,
                message: "[BSI-AI] System-Level readiness: no primary AI-system component is \
                          identifiable (expected a MachineLearningModel or primary Application)"
                    .to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — System-Level / Primary AI system".to_string(),
                rule_id: "SBOM-BSIAI-SYS-PRIMARY",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Producer / supplier of the AI system (SHOULD). Satisfied when the
        // primary component (or, lacking one, any ML component) declares a
        // supplier/author, or the document carries an organization creator
        // (any one, whatever its name).
        let producer_known = primary.is_some_and(|c| c.producer().is_known())
            || ml_components.iter().any(|c| c.producer().is_known())
            || ctx.ev.document().has_organization_creator;
        if !producer_known {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::SupplierInfo,
                message: "[BSI-AI] System-Level readiness: no producer/supplier of the AI system \
                          is declared"
                    .to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — System-Level / Producer".to_string(),
                rule_id: "SBOM-BSIAI-SYS-PRODUCER",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // Data-flow / usage / input-output description: not modeled yet →
        // informational "not declared" so the scorecard is complete.
        violations.push(Violation {
            severity: ViolationSeverity::Info,
            category: ViolationCategory::DocumentMetadata,
            message: "[BSI-AI] System-Level readiness: AI-system data-flow / usage / input-output \
                      description is not declared (no SBOM field carries it today)"
                .to_string(),
            element: None,
            requirement: "BSI/G7 SBOM-for-AI — System-Level / Data flow & usage".to_string(),
            rule_id: "SBOM-BSIAI-SYS-DATAFLOW",
            component_id: None,
            counts: None,
            standard_refs: Cow::Borrowed(&[]),
            remediation: None,
            finding_detail: None,
            severity_override: None,
            deadline: None,
            field: None,
            observed: None,
        });
    }

    /// Models cluster — the strongest cluster: per ML component, check name,
    /// version, identifier, weight hash, NIST-approved hash algorithm, model
    /// card, architecture, training datasets, limitations, and license.
    fn check_bsiai_models_cluster(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        violations: &mut Vec<Violation>,
    ) {
        let mut without_name = Vec::new();
        let mut without_version = Vec::new();
        let mut without_identifier = Vec::new();
        let mut without_hash = Vec::new();
        let mut weak_hash = Vec::new();
        let mut without_model_card = Vec::new();
        let mut without_architecture = Vec::new();
        let mut without_datasets = Vec::new();
        let mut without_limitations = Vec::new();
        let mut without_license = Vec::new();

        for c in ml_components {
            // Name, version and license need real values: a placeholder
            // (TBD, N/A) or a sentinel (NOASSERTION) declares nothing, as
            // in every other profile's presence checks.
            if !c.name_known_not_placeholder() {
                without_name.push(c.canonical_id().to_string());
            }
            if !c.version().is_known() {
                without_version.push(c.name().to_string());
            }
            if !c.ids().any() {
                without_identifier.push(c.name().to_string());
            }

            // Weight hash present (AI-010 logic: any hash on the component).
            // Only plausible digests count (see `plausible_digest`).
            let hashes = c.hashes().facts;
            if !hashes.plausible {
                without_hash.push(*c);
            } else if !hashes.plausible_nist_approved {
                // Hash present but none use a NIST-approved algorithm
                // (NIST-approved SHA-256+ — intentionally NOT the TR-03183-2 §5.2.2
                // SHA-512 rule; the AI guidance asks for NIST-approved algorithms).
                weak_hash.push(*c);
            }

            // Model card (AI-001): a modelCard-derived URL, or a spec-valid
            // `model-card` external reference on the component (the parser
            // only copies the URL into `ml_model.model_card_url` when a
            // modelCard object exists, so the raw reference must count too).
            if !c.references_model_card() {
                without_model_card.push(c.name().to_string());
            }
            // Architecture declared (AI-002).
            if !c.declares_architecture() {
                without_architecture.push(c.name().to_string());
            }
            // Training datasets referenced (AI-003): modelParameters.datasets or
            // dataset-evidenced components nested under the model.
            if !c.declares_training_datasets() {
                without_datasets.push(c.name().to_string());
            }
            // Limitations stated (AI-008).
            if !c.states_limitations() {
                without_limitations.push(c.name().to_string());
            }
            // License present.
            if !c.licenses().is_known() {
                without_license.push(c.name().to_string());
            }
        }

        // MUST elements (Error).
        push_model_finding(
            violations,
            ViolationSeverity::Error,
            ViolationCategory::ComponentIdentification,
            &without_name,
            ml_components.len(),
            "declare no name",
            "BSI/G7 SBOM-for-AI — Models / Model name",
            "SBOM-BSIAI-MODEL-NAME",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Error,
            ViolationCategory::ComponentIdentification,
            &without_version,
            ml_components.len(),
            "declare no version",
            "BSI/G7 SBOM-for-AI — Models / Model version",
            "SBOM-BSIAI-MODEL-VERSION",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Error,
            ViolationCategory::ComponentIdentification,
            &without_identifier,
            ml_components.len(),
            "carry no unique identifier (PURL/CPE/SWHID/SWID)",
            "BSI/G7 SBOM-for-AI — Models / Model identifier",
            "SBOM-BSIAI-MODEL-IDENTIFIER",
        );
        push_hash_finding(
            violations,
            ViolationSeverity::Error,
            &without_hash,
            ml_components.len(),
            "carry no model-weight hash value",
            "BSI/G7 SBOM-for-AI — Models / Model hash value",
            "SBOM-BSIAI-MODEL-HASH",
        );
        push_hash_finding(
            violations,
            ViolationSeverity::Error,
            &weak_hash,
            ml_components.len(),
            "use no NIST-approved hash algorithm (SHA-256+) for their weights",
            "BSI/G7 SBOM-for-AI — Models / Hash algorithm",
            "SBOM-BSIAI-MODEL-HASH-ALGO",
        );

        // SHOULD elements (Warning).
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DocumentMetadata,
            &without_model_card,
            ml_components.len(),
            "reference no model card",
            "BSI/G7 SBOM-for-AI — Models / Model card",
            "SBOM-BSIAI-MODEL-CARD",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DocumentMetadata,
            &without_architecture,
            ml_components.len(),
            "declare no architecture",
            "BSI/G7 SBOM-for-AI — Models / Architecture",
            "SBOM-BSIAI-MODEL-ARCHITECTURE",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DependencyInfo,
            &without_datasets,
            ml_components.len(),
            "reference no training datasets",
            "BSI/G7 SBOM-for-AI — Models / Training datasets",
            "SBOM-BSIAI-MODEL-DATASETS",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DocumentMetadata,
            &without_limitations,
            ml_components.len(),
            "state no limitations",
            "BSI/G7 SBOM-for-AI — Models / Limitations",
            "SBOM-BSIAI-MODEL-LIMITATIONS",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::LicenseInfo,
            &without_license,
            ml_components.len(),
            "declare no license",
            "BSI/G7 SBOM-for-AI — Models / Model license",
            "SBOM-BSIAI-MODEL-LICENSE",
        );
    }

    /// Datasets cluster — per Data component: name, identifier, hash, license,
    /// sensitivity classification, and provenance / intended-use (now available
    /// from the SPDX dataset-field wiring).
    fn check_bsiai_datasets_cluster(
        &self,
        dataset_components: &[ComponentView<'_, '_>],
        violations: &mut Vec<Violation>,
    ) {
        let mut without_name = Vec::new();
        let mut without_identifier = Vec::new();
        let mut without_hash = Vec::new();
        let mut without_license = Vec::new();
        let mut without_sensitivity = Vec::new();
        let mut without_provenance = Vec::new();

        for c in dataset_components {
            if !c.name_known_not_placeholder() {
                without_name.push(c.canonical_id().to_string());
            }
            if !c.ids().any() {
                without_identifier.push(c.name().to_string());
            }
            if !c.hashes().facts.plausible {
                without_hash.push(*c);
            }
            if !c.licenses().is_known() {
                without_license.push(c.name().to_string());
            }
            // Sensitivity classification present (a classification of "none"
            // still counts as a declaration), or a confidentiality level.
            if !c.declares_sensitivity_or_confidentiality() {
                without_sensitivity.push(c.name().to_string());
            }
            // Provenance / intended-use (now available from Part 1: intended
            // use, preprocessing, anonymization, or governance owners).
            if !c.declares_dataset_provenance() {
                without_provenance.push(c.name().to_string());
            }
        }

        // MUST elements (Error).
        push_model_finding(
            violations,
            ViolationSeverity::Error,
            ViolationCategory::ComponentIdentification,
            &without_name,
            dataset_components.len(),
            "declare no name",
            "BSI/G7 SBOM-for-AI — Datasets / Dataset name",
            "SBOM-BSIAI-DATASET-NAME",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Error,
            ViolationCategory::ComponentIdentification,
            &without_identifier,
            dataset_components.len(),
            "carry no unique identifier (PURL/CPE/SWHID/SWID)",
            "BSI/G7 SBOM-for-AI — Datasets / Dataset identifier",
            "SBOM-BSIAI-DATASET-IDENTIFIER",
        );

        // SHOULD elements (Warning).
        push_hash_finding(
            violations,
            ViolationSeverity::Warning,
            &without_hash,
            dataset_components.len(),
            "carry no hash value",
            "BSI/G7 SBOM-for-AI — Datasets / Dataset hash value",
            "SBOM-BSIAI-DATASET-HASH",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::LicenseInfo,
            &without_license,
            dataset_components.len(),
            "declare no license",
            "BSI/G7 SBOM-for-AI — Datasets / Dataset license",
            "SBOM-BSIAI-DATASET-LICENSE",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DocumentMetadata,
            &without_sensitivity,
            dataset_components.len(),
            "declare no sensitivity classification",
            "BSI/G7 SBOM-for-AI — Datasets / Sensitivity classification",
            "SBOM-BSIAI-DATASET-SENSITIVITY",
        );
        push_model_finding(
            violations,
            ViolationSeverity::Warning,
            ViolationCategory::DocumentMetadata,
            &without_provenance,
            dataset_components.len(),
            "declare no provenance / intended-use",
            "BSI/G7 SBOM-for-AI — Datasets / Provenance & intended use",
            "SBOM-BSIAI-DATASET-PROVENANCE",
        );
    }

    /// Infrastructure cluster — an ML component should link to its runtime /
    /// framework dependencies (a BOM / HBOM link, or any dependency edge).
    /// Informational when no such link exists; silent when the SBOM has no
    /// ML-model components at all (a recommendation about models that do not
    /// exist — e.g. dataset-only SBOMs — is meaningless).
    fn check_bsiai_infrastructure_cluster(
        &self,
        ml_components: &[ComponentView<'_, '_>],
        violations: &mut Vec<Violation>,
    ) {
        // Does any ML component participate in a runtime/framework dependency
        // edge (excluding `trained-on` dataset links), or carry an
        // ExternalRefType::Bom link to a runtime/framework BOM?
        let has_infra_link = ml_components
            .iter()
            .any(|c| c.touched_non_training() || c.references_bom());

        if !ml_components.is_empty() && !has_infra_link {
            violations.push(Violation {
                severity: ViolationSeverity::Info,
                category: ViolationCategory::DependencyInfo,
                message: "[BSI-AI] Infrastructure readiness: no ML component links to its runtime \
                          / framework dependencies (no dependency edge or BOM/HBOM reference)"
                    .to_string(),
                element: None,
                requirement: "BSI/G7 SBOM-for-AI — Infrastructure / Runtime & framework"
                    .to_string(),
                rule_id: "SBOM-BSIAI-INFRA-RUNTIME",
                component_id: None,
                counts: None,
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

    /// Security cluster — AI-specific security controls have no SBOM schema
    /// home yet (informational placeholder), while exploitability references
    /// are checked against actual component vulnerabilities and security /
    /// advisory external references (sharing `AI-011` logic).
    fn check_bsiai_security_cluster<'e, 'a>(
        &self,
        ml_components: &[ComponentView<'e, 'a>],
        dataset_components: &[ComponentView<'e, 'a>],
        violations: &mut Vec<Violation>,
    ) {
        violations.push(Violation {
            severity: ViolationSeverity::Info,
            category: ViolationCategory::SecurityInfo,
            message: "[BSI-AI] Security readiness: no AI-specific security controls are declared \
                      (no SBOM field carries them today)"
                .to_string(),
            element: None,
            requirement: "BSI/G7 SBOM-for-AI — Security / AI security controls".to_string(),
            rule_id: "SBOM-BSIAI-SEC-CONTROLS",
            component_id: None,
            counts: None,
            standard_refs: Cow::Borrowed(&[]),
            remediation: None,
            finding_detail: None,
            severity_override: None,
            deadline: None,
            field: None,
            observed: None,
        });

        // Check exploitability/advisory linkage on ML components (or datasets
        // for dataset-only AI-BOMs), mirroring AI-011.
        let cohort = if ml_components.is_empty() {
            dataset_components
        } else {
            ml_components
        };
        let without_exploitability: Vec<String> = cohort
            .iter()
            .filter(|c| !c.has_exploitability_reference())
            .map(|c| c.name().to_string())
            .collect();
        if cohort.is_empty() || !without_exploitability.is_empty() {
            let (message, element, counts) = if cohort.is_empty() {
                (
                    "[BSI-AI] Security readiness: no exploitability or security/advisory \
                     reference is declared"
                        .to_string(),
                    None,
                    None,
                )
            } else {
                (
                    format!(
                        "[BSI-AI] Security readiness: {}/{} AI component(s) declare no \
                         vulnerability or security/advisory exploitability reference: {}",
                        without_exploitability.len(),
                        cohort.len(),
                        truncate_list(&without_exploitability, 5)
                    ),
                    without_exploitability.first().cloned(),
                    Some(ViolationCounts {
                        affected: without_exploitability.len(),
                        total: cohort.len(),
                    }),
                )
            };
            violations.push(Violation {
                severity: ViolationSeverity::Info,
                category: ViolationCategory::SecurityInfo,
                message,
                element,
                requirement: "BSI/G7 SBOM-for-AI — Security / Exploitability reference".to_string(),
                rule_id: "SBOM-BSIAI-SEC-EXPLOITABILITY",
                component_id: None,
                counts,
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

/// Push a per-component readiness finding when `failing` is non-empty. `verb`
/// completes the sentence "N component(s) <verb>: <list>". `total` is the
/// size of the cluster cohort the failing components were drawn from (ML
/// models or datasets), carried as structured [`ViolationCounts`].
#[allow(clippy::too_many_arguments)]
fn push_model_finding(
    violations: &mut Vec<Violation>,
    severity: ViolationSeverity,
    category: ViolationCategory,
    failing: &[String],
    total: usize,
    verb: &str,
    requirement: &str,
    rule_id: &'static str,
) {
    if failing.is_empty() {
        return;
    }
    violations.push(Violation {
        severity,
        category,
        message: format!(
            "[BSI-AI] {} readiness: {} component(s) {}: {}",
            requirement.rsplit('/').next().unwrap_or(requirement).trim(),
            failing.len(),
            verb,
            truncate_list(failing, 5)
        ),
        element: failing.first().cloned(),
        requirement: requirement.to_string(),
        rule_id,
        component_id: None,
        counts: Some(ViolationCounts {
            affected: failing.len(),
            total,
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

/// [`push_model_finding`] for a hash element: the components are named in
/// the message, which also says why their present hashes did not count
/// (see `invalid_digest_note_of`).
fn push_hash_finding(
    violations: &mut Vec<Violation>,
    severity: ViolationSeverity,
    failing: &[ComponentView<'_, '_>],
    total: usize,
    verb: &str,
    requirement: &str,
    rule_id: &'static str,
) {
    let names: Vec<String> = failing.iter().map(|c| c.name().to_string()).collect();
    let before = violations.len();
    push_model_finding(
        violations,
        severity,
        ViolationCategory::IntegrityInfo,
        &names,
        total,
        verb,
        requirement,
        rule_id,
    );
    if violations.len() > before
        && let Some(v) = violations.last_mut()
    {
        v.message.push_str(&invalid_digest_note_of(
            failing.iter().map(|c| (c.name(), c.hashes().raw)),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Component, DatasetInfo, DatasetRef, Hash, HashAlgorithm, MlModelInfo, Organization,
    };

    /// Pinned to the shared test clock (tests/common/clock.rs).
    fn checker(level: ComplianceLevel) -> ComplianceChecker {
        let as_of =
            crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant");
        ComplianceChecker::new(level).with_as_of(as_of)
    }

    fn full_ml_component(name: &str) -> Component {
        let mut c = Component::new(name.to_string(), name.to_string())
            .with_version("1.0.0".to_string())
            .with_purl(format!("pkg:huggingface/{name}@1.0.0"));
        c.component_type = ComponentType::MachineLearningModel;
        c.description = Some("A documented model".to_string());
        c.licenses.declared = vec![crate::model::LicenseExpression::new(
            "Apache-2.0".to_string(),
        )];
        c.hashes.push(Hash::new(
            HashAlgorithm::Sha256,
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        ));
        c.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            model_card_url: Some("https://example.test/card".to_string()),
            use_cases: vec!["sentiment-analysis".to_string()],
            training_datasets: vec![DatasetRef {
                reference: Some("data-1".to_string()),
                name: Some("reviews".to_string()),
                purl: None,
            }],
            limitations: Some("English only".to_string()),
            ..MlModelInfo::default()
        }));
        c
    }

    fn bare_ml_component(name: &str) -> Component {
        let mut c = Component::new(name.to_string(), name.to_string());
        c.component_type = ComponentType::MachineLearningModel;
        c.ml_model = Some(Box::new(MlModelInfo::default()));
        c
    }

    fn full_dataset_component(name: &str) -> Component {
        let mut c = Component::new(name.to_string(), name.to_string())
            .with_purl(format!("pkg:generic/{name}"));
        c.component_type = ComponentType::Data;
        c.supplier = Some(Organization::new("DataCorp".to_string()));
        c.licenses.declared = vec![crate::model::LicenseExpression::new(
            "CC-BY-4.0".to_string(),
        )];
        c.hashes.push(Hash::new(
            HashAlgorithm::Sha256,
            "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
        ));
        c.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            sensitivity_classifications: vec!["none".to_string()],
            intended_use: Some("model fine-tuning".to_string()),
            governance_owners: vec!["Data Team".to_string()],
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

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert!(result.is_compliant, "non-AI SBOM must not fail BSI-AI");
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
    fn fully_documented_aibom_passes_model_and_dataset_checks() {
        use crate::model::{Creator, CreatorType, DependencyEdge, DependencyType};
        let mut sbom = NormalizedSbom::default();
        sbom.document.format_version = "1.6".to_string();
        sbom.document.creators.push(Creator {
            creator_type: CreatorType::Tool,
            name: "sbom-tools".to_string(),
            email: None,
        });
        let model = full_ml_component("model-a");
        let dataset = full_dataset_component("data-1");
        let model_id = model.canonical_id.clone();
        let dataset_id = dataset.canonical_id.clone();
        add(&mut sbom, model);
        add(&mut sbom, dataset);
        // Give the model an infrastructure (runtime) dependency edge.
        sbom.edges.push(DependencyEdge::new(
            model_id,
            dataset_id,
            DependencyType::DependsOn,
        ));

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        // No Error-severity (MUST) findings on a well-documented AI-BOM.
        assert!(
            result.is_compliant,
            "well-documented AI-BOM should pass all MUST checks; violations: {:?}",
            result
                .violations
                .iter()
                .filter(|v| v.severity == ViolationSeverity::Error)
                .collect::<Vec<_>>()
        );
        // The Models / Datasets MUST element checks must not appear.
        let ids: Vec<_> = result.violations.iter().map(|v| v.rule_id).collect();
        for must in [
            "SBOM-BSIAI-MODEL-NAME",
            "SBOM-BSIAI-MODEL-VERSION",
            "SBOM-BSIAI-MODEL-IDENTIFIER",
            "SBOM-BSIAI-MODEL-HASH",
            "SBOM-BSIAI-MODEL-HASH-ALGO",
            "SBOM-BSIAI-DATASET-NAME",
            "SBOM-BSIAI-DATASET-IDENTIFIER",
        ] {
            assert!(!ids.contains(&must), "unexpected MUST finding {must}");
        }
    }

    #[test]
    fn sparse_aibom_flags_specific_element_checks() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, bare_ml_component("model-a"));

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        let ids: Vec<_> = result.violations.iter().map(|v| v.rule_id).collect();
        // Bare model has no version, identifier, hash, model card, architecture,
        // datasets, limitations, or license.
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-VERSION"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-IDENTIFIER"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-HASH"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-CARD"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-ARCHITECTURE"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-DATASETS"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-LIMITATIONS"));
        assert!(ids.contains(&"SBOM-BSIAI-MODEL-LICENSE"));
        // Document metadata gaps too (no creators/timestamp default is valid).
        assert!(ids.contains(&"SBOM-BSIAI-META-AUTHOR"));
        // MUST gaps make it non-compliant.
        assert!(!result.is_compliant);
    }

    #[test]
    fn weak_hash_algorithm_flags_hash_algo_element() {
        let mut sbom = NormalizedSbom::default();
        let mut c = full_ml_component("model-a");
        // Replace the SHA-256 weight hash with a weak MD5 one.
        c.hashes.clear();
        c.hashes.push(Hash::new(
            HashAlgorithm::Md5,
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ));
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        let ids: Vec<_> = result.violations.iter().map(|v| v.rule_id).collect();
        assert!(
            ids.contains(&"SBOM-BSIAI-MODEL-HASH-ALGO"),
            "MD5 weight hash should flag the hash-algorithm element"
        );
        // A hash IS present, so the missing-hash element must not fire.
        assert!(!ids.contains(&"SBOM-BSIAI-MODEL-HASH"));
    }

    /// Only a plausible digest is a weight hash: an MD5 value that is not
    /// 32 hex characters counts as no hash at all, and the finding says why.
    #[test]
    fn implausible_weight_digest_is_no_weight_hash() {
        let mut sbom = NormalizedSbom::default();
        let mut c = full_ml_component("model-a");
        c.hashes.clear();
        c.hashes
            .push(Hash::new(HashAlgorithm::Md5, "abc".to_string()));
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        let missing = result
            .violations
            .iter()
            .find(|v| v.rule_id == "SBOM-BSIAI-MODEL-HASH")
            .expect("an implausible digest is no weight hash");
        assert!(
            missing.message.ends_with(
                "; hashes that do not count: model-a (MD5 digest is not 32 hex characters)"
            ),
            "the finding names why the present hash did not count: {}",
            missing.message
        );
        assert_eq!(missing.element.as_deref(), Some("model-a"));
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-BSIAI-MODEL-HASH-ALGO"),
            "no counted hash, so no algorithm to judge"
        );
    }

    #[test]
    fn dataset_provenance_available_from_spdx_fields() {
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("data-x".to_string(), "data-x".to_string())
            .with_purl("pkg:generic/data-x".to_string());
        c.component_type = ComponentType::Data;
        c.dataset = Some(DatasetInfo {
            // Provenance via preprocessing only (no governance owners).
            preprocessing: vec!["dedup".to_string()],
            sensitivity_classifications: vec!["none".to_string()],
            ..DatasetInfo::default()
        });
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-BSIAI-DATASET-PROVENANCE"),
            "preprocessing should satisfy the dataset provenance element"
        );
    }

    #[test]
    fn data_component_without_dataset_evidence_is_not_applicable() {
        // Flagship over-match fix: a web-app SBOM with a `type: data` config
        // bundle (no dataset struct) must be N/A — previously it failed with
        // a blocking SBOM-BSIAI-DATASET-IDENTIFIER Error.
        let mut sbom = NormalizedSbom::default();
        let mut lib =
            Component::new("lib".to_string(), "lib".to_string()).with_version("1.0.0".to_string());
        lib.component_type = ComponentType::Library;
        add(&mut sbom, lib);
        let mut cfg = Component::new("app-config".to_string(), "app-config".to_string());
        cfg.component_type = ComponentType::Data;
        add(&mut sbom, cfg);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert!(
            result.is_compliant,
            "web app with config data component must not fail BSI-AI; got {:?}",
            result.violations
        );
        assert!(!result.is_applicable());
        assert!(result.violations.is_empty(), "{:?}", result.violations);
    }

    #[test]
    fn mistyped_component_with_ml_metadata_is_applicable() {
        // application-typed component carrying parsed modelCard metadata must
        // be visible to the Models cluster (previously "Not applicable").
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("sentiment-model".to_string(), "sentiment-model".to_string())
            .with_version("1.0.0".to_string());
        c.component_type = ComponentType::Application;
        c.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            ..MlModelInfo::default()
        }));
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert_eq!(
            result.applicability,
            Applicability::Applicable,
            "SBOM with ML metadata must not be N/A"
        );
        let ids: Vec<_> = result.violations.iter().map(|v| v.rule_id).collect();
        // The Models element checks ran on the mistyped model (no identifier).
        assert!(
            ids.contains(&"SBOM-BSIAI-MODEL-IDENTIFIER"),
            "Models cluster should run on the mistyped model; got {ids:?}"
        );
    }

    #[test]
    fn model_card_external_ref_satisfies_model_card_element() {
        use crate::model::{ExternalRefType, ExternalReference};
        // A machine-learning-model documented via a `model-card` external
        // reference alone (no modelCard object → ml_model is None) must not
        // be flagged as lacking a model card.
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("model-a".to_string(), "model-a".to_string())
            .with_version("1.0.0".to_string());
        c.component_type = ComponentType::MachineLearningModel;
        c.external_refs.push(ExternalReference {
            ref_type: ExternalRefType::ModelCard,
            url: "https://huggingface.co/example/model-a".to_string(),
            comment: None,
            hashes: Vec::new(),
        });
        add(&mut sbom, c);

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-BSIAI-MODEL-CARD"),
            "model-card external reference must satisfy the model-card element; got {:?}",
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

        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        assert_eq!(
            result.applicability,
            Applicability::Applicable,
            "huggingface PURL must keep the profile applicable"
        );
        assert!(
            result.violations.iter().any(|v| {
                v.rule_id == "SBOM-BSIAI-UNTYPED-ML" && v.severity == ViolationSeverity::Warning
            }),
            "mistyped-ML warning should fire; got {:?}",
            result.violations
        );
    }

    #[test]
    fn all_emitted_rule_ids_are_registered_and_prefixed() {
        let mut sbom = NormalizedSbom::default();
        add(&mut sbom, bare_ml_component("model-a"));
        add(&mut sbom, {
            let mut c = Component::new("data-1".to_string(), "data-1".to_string());
            c.component_type = ComponentType::Data;
            c.dataset = Some(DatasetInfo::default());
            c
        });
        let result = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
        for v in &result.violations {
            assert!(
                super::super::rule_meta(v.rule_id).is_some(),
                "rule_id {:?} must be registered",
                v.rule_id
            );
            assert!(
                v.rule_id.starts_with("SBOM-BSIAI-"),
                "all BSI-AI rule ids start with SBOM-BSIAI-, got {:?}",
                v.rule_id
            );
        }
    }
}
