//! Consolidated integration test harness: `compliance`.

#[path = "../common/clock.rs"]
mod clock;
#[path = "../common/info_classification.rs"]
mod info_classification;
#[path = "../common/json_schema.rs"]
mod json_schema;
#[path = "../common/source_mask.rs"]
mod source_mask;

mod aibom_corpus_tests;
mod attestation_declarations_tests;
mod attestation_integration_tests;
mod bsi_sbom_for_ai_tests;
mod compliance_explainability_tests;
mod compliance_invariants;
mod compliance_json_schema_tests;
mod compliance_output_parity_tests;
mod compliance_parallel_tests;
mod compliance_passes_tests;
mod compliance_properties;
mod compliance_public_paths;
mod compliance_regressions;
mod compliance_remediation_tests;
mod compliance_rule_registry_tests;
mod eu_ai_act_tests;
mod evidence_layer_lint;
mod external_ref_evidence_tests;
mod finding_identity_tests;
mod pinned_clock_tests;
mod producer_attribution_tests;
mod quality_json_schema_tests;
mod rule_catalogue_tests;
mod rule_identity_tests;
mod rule_settings_tests;
mod rules_command_tests;
mod silent_gaps_tests;
