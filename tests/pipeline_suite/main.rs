//! Consolidated integration test harness: `pipeline_suite`.

#[path = "../common/clock.rs"]
mod clock;

mod cdx_completeness_tests;
mod cdx_license_acknowledgement_tests;
mod cdx_model_snapshot_tests;
mod cdx_vulnerability_dates_tests;
mod component_field_tests;
mod determinism_tests;
mod duplicate_merge_tests;
mod golden_fixtures;
mod graph_tests;
mod hand_built_sbom_diff_tests;
mod integration_tests;
mod matching_accuracy_tests;
mod matching_rules_tests;
mod nested_record_field_tests;
mod parser_content_hash_tests;
mod parser_paths_tests;
mod pipeline_receipt_contract_tests;
mod pipeline_receipt_fingerprint_tests;
mod pipeline_receipt_generator_tests;
mod pipeline_receipt_schema_binding_tests;
mod pipeline_tests;
mod proptest_diff;
mod proptest_parsers;
mod proptest_quality;
mod proptest_types;
mod qualified_name_tests;
mod quality_complexity;
mod quality_recommendation_tests;
mod quality_report_snapshots;
mod rename_reporting_tests;
mod vuln_classification_tests;
