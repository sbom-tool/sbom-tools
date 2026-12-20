//! Consolidated integration test harness: `pipeline_suite`.

#[path = "../common/clock.rs"]
mod clock;

mod golden_fixtures;
mod graph_tests;
mod integration_tests;
mod matching_accuracy_tests;
mod pipeline_receipt_contract_tests;
mod pipeline_receipt_fingerprint_tests;
mod pipeline_receipt_generator_tests;
mod pipeline_receipt_schema_binding_tests;
mod pipeline_tests;
mod proptest_diff;
mod proptest_parsers;
mod proptest_quality;
mod proptest_types;
mod quality_complexity;
mod rename_reporting_tests;
mod vuln_classification_tests;
