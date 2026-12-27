//! Consolidated integration test harness: `cli_suite`.

#[path = "../common/json_schema.rs"]
mod json_schema;

mod cli_contract_tests;
mod cli_standard_alias_tests;
mod comparison_options_tests;
mod config_data_source_tests;
mod config_dead_keys_tests;
mod config_flag_tests;
mod crypto_regression_tests;
mod ecosystem_rules_tests;
mod file_error_tests;
mod graph_diff_report_tests;
mod json_document_tests;
mod json_view_vulnerabilities_tests;
mod lookalike_tests;
mod migration_tests;
mod missing_data_tests;
mod multi_flag_tests;
mod newer_cyclonedx_tests;
mod output_option_tests;
mod query_fleet_tests;
mod query_tests;
mod quiet_and_gate_reason_tests;
mod refused_value_tests;
mod sandbox;
mod severity_filter_tests;
mod showcase_cli_tests;
mod sla_days_tests;
mod stdin_input_tests;
mod vex_gap_tests;
mod vex_tests;
mod watch_process_tests;
mod watch_tests;
