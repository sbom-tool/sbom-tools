//! Consolidated integration test harness: `reports_formats`.

#[path = "../common/clock.rs"]
mod clock;
#[path = "../common/json_schema.rs"]
mod json_schema;
#[path = "../common/sbom_fixtures.rs"]
mod sbom_fixtures;

mod aibom_cli_parity_tests;
mod cdx_json_xml_twin_tests;
mod convert_emit_tests;
mod convert_normalized_tests;
mod csaf_emit_tests;
mod csaf_tests;
mod cyclonedx_xml_twin_tests;
mod json_layout_tests;
mod oscal_schema_tests;
mod report_escaping_tests;
mod sarif_aibom_tests;
mod sarif_help_uri_tests;
mod sarif_location_tests;
mod sarif_locator_tests;
mod sarif_rule_catalogue_tests;
mod sarif_schema_tests;
mod sbomqs_compat_tests;
mod sla_policy_tests;
