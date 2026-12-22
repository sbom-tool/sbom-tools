//! Consolidated integration test harness: `cra_crypto`.

#[path = "../common/clock.rs"]
mod clock;
#[path = "../common/json_schema.rs"]
mod json_schema;

mod cbom_quality_tests;
mod cbom_tests;
mod cra_adjacent_regulation_tests;
mod cra_conformity_summary_tests;
mod cra_docs_tests;
mod cra_golden_fixtures_tests;
mod cra_oss_steward_tests;
mod cra_p1_p2_gaps_tests;
mod cra_p5_tests;
mod cra_product_class_tests;
mod cra_readiness_tests;
mod crypto_hybrid_tests;
mod crypto_name_limits_tests;
mod crypto_origin_tests;
mod crypto_other_kems_tests;
mod crypto_real_generators_tests;
mod crypto_registry_names_tests;
mod crypto_regression_tests;
mod crypto_tls_groups_tests;
mod crypto_vocabulary_tests;
mod ecb_mode_tests;
mod pqc_calendar_tests;
mod pqc_standards_table_tests;
mod protocol_fixed_suite_tests;
