//! Consolidated integration test harness: `enrichment_suite`.
//!
//! Note: `offline_cache_tests`, `enrichment_orchestration_tests`,
//! `enrichment_offline_tests` and `offline_network_tests` stay standalone
//! binaries because they toggle the process-global `set_offline` switch and
//! must not race with online mock-server tests.

#[cfg(feature = "enrichment")]
mod enrichment_http_tests;
#[cfg(feature = "enrichment")]
mod enrichment_sources_tests;
mod eol_tests;
#[cfg(feature = "enrichment")]
mod huggingface_tests;
#[cfg(feature = "enrichment")]
mod kev_staleness_tests;
#[cfg(feature = "enrichment")]
mod ml_component_vuln_enrichment_tests;
