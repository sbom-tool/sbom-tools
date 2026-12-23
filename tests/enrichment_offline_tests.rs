//! `enrichment.offline` in a configuration keeps a command off the network.
//!
//! The binary turns a process-wide switch on from `--offline`, the
//! environment and the config file before it runs a command. A program that
//! calls `sbom_tools::cli::run_view` and the like itself has only the
//! configuration it passes. The shared enrichment function honoured that
//! `offline`; the copies of it in `diff`, `view`, `vex` and `watch` did not,
//! and asked the network.
//!
//! The switch is one for the process, and a command that honours `offline`
//! leaves it on. So the tests here take turns, each starting with the switch
//! off: no command stays offline on the strength of the one before it. They
//! have a file, and so a process, of their own, away from the tests that
//! expect to reach their mock servers.
#![cfg(feature = "enrichment")]

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use httpmock::prelude::*;
use sbom_tools::cli::{VexAction, run_diff, run_vex, run_view};
use sbom_tools::config::{
    DiffConfigBuilder, EnrichmentConfig, OutputConfig, VexConfig, ViewConfig,
};
use sbom_tools::enrichment::source::{offline_guard, set_offline};
use sbom_tools::reports::ReportFormat;
use sbom_tools::watch::{WatchConfig, run_watch_loop};

const SBOM: &str = "tests/fixtures/demo-old.cdx.json";
const NEWER_SBOM: &str = "tests/fixtures/demo-new.cdx.json";

/// A server that answers anything, standing in for OSV and the KEV and EPSS
/// feeds.
fn network() -> MockServer {
    MockServer::start()
}

/// Every source that has an address to override, pointed at `server`, with
/// `offline` set and an empty cache.
fn offline_enrichment(server: &MockServer, cache: &Path) -> EnrichmentConfig {
    EnrichmentConfig::osv()
        .with_api_base(server.base_url())
        .with_kev()
        .with_kev_url(server.url("/kev.json"))
        .with_epss()
        .with_epss_url(server.url("/epss.csv.gz"))
        .with_cache_dir(cache.to_path_buf())
        .with_timeout_secs(5)
        .with_offline()
}

/// Held by the test that is running a command.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Run `command`, with the process-wide switch off when it starts, against
/// a server that counts what it is asked.
fn requests_of(command: impl FnOnce(&MockServer, &Path)) -> usize {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    set_offline(false);
    let server = network();
    let cache = tempfile::tempdir().expect("cache");
    let everything = server.mock(|when, then| {
        when.any_request();
        then.status(200).body("{}");
    });
    command(&server, cache.path());
    everything.calls()
}

/// A `view` of the demo SBOM that writes its summary to `report`.
fn view_config(enrichment: EnrichmentConfig, report: &Path) -> ViewConfig {
    ViewConfig {
        sbom_path: SBOM.into(),
        output: OutputConfig {
            format: ReportFormat::Summary,
            file: Some(report.to_path_buf()),
            ..OutputConfig::default()
        },
        validate_ntia: false,
        min_severity: None,
        vulnerable_only: false,
        ecosystem_filter: None,
        fail_on_vuln: false,
        bom_profile: None,
        enrichment,
        cra_sidecar_path: None,
        cra_product_class: None,
        as_of: None,
        pqc_mode: None,
        pqc_profile: None,
        cnsa_category: None,
        rule_settings: sbom_tools::quality::RuleSettings::new(),
        include_excluded_scope: false,
    }
}

#[test]
fn an_offline_configuration_keeps_view_off_the_network() {
    let out = tempfile::tempdir().expect("output");
    let requests = requests_of(|server, cache| {
        let config = view_config(
            offline_enrichment(server, cache),
            &out.path().join("view.txt"),
        );
        // The cache is empty, so the run may fail for want of data; what
        // matters is that it does not ask the network for it.
        let _ = run_view(config);
    });
    assert_eq!(requests, 0, "view asked the network");
}

/// An OSV lookup refused for being offline was retried like a failed
/// request: three more times, after one, two and four seconds. Nothing
/// changes between the attempts, so an offline run with nothing in its cache
/// waited seven seconds before it said so.
#[test]
fn a_lookup_refused_offline_is_not_retried() {
    let out = tempfile::tempdir().expect("output");
    let started = Instant::now();
    requests_of(|server, cache| {
        let config = view_config(
            offline_enrichment(server, cache),
            &out.path().join("view.txt"),
        );
        let _ = run_view(config);
    });
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(4),
        "an offline view with an empty cache took {took:?}"
    );
}

#[test]
fn an_offline_configuration_keeps_diff_off_the_network() {
    let out = tempfile::tempdir().expect("output");
    let requests = requests_of(|server, cache| {
        let config = DiffConfigBuilder::new()
            .old_path(SBOM.into())
            .new_path(NEWER_SBOM.into())
            .output_format(ReportFormat::Summary)
            .output_file(Some(out.path().join("diff.txt")))
            .enrichment(offline_enrichment(server, cache))
            .build()
            .expect("diff configuration");
        let _ = run_diff(config);
    });
    assert_eq!(requests, 0, "diff asked the network");
}

#[test]
fn an_offline_configuration_keeps_vex_off_the_network() {
    let out = tempfile::tempdir().expect("output");
    let requests = requests_of(|server, cache| {
        let config = VexConfig {
            sbom_path: SBOM.into(),
            vex_paths: Vec::new(),
            output_format: ReportFormat::Summary,
            output_file: Some(out.path().join("vex.txt")),
            quiet: true,
            actionable_only: false,
            filter_state: None,
            enrichment: offline_enrichment(server, cache),
        };
        let _ = run_vex(config, VexAction::Status);
    });
    assert_eq!(requests, 0, "vex asked the network");
}

#[test]
fn an_offline_configuration_keeps_watch_off_the_network() {
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(SBOM, dir.path().join("app.cdx.json")).expect("fixture");
    let requests = requests_of(|server, cache| {
        let config = WatchConfig {
            watch_dirs: vec![dir.path().to_path_buf()],
            poll_interval: Duration::from_millis(100),
            enrich_interval: Duration::from_secs(3600),
            debounce: Duration::ZERO,
            output: OutputConfig::default(),
            enrichment: offline_enrichment(server, cache),
            webhook_url: None,
            exit_on_change: false,
            max_snapshots: 10,
            quiet: true,
            // The first scan, with its enrichment, and no more.
            dry_run: true,
            cra_standards_enabled: false,
            cra_standards_interval: Duration::from_secs(3600),
            cra_standards_timeout: Duration::from_secs(1),
        };
        let _ = run_watch_loop(&config);
    });
    assert_eq!(requests, 0, "watch asked the network");
}

/// The error of a request that is not sent names the address without the user
/// name, the password and the query.
#[test]
fn a_request_refused_offline_shows_no_credentials() {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    set_offline(true);
    let refused = offline_guard("http://us3r:s3cret@mirror.example/kev?token=t0ken");
    set_offline(false);

    let text = format!("{:?}", refused.expect_err("the run is offline"));
    assert!(text.contains("\"http://mirror.example/kev\""), "{text}");
}
