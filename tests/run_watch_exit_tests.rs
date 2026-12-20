//! `run_watch` gives its verdict back to its caller.
//!
//! A watch started with `exit_on_change` stops at the first change, and the
//! command exits 1. `sbom_tools::cli::run_watch` made that exit itself, with
//! `std::process::exit`: a program that called it as a library function was
//! ended by it.

use std::time::Duration;

use sbom_tools::cli::run_watch;
use sbom_tools::config::{EnrichmentConfig, OutputConfig};
use sbom_tools::watch::WatchConfig;

const SBOM: &str = "tests/fixtures/demo-old.cdx.json";
const NEWER_SBOM: &str = "tests/fixtures/demo-new.cdx.json";

#[test]
fn run_watch_returns_the_verdict_of_a_watch_that_a_change_ended() {
    let dir = tempfile::tempdir().expect("watched directory");
    let watched = dir.path().join("app.cdx.json");
    std::fs::copy(SBOM, &watched).expect("fixture");
    let config = WatchConfig {
        watch_dirs: vec![dir.path().to_path_buf()],
        poll_interval: Duration::from_millis(100),
        enrich_interval: Duration::from_secs(3600),
        debounce: Duration::ZERO,
        output: OutputConfig::default(),
        enrichment: EnrichmentConfig::default(),
        webhook_url: None,
        exit_on_change: true,
        max_snapshots: 10,
        quiet: true,
        dry_run: false,
        cra_standards_enabled: false,
        cra_standards_interval: Duration::from_secs(3600),
        cra_standards_timeout: Duration::from_secs(1),
    };
    let change = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(600));
        // In one step: a watch must not read the new content half written.
        let incoming = watched.with_file_name("incoming");
        std::fs::copy(NEWER_SBOM, &incoming).expect("the new content");
        std::fs::rename(&incoming, &watched).expect("change the watched SBOM");
    });

    let verdict = run_watch(config);

    // Not reached when `run_watch` ends the process.
    change.join().expect("the change was made");
    assert_eq!(
        verdict.expect("the watch ran"),
        1,
        "the exit code of a watch that a change ended"
    );
}
