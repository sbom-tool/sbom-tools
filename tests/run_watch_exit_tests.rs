//! `run_watch` gives its verdict back to its caller.
//!
//! A watch started with `exit_on_change` stops at the first change, and the
//! command exits 1. `sbom_tools::cli::run_watch` made that exit itself, with
//! `std::process::exit`: a program that called it as a library function was
//! ended by it.
//!
//! A changed file that cannot be read as an SBOM is not that change. The
//! watch counted it as one: it ended with exit 1, as if it had seen a new
//! SBOM, and had sent no alert, because there was nothing to compare. It is
//! an error (exit 3) that names the file.

#[path = "common/watching.rs"]
mod watching;

use std::path::Path;
use std::time::Duration;

use sbom_tools::cli::run_watch;
use sbom_tools::config::{EnrichmentConfig, OutputConfig};
use sbom_tools::watch::WatchConfig;
use watching::{replace, run_and_change};

const SBOM: &str = "tests/fixtures/demo-old.cdx.json";
const NEWER_SBOM: &str = "tests/fixtures/demo-new.cdx.json";

/// A watch of `dir` that ends at the first change.
fn exit_on_change(dir: &Path) -> WatchConfig {
    WatchConfig {
        watch_dirs: vec![dir.to_path_buf()],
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
    }
}

#[test]
fn run_watch_returns_the_verdict_of_a_watch_that_a_change_ended() {
    let dir = tempfile::tempdir().expect("watched directory");
    let watched = dir.path().join("app.cdx.json");
    std::fs::copy(SBOM, &watched).expect("fixture");
    let newer = std::fs::read(NEWER_SBOM).expect("fixture");

    let verdict = run_and_change(run_watch, exit_on_change(dir.path()), || {
        replace(&watched, newer);
    });

    // Not reached when `run_watch` ends the process.
    assert_eq!(
        verdict.expect("the watch ran"),
        1,
        "the exit code of a watch that a change ended"
    );
}

#[test]
fn a_changed_file_that_is_not_an_sbom_is_an_error_and_not_the_change() {
    let dir = tempfile::tempdir().expect("watched directory");
    let watched = dir.path().join("app.cdx.json");
    std::fs::copy(SBOM, &watched).expect("fixture");
    // The start of a document: what a reader sees of a file half written.
    let truncated = std::fs::read(NEWER_SBOM).expect("fixture")[..200].to_vec();

    let verdict = run_and_change(run_watch, exit_on_change(dir.path()), || {
        replace(&watched, truncated);
    });

    let error = verdict.expect_err("a file that cannot be read is not a change seen");
    let message = format!("{error:#}");
    assert!(message.contains("app.cdx.json"), "{message}");
    assert!(message.contains("--exit-on-change"), "{message}");
}
