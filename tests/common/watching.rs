//! Changes an SBOM under a running watch, at a moment the watch can see it.
//!
//! Nobody knows how long a watch takes for its first scan. Tests that slept
//! 100 or 600 ms and then changed the file were too early on a slow runner:
//! the first scan read the new content already, the watch went on waiting for
//! a change, and the test with it, until CI ended the job after six hours.

// Each test binary uses a subset of these helpers (mirrors the
// tests/common/clock.rs posture).
#![allow(dead_code)]

use sbom_tools::reports::ReportFormat;
use sbom_tools::watch::WatchConfig;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// How long a test waits for a step of the watch before it fails.
const LIMIT: Duration = Duration::from_secs(120);

/// Wait until `seen` is true, up to [`LIMIT`].
pub fn wait_until(what: &str, seen: impl Fn() -> bool) {
    let start = Instant::now();
    while !seen() {
        assert!(start.elapsed() < LIMIT, "no {what} within {LIMIT:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Replace `file` in one step: a watch must not read the new content half
/// written.
pub fn replace(file: &Path, content: impl AsRef<[u8]>) {
    let incoming = file.with_file_name("incoming");
    std::fs::write(&incoming, content).expect("the new content");
    std::fs::rename(&incoming, file).expect("change the watched SBOM");
}

/// Run `watch` with `config`, call `change` when its first scan is done, and
/// return what the watch returned. `config` has to end the watch at the
/// change.
pub fn run_and_change(
    watch: impl FnOnce(WatchConfig) -> anyhow::Result<i32> + Send + 'static,
    mut config: WatchConfig,
    change: impl FnOnce(),
) -> anyhow::Result<i32> {
    // The watch reports its status when the first scan is done. A test that
    // does not read the events itself gets them in a folder of their own.
    let folder = tempfile::tempdir().expect("a folder for the events");
    if config.output.file.is_none() {
        config.output.format = ReportFormat::Json;
        config.output.file = Some(folder.path().join("events.ndjson"));
    }
    let events = config.output.file.clone().expect("set above");

    let (ended, verdict) = mpsc::channel();
    let running = std::thread::spawn(move || ended.send(watch(config)));
    wait_until("first scan", || {
        running.is_finished()
            || std::fs::read_to_string(&events)
                .is_ok_and(|text| text.contains(r#""type":"status""#))
    });

    change();
    verdict
        .recv_timeout(LIMIT)
        .expect("the watch should end at the change")
}
