//! Every command enriches an SBOM the same way.
//!
//! OSV, KEV, EPSS, end-of-life, staleness, the HuggingFace Hub and VEX
//! documents were run by five pieces of code: one shared function, and a
//! copy of it written out in `diff`, `view`, `vex` and `watch`. The copies
//! had drifted apart. Each test here asks a command for the KEV catalog and
//! counts the requests a local feed receives.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use httpmock::prelude::*;

/// The demo SBOM carries three vulnerabilities of its own, so a KEV lookup
/// has something to look up without OSV.
const SBOM: &str = "tests/fixtures/demo-old.cdx.json";
const NEWER_SBOM: &str = "tests/fixtures/demo-new.cdx.json";

/// A KEV catalog with one entry, for a vulnerability of the demo SBOM.
fn kev_catalog() -> serde_json::Value {
    serde_json::json!({
        "title": "test catalog",
        "catalogVersion": "1",
        "dateReleased": "2026-01-01T00:00:00Z",
        "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2021-23337",
            "vendorProject": "lodash",
            "product": "lodash",
            "vulnerabilityName": "command injection",
            "dateAdded": "2025-01-01",
            "shortDescription": "test entry",
            "requiredAction": "update",
            "dueDate": "2025-02-01",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": ""
        }]
    })
}

/// A local KEV feed, and how often it was asked.
struct Feed {
    server: MockServer,
}

impl Feed {
    fn start() -> Self {
        let server = MockServer::start();
        Self { server }
    }

    fn url(&self) -> String {
        self.server.url("/kev.json")
    }

    /// Run `command` and return how many requests the feed got from it.
    fn requests_from(&self, command: &mut Command) -> (usize, Output) {
        let mut mock = self.server.mock(|when, then| {
            when.method(GET).path("/kev.json");
            then.status(200).json_body(kev_catalog());
        });
        let output = command.output().expect("run sbom-tools");
        let requests = mock.calls();
        mock.delete();
        (requests, output)
    }
}

/// `sbom-tools` with its home, its config and its caches under `home`.
///
/// Where the caches go is told by `HOME` on macOS, by `XDG_CACHE_HOME` on
/// Linux and by `LOCALAPPDATA` on Windows.
fn sbom_tools(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        // The KEV catalog is one file in the platform cache. Windows reads
        // %LOCALAPPDATA%, not XDG_CACHE_HOME, so parallel tests on one runner
        // otherwise share that file and a later run never asks the feed.
        .env("LOCALAPPDATA", home.join("cache"))
        .env_remove("SBOM_TOOLS_OFFLINE")
        .env_remove("SBOM_TOOLS_KEV_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A directory to watch, holding the demo SBOM.
fn watched_directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(SBOM, dir.path().join("app.cdx.json")).expect("fixture");
    dir
}

/// `watch --dry-run`: the first scan, with whatever it enriches, and no more.
fn watch_once(home: &Path, dir: &Path, cache: &Path, extra: &[&str]) -> Command {
    let mut command = sbom_tools(home);
    command
        .args(["--no-config", "watch", "--dry-run", "--dir"])
        .arg(dir)
        .arg("--vuln-cache-dir")
        .arg(cache)
        .args(extra);
    command
}

/// What one run caches, another must not find: a catalog that one test left
/// behind answers the next test without a request, and its count of
/// requests is off. So the cache of a run is inside the home it was given,
/// on every platform.
#[test]
fn the_cache_of_a_run_is_inside_its_home() {
    let home = tempfile::tempdir().expect("home");
    let output = sbom_tools(home.path())
        .args(["--no-config", "cache", "status"])
        .output()
        .expect("run sbom-tools");

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let home = home.path().display().to_string();
    assert!(
        stdout.contains(&home),
        "the cache is not under {home}: {stdout}"
    );
}

/// The harness sees a KEV lookup when one is made.
#[test]
fn view_asks_the_kev_feed() {
    let feed = Feed::start();
    let home = tempfile::tempdir().expect("home");
    let mut command = sbom_tools(home.path());
    command
        .args(["--no-config", "view", SBOM, "-o", "summary", "--kev"])
        .args(["--kev-url", &feed.url()]);

    let (requests, output) = feed.requests_from(&mut command);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests, 1, "{}", stderr(&output));
}

/// `diff` looks both SBOMs up, and fetches the catalog once for the two.
#[test]
fn diff_asks_the_kev_feed_once_for_both_sboms() {
    let feed = Feed::start();
    let home = tempfile::tempdir().expect("home");
    let mut command = sbom_tools(home.path());
    command
        .args(["--no-config", "diff", SBOM, NEWER_SBOM, "-o", "summary"])
        .args(["--kev", "--kev-url", &feed.url()]);

    let (requests, output) = feed.requests_from(&mut command);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(requests, 1, "{}", stderr(&output));
    assert!(
        stderr(&output).matches("KEV enrichment: 1 matched").count() == 1,
        "the old SBOM has the catalog's vulnerability, the new one does not:\n{}",
        stderr(&output)
    );
}

/// `--fail-on-kev` reads the flags the catalog sets. A run whose catalog
/// could not be loaded is an error (exit 3), not a pass: the gate is judged
/// on what the shared function says became of the source.
#[test]
fn diff_does_not_pass_the_kev_gate_without_the_catalog() {
    let server = MockServer::start();
    let broken = server.mock(|when, then| {
        when.method(GET).path("/kev.json");
        then.status(500).body("no catalog today");
    });
    let home = tempfile::tempdir().expect("home");
    let cache = tempfile::tempdir().expect("cache");
    let mut command = sbom_tools(home.path());
    command
        .args(["--no-config", "diff", SBOM, NEWER_SBOM, "-o", "summary"])
        .args(["--kev", "--fail-on-kev"])
        .args(["--kev-url", &server.url("/kev.json")])
        .arg("--vuln-cache-dir")
        .arg(cache.path());

    let output = command.output().expect("run sbom-tools");

    assert!(broken.calls() >= 1, "the feed was not asked");
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--fail-on-kev requires KEV data"),
        "{}",
        stderr(&output)
    );
}

/// `watch --kev` did nothing unless `--enrich-vulns` was given too: the watch
/// ran every source, or none, on the OSV switch alone. An SBOM that carries
/// its own vulnerabilities was never checked against the catalog.
#[test]
fn watch_runs_a_source_without_osv_enrichment() {
    let feed = Feed::start();
    let home = tempfile::tempdir().expect("home");
    let dir = watched_directory();
    let cache = tempfile::tempdir().expect("cache");
    let mut command = watch_once(
        home.path(),
        dir.path(),
        cache.path(),
        &["--kev", "--kev-url", &feed.url()],
    );

    let (requests, output) = feed.requests_from(&mut command);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        requests,
        1,
        "the watch did not ask for the catalog:\n{}",
        stderr(&output)
    );
}

/// `--refresh-vulns` reached OSV alone in a watch: the other sources went on
/// answering from their cache on the first scan and on every change.
#[test]
fn watch_refreshes_every_source_when_told_to() {
    let feed = Feed::start();
    let home = tempfile::tempdir().expect("home");
    let dir = watched_directory();
    let cache = tempfile::tempdir().expect("cache");
    let url = feed.url();
    let mut asked = Vec::new();
    for extra in [
        vec!["--kev", "--kev-url", &url],
        vec!["--kev", "--kev-url", &url],
        vec!["--kev", "--kev-url", &url, "--refresh-vulns"],
    ] {
        let mut command = watch_once(home.path(), dir.path(), cache.path(), &extra);
        let (requests, output) = feed.requests_from(&mut command);
        assert!(output.status.success(), "{}", stderr(&output));
        asked.push(requests);
    }

    assert_eq!(
        asked,
        [1, 0, 1],
        "requests of: a first run, a run on a warm cache, a run told to refresh"
    );
}

/// `vex` ran OSV and end-of-life and nothing else, whatever the config file
/// switched on: the file's `enable_kev` reached every other command.
#[test]
fn vex_runs_the_sources_the_config_file_enables() {
    let feed = Feed::start();
    let home = tempfile::tempdir().expect("home");
    let config = home.path().join("sbom-tools.yaml");
    std::fs::write(
        &config,
        format!(
            "enrichment:\n  enable_kev: true\n  kev_url: {}\n",
            feed.url()
        ),
    )
    .expect("config file");
    let mut command = sbom_tools(home.path());
    command
        .arg("--config")
        .arg(&config)
        .args(["vex", "status", SBOM]);

    let (requests, output) = feed.requests_from(&mut command);

    assert!(
        output.status.code().is_some_and(|code| code != 3),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        requests,
        1,
        "vex did not ask for the catalog:\n{}",
        stderr(&output)
    );
}
