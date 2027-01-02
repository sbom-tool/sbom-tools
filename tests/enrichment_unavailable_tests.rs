//! A build without the `enrichment` feature says so when it is asked to
//! enrich.
//!
//! Every command that takes `--enrich-vulns` and the like takes them in such
//! a build too, and none of the sources can run. `diff`, `view` and `vex`
//! said so. `quality`, `query`, `diff-multi`, `timeline`, `matrix` and
//! `watch` said nothing and went on with the SBOM as it was: a score, a
//! search result or a watch that looked as if the lookup had found nothing.
//!
//! These tests are about a build without the feature, so the file is empty
//! in the default build. Run them with:
//!
//! ```text
//! cargo test --no-default-features --features cli-headless --test enrichment_unavailable_tests
//! ```
#![cfg(all(feature = "cli-headless", not(feature = "enrichment")))]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const OLD: &str = "tests/fixtures/demo-old.cdx.json";
const NEW: &str = "tests/fixtures/demo-new.cdx.json";

/// What the build says, once, when a source is asked for.
const NOTICE: &str = "the 'enrichment' feature is not enabled";

/// The binary, with a home of its own and no config file.
fn tool(home: &std::path::Path) -> Command {
    let mut run = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    run.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .arg("--no-config");
    run
}

/// How often the notice is in what `args` writes to stderr.
fn notices(args: &[&str]) -> usize {
    let home = tempfile::tempdir().expect("home");
    let output = tool(home.path())
        .args(args)
        .output()
        .expect("the tool runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(
        output.status.code(),
        Some(3),
        "`{}` is not a usage error:\n{stderr}",
        args.join(" ")
    );
    stderr.matches(NOTICE).count()
}

#[test]
fn every_command_that_takes_a_source_says_it_cannot_run_it() {
    let commands: [(&str, &[&str]); 8] = [
        ("diff", &["diff", OLD, NEW, "--enrich-vulns", "-o", "json"]),
        ("view", &["view", OLD, "--enrich-vulns", "-o", "json"]),
        ("vex", &["vex", "status", OLD, "--enrich-vulns"]),
        ("quality", &["quality", OLD, "--enrich-vulns", "-o", "json"]),
        ("query", &["query", "lodash", OLD, "--enrich-vulns"]),
        (
            "diff-multi",
            &["diff-multi", OLD, NEW, "--enrich-vulns", "-o", "json"],
        ),
        (
            "timeline",
            &["timeline", OLD, NEW, "--enrich-vulns", "-o", "json"],
        ),
        (
            "matrix",
            &["matrix", OLD, NEW, "--enrich-vulns", "-o", "json"],
        ),
    ];
    let said: Vec<(&str, usize)> = commands
        .iter()
        .map(|(command, args)| (*command, notices(args)))
        .collect();
    let expected: Vec<(&str, usize)> = commands.iter().map(|(command, _)| (*command, 1)).collect();
    assert_eq!(said, expected, "the notice, once a command");
}

#[test]
fn a_command_that_was_not_asked_to_enrich_says_nothing_of_it() {
    assert_eq!(notices(&["quality", OLD, "-o", "json"]), 0);
    assert_eq!(notices(&["query", "lodash", OLD]), 0);
    assert_eq!(notices(&["matrix", OLD, NEW, "-o", "json"]), 0);
}

/// `watch` runs until it is stopped: it says so before its first scan, so
/// the notice is among the lines up to the one that reports the scan.
#[test]
fn a_watch_says_it_cannot_run_the_sources_before_it_starts() {
    let home = tempfile::tempdir().expect("home");
    let watched = tempfile::tempdir().expect("watched directory");
    std::fs::copy(OLD, watched.path().join("app.cdx.json")).expect("an SBOM to watch");

    let mut child = tool(home.path())
        .args(["watch", "--dir"])
        .arg(watched.path())
        .args(["--enrich-vulns", "--kev"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the watch starts");
    let stderr = child.stderr.take().expect("stderr is piped");
    let mut before_the_scan = Vec::new();
    for line in BufReader::new(stderr).lines() {
        let line = line.expect("a line of stderr");
        let scanned = line.contains("Watching");
        before_the_scan.push(line);
        if scanned {
            break;
        }
    }
    child.kill().expect("the watch is stopped");
    child.wait().expect("the watch has ended");

    let said = before_the_scan
        .iter()
        .filter(|line| line.contains(NOTICE))
        .count();
    assert_eq!(
        said,
        1,
        "the notice, once, before the first scan:\n{}",
        before_the_scan.join("\n")
    );
}
