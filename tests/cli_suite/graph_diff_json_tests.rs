//! `diff --graph-diff` lists its graph changes in the machine formats.
//!
//! Graph diffing found the changes and `-o json` left them out: the report
//! had neither the list nor a count, while `diff-multi`, `timeline` and
//! `matrix` wrote the list and Markdown and the TUI showed it. A pipeline
//! that asked for `--graph-diff -o json` got a report without what it had
//! asked for. `-o ndjson` had the same gap.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// A pair with five graph changes.
const OLD: &str = "tests/fixtures/showcase/graph-baseline.cdx.json";
const NEW: &str = "tests/fixtures/showcase/graph-reorg.cdx.json";
const EVERY_CHANGE: usize = 5;

fn sbom_tools(home: &Path) -> Command {
    let mut run = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    run.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env("RUST_LOG", "error")
        .arg("--no-config");
    run
}

/// The standard output of `command` on the pair, in `format`, with `flags`.
fn output_of(command: &str, format: &str, flags: &[&str]) -> String {
    let home = tempfile::tempdir().expect("home");
    let output = sbom_tools(home.path())
        .args([command, OLD, NEW, "-o", format])
        .args(flags)
        .output()
        .expect("run sbom-tools");
    assert!(
        output.status.success(),
        "{command} -o {format} {flags:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8")
}

fn json(command: &str, flags: &[&str]) -> Value {
    serde_json::from_str(&output_of(command, "json", flags)).expect("a JSON report")
}

fn ndjson(flags: &[&str]) -> Vec<Value> {
    output_of("diff", "ndjson", flags)
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("a JSON record"))
        .collect()
}

#[test]
fn the_json_report_lists_the_graph_changes_and_counts_them() {
    let report = json("diff", &["--graph-diff"]);

    let changes = report["reports"]["graph_changes"]
        .as_array()
        .expect("the list of graph changes");
    assert_eq!(changes.len(), EVERY_CHANGE);
    for change in changes {
        assert!(change["component_name"].is_string(), "{change}");
        assert!(change["change"].is_object(), "{change}");
        assert!(change["impact"].is_string(), "{change}");
    }

    let summary = &report["summary"]["graph_changes"];
    assert_eq!(summary["total_changes"], EVERY_CHANGE);
    let by_kind: u64 = [
        "dependencies_added",
        "dependencies_removed",
        "relationship_changed",
        "reparented",
        "depth_changed",
    ]
    .iter()
    .map(|kind| summary[kind].as_u64().expect("a count"))
    .sum();
    assert_eq!(by_kind, EVERY_CHANGE as u64);
}

/// One list, whichever command writes it.
#[test]
fn the_list_is_the_one_diff_multi_writes() {
    let diff = json("diff", &["--graph-diff"]);
    let multi = json("diff-multi", &["--graph-diff"]);
    assert_eq!(
        diff["reports"]["graph_changes"],
        multi["comparisons"][0]["diff"]["graph_changes"]
    );
}

/// A run that did not ask for graph diffing has no graph section: an empty
/// list would say it looked and found nothing.
#[test]
fn a_run_without_graph_diffing_has_no_graph_section() {
    let report = json("diff", &[]);
    assert!(report["reports"].get("graph_changes").is_none());
    assert!(report["summary"].get("graph_changes").is_none());

    let records = ndjson(&[]);
    assert!(records.iter().all(|r| r["type"] != "graph_change"));
    let summary = records
        .iter()
        .find(|r| r["type"] == "summary")
        .expect("the summary record");
    assert!(summary.get("graph_changes").is_none());
}

/// The list is part of the dependencies section; the count stays.
#[test]
fn the_list_follows_the_dependencies_section() {
    let report = json("diff", &["--graph-diff", "--reports", "components"]);
    assert!(report["reports"].get("graph_changes").is_none());
    assert_eq!(
        report["summary"]["graph_changes"]["total_changes"],
        EVERY_CHANGE
    );

    let report = json("diff", &["--graph-diff", "--reports", "dependencies"]);
    assert_eq!(
        report["reports"]["graph_changes"].as_array().map(Vec::len),
        Some(EVERY_CHANGE)
    );
}

#[test]
fn the_ndjson_report_has_a_record_for_each_graph_change() {
    let records = ndjson(&["--graph-diff"]);

    let changes: Vec<&Value> = records
        .iter()
        .filter(|r| r["type"] == "graph_change")
        .collect();
    assert_eq!(changes.len(), EVERY_CHANGE);
    for change in changes {
        assert!(change["data"]["component_name"].is_string(), "{change}");
        assert!(change["data"]["impact"].is_string(), "{change}");
    }

    let summary = records
        .iter()
        .find(|r| r["type"] == "summary")
        .expect("the summary record");
    assert_eq!(summary["graph_changes"], EVERY_CHANGE);
}
