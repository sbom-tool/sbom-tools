//! `diff --graph-diff` lists its graph changes in every report.
//!
//! Graph diffing found the changes and `-o json` left them out: the report
//! had neither the list nor a count, while `diff-multi`, `timeline` and
//! `matrix` wrote the list and Markdown and the TUI showed it. A pipeline
//! that asked for `--graph-diff -o json` got a report without what it had
//! asked for. `-o ndjson` had the same gap, and so had `-o sarif`, `-o csv`,
//! `-o html` and `-o table`.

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

/// The lines of `text` from the first that contains `start` up to the next
/// empty line.
fn section<'a>(text: &'a str, start: &str) -> Vec<&'a str> {
    text.lines()
        .skip_while(|line| !line.contains(start))
        .take_while(|line| !line.trim().is_empty())
        .collect()
}

/// The five changes of the pair: three components moved to another parent,
/// and two of them changed depth with it.
const REPARENTED: [(&str, &str, &str); 3] = [
    (
        "audit-sdk@1.0.0",
        "policy-engine@1.0.0",
        "auth-service@1.0.0",
    ),
    (
        "auth-service@1.0.0",
        "acme-graph-app@1.1.0",
        "api-gateway@1.1.0",
    ),
    (
        "policy-engine@1.0.0",
        "auth-service@1.0.0",
        "acme-graph-app@1.1.0",
    ),
];
const DEPTH: [(&str, &str, &str, &str); 2] = [
    ("medium", "policy-engine@1.0.0", "3", "2"),
    ("low", "auth-service@1.0.0", "2", "3"),
];

#[test]
fn the_csv_report_has_a_section_of_graph_changes() {
    let csv = output_of("diff", "csv", &["--graph-diff"]);
    let rows = section(&csv, "# Graph Changes");
    let mut expected = vec![
        "# Graph Changes".to_string(),
        "Impact,Change,Component,Dependency,From,To".to_string(),
    ];
    // Text fields are quoted and an absent one is `-`, as in the other
    // sections: a component that moved has no dependency to name.
    for (component, from, to) in REPARENTED {
        expected.push(format!(
            "medium,Reparented,\"{component}\",\"-\",\"{from}\",\"{to}\""
        ));
    }
    for (impact, component, from, to) in DEPTH {
        expected.push(format!(
            "{impact},Depth,\"{component}\",\"-\",\"{from}\",\"{to}\""
        ));
    }
    assert_eq!(rows, expected, "{csv}");

    // The sections a reader of the file knows are where they were.
    assert!(csv.starts_with("# Components\n"), "{csv}");
    assert!(csv.contains("\n# Vulnerabilities\n"), "{csv}");
    let plain = output_of("diff", "csv", &[]);
    assert!(!plain.contains("Graph Changes"), "{plain}");
}

#[test]
fn the_html_report_has_a_section_of_graph_changes() {
    let html = output_of("diff", "html", &["--graph-diff"]);
    assert!(
        html.contains("href=\"#graph-changes\""),
        "no entry in the contents"
    );
    let start = html.find("id=\"graph-changes\"").expect("a graph section");
    let end = start + html[start..].find("</table>").expect("a table of changes");
    let table = &html[start..end];
    assert_eq!(table.matches("<tr>").count(), 1 + EVERY_CHANGE, "{table}");
    for (component, from, to) in REPARENTED {
        assert!(
            table.contains(component) && table.contains(&format!("{from} → {to}")),
            "{component}: {table}"
        );
    }
    assert!(
        table.contains("3 → 2") && table.contains("2 → 3"),
        "{table}"
    );

    let plain = output_of("diff", "html", &[]);
    assert!(!plain.contains("graph-changes"), "{plain}");
}

#[test]
fn the_table_report_lists_the_graph_changes() {
    let table = output_of("diff", "table", &["--graph-diff", "--no-color"]);
    let rows = section(&table, "GRAPH");
    // The heading, its rule, and a row for each change.
    assert_eq!(rows.len(), 2 + EVERY_CHANGE, "{table}");
    for (component, from, to) in REPARENTED {
        assert!(
            rows.iter().any(|row| row.contains("MEDIUM")
                && row.contains(component)
                && row.contains(&format!("Reparented: {from} → {to}"))),
            "{component}: {table}"
        );
    }
    for (impact, component, from, to) in DEPTH {
        assert!(
            rows.iter().any(|row| row.contains(&impact.to_uppercase())
                && row.contains(component)
                && row.contains(&format!("Depth: {from} → {to}"))),
            "{component}: {table}"
        );
    }

    let plain = output_of("diff", "table", &["--no-color"]);
    assert!(!plain.contains("GRAPH"), "{plain}");
}

#[test]
fn the_sarif_report_has_a_result_for_each_graph_change() {
    let graph_results = |flags: &[&str]| -> (Value, Vec<Value>) {
        let sarif: Value =
            serde_json::from_str(&output_of("diff", "sarif", flags)).expect("a SARIF log");
        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .iter()
            .filter(|result| result["ruleId"] == "SBOM-TOOLS-009")
            .cloned()
            .collect();
        (sarif, results)
    };

    let (sarif, results) = graph_results(&["--graph-diff"]);
    assert_eq!(results.len(), EVERY_CHANGE, "{results:#?}");
    let messages: Vec<&str> = results
        .iter()
        .map(|result| result["message"]["text"].as_str().expect("a message"))
        .collect();
    for (component, from, to) in REPARENTED {
        let message = format!(
            "Dependency graph change (medium impact): {component} reparented: {from} → {to}"
        );
        assert!(messages.contains(&message.as_str()), "{messages:#?}");
    }
    for (impact, component, from, to) in DEPTH {
        let message =
            format!("Dependency graph change ({impact} impact): {component} depth: {from} → {to}");
        assert!(messages.contains(&message.as_str()), "{messages:#?}");
    }
    // A change is a note: it is the impact that makes it more.
    assert!(results.iter().all(|result| result["level"] == "note"));
    // Each result has a finding key of its own and points at its component.
    let mut keys: Vec<&str> = results
        .iter()
        .map(|result| result["properties"]["findingKey"].as_str().expect("a key"))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), EVERY_CHANGE, "{keys:?}");
    assert!(
        results
            .iter()
            .all(|result| result["locations"][0]["logicalLocations"][0]["kind"] == "component")
    );
    // The rule is declared.
    assert!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .any(|rule| rule["id"] == "SBOM-TOOLS-009")
    );

    let (_, without) = graph_results(&[]);
    assert!(without.is_empty(), "{without:#?}");
    // The list follows the dependencies section, as in `-o json`.
    let (_, only_components) = graph_results(&["--graph-diff", "--reports", "components"]);
    assert!(only_components.is_empty(), "{only_components:#?}");
}
