//! A pairing of two components whose names differ is a rename, and every
//! report says so.
//!
//! The diff pairs `foo_bar` with `foo-bar` because the names are close. That
//! is a judgement, not a fact: the same mechanism can pair a package with a
//! look-alike. The pairing used to be reported as one more "modified"
//! component, with the old name visible only in the field list of the JSON
//! output. It now carries the old name, and the summary counts renames.

use sbom_tools::diff::{DiffEngine, DiffResult};
use sbom_tools::parsers::parse_sbom_str;
use std::path::{Path, PathBuf};
use std::process::Command;

fn document(components: &[(&str, &str)]) -> String {
    let components: Vec<serde_json::Value> = components
        .iter()
        .map(|(name, version)| {
            serde_json::json!({
                "type": "library",
                "bom-ref": format!("ref-{}", name.replace(['_', '-'], "")),
                "name": name,
                "version": version,
                "purl": format!("pkg:npm/{name}@{version}"),
            })
        })
        .collect();
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": components,
    })
    .to_string()
}

/// Old: `express`, `left-pad`, `foo_bar`. New: `express` unchanged,
/// `left-pad` bumped, `foo_bar` renamed to `foo-bar` and bumped.
fn old_document() -> String {
    document(&[
        ("express", "4.18.2"),
        ("left-pad", "1.3.0"),
        ("foo_bar", "1.2.0"),
    ])
}

fn new_document() -> String {
    document(&[
        ("express", "4.18.2"),
        ("left-pad", "1.3.1"),
        ("foo-bar", "1.2.1"),
    ])
}

fn diff() -> DiffResult {
    let old = parse_sbom_str(&old_document()).expect("old parses");
    let new = parse_sbom_str(&new_document()).expect("new parses");
    DiffEngine::new().diff(&old, &new).expect("diff succeeds")
}

#[test]
fn a_renamed_pairing_carries_the_old_name() {
    let result = diff();
    assert!(result.components.added.is_empty() && result.components.removed.is_empty());

    let renamed = result
        .components
        .modified
        .iter()
        .find(|change| change.name == "foo-bar")
        .expect("foo-bar is reported");
    assert_eq!(renamed.renamed_from.as_deref(), Some("foo_bar"));

    let bumped = result
        .components
        .modified
        .iter()
        .find(|change| change.name == "left-pad")
        .expect("left-pad is reported");
    assert_eq!(bumped.renamed_from, None, "a version bump is not a rename");
}

#[test]
fn the_summary_counts_renames_as_a_part_of_the_modified_count() {
    let result = diff();
    assert_eq!(result.summary.components_modified, 2);
    assert_eq!(result.summary.components_renamed, 1);
}

// ---------------------------------------------------------------------------
// Reports, through the CLI
// ---------------------------------------------------------------------------

fn write_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let old = dir.join("old.cdx.json");
    let new = dir.join("new.cdx.json");
    std::fs::write(&old, old_document()).unwrap();
    std::fs::write(&new, new_document()).unwrap();
    (old, new)
}

fn report(format: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = write_pair(dir.path());
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "diff"])
        .arg(&old)
        .arg(&new)
        .args(["-o", format, "--no-config", "-q"])
        .env("RUST_LOG", "error")
        .output()
        .expect("diff runs");
    assert!(
        output.status.code() == Some(0) || output.status.code() == Some(1),
        "diff -o {format} exited {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf-8 output")
}

#[test]
fn json_report_names_the_rename_and_counts_it() {
    let json: serde_json::Value = serde_json::from_str(&report("json")).expect("valid JSON");
    assert_eq!(json["summary"]["components"]["modified"], 2);
    assert_eq!(json["summary"]["components"]["renamed"], 1);

    let modified = json["reports"]["components"]["modified"]
        .as_array()
        .expect("modified list");
    let renamed = modified
        .iter()
        .find(|entry| entry["name"] == "foo-bar")
        .expect("foo-bar entry");
    assert_eq!(renamed["renamed_from"], "foo_bar");
    let bumped = modified
        .iter()
        .find(|entry| entry["name"] == "left-pad")
        .expect("left-pad entry");
    assert!(
        bumped.get("renamed_from").is_none(),
        "the key is absent when the name did not change"
    );
}

#[test]
fn summary_report_counts_and_names_the_rename() {
    let text = report("summary");
    assert!(
        text.contains("1 renamed"),
        "the summary counts renames:\n{text}"
    );
    assert!(
        text.contains("foo_bar → foo-bar"),
        "the summary names the rename:\n{text}"
    );
}

#[test]
fn table_report_labels_the_rename() {
    let text = report("table");
    let line = text
        .lines()
        .find(|line| line.contains("foo-bar"))
        .unwrap_or_else(|| panic!("foo-bar row missing:\n{text}"));
    assert!(line.contains("Renamed"), "row is labelled Renamed: {line}");
    assert!(
        line.contains("foo_bar → foo-bar"),
        "row shows both names: {line}"
    );
    let bumped = text
        .lines()
        .find(|line| line.contains("left-pad"))
        .expect("left-pad row");
    assert!(bumped.contains("Modified") && !bumped.contains("Renamed"));
    assert!(
        text.contains("2 modified (1 renamed)"),
        "the totals line counts the rename:\n{text}"
    );
}

#[test]
fn markdown_report_counts_and_names_the_rename() {
    let text = report("markdown");
    assert!(
        text.contains("| Components Renamed | 1 |"),
        "the summary table counts renames:\n{text}"
    );
    assert!(
        text.contains("foo\\_bar → foo-bar") || text.contains("foo_bar → foo-bar"),
        "the modified table shows both names:\n{text}"
    );
}

#[test]
fn csv_report_has_a_renamed_from_column() {
    let text = report("csv");
    let header = text
        .lines()
        .find(|line| line.starts_with("Change,Name,"))
        .expect("component header");
    assert_eq!(
        header, "Change,Name,Old Version,New Version,Ecosystem,Renamed From",
        "the new column is appended, so existing columns keep their position"
    );
    let renamed = text
        .lines()
        .find(|line| line.contains("\"foo-bar\""))
        .expect("foo-bar row");
    assert!(
        renamed.starts_with("Modified,") && renamed.ends_with(",\"foo_bar\""),
        "a rename stays a Modified row and names the old name: {renamed}"
    );
    let bumped = text
        .lines()
        .find(|line| line.contains("\"left-pad\""))
        .expect("left-pad row");
    assert!(
        bumped.ends_with(",\"\""),
        "no old name for a version bump: {bumped}"
    );
}

#[test]
fn html_report_labels_the_rename() {
    let text = report("html");
    assert!(
        text.contains(">Renamed<"),
        "a rename has its own badge:\n{}",
        text.lines()
            .filter(|line| line.contains("badge"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(text.contains("foo_bar → foo-bar"), "both names are shown");
}
