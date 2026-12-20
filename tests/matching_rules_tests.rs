//! A `--matching-rules` file names packages by PURL, and a PURL without a
//! version names the package in every version.
//!
//! The rules compared the PURL they were given with the component's PURL as
//! two strings. Components carry a version in theirs, so a rule written the
//! way the documentation shows it (`pkg:maven/junit/junit`) matched nothing
//! and the file had no effect, without a word.

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

const GUAVA: (&str, &str) = ("guava", "pkg:maven/com.google.guava/guava@33.0.0");
const JUNIT: (&str, &str) = ("junit", "pkg:maven/junit/junit@4.13.2");
const LOG4J_API: (&str, &str) = (
    "log4j-api",
    "pkg:maven/org.apache.logging.log4j/log4j-api@2.20.0",
);
const LOG4J_CORE: (&str, &str) = (
    "log4j-core",
    "pkg:maven/org.apache.logging.log4j/log4j-core@2.20.0",
);

fn document(components: &[(&str, &str)]) -> String {
    let components: Vec<Value> = components
        .iter()
        .enumerate()
        .map(|(i, (name, purl))| {
            // The version is what follows the last `@`, up to any qualifiers.
            let version = purl
                .rsplit_once('@')
                .map(|(_, rest)| rest.split('?').next().unwrap_or(rest))
                .expect("a PURL with a version");
            json!({
                "type": "library",
                "bom-ref": format!("c{i}"),
                "name": name,
                "version": version,
                "purl": purl
            })
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": components
    })
    .to_string()
}

/// The names the diff reports as `(added, removed, renamed from → to)`.
type Changes = (Vec<String>, Vec<String>, Vec<(String, String)>);

/// Diff `old` against `new` under the rules in `rules`.
fn diff(dir: &Path, old: &[(&str, &str)], new: &[(&str, &str)], rules: &str) -> Changes {
    let old_path = dir.join("old.cdx.json");
    let new_path = dir.join("new.cdx.json");
    let rules_path = dir.join("rules.yaml");
    std::fs::write(&old_path, document(old)).expect("write old");
    std::fs::write(&new_path, document(new)).expect("write new");
    std::fs::write(&rules_path, rules).expect("write rules");
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "--no-config", "diff"])
        .arg(&old_path)
        .arg(&new_path)
        .args(["-o", "json", "--matching-rules"])
        .arg(&rules_path)
        .output()
        .expect("run sbom-tools");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let components = &report["reports"]["components"];
    let names = |section: &str| -> Vec<String> {
        components[section]
            .as_array()
            .expect("a component list")
            .iter()
            .map(|component| component["name"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let renamed = components["modified"]
        .as_array()
        .expect("modified components")
        .iter()
        .filter_map(|component| {
            let from = component["renamed_from"].as_str()?;
            Some((
                from.to_string(),
                component["name"].as_str().unwrap_or_default().to_string(),
            ))
        })
        .collect();
    (names("added"), names("removed"), renamed)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

#[test]
fn a_rule_without_a_version_covers_every_version() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (added, removed, renamed) = diff(
        dir.path(),
        &[GUAVA, JUNIT, LOG4J_API],
        &[GUAVA, LOG4J_CORE],
        r#"
equivalences:
  - name: "log4j"
    canonical: "pkg:maven/org.apache.logging.log4j/log4j-core"
    aliases:
      - "pkg:maven/org.apache.logging.log4j/log4j-api"
exclusions:
  - "pkg:maven/junit/junit"
"#,
    );
    assert!(added.is_empty(), "added: {added:?}");
    assert!(removed.is_empty(), "junit is excluded: {removed:?}");
    assert_eq!(
        renamed,
        [("log4j-api".to_string(), "log4j-core".to_string())]
    );
}

#[test]
fn a_rule_with_a_version_covers_that_version_only() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, removed, _) = diff(
        dir.path(),
        &[GUAVA, JUNIT],
        &[GUAVA],
        "exclusions:\n  - \"pkg:maven/junit/junit@4.13.2\"\n",
    );
    assert!(removed.is_empty(), "this version is excluded: {removed:?}");

    let (_, removed, _) = diff(
        dir.path(),
        &[GUAVA, JUNIT],
        &[GUAVA],
        "exclusions:\n  - \"pkg:maven/junit/junit@4.13.1\"\n",
    );
    assert_eq!(removed, strings(&["junit"]), "another version is not");
}

#[test]
fn qualifiers_on_a_component_do_not_defeat_a_rule() {
    let jar = ("junit", "pkg:maven/junit/junit@4.13.2?type=jar");
    for rule in ["pkg:maven/junit/junit", "pkg:maven/junit/junit@4.13.2"] {
        let dir = tempfile::tempdir().expect("temp dir");
        let (_, removed, _) = diff(
            dir.path(),
            &[GUAVA, jar],
            &[GUAVA],
            &format!("exclusions:\n  - \"{rule}\"\n"),
        );
        assert!(removed.is_empty(), "{rule} excludes the jar: {removed:?}");
    }

    // A rule that states qualifiers names that one artifact.
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, removed, _) = diff(
        dir.path(),
        &[GUAVA, jar],
        &[GUAVA],
        "exclusions:\n  - \"pkg:maven/junit/junit@4.13.2?type=pom\"\n",
    );
    assert_eq!(removed, strings(&["junit"]));
}

#[test]
fn an_npm_scope_is_not_a_version() {
    let types = ("@types/node", "pkg:npm/@types/node@20.11.0");
    let node = ("node", "pkg:npm/node@20.11.0");
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, removed, _) = diff(
        dir.path(),
        &[GUAVA, types, node],
        &[GUAVA],
        "exclusions:\n  - \"pkg:npm/@types/node\"\n",
    );
    assert_eq!(
        removed,
        strings(&["node"]),
        "the scoped package is excluded and the other one is not"
    );
}

#[test]
fn a_rule_for_one_package_leaves_its_neighbours_alone() {
    // `junit` is not `junit-dep`, and a rule is not a prefix.
    let dep = ("junit-dep", "pkg:maven/junit/junit-dep@4.11");
    let dir = tempfile::tempdir().expect("temp dir");
    let (_, removed, _) = diff(
        dir.path(),
        &[GUAVA, JUNIT, dep],
        &[GUAVA],
        "exclusions:\n  - \"pkg:maven/junit/junit\"\n",
    );
    assert_eq!(removed, strings(&["junit-dep"]));
}
