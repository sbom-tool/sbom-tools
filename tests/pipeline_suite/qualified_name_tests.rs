//! One package is one package wherever an SBOM puts its namespace.
//!
//! Producers disagree on where the namespace of a package goes. A CycloneDX
//! Maven component has `group: org.apache.commons` and `name: commons-lang3`;
//! other producers write the name `org.apache.commons:commons-lang3`. One Go
//! producer names a module `github.com/gin-gonic/gin`, another splits it into
//! a group and the name `gin`. Compared field by field these are a renamed
//! package with a changed group, and without a PURL on both sides they were
//! not paired at all.

use serde_json::{Value, json};
use std::process::Command;

const LANG3_PURL: &str = "pkg:maven/org.apache.commons/commons-lang3@3.12.0";
const GIN_PURL: &str = "pkg:golang/github.com/gin-gonic/gin@v1.9.1";

/// A component; `purl` and `group` are left out when empty.
fn component(name: &str, version: &str, purl: &str, group: &str) -> Value {
    let mut component = json!({
        "type": "library",
        "bom-ref": name,
        "name": name,
        "version": version
    });
    if !purl.is_empty() {
        component["purl"] = json!(purl);
    }
    if !group.is_empty() {
        component["group"] = json!(group);
    }
    component
}

fn document(component: &Value) -> String {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [
            component,
            {
                "type": "library",
                "bom-ref": "guava",
                "name": "guava",
                "group": "com.google.guava",
                "version": "33.0.0",
                "purl": "pkg:maven/com.google.guava/guava@33.0.0"
            }
        ]
    })
    .to_string()
}

/// What the diff made of `old` → `new`.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    added: usize,
    removed: usize,
    renamed: u64,
    /// The fields the one modified component changed in.
    fields: Vec<String>,
}

impl Outcome {
    /// The two are one component, with nothing to report.
    fn unchanged() -> Self {
        Self::paired(&[])
    }

    /// The two are one component that changed in `fields`, and was not
    /// renamed.
    fn paired(fields: &[&str]) -> Self {
        Self {
            added: 0,
            removed: 0,
            renamed: 0,
            fields: fields.iter().map(ToString::to_string).collect(),
        }
    }

    /// The two are different components.
    fn added_and_removed() -> Self {
        Self {
            added: 1,
            removed: 1,
            renamed: 0,
            fields: Vec::new(),
        }
    }
}

fn diff(old: &Value, new: &Value, flags: &[&str]) -> Outcome {
    let dir = tempfile::tempdir().expect("temp dir");
    let old_path = dir.path().join("old.cdx.json");
    let new_path = dir.path().join("new.cdx.json");
    std::fs::write(&old_path, document(old)).expect("write old");
    std::fs::write(&new_path, document(new)).expect("write new");
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "--no-config", "diff"])
        .arg(&old_path)
        .arg(&new_path)
        .args(["-o", "json"])
        .args(flags)
        .env_remove("SBOM_TOOLS_ECOSYSTEM_RULES")
        .output()
        .expect("run sbom-tools");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let components = &report["reports"]["components"];
    let count = |section: &str| components[section].as_array().expect("a list").len();
    let fields = components["modified"]
        .as_array()
        .expect("modified components")
        .iter()
        .flat_map(|component| {
            component["field_changes"]
                .as_array()
                .expect("field changes")
                .iter()
                .map(|change| change["field"].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    Outcome {
        added: count("added"),
        removed: count("removed"),
        renamed: report["summary"]["components"]["renamed"]
            .as_u64()
            .expect("a renamed count"),
        fields,
    }
}

#[test]
fn a_maven_group_in_the_name_or_beside_it_is_one_package() {
    let split = component("commons-lang3", "3.12.0", LANG3_PURL, "org.apache.commons");
    let folded = component("org.apache.commons:commons-lang3", "3.12.0", LANG3_PURL, "");
    assert_eq!(diff(&split, &folded, &[]), Outcome::unchanged());
    assert_eq!(diff(&folded, &split, &[]), Outcome::unchanged());

    // The same without a PURL on either side.
    let split = component("commons-lang3", "3.12.0", "", "org.apache.commons");
    let folded = component("org.apache.commons:commons-lang3", "3.12.0", "", "");
    assert_eq!(diff(&split, &folded, &[]), Outcome::unchanged());
}

#[test]
fn a_go_module_path_in_the_name_or_split_into_a_group_is_one_package() {
    let whole = component("github.com/gin-gonic/gin", "v1.9.1", GIN_PURL, "");
    let split = component("gin", "v1.9.1", GIN_PURL, "github.com/gin-gonic");
    let short = component("gin", "v1.9.1", GIN_PURL, "");
    assert_eq!(diff(&whole, &split, &[]), Outcome::unchanged());
    assert_eq!(diff(&whole, &short, &[]), Outcome::unchanged());
    assert_eq!(diff(&split, &short, &[]), Outcome::unchanged());
}

#[test]
fn a_new_version_under_another_spelling_is_not_a_rename() {
    let old = component("commons-lang3", "3.12.0", LANG3_PURL, "org.apache.commons");
    let new = component(
        "org.apache.commons:commons-lang3",
        "3.13.0",
        "pkg:maven/org.apache.commons/commons-lang3@3.13.0",
        "",
    );
    assert_eq!(diff(&old, &new, &[]), Outcome::paired(&["version"]));
}

#[test]
fn a_folded_name_pairs_with_the_package_when_one_side_has_no_purl() {
    // The SBOM without PURLs gives the group in the name.
    let folded = component("org.apache.commons:commons-lang3", "3.12.0", "", "");
    for with_purl in [
        component("commons-lang3", "3.12.0", LANG3_PURL, "org.apache.commons"),
        component("commons-lang3", "3.12.0", LANG3_PURL, ""),
    ] {
        // One package: what differs is the PURL one of the two lacks, and
        // the ecosystem that is read from it.
        assert_eq!(
            diff(&with_purl, &folded, &[]),
            Outcome::paired(&["ecosystem", "purl"])
        );
        assert_eq!(
            diff(&with_purl, &folded, &["--no-ecosystem-rules"]),
            Outcome::added_and_removed(),
            "the pairing is an ecosystem rule"
        );
    }
}

#[test]
fn a_go_module_path_without_its_host_pairs_with_the_module() {
    let whole = component("github.com/gin-gonic/gin", "v1.9.1", GIN_PURL, "");
    let shortened = component("gin-gonic/gin", "v1.9.1", "", "");
    let outcome = diff(&whole, &shortened, &[]);
    assert_eq!((outcome.added, outcome.removed), (0, 0), "{outcome:?}");

    assert_eq!(
        diff(&whole, &shortened, &["--no-ecosystem-rules"]),
        Outcome::added_and_removed()
    );

    // The last element alone names too many modules.
    let last = component("gin", "v1.9.1", "", "");
    assert_eq!(diff(&whole, &last, &[]), Outcome::added_and_removed());
    // And a path is shortened at an element, not in the middle of one.
    let middle = component("onic/gin", "v1.9.1", "", "");
    assert_eq!(diff(&whole, &middle, &[]), Outcome::added_and_removed());
}

#[test]
fn another_group_is_another_package() {
    // Two artifacts called `servlet-api`, from two groups.
    let javax = component(
        "servlet-api",
        "2.5",
        "pkg:maven/javax.servlet/servlet-api@2.5",
        "javax.servlet",
    );
    let jetty = component("org.mortbay.jetty:servlet-api", "2.5", "", "");
    assert_eq!(diff(&javax, &jetty, &[]), Outcome::added_and_removed());

    // Paired by name, a move to another group is still a change.
    let moved = component("servlet-api", "2.5", "", "org.mortbay.jetty");
    let outcome = diff(
        &component("servlet-api", "2.5", "", "javax.servlet"),
        &moved,
        &[],
    );
    assert_eq!(outcome, Outcome::paired(&["group"]));
}

#[test]
fn a_rename_is_still_a_rename() {
    let old = component(
        "commons-lang",
        "2.6",
        "pkg:maven/commons-lang/commons-lang@2.6",
        "",
    );
    let new = component(
        "commons-lang3",
        "2.6",
        "pkg:maven/org.apache.commons/commons-lang3@2.6",
        "",
    );
    let outcome = diff(&old, &new, &["--fuzzy-preset", "permissive"]);
    assert_eq!(outcome.renamed, 1, "{outcome:?}");
    assert!(outcome.fields.contains(&"name".to_string()), "{outcome:?}");
}
