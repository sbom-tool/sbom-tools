//! A change to a component is reported, whichever field it is in.
//!
//! The diff decided "was this component modified?" from a content hash, and
//! "what changed?" from a separate list of comparisons. The two had drifted
//! apart: a change to the supplier's URL, the component type, the
//! description, an external reference or the hash algorithm was in neither,
//! so two SBOMs that differed only there were reported as identical.

use serde_json::{Value, json};
use std::process::Command;

const SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
const SHA1_OTHER: &str = "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33";
const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_OTHER: &str = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";

/// The component both SBOMs start from.
fn widget() -> Value {
    json!({
        "type": "library",
        "bom-ref": "widget",
        "name": "widget",
        "version": "1.0.0",
        "purl": "pkg:npm/widget@1.0.0",
        "cpe": "cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*",
        "description": "Draws widgets",
        "author": "Jane Roe",
        "copyright": "Copyright 2024 Acme",
        "scope": "required",
        "supplier": {"name": "Acme", "url": ["https://acme.example"]},
        "licenses": [{"license": {"id": "MIT"}}],
        "hashes": [{"alg": "SHA-1", "content": SHA1}],
        "externalReferences": [
            {"type": "vcs", "url": "https://git.example/acme/widget"},
            {"type": "distribution", "url": "https://registry.example/widget/-/widget-1.0.0.tgz"}
        ]
    })
}

fn document(component: &Value) -> String {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [component]
    })
    .to_string()
}

/// Diff an SBOM holding `widget()` against one holding `changed`, and return
/// the JSON report.
fn diff(changed: &Value) -> Value {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, document(&widget())).expect("write old");
    std::fs::write(&new, document(changed)).expect("write new");
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "--no-config", "diff"])
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

/// The field changes the report lists for the one component, as
/// `(field, old value, new value)`.
fn field_changes(report: &Value) -> Vec<(String, String, String)> {
    let modified = report["reports"]["components"]["modified"]
        .as_array()
        .expect("modified components");
    let Some(component) = modified.first() else {
        return Vec::new();
    };
    assert_eq!(modified.len(), 1, "one component, one entry");
    component["field_changes"]
        .as_array()
        .expect("field changes")
        .iter()
        .map(|change| {
            let text = |key: &str| change[key].as_str().unwrap_or_default().to_string();
            (text("field"), text("old_value"), text("new_value"))
        })
        .collect()
}

fn fields(report: &Value) -> Vec<String> {
    field_changes(report)
        .into_iter()
        .map(|(field, _, _)| field)
        .collect()
}

/// `widget()` with one member replaced.
fn widget_with(key: &str, value: Value) -> Value {
    let mut component = widget();
    component[key] = value;
    component
}

#[test]
fn the_same_component_twice_is_not_a_change() {
    let report = diff(&widget());
    assert!(field_changes(&report).is_empty());
    assert_eq!(report["summary"]["components"]["modified"], 0);
}

#[test]
fn a_supplier_url_change_is_reported() {
    let report = diff(&widget_with(
        "supplier",
        json!({"name": "Acme", "url": ["https://acme.example.net"]}),
    ));
    assert_eq!(
        field_changes(&report),
        [(
            "supplier_url".to_string(),
            "https://acme.example".to_string(),
            "https://acme.example.net".to_string()
        )]
    );
    assert_eq!(report["summary"]["components"]["modified"], 1);
}

#[test]
fn a_component_type_change_is_reported() {
    let report = diff(&widget_with("type", json!("framework")));
    assert_eq!(
        field_changes(&report),
        [(
            "type".to_string(),
            "library".to_string(),
            "framework".to_string()
        )]
    );
}

#[test]
fn a_description_change_is_reported() {
    let report = diff(&widget_with("description", json!("Draws gadgets")));
    assert_eq!(
        field_changes(&report),
        [(
            "description".to_string(),
            "Draws widgets".to_string(),
            "Draws gadgets".to_string()
        )]
    );
}

#[test]
fn an_external_reference_change_is_reported() {
    // The source repository moved: the references that differ are listed,
    // the one that stayed is not.
    let report = diff(&widget_with(
        "externalReferences",
        json!([
            {"type": "vcs", "url": "https://git.example/someone-else/widget"},
            {"type": "distribution", "url": "https://registry.example/widget/-/widget-1.0.0.tgz"}
        ]),
    ));
    assert_eq!(
        field_changes(&report),
        [(
            "external_references".to_string(),
            "vcs: https://git.example/acme/widget".to_string(),
            "vcs: https://git.example/someone-else/widget".to_string()
        )]
    );
}

#[test]
fn a_hash_algorithm_change_is_not_a_hash_mismatch() {
    // SHA-1 replaced by SHA-256 for the same version: the two digests cannot
    // be compared, so this is a change of algorithm and not of content.
    let report = diff(&widget_with(
        "hashes",
        json!([{"alg": "SHA-256", "content": SHA256}]),
    ));
    assert_eq!(
        field_changes(&report),
        [(
            "hash_algorithms".to_string(),
            "SHA-1".to_string(),
            "SHA-256".to_string()
        )]
    );
}

#[test]
fn a_different_digest_under_one_algorithm_is_a_hash_mismatch() {
    let report = diff(&widget_with(
        "hashes",
        json!([{"alg": "SHA-1", "content": SHA1_OTHER}]),
    ));
    assert_eq!(fields(&report), ["hashes"]);
}

#[test]
fn one_changed_digest_among_several_is_a_hash_mismatch() {
    // The SHA-1 still agrees and the SHA-256 does not. The old rule looked
    // for no digest in common, and so let this through.
    let dir = tempfile::tempdir().expect("temp dir");
    let both = |sha256: &str| {
        widget_with(
            "hashes",
            json!([
                {"alg": "SHA-1", "content": SHA1},
                {"alg": "SHA-256", "content": sha256}
            ]),
        )
    };
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, document(&both(SHA256))).expect("write old");
    std::fs::write(&new, document(&both(SHA256_OTHER))).expect("write new");
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-color", "--no-config", "diff"])
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(fields(&report), ["hashes"]);
}

#[test]
fn the_other_descriptive_fields_are_reported() {
    for (key, value, field) in [
        ("author", json!("John Doe"), "author"),
        (
            "copyright",
            json!("Copyright 2025 Someone Else"),
            "copyright",
        ),
        ("scope", json!("optional"), "scope"),
        (
            "cpe",
            json!("cpe:2.3:a:other:widget:1.0.0:*:*:*:*:*:*:*"),
            "cpe",
        ),
    ] {
        let report = diff(&widget_with(key, value));
        assert_eq!(fields(&report), [field], "a change to {key}");
    }
}

#[test]
fn a_new_version_explains_the_identifiers_that_carry_it() {
    // A new release has a new PURL, CPE, digest and download address. Only
    // the version is the news.
    let mut component = widget();
    component["version"] = json!("1.0.1");
    component["purl"] = json!("pkg:npm/widget@1.0.1");
    component["cpe"] = json!("cpe:2.3:a:acme:widget:1.0.1:*:*:*:*:*:*:*");
    component["hashes"] = json!([{"alg": "SHA-1", "content": SHA1_OTHER}]);
    component["externalReferences"] = json!([
        {"type": "vcs", "url": "https://git.example/acme/widget"},
        {"type": "distribution", "url": "https://registry.example/widget/-/widget-1.0.1.tgz"}
    ]);
    let report = diff(&component);
    assert_eq!(fields(&report), ["version"]);
}

#[test]
fn a_moved_repository_is_reported_with_a_new_version_too() {
    let mut component = widget();
    component["version"] = json!("1.0.1");
    component["purl"] = json!("pkg:npm/widget@1.0.1");
    component["externalReferences"] = json!([
        {"type": "vcs", "url": "https://git.example/someone-else/widget"},
        {"type": "distribution", "url": "https://registry.example/widget/-/widget-1.0.1.tgz"}
    ]);
    let report = diff(&component);
    assert_eq!(fields(&report), ["version", "external_references"]);
}
