//! A change inside a model card or a crypto record is reported, whichever
//! field it is in.
//!
//! The content hash that decides whether a component was modified took a
//! chosen few fields of an ML model, a dataset and a crypto record. A change
//! to any other field left the hash as it was: two SBOMs that differed only
//! in the use cases of a model, the mode of an algorithm or the issuer of a
//! certificate were reported as identical. So were two that differed only
//! in a field the hash did cover and no report named (the limitations of a
//! model, a security level that rose): with nothing to list, the component
//! was left out of the report.

use serde_json::{Value, json};
use std::process::Command;

fn document(component: &Value) -> String {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [component]
    })
    .to_string()
}

/// Diff an SBOM holding `old` against one holding `new`, and return the
/// field changes the report lists for the one component, as
/// `(field, old value, new value)`.
fn field_changes(old: &Value, new: &Value) -> Vec<(String, String, String)> {
    let dir = tempfile::tempdir().expect("temp dir");
    let old_path = dir.path().join("old.cdx.json");
    let new_path = dir.path().join("new.cdx.json");
    std::fs::write(&old_path, document(old)).expect("write old");
    std::fs::write(&new_path, document(new)).expect("write new");
    let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_CACHE_HOME", dir.path().join("cache"))
        .env("LOCALAPPDATA", dir.path().join("cache"))
        .args(["--no-color", "--no-config", "diff"])
        .arg(&old_path)
        .arg(&new_path)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");

    let modified = report["reports"]["components"]["modified"]
        .as_array()
        .expect("modified components");
    let Some(component) = modified.first() else {
        return Vec::new();
    };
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

fn change(field: &str, old: &str, new: &str) -> (String, String, String) {
    (field.to_string(), old.to_string(), new.to_string())
}

/// A model with the `considerations` given.
fn model(considerations: Value) -> Value {
    json!({
        "type": "machine-learning-model",
        "bom-ref": "classifier",
        "name": "classifier",
        "version": "1.0.0",
        "modelCard": {
            "modelParameters": {"task": "text-classification"},
            "considerations": considerations
        }
    })
}

/// An algorithm with the `algorithmProperties` given.
fn algorithm(properties: Value) -> Value {
    json!({
        "type": "cryptographic-asset",
        "bom-ref": "aes",
        "name": "AES-256",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": properties
        }
    })
}

#[test]
fn the_same_record_twice_is_not_a_change() {
    let model = model(json!({"useCases": ["triage"]}));
    assert!(field_changes(&model, &model).is_empty());
    let algorithm = algorithm(json!({"primitive": "block-cipher", "mode": "cbc"}));
    assert!(field_changes(&algorithm, &algorithm).is_empty());
}

#[test]
fn a_change_to_the_use_cases_of_a_model_is_reported() {
    let old = model(json!({"useCases": ["triage"]}));
    let new = model(json!({"useCases": ["triage", "ranking"]}));
    assert_eq!(
        field_changes(&old, &new),
        [change(
            "ml_model.use_cases",
            r#"["triage"]"#,
            r#"["triage","ranking"]"#
        )]
    );
}

/// The hash covered the limitations and no report named them: with nothing
/// to list, the component was left out of the report.
#[test]
fn a_change_to_the_limitations_of_a_model_is_reported() {
    let old = model(json!({"technicalLimitations": ["English only"]}));
    let new = model(json!({"technicalLimitations": ["English and German"]}));
    assert_eq!(
        field_changes(&old, &new),
        [change(
            "ml_model.limitations",
            "English only",
            "English and German"
        )]
    );
}

#[test]
fn a_change_to_the_mode_of_an_algorithm_is_reported() {
    let old = algorithm(json!({"primitive": "block-cipher", "mode": "cbc"}));
    let new = algorithm(json!({"primitive": "block-cipher", "mode": "gcm"}));
    assert_eq!(
        field_changes(&old, &new),
        [change(
            "crypto_properties.algorithm_properties.mode",
            "Cbc",
            "Gcm"
        )]
    );
}

/// A security level that fell has a report of its own (`crypto_downgrade`).
/// One that rose had none.
#[test]
fn a_security_level_that_rose_is_reported_too() {
    let weak = algorithm(json!({"primitive": "block-cipher", "classicalSecurityLevel": 128}));
    let strong = algorithm(json!({"primitive": "block-cipher", "classicalSecurityLevel": 256}));
    assert_eq!(
        field_changes(&weak, &strong),
        [change(
            "crypto_properties.algorithm_properties.classical_security_level",
            "128",
            "256"
        )]
    );
    assert_eq!(
        field_changes(&strong, &weak),
        [change("crypto_downgrade", "256 bits", "128 bits")]
    );
}
