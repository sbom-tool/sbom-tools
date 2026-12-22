//! End-to-end CLI integration tests for AI-BOM reporting, query, diff regression
//! gates, model-weight verification, and timeline sidecar/applicability parity.

use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
}

fn run(args: &[&str]) -> Output {
    bin()
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run sbom-tools")
}

#[test]
fn diff_fail_on_ml_regression_exits_7_and_surfaces_across_all_diff_formats() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old_path = dir.path().join("old.cdx.json");
    let new_path = dir.path().join("new.cdx.json");

    let old_sbom = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 1,
      "components": [
        {
          "type": "machine-learning-model",
          "bom-ref": "model-1",
          "name": "sentiment-classifier",
          "version": "1.0.0",
          "modelCard": {
            "modelParameters": {
              "architectureFamily": "transformer",
              "task": "text-classification",
              "datasets": [
                {"type": "dataset", "ref": "ds-wiki"},
                {"type": "dataset", "ref": "ds-reviews"}
              ]
            },
            "quantitativeAnalysis": {
              "performanceMetrics": [
                {"type": "accuracy", "value": "95.0%"}
              ]
            }
          }
        },
        {
          "type": "data",
          "bom-ref": "ds-reviews",
          "name": "reviews-corpus",
          "version": "1.0.0",
          "data": [
            {"type": "dataset", "sensitiveData": ["none"]}
          ]
        }
      ]
    }"#;

    let new_sbom = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 1,
      "components": [
        {
          "type": "machine-learning-model",
          "bom-ref": "model-1",
          "name": "sentiment-classifier",
          "version": "2.0.0",
          "modelCard": {
            "modelParameters": {
              "architectureFamily": "mamba",
              "task": "text-classification",
              "datasets": [
                {"type": "dataset", "ref": "ds-reviews"}
              ]
            },
            "quantitativeAnalysis": {
              "performanceMetrics": [
                {"type": "accuracy", "value": "91.0%"}
              ]
            }
          }
        },
        {
          "type": "data",
          "bom-ref": "ds-reviews",
          "name": "reviews-corpus",
          "version": "2.0.0",
          "data": [
            {"type": "dataset", "sensitiveData": ["pii"]}
          ]
        }
      ]
    }"#;

    std::fs::write(&old_path, old_sbom).expect("write old");
    std::fs::write(&new_path, new_sbom).expect("write new");
    let old_s = old_path.to_str().unwrap();
    let new_s = new_path.to_str().unwrap();

    // 1. SARIF + --fail-on-ml-regression must exit 7 and emit SBOM-AI-DIFF-001..004.
    let sarif_out = run(&[
        "diff",
        old_s,
        new_s,
        "--fail-on-ml-regression",
        "-o",
        "sarif",
    ]);
    assert_eq!(
        sarif_out.status.code(),
        Some(7),
        "expected ML regression exit code 7; stderr: {}",
        String::from_utf8_lossy(&sarif_out.stderr)
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("valid SARIF JSON");
    let rule_ids: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    assert!(
        rule_ids.contains(&"SBOM-AI-DIFF-001"),
        "expected SBOM-AI-DIFF-001 (metric regression) in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"SBOM-AI-DIFF-002"),
        "expected SBOM-AI-DIFF-002 (dataset removed) in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"SBOM-AI-DIFF-003"),
        "expected SBOM-AI-DIFF-003 (PII sensitivity added) in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"SBOM-AI-DIFF-004"),
        "expected SBOM-AI-DIFF-004 (architecture swap) in {rule_ids:?}"
    );

    // 2. Markdown diff: includes ML Metric Regressions table + field_changes values.
    let md_out = run(&["diff", old_s, new_s, "-o", "markdown"]);
    assert!(md_out.status.success());
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(
        md.contains("## ML Metric Regressions"),
        "missing MD section:\n{md}"
    );
    assert!(
        md.contains("95") && md.contains("91"),
        "missing regression values:\n{md}"
    );
    assert!(
        md.contains("transformer → mamba"),
        "missing MD field_change old→new:\n{md}"
    );

    // 3. HTML diff: includes ML Metric Regressions table + Changes column.
    let html_out = run(&["diff", old_s, new_s, "-o", "html"]);
    assert!(html_out.status.success());
    let html = String::from_utf8_lossy(&html_out.stdout);
    assert!(
        html.contains("ML Metric Regressions"),
        "missing HTML section"
    );
    assert!(
        html.contains("<th>Changes</th>"),
        "missing HTML Changes column"
    );
    assert!(
        html.contains("transformer → mamba"),
        "missing HTML field_change"
    );

    // 4. Summary, Table, CSV, NDJSON, and JSON all surface ML regressions.
    let sum_out = run(&["diff", old_s, new_s, "-o", "summary"]);
    assert!(sum_out.status.success());
    let sum = String::from_utf8_lossy(&sum_out.stdout);
    assert!(
        sum.contains("ML Regressions (1):"),
        "missing summary regressions:\n{sum}"
    );

    let tbl_out = run(&["diff", old_s, new_s, "-o", "table"]);
    assert!(tbl_out.status.success());
    let tbl = String::from_utf8_lossy(&tbl_out.stdout);
    assert!(
        tbl.contains("ML REGR") && tbl.contains("! REGRESS"),
        "missing table regressions:\n{tbl}"
    );

    let csv_out = run(&["diff", old_s, new_s, "-o", "csv"]);
    assert!(csv_out.status.success());
    let csv = String::from_utf8_lossy(&csv_out.stdout);
    assert!(
        csv.contains("# ML Regressions"),
        "missing CSV regressions:\n{csv}"
    );

    let ndjson_out = run(&["diff", old_s, new_s, "-o", "ndjson"]);
    assert!(ndjson_out.status.success());
    let ndjson = String::from_utf8_lossy(&ndjson_out.stdout);
    assert!(
        ndjson.contains("\"type\":\"ml_regression\""),
        "missing NDJSON ml_regression:\n{ndjson}"
    );
}

/// The name of `pass@1` holds an `@`, which otherwise starts the slice of a
/// metric. The gate used to look for a metric called `pass` and pass.
#[test]
fn a_worse_pass_at_k_fails_the_ml_regression_gate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let write = |file: &str, metric: &str, slice: Option<&str>, value: &str| {
        let mut entry = serde_json::json!({ "type": metric, "value": value });
        if let Some(slice) = slice {
            entry["slice"] = slice.into();
        }
        let sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{
                "type": "machine-learning-model",
                "bom-ref": "model",
                "name": "coder",
                "version": "1.0",
                "purl": "pkg:huggingface/acme/coder@1.0",
                "modelCard": {
                    "quantitativeAnalysis": { "performanceMetrics": [entry] }
                }
            }]
        });
        let path = dir.path().join(file);
        std::fs::write(&path, sbom.to_string()).expect("write SBOM");
        path.to_str().expect("UTF-8 path").to_string()
    };
    let gate =
        |old: &str, new: &str| run(&["diff", old, new, "--fail-on-ml-regression", "-o", "json"]);

    for (metric, slice, reported) in [
        ("pass@1", None, "pass@1"),
        ("pass@10", None, "pass@10"),
        ("pass@1", Some("python"), "pass@1@python"),
    ] {
        let high = write("high.cdx.json", metric, slice, "0.9");
        let low = write("low.cdx.json", metric, slice, "0.5");

        let worse = gate(&high, &low);
        assert_eq!(worse.status.code(), Some(7), "{reported} got worse");
        let report: serde_json::Value =
            serde_json::from_slice(&worse.stdout).expect("valid diff JSON");
        assert!(
            String::from_utf8_lossy(&worse.stderr).contains(&format!("metric={reported} ")),
            "{reported} is named on stderr"
        );
        assert!(
            report
                .to_string()
                .contains(&format!("\"metric\":\"{reported}\"")),
            "{reported} is in the report"
        );

        assert_eq!(
            gate(&low, &high).status.code(),
            Some(0),
            "{reported} improved"
        );
    }
}

#[test]
fn query_aibom_filters_and_json_fields() {
    // Filter CycloneDX AI-BOM by --component-type + --architecture
    let out = run(&[
        "query",
        "--component-type",
        "ml-model",
        "--architecture",
        "transformer",
        "-o",
        "json",
        "tests/fixtures/cyclonedx/aibom-complete.cdx.json",
    ]);
    assert!(
        out.status.success(),
        "query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let matches = parsed["matches"].as_array().expect("matches array");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["component_type"], "machine-learning-model");
    assert!(
        matches[0]["ml_architecture"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("transformer")
    );

    // Filter SPDX 3.0 AI-BOM by --dataset-sensitivity pii
    let ds_out = run(&[
        "query",
        "--dataset-sensitivity",
        "pii",
        "-o",
        "json",
        "tests/fixtures/spdx3/ai-dataset.spdx3.json",
    ]);
    assert!(
        ds_out.status.success(),
        "dataset query failed: {}",
        String::from_utf8_lossy(&ds_out.stderr)
    );
    let ds_parsed: serde_json::Value = serde_json::from_slice(&ds_out.stdout).expect("valid JSON");
    let ds_matches = ds_parsed["matches"].as_array().expect("matches array");
    assert_eq!(ds_matches.len(), 1);
    assert_eq!(ds_matches[0]["name"], "training-dataset-v1");
    assert_eq!(ds_matches[0]["component_type"], "data");
    assert!(ds_matches[0]["dataset_sensitivity"].is_array());
}

#[test]
fn view_aibom_non_tui_reports_include_ai_inventory() {
    let fixture = "tests/fixtures/cyclonedx/aibom-complete.cdx.json";

    // JSON view includes bom_profile, ml_models_count, datasets_count, component_type, ml_model, dataset
    let json_out = run(&["view", fixture, "-o", "json"]);
    assert!(json_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON");
    assert_eq!(json["summary"]["bom_profile"], "AI-BOM");
    assert_eq!(json["summary"]["ml_models_count"], 1);
    assert_eq!(json["summary"]["datasets_count"], 1);
    let comps = json["components"].as_array().expect("components");
    assert!(
        comps
            .iter()
            .any(|c| c["component_type"] == "machine-learning-model" && c["ml_model"].is_object())
    );
    assert!(
        comps
            .iter()
            .any(|c| c["component_type"] == "data" && c["dataset"].is_object())
    );

    // Markdown & HTML include AI/ML Inventory sections
    let md_out = run(&["view", fixture, "-o", "markdown"]);
    assert!(md_out.status.success());
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(
        md.contains("## AI/ML Inventory")
            && md.contains("### ML Models")
            && md.contains("### Datasets")
    );

    let html_out = run(&["view", fixture, "-o", "html"]);
    assert!(html_out.status.success());
    let html = String::from_utf8_lossy(&html_out.stdout);
    assert!(
        html.contains("AI/ML Inventory") && html.contains("ML Models") && html.contains("Datasets")
    );

    // Summary includes AI-BOM block & AI Readiness score
    let sum_out = run(&["view", fixture, "-o", "summary"]);
    assert!(sum_out.status.success());
    let sum = String::from_utf8_lossy(&sum_out.stdout);
    assert!(
        sum.contains("AI-BOM:") && sum.contains("AI Readiness:"),
        "missing AI summary:\n{sum}"
    );

    // CSV includes AI columns and Display component_type
    let csv_out = run(&["view", fixture, "-o", "csv"]);
    assert!(csv_out.status.success());
    let csv = String::from_utf8_lossy(&csv_out.stdout);
    assert!(csv.contains("ML Architecture,ML Task,Dataset Sensitivity"));
    assert!(
        csv.contains("\"machine-learning-model\""),
        "expected Display type in CSV:\n{csv}"
    );

    // NDJSON view includes component_type, ml_model, dataset
    let ndjson_out = run(&["view", fixture, "-o", "ndjson"]);
    assert!(ndjson_out.status.success());
    let ndjson = String::from_utf8_lossy(&ndjson_out.stdout);
    assert!(
        ndjson.contains("\"component_type\":\"machine-learning-model\"")
            && ndjson.contains("\"ml_model\"")
    );
}

#[test]
fn verify_model_weights_cli_passes_and_detects_tampering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let model_dir = dir.path().join("weights");
    std::fs::create_dir_all(&model_dir).expect("mkdir");
    let weight_file = model_dir.join("model.safetensors");
    // SHA-256("hello world")
    std::fs::write(&weight_file, b"hello world").expect("write weights");
    let sha256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    let sbom_path = dir.path().join("model.cdx.json");
    let sbom = format!(
        r#"{{
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "version": 1,
          "components": [
            {{
              "type": "machine-learning-model",
              "bom-ref": "m1",
              "name": "model.safetensors",
              "version": "1.0.0",
              "hashes": [{{ "alg": "SHA-256", "content": "{sha256}" }}]
            }}
          ]
        }}"#
    );
    std::fs::write(&sbom_path, sbom).expect("write sbom");

    // 1. Valid weights pass with exit 0.
    let ok_out = run(&[
        "verify",
        "model-weights",
        sbom_path.to_str().unwrap(),
        "--model-dir",
        model_dir.to_str().unwrap(),
        "--output",
        "json",
    ]);
    assert!(
        ok_out.status.success(),
        "valid model-weights failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("valid JSON");
    assert_eq!(report["verified_count"], 1);
    assert_eq!(report["mismatch_count"], 0);

    // 2. Tampered weights fail with non-zero exit code.
    std::fs::write(&weight_file, b"tampered weights").expect("tamper weights");
    let bad_out = run(&[
        "verify",
        "model-weights",
        sbom_path.to_str().unwrap(),
        "--model-dir",
        model_dir.to_str().unwrap(),
        "--output",
        "json",
    ]);
    assert!(
        !bad_out.status.success(),
        "tampered weights must fail verification"
    );
    let bad_report: serde_json::Value =
        serde_json::from_slice(&bad_out.stdout).expect("valid JSON");
    assert_eq!(bad_report["mismatch_count"], 1);
}

#[test]
fn timeline_tracks_applicability_and_per_sbom_high_risk_ai_sidecars() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = dir.path().join("v1.cdx.json");
    let v2 = dir.path().join("v2.cdx.json");
    let v2_sidecar = dir.path().join("v2.cdx.cra.yaml");

    let bare_ml = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 1,
      "metadata": { "timestamp": "2026-01-01T00:00:00Z" },
      "components": [
        {
          "type": "machine-learning-model",
          "bom-ref": "m1",
          "name": "risk-classifier",
          "version": "1.0.0"
        }
      ]
    }"#;
    let bare_ml_v2 = bare_ml
        .replace("2026-01-01", "2026-06-01")
        .replace("1.0.0", "2.0.0");
    std::fs::write(&v1, bare_ml).expect("write v1");
    std::fs::write(&v2, bare_ml_v2).expect("write v2");
    std::fs::write(&v2_sidecar, "isHighRiskAi: true\n").expect("write v2 sidecar");

    let out = run(&[
        "timeline",
        v1.to_str().unwrap(),
        v2.to_str().unwrap(),
        "-o",
        "json",
    ]);
    assert!(
        out.status.success(),
        "timeline failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let trend = json["evolution_summary"]["compliance_trend"]
        .as_array()
        .expect("compliance_trend array");
    assert_eq!(trend.len(), 2);

    let find_ai_act = |snap: &serde_json::Value| {
        snap["scores"]
            .as_array()
            .expect("scores")
            .iter()
            .find(|s| {
                s["standard"]
                    .as_str()
                    .is_some_and(|n| n.contains("EU AI Act"))
            })
            .expect("EU AI Act score entry")
            .clone()
    };

    let s1 = find_ai_act(&trend[0]);
    let s2 = find_ai_act(&trend[1]);
    assert_eq!(s1["applicable"], true);
    assert_eq!(s1["is_compliant"], true, "v1 has no high-risk sidecar");
    assert_eq!(s2["applicable"], true);
    assert_eq!(
        s2["is_compliant"], false,
        "v2 adjacent isHighRiskAi sidecar must escalate EU AI Act to NON-COMPLIANT"
    );
    assert!(s2["error_count"].as_u64().unwrap_or(0) > 0);

    // Non-AI SBOM timeline must mark EU AI Act as applicable: false.
    let non_ai = run(&[
        "timeline",
        "tests/fixtures/demo-old.cdx.json",
        "tests/fixtures/demo-new.cdx.json",
        "-o",
        "json",
    ]);
    assert!(non_ai.status.success());
    let non_ai_json: serde_json::Value =
        serde_json::from_slice(&non_ai.stdout).expect("valid JSON");
    let non_ai_entry = find_ai_act(&non_ai_json["evolution_summary"]["compliance_trend"][0]);
    assert_eq!(
        non_ai_entry["applicable"], false,
        "non-AI timeline must mark EU AI Act applicable: false"
    );
}
