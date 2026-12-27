//! Public acceptance fixtures for read-only inspection.
use super::sandbox::Sandbox;
use serde_json::Value;
use std::{io::Write, process::Stdio};
const EDGE: &[&str] = &["migrate", "inspect", "--from", "0.4.0", "--to", "0.5.0"];

fn run(args: &[&str], input: &[u8], code: i32) -> Value {
    let s = Sandbox::new();
    s.write(".sbom-tools.yaml", "invalid: [");
    let mut proc = s
        .command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start");
    proc.stdin
        .take()
        .expect("pipe")
        .write_all(input)
        .expect("input");
    let result = proc.wait_with_output().expect("report");
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    assert!(result.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("SECRET_SENTINEL"));
    assert_eq!(std::fs::read_dir(s.path()).expect("list").count(), 1);
    assert_eq!(
        std::fs::read(s.path().join(".sbom-tools.yaml")).expect("config"),
        b"invalid: ["
    );
    let report: Value = serde_json::from_slice(&result.stdout).expect("JSON");
    assert_eq!(report["schema"], 1);
    assert_eq!(
        report["state"],
        if code == 1 { "review" } else { "unknown" }
    );
    report
}
fn hit(report: &Value, key: &str) -> bool {
    report["findings"]
        .as_array()
        .expect("list")
        .iter()
        .any(|f| f["id"] == key)
}
#[test]
fn semantic_cases() {
    for (cmd, key) in [
        ("sbom-tools view a --severity=high --fail-on-vuln", "LOOSER"),
        ("sbom-tools diff a b --streaming-threshold 2", "STREAM"),
        ("sbom-tools validate a --json-schema=v1", "SCHEMA"),
        ("sbom-tools validate a --summary", "SUMMARY"),
        ("sbom-tools config-schema -o legacy", "FLAGS"),
        ("sbom-tools --offline watch --webhook x", "OFFLINE"),
        ("sbom-tools verify model-weights a --model-dir d", "DATA"),
        ("output:\n  streaming: true", "DEPRECATED"),
        ("sbom-tools query --limit 0", "QUERY"),
    ] {
        assert!(hit(&run(EDGE, cmd.as_bytes(), 1), key), "{cmd}");
    }
}
#[test]
fn mixed_context_and_redaction() {
    let input =
        b"enrichment:\n  kev_url: SECRET_SENTINEL\nrun: sbom-tools view a --severity $LEVEL";
    let result = run(EDGE, input, 3);
    assert!(hit(&result, "TRUST") && hit(&result, "SEVERITY"));
    assert_eq!(result["findings"][0]["line"], 2);
    assert_eq!(result, run(EDGE, input, 3));
}
#[test]
fn negatives() {
    for (text, key) in [
        ("# sbom-tools diff --streaming", "STREAM"),
        ("unrelated:\n  provider: local", "DEPRECATED"),
        ("sbom-tools config-schema -O file", "FLAGS"),
        ("sbom-tools validate a --json-schema v2", "SCHEMA"),
    ] {
        let result = run(
            EDGE,
            text.as_bytes(),
            if text.contains(" v2") { 1 } else { 3 },
        );
        assert!(!hit(&result, key));
    }
    let r = run(EDGE, b"sbom-tools diff a b --fuzzy-preset balanced", 1);
    assert_eq!(r["version_hints"][0], "explicit_balanced");
}
#[test]
fn doctor_and_unknowns() {
    assert!(hit(
        &run(&["doctor"], b"uses: sbom-tool/sbom-tools-action@v2", 3),
        "ACTION"
    ));
    for data in [&b""[..], &[255], &[0], &vec![b'a'; 1048577]] {
        run(EDGE, data, 3);
    }
    run(
        &["migrate", "inspect", "--from", "0.4.1", "--to", "0.5.0"],
        b"",
        3,
    );
    run(EDGE, b"sbom-tools = \"=0.5.0\"", 3);
}

#[test]
fn registry_and_output_contract() {
    let registry = include_str!("../../src/migration/registry.psv");
    let mut ids = std::collections::BTreeSet::new();
    for row in registry.lines() {
        let fields: Vec<_> = row.split('|').collect();
        assert_eq!(fields.len(), 3);
        assert!(ids.insert(fields[0]) && fields.iter().all(|s| !s.is_empty()));
    }
    assert_eq!(ids.len(), 51);
    let report=run(EDGE,b"# comment\nsbom-tools view a --severity=high --fail-on-vuln\nsbom-tools view a --severity=high --fail-on-vuln",1);
    let hits = report["findings"].as_array().expect("findings");
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[1]["id"], "LOOSER");
    assert_eq!(hits[1]["effect"], "possible_new_pass");
    assert!(hits.iter().all(|f| f["line"] == 2));
    let sb = Sandbox::new();
    assert_eq!(sb.run(&["migrate", "inspect", "--help"]).code, Some(0));
    assert_eq!(sb.run(&["migrate", "inspect"]).code, Some(3));
    assert!(sb.run(&["completions", "bash"]).stdout.contains("doctor"));
}

#[test]
fn distinguish_manifest_options_and_positional_data() {
    let pin = run(&["doctor"], b"sbom-tools = \"=0.4.0\"", 3);
    assert!(hit(&pin, "BUILD"));
    assert_eq!(pin["version_hints"][0], "manifest_exact_0.4.0");
    let conflict = run(EDGE, b"sbom-tools = \"=0.5.0\"", 3);
    assert_eq!(conflict["unresolved"][0], "source_conflict");
    let positional = run(EDGE, b"sbom-tools diff -- old.cdx.json --streaming", 1);
    assert!(!hit(&positional, "STREAM"));
    for cmd in [
        "sbom-tools view a --fail-on-vuln --severity=",
        "sbom-tools diff a b --fuzzy-preset strict --fuzzy-preset=",
    ] {
        assert_eq!(
            run(EDGE, cmd.as_bytes(), 3)["unresolved"][0],
            "missing_value"
        );
    }
}
