//! A `--severity` filter keeps the vulnerabilities nobody rated.
//!
//! An advisory can state no severity: OSV has none for `RUSTSEC-2021-0139`,
//! and an SBOM can list a vulnerability without a rating. Such a
//! vulnerability ranked below `low`, so every `--severity` value removed it,
//! and `diff --severity high --fail-on-vuln` then passed on what was left.
//! A severity that is not known is not known to be below the threshold.
//!
//! `info` and `none` are ratings, and they are below `low`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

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

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {}", stderr(output)))
}

/// A CycloneDX document of one component, with the `vulnerabilities` given
/// (each an id and, or not, a severity).
fn document(dir: &Path, name: &str, vulnerabilities: &[(&str, Option<&str>)]) -> PathBuf {
    let vulnerabilities: Vec<Value> = vulnerabilities
        .iter()
        .map(|(id, severity)| {
            let mut vulnerability = serde_json::json!({
                "id": id,
                "source": { "name": "OSV" },
                "affects": [{ "ref": "pkg:cargo/ansi_term@0.12.1" }],
            });
            if let Some(severity) = severity {
                vulnerability["ratings"] = serde_json::json!([{ "severity": severity }]);
            }
            vulnerability
        })
        .collect();
    let document = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "pkg:cargo/ansi_term@0.12.1",
            "name": "ansi_term",
            "version": "0.12.1",
            "purl": "pkg:cargo/ansi_term@0.12.1",
        }],
        "vulnerabilities": vulnerabilities,
    });
    let path = dir.join(name);
    std::fs::write(&path, document.to_string()).expect("write the document");
    path
}

/// The ids `diff -o json` reports as introduced.
fn introduced(report: &Value) -> Vec<String> {
    report["reports"]["vulnerabilities"]["introduced"]
        .as_array()
        .expect("the introduced vulnerabilities")
        .iter()
        .map(|v| v["id"].as_str().expect("an id").to_string())
        .collect()
}

#[test]
fn diff_keeps_an_unrated_vulnerability_under_every_threshold() {
    let dir = tempfile::tempdir().expect("dir");
    let old = document(dir.path(), "old.cdx.json", &[]);
    let new = document(
        dir.path(),
        "new.cdx.json",
        &[
            ("RUSTSEC-2021-0139", None),
            ("CVE-2024-0001", Some("low")),
            ("CVE-2024-0002", Some("info")),
            ("CVE-2024-0003", Some("none")),
            ("CVE-2024-0004", Some("critical")),
        ],
    );

    for (threshold, expected) in [
        (
            "low",
            vec!["CVE-2024-0001", "CVE-2024-0004", "RUSTSEC-2021-0139"],
        ),
        ("high", vec!["CVE-2024-0004", "RUSTSEC-2021-0139"]),
        ("critical", vec!["CVE-2024-0004", "RUSTSEC-2021-0139"]),
    ] {
        let output = sbom_tools(dir.path())
            .args(["diff", "-o", "json", "--severity", threshold])
            .args([&old, &new])
            .output()
            .expect("run sbom-tools");
        let mut ids = introduced(&json(&output));
        ids.sort();
        assert_eq!(ids, expected, "--severity {threshold}");
    }
}

#[test]
fn the_gate_does_not_pass_on_a_vulnerability_nobody_rated() {
    let dir = tempfile::tempdir().expect("dir");
    let old = document(dir.path(), "old.cdx.json", &[]);
    let new = document(dir.path(), "new.cdx.json", &[("RUSTSEC-2021-0139", None)]);

    let output = sbom_tools(dir.path())
        .args(["diff", "-o", "json", "--severity", "high", "--fail-on-vuln"])
        .args([&old, &new])
        .output()
        .expect("run sbom-tools");

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(introduced(&json(&output)), ["RUSTSEC-2021-0139"]);
}

/// The names of the components `view -o json` lists.
fn listed(report: &Value) -> Vec<String> {
    let mut names: Vec<String> = report["components"]
        .as_array()
        .expect("the components")
        .iter()
        .map(|c| c["name"].as_str().expect("a name").to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn view_lists_a_component_whose_vulnerability_nobody_rated() {
    let dir = tempfile::tempdir().expect("dir");
    let unrated = document(
        dir.path(),
        "unrated.cdx.json",
        &[("RUSTSEC-2021-0139", None)],
    );
    let low = document(
        dir.path(),
        "low.cdx.json",
        &[("CVE-2024-0001", Some("low"))],
    );
    let info = document(
        dir.path(),
        "info.cdx.json",
        &[("CVE-2024-0002", Some("info"))],
    );

    let view = |sbom: &Path| {
        let output = sbom_tools(dir.path())
            .args([
                "view",
                "-o",
                "json",
                "--vulnerable-only",
                "--severity",
                "high",
            ])
            .arg(sbom)
            .output()
            .expect("run sbom-tools");
        assert!(output.status.success(), "{}", stderr(&output));
        listed(&json(&output))
    };

    assert_eq!(view(&unrated), ["ansi_term"], "unrated");
    assert!(view(&low).is_empty(), "rated low");
    assert!(view(&info).is_empty(), "rated info");
}

/// `--severity` is the floor of `--fail-on-vuln` in `view`, as it is in
/// `diff`. `view` judged every vulnerability, so one rated low failed
/// `--severity critical --fail-on-vuln` there and passed it in `diff`.
#[test]
fn view_judges_the_severities_that_diff_judges() {
    let dir = tempfile::tempdir().expect("dir");
    let none = document(dir.path(), "none.cdx.json", &[]);
    let low = document(
        dir.path(),
        "low.cdx.json",
        &[("CVE-2024-0001", Some("low"))],
    );
    let mixed = document(
        dir.path(),
        "mixed.cdx.json",
        &[
            ("CVE-2024-0001", Some("low")),
            ("CVE-2024-0002", Some("info")),
            ("CVE-2024-0004", Some("critical")),
        ],
    );
    let unrated = document(
        dir.path(),
        "unrated.cdx.json",
        &[("RUSTSEC-2021-0139", None)],
    );
    let gate = |command: &str, sbom: &Path, severity: Option<&str>| {
        let mut run = sbom_tools(dir.path());
        run.args([command, "-o", "json", "--fail-on-vuln"]);
        if command == "diff" {
            run.arg(&none);
        }
        if let Some(severity) = severity {
            run.args(["--severity", severity]);
        }
        run.arg(sbom).output().expect("run sbom-tools")
    };

    for (sbom, severity, code) in [
        (&none, None, 0),
        (&low, None, 2),
        (&low, Some("low"), 2),
        (&low, Some("critical"), 0),
        (&mixed, Some("critical"), 2),
        (&unrated, Some("critical"), 2),
    ] {
        for command in ["diff", "view"] {
            let output = gate(command, sbom, severity);
            assert_eq!(
                output.status.code(),
                Some(code),
                "{command} {} {severity:?}: {}",
                sbom.display(),
                stderr(&output)
            );
        }
    }

    // The reason counts what the gate counts, and names the floor.
    let reason = stderr(&gate("view", &mixed, None));
    assert!(reason.contains("lists 3 vulnerabilities"), "{reason}");
    let reason = stderr(&gate("view", &mixed, Some("critical")));
    assert!(reason.contains("CVE-2024-0004"), "{reason}");
    assert!(
        !reason.contains("CVE-2024-0001"),
        "below the floor: {reason}"
    );
    assert!(reason.contains("critical"), "the floor: {reason}");
}

/// The floor of the config file is one too.
#[test]
fn the_severity_of_the_config_file_is_the_floor_of_both_gates() {
    let dir = tempfile::tempdir().expect("dir");
    let none = document(dir.path(), "none.cdx.json", &[]);
    let low = document(
        dir.path(),
        "low.cdx.json",
        &[("CVE-2024-0001", Some("low"))],
    );
    let config = dir.path().join("config.yaml");
    for (floor, code) in [("low", 2), ("high", 0)] {
        std::fs::write(&config, format!("filtering:\n  min_severity: {floor}\n"))
            .expect("write the config");
        for args in [vec!["view"], vec!["diff", none.to_str().expect("utf-8")]] {
            let output = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
                .env("HOME", dir.path())
                .env("RUST_LOG", "error")
                .arg("--config")
                .arg(&config)
                .args(&args)
                .arg(&low)
                .args(["-o", "json", "--fail-on-vuln"])
                .output()
                .expect("run sbom-tools");
            assert_eq!(
                output.status.code(),
                Some(code),
                "{args:?} {floor}: {}",
                stderr(&output)
            );
        }
    }
}

/// What only narrows the list changes no verdict.
#[test]
fn the_other_filters_of_view_do_not_change_the_gate() {
    let dir = tempfile::tempdir().expect("dir");
    let sbom = document(
        dir.path(),
        "sbom.cdx.json",
        &[("CVE-2024-0004", Some("critical"))],
    );
    for filter in [&["--ecosystem", "npm"][..], &["--vulnerable-only"]] {
        let output = sbom_tools(dir.path())
            .args(["view", "-o", "json", "--fail-on-vuln"])
            .args(filter)
            .arg(&sbom)
            .output()
            .expect("run sbom-tools");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{filter:?}: {}",
            stderr(&output)
        );
    }
}
