//! The days a remediation deadline allows are a config key.
//!
//! Every report dates a vulnerability's deadline the same way: a KEV due
//! date first, otherwise a number of days after publication by severity
//! (critical 1, high 7, medium 30, low 90). The days were fixed in the code
//! and written down nowhere. `output.sla_days` sets them, for every report
//! at once.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

fn sbom_tools(home: &Path) -> Command {
    let mut run = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    run.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env("RUST_LOG", "error")
        .arg("--no-color");
    run
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A CycloneDX document of one component. With `published_days_ago`, the
/// component has one vulnerability rated high and published that long ago.
fn document(dir: &Path, name: &str, published_days_ago: Option<i64>) -> PathBuf {
    let vulnerabilities: Vec<Value> = published_days_ago
        .map(|days| {
            // Whole days back, so the two UTC dates are exactly `days` apart.
            let published = Timestamp::now() - SignedDuration::from_hours(days * 24);
            serde_json::json!({
                "id": "CVE-2026-0001",
                "source": { "name": "NVD" },
                "ratings": [{ "severity": "high" }],
                "published": published.to_string(),
                "affects": [{ "ref": "pkg:npm/alpha@1.0.0" }],
            })
        })
        .into_iter()
        .collect();
    let document = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "pkg:npm/alpha@1.0.0",
            "name": "alpha",
            "version": "1.0.0",
            "purl": "pkg:npm/alpha@1.0.0",
        }],
        "vulnerabilities": vulnerabilities,
    });
    let path = dir.join(name);
    std::fs::write(&path, document.to_string()).expect("write the document");
    path
}

/// The pair of a diff that introduces the vulnerability, published ten days
/// ago: three days late at seven days for `high`.
struct Case {
    dir: tempfile::TempDir,
    old: PathBuf,
    new: PathBuf,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let old = document(dir.path(), "old.cdx.json", None);
        let new = document(dir.path(), "new.cdx.json", Some(10));
        Self { dir, old, new }
    }

    /// `sbom-tools` with a config file of `config`, or with no config file.
    fn run(&self, config: Option<&str>) -> Command {
        let mut run = sbom_tools(self.dir.path());
        match config {
            Some(text) => {
                let path = self.dir.path().join("sbom-tools.yaml");
                std::fs::write(&path, text).expect("write the config file");
                run.arg("--config").arg(path);
            }
            None => {
                run.arg("--no-config");
            }
        }
        run
    }

    fn diff(&self, config: Option<&str>, format: &str) -> String {
        let output = self
            .run(config)
            .args(["diff", "-o", format])
            .args([&self.old, &self.new])
            .output()
            .expect("run sbom-tools");
        assert!(output.status.success(), "{format}: {}", stderr(&output));
        stdout(&output)
    }

    fn view(&self, config: Option<&str>) -> String {
        let output = self
            .run(config)
            .args(["view", "-o", "html"])
            .arg(&self.new)
            .output()
            .expect("run sbom-tools");
        assert!(output.status.success(), "{}", stderr(&output));
        stdout(&output)
    }
}

fn sla_category(report: &str) -> String {
    let report: Value = serde_json::from_str(report).expect("JSON");
    report["reports"]["vulnerabilities"]["introduced"][0]["sla_category"]
        .as_str()
        .expect("an SLA category")
        .to_string()
}

const THIRTY_DAYS_FOR_HIGH: &str = "output:\n  sla_days:\n    high: 30\n";

#[test]
fn without_the_key_a_high_vulnerability_has_seven_days() {
    let case = Case::new();

    assert_eq!(sla_category(&case.diff(None, "json")), "overdue");
    for format in ["markdown", "html", "csv", "sarif"] {
        let report = case.diff(None, format);
        assert!(report.contains("3d late"), "{format}: {report}");
    }
    assert!(case.view(None).contains("3d late"));
}

#[test]
fn the_key_sets_the_days_in_every_report() {
    let case = Case::new();
    let config = Some(THIRTY_DAYS_FOR_HIGH);

    assert_eq!(sla_category(&case.diff(config, "json")), "on_track");
    for format in ["markdown", "html", "csv", "sarif"] {
        let report = case.diff(config, format);
        assert!(report.contains("20d left"), "{format}: {report}");
        assert!(!report.contains("3d late"), "{format}: {report}");
    }
    let view = case.view(config);
    assert!(view.contains("20d left"), "{view}");
    assert!(!view.contains("3d late"), "{view}");
}

/// A severity the block leaves out keeps its default.
#[test]
fn a_severity_the_block_leaves_out_keeps_its_days() {
    let case = Case::new();
    let config = Some("output:\n  sla_days:\n    critical: 3\n    low: 365\n");

    assert_eq!(sla_category(&case.diff(config, "json")), "overdue");
}

#[test]
fn a_value_that_is_not_a_number_of_days_is_refused() {
    let case = Case::new();
    for block in [
        "output:\n  sla_days:\n    high: -1\n",
        "output:\n  sla_days:\n    high: soon\n",
        "output:\n  sla_days:\n    urgent: 2\n",
    ] {
        let output = case
            .run(Some(block))
            .args(["diff", "-o", "json"])
            .args([&case.old, &case.new])
            .output()
            .expect("run sbom-tools");
        assert_eq!(output.status.code(), Some(3), "{block:?}");
        assert!(stderr(&output).contains("sla_days"), "{}", stderr(&output));
    }
}

/// `config show` prints the days in force, the defaults included.
#[test]
fn config_show_prints_the_days_in_force() {
    let case = Case::new();
    let output = case
        .run(Some(THIRTY_DAYS_FOR_HIGH))
        .args(["config", "show"])
        .output()
        .expect("run sbom-tools");
    assert!(output.status.success(), "{}", stderr(&output));
    let shown = stdout(&output);
    let at = shown.find("sla_days:").expect("the block");
    let block: Vec<&str> = shown[at..].lines().skip(1).take(4).map(str::trim).collect();
    assert_eq!(block, ["critical: 1", "high: 30", "medium: 30", "low: 90"]);
}
