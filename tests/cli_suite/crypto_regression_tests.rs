//! `diff` of two CBOMs lists the cryptographic downgrades between them:
//! what the new SBOM's cryptography does worse than the old one's
//! (`crypto_regressions` in JSON, a block in the text reports).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sbom_tools() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    cmd.arg("--no-color");
    cmd.env("RUST_LOG", "warn");
    cmd.env("RUST_LOG_STYLE", "never");
    cmd
}

/// A CBOM with one algorithm asset per name.
fn cbom(algorithms: &[&str]) -> String {
    let assets: Vec<String> = algorithms
        .iter()
        .enumerate()
        .map(|(i, name)| {
            format!(
                r#"{{"type":"cryptographic-asset","bom-ref":"a{i}","name":"{name}",
                    "cryptoProperties":{{"assetType":"algorithm",
                    "algorithmProperties":{{"primitive":"other"}}}}}}"#
            )
        })
        .collect();
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
            "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},"components":[{}]}}"#,
        assets.join(",")
    )
}

fn write_pair(dir: &Path, old: &[&str], new: &[&str]) -> (PathBuf, PathBuf) {
    let old_path = dir.join("old.cdx.json");
    let new_path = dir.join("new.cdx.json");
    std::fs::write(&old_path, cbom(old)).expect("write old");
    std::fs::write(&new_path, cbom(new)).expect("write new");
    (old_path, new_path)
}

fn diff(old: &Path, new: &Path, flags: &[&str]) -> Output {
    sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(old)
        .arg(new)
        .args(flags)
        .output()
        .expect("run sbom-tools")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The hybrid is gone and its classical half stays; AES went from 256 to
/// 128 bits; MD5 is new.
const OLD: &[&str] = &["X25519MLKEM768", "X25519", "AES-256-GCM"];
const NEW: &[&str] = &["X25519", "AES-128-GCM", "MD5"];

#[test]
fn json_lists_the_downgrades() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), OLD, NEW);
    let output = diff(&old, &new, &["-o", "json"]);
    // The list is a report: without a gate it changes no exit code.
    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let regressions = json["crypto_regressions"]
        .as_array()
        .expect("crypto_regressions");
    let brief: Vec<String> = regressions
        .iter()
        .map(|r| {
            format!(
                "{}|{}|{}",
                r["kind"].as_str().expect("kind"),
                r["algorithm"].as_str().expect("algorithm"),
                r["previous"].as_str().unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(
        brief,
        [
            "post_quantum_removed|X25519|X25519 + ML-KEM-768",
            "weakened|AES-128|AES-256",
            "introduced|MD5|-",
        ]
    );
    let weakened = &regressions[1];
    assert_eq!(
        weakened["detail"],
        "AES-128 is weaker than AES-256, the weakest AES the old SBOM had"
    );
    assert_eq!(weakened["components"], serde_json::json!(["AES-128-GCM"]));
    // An introduced algorithm has nothing before it: the key is absent.
    assert!(regressions[2].get("previous").is_none());
}

#[test]
fn the_text_reports_list_the_downgrades() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), OLD, NEW);
    let sentence = "AES-128 is weaker than AES-256, the weakest AES the old SBOM had";

    let summary = stdout(&diff(&old, &new, &["-o", "summary"]));
    assert!(summary.contains("Cryptographic downgrades:"), "{summary}");
    assert!(summary.contains(sentence), "{summary}");

    let table = stdout(&diff(&old, &new, &["-o", "table"]));
    assert!(table.contains("↓ Crypto"), "{table}");
    assert!(table.contains("post_quantum_removed"), "{table}");
    assert!(table.contains(sentence), "{table}");

    let markdown = stdout(&diff(&old, &new, &["-o", "markdown"]));
    assert!(
        markdown.contains("## Cryptographic Downgrades"),
        "{markdown}"
    );
    assert!(
        markdown.contains("- [Cryptographic Downgrades](#cryptographic-downgrades)"),
        "{markdown}"
    );
    assert!(markdown.contains(sentence), "{markdown}");
}

/// A diff with no downgrade says nothing of them: an upgrade, and two
/// SBOMs with no crypto asset.
#[test]
fn a_diff_with_no_downgrade_has_no_list() {
    let dir = tempfile::tempdir().expect("temp dir");
    for (old, new) in [(NEW, OLD), (&[][..], &[][..])] {
        let (old, new) = write_pair(dir.path(), old, new);
        let output = diff(&old, &new, &["-o", "json"]);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
        assert!(json.get("crypto_regressions").is_none(), "{json:#}");
        for format in ["summary", "table", "markdown"] {
            let text = stdout(&diff(&old, &new, &["-o", format]));
            assert!(
                !text.to_lowercase().contains("downgrade"),
                "{format}: {text}"
            );
            assert!(!text.contains("↓ Crypto"), "{format}: {text}");
        }
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `--fail-on-crypto-regression` exits 8 on a downgrade and names each one
/// on stderr; the report is written all the same.
#[test]
fn the_gate_exits_8_on_a_downgrade() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), OLD, NEW);
    let output = diff(&old, &new, &["-o", "json", "--fail-on-crypto-regression"]);
    assert_eq!(output.status.code(), Some(8), "{}", stderr(&output));
    let said = stderr(&output);
    for line in [
        "Crypto regression: post_quantum_removed: no post-quantum key establishment is left",
        "Crypto regression: weakened: AES-128 is weaker than AES-256",
        "Crypto regression: introduced: MD5 is broken or disallowed",
    ] {
        assert!(said.contains(line), "{said}");
    }
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(json["crypto_regressions"].as_array().map(Vec::len), Some(3));
}

/// The gate passes where there is no downgrade: an upgrade, an unchanged
/// CBOM, and SBOMs with no crypto asset.
#[test]
fn the_gate_passes_without_a_downgrade() {
    let dir = tempfile::tempdir().expect("temp dir");
    for (old, new) in [(NEW, OLD), (OLD, OLD), (&[][..], &[][..]), (&[][..], NEW)] {
        let (old, new) = write_pair(dir.path(), old, new);
        let output = diff(&old, &new, &["-o", "json", "--fail-on-crypto-regression"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(!stderr(&output).contains("Crypto regression"));
    }
}

/// The config file sets the gate as the flag does.
#[test]
fn the_config_file_sets_the_gate() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), OLD, NEW);
    let config = dir.path().join("sbom-tools.yaml");
    std::fs::write(&config, "filtering:\n  fail_on_crypto_regression: true\n").expect("config");
    let output = sbom_tools()
        .arg("--config")
        .arg(&config)
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert_eq!(output.status.code(), Some(8), "{}", stderr(&output));
}
