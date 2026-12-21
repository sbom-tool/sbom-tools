//! `diff -o json` has one layout, whatever the input.
//!
//! It used to have two. An SBOM read from standard input, an input of 10 MB
//! or more, or `--streaming` switched the report to a second, flat layout
//! with other keys and no CRA block, so a script that read
//! `.summary.components.added` got `null` once the SBOM grew past 10 MB.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const OLD: &str = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.0.0",
     "purl": "pkg:cargo/alpha@1.0.0"}
  ]
}"#;

const NEW: &str = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.1.0",
     "purl": "pkg:cargo/alpha@1.1.0"},
    {"type": "library", "bom-ref": "b", "name": "beta", "version": "2.0.0",
     "purl": "pkg:cargo/beta@2.0.0"}
  ]
}"#;

fn sbom_tools() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    command.args(["--no-color", "--no-config"]);
    command.env("RUST_LOG", "error");
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn report(output: &Output) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("the report is JSON")
}

/// The report without the two things that differ between runs by design:
/// when it was made, and where each SBOM was read from.
fn comparable(mut report: serde_json::Value) -> serde_json::Value {
    let metadata = report["metadata"].as_object_mut().expect("metadata");
    metadata.remove("generated_at");
    for side in ["old_sbom", "new_sbom"] {
        metadata[side]
            .as_object_mut()
            .expect("an SBOM entry")
            .remove("file_path");
    }
    report
}

/// The report's top-level keys, sorted.
fn top_level_keys(report: &serde_json::Value) -> Vec<&str> {
    let mut keys: Vec<&str> = report
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

/// The keys of the one layout, sorted.
const LAYOUT: [&str; 4] = ["cra_compliance", "metadata", "reports", "summary"];

fn diff_files(old: &Path, new: &Path) -> serde_json::Value {
    report(
        &sbom_tools()
            .arg("diff")
            .arg(old)
            .arg(new)
            .args(["-o", "json"])
            .output()
            .expect("diff runs"),
    )
}

#[test]
fn an_sbom_on_standard_input_gets_the_same_report() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");

    let from_files = diff_files(&old, &new);

    let mut child = sbom_tools()
        .arg("diff")
        .arg(&old)
        .args(["-", "-o", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("diff starts");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(NEW.as_bytes())
        .expect("write the SBOM");
    let from_stdin = report(&child.wait_with_output().expect("diff runs"));

    assert_eq!(top_level_keys(&from_stdin), LAYOUT);
    assert_eq!(from_stdin["summary"]["components"]["added"], 1);
    assert_eq!(comparable(from_stdin), comparable(from_files));
}

#[test]
fn an_sbom_over_ten_megabytes_gets_the_same_report() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    let big = dir.path().join("big.cdx.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");
    // The same document, 11 MB long: JSON allows white space after it.
    let mut padded = String::from(NEW);
    padded.push_str(&" ".repeat(11 * 1024 * 1024));
    std::fs::write(&big, padded).expect("write the large SBOM");

    let small = diff_files(&old, &new);
    let large = diff_files(&old, &big);

    assert_eq!(top_level_keys(&large), LAYOUT);
    assert_eq!(large["summary"]["components"]["added"], 1);
    assert_eq!(comparable(large), comparable(small));
}

#[test]
fn the_report_written_to_a_file_is_the_one_written_to_standard_output() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    let out = dir.path().join("report.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");

    let on_stdout = diff_files(&old, &new);
    let run = sbom_tools()
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--output-file"])
        .arg(&out)
        .output()
        .expect("diff runs");
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert!(run.stdout.is_empty(), "the report goes to the file");
    let in_file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out).expect("the report file"))
            .expect("the file is JSON");

    assert_eq!(comparable(in_file), comparable(on_stdout));
}

/// The flags that chose the second layout are gone, and say where to go: a
/// script that asked for the flat layout must not get another one silently.
#[test]
fn the_streaming_flags_name_their_replacement() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");

    for flags in [&["--streaming"][..], &["--streaming-threshold", "5"][..]] {
        let run = sbom_tools()
            .arg("diff")
            .arg(&old)
            .arg(&new)
            .args(["-o", "json"])
            .args(flags)
            .output()
            .expect("diff runs");
        let stderr = stderr(&run);
        assert_eq!(run.status.code(), Some(3), "{flags:?}: {stderr}");
        assert!(run.stdout.is_empty(), "{flags:?} wrote a report");
        assert!(stderr.contains(flags[0]), "{flags:?}: {stderr}");
        assert!(stderr.contains("-o ndjson"), "{flags:?}: {stderr}");
    }
}

/// No command read `output.streaming` in a config file: the layout came
/// from the inputs and the flags. A file that has the block still loads,
/// and is told that the block does nothing.
#[test]
fn the_streaming_config_block_has_no_effect_and_says_so() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = dir.path().join("old.cdx.json");
    let new = dir.path().join("new.cdx.json");
    std::fs::write(&old, OLD).expect("write old");
    std::fs::write(&new, NEW).expect("write new");
    let run = |config: &str| -> Output {
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, config).expect("write config");
        Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
            .args(["--no-color", "--config"])
            .arg(&path)
            .env("RUST_LOG", "warn")
            .arg("diff")
            .arg(&old)
            .arg(&new)
            .args(["-o", "json"])
            .output()
            .expect("diff runs")
    };

    for block in [
        "output:\n  streaming:\n    force: true\n",
        "output:\n  streaming:\n    threshold_bytes: 1\n    stream_stdin: true\n",
        "output:\n  streaming:\n    disabled: true\n",
    ] {
        let run = run(block);
        let message = stderr(&run);
        assert_eq!(run.status.code(), Some(0), "{block}: {message}");
        assert!(message.contains("output.streaming"), "{block}: {message}");
        assert!(message.contains("no effect"), "{block}: {message}");
        assert_eq!(top_level_keys(&report(&run)), LAYOUT, "{block}");
    }

    // A file without the block is not told anything.
    let quiet = run("output:\n  no_color: true\n");
    assert_eq!(quiet.status.code(), Some(0), "{}", stderr(&quiet));
    assert!(!stderr(&quiet).contains("streaming"), "{}", stderr(&quiet));
}
