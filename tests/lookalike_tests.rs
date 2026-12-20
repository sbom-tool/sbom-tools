//! `diff --warn-lookalikes` points at an added package whose name is one edit
//! away from a package the old SBOM already had.
//!
//! That is the shape of a typosquat (`crossenv` beside `cross-env`), and of a
//! slip in a manifest. It is also the shape of some unrelated packages
//! (`react` and `preact`), so the result is a warning on stderr for a person
//! to check: it is opt-in and never changes the report or the exit code.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sbom_tools() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    cmd.arg("--no-color");
    cmd.env("RUST_LOG", "warn");
    cmd.env("RUST_LOG_STYLE", "never");
    cmd.env_remove("SBOM_TOOLS_ECOSYSTEM_RULES");
    cmd
}

/// A CycloneDX document with the given `(name, version, purl)` components.
fn document(components: &[(&str, &str, &str)]) -> String {
    let components: Vec<String> = components
        .iter()
        .enumerate()
        .map(|(i, (name, version, purl))| {
            format!(
                r#"{{"type":"library","bom-ref":"c{i}","name":"{name}","version":"{version}","purl":"{purl}"}}"#
            )
        })
        .collect();
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},"components":[{}]}}"#,
        components.join(",")
    )
}

fn write_pair(
    dir: &Path,
    old: &[(&str, &str, &str)],
    new: &[(&str, &str, &str)],
) -> (PathBuf, PathBuf) {
    let old_path = dir.join("old.cdx.json");
    let new_path = dir.join("new.cdx.json");
    std::fs::write(&old_path, document(old)).expect("write old");
    std::fs::write(&new_path, document(new)).expect("write new");
    (old_path, new_path)
}

fn diff(old: &Path, new: &Path, flags: &[&str]) -> Output {
    sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(old)
        .arg(new)
        .args(["-o", "json"])
        .args(flags)
        .output()
        .expect("run sbom-tools")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const CROSS_ENV: (&str, &str, &str) = ("cross-env", "7.0.3", "pkg:npm/cross-env@7.0.3");
const CROSSENV: (&str, &str, &str) = ("crossenv", "7.0.3", "pkg:npm/crossenv@7.0.3");
const EXPRESS: (&str, &str, &str) = ("express", "4.18.2", "pkg:npm/express@4.18.2");

#[test]
fn an_added_package_one_edit_from_a_retained_one_is_reported() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(
        dir.path(),
        &[CROSS_ENV, EXPRESS],
        &[CROSS_ENV, EXPRESS, CROSSENV],
    );

    let output = diff(&old, &new, &["--warn-lookalikes"]);
    let message = stderr(&output);
    assert!(
        message.contains("crossenv") && message.contains("cross-env"),
        "no look-alike warning: {message}"
    );
    assert!(message.contains("still present"), "{message}");
    assert!(
        !message.contains("express"),
        "an unrelated package is named: {message}"
    );
}

/// The warning is a hint for a person. It changes neither the report nor
/// the exit code, and nothing is printed unless the flag is given.
#[test]
fn the_warning_is_opt_in_and_changes_nothing_else() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), &[CROSS_ENV], &[CROSS_ENV, CROSSENV]);

    let plain = diff(&old, &new, &[]);
    let warned = diff(&old, &new, &["--warn-lookalikes"]);

    assert!(
        !stderr(&plain).contains("crossenv"),
        "warned without the flag: {}",
        stderr(&plain)
    );
    assert_eq!(plain.status.code(), warned.status.code());
    // The report is the same apart from the time it was written.
    let report = |output: &Output| {
        let mut report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON report");
        report["metadata"]
            .as_object_mut()
            .expect("metadata")
            .remove("generated_at")
            .expect("generated_at");
        report
    };
    assert_eq!(report(&plain), report(&warned), "the report changed");

    // With a gate that does trip, the exit code is the gate's.
    let gated = diff(&old, &new, &["--warn-lookalikes", "--fail-on-change"]);
    assert_eq!(gated.status.code(), Some(1));
}

#[test]
fn an_added_package_one_edit_from_a_removed_one_is_reported() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(
        dir.path(),
        &[("requests", "2.31.0", "pkg:pypi/requests@2.31.0")],
        &[("request", "0.0.1", "pkg:pypi/request@0.0.1")],
    );

    let message = stderr(&diff(&old, &new, &["--warn-lookalikes"]));
    assert!(
        message.contains("request") && message.contains("requests") && message.contains("removed"),
        "{message}"
    );
}

/// The matcher pairs a one-edit look-alike with the original when it copies
/// the original's version, and reports a rename. The swap is exactly what
/// the warning is for.
#[test]
fn a_rename_to_a_name_one_edit_away_is_reported() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(
        dir.path(),
        &[("lodash", "4.17.21", "pkg:npm/lodash@4.17.21")],
        &[("lodahs", "4.17.21", "pkg:npm/lodahs@4.17.21")],
    );

    let message = stderr(&diff(&old, &new, &["--warn-lookalikes"]));
    assert!(
        message.contains("lodahs") && message.contains("lodash"),
        "{message}"
    );
}

/// Two spellings that their ecosystem treats as one name are one package,
/// not a look-alike.
#[test]
fn spellings_of_one_package_are_not_look_alikes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(
        dir.path(),
        &[("python_dateutil", "2.8.0", "pkg:pypi/python_dateutil@2.8.0")],
        &[("python-dateutil", "2.9.0", "pkg:pypi/python-dateutil@2.9.0")],
    );

    let message = stderr(&diff(&old, &new, &["--warn-lookalikes"]));
    assert!(!message.contains("dateutil"), "{message}");
}

/// Distribution packages are named in series (`libfoo1`, `libfoo2`), and
/// very short names are one edit from each other by chance.
#[test]
fn distribution_packages_and_short_names_are_not_checked() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(
        dir.path(),
        &[
            ("libfoo1", "1.0", "pkg:deb/debian/libfoo1@1.0"),
            ("ms", "2.1.3", "pkg:npm/ms@2.1.3"),
        ],
        &[
            ("libfoo1", "1.0", "pkg:deb/debian/libfoo1@1.0"),
            ("libfoo2", "2.0", "pkg:deb/debian/libfoo2@2.0"),
            ("ms", "2.1.3", "pkg:npm/ms@2.1.3"),
            ("mz", "2.7.0", "pkg:npm/mz@2.7.0"),
        ],
    );

    let message = stderr(&diff(&old, &new, &["--warn-lookalikes"]));
    assert!(
        !message.contains("libfoo") && !message.contains("mz"),
        "{message}"
    );
}

/// `--detect-typosquats` was accepted and did nothing. It is kept for one
/// release as another name for `--warn-lookalikes`, and says so.
#[test]
fn detect_typosquats_is_a_deprecated_name_for_the_warning() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), &[CROSS_ENV], &[CROSS_ENV, CROSSENV]);

    let output = diff(&old, &new, &["--detect-typosquats"]);
    let message = stderr(&output);
    assert!(
        message.contains("--detect-typosquats")
            && message.contains("deprecated")
            && message.contains("--warn-lookalikes"),
        "no deprecation notice: {message}"
    );
    assert!(message.contains("crossenv"), "{message}");
}

/// `ecosystem_rules.detect_typosquats` is in every config file that `config
/// init` wrote. The key never had an effect; a file that has it still loads,
/// with a notice that the key is going away.
#[test]
fn the_detect_typosquats_config_key_still_loads_with_a_notice() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_pair(dir.path(), &[CROSS_ENV], &[CROSS_ENV, CROSSENV]);
    let config = dir.path().join("config.yaml");
    std::fs::write(&config, "ecosystem_rules:\n  detect_typosquats: false\n")
        .expect("write config");

    let output = sbom_tools()
        .arg("--config")
        .arg(&config)
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    let message = stderr(&output);
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "the config file was refused: {message}"
    );
    assert!(
        message.contains("detect_typosquats") && message.contains("deprecated"),
        "no deprecation notice: {message}"
    );
    assert!(
        !message.contains("crossenv"),
        "the deprecated key switched the warning on: {message}"
    );
}
