//! The ecosystem-rules options of `diff` do what they say.
//!
//! Ecosystem rules decide when two differently spelled names are one
//! package: `k8s.io/klog` and `k8s.io/klog/v2` are one Go module across a
//! major version. `diff` accepted `--no-ecosystem-rules`, `--ecosystem-rules
//! <file>` and the matching config keys and applied none of them: the
//! matcher normalised names by its built-in rules regardless.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sbom_tools() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    cmd.arg("--no-color");
    cmd.env("RUST_LOG", "error");
    cmd.env_remove("SBOM_TOOLS_ECOSYSTEM_RULES");
    cmd
}

fn document(name: &str, version: &str, purl: &str) -> String {
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},
            "components":[{{"type":"library","bom-ref":"c","name":"{name}","version":"{version}","purl":"{purl}"}}]}}"#
    )
}

/// One Go module before and after a major version: the module path gains
/// `/v2`. Only Go's rule (drop the major-version suffix) makes the two names
/// equal; as plain strings they are below the default fuzzy threshold.
fn write_go_major_version_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let old = dir.join("old.cdx.json");
    let new = dir.join("new.cdx.json");
    std::fs::write(
        &old,
        document("k8s.io/klog", "1.0.0", "pkg:golang/k8s.io/klog@v1.0.0"),
    )
    .expect("write old");
    std::fs::write(
        &new,
        document(
            "k8s.io/klog/v2",
            "2.130.1",
            "pkg:golang/k8s.io/klog/v2@v2.130.1",
        ),
    )
    .expect("write new");
    (old, new)
}

fn report(output: &Output) -> Value {
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON report")
}

/// The match methods of the modified components, and the added and removed
/// counts.
fn pairing(report: &Value) -> (Vec<String>, usize, usize) {
    let components = &report["reports"]["components"];
    let methods = components["modified"]
        .as_array()
        .expect("modified")
        .iter()
        .map(|c| c["match_info"]["method"].as_str().unwrap_or("").to_string())
        .collect();
    (
        methods,
        components["added"].as_array().expect("added").len(),
        components["removed"].as_array().expect("removed").len(),
    )
}

fn diff(old: &Path, new: &Path, extra: &[&str]) -> Output {
    sbom_tools()
        .args(extra)
        .arg("diff")
        .arg(old)
        .arg(new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools")
}

#[test]
fn ecosystem_rules_pair_a_go_module_across_a_major_version_by_default() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());

    let (methods, added, removed) = pairing(&report(&diff(&old, &new, &["--no-config"])));
    assert_eq!(methods, ["EcosystemRule"]);
    assert_eq!((added, removed), (0, 0));
}

#[test]
fn no_ecosystem_rules_switches_the_normalisation_off() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());

    let output = sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--no-ecosystem-rules"])
        .output()
        .expect("run sbom-tools");
    let (methods, added, removed) = pairing(&report(&output));
    assert!(
        !methods.iter().any(|m| m == "EcosystemRule"),
        "--no-ecosystem-rules still paired through an ecosystem rule: {methods:?}"
    );
    // Without the rule the two module paths are two packages at the default
    // threshold.
    assert_eq!((added, removed), (1, 1), "methods: {methods:?}");
}

#[test]
fn the_config_file_key_switches_the_normalisation_off() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let config = dir.path().join("config.yaml");
    std::fs::write(&config, "ecosystem_rules:\n  disabled: true\n").expect("write config");

    let (methods, added, removed) = pairing(&report(&diff(
        &old,
        &new,
        &["--config", config.to_str().unwrap()],
    )));
    assert!(
        !methods.iter().any(|m| m == "EcosystemRule"),
        "ecosystem_rules.disabled still paired through an ecosystem rule: {methods:?}"
    );
    assert_eq!((added, removed), (1, 1), "methods: {methods:?}");
}

/// `diff-multi`, `timeline` and `matrix` read the same config key.
#[test]
fn the_config_file_key_reaches_the_multi_sbom_commands() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let config = dir.path().join("config.yaml");
    std::fs::write(&config, "ecosystem_rules:\n  disabled: true\n").expect("write config");

    let run = |extra: &[&str]| {
        let output = sbom_tools()
            .args(extra)
            .arg("diff-multi")
            .arg(&old)
            .arg(&new)
            .args(["-o", "json"])
            .output()
            .expect("run sbom-tools");
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "diff-multi failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).expect("JSON report");
        let components = &report["comparisons"][0]["diff"]["components"];
        (
            components["modified"].as_array().expect("modified").len(),
            components["added"].as_array().expect("added").len(),
            components["removed"].as_array().expect("removed").len(),
        )
    };

    assert_eq!(run(&["--no-config"]), (1, 0, 0), "rules on: one package");
    assert_eq!(
        run(&["--config", config.to_str().unwrap()]),
        (0, 1, 1),
        "rules off: two packages"
    );
}

/// A rules file that switches off Go's major-version rule and nothing else.
const GO_SUFFIX_OFF: &str =
    "ecosystems:\n  golang:\n    normalization:\n      strip_version_suffix: false\n";

fn counts(report: &Value) -> (usize, usize, usize) {
    let (methods, added, removed) = pairing(report);
    (methods.len(), added, removed)
}

/// (modified, added, removed)
const ONE_PACKAGE: (usize, usize, usize) = (1, 0, 0);
const TWO_PACKAGES: (usize, usize, usize) = (0, 1, 1);

#[test]
fn an_ecosystem_rules_file_changes_the_normalisation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, GO_SUFFIX_OFF).expect("write rules");

    let output = sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--ecosystem-rules"])
        .arg(&rules)
        .output()
        .expect("run sbom-tools");
    assert_eq!(counts(&report(&output)), TWO_PACKAGES);
}

#[test]
fn the_environment_variable_names_the_rules_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, GO_SUFFIX_OFF).expect("write rules");

    let output = sbom_tools()
        .env("SBOM_TOOLS_ECOSYSTEM_RULES", &rules)
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert_eq!(counts(&report(&output)), TWO_PACKAGES);
}

/// `ecosystem_rules.config_file` in the config file, for `diff` and for the
/// multi-SBOM commands.
#[test]
fn the_config_file_names_the_rules_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(&rules, GO_SUFFIX_OFF).expect("write rules");
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &config,
        format!("ecosystem_rules:\n  config_file: {}\n", rules.display()),
    )
    .expect("write config");
    let config = config.to_str().unwrap();

    assert_eq!(
        counts(&report(&diff(&old, &new, &["--config", config]))),
        TWO_PACKAGES
    );

    let output = sbom_tools()
        .args(["--config", config, "diff-multi"])
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    let multi = report(&output);
    let components = &multi["comparisons"][0]["diff"]["components"];
    let len = |key: &str| components[key].as_array().expect("array").len();
    assert_eq!(
        (len("modified"), len("added"), len("removed")),
        TWO_PACKAGES
    );
}

/// The README used to promise that `.sbom-tools/ecosystem-rules.yaml` in the
/// working directory is picked up. It never was, and a file that changes
/// matching should not apply because of where a command happens to run.
#[test]
fn a_rules_file_in_the_working_directory_is_not_picked_up() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    std::fs::create_dir(dir.path().join(".sbom-tools")).expect("create dir");
    std::fs::write(
        dir.path().join(".sbom-tools/ecosystem-rules.yaml"),
        GO_SUFFIX_OFF,
    )
    .expect("write rules");

    let output = sbom_tools()
        .current_dir(dir.path())
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    assert_eq!(counts(&report(&output)), ONE_PACKAGE);
}

/// The file sets name normalisation and nothing else. Sections the old
/// format documented (aliases, package groups, typosquat lists) were never
/// applied; a file that still has them is refused with the way out, instead
/// of being accepted and ignored.
#[test]
fn a_rules_file_with_an_unsupported_section_is_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(
        &rules,
        "ecosystems:\n  pypi:\n    aliases:\n      pillow: [PIL]\n    security:\n      known_malicious: [evil]\ncustom_rules:\n  ignored_packages: [x]\n",
    )
    .expect("write rules");

    let output = sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--ecosystem-rules"])
        .arg(&rules)
        .output()
        .expect("run sbom-tools");
    let message = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{message}");
    for expected in [
        "ecosystems.pypi.aliases",
        "ecosystems.pypi.security",
        "custom_rules",
        "--matching-rules",
    ] {
        assert!(message.contains(expected), "missing {expected}: {message}");
    }
    assert!(output.stdout.is_empty(), "no report is written");
}

/// A misspelled key is an error, not a setting that silently does nothing.
#[test]
fn a_rules_file_with_an_unknown_key_is_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let (old, new) = write_go_major_version_pair(dir.path());
    let rules = dir.path().join("rules.yaml");
    std::fs::write(
        &rules,
        "ecosystems:\n  golang:\n    normalization:\n      strip_version_sufix: false\n",
    )
    .expect("write rules");

    let output = sbom_tools()
        .arg("--no-config")
        .arg("diff")
        .arg(&old)
        .arg(&new)
        .args(["-o", "json", "--ecosystem-rules"])
        .arg(&rules)
        .output()
        .expect("run sbom-tools");
    let message = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{message}");
    assert!(message.contains("strip_version_sufix"), "{message}");
}
