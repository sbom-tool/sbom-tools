//! Config keys that no command reads say so.
//!
//! The `tui:` block, `enrichment.provider` and `enrichment.max_concurrent`
//! were accepted, validated and never read: a file that set one changed
//! nothing and was told nothing. They are kept for one release, so that the
//! files that have them (every file `config init` wrote has a `tui:` block)
//! keep loading, with a notice; `config init` no longer writes them.

use std::path::Path;
use std::process::{Command, Output};

fn sbom_tools(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env_remove("SBOM_TOOLS_OFFLINE")
        .env("RUST_LOG_STYLE", "never")
        .arg("--no-color");
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run a command that reads the config file and needs nothing else.
fn view_with_config(config_text: &str) -> Output {
    let home = tempfile::tempdir().expect("home");
    let config = home.path().join("config.yaml");
    std::fs::write(&config, config_text).expect("write config");
    sbom_tools(home.path())
        .arg("--config")
        .arg(&config)
        .args(["view", "tests/fixtures/demo-old.cdx.json", "-o", "json"])
        .output()
        .expect("run sbom-tools")
}

/// The notice for `key`, if the run printed one.
fn notice<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    message
        .lines()
        .find(|line| line.contains(key) && line.contains("deprecated"))
}

#[test]
fn a_tui_block_still_loads_with_a_notice() {
    for block in [
        "tui:\n  theme: light\n",
        "tui:\n  mouse_enabled: false\n",
        "tui:\n  theme: dark\n  show_line_numbers: true\n  mouse_enabled: true\n  initial_threshold: 0.8\n",
    ] {
        let output = view_with_config(block);
        let message = stderr(&output);
        assert!(
            output.status.success(),
            "the config file was refused: {message}"
        );
        let line = notice(&message, "tui")
            .unwrap_or_else(|| panic!("{block:?}: no deprecation notice: {message}"));
        assert!(line.contains("no effect"), "{line}");
    }
}

/// A value the block's old validation refused is no reason to stop now:
/// nothing reads it.
#[test]
fn a_tui_value_out_of_range_is_not_an_error() {
    let output = view_with_config("tui:\n  initial_threshold: 7\n");
    let message = stderr(&output);
    assert!(output.status.success(), "{message}");
    assert!(notice(&message, "tui").is_some(), "{message}");
}

#[test]
fn an_enrichment_provider_still_loads_with_a_notice() {
    let output = view_with_config("enrichment:\n  provider: nvd\n");
    let message = stderr(&output);
    assert!(
        output.status.success(),
        "the config file was refused: {message}"
    );
    let line = notice(&message, "enrichment.provider")
        .unwrap_or_else(|| panic!("no deprecation notice: {message}"));
    assert!(line.contains("no effect"), "{line}");
}

#[test]
fn an_enrichment_max_concurrent_still_loads_with_a_notice() {
    for value in ["10", "0"] {
        let output = view_with_config(&format!("enrichment:\n  max_concurrent: {value}\n"));
        let message = stderr(&output);
        assert!(
            output.status.success(),
            "the config file was refused: {message}"
        );
        let line = notice(&message, "enrichment.max_concurrent")
            .unwrap_or_else(|| panic!("no deprecation notice: {message}"));
        assert!(line.contains("no effect"), "{line}");
    }
}

/// A file without the keys gets no notice.
#[test]
fn a_file_without_the_keys_gets_no_notice() {
    let output = view_with_config("enrichment:\n  cache_ttl_hours: 12\n");
    let message = stderr(&output);
    assert!(output.status.success(), "{message}");
    assert!(!message.contains("deprecated"), "{message}");
}

/// What `config init` writes today has none of them, with its examples
/// switched on or off.
#[test]
fn a_file_from_config_init_gets_no_notice() {
    let home = tempfile::tempdir().expect("home");
    let project = tempfile::tempdir().expect("project");
    let init = sbom_tools(home.path())
        .current_dir(project.path())
        .args(["config", "init"])
        .output()
        .expect("run config init");
    assert!(init.status.success(), "{}", stderr(&init));
    let written = project.path().join(".sbom-tools.yaml");
    let text = std::fs::read_to_string(&written).expect("the file config init wrote");

    for key in [
        "tui:",
        "provider:",
        "max_concurrent:",
        "cache_ttl:",
        "detect_typosquats:",
    ] {
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start_matches(['#', ' ']).starts_with(key)),
            "config init writes {key}\n{text}"
        );
    }

    let fixture = std::fs::canonicalize("tests/fixtures/demo-old.cdx.json").expect("fixture");
    let output = sbom_tools(home.path())
        .arg("--config")
        .arg(&written)
        .arg("view")
        .arg(&fixture)
        .args(["-o", "json"])
        .output()
        .expect("run sbom-tools");
    let message = stderr(&output);
    assert!(output.status.success(), "{message}");
    assert!(!message.contains("deprecated"), "{message}");
}
