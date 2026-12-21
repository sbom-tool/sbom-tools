//! `diff`, `diff-multi`, `timeline` and `matrix` take one set of options.
//!
//! Each of the four declared the options they share, and each carried a
//! copy of the code that reads them. The copies had drifted in two ways.
//!
//! The graph options were taken from one place only: from the flags when
//! `--graph-diff` was among them, otherwise from the config file. A flag
//! could not adjust a graph diff the file had switched on, and switching one
//! on from the command line forgot the limits the file had set.
//!
//! And a spelling one command accepts was a usage error in the other three.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A pair with five graph changes, two of which lie below the first level.
const OLD: &str = "tests/fixtures/showcase/graph-baseline.cdx.json";
const NEW: &str = "tests/fixtures/showcase/graph-reorg.cdx.json";
const EVERY_CHANGE: usize = 5;
const FIRST_LEVEL_ONLY: usize = 3;

const COMMANDS: [&str; 4] = ["diff", "diff-multi", "timeline", "matrix"];

/// A config file that switches graph diffing on, with `more` in its block.
fn config_file(dir: &Path, more: &str) -> PathBuf {
    let path = dir.join("sbom-tools.yaml");
    std::fs::write(
        &path,
        format!(
            "graph_diff:\n  enabled: true\n  detect_reparenting: true\n  \
             detect_depth_changes: true\n{more}"
        ),
    )
    .expect("config file");
    path
}

/// The number of graph changes `command` reports for the pair, run with
/// `config` (or without a config file) and the `flags`.
fn graph_changes(command: &str, config: Option<&Path>, flags: &[&str]) -> usize {
    let home = tempfile::tempdir().expect("home");
    let mut run = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    run.env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env("LOCALAPPDATA", home.path().join("cache"))
        .env("RUST_LOG", "error");
    match config {
        Some(path) => run.arg("--config").arg(path),
        None => run.arg("--no-config"),
    };
    // `diff -o json` does not list graph changes; its summary counts them.
    let format = if command == "diff" { "summary" } else { "json" };
    let output = run
        .args([command, OLD, NEW, "-o", format])
        .args(flags)
        .output()
        .expect("run sbom-tools");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{command} {flags:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    if command == "diff" {
        // "Graph Changes:" and, on the next line, a count for each kind.
        let Some(at) = stdout.find("Graph Changes:") else {
            return 0;
        };
        return stdout[at..]
            .lines()
            .nth(1)
            .expect("the counts follow the heading")
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|number| number.parse::<usize>().ok())
            .sum();
    }
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("JSON report");
    let diff = match command {
        "diff-multi" => &report["comparisons"][0]["diff"],
        "timeline" => &report["incremental_diffs"][0],
        "matrix" => &report["diffs"][0],
        other => panic!("no graph changes known for {other}"),
    };
    diff["graph_changes"].as_array().map_or(0, Vec::len)
}

/// The flags alone, without a config file: the harness counts what it should.
#[test]
fn the_flags_alone_switch_graph_diffing_on_and_limit_it() {
    for command in COMMANDS {
        assert_eq!(graph_changes(command, None, &[]), 0, "{command}");
        assert_eq!(
            graph_changes(command, None, &["--graph-diff"]),
            EVERY_CHANGE,
            "{command}"
        );
        assert_eq!(
            graph_changes(command, None, &["--graph-diff", "--graph-max-depth", "1"]),
            FIRST_LEVEL_ONLY,
            "{command}"
        );
    }
}

/// `--graph-diff` on the command line replaced the file's whole block with
/// the flags' defaults: the depth limit the file set was gone.
#[test]
fn switching_graph_diffing_on_keeps_the_limits_of_the_config_file() {
    let dir = tempfile::tempdir().expect("config directory");
    let limited = config_file(dir.path(), "  max_depth: 1\n");
    for command in COMMANDS {
        assert_eq!(
            graph_changes(command, Some(&limited), &[]),
            FIRST_LEVEL_ONLY,
            "{command}: the file alone"
        );
        assert_eq!(
            graph_changes(command, Some(&limited), &["--graph-diff"]),
            FIRST_LEVEL_ONLY,
            "{command}: the file and --graph-diff"
        );
    }
}

/// A limit given on the command line was ignored when the file, not
/// `--graph-diff`, was what switched graph diffing on.
#[test]
fn a_flag_limits_the_graph_diff_the_config_file_switched_on() {
    let dir = tempfile::tempdir().expect("config directory");
    let unlimited = config_file(dir.path(), "");
    for command in COMMANDS {
        assert_eq!(
            graph_changes(command, Some(&unlimited), &[]),
            EVERY_CHANGE,
            "{command}: the file alone"
        );
        assert_eq!(
            graph_changes(command, Some(&unlimited), &["--graph-max-depth", "1"]),
            FIRST_LEVEL_ONLY,
            "{command}: the file and --graph-max-depth 1"
        );
    }
}

/// A flag wins over the file's value for the same setting, also when the
/// flag's value is its default.
#[test]
fn a_flag_wins_over_the_config_file_for_its_own_setting() {
    let dir = tempfile::tempdir().expect("config directory");
    let limited = config_file(dir.path(), "  max_depth: 1\n");
    for command in COMMANDS {
        assert_eq!(
            graph_changes(command, Some(&limited), &["--graph-max-depth", "0"]),
            EVERY_CHANGE,
            "{command}"
        );
    }
}

/// `--exclude-vex-not-affected`, the older name of `--exclude-vex-resolved`,
/// was declared for `diff` alone: the other three refused it (exit 3).
#[test]
fn the_older_name_of_exclude_vex_resolved_is_taken_by_all_four() {
    for command in COMMANDS {
        for flag in ["--exclude-vex-resolved", "--exclude-vex-not-affected"] {
            // No panic and no usage error: the run succeeds.
            graph_changes(command, None, &[flag]);
        }
    }
}
