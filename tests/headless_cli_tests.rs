//! The headless binary: every command without the terminal UI.
//!
//! What works off a terminal in the default build works the same here. What
//! needs the terminal UI is refused (exit 3), and neither the help, the
//! completions nor `--version` offers it.
//!
//! These tests are about a build without the `tui` feature, so the file is
//! empty in the default build. Run them with:
//!
//! ```text
//! cargo test --no-default-features --features cli-headless --test headless_cli_tests
//! ```
#![cfg(all(feature = "cli-headless", not(feature = "tui")))]

use serde_json::Value;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const OLD: &str = "tests/fixtures/demo-old.cdx.json";
const NEW: &str = "tests/fixtures/demo-new.cdx.json";

/// The commands that open the terminal UI in the default build, each with
/// its arguments and the format `auto` stands for without it.
const INTERACTIVE: [(&[&str], &str); 5] = [
    (&["diff", OLD, NEW], "summary"),
    (&["view", NEW], "summary"),
    (&["diff-multi", OLD, NEW], "json"),
    (&["timeline", OLD, NEW], "json"),
    (&["matrix", OLD, NEW], "json"),
];

/// The binary on `args` and `stdin`, offline and with a home of its own.
fn run_in(home: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .arg("--offline")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the tool starts");
    // A command that reads no stdin may have ended before the write.
    let _ = child.stdin.take().expect("stdin").write_all(stdin);
    child.wait_with_output().expect("the tool ends")
}

/// What `args` prints, which has to end with `code`.
fn stdout(args: &[&str], stdin: &[u8], code: i32) -> String {
    let home = tempfile::tempdir().expect("home");
    let output = run_in(home.path(), args, stdin);
    assert_eq!(
        output.status.code(),
        Some(code),
        "`{}`:\n{}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8")
}

fn json(args: &[&str], stdin: &[u8], code: i32) -> Value {
    serde_json::from_str(&stdout(args, stdin, code)).expect("JSON")
}

#[test]
fn the_terminal_ui_is_refused_by_name() {
    let home = tempfile::tempdir().expect("home");
    for (command, _) in INTERACTIVE {
        let args = [command, &["-o", "tui"]].concat();
        let output = run_in(home.path(), &args, b"");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{args:?}:\n{stderr}");
        assert!(output.stdout.is_empty(), "{args:?} printed a report too");
        assert!(
            stderr.contains("output format 'tui' is not supported")
                && stderr.contains("supported formats: auto, ")
                && stderr.contains("headless build of sbom-tools, without the terminal UI"),
            "{args:?}:\n{stderr}"
        );
    }
}

/// A config file that the default build shares can say `tui`, which means
/// `auto` there too.
#[test]
fn auto_and_a_configured_tui_are_the_format_off_a_terminal() {
    let home = tempfile::tempdir().expect("home");
    let config = home.path().join("sbom-tools.yaml");
    std::fs::write(&config, "output:\n  format: tui\n").expect("config writes");
    let config = config.to_str().expect("UTF-8 path");
    for (command, format) in INTERACTIVE {
        // The text of a summary; of JSON, the keys of the document.
        let report = |extra: &[&str]| {
            let args = [command, extra].concat();
            let output = run_in(home.path(), &args, b"");
            assert_eq!(output.status.code(), Some(0), "{args:?}");
            let text = String::from_utf8(output.stdout).expect("UTF-8");
            if format == "json" {
                let document: Value = serde_json::from_str(&text).expect("JSON");
                let keys = document.as_object().expect("an object").keys();
                keys.cloned().collect::<Vec<_>>().join("\n")
            } else {
                text
            }
        };
        let expected = report(&["-o", format]);
        assert!(!expected.is_empty(), "{command:?}");
        assert_eq!(report(&[]), expected, "{command:?}");
        assert_eq!(report(&["--config", config]), expected, "{command:?}");
    }
}

#[test]
fn nothing_offers_the_terminal_ui() {
    let mentions = |text: &str| {
        text.lines()
            .filter(|line| {
                line.split(|c: char| !c.is_alphanumeric())
                    .any(|word| word.eq_ignore_ascii_case("tui"))
            })
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(mentions(&stdout(&["--version"], b"", 0)), [""; 0]);
    assert_eq!(mentions(&stdout(&["--help"], b"", 0)), [""; 0]);
    assert_eq!(mentions(&stdout(&["completions", "bash"], b"", 0)), [""; 0]);
    for (command, _) in INTERACTIVE {
        let help = stdout(&[command[0], "--help"], b"", 0);
        assert_eq!(mentions(&help), [""; 0], "{}", command[0]);
    }
}

#[test]
fn the_noninteractive_workflows_run_offline() {
    let sbom = std::fs::read(NEW).expect("fixture");

    let from_file = json(&["quality", NEW, "-o", "json"], b"", 0);
    let from_stdin = json(&["quality", "-", "-o", "json"], &sbom, 0);
    assert!(from_file["report"]["overall_score"].as_f64() > Some(0.0));
    assert_eq!(
        from_file["report"]["overall_score"],
        from_stdin["report"]["overall_score"]
    );

    let diff = json(
        &["diff", OLD, NEW, "-o", "json", "--fail-on-change"],
        b"",
        1,
    );
    assert!(
        diff["summary"]["total_changes"].as_u64() > Some(0),
        "{diff}"
    );
    json(&["diff", OLD, "-", "-o", "json"], &sbom, 0);

    let args = ["validate", NEW, "--standard", "ntia", "-o", "json"];
    let home = tempfile::tempdir().expect("home");
    let verdict = run_in(home.path(), &args, b"");
    assert!(matches!(verdict.status.code(), Some(0 | 1)), "{verdict:?}");
    serde_json::from_slice::<Value>(&verdict.stdout).expect("JSON");

    let workflow = b"run: sbom-tools validate app.json -o json | jq .is_compliant\n";
    for args in [
        &["doctor"][..],
        &["migrate", "inspect", "--from", "0.4.0", "--to", "0.5.0"],
    ] {
        let output = run_in(home.path(), args, workflow);
        assert!(
            matches!(output.status.code(), Some(1 | 3)),
            "{args:?} never exits 0: {output:?}"
        );
        serde_json::from_slice::<Value>(&output.stdout).expect("JSON");
    }
}
