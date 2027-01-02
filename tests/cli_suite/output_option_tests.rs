//! `-o` is the format of a report and `-O` the file it goes to, in every
//! command that prints one, and `--help` lists the formats a command has.
//!
//! `-o` was the format in most commands, a file in `config-schema` and a
//! folder in `cra-docs`. `verify` and `license-check` had `-f` for the format
//! and no `-O`. `validate`, `quality`, `query`, `watch` and `vex` listed 13
//! formats, of which they had 3 to 5, and `vex` took all 13 and printed JSON.

use super::sandbox::{LODASH, LOG4J, LOG4SHELL, Sandbox};

/// A model whose weights, `weights/model.bin`, are the bytes `weights`.
const MODEL: &str = r#"{"type":"machine-learning-model","bom-ref":"model","name":"model.bin","version":"1.0","hashes":[{"alg":"SHA-256","content":"9a129038d9a00aed0cf6a7ea059ca50a813449061ab87848cf1a13eafdf33b2c"}]}"#;

const RECEIPT_INPUT: &str = r#"{
  "schema": "pipeline-shard-receipt-input/v1", "repository": "org/repo", "workflow": "ci",
  "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "source_root": "source",
  "lock_paths": ["Cargo.lock"], "artifact_root": "source", "artifacts": [],
  "target": {"verification_scope": "linux", "os": "linux", "architecture": "x86_64",
             "toolchain": "stable", "profile": "release", "features": [], "binding_runtime": null},
  "versions": {},
  "checks": [{"name": "build", "outcome": "passed", "passed": 1, "failed": 0, "ignored": 0}],
  "started_at": "2026-01-01T00:00:00Z", "completed_at": "2026-01-01T00:01:00Z",
  "run_id": null, "dagger_trace": null, "failure_classification": null, "hosted": null,
  "local": true
}"#;

/// Two SBOMs, a model with its weights, and a receipt with its policy.
fn sandbox() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.sbom_of("2026-01-01", "a.cdx.json", &[LODASH], "");
    sandbox.sbom_of("2026-02-01", "b.cdx.json", &[LODASH, LOG4J], LOG4SHELL);
    sandbox.sbom("models/model.cdx.json", &[MODEL], "");
    sandbox.write("weights/model.bin", "weights");
    sandbox.write("source/Cargo.lock", "lock");
    sandbox.write("input.json", RECEIPT_INPUT);
    // The spelling before `-O`, so that the fixture is there in every version.
    let made = sandbox.run(&[
        "verify",
        "receipt-generate",
        "--input",
        "input.json",
        "--output",
        "receipt.json",
    ]);
    assert_eq!(made.code, Some(0), "{}", made.stderr);
    let receipt = std::fs::read_to_string(sandbox.path().join("receipt.json")).expect("a receipt");
    let receipt: serde_json::Value = serde_json::from_str(&receipt).expect("JSON");
    let policy = serde_json::json!({
        "schema": "aggregate-policy/v1",
        "expected_targets": [receipt["target"]],
        "context": {
            "repository": "org/repo", "workflow": "ci", "commit_sha": receipt["commit_sha"],
            "trust_context": receipt["trust_context"], "promotable": receipt["promotable"],
            "source_fingerprint": receipt["source_fingerprint"],
            "lock_digest": receipt["lock_digest"],
        },
        "required_checks": ["build"],
        "artifacts": [],
    });
    sandbox.write("policy.json", policy.to_string());
    sandbox
}

/// A command that prints a report, and the formats it has.
struct Report {
    command: &'static [&'static str],
    args: &'static [&'static str],
    formats: &'static [&'static str],
}

const fn report(
    command: &'static [&'static str],
    args: &'static [&'static str],
    formats: &'static [&'static str],
) -> Report {
    Report {
        command,
        args,
        formats,
    }
}

const REPORT: &[&str] = &[
    "auto",
    #[cfg(feature = "tui")]
    "tui",
    "side-by-side",
    "json",
    "sarif",
    "markdown",
    "html",
    "summary",
    "table",
    "csv",
    "ndjson",
];
const MULTI: &[&str] = &[
    "auto",
    #[cfg(feature = "tui")]
    "tui",
    "json",
];
const VEX: &[&str] = &["auto", "json", "summary", "table"];
const TABLE_JSON: &[&str] = &["table", "json"];
const RULES: &[&str] = &["text", "json", "markdown"];

/// Every command that prints a report. A new one belongs here.
const REPORTS: &[Report] = &[
    report(&["diff"], &["a.cdx.json", "b.cdx.json"], REPORT),
    report(&["view"], &["b.cdx.json"], REPORT),
    report(
        &["validate"],
        &["b.cdx.json"],
        &["auto", "summary", "json", "sarif", "oscal-json"],
    ),
    report(
        &["quality"],
        &["b.cdx.json"],
        &["auto", "summary", "json", "sarif", "sbomqs-json"],
    ),
    report(
        &["query"],
        &["log4j", "b.cdx.json"],
        &["auto", "table", "json", "csv", "summary"],
    ),
    report(&["diff-multi"], &["a.cdx.json", "b.cdx.json"], MULTI),
    report(&["timeline"], &["a.cdx.json", "b.cdx.json"], MULTI),
    report(&["matrix"], &["a.cdx.json", "b.cdx.json"], MULTI),
    report(&["vex", "apply"], &["b.cdx.json"], VEX),
    report(&["vex", "status"], &["b.cdx.json"], VEX),
    report(&["vex", "filter"], &["b.cdx.json"], VEX),
    report(&["vex", "export"], &["b.cdx.json"], &["csaf"]),
    report(
        &["watch"],
        &["--dir", ".", "--dry-run"],
        &["auto", "summary", "json"],
    ),
    report(&["rules"], &["--standard", "ntia"], RULES),
    report(&["rules", "explain"], &["SBOM-NTIA-SUPPLIER"], RULES),
    report(&["license-check"], &["b.cdx.json"], TABLE_JSON),
    report(&["verify", "audit-hashes"], &["b.cdx.json"], TABLE_JSON),
    report(
        &["verify", "model-weights"],
        &["models/model.cdx.json", "--model-dir", "weights"],
        TABLE_JSON,
    ),
    report(&["verify", "receipt"], &["receipt.json"], TABLE_JSON),
    report(
        &["verify", "receipt-aggregate"],
        &["receipt.json", "--policy", "policy.json"],
        TABLE_JSON,
    ),
    report(&["cra-standards-watch"], &[], TABLE_JSON),
];

/// The formats of every command together.
const ANY: &[&str] = &[
    "auto",
    "tui",
    "side-by-side",
    "json",
    "sarif",
    "oscal-json",
    "markdown",
    "html",
    "summary",
    "table",
    "csv",
    "ndjson",
    "sbomqs-json",
];

/// Run `check` on every report at once: there are some hundred runs.
fn for_each_report(check: impl Fn(&Report) + Sync) {
    std::thread::scope(|scope| {
        for report in REPORTS {
            scope.spawn(|| check(report));
        }
    });
}

/// The values `-h` lists for `-o`, sorted.
fn listed(help: &str) -> Vec<&str> {
    let option = help
        .split("-o, --output <")
        .nth(1)
        .unwrap_or_else(|| panic!("no -o, --output:\n{help}"));
    let values = option
        .split("[possible values: ")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .unwrap_or_else(|| panic!("no list of formats:\n{help}"));
    let mut values: Vec<&str> = values.split(", ").collect();
    values.sort_unstable();
    values
}

fn sorted<'a>(formats: &[&'a str]) -> Vec<&'a str> {
    let mut formats = formats.to_vec();
    formats.sort_unstable();
    formats
}

#[test]
fn help_lists_the_formats_a_command_has() {
    let sandbox = sandbox();
    for_each_report(|report| {
        let help = sandbox.run(&[report.command, &["-h"]].concat());
        assert_eq!(
            listed(&help.stdout),
            sorted(report.formats),
            "{:?}",
            report.command
        );
        assert!(
            help.stdout.contains("-O, --output-file <"),
            "{:?} has no -O:\n{}",
            report.command,
            help.stdout
        );
    });
}

#[test]
fn a_command_takes_the_formats_it_lists_and_refuses_the_others() {
    let sandbox = sandbox();
    for_each_report(|report| {
        // The TUI needs a terminal.
        for format in ANY.iter().chain(report.formats).filter(|f| **f != "tui") {
            let args = [report.command, report.args, &["-o", format]].concat();
            let run = sandbox.run(&args);
            if report.formats.contains(format) {
                assert_ne!(run.code, Some(3), "{args:?}: {}", run.stderr);
                assert!(
                    !run.stdout.trim().is_empty()
                        || *format == "ndjson"
                        || report.command == ["watch"],
                    "{args:?} printed nothing"
                );
                continue;
            }
            assert_eq!(run.code, Some(3), "{args:?} is not refused: {}", run.stdout);
            assert_eq!(run.stdout, "", "{args:?}");
            for name in report.formats {
                assert!(
                    run.stderr.contains(name),
                    "{args:?} does not name {name}: {}",
                    run.stderr
                );
            }
        }
    });
}

/// `-O` takes what standard output would get, and nothing is left for it.
#[test]
fn a_report_goes_to_the_file_that_is_named() {
    let sandbox = sandbox();
    // The first line, up to the time of the run, which some reports write.
    let first_line = |text: &str| {
        let line = text.lines().next().unwrap_or_default();
        let known = line.split("\"generated_at\"").next();
        known.unwrap_or_default().to_string()
    };
    for_each_report(|report| {
        if report.command == ["watch"] {
            return; // a list for a person, on stderr
        }
        for format in report
            .formats
            .iter()
            .filter(|f| !matches!(**f, "tui" | "auto"))
        {
            let args = [report.command, report.args, &["-o", format]].concat();
            let printed = sandbox.run(&args);
            let name = format!("out/{}-{format}", report.command.join("-"));
            sandbox.write(&name, "");
            for quiet in [&[][..], &["-q"]] {
                let run = sandbox.run(&[quiet, &args, &["-O", &name]].concat());
                assert_eq!(run.code, printed.code, "{args:?} {quiet:?}: {}", run.stderr);
                assert_eq!(run.stdout, "", "{args:?} {quiet:?}");
                let written = std::fs::read_to_string(sandbox.path().join(&name)).expect("a file");
                assert_eq!(
                    first_line(&written),
                    first_line(&printed.stdout),
                    "{args:?} {quiet:?}"
                );
                assert_eq!(
                    written.trim_end().lines().count(),
                    printed.stdout.trim_end().lines().count(),
                    "{args:?} {quiet:?}"
                );
            }
        }
    });
}

/// A file that cannot be written is an error that names it.
#[test]
fn a_report_that_cannot_be_written_is_an_error() {
    let sandbox = sandbox();
    for_each_report(|report| {
        if report.command == ["watch"] {
            return;
        }
        let format = report.formats.last().expect("a format");
        let args = [
            report.command,
            report.args,
            &["-o", format, "-O", "missing/report"],
        ]
        .concat();
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        assert!(
            run.stderr.contains("missing/report"),
            "{args:?}: {}",
            run.stderr
        );
    });
}

/// `-f` and `--format` were the names of the option in some commands. They
/// say the same thing, so they go on working, without a word.
#[test]
fn the_old_names_of_the_format_option_work() {
    let sandbox = sandbox();
    let commands: &[(&[&str], &str)] = &[
        (&["license-check", "b.cdx.json"], "json"),
        (&["verify", "audit-hashes", "b.cdx.json"], "json"),
        (
            &[
                "verify",
                "model-weights",
                "models/model.cdx.json",
                "--model-dir",
                "weights",
            ],
            "json",
        ),
        (&["verify", "receipt", "receipt.json"], "json"),
        (
            &[
                "verify",
                "receipt-aggregate",
                "receipt.json",
                "--policy",
                "policy.json",
            ],
            "json",
        ),
        (&["cra-standards-watch"], "json"),
        (&["vex", "export", "b.cdx.json"], "csaf"),
    ];
    for (command, format) in commands {
        let new = sandbox.run(&[*command, &["-q", "-o", format]].concat());
        assert!(new.stdout.starts_with('{'), "{command:?}: {}", new.stderr);
        for old in ["-f", "--format", "--output"] {
            let run = sandbox.run(&[*command, &["-q", old, format]].concat());
            assert_eq!(run.code, new.code, "{command:?} {old}: {}", run.stderr);
            assert_eq!(run.stderr, new.stderr, "{command:?} {old}");
            assert_eq!(
                run.stdout.lines().count(),
                new.stdout.lines().count(),
                "{command:?} {old}"
            );
        }
    }
}

/// An option that names a path, with the names it had and those it has.
struct PathOption {
    command: &'static [&'static str],
    old: &'static [&'static str],
    new: [&'static str; 2],
    /// The file it leads to, below the path.
    written: &'static str,
}

const PATH_OPTIONS: &[PathOption] = &[
    PathOption {
        command: &["config-schema"],
        old: &["-o", "--output"],
        new: ["-O", "--output-file"],
        written: "",
    },
    PathOption {
        command: &["cra-docs", "b.cdx.json"],
        old: &["-o", "--output"],
        new: ["-O", "--output-dir"],
        written: "/technical-documentation.md",
    },
    PathOption {
        command: &["verify", "receipt-generate", "--input", "input.json"],
        old: &["--output"],
        new: ["-O", "--output-file"],
        written: "",
    },
];

/// `-o` was the file of `config-schema`, the folder of `cra-docs` and (as
/// `--output`) the file of `verify receipt-generate`. Each works for one more
/// release and says what replaces it.
#[test]
fn an_option_that_named_a_path_says_what_replaces_it() {
    let sandbox = sandbox();
    for PathOption {
        command,
        old,
        new,
        written,
    } in PATH_OPTIONS
    {
        let name = new[1];
        let old = old.iter().map(|option| (option, true));
        let new = new.iter().map(|option| (option, false));
        for (option, is_old) in old.chain(new) {
            let target = format!("{}-{is_old}{option}", command[0]);
            let run = sandbox.run(&[&["-q"], *command, &[option, &target]].concat());
            assert_eq!(run.code, Some(0), "{command:?} {option}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{command:?} {option}");
            assert!(
                sandbox.path().join(format!("{target}{written}")).is_file(),
                "{command:?} {option} wrote nothing: {}",
                run.stderr
            );
            if is_old {
                assert!(
                    run.stderr.contains("deprecated") && run.stderr.contains(name),
                    "{command:?} {option}: {}",
                    run.stderr
                );
                assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
            } else {
                assert_eq!(run.stderr, "", "{command:?} {option}");
            }
        }
        // Both at once is a question the command cannot answer.
        let both = sandbox.run(&[*command, &["--output", "one", name, "two"]].concat());
        assert_eq!(both.code, Some(3), "{command:?}: {}", both.stderr);
        // The help shows the new name only.
        let words = command.iter().take_while(|word| !word.contains('.'));
        let words: Vec<&str> = words
            .copied()
            .filter(|word| !word.starts_with("--"))
            .collect();
        let help = sandbox.run(&[&words[..], &["-h"]].concat());
        assert!(help.stdout.contains(name), "{command:?}:\n{}", help.stdout);
        assert!(
            !help.stdout.contains("--output "),
            "{command:?}:\n{}",
            help.stdout
        );
    }
}

/// What `auto` is depends on the command, and its help says so.
#[test]
fn help_says_what_auto_is() {
    let sandbox = sandbox();
    for command in ["validate", "quality", "query", "watch"] {
        let help = sandbox.run(&[command, "--help"]);
        let auto = help
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with("- auto:"))
            .unwrap_or_else(|| panic!("{command}: no line for auto:\n{}", help.stdout));
        assert!(!auto.contains("TUI"), "{command} has no TUI: {auto}");
    }
    for command in ["diff", "view", "diff-multi", "timeline", "matrix"] {
        let help = sandbox.run(&[command, "--help"]);
        let auto = help
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with("- auto:"))
            .unwrap_or_else(|| panic!("{command}: no line for auto:\n{}", help.stdout));
        // A headless build has none to offer.
        assert_eq!(
            auto.contains("TUI"),
            cfg!(feature = "tui"),
            "{command}: {auto}"
        );
    }
}

/// `vex apply` and `vex filter` print the vulnerabilities as JSON, or as a
/// table for a person.
#[test]
fn vex_lists_the_vulnerabilities_as_json_or_as_a_table() {
    let sandbox = sandbox();
    for command in ["apply", "filter"] {
        for format in [&[][..], &["-o", "auto"], &["-o", "json"]] {
            let run = sandbox.run(&[&["-q", "vex", command, "b.cdx.json"], format].concat());
            assert_eq!(run.code, Some(0), "{command} {format:?}: {}", run.stderr);
            let list: serde_json::Value = serde_json::from_str(&run.stdout).expect("JSON");
            assert_eq!(list[0]["id"], "CVE-2021-44228", "{command} {format:?}");
        }
        for format in ["table", "summary"] {
            let run = sandbox.run(&["-q", "vex", command, "b.cdx.json", "-o", format]);
            assert_eq!(run.code, Some(0), "{command} {format}: {}", run.stderr);
            let row = run
                .stdout
                .lines()
                .find(|line| line.contains("CVE-2021-44228"))
                .unwrap_or_else(|| panic!("{command} {format}: {}", run.stdout));
            for cell in ["Critical", "log4j-core", "2.14.1"] {
                assert!(row.contains(cell), "{command} {format}: no {cell} in {row}");
            }
            assert!(
                run.stdout.contains("1 vulnerability"),
                "{command} {format}: {}",
                run.stdout
            );
        }
        // Nothing to list is said, not an empty screen.
        let none = sandbox.run(&["-q", "vex", command, "a.cdx.json", "-o", "table"]);
        assert_eq!(none.code, Some(0), "{command}: {}", none.stderr);
        assert_eq!(none.stdout, "0 vulnerabilities\n", "{command}");
    }
}
