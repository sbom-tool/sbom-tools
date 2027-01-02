//! A command that had no data to work with says so, and does not exit 0 as if
//! it had checked something.
//!
//! `enrich` and `cache warm` said they were done with every source
//! unreachable, `verify model-weights` passed without comparing a file, and
//! `quality --min-score nan` passed for any SBOM. A build that relies on the
//! exit code took each of them for a pass.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The binary with a home of its own, so that no cache or config file of the
/// machine it runs on changes the result.
fn sbom_tools(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    cmd.arg("--no-color")
        .env("RUST_LOG", "error")
        .env("RUST_LOG_STYLE", "never")
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env_remove("SBOM_TOOLS_OFFLINE");
    cmd
}

fn run(home: &Path, args: &[&str]) -> Output {
    sbom_tools(home)
        .args(args)
        .output()
        .expect("run sbom-tools")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A CycloneDX document with `components`, and `rest` after them.
fn write_sbom(dir: &Path, name: &str, components: &str, rest: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},
                "components":[{components}]{rest}}}"#
        ),
    )
    .expect("write the SBOM");
    path
}

const LODASH: &str = r#"{"type":"library","bom-ref":"lodash","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}"#;
const LOG4J: &str = r#"{"type":"library","bom-ref":"log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}"#;
const LOG4SHELL: &str = r#","vulnerabilities":[{"id":"CVE-2021-44228","ratings":[{"severity":"critical"}],"affects":[{"ref":"log4j"}]}]"#;

/// Every request goes to a closed local port, so no server can be reached and
/// none is asked.
#[cfg(feature = "enrichment")]
fn run_without_network(home: &Path, args: &[&str]) -> Output {
    let mut cmd = sbom_tools(home);
    for proxy in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
        cmd.env(proxy, "http://127.0.0.1:1")
            .env(proxy.to_ascii_lowercase(), "http://127.0.0.1:1");
    }
    cmd.env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(args)
        .output()
        .expect("run sbom-tools")
}

/// `enrich` wrote the SBOM it was given, unchanged, said "Enriched SBOM
/// written" and exited 0. The gate of the next step then passed on a list
/// nobody had looked up.
#[cfg(feature = "enrichment")]
#[test]
fn enrich_writes_nothing_when_a_source_gave_no_data() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(dir.path(), "in.cdx.json", LODASH, "");
    let out = dir.path().join("out.cdx.json");
    let (sbom, out) = (sbom.to_str().unwrap(), out.to_str().unwrap());

    for (flag, failure) in [
        ("--enrich-vulns", "OSV vulnerability enrichment failed"),
        ("--enrich-eol", "EOL enrichment failed"),
        // The registries are asked once per package. With each lookup
        // failing, the run said "0 enriched" and nothing else.
        ("--enrich-staleness", "Staleness enrichment failed"),
    ] {
        let to_file = run_without_network(dir.path(), &["enrich", sbom, flag, "-O", out]);
        let to_stdout = run_without_network(dir.path(), &["-q", "enrich", sbom, flag]);
        for output in [&to_file, &to_stdout] {
            let err = stderr(output);
            assert_eq!(output.status.code(), Some(3), "{flag}:\n{err}");
            assert!(
                err.contains(&format!("Error: {failure}: no SBOM was written")),
                "{flag}:\n{err}"
            );
            assert!(
                err.contains("Warning: "),
                "{flag}: the cause must be shown, with -q too:\n{err}"
            );
            assert_eq!(stdout(output), "", "{flag}");
        }
        assert!(!Path::new(out).exists(), "{flag}: wrote {out}");
    }
}

/// Offline with an empty cache there is no data either. `--enrich-eol`
/// skipped every component then, and counted as done.
#[cfg(feature = "enrichment")]
#[test]
fn enrich_fails_for_every_source_offline_with_an_empty_cache() {
    const MODEL: &str = r#"{"type":"machine-learning-model","bom-ref":"m","name":"model","version":"1","purl":"pkg:huggingface/acme/model@1"}"#;
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(
        dir.path(),
        "in.cdx.json",
        &format!("{LODASH},{LOG4J},{MODEL}"),
        LOG4SHELL,
    );
    let sbom = sbom.to_str().unwrap();
    for flag in [
        "--enrich-vulns",
        "--kev",
        "--epss",
        "--enrich-eol",
        "--enrich-staleness",
        "--huggingface",
    ] {
        let output = run(dir.path(), &["--offline", "enrich", sbom, flag]);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{flag}:\n{err}");
        assert!(err.contains("no SBOM was written"), "{flag}:\n{err}");
        assert!(err.contains("offline"), "{flag}: the cause:\n{err}");
        assert_eq!(stdout(&output), "", "{flag}");
    }
}

/// `quality -o json` names the sources whose data is in the score. Offline
/// with an empty cache there is none, and it named OSV all the same.
#[cfg(feature = "enrichment")]
#[test]
fn quality_names_no_source_that_did_not_answer() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(
        dir.path(),
        "in.cdx.json",
        &format!("{LODASH},{LOG4J}"),
        LOG4SHELL,
    );
    let sbom = sbom.to_str().unwrap();
    for flags in [
        &["--enrich-vulns"][..],
        &["--enrich-vulns", "--kev", "--epss"],
        &["--enrich-eol"],
        &["--enrich-staleness"],
    ] {
        let args = [&["--offline", "quality", sbom, "-o", "json"], flags].concat();
        let output = run(dir.path(), &args);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{flags:?}:\n{err}");
        assert!(err.contains("offline"), "{flags:?}: the cause:\n{err}");
        let document: serde_json::Value =
            serde_json::from_str(&stdout(&output)).expect("a JSON document");
        assert!(
            document.get("enriched_by").is_none(),
            "{flags:?}: {}",
            document["enriched_by"]
        );
    }
}

/// An SBOM with nothing to look up misses nothing when the server is down.
#[cfg(feature = "enrichment")]
#[test]
fn enrich_needs_no_server_for_an_sbom_with_nothing_to_look_up() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(
        dir.path(),
        "in.cdx.json",
        r#"{"type":"library","bom-ref":"a","name":"internal-thing"}"#,
        "",
    );
    let output = run_without_network(
        dir.path(),
        &["enrich", sbom.to_str().unwrap(), "--enrich-vulns"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("internal-thing"),
        "the SBOM is written"
    );
}

/// `cache warm` said "Warmed cache for 1 component(s)" and exited 0 with an
/// empty cache. The offline run it was for then had no data.
#[cfg(feature = "enrichment")]
#[test]
fn cache_warm_fails_when_a_source_gave_no_data() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(dir.path(), "in.cdx.json", LODASH, "");
    let sbom = sbom.to_str().unwrap();

    let output = run_without_network(dir.path(), &["cache", "warm", sbom]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(3), "{err}");
    assert!(
        err.contains("Error: OSV vulnerability enrichment failed: the cache is not complete"),
        "{err}"
    );
    assert_eq!(stdout(&output), "", "it must not say the cache is warm");

    let all = run_without_network(dir.path(), &["cache", "warm", sbom, "--all-sources"]);
    let err = stderr(&all);
    assert_eq!(all.status.code(), Some(3), "{err}");
    for failure in ["OSV vulnerability", "EOL", "Staleness"] {
        assert!(
            err.lines()
                .any(|l| l.starts_with("Error: ")
                    && l.contains(&format!("{failure} enrichment failed"))),
            "every source that failed is named:\n{err}"
        );
    }
}

/// `verify model-weights` exited 0 for a directory that does not exist, and
/// for models without a hash: no file was compared in either case.
#[test]
fn verify_model_weights_fails_when_it_compared_no_file() {
    const NO_HASH: &str =
        r#"{"type":"machine-learning-model","bom-ref":"n","name":"plain","version":"1"}"#;
    // SHA-256 of "weights"
    const HASHED: &str = r#"{"type":"machine-learning-model","bom-ref":"h","name":"hashed","version":"1","hashes":[{"alg":"SHA-256","content":"9a129038d9a00aed0cf6a7ea059ca50a813449061ab87848cf1a13eafdf33b2c"}]}"#;

    let dir = tempfile::tempdir().expect("temp dir");
    let weights = dir.path().join("weights");
    std::fs::create_dir(&weights).expect("create the model directory");
    let weights = weights.to_str().unwrap();
    let unhashed = write_sbom(dir.path(), "unhashed.cdx.json", NO_HASH, "");
    let mixed = write_sbom(
        dir.path(),
        "mixed.cdx.json",
        &format!("{HASHED},{NO_HASH}"),
        "",
    );
    let (unhashed, mixed) = (unhashed.to_str().unwrap(), mixed.to_str().unwrap());
    let verify = |sbom: &str, model_dir: &str, extra: &[&str]| {
        let mut args = vec!["verify", "model-weights", sbom, "--model-dir", model_dir];
        args.extend(extra);
        run(dir.path(), &args)
    };

    let missing_dir = verify(mixed, "no-such-directory", &[]);
    assert_eq!(
        missing_dir.status.code(),
        Some(3),
        "{}",
        stderr(&missing_dir)
    );
    assert!(
        stderr(&missing_dir).contains("--model-dir no-such-directory: not a directory"),
        "{}",
        stderr(&missing_dir)
    );

    let nothing = verify(unhashed, weights, &["-f", "json"]);
    assert_eq!(nothing.status.code(), Some(3), "{}", stderr(&nothing));
    assert!(
        stderr(&nothing).contains("nothing was verified"),
        "{}",
        stderr(&nothing)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&nothing)).expect("the report is still printed, as JSON");
    assert_eq!(report["no_hash_count"], 1, "{report}");

    // One model that can be checked makes a verdict; the other is named as
    // not checked.
    let some = verify(mixed, weights, &[]);
    assert_eq!(some.status.code(), Some(1), "the file is missing");
    assert!(
        stderr(&some).contains("Warning: 1 of 2 model component(s) have no SHA-256 or SHA-512"),
        "{}",
        stderr(&some)
    );
}

/// No score is below NaN, so the gate passed whatever the SBOM was. A
/// threshold nothing can reach, such as 700, failed every SBOM instead.
#[test]
fn quality_refuses_a_min_score_that_is_no_score() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(dir.path(), "a.cdx.json", LODASH, "");
    let sbom = sbom.to_str().unwrap();
    for bad in ["nan", "inf", "700", "-1"] {
        let output = run(
            dir.path(),
            &["quality", sbom, &format!("--min-score={bad}")],
        );
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(3), "{bad}: {err}");
        assert!(err.contains("between 0 and 100"), "{bad}: {err}");
    }
    let gated = run(dir.path(), &["quality", sbom, "--min-score", "100"]);
    assert_eq!(gated.status.code(), Some(1), "{}", stderr(&gated));
}

/// Adding log4j-core 2.14.1 passed `--fail-on-vuln` without a word when the
/// SBOMs list no vulnerabilities and `--enrich-vulns` was left out. The exit
/// code stays 0, since a scanner may have found the SBOM clean, but the run
/// now says that it had nothing to judge.
#[test]
fn a_vulnerability_gate_says_when_it_has_nothing_to_judge() {
    const NOTICE: &str = "no vulnerability data to judge";
    let dir = tempfile::tempdir().expect("temp dir");
    let old = write_sbom(dir.path(), "old.cdx.json", LODASH, "");
    let unscanned = write_sbom(dir.path(), "new.cdx.json", &format!("{LODASH},{LOG4J}"), "");
    let scanned = write_sbom(
        dir.path(),
        "scanned.cdx.json",
        &format!("{LODASH},{LOG4J}"),
        LOG4SHELL,
    );
    let (old, unscanned, scanned) = (
        old.to_str().unwrap(),
        unscanned.to_str().unwrap(),
        scanned.to_str().unwrap(),
    );

    for command in ["diff", "diff-multi", "timeline", "matrix"] {
        // `-q` leaves the notice in: it is about the verdict.
        let output = run(
            dir.path(),
            &[
                "-q",
                command,
                old,
                unscanned,
                "--fail-on-vuln",
                "-o",
                "json",
            ],
        );
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{command}: {err}");
        assert!(err.contains(NOTICE), "{command}: {err}");
        serde_json::from_str::<serde_json::Value>(&stdout(&output))
            .expect("the notice stays off stdout");

        let judged = run(
            dir.path(),
            &[command, old, scanned, "--fail-on-vuln", "-o", "json"],
        );
        assert_eq!(judged.status.code(), Some(2), "{command}");
        assert!(!stderr(&judged).contains(NOTICE), "{command}");

        let ungated = run(dir.path(), &[command, old, unscanned, "-o", "json"]);
        assert!(!stderr(&ungated).contains(NOTICE), "{command}");
    }

    let view = run(
        dir.path(),
        &["view", unscanned, "--fail-on-vuln", "-o", "json"],
    );
    assert_eq!(view.status.code(), Some(0), "{}", stderr(&view));
    assert!(stderr(&view).contains(NOTICE), "{}", stderr(&view));
}

/// `view --validate-ntia` printed its verdict to standard output before the
/// report, so `-o json` was no JSON, and exited 0 when it said FAILED.
#[test]
fn view_validate_ntia_leaves_the_document_whole_and_fails_the_run() {
    let dir = tempfile::tempdir().expect("temp dir");
    let failing = write_sbom(
        dir.path(),
        "failing.cdx.json",
        &format!("{LODASH},{LOG4J}"),
        LOG4SHELL,
    );
    let failing = failing.to_str().unwrap();

    for format in ["json", "sarif"] {
        let output = run(
            dir.path(),
            &["view", failing, "--validate-ntia", "-o", format],
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        serde_json::from_str::<serde_json::Value>(&stdout(&output))
            .unwrap_or_else(|e| panic!("-o {format} is no JSON: {e}"));
        assert!(
            stderr(&output).contains("NTIA Validation: FAILED\n  - "),
            "{}",
            stderr(&output)
        );
    }
    for format in ["csv", "markdown", "html"] {
        let output = run(
            dir.path(),
            &["view", failing, "--validate-ntia", "-o", format],
        );
        assert!(
            !stdout(&output).contains("NTIA Validation:"),
            "-o {format} holds the verdict"
        );
        assert!(stderr(&output).contains("NTIA Validation: FAILED"));
    }

    // Text for a person keeps the verdict above it, and a file leaves
    // standard output free.
    let file = dir.path().join("view.json");
    for args in [
        vec!["view", failing, "--validate-ntia", "-o", "summary"],
        vec![
            "view",
            failing,
            "--validate-ntia",
            "-o",
            "json",
            "-O",
            file.to_str().unwrap(),
        ],
    ] {
        let output = run(dir.path(), &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stdout(&output).starts_with("NTIA Validation: FAILED"),
            "{args:?}: {}",
            stdout(&output)
        );
    }

    // `--fail-on-vuln` keeps its own code.
    let both = run(
        dir.path(),
        &[
            "view",
            failing,
            "--validate-ntia",
            "--fail-on-vuln",
            "-o",
            "json",
        ],
    );
    assert_eq!(both.status.code(), Some(2), "{}", stderr(&both));

    let passing = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cyclonedx/ntia-warnings-only.cdx.json"
    );
    let output = run(
        dir.path(),
        &["view", passing, "--validate-ntia", "-o", "json"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).contains("NTIA Validation: PASSED"));
}

/// `view --ecosystem go` listed Cargo packages too, `query --ecosystem go`
/// found none, and `tailor --exclude-ecosystems go` removed none: each
/// command compared the name in its own way.
#[test]
fn every_command_knows_an_ecosystem_by_the_same_names() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = write_sbom(
        dir.path(),
        "a.cdx.json",
        r#"{"type":"library","bom-ref":"1","name":"cobra","version":"1.8.0","purl":"pkg:golang/github.com/spf13/cobra@1.8.0"},
           {"type":"library","bom-ref":"2","name":"serde","version":"1.0.0","purl":"pkg:cargo/serde@1.0.0"},
           {"type":"library","bom-ref":"3","name":"rails","version":"7.0.0","purl":"pkg:gem/rails@7.0.0"}"#,
        "",
    );
    let sbom = sbom.to_str().unwrap();
    // A component's row: its name is the first cell, quoted or not.
    let listed = |output: &Output| -> Vec<String> {
        let text = stdout(output);
        ["cobra", "serde", "rails"]
            .iter()
            .filter(|name| {
                text.lines()
                    .any(|line| line.trim_start_matches('"').starts_with(*name))
            })
            .map(ToString::to_string)
            .collect()
    };

    for (names, component) in [
        (["go", "golang", "Go"], "cobra"),
        (["cargo", "crates.io", "CARGO"], "serde"),
        (["gem", "rubygems", "RubyGems"], "rails"),
    ] {
        for name in names {
            let view = run(
                dir.path(),
                &["view", sbom, "--ecosystem", name, "-o", "csv"],
            );
            assert_eq!(listed(&view), [component], "view --ecosystem {name}");
            let query = run(
                dir.path(),
                &["query", sbom, "--ecosystem", name, "-o", "csv"],
            );
            assert_eq!(listed(&query), [component], "query --ecosystem {name}");
            let tailor = run(
                dir.path(),
                &["-q", "tailor", sbom, "--exclude-ecosystems", name],
            );
            let kept = stdout(&tailor);
            for other in ["cobra", "serde", "rails"] {
                assert_eq!(
                    kept.contains(other),
                    other != component,
                    "tailor --exclude-ecosystems {name}: {other}"
                );
            }
        }
    }

    // A name nothing goes by is a typo until told otherwise.
    for args in [
        vec!["view", sbom, "--ecosystem", "nmp", "-o", "csv"],
        vec!["query", sbom, "--ecosystem", "nmp", "-o", "csv"],
        vec!["tailor", sbom, "--exclude-ecosystems", "nmp"],
    ] {
        let err = stderr(&run(dir.path(), &args));
        assert!(
            err.contains("nmp: no component is from this ecosystem (there are cargo, gem, golang)"),
            "{args:?}: {err}"
        );
    }
}

/// `vex` and `enrich` stop on a VEX document they cannot read. The commands
/// that apply one on the way to a report warned and went on: the report read
/// as if the document's statements had been applied, and the run exited 0.
#[cfg(feature = "enrichment")]
#[test]
fn a_vex_document_that_cannot_be_read_stops_every_command() {
    let dir = tempfile::tempdir().expect("temp dir");
    let old = write_sbom(dir.path(), "old.cdx.json", LODASH, "");
    let new = write_sbom(dir.path(), "new.cdx.json", LOG4J, LOG4SHELL);
    let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
    let broken = dir.path().join("broken.vex.json");
    std::fs::write(&broken, "not a VEX document").expect("write the document");
    let missing = dir.path().join("missing.vex.json");

    for document in [&broken, &missing] {
        for command in [
            vec!["diff", old, new, "-o", "json"],
            vec!["view", new, "-o", "json"],
            vec!["query", "log4j", new],
            vec!["quality", new, "-o", "json"],
            vec!["diff-multi", old, new, "-o", "json"],
            vec!["timeline", old, new, "-o", "json"],
            vec!["matrix", old, new, "-o", "json"],
            vec!["vex", "status", new],
            vec!["enrich", new],
        ] {
            let name = command[0];
            let mut args = command.clone();
            args.extend(["--vex", document.to_str().unwrap()]);
            let output = run_without_network(dir.path(), &args);
            let err = stderr(&output);
            assert_eq!(output.status.code(), Some(3), "{name}:\n{err}");
            assert_eq!(stdout(&output), "", "{name} wrote a report");
            assert!(err.contains("Error: "), "{name}:\n{err}");
            assert!(err.contains("VEX"), "{name}:\n{err}");
        }
    }
}
