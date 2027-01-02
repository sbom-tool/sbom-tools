//! Integration tests for stdin (`-`) input support and the shared 512 MB size
//! guard, plus a (default-ignored) parse+diff of the large CycloneDX fixture.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

fn sbom_tools_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbom-tools"))
}

fn base_command() -> Command {
    let mut cmd = Command::new(sbom_tools_bin());
    cmd.arg("--no-color");
    cmd.env("RUST_LOG", "error");
    cmd.env("RUST_LOG_STYLE", "never");
    cmd
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run a command, piping `input` to its stdin, and return the captured output.
fn run_with_stdin(mut cmd: Command, input: &[u8]) -> Output {
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("binary should launch");
    child
        .stdin
        .take()
        .expect("child stdin should be piped")
        .write_all(input)
        .expect("should write fixture to stdin");
    child.wait_with_output().expect("child should complete")
}

/// Locate the large generated CycloneDX fixture without hard-coding its long name.
fn large_fixture() -> Option<PathBuf> {
    let dir = Path::new(FIXTURES_DIR).join("cyclonedx");
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .find_map(|e| {
            let p = e.path();
            let name = p.file_name()?.to_string_lossy().to_string();
            (name.starts_with("sbom-cyclone-dx-json-") && name.ends_with(".json")).then_some(p)
        })
}

/// An SBOM that a generator pipes into the tool is made after the tool has
/// started: both start together, and the generator stamps its document when it
/// is done. It was judged at the instant the tool started, and so was reported
/// as dated in the future.
#[test]
fn an_sbom_made_while_the_run_waits_for_it_is_not_of_the_future() {
    let runs = [
        ["quality", "-", "--profile", "cra", "-o", "json"],
        ["validate", "-", "--standard", "cra", "-o", "json"],
    ]
    .map(|args| {
        let mut cmd = base_command();
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        (args[0], cmd.spawn().expect("binary should launch"))
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    for (command, mut child) in runs {
        let sbom = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                "metadata":{{"timestamp":"{}"}},
                "components":[{{"type":"library","name":"zlib","version":"1.3.1"}}]}}"#,
            jiff::Timestamp::now()
        );
        let mut stdin = child.stdin.take().expect("child stdin should be piped");
        stdin
            .write_all(sbom.as_bytes())
            .expect("should write the SBOM to stdin");
        drop(stdin);
        let output = child.wait_with_output().expect("child should complete");
        let text = String::from_utf8_lossy(&output.stdout);
        // The rule ran: the SBOM has no supplier, which the CRA asks for.
        assert!(text.contains("SBOM-CRA-"), "{command}: {}", stderr(&output));
        assert!(
            !text.contains("is later than the evaluation instant"),
            "{command} on {sbom}:\n{text}"
        );
    }
}

#[test]
fn quality_reads_sbom_from_stdin() {
    let sbom = std::fs::read(fixture_path("cyclonedx/minimal.cdx.json")).expect("fixture readable");

    let mut cmd = base_command();
    cmd.arg("quality")
        .arg("-")
        .args(["--profile", "standard", "-o", "json"]);
    let output = run_with_stdin(cmd, &sbom);

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("overall_score") || text.contains("\"report\""),
        "expected a quality JSON report, got: {text}"
    );
}

#[test]
fn validate_reads_sbom_from_stdin() {
    let sbom = std::fs::read(fixture_path("cyclonedx/minimal.cdx.json")).expect("fixture readable");

    let mut cmd = base_command();
    cmd.arg("validate")
        .arg("-")
        .args(["--standard", "ntia", "-o", "json"]);
    let output = run_with_stdin(cmd, &sbom);

    // NTIA validation may exit non-zero on a minimal fixture, but it must have
    // parsed the stdin document rather than erroring on a missing path.
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(&output)
    );
    assert!(
        !combined.contains("No such file") && !combined.contains("Failed to read"),
        "validate should have read from stdin, got: {combined}"
    );
    assert!(
        combined.contains("compliant")
            || combined.contains("Compliance")
            || combined.contains("NTIA"),
        "expected NTIA compliance output, got: {combined}"
    );
}

/// `validate -o json` names the SBOM it read: the file's name without its
/// directory (the path here is absolute), and no file name for stdin, with
/// the digest of the bytes either way. Without `--as-of` the run states the
/// instant it judged at, to the second.
#[test]
fn validate_json_names_the_sbom_it_read() {
    use sha2::{Digest, Sha256};
    let path = fixture_path("cyclonedx/minimal.cdx.json");
    let sbom = std::fs::read(&path).expect("fixture readable");
    let digest: String = Sha256::digest(&sbom)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let envelope = |output: &Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("stdout is no JSON ({e}): {}", stderr(output)))
    };

    let mut cmd = base_command();
    cmd.arg("validate").arg(&path).args([
        "--standard",
        "ntia",
        "--as-of",
        "2026-10-12",
        "-o",
        "json",
    ]);
    let from_file = envelope(&cmd.output().expect("binary should run"));
    assert_eq!(from_file["as_of"], "2026-10-12T00:00:00Z");
    assert_eq!(from_file["subject"]["file_name"], "minimal.cdx.json");
    assert_eq!(from_file["subject"]["sha256"], digest.as_str());
    assert!(
        !from_file.to_string().contains(FIXTURES_DIR),
        "the envelope names no local path"
    );

    let mut cmd = base_command();
    cmd.arg("validate")
        .arg("-")
        .args(["--standard", "ntia", "-o", "json"]);
    let from_stdin = envelope(&run_with_stdin(cmd, &sbom));
    assert!(from_stdin["subject"].get("file_name").is_none());
    assert_eq!(from_stdin["subject"]["sha256"], digest.as_str());
    let as_of = from_stdin["as_of"].as_str().expect("as_of");
    let instant = sbom_tools::utils::time::parse_rfc3339(as_of).expect("an RFC 3339 instant");
    assert_eq!(instant.subsec_nanosecond(), 0, "to the second: {as_of}");
}

#[test]
fn diff_accepts_one_stdin_side() {
    let new_sbom = std::fs::read(fixture_path("demo-new.cdx.json")).expect("fixture readable");

    let mut cmd = base_command();
    cmd.arg("diff")
        .arg(fixture_path("demo-old.cdx.json"))
        .arg("-")
        .args(["-o", "summary"]);
    let output = run_with_stdin(cmd, &new_sbom);

    // Exit code may be non-zero (changes detected); only the parse must succeed.
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(&output)
    );
    assert!(
        !combined.contains("Failed to read") && !combined.contains("No such file"),
        "diff should read the new side from stdin, got: {combined}"
    );
}

#[test]
fn diff_rejects_two_stdin_sides() {
    let mut cmd = base_command();
    cmd.arg("diff").arg("-").arg("-").args(["-o", "summary"]);
    let output = run_with_stdin(cmd, b"{}");

    assert!(!output.status.success(), "two stdins must be rejected");
    assert!(
        stderr(&output).contains("both SBOMs from stdin")
            || stderr(&output).contains("only one '-'"),
        "expected a two-stdin rejection message, got: {}",
        stderr(&output)
    );
}

/// Parse + diff the orphaned 10 MB CycloneDX fixture end to end. Ignored by
/// default (slow, large fixture excluded from the published crate); run with
/// `cargo test --test cli_suite stdin_input_tests -- --ignored`.
#[test]
#[ignore = "large fixture; run explicitly"]
fn parse_and_diff_large_fixture() {
    let Some(path) = large_fixture() else {
        // The fixture is excluded from the published crate, so skip when absent.
        eprintln!("large fixture not present; skipping");
        return;
    };

    let sbom = sbom_tools::parsers::parse_sbom(&path).expect("large fixture should parse");
    assert!(
        sbom.component_count() > 100,
        "expected a large component set, got {}",
        sbom.component_count()
    );

    // Diff the document against itself: a valid no-op diff exercises the engine
    // on a realistic, large input.
    let config = sbom_tools::config::DiffConfigBuilder::new()
        .old_path(path.clone())
        .new_path(path.clone())
        .build()
        .expect("diff config should build");
    let other = sbom_tools::parsers::parse_sbom(&path).expect("second parse should succeed");
    let result = sbom_tools::pipeline::compute_diff(&config, &sbom, &other)
        .expect("self-diff should succeed");
    assert_eq!(
        result.summary.total_changes, 0,
        "self-diff should report no changes"
    );
}
