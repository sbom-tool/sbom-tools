//! An error about a file names it, once, and reports have no escape codes
//! outside a terminal.
//!
//! `enrich`, `tailor`, `merge` and `convert` wrote their file by themselves,
//! and a failed write said "No such file or directory" and not which. The
//! first three answered an SBOM in XML with "expected value at line 1 column
//! 1". And every failed read gave its cause twice.

use super::sandbox::{LODASH, LOG4J, Sandbox};

const XML: &str = r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components><component type="library"><name>a</name><version>1</version></component></components>
</bom>"#;
const TAG_VALUE: &str = "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\n\
                         DocumentName: a\nDocumentNamespace: https://example.com/a\n\
                         Creator: Tool: t\nCreated: 2026-01-01T00:00:00Z\n";

fn sandbox() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.sbom("a.cdx.json", &[LODASH], "");
    sandbox.sbom("b.cdx.json", &[LOG4J], "");
    sandbox.write("x.cdx.xml", XML);
    sandbox.write("t.spdx", TAG_VALUE);
    sandbox.write("notes.json", r#"{"notes":[]}"#);
    sandbox
}

/// The commands that change an SBOM and write it again.
fn changing(sbom: &str) -> Vec<Vec<&str>> {
    let mut commands = vec![
        vec!["tailor", sbom],
        vec!["merge", sbom, "b.cdx.json"],
        vec!["merge", "b.cdx.json", sbom],
    ];
    if cfg!(feature = "enrichment") {
        commands.push(vec!["enrich", sbom]);
    }
    commands
}

#[test]
fn a_failed_write_names_the_file() {
    let sandbox = sandbox();
    let mut commands = changing("a.cdx.json");
    commands.push(vec!["convert", "a.cdx.json", "--to", "spdx"]);
    commands.push(vec!["view", "a.cdx.json", "-o", "json"]);
    for mut args in commands {
        args.extend(["-O", "missing/out.json"]);
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        assert!(
            run.stderr
                .contains("Error: Failed to write output to missing/out.json"),
            "{args:?}: {}",
            run.stderr
        );
    }
    let schema = sandbox.run(&["config-schema", "-O", "missing/schema.json"]);
    assert_eq!(schema.code, Some(3));
    assert!(
        schema.stderr.contains("missing/schema.json"),
        "{}",
        schema.stderr
    );
}

/// An SBOM in another format is a valid input everywhere else, so the error
/// says what these commands need and how to get it.
#[test]
fn an_sbom_that_is_not_json_is_named_with_the_way_out() {
    let sandbox = sandbox();
    for (file, format, target) in [
        ("x.cdx.xml", "CycloneDX XML", "cyclonedx"),
        ("t.spdx", "SPDX tag-value", "spdx"),
    ] {
        for args in changing(file) {
            let run = sandbox.run(&args);
            let command = args[0];
            assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{args:?}");
            for expected in [
                format!("{file} is {format}, and `sbom-tools {command}` edits an SBOM in JSON"),
                format!("`sbom-tools convert FILE --to {target} -O NEW.json`"),
            ] {
                assert!(run.stderr.contains(&expected), "{args:?}: {}", run.stderr);
            }
        }
    }
    // The way out works.
    let converted = sandbox.run(&["convert", "x.cdx.xml", "--to", "cyclonedx", "-O", "x.json"]);
    assert_eq!(converted.code, Some(0), "{}", converted.stderr);
    let tailored = sandbox.run(&["tailor", "x.json"]);
    assert_eq!(tailored.code, Some(0), "{}", tailored.stderr);
}

/// `merge` took a JSON file that is no SBOM for one of the other format:
/// "cannot merge CycloneDX and SPDX SBOMs".
#[test]
fn a_json_file_that_is_no_sbom_is_named() {
    let sandbox = sandbox();
    let mut commands = changing("notes.json");
    commands.push(vec!["convert", "notes.json", "--to", "spdx"]);
    for args in commands {
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        assert!(
            run.stderr.contains("Parse failed for notes.json"),
            "{args:?}: {}",
            run.stderr
        );
    }
}

/// PowerShell writes a byte-order mark. Every command reads such an SBOM, and
/// the ones that edit it said "expected value at line 1 column 1".
#[test]
fn a_byte_order_mark_is_no_error() {
    let sandbox = sandbox();
    let plain = std::fs::read(sandbox.path().join("a.cdx.json")).expect("the SBOM");
    sandbox.write(
        "marked.cdx.json",
        [b"\xEF\xBB\xBF".as_slice(), &plain].concat(),
    );
    for args in changing("marked.cdx.json") {
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        assert!(run.stdout.contains("lodash"), "{args:?}");
    }
}

#[test]
fn a_file_that_cannot_be_read_is_named_with_its_cause_once() {
    let sandbox = sandbox();
    let sha256 = "0".repeat(64);
    let mut commands = vec![
        vec!["view", "gone.json"],
        vec!["tailor", "gone.json"],
        vec!["query", "x", "gone.json"],
        vec!["verify", "hash", "gone.json", "--expected", &sha256],
        vec!["verify", "hash", "a.cdx.json", "--hash-file", "gone.json"],
        vec!["verify", "audit-hashes", "gone.json"],
        vec!["license-check", "gone.json"],
    ];
    if cfg!(feature = "enrichment") {
        commands.push(vec!["vex", "status", "a.cdx.json", "--vex", "gone.json"]);
    }
    for args in commands {
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        assert!(run.stderr.contains("gone.json"), "{args:?}: {}", run.stderr);
        assert_eq!(
            run.stderr.matches("(os error").count(),
            1,
            "{args:?}: {}",
            run.stderr
        );
    }
}

/// `quality` wrote its escape codes into pipes and files, and `--no-color`
/// was the only way out.
#[test]
fn reports_have_no_escape_codes_outside_a_terminal() {
    let sandbox = sandbox();
    let aibom = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/cyclonedx/aibom-complete.cdx.json"
    );
    for args in [
        vec!["quality", "a.cdx.json", "--recommendations", "--metrics"],
        vec!["quality", aibom, "--profile", "ai-readiness"],
        vec!["view", "a.cdx.json", "-o", "summary"],
        vec!["diff", "a.cdx.json", "b.cdx.json", "-o", "table"],
        vec!["diff", "a.cdx.json", "b.cdx.json", "-o", "side-by-side"],
    ] {
        let piped = sandbox.run(&args);
        assert_eq!(piped.code, Some(0), "{args:?}: {}", piped.stderr);
        assert!(!piped.stdout.is_empty(), "{args:?}");
        assert!(!piped.stdout.contains('\u{1b}'), "{args:?}");

        let to_file = sandbox.run(&[args.as_slice(), &["-O", "report.txt"]].concat());
        assert_eq!(to_file.code, Some(0), "{args:?}: {}", to_file.stderr);
        let report = std::fs::read_to_string(sandbox.path().join("report.txt")).expect("report");
        assert!(!report.is_empty(), "{args:?}");
        assert!(!report.contains('\u{1b}'), "{args:?}");
    }
}
