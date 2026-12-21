//! One document, one result, by whichever entry point it is read: as a
//! string (`parse_sbom_str`), through a reader (`FormatDetector::parse_reader`)
//! or through the streaming parser (`StreamingParser`).
//!
//! The fuzz target `fuzz_reader_vs_string` asks the same of arbitrary input;
//! this asks it of every fixture and of damaged copies of them.

use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};

use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::{FormatDetector, StreamingParser, parse_sbom_str};
use sbom_tools::serialization::normalized_sbom_json;

/// What an entry point makes of a document: the model, or that it refused.
fn outcome<E>(result: Result<NormalizedSbom, E>) -> Option<String> {
    result
        .ok()
        .map(|sbom| normalized_sbom_json(&sbom).expect("the model serialises"))
}

/// The three entry points on one document.
fn outcomes(content: &str) -> [Option<String>; 3] {
    let by_string = outcome(parse_sbom_str(content));
    let by_reader = outcome(
        FormatDetector::new().parse_reader(BufReader::new(Cursor::new(content.to_string()))),
    );
    let by_stream = outcome(
        StreamingParser::default_config()
            .parse_str(content)
            .and_then(|mut stream| stream.collect_sbom()),
    );
    [by_string, by_reader, by_stream]
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn fixtures() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    files_under(Path::new("tests/fixtures"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter(|path| !path.components().any(|part| part.as_os_str() == "schemas"))
        .filter_map(|path| {
            let content = std::fs::read_to_string(&path).ok()?;
            Some((path, content))
        })
        .collect()
}

fn assert_agree(content: &str, what: &str) {
    let [by_string, by_reader, by_stream] = outcomes(content);
    let describe = |outcome: &Option<String>| match outcome {
        Some(json) => format!("a model of {} bytes", json.len()),
        None => "refused".to_string(),
    };
    assert!(
        by_string == by_reader,
        "{what}: as a string {}, through a reader {}",
        describe(&by_string),
        describe(&by_reader)
    );
    assert!(
        by_string == by_stream,
        "{what}: as a string {}, through the streaming parser {}",
        describe(&by_string),
        describe(&by_stream)
    );
}

#[test]
fn every_fixture_reads_the_same_by_every_entry_point() {
    let fixtures = fixtures();
    assert!(fixtures.len() > 50, "the fixtures are found");
    let mut parsed = 0;
    for (path, content) in &fixtures {
        assert_agree(content, &path.display().to_string());
        parsed += usize::from(parse_sbom_str(content).is_ok());
    }
    assert!(parsed > 50, "{parsed} fixtures parse");
}

/// The format of a document is told by keys that can come anywhere in it.
/// A reader sees the start first: a document whose telling key comes after
/// more than a buffer of other content is the same document.
#[test]
fn a_document_whose_format_key_comes_late_reads_the_same() {
    let padding = "x".repeat(40_000);
    let cyclonedx = format!(
        r#"{{"components":[{{"type":"library","name":"alpha","version":"1.0.0","description":"{padding}"}}],
"specVersion":"1.5","version":1,"bomFormat":"CycloneDX"}}"#
    );
    assert_agree(&cyclonedx, "CycloneDX with bomFormat last");
    assert!(parse_sbom_str(&cyclonedx).is_ok());

    let spdx = format!(
        r#"{{"packages":[{{"SPDXID":"SPDXRef-alpha","name":"alpha","versionInfo":"1.0.0",
"downloadLocation":"NOASSERTION","comment":"{padding}"}}],
"SPDXID":"SPDXRef-DOCUMENT","name":"doc","dataLicense":"CC0-1.0",
"documentNamespace":"https://example.com/doc",
"creationInfo":{{"created":"2026-01-01T00:00:00Z","creators":["Tool: test"]}},
"spdxVersion":"SPDX-2.3"}}"#
    );
    assert_agree(&spdx, "SPDX with spdxVersion last");
    assert!(parse_sbom_str(&spdx).is_ok());
}

/// Damaged copies: cut short, a byte dropped, a stretch repeated. Whatever
/// one entry point makes of a damaged document, the others make the same.
#[test]
fn a_damaged_document_reads_the_same_by_every_entry_point() {
    for (path, content) in fixtures() {
        if content.len() > 200_000 {
            continue;
        }
        let bytes = content.as_bytes();
        let cuts = [
            bytes.len() / 7,
            bytes.len() / 3,
            bytes.len() / 2,
            bytes.len() * 9 / 10,
        ];
        for (i, at) in cuts.into_iter().enumerate() {
            let mut damaged = Vec::with_capacity(bytes.len() + 64);
            match i {
                // Cut short.
                0 | 1 => damaged.extend_from_slice(&bytes[..at]),
                // One byte dropped.
                2 => {
                    damaged.extend_from_slice(&bytes[..at]);
                    damaged.extend_from_slice(&bytes[(at + 1).min(bytes.len())..]);
                }
                // A stretch repeated.
                _ => {
                    let end = (at + 64).min(bytes.len());
                    damaged.extend_from_slice(&bytes[..end]);
                    damaged.extend_from_slice(&bytes[at..]);
                }
            }
            let Ok(damaged) = String::from_utf8(damaged) else {
                continue;
            };
            assert_agree(
                &damaged,
                &format!("{} damaged at {at} (kind {i})", path.display()),
            );
        }
    }
}
