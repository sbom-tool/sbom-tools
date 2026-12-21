//! One document, one result, by whichever entry point it is read: as a
//! string (`parse_sbom_str`), through a reader (`FormatDetector::parse_reader`)
//! or through the streaming parser (`StreamingParser`).
//!
//! The fuzz target `fuzz_reader_vs_string` asks the same of arbitrary input;
//! this asks it of every fixture and of damaged copies of them.

use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};

use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::{
    CycloneDxParser, FormatDetector, ParserKind, SbomParser, Spdx3Parser, SpdxParser,
    parse_sbom_str,
};
use sbom_tools::serialization::normalized_sbom_json;

/// What an entry point makes of a document: the model, or that it refused.
fn outcome<E>(result: Result<NormalizedSbom, E>) -> Option<String> {
    result
        .ok()
        .map(|sbom| normalized_sbom_json(&sbom).expect("the model serialises"))
}

/// How much of a document a reader sees before it has to say what it is
/// reading: a few bytes, a few lines, and the default of `BufReader`.
const BUFFERS: [usize; 3] = [16, 256, 8 * 1024];

/// A document through a reader whose buffer holds `capacity` bytes.
fn through_reader(content: &str, capacity: usize) -> Option<String> {
    outcome(FormatDetector::new().parse_reader(BufReader::with_capacity(
        capacity,
        Cursor::new(content.to_string()),
    )))
}

/// A document through the streaming parser: deprecated, and held to the
/// same result until it is removed.
#[allow(deprecated)]
fn through_stream(content: &str) -> Option<String> {
    outcome(
        sbom_tools::parsers::StreamingParser::default_config()
            .parse_str(content)
            .and_then(|mut stream| stream.collect_sbom()),
    )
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
    let by_string = outcome(parse_sbom_str(content));
    let describe = |outcome: &Option<String>| match outcome {
        Some(json) => format!("a model of {} bytes", json.len()),
        None => "refused".to_string(),
    };
    for capacity in BUFFERS {
        let by_reader = through_reader(content, capacity);
        assert!(
            by_string == by_reader,
            "{what}: as a string {}, through a reader with a buffer of {capacity} bytes {}",
            describe(&by_string),
            describe(&by_reader)
        );
    }
    let by_stream = through_stream(content);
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

/// What the start of a document looks like and what the whole document is
/// can differ. The whole document decides, by every entry point.
#[test]
fn a_document_is_what_the_whole_of_it_says() {
    // Found by `fuzz_reader_vs_string`: the first bytes look like the start
    // of CycloneDX XML, and the text as a whole reads as SPDX tag-value.
    let found = "\n<bom\n*\n\u{feff}l\n\0\0\0Ua\u{1}\n<bo[[[[[[\nSPDXVersion:\u{1f}m\u{3}\nte\n\n \u{b} \u{b} ";
    assert_agree(found, "the document the fuzzer found");

    // The same, written by hand: an XML start, tag-value as a whole.
    let xml_start = "<bom>\nSPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\n\
        DocumentName: doc\nDocumentNamespace: https://example.com/doc\n\
        PackageName: alpha\nSPDXID: SPDXRef-alpha\nPackageVersion: 1.0.0\n";
    assert_agree(xml_start, "an XML start, SPDX tag-value as a whole");
    assert!(
        parse_sbom_str(xml_start).is_ok(),
        "the string entry point reads it as tag-value"
    );

    // A JSON start with a CycloneDX key in its first 16 bytes; the keys that
    // follow make it SPDX.
    let json_start = r#"{"bomFormat":"x","spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
"name":"doc","dataLicense":"CC0-1.0","documentNamespace":"https://example.com/doc",
"creationInfo":{"created":"2026-01-01T00:00:00Z","creators":["Tool: test"]},
"packages":[{"SPDXID":"SPDXRef-alpha","name":"alpha","versionInfo":"1.0.0",
"downloadLocation":"NOASSERTION"}]}"#;
    assert_agree(json_start, "a CycloneDX key first, SPDX as a whole");
    let sbom = parse_sbom_str(json_start).expect("the string entry point reads it as SPDX");
    assert_eq!(sbom.components.len(), 1, "with its one package");
}

/// A document that carries the keys of two formats is refused as a string,
/// because nothing says which of the two it is. Through a reader it is the
/// same document, however few of its keys the first buffer holds.
#[test]
fn a_document_of_two_formats_is_refused_by_every_entry_point() {
    let padding = "x".repeat(40_000);
    let both = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
"components":[{{"type":"library","name":"alpha","version":"1.0.0","description":"{padding}"}}],
"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}}"#
    );
    assert!(
        parse_sbom_str(&both).is_err(),
        "the string entry point refuses a document of two formats"
    );
    assert_agree(
        &both,
        "CycloneDX keys first, SPDX keys after the first buffer",
    );
}

/// Each parser has a JSON reader of its own, for a caller that knows the
/// format and wants the document parsed straight from a stream. It reads a
/// document as the parser's string entry point does.
#[test]
fn a_parsers_json_reader_reads_what_its_string_entry_point_reads() {
    let detector = FormatDetector::new();
    let mut read = [0usize; 3];
    for (path, content) in fixtures() {
        let detection = detector.detect_from_content(&content);
        if !detection.can_parse() {
            continue;
        }
        // The readers take the bytes of a JSON document, without a BOM.
        let json = content.trim_start_matches('\u{feff}');
        let (which, by_string, by_reader) = match (detection.parser, detection.variant.as_deref()) {
            (Some(ParserKind::CycloneDx), Some("JSON")) => {
                let parser = CycloneDxParser::new();
                let by_reader = outcome(parser.parse_json_reader(json.as_bytes()));
                (0, outcome(parser.parse_str(json)), by_reader)
            }
            (Some(ParserKind::Spdx), Some("JSON")) => {
                let parser = SpdxParser::new();
                let by_reader = outcome(parser.parse_json_reader(json.as_bytes()));
                (1, outcome(parser.parse_str(json)), by_reader)
            }
            (Some(ParserKind::Spdx3), Some("JSON-LD")) => {
                let parser = Spdx3Parser::new();
                let by_reader = outcome(parser.parse_json_reader(json.as_bytes()));
                (2, outcome(parser.parse_str(json)), by_reader)
            }
            _ => continue,
        };
        assert!(
            by_string == by_reader,
            "{}: the parser's string entry point and its JSON reader disagree",
            path.display()
        );
        read[which] += usize::from(by_string.is_some());
    }
    assert!(
        read.iter().all(|&n| n > 0),
        "fixtures of each JSON format are read: {read:?}"
    );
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
