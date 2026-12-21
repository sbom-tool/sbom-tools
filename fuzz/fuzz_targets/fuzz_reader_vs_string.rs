#![no_main]
// The streaming parser is deprecated, and held to the same result until it
// is removed.
#![allow(deprecated)]
use std::io::{BufReader, Cursor};

use libfuzzer_sys::fuzz_target;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::{FormatDetector, StreamingParser, parse_sbom_str};

/// What an entry point makes of a document: the model, or that it refused.
fn outcome<E>(result: Result<NormalizedSbom, E>) -> Option<String> {
    result.ok().map(|sbom| {
        sbom_tools::serialization::normalized_sbom_json(&sbom).expect("the model serialises")
    })
}

// One document, one result, by whichever entry point it is read.
//
// `parse_sbom_str` decides the format on the whole text. So does the reader
// (`FormatDetector::parse_reader`), which reads the stream to its end first,
// and the streaming parser is built on the reader. A document that one of
// them loads and another refuses, or that they load to different SBOMs, is
// a defect: this target found a reader that settled the format on its first
// buffer. The first byte picks the size of the reader's buffer, so that the
// format keys fall inside and outside of what it sees first.
//
// `tests/pipeline_suite/parser_paths_tests.rs` asks the same of every fixture.
fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let Ok(content) = std::str::from_utf8(rest) else {
        return;
    };
    let capacity = [16, 256, 8 * 1024][usize::from(first) % 3];

    let by_string = outcome(parse_sbom_str(content));
    let by_reader = outcome(FormatDetector::new().parse_reader(BufReader::with_capacity(
        capacity,
        Cursor::new(content.to_string()),
    )));
    let by_stream = outcome(
        StreamingParser::default_config()
            .parse_str(content)
            .and_then(|mut stream| stream.collect_sbom()),
    );

    assert!(
        by_string == by_reader,
        "the string and the reader disagree (buffer of {capacity} bytes): string {:?}, reader {:?}",
        by_string.as_ref().map(String::len),
        by_reader.as_ref().map(String::len)
    );
    assert!(
        by_string == by_stream,
        "the string and the streaming parser disagree: string {:?}, stream {:?}",
        by_string.as_ref().map(String::len),
        by_stream.as_ref().map(String::len)
    );
});
