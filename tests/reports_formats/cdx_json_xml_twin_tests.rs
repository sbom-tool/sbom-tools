//! A CycloneDX document says the same as JSON and as XML.
//!
//! Documents are generated from a fixed sequence of bytes and written both
//! ways (`tests/common/cdx_twin.rs`); the two must load to the same SBOM.
//! The fuzz target `fuzz_cyclonedx_json_vs_xml` runs the same comparison on
//! the fuzzer's bytes.

#[path = "../common/cdx_twin.rs"]
mod cdx_twin;

/// A fixed sequence of bytes (xorshift), so the documents are the same on
/// every run.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

#[test]
fn the_json_and_the_xml_of_a_document_load_to_the_same_sbom() {
    let mut differences = Vec::new();
    for seed in 0..600 {
        let document = cdx_twin::document(&bytes(seed, 400));
        if let Err(difference) = cdx_twin::compare(&document) {
            differences.push(format!("seed {seed}: {difference}"));
        }
    }
    // The kinds of difference, by the path they are at.
    let mut kinds: Vec<String> = differences
        .iter()
        .map(|d| {
            let first = d.lines().next().unwrap_or_default();
            let path = first.split(": ").nth(1).unwrap_or(first);
            path.chars().filter(|c| !c.is_ascii_digit()).collect()
        })
        .collect();
    kinds.sort();
    let total = kinds.len();
    kinds.dedup();
    assert!(
        differences.is_empty(),
        "{total} of 600 documents differ, in {} ways:\n{}\n\nthe first:\n{}",
        kinds.len(),
        kinds.join("\n"),
        differences[0]
    );
}

/// An empty input is a document too, and so is every short one.
#[test]
fn every_input_gives_a_document() {
    for len in 0..40 {
        let document = cdx_twin::document(&bytes(7, len));
        let (json, xml) = (cdx_twin::to_json(&document), cdx_twin::to_xml(&document));
        assert!(sbom_tools::parsers::parse_sbom_str(&json).is_ok(), "{json}");
        assert!(sbom_tools::parsers::parse_sbom_str(&xml).is_ok(), "{xml}");
    }
}

/// The comparison is worth something only if it sees a field that one of
/// the two encodings lacks: each of these, taken out of the XML alone, is a
/// difference.
#[test]
fn a_field_missing_from_one_encoding_is_a_difference() {
    let removals: [(&str, &str); 7] = [
        ("<copyright>", "</copyright>"),
        ("<published>", "</published>"),
        ("<updated>", "</updated>"),
        ("<description>", "</description>"),
        ("<supplier>", "</supplier>"),
        ("<hashes>", "</hashes>"),
        ("<properties>", "</properties>"),
    ];
    for (open, close) in removals {
        let mut seen = false;
        for seed in 0..200 {
            let document = cdx_twin::document(&bytes(seed, 400));
            let (json, xml) = (cdx_twin::to_json(&document), cdx_twin::to_xml(&document));
            let (Some(start), Some(end)) = (xml.find(open), xml.find(close)) else {
                continue;
            };
            if end < start {
                continue;
            }
            let without = format!("{}{}", &xml[..start], &xml[end + close.len()..]);
            assert!(
                cdx_twin::compare_texts(&json, &without).is_err(),
                "seed {seed}: the XML without its first {open} loads to the same SBOM"
            );
            seen = true;
            break;
        }
        assert!(seen, "no generated document has {open}");
    }
    // An acknowledgement dropped from the XML alone, too.
    let mut seen = false;
    for seed in 0..200 {
        let document = cdx_twin::document(&bytes(seed, 400));
        let (json, xml) = (cdx_twin::to_json(&document), cdx_twin::to_xml(&document));
        if !xml.contains(r#" acknowledgement="concluded""#) {
            continue;
        }
        let without = xml.replace(r#" acknowledgement="concluded""#, "");
        assert!(
            cdx_twin::compare_texts(&json, &without).is_err(),
            "seed {seed}"
        );
        seen = true;
        break;
    }
    assert!(seen, "no generated document has a concluded licence");

    // A composition that says more than "unknown", turned around in the
    // XML alone.
    let mut seen = false;
    for seed in 0..200 {
        let document = cdx_twin::document(&bytes(seed, 400));
        let (json, xml) = (cdx_twin::to_json(&document), cdx_twin::to_xml(&document));
        if xml.matches("<aggregate>").count() != 1 || !xml.contains("<aggregate>complete<") {
            continue;
        }
        let turned = xml.replace("<aggregate>complete<", "<aggregate>incomplete<");
        assert!(
            cdx_twin::compare_texts(&json, &turned).is_err(),
            "seed {seed}"
        );
        seen = true;
        break;
    }
    assert!(seen, "no generated document declares itself complete");
}
