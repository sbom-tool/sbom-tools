#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/common/cdx_twin.rs"]
mod cdx_twin;

// A CycloneDX document says the same as JSON and as XML.
//
// The input spells a document (components with licences, hashes,
// references, properties, suppliers and nested components, dependencies,
// vulnerabilities, compositions); it is written both ways and the two must
// load to the same SBOM. The JSON and the XML reader are two sets of
// structs over one model, so a field one of them does not read shows up
// here as a difference.
//
// `tests/reports_formats/cdx_json_xml_twin_tests.rs` runs the same comparison on a fixed
// sequence of inputs.
fuzz_target!(|data: &[u8]| {
    let document = cdx_twin::document(data);
    if let Err(difference) = cdx_twin::compare(&document) {
        panic!("{difference}");
    }
});
