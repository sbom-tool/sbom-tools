//! A CycloneDX document of a later major version is not read, and no command
//! passes on it.
//!
//! CycloneDX 2.0 keeps its components under `inventories`. It was read as a
//! document with no components, so `diff --fail-on-change` of two such files
//! exited 0 with one component gone.

use super::sandbox::Sandbox;

const WITH_A: &str = r#"{"specFormat":"CycloneDX","specVersion":"2.0","version":1,
    "inventories":[{"components":[{"type":"library","bom-ref":"a","name":"a"}]}]}"#;
const WITHOUT_A: &str = r#"{"specFormat":"CycloneDX","specVersion":"2.0","version":1,
    "inventories":[{"components":[]}]}"#;
const XML: &str = r#"<?xml version="1.0"?>
    <bom xmlns="http://cyclonedx.org/schema/bom/2.0" version="1"></bom>"#;

#[test]
fn every_reading_command_exits_3() {
    let sandbox = Sandbox::new();
    let (old, new, xml) = ("old.cdx.json", "new.cdx.json", "new.cdx.xml");
    sandbox.write(old, WITH_A);
    sandbox.write(new, WITHOUT_A);
    sandbox.write(xml, XML);
    for args in [
        vec!["diff", old, new, "--fail-on-change"],
        vec!["diff", old, new, "--fail-on-crypto-regression"],
        vec!["view", old],
        vec!["quality", old],
        vec!["validate", old],
        vec!["view", xml],
    ] {
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(3), "{args:?}: {}", run.stderr);
        assert!(
            run.stderr.contains("CycloneDX 2.0 is not supported"),
            "{args:?}: {}",
            run.stderr
        );
    }
}
