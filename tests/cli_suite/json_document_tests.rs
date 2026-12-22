//! A JSON document says which version of the tool wrote it, and has one shape.
//!
//! The README promises no schema version: the layout follows the version of
//! the crate. `validate`, `rules`, `diff`, `view` and `quality` name that
//! version in their documents, and ten others did not. `validate --summary`
//! was an object for one standard and a list for two.

use super::sandbox::{LODASH, LOG4J, LOG4SHELL, Run, Sandbox};
use serde_json::Value;

fn sandbox() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.sbom_of("2026-01-01", "a.cdx.json", &[LODASH], "");
    sandbox.sbom_of("2026-02-01", "b.cdx.json", &[LODASH, LOG4J], LOG4SHELL);
    let model = r#"{"type":"machine-learning-model","bom-ref":"model","name":"model.bin","version":"1.0","hashes":[{"alg":"SHA-256","content":"9a129038d9a00aed0cf6a7ea059ca50a813449061ab87848cf1a13eafdf33b2c"}]}"#;
    sandbox.sbom("models/model.cdx.json", &[model], "");
    sandbox.write("weights/model.bin", "weights");
    sandbox.write("not-a-receipt.json", "{}");
    sandbox
}

fn json(run: &Run, what: &str) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("{what}: no JSON ({e}): {} {}", run.stdout, run.stderr))
}

/// The tool and version a document names, where the documents name it.
fn written_by(document: &Value) -> Option<(&str, &str)> {
    let tool = match &document["metadata"]["tool"] {
        Value::Null => &document["tool"],
        tool => tool,
    };
    match tool {
        // `quality` and `cra-standards-watch`
        Value::String(name) => Some((name, document["version"].as_str()?)),
        tool => Some((tool["name"].as_str()?, tool["version"].as_str()?)),
    }
}

const THIS: (&str, &str) = ("sbom-tools", env!("CARGO_PKG_VERSION"));

#[test]
fn every_json_document_names_the_version_that_wrote_it() {
    let sandbox = sandbox();
    let (a, b) = ("a.cdx.json", "b.cdx.json");
    let documents: &[(&[&str], &[&str])] = &[
        (&["diff", a, b, "-o", "json"], &["metadata", "summary"]),
        (&["view", b, "-o", "json"], &["metadata", "summary"]),
        (&["validate", b, "-o", "json"], &["schema", "results"]),
        (&["validate", b, "--summary"], &["results"]),
        (&["quality", b, "-o", "json"], &["report"]),
        (&["query", "log4j", b, "-o", "json"], &["filter", "matches"]),
        (
            &["diff-multi", a, b, "-o", "json"],
            &["baseline", "comparisons"],
        ),
        (
            &["timeline", a, b, "-o", "json"],
            &["sboms", "incremental_diffs"],
        ),
        (
            &["matrix", a, b, "-o", "json"],
            &["sboms", "similarity_scores"],
        ),
        (
            &["vex", "status", b, "-o", "json"],
            &["total_vulnerabilities", "gaps"],
        ),
        (
            &["rules", "--standard", "ntia", "-o", "json"],
            &["schema", "rules"],
        ),
        (
            &["license-check", b, "-o", "json"],
            &["passed", "violations"],
        ),
        (
            &["verify", "audit-hashes", b, "-o", "json"],
            &["total_components"],
        ),
        (
            &[
                "verify",
                "model-weights",
                "models/model.cdx.json",
                "--model-dir",
                "weights",
                "-o",
                "json",
            ],
            &["total_models"],
        ),
        (
            &["verify", "receipt", "not-a-receipt.json", "-o", "json"],
            &["valid", "error"],
        ),
        (
            &[
                "verify",
                "receipt-aggregate",
                "not-a-receipt.json",
                "--policy",
                "not-a-receipt.json",
                "-o",
                "json",
            ],
            &["valid", "error"],
        ),
        (&["cra-standards-watch", "-o", "json"], &["catalogue"]),
    ];
    for (args, keys) in documents {
        let document = json(&sandbox.run(args), &args.join(" "));
        assert_eq!(written_by(&document), Some(THIS), "{args:?}: {document}");
        // What was at the top level still is.
        for key in *keys {
            assert!(
                document.get(key).is_some(),
                "{args:?}: no {key}: {document}"
            );
        }
    }
    // One record per line: the first one says it.
    for args in [
        &["diff", a, b, "-o", "ndjson"][..],
        &["view", b, "-o", "ndjson"],
    ] {
        let run = sandbox.run(args);
        let first = run.stdout.lines().next().expect("a record");
        let first: Value = serde_json::from_str(first).expect("JSON");
        assert_eq!(first["type"], "metadata", "{args:?}");
        assert_eq!(written_by(&first), Some(THIS), "{args:?}: {first}");
    }
}

/// `results` has an entry for each standard, whatever their number, as in
/// `validate -o json`.
#[test]
fn the_compliance_summary_has_one_shape() {
    let sandbox = sandbox();
    let summary = |standards: &str| {
        let run = sandbox.run(&[
            "validate",
            "b.cdx.json",
            "--standard",
            standards,
            "--summary",
        ]);
        assert_eq!(run.stdout.lines().count(), 1, "one line: {}", run.stdout);
        json(&run, standards)
    };
    let one = summary("ntia");
    let two = summary("ntia,bsi-ai");
    assert_eq!(one["results"].as_array().map(Vec::len), Some(1), "{one}");
    assert_eq!(two["results"].as_array().map(Vec::len), Some(2), "{two}");
    // A standard has the same entry next to another as alone.
    assert_eq!(one["results"][0], two["results"][0]);
    assert_eq!(two["results"][0]["standard"], "NTIA Minimum Elements");
    assert_eq!(two["results"][1]["applicable"], false, "{two}");

    // With one standard its fields are at the top level too, where a script
    // for a badge reads them.
    let entry = one["results"][0].as_object().expect("an object");
    assert!(entry.contains_key("compliant") && entry.contains_key("score"));
    for (field, value) in entry {
        assert_eq!(&one[field], value, "{field}");
    }
    // With two there is no telling whose they would be.
    assert!(two.get("compliant").is_none(), "{two}");
}
