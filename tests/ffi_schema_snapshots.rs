mod common;

use common::ffi_helpers::{consume_result, into_c_string};
use sbom_tools::ffi::{
    SbomToolsScoringProfile, sbom_tools_abi_version_json, sbom_tools_detect_format_json,
    sbom_tools_diff_sboms_json, sbom_tools_parse_sbom_path_json, sbom_tools_rule_catalog_json,
    sbom_tools_score_sbom_json, sbom_tools_score_sbom_with_options_json, sbom_tools_validate_json,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

fn assert_required_keys(payload: &str, required: &[String]) {
    let value: serde_json::Value = serde_json::from_str(payload).expect("ABI JSON should be valid");
    let object = value
        .as_object()
        .expect("ABI response should be a JSON object");
    for key in required {
        assert!(
            object.contains_key(key),
            "ABI payload is missing required key '{key}': {payload}"
        );
    }
}

#[test]
fn abi_contract_snapshots_are_enforced() {
    let contract_path = fixture_path("abi/contract_required_keys.json");
    let contract_raw =
        std::fs::read_to_string(contract_path).expect("snapshot fixture should exist");
    let contract: HashMap<String, HashMap<String, Vec<String>>> =
        serde_json::from_str(&contract_raw).expect("snapshot fixture should parse");

    let abi_version = consume_result(sbom_tools_abi_version_json()).expect("ABI version payload");
    assert_required_keys(&abi_version, &contract["abi_version_json"]["required_keys"]);

    let detect_input = into_c_string(r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#);
    let detection = consume_result(unsafe { sbom_tools_detect_format_json(detect_input.as_ptr()) })
        .expect("detected format payload");
    assert_required_keys(
        &detection,
        &contract["detected_format_json"]["required_keys"],
    );

    let old_path = into_c_string(fixture_path("demo-old.cdx.json").to_string_lossy().as_ref());
    let new_path = into_c_string(fixture_path("demo-new.cdx.json").to_string_lossy().as_ref());
    let old_payload = consume_result(unsafe { sbom_tools_parse_sbom_path_json(old_path.as_ptr()) })
        .expect("old normalized SBOM payload");
    let new_payload = consume_result(unsafe { sbom_tools_parse_sbom_path_json(new_path.as_ptr()) })
        .expect("new normalized SBOM payload");

    assert_required_keys(
        &old_payload,
        &contract["normalized_sbom_json"]["required_keys"],
    );

    let old_payload_c = into_c_string(&old_payload);
    let new_payload_c = into_c_string(&new_payload);
    let diff_payload = consume_result(unsafe {
        sbom_tools_diff_sboms_json(old_payload_c.as_ptr(), new_payload_c.as_ptr())
    })
    .expect("diff payload");
    assert_required_keys(
        &diff_payload,
        &contract["diff_result_json"]["required_keys"],
    );

    let quality_payload = consume_result(unsafe {
        sbom_tools_score_sbom_json(
            new_payload_c.as_ptr(),
            SbomToolsScoringProfile::Standard as u32,
        )
    })
    .expect("quality payload");
    assert_required_keys(
        &quality_payload,
        &contract["quality_report_json"]["required_keys"],
    );

    let options = into_c_string(r#"{"as_of": "2027-01-01"}"#);
    let raw = into_c_string(
        &std::fs::read_to_string(fixture_path("demo-new.cdx.json")).expect("fixture readable"),
    );
    let envelope =
        consume_result(unsafe { sbom_tools_validate_json(raw.as_ptr(), options.as_ptr()) })
            .expect("compliance envelope payload");
    assert_required_keys(
        &envelope,
        &contract["compliance_envelope_json"]["required_keys"],
    );

    let filter = into_c_string("{}");
    let catalog = consume_result(unsafe { sbom_tools_rule_catalog_json(filter.as_ptr()) })
        .expect("rule catalogue payload");
    assert_required_keys(&catalog, &contract["rule_catalog_json"]["required_keys"]);

    let score_report = consume_result(unsafe {
        sbom_tools_score_sbom_with_options_json(raw.as_ptr(), options.as_ptr())
    })
    .expect("score report payload");
    assert_required_keys(
        &score_report,
        &contract["score_report_json"]["required_keys"],
    );
}

#[test]
fn c_header_signatures_snapshot_is_enforced() {
    let header = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/bindings/swift/Sources/CSbomTools/include/sbom_tools.h"
    ))
    .expect("header should exist");

    // Normalize line wraps and indentation so multi-line C prototypes match
    // their full single-line signatures (return type, name, and every parameter).
    let normalized = header
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace("( ", "(")
        .replace(" )", ")");

    let expected = std::fs::read_to_string(fixture_path("abi/header_signatures.txt"))
        .expect("header signatures snapshot should exist");

    for signature in expected.lines().filter(|line| !line.trim().is_empty()) {
        assert!(
            normalized.contains(signature),
            "Header is missing expected full signature: {signature}"
        );
    }
}

/// `convert --to normalized` must emit exactly the bytes the ABI returns for
/// the same input (issue #366): both go through
/// `serialization::NormalizedSbomPayload`, and this pins that they stay
/// wired to the same serializer.
#[test]
fn cli_normalized_payload_is_byte_identical_to_abi_payload() {
    for name in ["demo-new.cdx.json", "cyclonedx/cbom-1.6.cdx.json"] {
        let path = fixture_path(name);
        let c_path = into_c_string(path.to_string_lossy().as_ref());
        let abi = consume_result(unsafe { sbom_tools_parse_sbom_path_json(c_path.as_ptr()) })
            .expect("ABI normalized payload");

        let sbom = sbom_tools::parse_sbom(&path).expect("parse fixture");
        let (cli, _) = sbom_tools::serialization::emit(
            &sbom,
            sbom_tools::serialization::EmitTarget::Normalized,
        )
        .expect("emit normalized");

        assert_eq!(cli, abi, "{name}: CLI and ABI normalized payloads diverged");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The C header against the library
// ─────────────────────────────────────────────────────────────────────────────
//
// The header is written by hand, and `abi/header_signatures.txt` is a second
// hand-written list. Neither is checked against what the library exports, so
// an export added, renamed or given another parameter in Rust left both
// green. These read `src/ffi.rs` and compare.

const HEADER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/bindings/swift/Sources/CSbomTools/include/sbom_tools.h"
);
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/ffi.rs");

/// The text without `/* */` and `//` comments.
fn without_comments(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = rest[start..]
            .find("*/")
            .map_or("", |end| &rest[start + end + 2..]);
    }
    out.push_str(rest);
    out.lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// A function as `name -> (return type, [(parameter name, parameter type)])`,
/// the types in C spelling.
type Functions = std::collections::BTreeMap<String, (String, Vec<(String, String)>)>;

/// The C spelling of a Rust type of the ABI.
fn c_type(rust: &str) -> &'static str {
    match rust.trim() {
        "*const c_char" => "const char *",
        "u32" => "uint32_t",
        "SbomToolsStringResult" => "SbomToolsStringResult",
        "" => "void",
        other => panic!("src/ffi.rs exports a type this test does not know: {other}"),
    }
}

fn rust_exports() -> Functions {
    let source = without_comments(&std::fs::read_to_string(SOURCE).expect("src/ffi.rs"));
    let mut functions = Functions::new();
    for chunk in source.split("#[unsafe(no_mangle)]").skip(1) {
        let chunk = chunk.trim_start();
        let declaration = chunk
            .strip_prefix("pub unsafe extern \"C\" fn ")
            .or_else(|| chunk.strip_prefix("pub extern \"C\" fn "))
            .expect("an export is a pub extern \"C\" fn");
        let (name, rest) = declaration.split_once('(').expect("a parameter list");
        let (parameters, rest) = rest.split_once(')').expect("the list ends");
        let returns = rest
            .split_once('{')
            .expect("a body")
            .0
            .trim()
            .trim_start_matches("->");
        let parameters = parameters
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (name, rust) = p.split_once(':').expect("name: type");
                (
                    name.trim().trim_start_matches("mut ").to_string(),
                    c_type(rust).to_string(),
                )
            })
            .collect();
        functions.insert(name.to_string(), (c_type(returns).to_string(), parameters));
    }
    functions
}

fn header_declarations() -> Functions {
    let header = without_comments(&std::fs::read_to_string(HEADER).expect("header"));
    let mut functions = Functions::new();
    for statement in header.split(';') {
        let statement = statement.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some((before, after)) = statement.split_once('(') else {
            continue;
        };
        let Some((returns, name)) = before.rsplit_once(' ') else {
            continue;
        };
        if !name.starts_with("sbom_tools_") {
            continue;
        }
        let parameters = after
            .trim_end_matches(')')
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != "void")
            .map(|p| {
                let at = p
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .expect("type name");
                let ty = p[..=at].trim();
                // The profile is an enum in the header and a number in Rust:
                // the same thing to a C compiler.
                let ty = if ty == "SbomToolsScoringProfile" {
                    "uint32_t"
                } else {
                    ty
                };
                (p[at + 1..].to_string(), ty.to_string())
            })
            .collect();
        functions.insert(name.to_string(), (returns.trim().to_string(), parameters));
    }
    functions
}

#[test]
fn the_c_header_declares_what_the_library_exports() {
    let (rust, header) = (rust_exports(), header_declarations());
    assert!(rust.len() >= 10, "the exports were not found: {rust:?}");
    assert_eq!(
        rust.keys().collect::<Vec<_>>(),
        header.keys().collect::<Vec<_>>(),
        "the functions of src/ffi.rs (left) and of the header (right)"
    );
    for (name, exported) in &rust {
        assert_eq!(
            exported, &header[name],
            "{name}: src/ffi.rs (left) and the header (right)"
        );
    }
}

/// An enum's members as `(UPPER_SNAKE name, value)`.
fn rust_enum(source: &str, name: &str) -> Vec<(String, u32)> {
    let body = source
        .split_once(&format!("pub enum {name} {{"))
        .unwrap_or_else(|| panic!("{name} not in src/ffi.rs"))
        .1
        .split_once('}')
        .expect("the enum ends")
        .0;
    body.split(',')
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .map(|member| {
            let (variant, value) = member.split_once('=').expect("Variant = n");
            let mut upper = String::new();
            for (i, c) in variant.trim().chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    upper.push('_');
                }
                upper.push(c.to_ascii_uppercase());
            }
            (upper, value.trim().parse().expect("a number"))
        })
        .collect()
}

fn header_enum(header: &str, name: &str, prefix: &str) -> Vec<(String, u32)> {
    let body = header
        .split_once(&format!("typedef enum {name} {{"))
        .unwrap_or_else(|| panic!("{name} not in the header"))
        .1
        .split_once('}')
        .expect("the enum ends")
        .0;
    body.split(',')
        .map(str::trim)
        .filter(|member| !member.is_empty())
        .map(|member| {
            let (constant, value) = member.split_once('=').expect("CONSTANT = n");
            let constant = constant.trim();
            (
                constant
                    .strip_prefix(prefix)
                    .unwrap_or_else(|| panic!("{constant} does not start with {prefix}"))
                    .to_string(),
                value.trim().parse().expect("a number"),
            )
        })
        .collect()
}

#[test]
fn the_c_header_has_the_librarys_enum_values() {
    let source = without_comments(&std::fs::read_to_string(SOURCE).expect("src/ffi.rs"));
    let header = without_comments(&std::fs::read_to_string(HEADER).expect("header"));
    for (name, prefix) in [
        ("SbomToolsErrorCode", "SBOM_TOOLS_ERROR_"),
        ("SbomToolsScoringProfile", "SBOM_TOOLS_PROFILE_"),
    ] {
        let rust = rust_enum(&source, name);
        assert!(rust.len() >= 7, "{name}: {rust:?}");
        assert_eq!(
            rust,
            header_enum(&header, name, prefix),
            "{name}: src/ffi.rs (left) and the header (right)"
        );
    }
    // The numbers the library accepts are the ones the enum lists.
    for (i, profile) in sbom_tools::ffi::SbomToolsScoringProfile::ALL
        .into_iter()
        .enumerate()
    {
        assert_eq!(profile as u32, u32::try_from(i).expect("small"));
        assert_eq!(
            sbom_tools::ffi::SbomToolsScoringProfile::from_abi(profile as u32),
            Some(profile)
        );
    }
    assert_eq!(sbom_tools::ffi::SbomToolsScoringProfile::from_abi(7), None);
}
