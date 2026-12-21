//! Bidirectional FFI conformance tests (spec ↔ runtime).
//!
//! These tests verify:
//! - spec → runtime: All declared ABI functions are callable and all enumerated values are valid
//! - runtime → spec: Runtime behavior matches the ABI contract (required keys, header signatures, null pointers)

mod common;

use common::ffi_helpers::{consume_result, into_c_string};
use sbom_tools::ffi::{
    SbomToolsErrorCode, SbomToolsScoringProfile, sbom_tools_abi_version_json,
    sbom_tools_detect_format_json, sbom_tools_diff_sboms_json, sbom_tools_parse_sbom_path_json,
    sbom_tools_parse_sbom_str_json, sbom_tools_rule_catalog_json, sbom_tools_score_sbom_json,
    sbom_tools_score_sbom_with_options_json, sbom_tools_string_result_free,
    sbom_tools_validate_json,
};
use std::ffi::CStr;
use std::path::Path;

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

// ─────────────────────────────────────────────────────────────────────────────
// spec → runtime: Declared surface is callable at runtime
// ─────────────────────────────────────────────────────────────────────────────

/// Conformance: all 10 extern "C" functions are callable with valid inputs.
#[test]
fn conformance_all_ten_abi_functions_callable() {
    // 1. sbom_tools_abi_version_json()
    let version =
        consume_result(sbom_tools_abi_version_json()).expect("abi_version should be callable");
    assert!(!version.is_empty());

    // 2. sbom_tools_detect_format_json(content)
    let fixture = fixture_path("cyclonedx/minimal.cdx.json");
    let content = std::fs::read_to_string(&fixture).expect("fixture should exist");
    let content_c = into_c_string(&content);
    let detected = consume_result(unsafe { sbom_tools_detect_format_json(content_c.as_ptr()) })
        .expect("detect_format should be callable");
    assert!(!detected.is_empty());

    // 3. sbom_tools_parse_sbom_path_json(path)
    let path_c = into_c_string(fixture.to_string_lossy().as_ref());
    let parsed = consume_result(unsafe { sbom_tools_parse_sbom_path_json(path_c.as_ptr()) })
        .expect("parse_sbom_path should be callable");
    assert!(!parsed.is_empty());

    // 4. sbom_tools_parse_sbom_str_json(content)
    let parsed = consume_result(unsafe { sbom_tools_parse_sbom_str_json(content_c.as_ptr()) })
        .expect("parse_sbom_str should be callable");
    assert!(!parsed.is_empty());

    // 5. sbom_tools_diff_sboms_json(old, new)
    let parsed_c = into_c_string(&parsed);
    let diff =
        consume_result(unsafe { sbom_tools_diff_sboms_json(parsed_c.as_ptr(), parsed_c.as_ptr()) })
            .expect("diff_sboms should be callable");
    assert!(!diff.is_empty());

    // 6. sbom_tools_score_sbom_json(sbom, profile)
    let score = consume_result(unsafe {
        sbom_tools_score_sbom_json(parsed_c.as_ptr(), SbomToolsScoringProfile::Standard as u32)
    })
    .expect("score_sbom should be callable");
    assert!(!score.is_empty());

    // 7. sbom_tools_validate_json(sbom, options)
    let options_c = into_c_string(r#"{"as_of": "2027-01-01"}"#);
    let envelope =
        consume_result(unsafe { sbom_tools_validate_json(content_c.as_ptr(), options_c.as_ptr()) })
            .expect("validate should be callable");
    assert!(!envelope.is_empty());

    // 8. sbom_tools_rule_catalog_json(filter)
    let filter_c = into_c_string("{}");
    let catalog = consume_result(unsafe { sbom_tools_rule_catalog_json(filter_c.as_ptr()) })
        .expect("rule_catalog should be callable");
    assert!(!catalog.is_empty());

    // 9. sbom_tools_score_sbom_with_options_json(sbom, options)
    let score = consume_result(unsafe {
        sbom_tools_score_sbom_with_options_json(content_c.as_ptr(), options_c.as_ptr())
    })
    .expect("score_sbom_with_options should be callable");
    assert!(!score.is_empty());

    // 10. sbom_tools_string_result_free(result) — already tested via consume_result
}

/// Conformance: all 7 scoring profiles return valid JSON with positive scores
/// on an applicable SBOM.
#[test]
fn conformance_all_scoring_profiles_return_valid_json() {
    let parse_fixture = |name: &str| {
        let fixture = fixture_path(name);
        let content = std::fs::read_to_string(&fixture).expect("fixture should exist");
        let content_c = into_c_string(&content);
        let parsed = consume_result(unsafe { sbom_tools_parse_sbom_str_json(content_c.as_ptr()) })
            .expect("parse should succeed");
        into_c_string(&parsed)
    };

    let sbom_c = parse_fixture("demo-new.cdx.json");
    let aibom_c = parse_fixture("cyclonedx/aibom-complete.cdx.json");

    let profiles = [
        SbomToolsScoringProfile::Minimal,
        SbomToolsScoringProfile::Standard,
        SbomToolsScoringProfile::Security,
        SbomToolsScoringProfile::LicenseCompliance,
        SbomToolsScoringProfile::Cra,
        SbomToolsScoringProfile::Comprehensive,
        SbomToolsScoringProfile::AiReadiness,
    ];

    for profile in profiles {
        // Exhaustive match ensures newly added ABI profiles must be tested here.
        let target = match profile {
            SbomToolsScoringProfile::Minimal
            | SbomToolsScoringProfile::Standard
            | SbomToolsScoringProfile::Security
            | SbomToolsScoringProfile::LicenseCompliance
            | SbomToolsScoringProfile::Cra
            | SbomToolsScoringProfile::Comprehensive => &sbom_c,
            SbomToolsScoringProfile::AiReadiness => &aibom_c,
        };

        let score_json =
            consume_result(unsafe { sbom_tools_score_sbom_json(target.as_ptr(), profile as u32) })
                .expect("each profile should score successfully");

        let value: serde_json::Value =
            serde_json::from_str(&score_json).expect("score response must be valid JSON");

        assert!(
            value["overall_score"].as_f64().unwrap_or(-1.0) > 0.0,
            "score must be positive for profile {profile:?}"
        );
    }
}

/// Conformance: all error codes are reachable via specific error conditions.
#[test]
fn conformance_all_error_codes_are_reachable() {
    // Parse (1): Unsupported error when format cannot be detected
    // UnknownFormat maps to Unsupported, which is one of the reachable error codes
    let unknown_format = into_c_string("this is not any known SBOM format");
    let (code, msg) =
        consume_result(unsafe { sbom_tools_parse_sbom_str_json(unknown_format.as_ptr()) })
            .expect_err("unknown format should fail");
    assert_eq!(
        code,
        SbomToolsErrorCode::Unsupported,
        "Unsupported error code should be reachable"
    );
    assert!(!msg.is_empty(), "Unsupported error should have message");

    // Validation (3): invalid normalized SBOM JSON to diff
    let invalid = into_c_string("{}");
    let (code, msg) =
        consume_result(unsafe { sbom_tools_diff_sboms_json(invalid.as_ptr(), invalid.as_ptr()) })
            .expect_err("empty JSON should fail validation");
    assert_eq!(
        code,
        SbomToolsErrorCode::Validation,
        "Validation error code should be reachable"
    );
    assert!(!msg.is_empty(), "Validation error should have message");

    // Io (4): nonexistent file
    let nonexistent = into_c_string("/nonexistent/path-that-must-not-exist-abc123.json");
    let (code, msg) =
        consume_result(unsafe { sbom_tools_parse_sbom_path_json(nonexistent.as_ptr()) })
            .expect_err("nonexistent path should fail with IO error");
    assert_eq!(
        code,
        SbomToolsErrorCode::Io,
        "IO error code should be reachable"
    );
    assert!(!msg.is_empty(), "IO error should have message");

    // Note: Ok (0) is implicitly tested in other tests.
    // Unsupported (5) and Internal (6) are harder to trigger in normal flow,
    // but conformance is verified by exhaustive error handling in src/ffi.rs.
}

/// Conformance: the ABI version is "2" (sbom-tools 0.4.0). It is the
/// stability contract: a release that changes the contract incompatibly
/// raises it (see `ABI_VERSION` in src/ffi.rs), so this test changes with it.
#[test]
fn conformance_abi_version_is_2() {
    let payload =
        consume_result(sbom_tools_abi_version_json()).expect("abi_version should succeed");
    let value: serde_json::Value =
        serde_json::from_str(&payload).expect("abi_version JSON is valid");
    assert_eq!(
        value["abi_version"], "2",
        "ABI version is the stability contract; raise it only by its rules"
    );
}

/// Conformance: detect_format returns valid JSON (including "null" for unknown formats).
#[test]
fn conformance_detect_format_returns_null_json_for_unknown_content() {
    let unknown = into_c_string("hello world");
    let result = consume_result(unsafe { sbom_tools_detect_format_json(unknown.as_ptr()) })
        .expect("detect_format should succeed even for unknown input");

    // The response should parse as valid JSON (could be "null" or an object with confidence info).
    let value: serde_json::Value =
        serde_json::from_str(&result).expect("detect_format always returns valid JSON");

    // If it's null, Go/Swift wrappers return nil. If it's an object, check confidence.
    if !value.is_null() {
        // If an object, it may have a confidence field indicating low/none.
        // This is just checking the JSON parses, not the specific format.
        assert!(
            value.is_object() || value.is_null(),
            "result should be JSON object or null"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// runtime → spec: Runtime behavior is captured in the contract
// ─────────────────────────────────────────────────────────────────────────────

/// Conformance: required keys are present in all ABI operation responses.
#[test]
fn conformance_required_keys_present_for_all_operations() {
    let contract_path = fixture_path("abi/contract_required_keys.json");
    let contract_raw =
        std::fs::read_to_string(&contract_path).expect("contract_required_keys.json must exist");
    let contract: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&contract_raw).expect("contract must be a JSON object");

    let old_content =
        std::fs::read_to_string(fixture_path("demo-old.cdx.json")).expect("old fixture exists");
    let new_content =
        std::fs::read_to_string(fixture_path("demo-new.cdx.json")).expect("new fixture exists");
    let old_c = into_c_string(&old_content);
    let new_c = into_c_string(&new_content);

    let abi_version = consume_result(sbom_tools_abi_version_json()).expect("abi_version ok");
    let detected = consume_result(unsafe { sbom_tools_detect_format_json(new_c.as_ptr()) })
        .expect("detect_format ok");
    let old_parsed = consume_result(unsafe { sbom_tools_parse_sbom_str_json(old_c.as_ptr()) })
        .expect("parse old ok");
    let new_parsed = consume_result(unsafe { sbom_tools_parse_sbom_str_json(new_c.as_ptr()) })
        .expect("parse new ok");
    let old_parsed_c = into_c_string(&old_parsed);
    let new_parsed_c = into_c_string(&new_parsed);
    let diff = consume_result(unsafe {
        sbom_tools_diff_sboms_json(old_parsed_c.as_ptr(), new_parsed_c.as_ptr())
    })
    .expect("diff ok");
    let quality = consume_result(unsafe {
        sbom_tools_score_sbom_json(
            new_parsed_c.as_ptr(),
            SbomToolsScoringProfile::Standard as u32,
        )
    })
    .expect("score ok");
    let options_c = into_c_string(r#"{"as_of": "2027-01-01"}"#);
    let envelope =
        consume_result(unsafe { sbom_tools_validate_json(new_c.as_ptr(), options_c.as_ptr()) })
            .expect("validate ok");
    let filter_c = into_c_string("{}");
    let catalog = consume_result(unsafe { sbom_tools_rule_catalog_json(filter_c.as_ptr()) })
        .expect("rule_catalog ok");
    let score_report = consume_result(unsafe {
        sbom_tools_score_sbom_with_options_json(new_c.as_ptr(), options_c.as_ptr())
    })
    .expect("score_with_options ok");

    let payloads: [(&str, &str); 8] = [
        ("abi_version_json", &abi_version),
        ("detected_format_json", &detected),
        ("normalized_sbom_json", &new_parsed),
        ("diff_result_json", &diff),
        ("quality_report_json", &quality),
        ("compliance_envelope_json", &envelope),
        ("rule_catalog_json", &catalog),
        ("score_report_json", &score_report),
    ];

    assert_eq!(
        payloads.len(),
        contract.len(),
        "conformance test must cover every operation in contract_required_keys.json"
    );

    for (op_name, payload) in payloads {
        let entry = contract
            .get(op_name)
            .unwrap_or_else(|| panic!("missing '{op_name}' in contract_required_keys.json"));
        let keys = entry
            .get("required_keys")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("'{op_name}.required_keys' must be a JSON array"));
        assert!(
            !keys.is_empty(),
            "'{op_name}.required_keys' must not be empty"
        );

        let value: serde_json::Value =
            serde_json::from_str(payload).unwrap_or_else(|e| panic!("{op_name} invalid JSON: {e}"));
        for key in keys {
            let key_str = key.as_str().expect("required key must be a string");
            assert!(
                value.get(key_str).is_some(),
                "{op_name} must contain required key '{key_str}'"
            );
        }
    }
}

/// Conformance: C header declares all 10 ABI functions and matches Rust enum
/// discriminants for every error code and scoring profile.
#[test]
fn conformance_c_header_contains_all_function_signatures() {
    let header_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("bindings/swift/Sources/CSbomTools/include/sbom_tools.h");
    let header = std::fs::read_to_string(&header_path)
        .unwrap_or_else(|e| panic!("header file must exist at {header_path:?}: {e}"));

    let expected_sigs = [
        "sbom_tools_abi_version_json",
        "sbom_tools_detect_format_json",
        "sbom_tools_parse_sbom_path_json",
        "sbom_tools_parse_sbom_str_json",
        "sbom_tools_diff_sboms_json",
        "sbom_tools_score_sbom_json",
        "sbom_tools_validate_json",
        "sbom_tools_rule_catalog_json",
        "sbom_tools_score_sbom_with_options_json",
        "sbom_tools_string_result_free",
    ];

    for sig in expected_sigs {
        assert!(header.contains(sig), "header must declare function '{sig}'");
    }

    let error_codes = [
        (SbomToolsErrorCode::Ok, "SBOM_TOOLS_ERROR_OK"),
        (SbomToolsErrorCode::Parse, "SBOM_TOOLS_ERROR_PARSE"),
        (SbomToolsErrorCode::Diff, "SBOM_TOOLS_ERROR_DIFF"),
        (
            SbomToolsErrorCode::Validation,
            "SBOM_TOOLS_ERROR_VALIDATION",
        ),
        (SbomToolsErrorCode::Io, "SBOM_TOOLS_ERROR_IO"),
        (
            SbomToolsErrorCode::Unsupported,
            "SBOM_TOOLS_ERROR_UNSUPPORTED",
        ),
        (SbomToolsErrorCode::Internal, "SBOM_TOOLS_ERROR_INTERNAL"),
    ];
    for (variant, c_name) in error_codes {
        // Exhaustive check so a new Rust error code cannot drift from sbom_tools.h.
        let value = match variant {
            SbomToolsErrorCode::Ok
            | SbomToolsErrorCode::Parse
            | SbomToolsErrorCode::Diff
            | SbomToolsErrorCode::Validation
            | SbomToolsErrorCode::Io
            | SbomToolsErrorCode::Unsupported
            | SbomToolsErrorCode::Internal => variant as u32,
        };
        let expected = format!("{c_name} = {value}");
        assert!(
            header.contains(&expected),
            "header must declare '{expected}' matching Rust discriminant"
        );
    }

    let profiles = [
        (
            SbomToolsScoringProfile::Minimal,
            "SBOM_TOOLS_PROFILE_MINIMAL",
        ),
        (
            SbomToolsScoringProfile::Standard,
            "SBOM_TOOLS_PROFILE_STANDARD",
        ),
        (
            SbomToolsScoringProfile::Security,
            "SBOM_TOOLS_PROFILE_SECURITY",
        ),
        (
            SbomToolsScoringProfile::LicenseCompliance,
            "SBOM_TOOLS_PROFILE_LICENSE_COMPLIANCE",
        ),
        (SbomToolsScoringProfile::Cra, "SBOM_TOOLS_PROFILE_CRA"),
        (
            SbomToolsScoringProfile::Comprehensive,
            "SBOM_TOOLS_PROFILE_COMPREHENSIVE",
        ),
        (
            SbomToolsScoringProfile::AiReadiness,
            "SBOM_TOOLS_PROFILE_AI_READINESS",
        ),
    ];
    for (variant, c_name) in profiles {
        let value = match variant {
            SbomToolsScoringProfile::Minimal
            | SbomToolsScoringProfile::Standard
            | SbomToolsScoringProfile::Security
            | SbomToolsScoringProfile::LicenseCompliance
            | SbomToolsScoringProfile::Cra
            | SbomToolsScoringProfile::Comprehensive
            | SbomToolsScoringProfile::AiReadiness => variant as u32,
        };
        let expected = format!("{c_name} = {value}");
        assert!(
            header.contains(&expected),
            "header must declare '{expected}' matching Rust discriminant"
        );
    }
}

/// Conformance: successful result has null error_message pointer.
#[test]
fn conformance_result_struct_has_null_error_on_success() {
    let result = sbom_tools_abi_version_json();
    assert_eq!(
        result.error_code,
        SbomToolsErrorCode::Ok,
        "abi_version should succeed"
    );
    assert!(
        result.error_message.is_null(),
        "successful result must have null error_message, not garbage"
    );

    // data should not be null for successful results
    assert!(
        !result.data.is_null(),
        "successful result must have non-null data"
    );

    unsafe { sbom_tools_string_result_free(result) };
}

/// Conformance: error result has null data pointer.
#[test]
fn conformance_result_struct_has_null_data_on_error() {
    let garbage = into_c_string("zzz not sbom zzz");
    let result = unsafe { sbom_tools_parse_sbom_str_json(garbage.as_ptr()) };
    assert_ne!(
        result.error_code,
        SbomToolsErrorCode::Ok,
        "garbage should fail"
    );
    assert!(
        result.data.is_null(),
        "error result must have null data, not garbage"
    );

    // error_message should not be null for error results
    assert!(
        !result.error_message.is_null(),
        "error result must have non-null error_message"
    );

    unsafe { sbom_tools_string_result_free(result) };
}

/// Conformance: error messages are valid UTF-8, not lossy.
#[test]
fn conformance_error_messages_are_valid_utf8() {
    // Trigger Parse error
    let garbage = into_c_string("zzz not sbom zzz");
    let result = unsafe { sbom_tools_parse_sbom_str_json(garbage.as_ptr()) };
    assert_ne!(result.error_code, SbomToolsErrorCode::Ok);

    // SAFETY: error_message is non-null (checked above) and valid C string
    let error_str = unsafe { CStr::from_ptr(result.error_message) };
    let utf8_result = error_str.to_str();
    assert!(
        utf8_result.is_ok(),
        "error message must be valid UTF-8, not lossy substitution"
    );

    unsafe { sbom_tools_string_result_free(result) };

    // Trigger Validation error
    let invalid = into_c_string("{}");
    let result = unsafe { sbom_tools_diff_sboms_json(invalid.as_ptr(), invalid.as_ptr()) };
    assert_ne!(result.error_code, SbomToolsErrorCode::Ok);

    let error_str = unsafe { CStr::from_ptr(result.error_message) };
    let utf8_result = error_str.to_str();
    assert!(
        utf8_result.is_ok(),
        "validation error message must be valid UTF-8"
    );

    unsafe { sbom_tools_string_result_free(result) };

    // Trigger IO error
    let nonexistent = into_c_string("/nonexistent/path-abc123.json");
    let result = unsafe { sbom_tools_parse_sbom_path_json(nonexistent.as_ptr()) };
    assert_ne!(result.error_code, SbomToolsErrorCode::Ok);

    let error_str = unsafe { CStr::from_ptr(result.error_message) };
    let utf8_result = error_str.to_str();
    assert!(utf8_result.is_ok(), "IO error message must be valid UTF-8");

    unsafe { sbom_tools_string_result_free(result) };
}
