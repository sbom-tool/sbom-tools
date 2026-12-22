//! Integration tests for the multi-SBOM query command.

use sbom_tools::cli::{QueryFilter, run_query};
use sbom_tools::config::{EnrichmentConfig, OutputConfig, QueryConfig};
use sbom_tools::reports::ReportFormat;
use std::path::{Path, PathBuf};

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

fn base_config(paths: Vec<PathBuf>) -> QueryConfig {
    QueryConfig {
        sbom_paths: paths,
        output: OutputConfig {
            format: ReportFormat::Json,
            file: None,
            report_types: sbom_tools::reports::ReportType::All,
            no_color: true,
            streaming: None,
            export_template: None,
            sarif_base: None,
            sarif_category: None,
            sarif_max_results: None,
            cra_violations: false,
            sla_days: sbom_tools::diff::SlaPolicy::default(),
        },
        enrichment: EnrichmentConfig::default(),
        limit: None,
        group_by_sbom: false,
    }
}

#[test]
fn test_query_pattern_across_fixtures() {
    let config = base_config(vec![
        fixture_path("demo-old.cdx.json"),
        fixture_path("demo-new.cdx.json"),
    ]);
    // Write to a temp file so we can inspect the output
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());

    let filter = QueryFilter {
        pattern: Some("lodash".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    assert_eq!(
        matches.len(),
        2,
        "lodash appears in both SBOMs with different versions"
    );
    assert!(matches.iter().all(|m| m["name"] == "lodash"));
    assert_eq!(result["sboms_searched"], 2);
}

#[test]
fn test_query_ecosystem_filter() {
    let config = base_config(vec![
        fixture_path("demo-old.cdx.json"),
        fixture_path("demo-new.cdx.json"),
    ]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());

    let filter = QueryFilter {
        ecosystem: Some("npm".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    // All components in demo fixtures are npm
    assert!(matches.len() > 10);
    assert!(matches.iter().all(|m| m["ecosystem"] == "npm"));
}

#[test]
fn test_query_version_range_filter() {
    let config = base_config(vec![
        fixture_path("demo-old.cdx.json"),
        fixture_path("demo-new.cdx.json"),
    ]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());

    let filter = QueryFilter {
        name: Some("lodash".to_string()),
        version: Some("<4.17.21".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    assert_eq!(
        matches.len(),
        1,
        "only lodash 4.17.20 should match <4.17.21"
    );
    assert_eq!(matches[0]["version"], "4.17.20");
}

/// "Which log4j-core is below 2.17.0?" missed `2.14`, `2.0-beta9` and
/// `2.15.0-rc1`: the first two are no semver, and semver leaves a pre-release
/// out of a range that names none. The answer read as "not affected".
#[test]
fn a_version_range_finds_versions_of_every_form() {
    let dir = tempfile::tempdir().expect("temp dir");
    let sbom = dir.path().join("fleet.cdx.json");
    let versions = [
        "2.0-beta9",
        "2.14",
        "2.14.1",
        "2.15.0-rc1",
        "2.17.0",
        "2.17.1.redhat-00001",
        "latest",
    ];
    let components: Vec<serde_json::Value> = versions
        .iter()
        .map(|version| {
            serde_json::json!({"type": "library", "bom-ref": version, "name": "log4j-core",
                "version": version,
                "purl": format!("pkg:maven/org.apache.logging.log4j/log4j-core@{version}")})
        })
        .collect();
    std::fs::write(
        &sbom,
        serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components})
        .to_string(),
    )
    .expect("write the SBOM");
    let query = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
            .args(["--no-color", "--no-config", "query"])
            .args(args)
            .arg(&sbom)
            .args(["-o", "json"])
            .env("RUST_LOG", "error")
            .output()
            .expect("run sbom-tools");
        let result: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("query prints JSON");
        let found: Vec<String> = result["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .map(|m| m["version"].as_str().expect("version").to_string())
            .collect();
        (
            output.status.code(),
            found,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    let (code, found, err) = query(&["--name", "log4j-core", "--version", "<2.17.0"]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(found, ["2.0-beta9", "2.14", "2.14.1", "2.15.0-rc1"]);
    assert!(
        err.contains("cannot be compared with the version of 1 component(s)")
            && err.contains("log4j-core (latest)"),
        "a version that cannot be compared is named: {err}"
    );

    let (_, found, _) = query(&["--name", "log4j-core", "--version", ">=2.17.0"]);
    assert_eq!(found, ["2.17.0", "2.17.1.redhat-00001"]);

    // The notice is about components the other filters let through.
    let (code, found, err) = query(&["--name", "logback", "--version", "<2.17.0"]);
    assert_eq!((code, found.len()), (Some(1), 0));
    assert!(!err.contains("cannot be compared"), "{err}");

    // One version is still compared as text.
    let (_, found, err) = query(&["--name", "log4j-core", "--version", "latest"]);
    assert_eq!(found, ["latest"]);
    assert!(!err.contains("cannot be compared"), "{err}");
}

#[test]
fn test_query_license_filter() {
    let config = base_config(vec![fixture_path("demo-old.cdx.json")]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());

    let filter = QueryFilter {
        license: Some("Apache".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    assert!(!matches.is_empty());
    assert!(
        matches
            .iter()
            .all(|m| m["license"].as_str().unwrap_or("").contains("Apache"))
    );
}

#[test]
fn test_query_limit() {
    let config = base_config(vec![
        fixture_path("demo-old.cdx.json"),
        fixture_path("demo-new.cdx.json"),
    ]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());
    config.limit = Some(3);

    let filter = QueryFilter {
        ecosystem: Some("npm".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    assert_eq!(matches.len(), 3);
}

#[test]
fn test_query_dedup_across_sboms() {
    let config = base_config(vec![
        fixture_path("demo-old.cdx.json"),
        fixture_path("demo-new.cdx.json"),
    ]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());

    // acme-webapp 1.0.0 appears in both SBOMs (metadata.component)
    let filter = QueryFilter {
        name: Some("acme-webapp".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    let result: serde_json::Value = serde_json::from_str(&output).expect("parse JSON");

    let matches = result["matches"].as_array().expect("matches array");
    // acme-webapp appears in both SBOMs; v1.0.0 in old, v2.0.0 in new
    for m in matches {
        assert!(m["name"].as_str().unwrap().contains("acme-webapp"));
    }
}

#[test]
fn test_query_csv_output() {
    let config = base_config(vec![fixture_path("demo-old.cdx.json")]);
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    let mut config = config;
    config.output.file = Some(tmp.path().to_path_buf());
    config.output.format = ReportFormat::Csv;

    let filter = QueryFilter {
        pattern: Some("lodash".to_string()),
        ..Default::default()
    };

    run_query(config, filter).expect("query should succeed");

    let output = std::fs::read_to_string(tmp.path()).expect("read output");
    assert!(output.starts_with("Component,Version"));
    assert!(output.contains("lodash"));
}
