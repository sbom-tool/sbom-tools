//! NDJSON report output: one JSON record per line.
//!
//! The writer sends each record to the output as it is made, so a report
//! is never held in memory as a whole. Each line is a complete JSON object
//! with a `type` field, which suits `jq`, `grep` and line-by-line readers.
//!
//! The JSON report (`-o json`) is one document with one layout and is also
//! written as it is produced; see [`JsonReporter`](super::JsonReporter).
//!
//! # Example
//!
//! ```ignore
//! use sbom_tools::reports::streaming::NdjsonWriter;
//! use std::io::BufWriter;
//! use std::fs::File;
//!
//! let file = File::create("components.ndjson")?;
//! let mut writer = BufWriter::new(file);
//! let mut ndjson = NdjsonWriter::new(&mut writer);
//! ndjson.write_diff_components(&result)?;
//! ```

use super::{ReportConfig, ReportError, ReportFormat, ReportGenerator, ReportType, WriterReporter};
use crate::diff::DiffResult;
use crate::model::NormalizedSbom;
use crate::utils::time::TimestampExt as _;
use jiff::Timestamp;
use serde::Serialize;
use std::io::Write;

// ============================================================================
// NDJSON Writer (Newline-Delimited JSON)
// ============================================================================

/// Writer for Newline-Delimited JSON (NDJSON) format.
///
/// NDJSON is ideal for streaming large datasets where each line is a
/// complete JSON object. This allows easy processing with tools like
/// `jq`, `grep`, or streaming parsers.
pub struct NdjsonWriter<'w, W: Write> {
    writer: &'w mut W,
    flush_interval: usize,
    items_written: usize,
}

impl<'w, W: Write> NdjsonWriter<'w, W> {
    /// Create a new NDJSON writer.
    pub const fn new(writer: &'w mut W) -> Self {
        Self {
            writer,
            flush_interval: 100,
            items_written: 0,
        }
    }

    /// Set the flush interval.
    #[must_use]
    pub fn with_flush_interval(mut self, interval: usize) -> Self {
        self.flush_interval = interval.max(1);
        self
    }

    /// Write a single item as a JSON line.
    pub fn write_item<T: Serialize>(&mut self, item: &T) -> Result<(), ReportError> {
        let json = serde_json::to_string(item)
            .map_err(|e| ReportError::SerializationError(e.to_string()))?;
        self.writer.write_all(json.as_bytes())?;
        self.writer.write_all(b"\n")?;

        self.items_written += 1;
        if self.items_written.is_multiple_of(self.flush_interval) {
            self.writer.flush()?;
        }

        Ok(())
    }

    /// Write a tagged item (with a type field).
    pub fn write_tagged<T: Serialize>(&mut self, tag: &str, item: &T) -> Result<(), ReportError> {
        #[derive(Serialize)]
        struct Tagged<'a, T> {
            #[serde(rename = "type")]
            type_: &'a str,
            data: &'a T,
        }

        let tagged = Tagged {
            type_: tag,
            data: item,
        };
        self.write_item(&tagged)
    }

    /// Write all components from a diff result.
    pub fn write_diff_components(&mut self, result: &DiffResult) -> Result<(), ReportError> {
        for comp in &result.components.added {
            self.write_tagged("component_added", comp)?;
        }
        for comp in &result.components.removed {
            self.write_tagged("component_removed", comp)?;
        }
        for comp in &result.components.modified {
            let tag = if comp.change_type == crate::diff::ChangeType::Unchanged {
                "component_unchanged"
            } else {
                "component_modified"
            };
            self.write_tagged(tag, comp)?;
        }
        self.writer.flush()?;
        Ok(())
    }

    /// Write all vulnerabilities from a diff result.
    pub fn write_diff_vulnerabilities(&mut self, result: &DiffResult) -> Result<(), ReportError> {
        for vuln in &result.vulnerabilities.introduced {
            self.write_tagged("vulnerability_introduced", vuln)?;
        }
        for vuln in &result.vulnerabilities.resolved {
            self.write_tagged("vulnerability_resolved", vuln)?;
        }
        for vuln in &result.vulnerabilities.persistent {
            self.write_tagged("vulnerability_persistent", vuln)?;
        }
        self.writer.flush()?;
        Ok(())
    }

    /// Write a complete diff report in NDJSON format.
    ///
    /// The first line is metadata, then components, then vulnerabilities.
    pub fn write_diff_report(
        &mut self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<(), ReportError> {
        // Write metadata as first line
        let metadata = NdjsonMetadata {
            type_: "metadata",
            tool: "sbom-tools",
            version: env!("CARGO_PKG_VERSION"),
            generated_at: Timestamp::now().to_rfc3339(),
            old_sbom_format: old_sbom.document.format.to_string(),
            new_sbom_format: new_sbom.document.format.to_string(),
            old_component_count: old_sbom.component_count(),
            new_component_count: new_sbom.component_count(),
        };
        self.write_item(&metadata)?;

        // Write summary
        let summary = NdjsonSummary {
            type_: "summary",
            total_changes: result.summary.total_changes,
            components_added: result.summary.components_added,
            components_removed: result.summary.components_removed,
            components_modified: result.summary.components_modified,
            components_renamed: result.summary.components_renamed,
            vulnerabilities_introduced: result.summary.vulnerabilities_introduced,
            vulnerabilities_resolved: result.summary.vulnerabilities_resolved,
            graph_changes: result.graph_summary.as_ref().map(|s| s.total_changes),
            semantic_score: result.semantic_score,
        };
        self.write_item(&summary)?;

        // Write components
        if config.includes(ReportType::Components) {
            self.write_diff_components(result)?;
        }

        // Write ML metric regressions
        for reg in &result.ml_regressions {
            self.write_tagged("ml_regression", reg)?;
        }

        // Write vulnerabilities
        if config.includes(ReportType::Vulnerabilities) {
            self.write_diff_vulnerabilities(result)?;
        }

        // Write dependencies
        if config.includes(ReportType::Dependencies) {
            for dep in &result.dependencies.added {
                self.write_tagged("dependency_added", dep)?;
            }
            for dep in &result.dependencies.removed {
                self.write_tagged("dependency_removed", dep)?;
            }
            // The graph changes of `--graph-diff`
            for change in &result.graph_changes {
                self.write_tagged("graph_change", change)?;
            }
        }

        // Write licenses
        if config.includes(ReportType::Licenses) {
            for lic in &result.licenses.new_licenses {
                self.write_tagged("license_new", lic)?;
            }
            for lic in &result.licenses.removed_licenses {
                self.write_tagged("license_removed", lic)?;
            }
        }

        self.writer.flush()?;
        Ok(())
    }

    /// Get the number of items written.
    #[must_use]
    pub const fn items_written(&self) -> usize {
        self.items_written
    }
}

// ============================================================================
// NDJSON Reporter Implementation
// ============================================================================

/// A streaming NDJSON reporter.
#[derive(Default)]
pub struct NdjsonReporter;

impl NdjsonReporter {
    /// Create a new NDJSON reporter.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl WriterReporter for NdjsonReporter {
    fn write_diff_to<W: Write>(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError> {
        let mut ndjson = NdjsonWriter::new(writer);
        ndjson.write_diff_report(result, old_sbom, new_sbom, config)
    }

    fn write_view_to<W: Write>(
        &self,
        sbom: &NormalizedSbom,
        _config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError> {
        #[derive(Serialize)]
        struct ViewMetadata<'a> {
            #[serde(rename = "type")]
            type_: &'a str,
            tool: &'a str,
            version: &'a str,
            format: String,
            component_count: usize,
        }

        #[derive(Serialize)]
        struct ComponentLine<'a> {
            #[serde(rename = "type")]
            type_: &'a str,
            name: &'a str,
            version: Option<&'a str>,
            ecosystem: Option<String>,
            component_type: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            ml_model: Option<&'a crate::model::MlModelInfo>,
            #[serde(skip_serializing_if = "Option::is_none")]
            dataset: Option<&'a crate::model::DatasetInfo>,
        }

        let mut ndjson = NdjsonWriter::new(writer);

        // Write metadata
        let metadata = ViewMetadata {
            type_: "metadata",
            tool: "sbom-tools",
            version: env!("CARGO_PKG_VERSION"),
            format: sbom.document.format.to_string(),
            component_count: sbom.component_count(),
        };
        ndjson.write_item(&metadata)?;

        // Write each component
        for (_, comp) in &sbom.components {
            let line = ComponentLine {
                type_: "component",
                name: &comp.name,
                version: comp.version.as_deref(),
                ecosystem: comp
                    .ecosystem
                    .as_ref()
                    .map(std::string::ToString::to_string),
                component_type: comp.component_type.to_string(),
                ml_model: comp.ml_model.as_deref(),
                dataset: comp.dataset.as_ref(),
            };
            ndjson.write_item(&line)?;
        }

        Ok(())
    }

    fn format(&self) -> ReportFormat {
        ReportFormat::Ndjson
    }
}

/// `ReportGenerator` adapter for [`NdjsonReporter`].
///
/// [`NdjsonReporter`] implements [`WriterReporter`] directly so it can stream
/// without buffering, which makes it incompatible with the blanket
/// `WriterReporter` impl over `ReportGenerator`. This thin wrapper bridges it
/// into the `Box<dyn ReportGenerator>` world used by `create_reporter`: a
/// diff report goes to a writer record by record
/// ([`ReportGenerator::write_diff_report`]), and the `generate_*` methods
/// collect the same records into a `String`.
#[derive(Default)]
pub struct NdjsonReportGenerator;

impl NdjsonReportGenerator {
    /// Create a new NDJSON report generator.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ReportGenerator for NdjsonReportGenerator {
    fn generate_diff_report(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut buf = Vec::new();
        NdjsonReporter::new().write_diff_to(result, old_sbom, new_sbom, config, &mut buf)?;
        String::from_utf8(buf).map_err(|e| ReportError::SerializationError(e.to_string()))
    }

    fn write_diff_report(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
        mut writer: &mut dyn Write,
    ) -> Result<(), ReportError> {
        NdjsonReporter::new().write_diff_to(result, old_sbom, new_sbom, config, &mut writer)
    }

    fn generate_view_report(
        &self,
        sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut buf = Vec::new();
        NdjsonReporter::new().write_view_to(sbom, config, &mut buf)?;
        String::from_utf8(buf).map_err(|e| ReportError::SerializationError(e.to_string()))
    }

    fn format(&self) -> ReportFormat {
        ReportFormat::Ndjson
    }
}

// ============================================================================
// Helper Types
// ============================================================================

#[derive(Serialize)]
struct NdjsonMetadata<'a> {
    #[serde(rename = "type")]
    type_: &'a str,
    tool: &'a str,
    version: &'a str,
    generated_at: String,
    old_sbom_format: String,
    new_sbom_format: String,
    old_component_count: usize,
    new_component_count: usize,
}

#[derive(Serialize)]
struct NdjsonSummary<'a> {
    #[serde(rename = "type")]
    type_: &'a str,
    total_changes: usize,
    components_added: usize,
    components_removed: usize,
    components_modified: usize,
    /// How many of `components_modified` pair two components whose names
    /// differ.
    components_renamed: usize,
    vulnerabilities_introduced: usize,
    vulnerabilities_resolved: usize,
    /// How many graph changes `--graph-diff` found. Omitted when the run
    /// did not diff the graphs.
    #[serde(skip_serializing_if = "Option::is_none")]
    graph_changes: Option<usize>,
    semantic_score: f64,
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ndjson_writer_item() {
        let mut buffer = Vec::new();
        let mut writer = NdjsonWriter::new(&mut buffer);

        #[derive(Serialize)]
        struct TestItem {
            name: String,
            value: i32,
        }

        let item = TestItem {
            name: "test".to_string(),
            value: 42,
        };
        writer.write_item(&item).unwrap();

        let output = String::from_utf8(buffer).unwrap();
        assert!(output.contains("\"name\":\"test\""));
        assert!(output.contains("\"value\":42"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn test_ndjson_writer_tagged() {
        let mut buffer = Vec::new();
        let mut writer = NdjsonWriter::new(&mut buffer);

        writer.write_tagged("test_type", &42).unwrap();

        let output = String::from_utf8(buffer).unwrap();
        assert!(output.contains("\"type\":\"test_type\""));
        assert!(output.contains("\"data\":42"));
    }

    #[test]
    fn test_ndjson_reporter_implements_writer_reporter() {
        let reporter = NdjsonReporter::new();
        assert_eq!(WriterReporter::format(&reporter), ReportFormat::Ndjson);
    }

    #[test]
    fn test_ndjson_report_generator_reports_ndjson_format() {
        let generator = NdjsonReportGenerator::new();
        assert_eq!(ReportGenerator::format(&generator), ReportFormat::Ndjson);
    }

    #[test]
    fn test_ndjson_report_generator_view_yields_ndjson_lines() {
        use crate::model::NormalizedSbom;

        let sbom = NormalizedSbom::default();
        let config = ReportConfig::default();
        let generator = NdjsonReportGenerator::new();
        let report = generator
            .generate_view_report(&sbom, &config)
            .expect("view report should render");

        let first = report.lines().next().expect("at least one NDJSON line");
        let value: serde_json::Value =
            serde_json::from_str(first).expect("first line should be valid json");
        assert_eq!(value["type"], "metadata");
    }

    #[test]
    fn test_ndjson_writer_items_counted() {
        let mut buffer = Vec::new();
        let mut writer = NdjsonWriter::new(&mut buffer);

        writer.write_item(&1).unwrap();
        writer.write_item(&2).unwrap();
        writer.write_item(&3).unwrap();

        assert_eq!(writer.items_written(), 3);
    }
}
