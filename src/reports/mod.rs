//! Report generation for diff results.
//!
//! This module provides multiple output formats for SBOM diff results:
//! - JSON: Structured data for programmatic integration
//! - SARIF: CI/CD security dashboard integration
//! - Markdown: Human-readable documentation
//! - HTML: Interactive stakeholder reports
//! - Side-by-side: Terminal diff output like difftastic
//! - Summary: Compact shell-friendly output
//! - Table: Aligned tabular terminal output
//!
//! # Security
//!
//! The `escape` module provides utilities for safe output generation.
//! All user-controllable data (component names, versions, etc.) should
//! be escaped before embedding in HTML or Markdown reports.

pub mod analyst;
mod audit;
mod compliance_json;
pub mod csaf;
mod csv;
pub mod escape;
mod graph_changes;
mod html;
mod json;
mod markdown;
pub mod oscal;
mod quality_json;
mod rule_catalog_json;
mod sarif;
pub mod sbomqs_compat;
mod sidebyside;
pub mod streaming;
mod summary;
mod tool;
mod types;

pub use audit::AssessedSbom;
pub use compliance_json::{
    COMPLIANCE_JSON_SCHEMA, generate_compliance_json, generate_compliance_json_at,
};
pub use csaf::{CsafEmitOptions, emit_csaf};
pub use csv::CsvReporter;
pub use html::HtmlReporter;
pub use json::JsonReporter;
pub use markdown::MarkdownReporter;
pub use quality_json::{QUALITY_JSON_SCHEMA, generate_quality_json, generate_quality_json_at};
pub use rule_catalog_json::{RULE_CATALOG_JSON_SCHEMA, generate_rule_catalog_json};
pub use sarif::SarifReporter;
pub use sarif::{
    DEFAULT_SARIF_MAX_RESULTS, SARIF_SCHEMA_URI, SARIF_SRCROOT, SarifArtifact,
    SarifArtifactLocation, SarifOptions, SbomLocator, generate_ai_readiness_sarif,
    generate_ai_readiness_sarif_with, generate_compliance_sarif, generate_compliance_sarif_with,
    generate_multi_compliance_sarif, generate_multi_compliance_sarif_with, generate_quality_sarif,
    generate_quality_sarif_with,
};
pub use sidebyside::SideBySideReporter;
pub use streaming::{NdjsonReportGenerator, NdjsonReporter, NdjsonWriter};
pub use summary::{SummaryReporter, TableReporter};
pub(crate) use tool::Tool;
#[cfg(any(feature = "tui", feature = "cli-headless"))]
pub(crate) use tool::to_json_with_tool;
pub use types::{MinSeverity, ReportConfig, ReportFormat, ReportMetadata, ReportType};

// Re-export traits
// Note: StreamingReporter is implemented as a blanket impl for ReportGenerator

use crate::diff::DiffResult;
use crate::model::NormalizedSbom;
use std::io::Write;
use thiserror::Error;

/// Errors that can occur during report generation
#[derive(Error, Debug)]
pub enum ReportError {
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Template error: {0}")]
    TemplateError(String),

    #[error("Invalid configuration: {0}")]
    ConfigError(String),

    #[error("Format error: {0}")]
    FormatError(#[from] std::fmt::Error),
}

/// Trait for report generators
pub trait ReportGenerator {
    /// Generate a report from diff results
    fn generate_diff_report(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<String, ReportError>;

    /// Generate a report for a single SBOM (view mode)
    fn generate_view_report(
        &self,
        sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<String, ReportError>;

    /// Write a diff report to a writer.
    ///
    /// The default builds the whole report and writes it. A reporter whose
    /// format can be written as it is produced overrides this
    /// ([`JsonReporter`], [`NdjsonReportGenerator`]), so a large report is
    /// never held in memory as one string.
    fn write_diff_report(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut dyn Write,
    ) -> Result<(), ReportError> {
        let report = self.generate_diff_report(result, old_sbom, new_sbom, config)?;
        writer.write_all(report.as_bytes())?;
        Ok(())
    }

    /// Get the format this generator produces
    fn format(&self) -> ReportFormat;
}

/// Trait for writing reports directly to a [`Write`] sink.
///
/// Every `ReportGenerator` automatically implements this trait via a blanket
/// impl over [`ReportGenerator::write_diff_report`], which writes the report
/// as it is produced where the format allows ([`JsonReporter`]) and from one
/// string otherwise. [`NdjsonReporter`] implements it directly and writes
/// record by record.
///
/// # Example
///
/// ```ignore
/// use sbom_tools::reports::{WriterReporter, JsonReporter, ReportConfig};
/// use std::io::BufWriter;
/// use std::fs::File;
///
/// let reporter = JsonReporter::new();
/// let file = File::create("report.json")?;
/// let mut writer = BufWriter::new(file);
///
/// reporter.write_diff_to(&result, &old, &new, &config, &mut writer)?;
/// ```
pub trait WriterReporter {
    /// Write a diff report to a writer.
    ///
    /// Implementations may buffer the full report or write incrementally
    /// depending on the reporter type.
    fn write_diff_to<W: Write>(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError>;

    /// Write a view report to a writer.
    fn write_view_to<W: Write>(
        &self,
        sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError>;

    /// Get the format this reporter produces
    fn format(&self) -> ReportFormat;
}

/// Backwards-compatible alias for `WriterReporter`.
#[deprecated(since = "0.2.0", note = "Renamed to WriterReporter for clarity")]
pub trait StreamingReporter: WriterReporter {}

/// Blanket implementation of `WriterReporter` for any `ReportGenerator`.
///
/// A diff report goes through [`ReportGenerator::write_diff_report`]: as it
/// is produced for a reporter that overrides it, and from one string in
/// memory for the rest. A view report is built in memory, then written.
impl<T: ReportGenerator> WriterReporter for T {
    fn write_diff_to<W: Write>(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError> {
        self.write_diff_report(result, old_sbom, new_sbom, config, writer)
    }

    fn write_view_to<W: Write>(
        &self,
        sbom: &NormalizedSbom,
        config: &ReportConfig,
        writer: &mut W,
    ) -> Result<(), ReportError> {
        let report = self.generate_view_report(sbom, config)?;
        writer.write_all(report.as_bytes())?;
        Ok(())
    }

    fn format(&self) -> ReportFormat {
        ReportGenerator::format(self)
    }
}

#[allow(deprecated)]
impl<T: WriterReporter> StreamingReporter for T {}

/// Create a report generator for the given format
#[must_use]
pub fn create_reporter(format: ReportFormat) -> Box<dyn ReportGenerator> {
    create_reporter_with_options(format, true)
}

/// Create a report generator with color control
#[must_use]
pub fn create_reporter_with_options(
    format: ReportFormat,
    use_color: bool,
) -> Box<dyn ReportGenerator> {
    match format {
        ReportFormat::Auto | ReportFormat::Summary => {
            if use_color {
                Box::new(SummaryReporter::new())
            } else {
                Box::new(SummaryReporter::new().no_color())
            }
        }
        ReportFormat::Json | ReportFormat::Tui => Box::new(JsonReporter::new()), // TUI uses JSON internally
        ReportFormat::Sarif => Box::new(SarifReporter::new()),
        ReportFormat::OscalJson => Box::new(JsonReporter::new()),
        ReportFormat::Markdown => Box::new(MarkdownReporter::new()),
        ReportFormat::Html => Box::new(HtmlReporter::new()),
        ReportFormat::SideBySide => {
            if use_color {
                Box::new(SideBySideReporter::new())
            } else {
                Box::new(SideBySideReporter::new().no_colors())
            }
        }
        ReportFormat::Table => {
            if use_color {
                Box::new(TableReporter::new())
            } else {
                Box::new(TableReporter::new().no_color())
            }
        }
        ReportFormat::Csv => Box::new(CsvReporter::new()),
        ReportFormat::Ndjson => Box::new(NdjsonReportGenerator::new()),
        // sbomqs-json is a `quality`-command format (rendered by
        // `reports::sbomqs_compat`, gated by QUALITY_OUTPUT_FORMATS); the
        // diff/view pipeline has no sbomqs renderer, so it takes the same
        // structured-JSON fallback as OscalJson.
        ReportFormat::SbomqsJson => Box::new(JsonReporter::new()),
    }
}

// The demo diff these tests render is the TUI's.
#[cfg(all(test, feature = "tui"))]
mod factory_tests {
    use super::{ReportConfig, ReportFormat, create_reporter_with_options};
    use crate::diff::{DiffEngine, DiffResult};
    use crate::model::NormalizedSbom;
    use crate::parsers::parse_sbom_str;

    fn demo_diff() -> (DiffResult, NormalizedSbom, NormalizedSbom) {
        let old = parse_sbom_str(include_str!("../../tests/fixtures/demo-old.cdx.json"))
            .expect("demo-old fixture must parse");
        let new = parse_sbom_str(include_str!("../../tests/fixtures/demo-new.cdx.json"))
            .expect("demo-new fixture must parse");
        let result = DiffEngine::new()
            .diff(&old, &new)
            .expect("demo diff must succeed");
        (result, old, new)
    }

    /// The factory must honour `use_color` for EVERY colored format.
    ///
    /// The `SideBySide` arm used to ignore the flag and hand back a colored
    /// reporter, so `--no-color`, `NO_COLOR=1`, and redirecting to a file all
    /// still emitted ANSI escapes — the reporter's own `no_colors()` builder
    /// was simply never called.
    #[test]
    fn colorable_formats_honour_use_color_false() {
        let (diff, old, new) = demo_diff();
        let config = ReportConfig::default();

        for format in [
            ReportFormat::SideBySide,
            ReportFormat::Summary,
            ReportFormat::Table,
        ] {
            let report = create_reporter_with_options(format, false)
                .generate_diff_report(&diff, &old, &new, &config)
                .expect("report generation must succeed");
            assert!(
                !report.contains('\u{1b}'),
                "{format:?} emitted ANSI escapes with use_color=false"
            );
        }
    }

    /// The colored path still works — the fix must not disable colors outright.
    #[test]
    fn side_by_side_still_colors_when_enabled() {
        let (diff, old, new) = demo_diff();
        let report = create_reporter_with_options(ReportFormat::SideBySide, true)
            .generate_diff_report(&diff, &old, &new, &ReportConfig::default())
            .expect("report generation must succeed");
        assert!(
            report.contains('\u{1b}'),
            "side-by-side must still color when use_color=true"
        );
    }
}
