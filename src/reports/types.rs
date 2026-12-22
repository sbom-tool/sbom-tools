//! Report type definitions.

use crate::model::Severity;
#[cfg(feature = "schema")]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Output format for reports
///
/// Serde names are kebab-case, matching the CLI spellings (`-o oscal-json`)
/// so a hand-written config file can use the same values the CLI documents.
/// The historical PascalCase variant names are kept as aliases so existing
/// config files (`format: Json`) keep loading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ReportFormat {
    /// The default of each command: for most, the TUI on a terminal and text
    /// otherwise
    #[default]
    #[serde(alias = "Auto")]
    Auto,
    /// Interactive TUI display
    #[serde(alias = "Tui")]
    Tui,
    /// Side-by-side terminal diff (like difftastic)
    #[cfg_attr(feature = "cli", value(alias = "side-by-side"))]
    #[serde(alias = "SideBySide")]
    SideBySide,
    /// Structured JSON output
    #[serde(alias = "Json")]
    Json,
    /// SARIF 2.1.0 for CI/CD
    #[serde(alias = "Sarif")]
    Sarif,
    /// OSCAL 1.2.3 assessment-results JSON
    #[serde(alias = "OscalJson")]
    OscalJson,
    /// Human-readable Markdown
    #[serde(alias = "Markdown")]
    Markdown,
    /// Interactive HTML report
    #[serde(alias = "Html")]
    Html,
    /// Brief summary output
    #[serde(alias = "Summary")]
    Summary,
    /// Compact table for a terminal
    #[serde(alias = "Table")]
    Table,
    /// CSV for spreadsheet import
    #[serde(alias = "Csv")]
    Csv,
    /// Newline-delimited JSON (one record per line, streaming-friendly)
    #[serde(alias = "Ndjson")]
    Ndjson,
    /// interlynk-io/sbomqs v2.1.2 `score --legacy --json`-shaped quality
    /// scores (0-10), recomputed per-feature for side-by-side comparison
    /// with sbomqs output (`quality` command only)
    #[serde(alias = "SbomqsJson")]
    SbomqsJson,
}

impl std::fmt::Display for ReportFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Tui => write!(f, "tui"),
            Self::SideBySide => write!(f, "side-by-side"),
            Self::Json => write!(f, "json"),
            Self::Sarif => write!(f, "sarif"),
            Self::OscalJson => write!(f, "oscal-json"),
            Self::Markdown => write!(f, "markdown"),
            Self::Html => write!(f, "html"),
            Self::Summary => write!(f, "summary"),
            Self::Table => write!(f, "table"),
            Self::Csv => write!(f, "csv"),
            Self::Ndjson => write!(f, "ndjson"),
            Self::SbomqsJson => write!(f, "sbomqs-json"),
        }
    }
}

/// Types of reports that can be generated
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum ReportType {
    /// All report types
    #[default]
    All,
    /// Component changes summary
    Components,
    /// Dependency changes
    Dependencies,
    /// License changes
    Licenses,
    /// Vulnerability changes
    Vulnerabilities,
}

/// Minimum severity level for filtering
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MinSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl MinSeverity {
    /// Parse severity from string. Returns None for unrecognized values.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match Severity::threshold(s)? {
            Severity::Low => Some(Self::Low),
            Severity::Medium => Some(Self::Medium),
            Severity::High => Some(Self::High),
            Severity::Critical => Some(Self::Critical),
            Severity::Info | Severity::None | Severity::Unknown => None,
        }
    }

    /// Whether this threshold keeps a vulnerability whose severity reads
    /// `severity`: a rating at or above it, or no rating at all (see
    /// [`Severity::meets_minimum`](crate::model::Severity::meets_minimum)).
    /// `info` and `none` are ratings below `low`.
    #[must_use]
    pub fn meets_threshold(&self, severity: &str) -> bool {
        let minimum = match self {
            Self::Low => Severity::Low,
            Self::Medium => Severity::Medium,
            Self::High => Severity::High,
            Self::Critical => Severity::Critical,
        };
        let Ok(severity) = severity.parse::<Severity>();
        severity.meets_minimum(&minimum)
    }
}

/// Configuration for report generation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportConfig {
    /// Which report types to include
    pub report_types: Vec<ReportType>,
    /// Maximum items per section
    pub max_items: Option<usize>,
    /// Include detailed field changes
    pub include_field_changes: bool,
    /// Title for the report
    pub title: Option<String>,
    /// Additional metadata to include
    pub metadata: ReportMetadata,
    /// Only show items with changes (filter out unchanged)
    pub only_changes: bool,
    /// Minimum severity level for vulnerability filtering
    pub min_severity: Option<MinSeverity>,
    /// Pre-computed CRA compliance for old SBOM (avoids redundant recomputation)
    #[serde(skip)]
    pub old_cra_compliance: Option<crate::quality::ComplianceResult>,
    /// Pre-computed CRA compliance for new SBOM (avoids redundant recomputation)
    #[serde(skip)]
    pub new_cra_compliance: Option<crate::quality::ComplianceResult>,
    /// Pre-computed CRA compliance for single SBOM in view mode
    #[serde(skip)]
    pub view_cra_compliance: Option<crate::quality::ComplianceResult>,
    /// How `-o sarif` renders a diff or a view: the SBOM file its results
    /// point into (the new SBOM of a diff, the SBOM of a view), the
    /// code-scanning category in place of `sbom-tools/diff/` or
    /// `sbom-tools/view/`, and the cap on the number of results.
    #[serde(skip)]
    pub sarif: crate::reports::SarifOptions,
    /// Write every CRA finding into the `cra_compliance` block of a JSON
    /// diff report, where it otherwise carries a summary.
    #[serde(default)]
    pub cra_violations: bool,
    /// The days a remediation deadline allows by severity (the
    /// `output.sla_days` config block): what dates the SLA of every
    /// vulnerability in the report.
    #[serde(default)]
    pub sla: crate::diff::SlaPolicy,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            report_types: vec![ReportType::All],
            max_items: None,
            include_field_changes: true,
            title: None,
            metadata: ReportMetadata::default(),
            only_changes: false,
            min_severity: None,
            old_cra_compliance: None,
            new_cra_compliance: None,
            view_cra_compliance: None,
            sarif: crate::reports::SarifOptions::default(),
            cra_violations: false,
            sla: crate::diff::SlaPolicy::default(),
        }
    }
}

impl ReportConfig {
    /// Create a config for all report types
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// CRA Phase 2 compliance for the old SBOM of a diff report.
    ///
    /// Returns the pre-computed [`Self::old_cra_compliance`] when populated —
    /// every first-party pipeline (the diff report stage and the TUI export)
    /// populates it with a sidecar-aware result so all output formats agree
    /// with the TUI. The bare (sidecar-less) computation only exists as a
    /// last resort for direct library callers that hand a reporter a default
    /// `ReportConfig`; it lives here, in one place, so the individual
    /// reporters cannot re-grow divergent fallback checkers.
    #[must_use]
    pub fn old_cra_compliance_or_bare(
        &self,
        old_sbom: &crate::model::NormalizedSbom,
    ) -> crate::quality::ComplianceResult {
        self.old_cra_compliance
            .clone()
            .unwrap_or_else(|| bare_cra_phase2_check(old_sbom))
    }

    /// CRA Phase 2 compliance for the new SBOM of a diff report.
    ///
    /// See [`Self::old_cra_compliance_or_bare`] for the fallback contract.
    #[must_use]
    pub fn new_cra_compliance_or_bare(
        &self,
        new_sbom: &crate::model::NormalizedSbom,
    ) -> crate::quality::ComplianceResult {
        self.new_cra_compliance
            .clone()
            .unwrap_or_else(|| bare_cra_phase2_check(new_sbom))
    }

    /// CRA Phase 2 compliance for the SBOM of a view report.
    ///
    /// See [`Self::old_cra_compliance_or_bare`] for the fallback contract.
    #[must_use]
    pub fn view_cra_compliance_or_bare(
        &self,
        sbom: &crate::model::NormalizedSbom,
    ) -> crate::quality::ComplianceResult {
        self.view_cra_compliance
            .clone()
            .unwrap_or_else(|| bare_cra_phase2_check(sbom))
    }

    /// Create a config for specific report types
    #[must_use]
    pub fn with_types(types: Vec<ReportType>) -> Self {
        Self {
            report_types: types,
            ..Default::default()
        }
    }

    /// Check if a report type should be included
    #[must_use]
    pub fn includes(&self, report_type: ReportType) -> bool {
        self.report_types.contains(&ReportType::All) || self.report_types.contains(&report_type)
    }
}

/// Last-resort CRA Phase 2 check of an empty compliance run: the wall clock,
/// no sidecar or product class.
///
/// Only reachable through the `*_or_bare` accessors on [`ReportConfig`] when a
/// caller did not pre-compute compliance. First-party pipelines never hit this:
/// they resolve the run's inputs (`--as-of`, `--cra-product-class`, the CRA
/// sidecar from the explicit flag or `<sbom>.cra.{json,yaml}` auto-discovery)
/// and populate the config fields so every output format renders the same
/// verdicts as the TUI.
fn bare_cra_phase2_check(sbom: &crate::model::NormalizedSbom) -> crate::quality::ComplianceResult {
    crate::quality::ComplianceRunConfig::new()
        .check(crate::quality::ComplianceLevel::CraPhase2, sbom)
}

/// Metadata included in reports
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportMetadata {
    /// Old SBOM file path
    pub old_sbom_path: Option<String>,
    /// New SBOM file path
    pub new_sbom_path: Option<String>,
    /// Tool version
    pub tool_version: String,
    /// Generation timestamp
    pub generated_at: Option<String>,
    /// Custom properties
    pub custom: std::collections::HashMap<String, String>,
}

impl ReportMetadata {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_format_deserializes_kebab_case_and_legacy_pascal_case() {
        // kebab-case is the canonical (CLI-matching) spelling; the historical
        // PascalCase names must keep loading so existing configs don't break.
        for (raw, expected) in [
            ("auto", ReportFormat::Auto),
            ("tui", ReportFormat::Tui),
            ("side-by-side", ReportFormat::SideBySide),
            ("oscal-json", ReportFormat::OscalJson),
            ("Auto", ReportFormat::Auto),
            ("Json", ReportFormat::Json),
            ("SideBySide", ReportFormat::SideBySide),
            ("OscalJson", ReportFormat::OscalJson),
            ("Ndjson", ReportFormat::Ndjson),
            ("sbomqs-json", ReportFormat::SbomqsJson),
            ("SbomqsJson", ReportFormat::SbomqsJson),
        ] {
            let parsed: ReportFormat = serde_json::from_str(&format!("\"{raw}\""))
                .unwrap_or_else(|e| panic!("'{raw}' must deserialize: {e}"));
            assert_eq!(parsed, expected, "'{raw}' mapped to the wrong variant");
        }
    }

    #[test]
    fn report_format_serializes_to_the_cli_spelling() {
        // Serialization, Display (CLI), and deserialization agree, so a
        // `config show`/`config check` round-trip is loss-free.
        for format in [
            ReportFormat::Auto,
            ReportFormat::Tui,
            ReportFormat::SideBySide,
            ReportFormat::Json,
            ReportFormat::Sarif,
            ReportFormat::OscalJson,
            ReportFormat::Markdown,
            ReportFormat::Html,
            ReportFormat::Summary,
            ReportFormat::Table,
            ReportFormat::Csv,
            ReportFormat::Ndjson,
            ReportFormat::SbomqsJson,
        ] {
            let serialized = serde_json::to_string(&format).unwrap();
            assert_eq!(serialized, format!("\"{format}\""));
            let round: ReportFormat = serde_json::from_str(&serialized).unwrap();
            assert_eq!(round, format);
        }
    }

    #[test]
    fn a_threshold_keeps_what_is_rated_at_or_above_it_and_what_nobody_rated() {
        let high = MinSeverity::High;
        assert!(high.meets_threshold("Critical"));
        assert!(high.meets_threshold("high"));
        assert!(!high.meets_threshold("medium"));
        // Ratings below `low`
        assert!(!MinSeverity::Low.meets_threshold("info"));
        assert!(!MinSeverity::Low.meets_threshold("None"));
        // No rating
        assert!(MinSeverity::Critical.meets_threshold("Unknown"));
        assert!(MinSeverity::Critical.meets_threshold(""));
    }
}
