//! Configuration types for sbom-tools operations.
//!
//! Provides structured configuration for diff, view, and multi-comparison operations.

use crate::matching::FuzzyMatchConfig;
use crate::reports::{ReportFormat, ReportType};
#[cfg(feature = "schema")]
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

// ============================================================================
// Unified Application Configuration
// ============================================================================

/// Unified application configuration that can be loaded from CLI args or config files.
///
/// This is the top-level configuration struct that aggregates all configuration
/// options. It can be constructed from CLI arguments, config files, or both
/// (with CLI overriding file settings).
///
/// `deny_unknown_fields` (here and on every nested section) makes a typo'd
/// key or section a hard load error naming the offending field, instead of
/// silently dropping the user's settings while `config check` reports the
/// file as valid. This intentionally makes stale configs fail loudly
/// (matches the CRA-sidecar precedent). Because the JSON Schema is generated
/// from these types via `schemars`, `additionalProperties: false` follows
/// automatically.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    /// Matching configuration (thresholds, presets)
    pub matching: MatchingConfig,
    /// Output configuration (format, file, colors)
    pub output: OutputConfig,
    /// Filtering options
    pub filtering: FilterConfig,
    /// Behavior flags
    pub behavior: BehaviorConfig,
    /// Graph-aware diffing configuration
    pub graph_diff: GraphAwareDiffConfig,
    /// Custom matching rules configuration
    pub rules: MatchingRulesPathConfig,
    /// Ecosystem-specific rules configuration
    pub ecosystem_rules: EcosystemRulesConfig,
    /// Deprecated and without effect: no command read the block. See
    /// [`TuiConfig`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tui: Option<TuiConfig>,
    /// Compliance defaults for the `validate`/`quality` commands
    pub compliance: ComplianceConfig,
    /// Enrichment configuration (OSV, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrichment: Option<EnrichmentConfig>,
}

impl AppConfig {
    /// Create a new `AppConfig` with default values.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an `AppConfig` builder.
    pub fn builder() -> AppConfigBuilder {
        AppConfigBuilder::default()
    }
}

// ============================================================================
// Builder for AppConfig
// ============================================================================

/// Builder for constructing `AppConfig` with fluent API.
#[derive(Debug, Default)]
#[must_use]
pub struct AppConfigBuilder {
    config: AppConfig,
}

impl AppConfigBuilder {
    /// Set the fuzzy matching preset.
    pub fn fuzzy_preset(mut self, preset: FuzzyPreset) -> Self {
        self.config.matching.fuzzy_preset = preset;
        self
    }

    /// Set the matching threshold.
    pub const fn matching_threshold(mut self, threshold: f64) -> Self {
        self.config.matching.threshold = Some(threshold);
        self
    }

    /// Set the output format.
    pub const fn output_format(mut self, format: ReportFormat) -> Self {
        self.config.output.format = format;
        self
    }

    /// Set the output file.
    pub fn output_file(mut self, file: Option<PathBuf>) -> Self {
        self.config.output.file = file;
        self
    }

    /// Disable colored output.
    pub const fn no_color(mut self, no_color: bool) -> Self {
        self.config.output.no_color = no_color;
        self
    }

    /// Include unchanged components.
    pub const fn include_unchanged(mut self, include: bool) -> Self {
        self.config.matching.include_unchanged = include;
        self
    }

    /// Enable fail-on-vulnerability mode.
    pub const fn fail_on_vuln(mut self, fail: bool) -> Self {
        self.config.behavior.fail_on_vuln = fail;
        self
    }

    /// Enable fail-on-change mode.
    pub const fn fail_on_change(mut self, fail: bool) -> Self {
        self.config.behavior.fail_on_change = fail;
        self
    }

    /// Enable quiet mode.
    pub const fn quiet(mut self, quiet: bool) -> Self {
        self.config.behavior.quiet = quiet;
        self
    }

    /// Enable graph-aware diffing.
    pub fn graph_diff(mut self, enabled: bool) -> Self {
        self.config.graph_diff = if enabled {
            GraphAwareDiffConfig::enabled()
        } else {
            GraphAwareDiffConfig::default()
        };
        self
    }

    /// Set matching rules file.
    pub fn matching_rules_file(mut self, file: Option<PathBuf>) -> Self {
        self.config.rules.rules_file = file;
        self
    }

    /// Set ecosystem rules file.
    pub fn ecosystem_rules_file(mut self, file: Option<PathBuf>) -> Self {
        self.config.ecosystem_rules.config_file = file;
        self
    }

    /// Enable enrichment.
    pub fn enrichment(mut self, config: EnrichmentConfig) -> Self {
        self.config.enrichment = Some(config);
        self
    }

    /// Build the `AppConfig`.
    #[must_use]
    pub fn build(self) -> AppConfig {
        self.config
    }
}

// ============================================================================
// Config Enums
// ============================================================================

/// TUI theme name
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ThemeName {
    /// Dark theme (default)
    #[default]
    Dark,
    /// Light theme
    Light,
    /// High-contrast theme
    HighContrast,
    /// Monochrome theme (grayscale only; forced by `NO_COLOR`)
    Monochrome,
}

impl ThemeName {
    /// Get the string representation of the theme name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::HighContrast => "high-contrast",
            Self::Monochrome => "monochrome",
        }
    }
}

impl std::fmt::Display for ThemeName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ThemeName {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            "high-contrast" | "highcontrast" | "hc" => Ok(Self::HighContrast),
            "monochrome" | "mono" => Ok(Self::Monochrome),
            _ => Err(format!("unknown theme: {s}")),
        }
    }
}

/// Fuzzy matching preset
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[cfg_attr(feature = "cli-headless", derive(clap::ValueEnum))]
#[serde(rename_all = "kebab-case")]
pub enum FuzzyPreset {
    /// Strict matching (default; fewer false pairings)
    #[default]
    Strict,
    /// Balanced matching (more renames paired, some false pairings)
    Balanced,
    /// Permissive matching (fewer false negatives)
    Permissive,
    /// Strict matching on a multi-field score (name, version, ecosystem,
    /// licenses, supplier, group)
    #[cfg_attr(feature = "cli-headless", value(alias = "strict_multi"))]
    StrictMulti,
    /// Balanced matching on a multi-field score
    #[cfg_attr(feature = "cli-headless", value(alias = "balanced_multi"))]
    BalancedMulti,
    /// Another name for strict-multi
    #[cfg_attr(feature = "cli-headless", value(alias = "security_focused"))]
    SecurityFocused,
}

impl FuzzyPreset {
    /// Get the string representation of the preset.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Permissive => "permissive",
            Self::StrictMulti => "strict-multi",
            Self::BalancedMulti => "balanced-multi",
            Self::SecurityFocused => "security-focused",
        }
    }
}

impl std::str::FromStr for FuzzyPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().replace('_', "-").as_str() {
            "strict" => Ok(Self::Strict),
            "balanced" => Ok(Self::Balanced),
            "permissive" => Ok(Self::Permissive),
            "strict-multi" => Ok(Self::StrictMulti),
            "balanced-multi" => Ok(Self::BalancedMulti),
            "security-focused" => Ok(Self::SecurityFocused),
            _ => Err(format!("unknown fuzzy preset: {s}")),
        }
    }
}

impl std::fmt::Display for FuzzyPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ============================================================================
// TUI Preferences (persisted)
// ============================================================================

/// TUI preferences that persist across sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct TuiPreferences {
    /// Theme name
    pub theme: ThemeName,
    /// Last active tab in diff mode (e.g., "summary", "components")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tab: Option<String>,
    /// Last active tab in view mode (e.g., "overview", "tree")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_view_tab: Option<String>,
}

impl Default for TuiPreferences {
    fn default() -> Self {
        Self {
            theme: ThemeName::Dark,
            last_tab: None,
            last_view_tab: None,
        }
    }
}

impl TuiPreferences {
    /// Get the path to the preferences file.
    ///
    /// In the library's own tests it is a file of this test process, in
    /// the temporary folder. The tests press the keys that save the theme
    /// and the last tab and build apps that read them back, and must
    /// neither read nor rewrite the file of the person who runs them.
    #[must_use]
    pub fn config_path() -> Option<PathBuf> {
        if cfg!(test) {
            return Some(
                std::env::temp_dir()
                    .join(format!("sbom-tools-test-{}", std::process::id()))
                    .join("preferences.json"),
            );
        }
        dirs::config_dir().map(|p| p.join("sbom-tools").join("preferences.json"))
    }

    /// Load preferences from disk, or return defaults if not found.
    #[must_use]
    pub fn load() -> Self {
        Self::config_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Save preferences atomically to disk (write to a same-directory temp file
    /// and rename into place so crashes or concurrent TUI exits never truncate
    /// or corrupt `preferences.json`).
    pub fn save(&self) -> std::io::Result<()> {
        if let Some(path) = Self::config_path() {
            self.save_to_path(&path)?;
        }
        Ok(())
    }

    /// Atomically serialize and write preferences to `path`.
    fn save_to_path(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;

        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("preferences.json");
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

        if let Err(err) = std::fs::write(&tmp_path, json) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }
}

// ============================================================================
// TUI Configuration
// ============================================================================

/// The removed `tui:` block of a config file.
///
/// Deprecated and without effect. No command read any of its keys: the TUI
/// takes its theme from the preference it saves itself (the `T` key), the
/// Source tab's line numbers from its own toggle, and has no setting for
/// mouse capture or for a starting threshold. The block is still read, so
/// that the config files that have it (every file `config init` wrote) keep
/// loading, and will be removed in the next release.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct TuiConfig {
    /// Theme name
    pub theme: ThemeName,
    /// Show line numbers in code views
    pub show_line_numbers: bool,
    /// Enable mouse support
    pub mouse_enabled: bool,
    /// Initial matching threshold for TUI threshold tuning
    #[cfg_attr(feature = "schema", schemars(range(min = 0.0, max = 1.0)))]
    pub initial_threshold: f64,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            theme: ThemeName::Dark,
            show_line_numbers: true,
            mouse_enabled: true,
            initial_threshold: 0.8,
        }
    }
}

// ============================================================================
// Command-specific Configuration Types
// ============================================================================

/// Configuration for diff operations
#[derive(Debug, Clone)]
pub struct DiffConfig {
    /// Paths to compare
    pub paths: DiffPaths,
    /// Output configuration
    pub output: OutputConfig,
    /// Matching configuration
    pub matching: MatchingConfig,
    /// Filtering options
    pub filtering: FilterConfig,
    /// Behavior flags
    pub behavior: BehaviorConfig,
    /// Graph-aware diffing configuration
    pub graph_diff: GraphAwareDiffConfig,
    /// Custom matching rules configuration
    pub rules: MatchingRulesPathConfig,
    /// Ecosystem-specific rules configuration
    pub ecosystem_rules: EcosystemRulesConfig,
    /// Enrichment configuration (always defined, runtime feature check)
    pub enrichment: EnrichmentConfig,
    /// The compliance inputs both SBOMs share (`--as-of`,
    /// `--cra-product-class`). Each side adds the CRA sidecar found next to
    /// its own SBOM, so the TUI and the reports judge each side as
    /// `validate` would.
    pub compliance: crate::quality::ComplianceRunConfig,
}

/// Paths for diff operation
#[derive(Debug, Clone)]
pub struct DiffPaths {
    /// Path to old/baseline SBOM
    pub old: PathBuf,
    /// Path to new SBOM
    pub new: PathBuf,
}

/// Configuration for view operations
#[derive(Debug, Clone)]
pub struct ViewConfig {
    /// Path to SBOM file
    pub sbom_path: PathBuf,
    /// Output configuration
    pub output: OutputConfig,
    /// Whether to validate against NTIA
    pub validate_ntia: bool,
    /// Filter by minimum vulnerability severity (critical, high, medium, low)
    pub min_severity: Option<String>,
    /// Only show components with vulnerabilities
    pub vulnerable_only: bool,
    /// Filter by ecosystem
    pub ecosystem_filter: Option<String>,
    /// Exit with code 2 if vulnerabilities are present
    pub fail_on_vuln: bool,
    /// BOM profile override (auto-detected if None)
    pub bom_profile: Option<crate::model::BomProfile>,
    /// Enrichment configuration
    pub enrichment: EnrichmentConfig,
    /// Optional CRA sidecar metadata path (auto-discovered next to the SBOM
    /// when None). Supplements CRA compliance checks with manufacturer /
    /// disclosure / lifecycle fields the SBOM doesn't carry.
    pub cra_sidecar_path: Option<PathBuf>,
    /// CRA Annex III/IV product class as a CLI string (kebab-case).
    /// Sidecar `productClass` overrides this. Drives severity calibration
    /// for vendor-hash, EOL, cycles, DoC, EUCC, PSIRT, attestation checks.
    pub cra_product_class: Option<String>,
    /// Pinned evaluation clock as a CLI string (`--as-of`). The compliance
    /// checks (the TUI's compliance tab, `--validate-ntia`, the reports'
    /// CRA section) and the quality score judge this instant instead of the
    /// wall clock, as `validate --as-of` does.
    pub as_of: Option<String>,
    /// How the compliance tab's CNSA 2.0 and NIST PQC checks judge
    /// quantum-vulnerable cryptography (`--pqc-mode`; readiness when `None`),
    /// as `validate --pqc-mode` does.
    pub pqc_mode: Option<crate::quality::PqcMode>,
    /// `--pqc-profile`: whose deadlines deadline mode applies under NIST PQC.
    pub pqc_profile: Option<crate::quality::PqcProfile>,
    /// `--cnsa-category`: the CNSA 2.0 equipment category deadline mode
    /// applies.
    pub cnsa_category: Option<crate::quality::CnsaCategory>,
    /// The rule settings (`--rule`, the config file's `compliance.rules`)
    /// the compliance checks apply, as `validate --rule` does.
    pub rule_settings: crate::quality::RuleSettings,
    /// Whether the compliance checks' package rules judge components whose
    /// scope is excluded too (`--include-excluded-scope`).
    pub include_excluded_scope: bool,
}

/// Configuration for multi-diff operations
#[derive(Debug, Clone)]
pub struct MultiDiffConfig {
    /// Path to baseline SBOM
    pub baseline: PathBuf,
    /// Paths to target SBOMs
    pub targets: Vec<PathBuf>,
    /// Output configuration
    pub output: OutputConfig,
    /// Matching configuration
    pub matching: MatchingConfig,
    /// Filtering options
    pub filtering: FilterConfig,
    /// Behavior flags
    pub behavior: BehaviorConfig,
    /// Graph-aware diffing configuration
    pub graph_diff: GraphAwareDiffConfig,
    /// Custom matching rules configuration
    pub rules: MatchingRulesPathConfig,
    /// Ecosystem-specific rules configuration
    pub ecosystem_rules: EcosystemRulesConfig,
    /// Enrichment configuration
    pub enrichment: EnrichmentConfig,
}

/// Configuration for timeline analysis
#[derive(Debug, Clone)]
pub struct TimelineConfig {
    /// Paths to SBOMs in chronological order
    pub sbom_paths: Vec<PathBuf>,
    /// Output configuration
    pub output: OutputConfig,
    /// Matching configuration
    pub matching: MatchingConfig,
    /// Filtering options
    pub filtering: FilterConfig,
    /// Behavior flags
    pub behavior: BehaviorConfig,
    /// Graph-aware diffing configuration
    pub graph_diff: GraphAwareDiffConfig,
    /// Custom matching rules configuration
    pub rules: MatchingRulesPathConfig,
    /// Ecosystem-specific rules configuration
    pub ecosystem_rules: EcosystemRulesConfig,
    /// Enrichment configuration
    pub enrichment: EnrichmentConfig,
    /// The compliance inputs the compliance trend checks every SBOM with
    /// (`--as-of`, `--cra-product-class`, the PQC flags, `--rule`,
    /// `--include-excluded-scope`).
    pub compliance: crate::quality::ComplianceRunConfig,
}

/// Configuration for query operations (searching components across multiple SBOMs)
#[derive(Debug, Clone)]
pub struct QueryConfig {
    /// Paths to SBOM files to search
    pub sbom_paths: Vec<PathBuf>,
    /// Output configuration
    pub output: OutputConfig,
    /// Enrichment configuration
    pub enrichment: EnrichmentConfig,
    /// Maximum number of results to return
    pub limit: Option<usize>,
    /// Group results by SBOM source
    pub group_by_sbom: bool,
}

/// Configuration for matrix comparison
#[derive(Debug, Clone)]
pub struct MatrixConfig {
    /// Paths to SBOMs
    pub sbom_paths: Vec<PathBuf>,
    /// Output configuration
    pub output: OutputConfig,
    /// Matching configuration
    pub matching: MatchingConfig,
    /// Similarity threshold for clustering (0.0-1.0)
    pub cluster_threshold: f64,
    /// Filtering options
    pub filtering: FilterConfig,
    /// Behavior flags
    pub behavior: BehaviorConfig,
    /// Graph-aware diffing configuration
    pub graph_diff: GraphAwareDiffConfig,
    /// Custom matching rules configuration
    pub rules: MatchingRulesPathConfig,
    /// Ecosystem-specific rules configuration
    pub ecosystem_rules: EcosystemRulesConfig,
    /// Enrichment configuration
    pub enrichment: EnrichmentConfig,
}

/// Configuration for the `vex` subcommand.
#[derive(Debug, Clone)]
pub struct VexConfig {
    /// Path to SBOM file
    pub sbom_path: PathBuf,
    /// Paths to external VEX documents
    pub vex_paths: Vec<PathBuf>,
    /// Output format
    pub output_format: ReportFormat,
    /// Output file path (None for stdout)
    pub output_file: Option<PathBuf>,
    /// Suppress non-essential output
    pub quiet: bool,
    /// Only show actionable vulnerabilities (exclude NotAffected/Fixed)
    pub actionable_only: bool,
    /// Filter by VEX state
    pub filter_state: Option<String>,
    /// Enrichment configuration (for OSV/EOL before VEX overlay)
    pub enrichment: EnrichmentConfig,
}

// ============================================================================
// Sub-configuration Types
// ============================================================================

/// Output-related configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct OutputConfig {
    /// Output format
    pub format: ReportFormat,
    /// Output file path (None for stdout)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Report types to include
    pub report_types: ReportType,
    /// Disable colored output
    pub no_color: bool,
    /// Deprecated and without effect: `diff -o json` has one layout for
    /// every input. See [`StreamingConfig`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub streaming: Option<StreamingConfig>,
    /// Optional export filename template for TUI exports.
    ///
    /// Placeholders: `{date}` (YYYY-MM-DD), `{time}` (HHMMSS),
    /// `{format}` (json/md/html), `{command}` (diff/view).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_template: Option<String>,
    /// Directory the artifact URIs of `-o sarif` output are relative to
    /// (`--sarif-base`). When unset, the repository the SBOM file is in (the
    /// nearest ancestor with a `.git` entry), else the current directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif_base: Option<PathBuf>,
    /// Code-scanning category of `-o sarif` output, its
    /// `automationDetails.id` (`--sarif-category`). When unset, one per
    /// command and standard set or profile (`sbom-tools/cra/`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif_category: Option<String>,
    /// The most results one `-o sarif` run keeps (`--sarif-max-results`);
    /// `0` keeps every result. When unset, 25,000, the most GitHub code
    /// scanning accepts in a run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif_max_results: Option<usize>,
    /// Write every CRA finding of both SBOMs into `diff -o json`
    /// (`--cra-violations`). Without it the report carries the CRA summary:
    /// the verdict, the counts, and how many findings each rule and each
    /// article has.
    #[serde(default)]
    pub cra_violations: bool,
    /// The days a remediation deadline (SLA) allows after a vulnerability
    /// was published, by severity. Every report dates a deadline with them;
    /// a KEV due date always comes first. Defaults: critical 1, high 7,
    /// medium 30, low 90.
    #[serde(default)]
    pub sla_days: crate::diff::SlaPolicy,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            format: ReportFormat::Auto,
            file: None,
            report_types: ReportType::All,
            no_color: false,
            streaming: None,
            export_template: None,
            sarif_base: None,
            sarif_category: None,
            sarif_max_results: None,
            cra_violations: false,
            sla_days: crate::diff::SlaPolicy::default(),
        }
    }
}

impl OutputConfig {
    /// The SARIF options these settings ask for, without an artifact: the
    /// category (`--sarif-category`) and the cap on results
    /// (`--sarif-max-results`, else
    /// [`crate::reports::DEFAULT_SARIF_MAX_RESULTS`]).
    #[must_use]
    pub fn sarif_options(&self) -> crate::reports::SarifOptions {
        let mut options = crate::reports::SarifOptions::new().with_max_results(
            self.sarif_max_results
                .unwrap_or(crate::reports::DEFAULT_SARIF_MAX_RESULTS),
        );
        if let Some(category) = &self.sarif_category {
            options = options.with_category(category.clone());
        }
        options
    }
}

/// The removed `output.streaming` block of a config file.
///
/// It was documented as choosing when `diff -o json` switched to a second,
/// flat layout, and no command read it: the switch came from the size of
/// the inputs and from `--streaming`. The report now has one layout, so the
/// block has nothing to choose. A file that still has it keeps loading for
/// one more release, with a notice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct StreamingConfig {
    /// No effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold_bytes: Option<u64>,
    /// No effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force: Option<bool>,
    /// No effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// No effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_stdin: Option<bool>,
}

/// Matching and comparison configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct MatchingConfig {
    /// Fuzzy matching preset. Defaults to [`FuzzyPreset::Strict`].
    pub fuzzy_preset: FuzzyPreset,
    /// Custom matching threshold (overrides preset)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(range(min = 0.0, max = 1.0)))]
    pub threshold: Option<f64>,
    /// Include unchanged components in output
    pub include_unchanged: bool,
}

impl MatchingConfig {
    /// Convert preset name to `FuzzyMatchConfig`
    #[must_use]
    pub fn to_fuzzy_config(&self) -> FuzzyMatchConfig {
        let mut config =
            FuzzyMatchConfig::from_preset(self.fuzzy_preset.as_str()).unwrap_or_else(|| {
                // Enum guarantees valid preset, but from_preset may not know all variants
                FuzzyMatchConfig::default()
            });

        // Apply custom threshold if specified
        if let Some(threshold) = self.threshold {
            config = config.with_threshold(threshold);
        }

        config
    }
}

/// The matcher configuration a command runs with: the preset, the custom
/// threshold and the ecosystem-rules switch.
///
/// Every command that diffs builds its matcher here, so that a setting
/// cannot apply to one command and be ignored by another. `diff` used to be
/// the only command that applied `matching.threshold`, and no command
/// applied `ecosystem_rules.disabled`.
#[must_use]
pub fn matcher_config(
    matching: &MatchingConfig,
    ecosystem_rules: &EcosystemRulesConfig,
) -> FuzzyMatchConfig {
    let mut config = matching.to_fuzzy_config();
    if ecosystem_rules.disabled {
        config.use_ecosystem_rules = false;
    }
    config
}

/// Filtering options for diff results
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    /// Only show items with changes
    pub only_changes: bool,
    /// Minimum severity filter: critical, high, medium or low
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
    /// Exclude vulnerabilities with VEX status `not_affected` or fixed
    #[serde(alias = "exclude_vex_not_affected")]
    pub exclude_vex_resolved: bool,
    /// Exit with error if introduced vulnerabilities lack VEX statements
    pub fail_on_vex_gap: bool,
    /// Exit with code 7 when a supported ML performance metric regresses.
    pub fail_on_ml_regression: bool,
    /// Exit with code 8 when the new CBOM's cryptography is worse than the
    /// old one's: the diff lists a cryptographic downgrade.
    pub fail_on_crypto_regression: bool,
}

/// Behavior flags for diff operations
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct BehaviorConfig {
    /// Exit with code 2 if new vulnerabilities are introduced
    pub fail_on_vuln: bool,
    /// Exit with code 6 if any introduced vulnerability is in CISA's KEV catalog
    #[serde(default)]
    pub fail_on_kev: bool,
    /// Exit with code 1 if any changes detected
    pub fail_on_change: bool,
    /// Suppress non-essential output
    pub quiet: bool,
    /// Show detailed match explanations for each matched component
    pub explain_matches: bool,
    /// Recommend optimal matching threshold based on the SBOMs
    pub recommend_threshold: bool,
    /// Warn about added packages whose name is one edit away from a package
    /// the old SBOM had (`diff --warn-lookalikes`). Set from the command
    /// line only: it is not a config-file key.
    #[serde(skip)]
    pub warn_lookalikes: bool,
}

/// Graph-aware diffing configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct GraphAwareDiffConfig {
    /// Enable graph-aware diffing
    pub enabled: bool,
    /// Detect component reparenting
    pub detect_reparenting: bool,
    /// Detect depth changes
    pub detect_depth_changes: bool,
    /// Maximum depth to analyze (0 = unlimited)
    pub max_depth: u32,
    /// Minimum impact level to include in output ("low", "medium", "high", "critical")
    pub impact_threshold: Option<String>,
    /// Relationship type filter — only include edges matching these types
    /// (empty = all), in any spelling: `depends-on`, `DependsOn`, `DEPENDS_ON`
    pub relation_filter: Vec<String>,
}

impl GraphAwareDiffConfig {
    /// Create enabled graph diff options with defaults
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            enabled: true,
            detect_reparenting: true,
            detect_depth_changes: true,
            max_depth: 0,
            impact_threshold: None,
            relation_filter: Vec::new(),
        }
    }
}

/// Custom matching rules configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct MatchingRulesPathConfig {
    /// Path to matching rules YAML file
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_file: Option<PathBuf>,
    /// Dry-run mode (show what would match without applying)
    pub dry_run: bool,
}

/// Ecosystem-specific rules configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct EcosystemRulesConfig {
    /// Path to ecosystem rules configuration file
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_file: Option<PathBuf>,
    /// Disable ecosystem-specific normalization
    pub disabled: bool,
    /// Deprecated, and without effect: typosquat detection was never
    /// implemented. The key is still read, so that the config files that
    /// have it keep loading, and will be removed in the next release. Use
    /// `diff --warn-lookalikes` for look-alike package names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detect_typosquats: Option<bool>,
}

/// Compliance defaults for the commands that check compliance.
///
/// File-level defaults for the compliance-facing CLI flags. Explicit CLI
/// flags always override these values (same precedence as every other
/// section: explicit CLI > config file > built-in default). A `--rule` flag
/// wins over `rules` for its own rule; the file's other rule settings stay.
///
/// `standards`, `profile`, the rule settings and the PQC keys are stored as
/// strings and parsed through the same parsers the CLI uses
/// ([`crate::quality::StandardSelector`] / [`crate::quality::ScoringProfile`],
/// [`crate::quality::resolve_rule_id`] / [`crate::quality::RuleSetting`],
/// the `--pqc-*` value names), so every CLI spelling works in the file too;
/// invalid values are rejected at config-validation time with the list of
/// valid options.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct ComplianceConfig {
    /// Default standard(s) for `validate --standard`
    /// (e.g. `[ntia, cra, cra-phase1]`; aliases accepted)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub standards: Vec<String>,
    /// Default scoring profile for `quality --profile`; unset, a CBOM is
    /// scored with `cbom` and anything else with `standard`
    /// (e.g. `cra`; aliases accepted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Default `quality --min-score` gate (0-100)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(range(min = 0.0, max = 100.0)))]
    pub min_score: Option<f32>,
    /// Default for `validate --fail-on-warning`
    pub fail_on_warning: bool,
    /// Default for `quality --fail-on-noncompliant`
    pub fail_on_noncompliant: bool,
    /// Default CRA sidecar path (`--cra-sidecar` of `validate`, `quality`,
    /// `view` and `cra-docs`). Treated as explicitly requested: a configured
    /// sidecar that fails to load is a hard error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cra_sidecar: Option<PathBuf>,
    /// Default CRA Annex III/IV product class (`--cra-product-class`, `diff`
    /// included): default, important-class-1, important-class-2, critical
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cra_product_class: Option<String>,
    /// Rule settings (`--rule`): rule id → `off`, `info`, `warning` or
    /// `error`. Every command that checks compliance applies them; a
    /// `--rule` flag wins for its rule
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, String>,
    /// Default for `validate --fail-on`: rule ids whose findings fail the
    /// run (exit 1) whatever their severity. `--fail-on` flags add to them
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fail_on: Vec<String>,
    /// Default for `--include-excluded-scope`: the package rules judge
    /// components whose scope is excluded too
    pub include_excluded_scope: bool,
    /// Default `--pqc-mode`: readiness or deadline
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_mode: Option<String>,
    /// Default `--pqc-profile` (nist or federal); needs `pqc_mode: deadline`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pqc_profile: Option<String>,
    /// Default `--cnsa-category`; needs `pqc_mode: deadline`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnsa_category: Option<String>,
}

/// Enrichment configuration for vulnerability data sources.
///
/// This configuration is always defined regardless of the `enrichment` feature flag.
/// When the feature is disabled, the configuration is silently ignored at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(default, deny_unknown_fields)]
pub struct EnrichmentConfig {
    /// Enable enrichment (if false, no enrichment is performed)
    pub enabled: bool,
    /// Deprecated and without effect: vulnerability data comes from OSV,
    /// whatever this says. The key is still read, so that the config files
    /// that have it keep loading, and will be removed in the next release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Cache time-to-live in hours
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub cache_ttl_hours: u64,
    /// Deprecated and without effect: no source reads it. The key is still
    /// read, so that the config files that have it keep loading, and will be
    /// removed in the next release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<usize>,
    /// Cache directory for vulnerability data.
    /// The command line reads it only from a file the user chose (`--config`,
    /// or one in a folder of their own), not from one found in the working
    /// directory or the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<std::path::PathBuf>,
    /// Bypass cache and fetch fresh vulnerability data
    pub bypass_cache: bool,
    /// API timeout in seconds
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub timeout_secs: u64,
    /// Enable end-of-life detection via endoflife.date API
    pub enable_eol: bool,
    /// Enable CISA KEV (Known Exploited Vulnerabilities) enrichment
    #[serde(default)]
    pub enable_kev: bool,
    /// Enable FIRST EPSS (Exploit Prediction Scoring System) enrichment
    #[serde(default)]
    pub enable_epss: bool,
    /// Enable dependency staleness enrichment via package registries
    #[serde(default)]
    pub enable_staleness: bool,
    /// Enable HuggingFace Hub enrichment for ML-model components (injects
    /// weight hashes, task from `pipeline_tag`, license, and a staleness signal)
    #[serde(default)]
    pub enable_huggingface: bool,
    /// Paths to external VEX documents (OpenVEX format)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vex_paths: Vec<std::path::PathBuf>,
    /// OSV API base URL override (defaults to the public OSV API).
    /// The command line reads it only from a file the user chose (`--config`,
    /// or one in a folder of their own), not from one found in the working
    /// directory or the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// CISA KEV catalog URL override (defaults to the public CISA feed).
    /// Primarily a test seam for pointing the KEV enricher at a mock server.
    /// The command line reads it only from a file the user chose (`--config`,
    /// or one in a folder of their own), not from one found in the working
    /// directory or the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev_url: Option<String>,
    /// FIRST EPSS scores URL override (defaults to the public FIRST feed).
    /// Primarily a test seam for pointing the EPSS enricher at a mock server.
    /// The command line reads it only from a file the user chose (`--config`,
    /// or one in a folder of their own), not from one found in the working
    /// directory or the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss_url: Option<String>,
    /// HuggingFace Hub API base URL override (defaults to the public Hub).
    /// Primarily a test seam for pointing the HF enricher at a mock server.
    /// The command line reads it only from a file the user chose (`--config`,
    /// or one in a folder of their own), not from one found in the working
    /// directory or the repository.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub huggingface_url: Option<String>,
    /// Offline mode: never make network calls. Enrichment is served purely
    /// from cache (including TTL-expired entries, with a staleness warning).
    #[serde(default)]
    pub offline: bool,
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: None,
            cache_ttl_hours: 24,
            max_concurrent: None,
            cache_dir: None,
            bypass_cache: false,
            timeout_secs: 30,
            enable_eol: false,
            enable_kev: false,
            enable_epss: false,
            enable_staleness: false,
            enable_huggingface: false,
            vex_paths: Vec::new(),
            api_base: None,
            kev_url: None,
            epss_url: None,
            huggingface_url: None,
            offline: false,
        }
    }
}

impl EnrichmentConfig {
    /// Whether any source is switched on: OSV, KEV, EPSS, end-of-life,
    /// staleness, the HuggingFace Hub, or a VEX document.
    #[must_use]
    pub fn any_source(&self) -> bool {
        self.enabled
            || self.enable_kev
            || self.enable_epss
            || self.enable_eol
            || self.enable_staleness
            || self.enable_huggingface
            || !self.vex_paths.is_empty()
    }

    /// Create an enabled enrichment config (vulnerabilities from OSV).
    #[must_use]
    pub fn osv() -> Self {
        Self {
            enabled: true,
            ..Default::default()
        }
    }

    /// Create an enabled enrichment config with custom settings.
    #[must_use]
    pub fn with_cache_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.cache_dir = Some(dir);
        self
    }

    /// Set the cache TTL in hours.
    #[must_use]
    pub const fn with_cache_ttl_hours(mut self, hours: u64) -> Self {
        self.cache_ttl_hours = hours;
        self
    }

    /// Enable cache bypass (refresh).
    #[must_use]
    pub const fn with_bypass_cache(mut self) -> Self {
        self.bypass_cache = true;
        self
    }

    /// Set the API timeout in seconds.
    #[must_use]
    pub const fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    /// Set VEX document paths.
    #[must_use]
    pub fn with_vex_paths(mut self, paths: Vec<std::path::PathBuf>) -> Self {
        self.vex_paths = paths;
        self
    }

    /// Override the OSV API base URL.
    #[must_use]
    pub fn with_api_base(mut self, api_base: impl Into<String>) -> Self {
        self.api_base = Some(api_base.into());
        self
    }

    /// Enable CISA KEV enrichment.
    #[must_use]
    pub const fn with_kev(mut self) -> Self {
        self.enable_kev = true;
        self
    }

    /// Override the CISA KEV catalog URL (test seam).
    #[must_use]
    pub fn with_kev_url(mut self, kev_url: impl Into<String>) -> Self {
        self.kev_url = Some(kev_url.into());
        self
    }

    /// Enable FIRST EPSS enrichment.
    #[must_use]
    pub const fn with_epss(mut self) -> Self {
        self.enable_epss = true;
        self
    }

    /// Override the FIRST EPSS scores URL (test seam).
    #[must_use]
    pub fn with_epss_url(mut self, epss_url: impl Into<String>) -> Self {
        self.epss_url = Some(epss_url.into());
        self
    }

    /// Enable dependency staleness enrichment.
    #[must_use]
    pub const fn with_staleness(mut self) -> Self {
        self.enable_staleness = true;
        self
    }

    /// Enable HuggingFace Hub enrichment for ML-model components.
    #[must_use]
    pub const fn with_huggingface(mut self) -> Self {
        self.enable_huggingface = true;
        self
    }

    /// Override the HuggingFace Hub API base URL (test seam).
    #[must_use]
    pub fn with_huggingface_url(mut self, url: impl Into<String>) -> Self {
        self.huggingface_url = Some(url.into());
        self
    }

    /// Enable offline mode (serve enrichment purely from cache).
    #[must_use]
    pub const fn with_offline(mut self) -> Self {
        self.offline = true;
        self
    }
}

// ============================================================================
// Builder for DiffConfig
// ============================================================================

/// Builder for `DiffConfig`
#[derive(Debug, Default)]
pub struct DiffConfigBuilder {
    old: Option<PathBuf>,
    new: Option<PathBuf>,
    output: OutputConfig,
    matching: MatchingConfig,
    filtering: FilterConfig,
    behavior: BehaviorConfig,
    graph_diff: GraphAwareDiffConfig,
    rules: MatchingRulesPathConfig,
    ecosystem_rules: EcosystemRulesConfig,
    enrichment: EnrichmentConfig,
    compliance: crate::quality::ComplianceRunConfig,
}

impl DiffConfigBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn old_path(mut self, path: PathBuf) -> Self {
        self.old = Some(path);
        self
    }

    #[must_use]
    pub fn new_path(mut self, path: PathBuf) -> Self {
        self.new = Some(path);
        self
    }

    #[must_use]
    pub const fn output_format(mut self, format: ReportFormat) -> Self {
        self.output.format = format;
        self
    }

    #[must_use]
    pub fn output_file(mut self, file: Option<PathBuf>) -> Self {
        self.output.file = file;
        self
    }

    #[must_use]
    pub const fn report_types(mut self, types: ReportType) -> Self {
        self.output.report_types = types;
        self
    }

    #[must_use]
    pub const fn no_color(mut self, no_color: bool) -> Self {
        self.output.no_color = no_color;
        self
    }

    #[must_use]
    pub fn fuzzy_preset(mut self, preset: FuzzyPreset) -> Self {
        self.matching.fuzzy_preset = preset;
        self
    }

    #[must_use]
    pub const fn matching_threshold(mut self, threshold: Option<f64>) -> Self {
        self.matching.threshold = threshold;
        self
    }

    #[must_use]
    pub const fn include_unchanged(mut self, include: bool) -> Self {
        self.matching.include_unchanged = include;
        self
    }

    #[must_use]
    pub const fn only_changes(mut self, only: bool) -> Self {
        self.filtering.only_changes = only;
        self
    }

    #[must_use]
    pub const fn fail_on_ml_regression(mut self, fail: bool) -> Self {
        self.filtering.fail_on_ml_regression = fail;
        self
    }

    #[must_use]
    pub const fn fail_on_crypto_regression(mut self, fail: bool) -> Self {
        self.filtering.fail_on_crypto_regression = fail;
        self
    }

    #[must_use]
    pub fn min_severity(mut self, severity: Option<String>) -> Self {
        self.filtering.min_severity = severity;
        self
    }

    #[must_use]
    pub const fn fail_on_vuln(mut self, fail: bool) -> Self {
        self.behavior.fail_on_vuln = fail;
        self
    }

    #[must_use]
    pub const fn fail_on_kev(mut self, fail: bool) -> Self {
        self.behavior.fail_on_kev = fail;
        self
    }

    #[must_use]
    pub const fn fail_on_change(mut self, fail: bool) -> Self {
        self.behavior.fail_on_change = fail;
        self
    }

    #[must_use]
    pub const fn quiet(mut self, quiet: bool) -> Self {
        self.behavior.quiet = quiet;
        self
    }

    #[must_use]
    pub const fn explain_matches(mut self, explain: bool) -> Self {
        self.behavior.explain_matches = explain;
        self
    }

    #[must_use]
    pub const fn recommend_threshold(mut self, recommend: bool) -> Self {
        self.behavior.recommend_threshold = recommend;
        self
    }

    #[must_use]
    pub fn graph_diff(mut self, enabled: bool) -> Self {
        self.graph_diff = if enabled {
            GraphAwareDiffConfig::enabled()
        } else {
            GraphAwareDiffConfig::default()
        };
        self
    }

    #[must_use]
    pub fn matching_rules_file(mut self, file: Option<PathBuf>) -> Self {
        self.rules.rules_file = file;
        self
    }

    #[must_use]
    pub const fn dry_run_rules(mut self, dry_run: bool) -> Self {
        self.rules.dry_run = dry_run;
        self
    }

    #[must_use]
    pub fn ecosystem_rules_file(mut self, file: Option<PathBuf>) -> Self {
        self.ecosystem_rules.config_file = file;
        self
    }

    #[must_use]
    pub const fn disable_ecosystem_rules(mut self, disabled: bool) -> Self {
        self.ecosystem_rules.disabled = disabled;
        self
    }

    /// Warn about added packages whose name is one edit away from a package
    /// the old SBOM had.
    #[must_use]
    pub const fn warn_lookalikes(mut self, warn: bool) -> Self {
        self.behavior.warn_lookalikes = warn;
        self
    }

    #[must_use]
    pub fn enrichment(mut self, config: EnrichmentConfig) -> Self {
        self.enrichment = config;
        self
    }

    #[must_use]
    pub const fn enable_enrichment(mut self, enabled: bool) -> Self {
        self.enrichment.enabled = enabled;
        self
    }

    /// The compliance inputs both SBOMs share (see [`DiffConfig::compliance`]).
    #[must_use]
    pub fn compliance(mut self, compliance: crate::quality::ComplianceRunConfig) -> Self {
        self.compliance = compliance;
        self
    }

    pub fn build(self) -> anyhow::Result<DiffConfig> {
        let old = self
            .old
            .ok_or_else(|| anyhow::anyhow!("old path is required"))?;
        let new = self
            .new
            .ok_or_else(|| anyhow::anyhow!("new path is required"))?;

        Ok(DiffConfig {
            paths: DiffPaths { old, new },
            output: self.output,
            matching: self.matching,
            filtering: self.filtering,
            behavior: self.behavior,
            graph_diff: self.graph_diff,
            rules: self.rules,
            ecosystem_rules: self.ecosystem_rules,
            enrichment: self.enrichment,
            compliance: self.compliance,
        })
    }
}

#[cfg(test)]
mod tests {

    /// The library's own tests press the keys that save the theme and the
    /// last tab, and build apps that read them back. They used the
    /// preferences file of the person who runs them: a run of the tests
    /// rewrote that file, and what it held decided the tab an app started on.
    #[test]
    fn the_tests_keep_their_preferences_out_of_the_home_folder() {
        let path = TuiPreferences::config_path().expect("a path");
        if let Some(home_config) = dirs::config_dir() {
            assert!(
                !path.starts_with(&home_config),
                "{} is under {}",
                path.display(),
                home_config.display()
            );
        }
        assert!(path.starts_with(std::env::temp_dir()), "{}", path.display());

        // Saved and read back there, like the real file.
        let saved = TuiPreferences {
            last_view_tab: Some("quality".to_string()),
            ..TuiPreferences::load()
        };
        saved.save().expect("the test file is written");
        assert_eq!(
            TuiPreferences::load().last_view_tab.as_deref(),
            Some("quality")
        );
        TuiPreferences {
            last_view_tab: None,
            ..saved
        }
        .save()
        .expect("the test file is written");
    }

    #[test]
    fn tui_preferences_save_is_atomic_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("preferences.json");

        let first = TuiPreferences {
            theme: ThemeName::Light,
            last_tab: Some("components".to_string()),
            last_view_tab: Some("tree".to_string()),
        };
        first.save_to_path(&path).expect("first atomic save");

        let second = TuiPreferences {
            theme: ThemeName::HighContrast,
            last_tab: Some("compliance".to_string()),
            last_view_tab: Some("quality".to_string()),
        };
        second.save_to_path(&path).expect("second atomic overwrite");

        let loaded: TuiPreferences =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read saved"))
                .expect("valid json");
        assert_eq!(loaded.theme, ThemeName::HighContrast);
        assert_eq!(loaded.last_tab.as_deref(), Some("compliance"));
        assert_eq!(loaded.last_view_tab.as_deref(), Some("quality"));

        // Confirm no stray .tmp files remain in the parent directory.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1, "only preferences.json should remain");
    }
    use super::*;

    #[test]
    fn matcher_config_applies_the_threshold_and_the_ecosystem_switch() {
        let rules_on = EcosystemRulesConfig::default();
        let rules_off = EcosystemRulesConfig {
            disabled: true,
            ..EcosystemRulesConfig::default()
        };
        let preset_only = MatchingConfig::default();
        let custom = MatchingConfig {
            threshold: Some(0.5),
            ..MatchingConfig::default()
        };

        let plain = matcher_config(&preset_only, &rules_on);
        assert!(plain.use_ecosystem_rules);
        assert!((plain.threshold - FuzzyMatchConfig::default().threshold).abs() < f64::EPSILON);

        assert!((matcher_config(&custom, &rules_on).threshold - 0.5).abs() < f64::EPSILON);
        assert!(!matcher_config(&preset_only, &rules_off).use_ecosystem_rules);
    }

    #[test]
    fn theme_name_serde_roundtrip() {
        // JSON deserialization (preferences.json format)
        let dark: ThemeName = serde_json::from_str(r#""dark""#).unwrap();
        assert_eq!(dark, ThemeName::Dark);

        let light: ThemeName = serde_json::from_str(r#""light""#).unwrap();
        assert_eq!(light, ThemeName::Light);

        let hc: ThemeName = serde_json::from_str(r#""high-contrast""#).unwrap();
        assert_eq!(hc, ThemeName::HighContrast);

        // Roundtrip
        let serialized = serde_json::to_string(&ThemeName::HighContrast).unwrap();
        assert_eq!(serialized, r#""high-contrast""#);
    }

    #[test]
    fn theme_name_from_str() {
        assert_eq!("dark".parse::<ThemeName>().unwrap(), ThemeName::Dark);
        assert_eq!("light".parse::<ThemeName>().unwrap(), ThemeName::Light);
        assert_eq!(
            "high-contrast".parse::<ThemeName>().unwrap(),
            ThemeName::HighContrast
        );
        assert_eq!("hc".parse::<ThemeName>().unwrap(), ThemeName::HighContrast);
        assert!("neon".parse::<ThemeName>().is_err());
    }

    #[test]
    fn fuzzy_preset_serde_roundtrip() {
        let presets = [
            ("strict", FuzzyPreset::Strict),
            ("balanced", FuzzyPreset::Balanced),
            ("permissive", FuzzyPreset::Permissive),
            ("strict-multi", FuzzyPreset::StrictMulti),
            ("balanced-multi", FuzzyPreset::BalancedMulti),
            ("security-focused", FuzzyPreset::SecurityFocused),
        ];

        for (json_str, expected) in presets {
            let json = format!(r#""{json_str}""#);
            let parsed: FuzzyPreset = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, expected, "failed to deserialize {json_str}");

            let serialized = serde_json::to_string(&expected).unwrap();
            assert_eq!(serialized, json, "failed to serialize {expected:?}");
        }
    }

    #[test]
    fn fuzzy_preset_from_str() {
        assert_eq!(
            "strict".parse::<FuzzyPreset>().unwrap(),
            FuzzyPreset::Strict
        );
        assert_eq!(
            "security-focused".parse::<FuzzyPreset>().unwrap(),
            FuzzyPreset::SecurityFocused
        );
        // Underscore variant accepted
        assert_eq!(
            "strict_multi".parse::<FuzzyPreset>().unwrap(),
            FuzzyPreset::StrictMulti
        );
        assert!("invalid".parse::<FuzzyPreset>().is_err());
    }

    #[test]
    fn tui_preferences_json_backward_compat() {
        // Simulates loading a preferences.json written by older version
        let old_json = r#"{"theme":"high-contrast","last_tab":"components"}"#;
        let prefs: TuiPreferences = serde_json::from_str(old_json).unwrap();
        assert_eq!(prefs.theme, ThemeName::HighContrast);
        assert_eq!(prefs.last_tab.as_deref(), Some("components"));
    }
}
