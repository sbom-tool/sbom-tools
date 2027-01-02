//! The command line of the `sbom-tools` binary.
//!
//! This module holds its definition: the global options, the subcommands,
//! each subcommand's arguments, and the argument groups several subcommands
//! share. A group is declared once and read by one piece of code, so the
//! commands that take it accept it, and combine it with the config file,
//! identically.
//!
//! [`dispatch`] turns parsed arguments into a command's configuration and
//! runs the command.

mod dispatch;
mod output_args;
mod query_args;

pub(crate) use dispatch::run;

use crate::cli_config::{EffectiveConfig, arg_was_set_sub, resolve, resolve_bool};
use anyhow::{Context, Result};
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use output_args::{FormatParser, TableJsonArgs, output_format, warn_renamed_path_option};
use sbom_tools::{
    cli,
    config::{
        AppConfig, BehaviorConfig, DiffConfig, DiffPaths, EcosystemRulesConfig, EnrichmentConfig,
        FilterConfig, FuzzyPreset, GraphAwareDiffConfig, MatchingConfig, MatchingRulesPathConfig,
        MatrixConfig, MultiDiffConfig, OutputConfig, QueryConfig, TimelineConfig, ViewConfig,
        WatchConfig,
    },
    pipeline::exit_codes,
    quality::{ScoringProfile, StandardSelector},
    reports::{ReportFormat, ReportType},
    watch::parse_duration,
};
use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// What `--help` and `--version` say of the TUI: `with` in a build that has
/// it, `without` in a headless one.
#[cfg(feature = "tui")]
macro_rules! tui_text {
    ($with:literal, $without:literal) => {
        $with
    };
}
#[cfg(not(feature = "tui"))]
macro_rules! tui_text {
    ($with:literal, $without:literal) => {
        $without
    };
}

/// Build long version string with format support info
const fn build_long_version() -> &'static str {
    concat!(
        env!("CARGO_PKG_VERSION"),
        "\n\nSupported SBOM Formats:",
        "\n  CycloneDX: 1.4, 1.5, 1.6, 1.7 (JSON, XML)",
        "\n  SPDX:      2.2, 2.3 (JSON, tag-value), 3.0 (JSON-LD)",
        "\n\nOutput Formats:",
        "\n  ",
        tui_text!("tui, ", ""),
        "json, ndjson, sarif, oscal-json, sbomqs-json, markdown, html, csv,",
        "\n  summary, table, side-by-side",
        "\n\nFeatures:",
        "\n  Semantic diff, fuzzy matching, vulnerability tracking, license analysis"
    )
}

#[derive(Parser)]
#[command(name = "sbom-tools")]
#[command(author = "Binarly.io")]
#[command(version, long_version = build_long_version())]
#[command(about = "Semantic SBOM diff and analysis tool", long_about = None)]
#[command(after_help = concat!("EXIT CODES:
    0  Success / gate passed
    1  Gate failed: --fail-on-change, --min-score, --fail-on-noncompliant,
       validate errors or --fail-on findings (or N/A under
       --require-applicable), view --validate-ntia, query with no matches,
       vex status/filter --actionable-only, verify audit-hashes gate; or
       candidate changes requiring review (doctor / migrate inspect)
    2  Vulnerabilities introduced (diff/view --fail-on-vuln); compliance
       warnings (validate --fail-on-warning)
    3  Usage error (unknown flag or value, missing argument) or operational
       error (I/O, parse, config, invalid values, data that was asked for
       and is missing); also incomplete/unknown input (doctor / migrate inspect)
    4  VEX gaps found (--fail-on-vex-gap)
    5  License policy violations found (license-check)
    6  Actively exploited (KEV) vulnerability introduced (--fail-on-kev)
    7  ML performance metric regressed (diff --fail-on-ml-regression)
    8  Cryptographic downgrade between two CBOMs
       (diff --fail-on-crypto-regression)

    A gate that fails says why in one line on stderr, with --quiet too.

EXAMPLES:
  Comparing SBOMs:
    sbom-tools diff old.cdx.json new.cdx.json                     # ", tui_text!("Interactive TUI", "Terminal summary"), "
    sbom-tools diff old.cdx.json new.cdx.json -o summary           # Terminal summary
    sbom-tools diff old.cdx.json new.cdx.json -o json > diff.json  # JSON export
    sbom-tools diff old.cdx.json new.cdx.json -o sarif             # CI/CD SARIF

  Enrichment (add vulnerability + EOL + KEV data before diffing):
    sbom-tools diff old.json new.json --enrich-vulns --enrich-eol
    sbom-tools diff old.json new.json --enrich-vulns --kev
    sbom-tools view app.cdx.json --enrich-vulns --fail-on-vuln

  CI/CD pipeline gates:
    sbom-tools diff old.json new.json --fail-on-vuln --fail-on-change
    sbom-tools diff old.json new.json --enrich-vulns --kev --fail-on-kev
    sbom-tools diff old.json new.json --fail-on-vex-gap --vex vex.json
    sbom-tools quality app.cdx.json --min-score 70

  Fleet / multi-SBOM analysis (", tui_text!("interactive TUI or ", ""), "-o json):
    sbom-tools diff-multi baseline.json device-*.json -o json
    sbom-tools timeline v1.json v2.json v3.json --enrich-vulns
    sbom-tools matrix *.cdx.json --cluster-threshold 0.9

  Search and query:
    sbom-tools query \"log4j\" --version \"<2.17.0\" fleet/*.json
    sbom-tools query --affected-by CVE-2021-44228 *.json

  Quality and compliance:
    sbom-tools quality app.cdx.json --profile security --metrics
    sbom-tools validate app.cdx.json --standard ntia,cra,eo14028
    sbom-tools rules --standard cra                # What a standard checks
    sbom-tools rules explain SBOM-CRA-ART-24       # One rule in full
    sbom-tools license-check app.cdx.json --strict

  VEX operations:
    sbom-tools vex status app.json --vex vex.json
    sbom-tools vex apply app.json --vex vex.json -O enriched.json

  SBOM operations (enrich, filter, merge):
    sbom-tools enrich app.cdx.json --enrich-vulns --enrich-eol -O enriched.json
    sbom-tools tailor app.cdx.json --exclude-ecosystems npm,pypi
    sbom-tools merge primary.json secondary.json -O combined.json

  Monitoring:
    sbom-tools watch --dir ./sboms --enrich-vulns --exit-on-change
    sbom-tools verify hash app.cdx.json --hash-file app.cdx.json.sha256

For more details on any command: sbom-tools <command> --help"))]
struct Cli {
    /// Enable verbose output (wins over --quiet)
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Print no progress on stderr: only warnings, errors, and the reason a
    /// gate failed
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Disable colored output (also respects `NO_COLOR` env)
    #[arg(long, global = true)]
    no_color: bool,

    /// Export filename template for TUI exports
    ///
    /// Placeholders: {date}, {time}, {format}, {command}
    #[arg(long, global = true)]
    #[cfg_attr(not(feature = "tui"), arg(hide = true))]
    export_template: Option<String>,

    /// Path to configuration file (without it, the folders that
    /// `sbom-tools config path` lists are searched)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Skip config-file discovery entirely (ignore any `.sbom-tools.yaml`)
    #[arg(long, global = true, conflicts_with = "config")]
    no_config: bool,

    /// Offline mode: never make network calls; enrichment is served purely from
    /// cache (including TTL-expired entries, with a staleness warning). An
    /// option that exists to use the network (`watch --webhook`,
    /// `watch --cra-standards`, `cra-standards-watch --check-online`,
    /// `cache warm`) is refused. For air-gapped environments. Also settable
    /// via `SBOM_TOOLS_OFFLINE` (accepted values, case-insensitive: 1/0,
    /// true/false, yes/no, on/off).
    #[arg(
        long,
        global = true,
        env = "SBOM_TOOLS_OFFLINE",
        value_parser = parse_env_bool
    )]
    offline: bool,

    #[command(subcommand)]
    command: Commands,
}

// ============================================================================
// Command argument structs (extracted for readability)
// ============================================================================

/// Shared enrichment arguments for commands that support vulnerability/EOL data enrichment.
#[derive(Args, Debug)]
struct SharedEnrichmentArgs {
    /// Enable OSV vulnerability enrichment
    #[arg(long)]
    enrich_vulns: bool,

    /// Enable end-of-life detection via endoflife.date
    #[arg(long)]
    enrich_eol: bool,

    /// Flag vulnerabilities in CISA's Known Exploited Vulnerabilities catalog
    #[arg(long = "kev", alias = "enrich-kev")]
    enrich_kev: bool,

    /// Annotate vulnerabilities with FIRST EPSS exploit-probability scores
    #[arg(long = "epss", alias = "enrich-epss")]
    enrich_epss: bool,

    /// Detect stale/abandoned/deprecated dependencies via package registries
    #[arg(long = "enrich-staleness", alias = "staleness")]
    enrich_staleness: bool,

    /// Enrich ML-model components from the HuggingFace Hub (weight hashes from
    /// `siblings[].lfs.sha256`, task from `pipeline_tag`, license, staleness)
    #[arg(long = "huggingface", alias = "enrich-huggingface", alias = "hf")]
    enrich_huggingface: bool,

    /// CISA KEV catalog URL override (test seam; defaults to the public feed)
    #[arg(long = "kev-url", env = "SBOM_TOOLS_KEV_URL", hide = true)]
    kev_url: Option<String>,

    /// FIRST EPSS scores URL override (test seam; defaults to the public feed)
    #[arg(long = "epss-url", env = "SBOM_TOOLS_EPSS_URL", hide = true)]
    epss_url: Option<String>,

    /// HuggingFace Hub API base URL override (test seam; defaults to the public Hub)
    #[arg(
        long = "huggingface-url",
        env = "SBOM_TOOLS_HUGGINGFACE_URL",
        hide = true
    )]
    huggingface_url: Option<String>,

    /// Apply external VEX document(s) (OpenVEX format). Can be specified multiple times
    #[arg(long = "vex", value_name = "PATH")]
    vex: Vec<PathBuf>,

    /// Cache directory for enrichment data
    #[arg(long, alias = "cache-dir")]
    vuln_cache_dir: Option<PathBuf>,

    /// Cache TTL in hours
    #[arg(long, alias = "cache-ttl", default_value = "24")]
    vuln_cache_ttl: u64,

    /// Bypass cache and fetch fresh data
    #[arg(long, alias = "refresh")]
    refresh_vulns: bool,

    /// API timeout in seconds
    #[arg(long, default_value = "30")]
    api_timeout: u64,
}

/// `--matching-rules` on a command that pairs no components. It was one of
/// the enrichment options there: accepted, and never read.
#[derive(Args, Debug)]
struct UnreadMatchingRules {
    #[arg(long, value_name = "PATH", hide = true)]
    matching_rules: Option<PathBuf>,
}

impl UnreadMatchingRules {
    fn warn(&self, command: &str) {
        if self.matching_rules.is_some() {
            tracing::warn!(
                "--matching-rules has no effect on `{command}`, which compares no SBOMs, and \
                 will be an error in the next release"
            );
        }
    }
}

impl SharedEnrichmentArgs {
    fn to_enrichment_config(&self) -> EnrichmentConfig {
        EnrichmentConfig {
            enabled: self.enrich_vulns,
            // Without the flag each source has a folder of its own, the one
            // `cache warm` fills and `cache status` lists.
            cache_dir: self.vuln_cache_dir.clone(),
            cache_ttl_hours: self.vuln_cache_ttl,
            bypass_cache: self.refresh_vulns,
            timeout_secs: self.api_timeout,
            enable_eol: self.enrich_eol,
            enable_kev: self.enrich_kev,
            enable_epss: self.enrich_epss,
            enable_staleness: self.enrich_staleness,
            enable_huggingface: self.enrich_huggingface,
            kev_url: self.kev_url.clone(),
            epss_url: self.epss_url.clone(),
            huggingface_url: self.huggingface_url.clone(),
            vex_paths: self.vex.clone(),
            ..Default::default()
        }
    }
}

/// Build the effective `EnrichmentConfig`, layering CLI enrichment flags over
/// the `enrichment:` section of the loaded config file.
///
/// Each flag given on the command line overrides its own setting; every
/// other setting comes from the file. The whole file block used to be
/// discarded as soon as any enrichment flag was passed, so a file that
/// enabled OSV enrichment stopped enriching when a run added `--refresh`,
/// and the vulnerability gates passed on a list nobody had looked up.
///
/// The enable flags can only turn a source on: there is no flag to turn one
/// off, so the file's choice stands unless the command line adds to it.
fn seed_enrichment(
    args: &SharedEnrichmentArgs,
    sub: Option<&ArgMatches>,
    app: &AppConfig,
    offline: bool,
) -> EnrichmentConfig {
    let cli = args.to_enrichment_config();
    let mut config = match &app.enrichment {
        Some(file) => {
            let mut merged = file.clone();
            merged.enabled |= cli.enabled;
            merged.enable_eol |= cli.enable_eol;
            merged.enable_kev |= cli.enable_kev;
            merged.enable_epss |= cli.enable_epss;
            merged.enable_staleness |= cli.enable_staleness;
            merged.enable_huggingface |= cli.enable_huggingface;
            merged.bypass_cache |= cli.bypass_cache;
            if arg_was_set_sub(sub, "vuln_cache_dir") {
                merged.cache_dir = cli.cache_dir;
            }
            if arg_was_set_sub(sub, "vuln_cache_ttl") {
                merged.cache_ttl_hours = cli.cache_ttl_hours;
            }
            if arg_was_set_sub(sub, "api_timeout") {
                merged.timeout_secs = cli.timeout_secs;
            }
            if cli.kev_url.is_some() {
                merged.kev_url = cli.kev_url;
            }
            if cli.epss_url.is_some() {
                merged.epss_url = cli.epss_url;
            }
            if cli.huggingface_url.is_some() {
                merged.huggingface_url = cli.huggingface_url;
            }
            if !cli.vex_paths.is_empty() {
                merged.vex_paths = cli.vex_paths;
            }
            merged
        }
        None => cli,
    };
    // The global --offline flag (or config) wins; either layer enabling it is
    // honored so an air-gapped config file can't be silently overridden.
    config.offline = offline || config.offline;
    config
}

/// Build the effective `EnrichmentConfig` for `vex apply|status|filter`,
/// layering the CLI enrichment flags over the config file's `enrichment:`
/// block — the same precedence [`seed_enrichment`] applies for diff/view/
/// query. (`vex` has its own flat argument struct instead of
/// [`SharedEnrichmentArgs`], so it needs a dedicated seeder.)
///
/// `vex export` never routes through here: it exposes no enrichment flags and
/// always runs with enrichment disabled.
fn seed_vex_enrichment(
    args: &VexArgs,
    sub: Option<&ArgMatches>,
    app: &AppConfig,
    offline: bool,
) -> EnrichmentConfig {
    let cli = EnrichmentConfig {
        enabled: args.enrich_vulns,
        provider: None,
        cache_ttl_hours: args.vuln_cache_ttl,
        max_concurrent: None,
        cache_dir: args.vuln_cache_dir.clone(),
        bypass_cache: args.refresh_vulns,
        timeout_secs: args.api_timeout,
        enable_eol: args.enrich_eol,
        vex_paths: Vec::new(),
        ..Default::default()
    };
    let mut config = match &app.enrichment {
        Some(file) => {
            let mut merged = file.clone();
            merged.enabled |= cli.enabled;
            merged.enable_eol |= cli.enable_eol;
            merged.bypass_cache |= cli.bypass_cache;
            if arg_was_set_sub(sub, "vuln_cache_dir") {
                merged.cache_dir = cli.cache_dir;
            }
            if arg_was_set_sub(sub, "vuln_cache_ttl") {
                merged.cache_ttl_hours = cli.cache_ttl_hours;
            }
            if arg_was_set_sub(sub, "api_timeout") {
                merged.timeout_secs = cli.timeout_secs;
            }
            // VEX documents are threaded separately via `VexConfig::vex_paths`
            // (the CLI `--vex` flags); keeping the file's paths here would
            // apply the overlay twice.
            merged.vex_paths = Vec::new();
            merged
        }
        None => cli,
    };
    config.offline = offline || config.offline;
    config
}

/// The SARIF options of the commands that write `-o sarif` (`diff`, `view`,
/// `validate`, `quality`), defined once.
#[derive(Args, Debug)]
struct SarifArgs {
    /// Directory the SBOM path in `-o sarif` output is relative to. Defaults
    /// to the repository the SBOM file is in (the nearest ancestor holding a
    /// `.git`), else the current directory. Only `-o sarif` reads it
    #[arg(long, value_name = "DIR")]
    sarif_base: Option<PathBuf>,

    /// Code-scanning category of `-o sarif` output (its
    /// `automationDetails.id`). Defaults to one per command and standard set
    /// or profile, such as `sbom-tools/cra+ntia/`; give each SBOM its own
    /// when one workflow uploads results for several SBOMs checked the same
    /// way. Only `-o sarif` reads it
    #[arg(long, value_name = "CATEGORY")]
    sarif_category: Option<String>,

    /// The most results one `-o sarif` run keeps (default 25000, the most
    /// GitHub code scanning accepts; 0 keeps every result). Beyond it the
    /// least severe are omitted, with a warning in the run and on stderr.
    /// Only `-o sarif` reads it
    #[arg(long, value_name = "N")]
    sarif_max_results: Option<usize>,
}

impl SarifArgs {
    /// `--sarif-base`, else the config file's.
    fn base(&self, app: &AppConfig) -> Option<PathBuf> {
        self.sarif_base
            .clone()
            .or_else(|| app.output.sarif_base.clone())
    }

    /// `--sarif-category`, else the config file's.
    fn category(&self, app: &AppConfig) -> Option<String> {
        self.sarif_category
            .clone()
            .or_else(|| app.output.sarif_category.clone())
    }

    /// `--sarif-max-results`, else the config file's.
    fn max_results(&self, app: &AppConfig) -> Option<usize> {
        self.sarif_max_results.or(app.output.sarif_max_results)
    }
}

/// The matching preset and the vulnerability filters and gates `diff`,
/// `diff-multi`, `timeline` and `matrix` take, defined once so the four
/// accept them, and read them over the config file, identically.
#[derive(Args, Debug)]
struct ComparisonArgs {
    /// Fuzzy matching preset
    #[arg(long, value_enum, default_value_t = FuzzyPreset::Strict)]
    fuzzy_preset: FuzzyPreset,

    /// Exit with code 2 if new vulnerabilities are introduced
    #[arg(long)]
    fail_on_vuln: bool,

    /// Exit with code 1 if any changes detected (without this flag, changes
    /// still exit 0)
    #[arg(long)]
    fail_on_change: bool,

    /// Keep the vulnerabilities at or above a severity (critical, high,
    /// medium, low), and those with no rating: --fail-on-vuln does not pass
    /// on a vulnerability nobody rated
    #[arg(long)]
    severity: Option<String>,

    /// Exclude vulnerabilities with VEX status `not_affected` or fixed
    #[arg(long, alias = "exclude-vex-not-affected")]
    exclude_vex_resolved: bool,

    /// Exit with code 4 if a vulnerability of the new SBOM has no VEX
    /// statement, whether it was introduced or was there before (CI gate)
    #[arg(long)]
    fail_on_vex_gap: bool,

    /// Exit with code 6 if any introduced vulnerability is in CISA's KEV catalog
    /// (implies --kev enrichment)
    #[arg(long)]
    fail_on_kev: bool,

    /// Matching rules file (YAML): packages that are one component under
    /// different names, and components to leave out of the comparison
    #[arg(long, value_name = "PATH")]
    matching_rules: Option<PathBuf>,
}

impl ComparisonArgs {
    /// The matching rules: the file the flag names, else the config file's.
    fn rules(&self, app: &AppConfig) -> MatchingRulesPathConfig {
        MatchingRulesPathConfig {
            rules_file: self
                .matching_rules
                .clone()
                .or_else(|| app.rules.rules_file.clone()),
            dry_run: app.rules.dry_run,
        }
    }

    /// The matching preset: the flag when it was given, else the config
    /// file's.
    fn fuzzy_preset(&self, sub: Option<&ArgMatches>, app: &AppConfig) -> FuzzyPreset {
        resolve(
            self.fuzzy_preset.clone(),
            arg_was_set_sub(sub, "fuzzy_preset"),
            Some(app.matching.fuzzy_preset.clone()),
        )
    }

    /// The filters and the VEX gate, each flag over the config file's
    /// setting. The settings only `diff` has are left at their defaults.
    fn filtering(&self, app: &AppConfig) -> FilterConfig {
        FilterConfig {
            min_severity: self
                .severity
                .clone()
                .or_else(|| app.filtering.min_severity.clone()),
            exclude_vex_resolved: resolve_bool(
                self.exclude_vex_resolved,
                app.filtering.exclude_vex_resolved,
            ),
            fail_on_vex_gap: resolve_bool(self.fail_on_vex_gap, app.filtering.fail_on_vex_gap),
            ..Default::default()
        }
    }

    /// The gates on changes and on vulnerabilities, each over the config
    /// file's setting, and whether the run is `quiet`. The settings only
    /// `diff` has are left at their defaults.
    fn behavior(&self, quiet: bool, app: &AppConfig) -> BehaviorConfig {
        BehaviorConfig {
            fail_on_vuln: resolve_bool(self.fail_on_vuln, app.behavior.fail_on_vuln),
            fail_on_kev: resolve_bool(self.fail_on_kev, app.behavior.fail_on_kev),
            fail_on_change: resolve_bool(self.fail_on_change, app.behavior.fail_on_change),
            quiet,
            ..Default::default()
        }
    }

    /// The enrichment of a run ([`seed_enrichment`]). `--fail-on-kev` is
    /// meaningless without KEV data, so it implies `--kev`.
    fn enrichment(
        &self,
        shared: &SharedEnrichmentArgs,
        sub: Option<&ArgMatches>,
        app: &AppConfig,
        offline: bool,
    ) -> EnrichmentConfig {
        let mut enrichment = seed_enrichment(shared, sub, app, offline);
        enrichment.enable_kev |= resolve_bool(self.fail_on_kev, app.behavior.fail_on_kev);
        enrichment
    }
}

/// The graph-diff options `diff`, `diff-multi`, `timeline` and `matrix`
/// take, defined once so the four accept them, and combine them with the
/// config file, identically.
#[derive(Args, Debug)]
struct GraphDiffArgs {
    /// Enable graph-aware diffing (detect reparenting, depth changes)
    #[arg(long)]
    graph_diff: bool,

    /// Maximum depth for graph analysis (0 = unlimited). Applies to a graph
    /// diff switched on by --graph-diff or by the config file
    #[arg(long, default_value = "0")]
    graph_max_depth: u32,

    /// Minimum impact level to include in graph diff output (low, medium, high, critical)
    #[arg(long, default_value = "low", value_parser = ["low", "medium", "high", "critical"])]
    graph_impact_threshold: String,

    /// Comma-separated list of relationship types to include in graph diff
    /// (e.g., depends-on,dev-depends-on; DependsOn and DEPENDS_ON are the
    /// same). Empty = all types
    #[arg(long)]
    graph_relations: Option<String>,
}

impl GraphDiffArgs {
    /// The graph options of a run: the config file's `graph_diff:` block,
    /// with each flag given on the command line over its own setting.
    ///
    /// `--graph-diff` switches the analysis on with both detections, as its
    /// help says. It does not reset the limits the file sets, and a limit
    /// given as a flag applies whichever of the two switched the analysis
    /// on.
    fn config(
        &self,
        sub: Option<&ArgMatches>,
        file: &GraphAwareDiffConfig,
    ) -> GraphAwareDiffConfig {
        let mut config = file.clone();
        if self.graph_diff {
            config.enabled = true;
            config.detect_reparenting = true;
            config.detect_depth_changes = true;
        }
        if arg_was_set_sub(sub, "graph_max_depth") {
            config.max_depth = self.graph_max_depth;
        }
        if arg_was_set_sub(sub, "graph_impact_threshold") {
            config.impact_threshold = Some(self.graph_impact_threshold.clone());
        }
        if let Some(relations) = &self.graph_relations {
            config.relation_filter = relations
                .split(',')
                .map(str::trim)
                .filter(|relation| !relation.is_empty())
                .map(String::from)
                .collect();
        }
        config
    }
}

/// The compliance inputs every compliance-checking command takes (`validate`,
/// `quality`, `view`, `diff`, `cra-docs`, and `timeline` for its compliance
/// trend), defined once so the commands accept them identically and judge an
/// SBOM the same way. `diff-multi` and `matrix` check no compliance, so they
/// take none of them.
#[derive(Args, Debug)]
struct ComplianceRunArgs {
    /// CRA Annex III/IV product class (drives severity calibration of the
    /// CRA Phase 1 and Phase 2 checks).
    /// One of: default, important-class-1, important-class-2, critical.
    /// Implementing Regulation (EU) 2025/2392 gives the technical
    /// description of each class's product categories.
    /// A CRA sidecar's `productClass` wins over this flag.
    #[arg(long, value_name = "CLASS")]
    cra_product_class: Option<String>,

    /// Pin the evaluation clock (RFC 3339, e.g. 2027-01-01T00:00:00Z or
    /// 2027-01-01). Deadline-sensitive checks (CRA Art. 14 readiness, SBOM
    /// age, EUCC certificate expiry, PQC deadlines) and the quality score
    /// evaluate against this instant instead of the wall clock — reproducible
    /// CI runs.
    #[arg(long, value_name = "DATETIME")]
    as_of: Option<String>,

    /// How the CNSA 2.0 and NIST PQC checks judge quantum-vulnerable
    /// cryptography: readiness (default) makes every such algorithm an
    /// error; deadline judges each by its migration deadline at --as-of
    /// (NIST IR 8547: info until it is deprecated after 2030, warning until
    /// it is disallowed after 2035, error after; the CNSA 2.0 timeline for
    /// cnsa2) and records the deadline on the finding
    #[arg(long, value_enum, value_name = "MODE")]
    pqc_mode: Option<sbom_tools::quality::PqcMode>,

    /// With --pqc-mode deadline, whose deadlines the NIST PQC check applies:
    /// nist (default, NIST IR 8547) or federal (also EO 14412 / OMB M-26-15
    /// for high value assets and high impact systems: PQC key establishment
    /// by 2030-12-31, PQC signatures by 2031-12-31, TLS 1.3 by 2030-01-02)
    #[arg(long, value_enum, value_name = "PROFILE")]
    pqc_profile: Option<sbom_tools::quality::PqcProfile>,

    /// With --pqc-mode deadline, the CNSA 2.0 equipment category whose
    /// timeline the CNSA 2.0 check applies (when CNSA 2.0 is to be preferred,
    /// and when it is to be used exclusively). Unset: the strictest,
    /// software-signing (2025, 2030)
    #[arg(long, value_enum, value_name = "CATEGORY")]
    cnsa_category: Option<sbom_tools::quality::CnsaCategory>,

    /// Set a rule's severity for this run, or turn it off:
    /// RULE=off|info|warning|error, e.g. --rule SBOM-NTIA-SUPPLIER=warning
    /// (repeatable; `sbom-tools rules` lists the rule ids). The verdict, the
    /// counts, the score and the exit code follow the severities it sets;
    /// each finding keeps the severity its check gave it as
    /// `default_severity`. `off` drops the rule's findings and counts them
    /// under `suppressed`.
    /// Wins over the config file's `compliance.rules` for its rule
    #[arg(
        long = "rule",
        value_name = "RULE=SETTING",
        value_parser = cli::parse_rule_setting_arg
    )]
    rule: Vec<(&'static str, sbom_tools::quality::RuleSetting)>,

    /// Judge components whose scope is excluded by the package rules too
    /// (version, supplier, license, hash, identifier, dependency graph).
    /// CycloneDX `scope: excluded` (and an SPDX development, build or test
    /// dependency) marks a component the product does not need at runtime;
    /// by default those are left out, and each result says how many
    #[arg(long)]
    include_excluded_scope: bool,
}

impl ComplianceRunArgs {
    /// The PQC inputs of the run, as the handlers take them: each flag, else
    /// the config file's `compliance.pqc_mode`, `pqc_profile` and
    /// `cnsa_category`.
    fn pqc(&self, app: &AppConfig) -> Result<cli::PqcOptions> {
        cli::PqcOptions::with_config_defaults(
            self.pqc_mode,
            self.pqc_profile,
            self.cnsa_category,
            &app.compliance,
        )
    }

    /// The rule settings and component scope of the run: `--rule` over the
    /// config file's `compliance.rules`, and `--include-excluded-scope` or
    /// the file's `compliance.include_excluded_scope`.
    fn rules(&self, app: &AppConfig) -> Result<cli::RuleOptions> {
        cli::RuleOptions::from_flags(&self.rule, self.include_excluded_scope, &app.compliance)
    }

    /// The run every SBOM of a command that judges several is checked with:
    /// these flags over the config file (`diff` adds each side's sidecar).
    fn shared_run(&self, app: &AppConfig) -> Result<sbom_tools::quality::ComplianceRunConfig> {
        cli::compliance_run_config(
            self.cra_product_class
                .as_deref()
                .or(app.compliance.cra_product_class.as_deref()),
            self.as_of.as_deref(),
            self.pqc(app)?,
            &self.rules(app)?,
        )
    }
}

/// The CRA sidecar flag of the commands that judge one SBOM. (`diff` judges
/// each of its SBOMs against the sidecar found next to it.)
#[derive(Args, Debug)]
struct CraSidecarArgs {
    /// Path to a CRA sidecar metadata file (JSON or YAML) supplying
    /// security_contact, manufacturer, support_end_date, ce_marking_reference,
    /// and similar CRA fields the SBOM itself doesn't carry. It feeds the
    /// CRA, EUCC and EU AI Act checks only.
    /// If omitted, sbom-tools auto-discovers `<sbom>.cra.json|yaml` next to the SBOM.
    #[arg(long, value_name = "PATH")]
    cra_sidecar: Option<PathBuf>,
}

/// Arguments for the `diff` subcommand
#[derive(Parser)]
#[command(after_help = concat!("EXIT CODES:
    0  Success (changes alone exit 0 without --fail-on-change)
    1  Changes detected (--fail-on-change)
    2  Vulnerabilities introduced (--fail-on-vuln)
    3  Usage error (unknown flag or value, missing argument) or operational
       error (I/O, parse, config, invalid values, data that was asked for
       and is missing)
    4  VEX gaps found (--fail-on-vex-gap)
    6  Actively exploited (KEV) vulnerability introduced (--fail-on-kev)
    7  ML performance metric regressed (--fail-on-ml-regression)
    8  Cryptographic downgrade between two CBOMs
       (--fail-on-crypto-regression)

EXAMPLES:
    sbom-tools diff old.cdx.json new.cdx.json                    # ", tui_text!("Interactive TUI", "Terminal summary"), "
    sbom-tools diff old.json new.json -o summary --fail-on-vuln   # CI gate
    sbom-tools diff old.json new.json --enrich-vulns -o sarif     # Enriched SARIF
    sbom-tools diff old.json new.json --graph-diff --graph-max-depth 3
    sbom-tools diff old.json new.json --enrich-vulns --kev --fail-on-kev
    sbom-tools diff old.json new.json --vex vex.json --fail-on-vex-gap"))]
struct DiffArgs {
    /// Path to the old/baseline SBOM
    old: PathBuf,

    /// Path to the new SBOM
    new: PathBuf,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::REPORT)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    sarif: SarifArgs,

    /// Report types to include
    #[arg(long, default_value = "all")]
    reports: ReportType,

    /// Include unchanged components in output
    #[arg(long, conflicts_with = "only_changes")]
    include_unchanged: bool,

    /// Only show items with changes (hide unchanged)
    #[arg(long)]
    only_changes: bool,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    comparison: ComparisonArgs,

    #[command(flatten)]
    graph: GraphDiffArgs,

    /// Read and check the matching rules without applying them
    #[arg(long)]
    dry_run_rules: bool,

    /// Path to ecosystem rules configuration file (YAML/JSON)
    #[arg(long, env = "SBOM_TOOLS_ECOSYSTEM_RULES")]
    ecosystem_rules: Option<PathBuf>,

    /// Disable ecosystem-specific name normalization
    #[arg(long)]
    no_ecosystem_rules: bool,

    /// Exit with code 7 if a supported ML performance metric regresses.
    ///
    /// Higher is better: accuracy, f1, precision, recall, auc, bleu, rouge, map,
    /// ndcg, r2, mmlu, exact_match, pass@k, throughput. Lower is better: loss,
    /// error, perplexity, latency, mae, mse, rmse, wer, cer, ece, brier, fpr.
    /// Values in different units are converted (120ms and 1.2s, 0.935 and
    /// 80%); a warning names those that cannot be compared.
    #[arg(long)]
    fail_on_ml_regression: bool,

    /// Exit with code 8 if the new CBOM's cryptography is worse than the
    /// old one's.
    ///
    /// A downgrade is a post-quantum algorithm that is gone while a
    /// quantum-vulnerable one stays, an algorithm weaker than every one of
    /// its family in the old SBOM (or a lower TLS version), or a broken or
    /// quantum-vulnerable algorithm of a family the old SBOM did not have.
    /// The reports list the downgrades with or without this flag.
    #[arg(long)]
    fail_on_crypto_regression: bool,

    /// Warn about added packages whose name is one edit away from a package
    /// the old SBOM had.
    ///
    /// The shape of a typosquat (`crossenv` beside `cross-env`), and of some
    /// unrelated packages: a prompt to check a name. Printed to stderr; it
    /// changes neither the report nor the exit code.
    #[arg(long)]
    warn_lookalikes: bool,

    /// Deprecated name for --warn-lookalikes; removed in the next release.
    #[arg(long, hide = true)]
    detect_typosquats: bool,

    /// Show detailed match explanations for each matched component
    #[arg(long)]
    explain_matches: bool,

    /// Recommend optimal matching threshold based on the SBOMs
    #[arg(long)]
    recommend_threshold: bool,

    /// Write every CRA finding of both SBOMs into `-o json`.
    ///
    /// Without it the report carries the CRA summary of each SBOM: the
    /// verdict, the counts, and how many findings each rule and each article
    /// has. The findings are most of a report: about 1 KB each, one or more
    /// per component.
    #[arg(long)]
    cra_violations: bool,

    /// Removed: `-o json` has one layout for every input. Kept so the flag
    /// is refused with a pointer instead of as an unknown argument.
    #[arg(long, hide = true)]
    streaming: bool,

    /// Removed with `--streaming`.
    #[arg(long, hide = true)]
    streaming_threshold: Option<u64>,

    // The compliance inputs of both SBOMs; each SBOM adds the CRA sidecar
    // found next to it.
    #[command(flatten)]
    compliance: ComplianceRunArgs,
}

/// Arguments for the `view` subcommand
#[derive(Parser)]
#[command(after_help = concat!("EXAMPLES:
    sbom-tools view app.cdx.json                                  # ", tui_text!("Interactive TUI", "Terminal summary"), "
    sbom-tools view app.cdx.json --enrich-vulns --fail-on-vuln    # CI vuln check
    sbom-tools view app.cdx.json -o json > components.json        # Export
    sbom-tools view app.cdx.json --vulnerable-only --severity high"))]
struct ViewArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::VIEW)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    sarif: SarifArgs,

    /// Check the NTIA minimum elements, and exit with code 1 when the SBOM
    /// does not meet them. The verdict goes to stderr when stdout carries a
    /// document (json, sarif, csv, markdown, html)
    #[arg(long)]
    validate_ntia: bool,

    /// Filter by minimum vulnerability severity (critical, high, medium,
    /// low); a vulnerability with no rating counts as meeting it.
    /// --fail-on-vuln judges the vulnerabilities that meet it, as in diff.
    /// Compliance, the quality score and --validate-ntia judge the whole
    /// SBOM, as validate does
    #[arg(long)]
    severity: Option<String>,

    /// Only show components with vulnerabilities (the list only; the
    /// verdicts judge the whole SBOM)
    #[arg(long)]
    vulnerable_only: bool,

    /// Filter by ecosystem (e.g., npm, cargo, pypi, go or golang): the list
    /// only; the verdicts judge the whole SBOM
    #[arg(long)]
    ecosystem: Option<String>,

    /// Exit with code 2 if any vulnerabilities are present in the SBOM; with
    /// --severity, any at or above it or with no rating
    #[arg(long)]
    fail_on_vuln: bool,

    /// BOM type override (sbom, cbom, aibom). Auto-detected from content if omitted
    #[arg(long, value_name = "TYPE", value_parser = parse_bom_type)]
    bom_type: Option<sbom_tools::BomProfile>,

    #[command(flatten)]
    cra_sidecar: CraSidecarArgs,

    #[command(flatten)]
    compliance: ComplianceRunArgs,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    unread_rules: UnreadMatchingRules,
}

/// Arguments for the `validate` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0  Compliant (no errors; no warnings with --fail-on-warning). A standard
       that does not apply to the SBOM (N/A) also exits 0, unless
       --require-applicable
    1  Compliance errors found (non-compliant), a finding of a --fail-on
       rule at any severity, or a standard is N/A under --require-applicable
    2  Compliance warnings found (only with --fail-on-warning)
    3  Usage error (unknown flag or standard, invalid flag value, missing
       argument) or operational error (unsupported output format, invalid
       --as-of / --cra-product-class / --cra-sidecar, --pqc-profile or
       --cnsa-category without --pqc-mode deadline, an unknown --rule or
       --fail-on rule id, broken config file, I/O)

    The gate codes (0/1/2) only apply to runs that completed a
    validation — a nonzero exit is only a compliance verdict when the
    expected report was produced. They follow the severities --rule (or
    the config file's compliance.rules) sets.

JSON OUTPUT:
    -o json emits the sbom-tools/compliance/v2 envelope (one object for any
    number of standards; schema: schemas/compliance/v2.schema.json). The
    pre-0.4 layout (--json-schema v1) was removed in v0.5.0.
    The envelope states the instant every standard was judged at (as_of)
    and the SBOM it judged (subject: SHA-256, format, file name, and how the
    document was read). Checks the SBOM passed (e.g. a NIST-approved PQC
    algorithm) are listed under passed[], never as violations; -o sarif
    reports them only with --sarif-include-passes. -o sarif and -o
    oscal-json carry the same fields for every finding and verdict.

EXAMPLES:
    sbom-tools validate app.cdx.json                              # NTIA minimum
    sbom-tools validate app.cdx.json --standard cra,eo14028       # Multi-standard
    sbom-tools validate app.cdx.json --standard ntia -o json      # JSON envelope v2
    sbom-tools validate app.cdx.json --standard ntia -o sarif     # SARIF for CI
    sbom-tools validate app.cdx.json --standard ntia -o oscal-json # OSCAL assessment results
    sbom-tools validate app.cdx.json --fail-on-warning            # Strict CI gate
    sbom-tools validate app.cdx.json --rule SBOM-NTIA-SUPPLIER=warning  # Relax one rule
    sbom-tools validate app.cdx.json --fail-on SBOM-NTIA-SUPPLIER # Gate on one rule
    sbom-tools validate ai.cdx.json --standard ai-act --require-applicable
    sbom-tools validate cbom.json --standard pqc --pqc-mode deadline --as-of 2031-06-01  # PQC migration deadlines")]
struct ValidateArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Compliance standard(s) to validate against (comma-separated)
    ///
    /// `cra` means CRA Phase 2 (full application, Dec 2027); use
    /// `cra-phase1` (alias `cra-2026`) for the Art. 14 reporting phase.
    /// Aliases: cra-phase2, nist-ssdf/nist_ssdf, eo-14028/eo_14028,
    /// cnsa-2/cnsa_2/cnsa2.0, nist-pqc/nist_pqc,
    /// tr-03183/tr03183/bsi-tr-03183-2,
    /// cra-oss-steward/cra-oss/cra-art24/art24,
    /// eucc-substantial/common-criteria, ai_act/aiact/eu-ai-act,
    /// bsi_ai/bsiai/sbom-for-ai/ai-bom,
    /// cisa/cisa2026/minimum-elements-2026,
    /// pci/pci-dss-6-3-2/pci-dss-4, fsct-3/component-transparency.
    #[arg(
        long,
        value_parser = StandardSelectorParser,
        value_delimiter = ',',
        default_value = "ntia"
    )]
    standard: Vec<StandardSelector>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::VALIDATE)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    sarif: SarifArgs,

    /// Exit 2 when warnings are found (not just errors). Errors, and the
    /// findings of a --fail-on rule, still exit 1
    #[arg(long)]
    fail_on_warning: bool,

    /// Exit 1 (non-compliant) when the run reports any finding of this
    /// rule, whatever its severity, info included (repeatable, e.g.
    /// --fail-on SBOM-NTIA-SUPPLIER). It reads the severities --rule sets:
    /// a rule that is `off` reports no finding, so it never trips. Adds to
    /// the config file's `compliance.fail_on`
    #[arg(long = "fail-on", value_name = "RULE", value_parser = cli::parse_fail_on_arg)]
    fail_on: Vec<&'static str>,

    /// Exit 1 (non-compliant) when a selected standard does not apply to the
    /// SBOM, e.g. ai-act or bsi-ai on an SBOM without ML components. Without
    /// it, such a standard is reported as N/A and exits 0
    #[arg(long)]
    require_applicable: bool,

    /// Layout of `-o json`: v2, the sbom-tools/compliance/v2 envelope, is
    /// the only one (the pre-0.4 layout went in v0.5.0)
    #[arg(long, value_enum, default_value_t = cli::ValidateJsonSchema::V2, value_name = "VERSION")]
    json_schema: cli::ValidateJsonSchema,

    /// With `-o sarif`, also report every check the SBOM passed (e.g. an
    /// approved post-quantum algorithm) as a result of kind "pass", level
    /// "none". Off by default: code scanning lists every result as an alert
    #[arg(long)]
    sarif_include_passes: bool,

    /// Output only a compact JSON summary (overrides --output)
    #[arg(long)]
    summary: bool,

    #[command(flatten)]
    cra_sidecar: CraSidecarArgs,

    #[command(flatten)]
    compliance: ComplianceRunArgs,
}

/// Arguments for the `rules` subcommand
#[derive(Parser)]
#[command(
    args_conflicts_with_subcommands = true,
    after_help = "EXIT CODES:
    0  Success
    3  Usage error (unknown flag, standard or rule id, missing argument)

Each rule shows its id, name, default severity, the standards that use it,
its references (with URLs) and the first sentence of its remediation. With
--standard, the rules are listed in the order a `validate -o sarif` run of
those standards declares them in rules[], followed by each standard's
SBOM-<FAMILY>-GENERAL fallback rule, which a run declares only when it has a
finding without a registered rule. Without --standard, every rule in the
registry is listed, the quality profiles' SBOM-QUALITY-* rules included.

JSON OUTPUT:
    -o json emits the sbom-tools/rules/v1 document (schema:
    schemas/rules/v1.schema.json); `rules explain <RULE_ID> -o json` emits the
    same document with one rule.

EXAMPLES:
    sbom-tools rules                                # Every rule in the registry
    sbom-tools rules --standard bsi                 # The rules BSI TR-03183-2 checks
    sbom-tools rules --standard cra,oss-steward -o markdown
    sbom-tools rules -o json | jq -r '.rules[] | select(.default_severity == \"Error\") | .id'
    sbom-tools rules explain SBOM-CRA-ART-24        # One rule in full"
)]
struct RulesArgs {
    #[command(subcommand)]
    action: Option<RulesAction>,

    /// Only the rules of these standards (comma-separated, or the flag
    /// repeated). Accepts the names and aliases `validate --standard`
    /// accepts; `cra` means CRA Phase 2
    #[arg(
        long,
        value_name = "STANDARD",
        value_parser = StandardSelectorParser,
        value_delimiter = ','
    )]
    standard: Vec<StandardSelector>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = RulesFormat::Text)]
    output: RulesFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,
}

/// Sub-subcommands for the `rules` command
#[derive(Subcommand)]
enum RulesAction {
    /// Show everything the registry records about one rule
    Explain(RulesExplainArgs),
}

/// Arguments for `rules explain`
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0  Success
    3  Usage error (unknown rule id, unknown flag, missing argument)

Shows the rule's description, default severity, what it reports, the
standards that use it, its references with URLs, its remediation, and where
the fix goes in CycloneDX, SPDX 2.x and SPDX 3.0.

EXAMPLES:
    sbom-tools rules explain SBOM-CRA-ART-24
    sbom-tools rules explain sbom-bsi-tr-03183-2-5-2 -o markdown
    sbom-tools rules explain SBOM-NTIA-SUPPLIER -o json")]
struct RulesExplainArgs {
    /// The rule id, as `validate -o json` reports it in `rule_id` and
    /// `-o sarif` in `ruleId` (case-insensitive)
    #[arg(value_name = "RULE_ID", value_parser = cli::parse_rule_id)]
    rule_id: &'static str,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = RulesFormat::Text)]
    output: RulesFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,
}

/// Output format of `rules` and `rules explain`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum RulesFormat {
    /// Human-readable text (default)
    #[default]
    Text,
    /// The sbom-tools/rules/v1 JSON document
    Json,
    /// Markdown: a table of rules, or one rule's section
    Markdown,
}

impl From<RulesFormat> for cli::RulesOutputFormat {
    fn from(value: RulesFormat) -> Self {
        match value {
            RulesFormat::Text => Self::Text,
            RulesFormat::Json => Self::Json,
            RulesFormat::Markdown => Self::Markdown,
        }
    }
}

/// Arguments for the `diff-multi` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    Gates: 1 changes (--fail-on-change), 2 vulnerabilities (--fail-on-vuln),
    4 VEX gaps (--fail-on-vex-gap), 6 vulnerabilities in CISA's KEV catalog
    (--fail-on-kev). Usage and operational errors exit 3.

EXAMPLES:
    sbom-tools diff-multi baseline.json target1.json target2.json
    sbom-tools diff-multi baseline.json devices/*.json -o json
    sbom-tools diff-multi base.json t1.json t2.json --enrich-vulns --fail-on-vuln")]
struct DiffMultiArgs {
    /// Path to the baseline SBOM
    baseline: PathBuf,

    /// Paths to target SBOMs to compare against baseline
    #[arg(required = true)]
    targets: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::MULTI)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Include unchanged components in output
    #[arg(long)]
    include_unchanged: bool,

    #[command(flatten)]
    comparison: ComparisonArgs,

    #[command(flatten)]
    graph: GraphDiffArgs,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,
}

/// Arguments for the `timeline` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    Gates: 1 changes (--fail-on-change), 2 vulnerabilities (--fail-on-vuln),
    4 VEX gaps (--fail-on-vex-gap), 6 vulnerabilities in CISA's KEV catalog
    (--fail-on-kev). Usage and operational errors exit 3.

EXAMPLES:
    sbom-tools timeline v1.0.json v1.1.json v1.2.json             # Version evolution
    sbom-tools timeline releases/*.json --enrich-vulns -o json     # Vuln trend report
    sbom-tools timeline releases/*.json --as-of 2027-01-01 -o json # Pinned compliance trend
    sbom-tools timeline *.json --fail-on-vuln --fail-on-change     # CI gate")]
struct TimelineArgs {
    /// Paths to SBOMs in chronological order (oldest first)
    #[arg(required = true)]
    sboms: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::MULTI)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    comparison: ComparisonArgs,

    #[command(flatten)]
    graph: GraphDiffArgs,

    #[command(flatten)]
    compliance: ComplianceRunArgs,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,
}

/// Arguments for the `matrix` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    Gates: 1 changes (--fail-on-change), 2 vulnerabilities (--fail-on-vuln),
    4 VEX gaps (--fail-on-vex-gap), 6 vulnerabilities in CISA's KEV catalog
    (--fail-on-kev). Usage and operational errors exit 3.

EXAMPLES:
    sbom-tools matrix v1.json v2.json v3.json                     # NxN comparison
    sbom-tools matrix *.cdx.json --cluster-threshold 0.9 -o json  # Clustering
    sbom-tools matrix *.json --enrich-vulns --fail-on-vuln         # CI with enrichment")]
struct MatrixArgs {
    /// Paths to SBOMs to compare
    #[arg(required = true)]
    sboms: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::MULTI)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Similarity threshold for clustering (finite, 0.0-1.0)
    #[arg(long, default_value = "0.8", value_parser = parse_cluster_threshold)]
    cluster_threshold: f64,

    #[command(flatten)]
    comparison: ComparisonArgs,

    #[command(flatten)]
    graph: GraphDiffArgs,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,
}

/// Arguments for the `quality` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0  Score meets --min-score (or no threshold) and, with --fail-on-noncompliant, the SBOM is compliant
    1  Overall score below --min-score, OR (with --fail-on-noncompliant) the SBOM is non-compliant
    3  Usage error (unknown flag or value, missing argument) or operational
       error (unsupported output format, invalid --as-of /
       --cra-product-class / --cra-sidecar, --pqc-profile or --cnsa-category
       without --pqc-mode deadline, broken config file, I/O)

    The gate codes (0/1) only apply to runs that completed an assessment —
    a nonzero exit is only a quality/compliance verdict when the expected
    report was produced. N/A runs (e.g. --profile ai-readiness on an SBOM
    without ML components) never trip either gate.

EXAMPLES:
    sbom-tools quality app.cdx.json                                # Score overview
    sbom-tools quality app.cdx.json --profile security --metrics   # Detailed metrics
    sbom-tools quality app.cdx.json --min-score 70 -o json         # CI gate with export
    sbom-tools quality app.cdx.json --profile cra --fail-on-noncompliant  # gate on compliance
    sbom-tools quality app.cdx.json --recommendations              # Improvement suggestions")]
struct QualityArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Scoring profile [default: cbom for a CBOM, standard otherwise]
    ///
    /// Aliases: license (license-compliance), cyber-resilience (cra),
    /// tr-03183/tr03183/bsi-tr-03183-2 (bsi), full (comprehensive),
    /// cryptographic (cbom), ai_readiness (ai-readiness).
    #[arg(long, value_enum, ignore_case = true)]
    profile: Option<ScoringProfile>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::QUALITY)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    sarif: SarifArgs,

    /// Show detailed recommendations
    #[arg(long)]
    recommendations: bool,

    /// Show detailed metrics
    #[arg(long)]
    metrics: bool,

    /// Fail if quality score is below threshold (0-100)
    #[arg(long, value_parser = parse_min_score)]
    min_score: Option<f32>,

    /// Exit non-zero when the SBOM is non-compliant with the report's
    /// compliance standard (the score gate `--min-score` ignores compliance).
    #[arg(long)]
    fail_on_noncompliant: bool,

    #[command(flatten)]
    cra_sidecar: CraSidecarArgs,

    #[command(flatten)]
    compliance: ComplianceRunArgs,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    unread_rules: UnreadMatchingRules,
}

/// Arguments for the `query` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0  At least one component matched the filter
    1  No components matched the filter
    3  Usage or operational error. An SBOM that cannot be read is one: the
       others are searched and their result is printed first

EXAMPLES:
    sbom-tools query log4j fleet/*.json                            # Search by name
    sbom-tools query --affected-by CVE-2021-44228 *.json           # Search by CVE
    sbom-tools query --ecosystem npm --license GPL fleet/*.json     # Multi-filter
    sbom-tools query --version \"<2.0.0\" --enrich-vulns *.json      # With enrichment")]
struct QueryArgs {
    /// Positional arguments: [PATTERN] SBOM_FILES...
    /// The first argument is a file if there is one of that name, or if it
    /// ends like an SBOM (missing.json) or starts in a folder that exists.
    /// Otherwise it is the pattern, found in names, purls and versions; to
    /// search for a name that reads as a file, use --name
    #[arg(required = true)]
    args: Vec<String>,

    /// Filter by component name (substring)
    #[arg(long)]
    name: Option<String>,

    /// Filter by PURL (substring)
    #[arg(long)]
    purl: Option<String>,

    /// Filter by version: exact, or a range (e.g., "<2.17.0"). A range
    /// compares versions of every form by their numbers ("2.14", "v1.8.0"),
    /// and a pre-release is lower than its release. Components without a
    /// version to compare are named on stderr
    #[arg(long)]
    version: Option<String>,

    /// Filter by license (substring)
    #[arg(long)]
    license: Option<String>,

    /// Filter by ecosystem (e.g., npm, maven, cargo, go or golang)
    #[arg(long)]
    ecosystem: Option<String>,

    /// Filter by supplier name (substring)
    #[arg(long)]
    supplier: Option<String>,

    /// Filter by vulnerability ID (e.g., CVE-2021-44228)
    #[arg(long)]
    affected_by: Option<String>,

    /// Filter by crypto asset type (algorithm, certificate, key, protocol)
    #[arg(long)]
    crypto_type: Option<String>,

    /// Filter by algorithm family (substring, e.g., "AES", "RSA", "ML-KEM")
    #[arg(long)]
    algorithm_family: Option<String>,

    /// Show only quantum-safe cryptographic assets
    ///
    /// An algorithm is quantum-safe when the NIST PQC check identifies it
    /// and finds it neither broken nor quantum-vulnerable, whatever
    /// quantum security level it declares.
    #[arg(long, conflicts_with = "quantum_vulnerable")]
    quantum_safe: bool,

    /// Show only algorithms that are not quantum-safe
    ///
    /// Quantum-vulnerable, broken, or not identifiable: everything
    /// `--quantum-safe` leaves out among the algorithms.
    #[arg(long, conflicts_with = "quantum_safe")]
    quantum_vulnerable: bool,

    /// Filter by component type (e.g., machine-learning-model, data, library, cryptographic)
    #[arg(long)]
    component_type: Option<String>,

    /// Filter ML models by architecture family or name (substring, e.g., "transformer", "llama")
    #[arg(long)]
    architecture: Option<String>,

    /// Filter ML models by declared task (substring, e.g., "text-generation", "classification")
    #[arg(long)]
    ml_task: Option<String>,

    /// Filter datasets by sensitivity classification or confidentiality level (substring, e.g., "pii")
    #[arg(long)]
    dataset_sensitivity: Option<String>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::QUERY)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    unread_rules: UnreadMatchingRules,

    /// Show at most this many results. The count and the exit code are those
    /// of all matches
    #[arg(long)]
    limit: Option<usize>,

    /// Group results by SBOM source
    #[arg(long)]
    group_by_sbom: bool,
}

/// Arguments for the `watch` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0    Stopped with Ctrl-C, once the SBOM in work was done; or --dry-run
    1    An SBOM was added or changed (--exit-on-change)
    3    Usage or operational error
    130  Stopped at once with a second Ctrl-C

EXAMPLES:
    sbom-tools watch --dir ./sboms                                 # Monitor directory
    sbom-tools watch --dir ./sboms --enrich-vulns --exit-on-change # CI mode
    sbom-tools watch --dir ./sboms -i 30s --enrich-vulns -o json   # Streaming JSON")]
struct WatchArgs {
    /// Directories to watch for SBOM file changes, with the folders below
    /// them. An SBOM is known by its name: app.cdx.json, app.spdx.json,
    /// app.spdx, and .json or .xml names that end in a word such as sbom, bom
    /// or spdx3 (sbom.json, app-bom.xml)
    #[arg(long = "dir", short = 'd', required = true)]
    dirs: Vec<PathBuf>,

    /// Polling interval for file changes (e.g., 30s, 5m, 1h); not zero
    #[arg(long, short = 'i', default_value = "5m")]
    interval: String,

    /// Enrichment refresh interval (e.g., 1h, 6h, 1d)
    #[arg(long, default_value = "6h")]
    enrich_interval: String,

    /// Output format; json is one event per line (NDJSON)
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::WATCH)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Optional webhook URL for alerts (requires enrichment feature)
    #[arg(long)]
    webhook: Option<String>,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    unread_rules: UnreadMatchingRules,

    /// Debounce duration — wait after detecting a change before processing,
    /// to coalesce rapid writes (e.g., 2s, 500ms). Use 0s to disable.
    #[arg(long, default_value = "2s")]
    debounce: String,

    /// Exit with code 1 after the first change is detected (CI mode). A
    /// changed file that cannot be read as an SBOM is an error (exit 3),
    /// not the change
    #[arg(long)]
    exit_on_change: bool,

    /// Maximum number of diff snapshots to retain per SBOM
    #[arg(long, default_value = "10")]
    max_snapshots: usize,

    /// Scan once and print discovered SBOMs, then exit (useful for testing watch configuration)
    #[arg(long)]
    dry_run: bool,

    /// Periodically probe the curated CRA-standards catalogue and surface
    /// drift through the configured watch sinks (stdout / NDJSON / webhook).
    /// Requires the `enrichment` feature for live HTTP probes.
    #[arg(long)]
    cra_standards: bool,

    /// Interval between CRA-standards probe cycles (e.g., 6h, 24h, 7d)
    #[arg(long, default_value = "24h")]
    cra_standards_interval: String,

    /// Per-request timeout for CRA-standards HTTP probes (e.g., 5s, 10s)
    #[arg(long, default_value = "10s")]
    cra_standards_timeout: String,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect version hints from stdin or a file without loading configuration (JSON)
    #[command(
        after_help = "EXIT CODES:\n  1  Candidate migration changes found (requires human review)\n  3  Incomplete, unknown, or unreadable input (never exits 0)\n\nEXAMPLES:\n  sbom-tools doctor < .github/workflows/sbom.yml\n  sbom-tools doctor .github/workflows/sbom.yml"
    )]
    Doctor {
        /// Optional file to inspect read-only (reads stdin when omitted)
        file: Option<PathBuf>,
    },

    /// Review an upgrade without running or modifying the input
    Migrate {
        #[command(subcommand)]
        action: MigrationAction,
    },

    /// Compare two SBOMs
    Diff(DiffArgs),

    /// View a single SBOM
    View(ViewArgs),

    /// Validate an SBOM against a compliance standard
    Validate(ValidateArgs),

    /// List the compliance rules each standard checks, or explain one rule
    Rules(RulesArgs),

    /// Compare a baseline SBOM against multiple targets (1:N comparison)
    DiffMulti(DiffMultiArgs),

    /// Analyze SBOM evolution over time (timeline comparison)
    Timeline(TimelineArgs),

    /// Compare all SBOMs against each other (`NxN` matrix comparison)
    Matrix(MatrixArgs),

    /// Assess SBOM quality and completeness
    Quality(QualityArgs),

    /// Search for components across multiple SBOMs
    Query(QueryArgs),

    /// Standalone VEX (Vulnerability Exploitability eXchange) operations
    Vex {
        #[command(subcommand)]
        action: VexAction,
    },

    /// Continuously monitor SBOMs for file changes and new vulnerabilities
    Watch(WatchArgs),

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Generate JSON Schema for the config file format
    ConfigSchema {
        /// Output file path (stdout if not specified)
        #[arg(short = 'O', long)]
        output_file: Option<PathBuf>,

        /// The old name of `-O`, for one more release.
        #[arg(
            short = 'o',
            long = "output",
            value_name = "OUTPUT_FILE",
            hide = true,
            conflicts_with = "output_file"
        )]
        old_output: Option<PathBuf>,
    },

    /// Show, discover, or initialize configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Verify SBOM integrity
    Verify {
        #[command(subcommand)]
        action: VerifyAction,
    },

    /// Manage the enrichment cache (status, warm, clear, export, import)
    #[cfg(feature = "enrichment")]
    Cache {
        #[command(subcommand)]
        action: cli::CacheAction,
    },

    /// Check license policy compliance
    LicenseCheck(LicenseCheckArgs),

    /// Enrich an SBOM with vulnerability and EOL data
    #[cfg(feature = "enrichment")]
    Enrich(EnrichArgs),

    /// Tailor (filter) an SBOM by removing unwanted components
    Tailor(TailorArgs),

    /// Merge two SBOMs into one
    Merge(MergeArgs),

    /// Convert an SBOM to another format (e.g. SPDX → CycloneDX)
    Convert(ConvertArgs),

    /// Generate CRA technical-documentation dossier (Annex V templates)
    CraDocs(CraDocsArgs),

    /// Show curated CRA standards-watch catalogue (prEN, BSI, CSAF, EUCC, …)
    CraStandardsWatch(CraStandardsWatchArgs),

    /// Generate a man page and print it to stdout
    Man,
}

impl Commands {
    /// Whether this command seeds a per-command config from the loaded
    /// `AppConfig`. Meta commands (config management, shell completions, man
    /// page, schema generation, the rule catalogue) don't, so a broken or
    /// missing config file must never block them — they get a lenient
    /// (unvalidated) load instead. Cache management is likewise
    /// config-independent (it only touches the on-disk cache) and must stay
    /// usable for recovery even with a broken config.
    const fn consumes_config(&self) -> bool {
        // Cache management is config-independent (it only touches the on-disk
        // cache) and must stay usable for recovery even with a broken config.
        #[cfg(feature = "enrichment")]
        if matches!(self, Self::Cache { .. }) {
            return false;
        }
        !matches!(
            self,
            Self::Doctor { .. }
                | Self::Migrate { .. }
                | Self::Config { .. }
                | Self::Completions { .. }
                | Self::ConfigSchema { .. }
                | Self::Rules(_)
                | Self::Man
        )
    }
}

#[derive(Subcommand)]
enum MigrationAction {
    /// Read one integration from stdin or a file and report candidate changes as JSON
    #[command(
        after_help = "SUPPORTED UPGRADE EDGES:\n  --from 0.4.0 --to 0.5.0\n\nEXIT CODES:\n  1  Candidate migration changes found (requires human review)\n  3  Incomplete, unknown, or unsupported edge (never exits 0)\n\nEXAMPLES:\n  sbom-tools migrate inspect --from 0.4.0 --to 0.5.0 < .github/workflows/sbom.yml\n  sbom-tools migrate inspect --from 0.4.0 --to 0.5.0 .github/workflows/sbom.yml"
    )]
    Inspect {
        /// Source release version (e.g. 0.4.0)
        #[arg(long, value_name = "VERSION")]
        from: String,
        /// Target release version (e.g. 0.5.0)
        #[arg(long, value_name = "VERSION")]
        to: String,
        /// Optional file to inspect read-only (reads stdin when omitted)
        file: Option<PathBuf>,
    },
}

/// Sub-subcommands for the `config` command
#[derive(Subcommand)]
enum ConfigAction {
    /// Print current effective configuration (merged from defaults + file)
    Show,
    /// Print config file search paths and discovered config file
    Path,
    /// Generate an example .sbom-tools.yaml in the current directory
    Init,
    /// Load + validate the config and print the effective merged settings
    Check,
}

/// Sub-subcommands for the `vex` command
#[derive(Subcommand)]
enum VexAction {
    /// Apply external VEX documents to an SBOM and output enriched vulnerability data
    Apply(VexArgs),
    /// Show VEX coverage summary (how many vulns have VEX statements)
    #[command(mut_arg("output", |arg| arg.value_parser(FormatParser::VEX_STATUS)))]
    Status(VexArgs),
    /// Filter vulnerabilities by VEX state (for CI pipelines)
    Filter(VexArgs),
    /// Export the SBOM's VEX state as a CSAF v2.0 advisory document
    Export(VexExportArgs),
}

/// Arguments for `vex export`. Output format defaults to CSAF v2.0.
#[derive(Parser)]
struct VexExportArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Apply external VEX document(s) before exporting (OpenVEX / CycloneDX VEX / CSAF).
    #[arg(long = "vex", value_name = "PATH")]
    vex: Vec<PathBuf>,

    /// Advisory format
    // `-f` and `--format` were its names here.
    #[arg(
        short,
        long,
        short_alias = 'f',
        alias = "format",
        value_enum,
        default_value_t
    )]
    output: VexExportFormatArg,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,
}

/// Shared arguments for all VEX subcommands
#[derive(Parser)]
struct VexArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Apply external VEX document(s) (OpenVEX or CycloneDX VEX). Can be specified multiple times.
    #[arg(long = "vex", value_name = "PATH")]
    vex: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, default_value = "auto", value_parser = FormatParser::VEX_LIST)]
    output: ReportFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Only show actionable vulnerabilities (exclude NotAffected/Fixed).
    /// For `filter`: exit code 1 if actionable vulns remain.
    /// For `status`: exit code 1 if actionable vulns exist.
    #[arg(long)]
    actionable_only: bool,

    /// Filter by VEX state (not_affected, affected, fixed, under_investigation, none)
    #[arg(long, value_parser = validate_vex_state)]
    state: Option<String>,

    /// Enable OSV vulnerability enrichment before VEX overlay
    #[arg(long)]
    enrich_vulns: bool,

    /// Enable end-of-life detection
    #[arg(long)]
    enrich_eol: bool,

    /// Cache directory for enrichment data
    #[arg(long)]
    vuln_cache_dir: Option<PathBuf>,

    /// Cache TTL in hours
    #[arg(long, default_value = "24")]
    vuln_cache_ttl: u64,

    /// Bypass cache and fetch fresh data
    #[arg(long)]
    refresh_vulns: bool,

    /// API timeout in seconds
    #[arg(long, default_value = "30")]
    api_timeout: u64,
}

/// Sub-subcommands for the `verify` command
#[derive(Subcommand)]
enum VerifyAction {
    /// Verify file integrity against a hash value
    Hash {
        /// SBOM file to verify
        file: PathBuf,
        /// Expected hash (sha256:<hex>, sha512:<hex>, or bare hex)
        #[arg(long)]
        expected: Option<String>,
        /// Read expected hash from a file (e.g., sbom.json.sha256)
        #[arg(long, conflicts_with = "expected")]
        hash_file: Option<PathBuf>,
    },
    /// Audit component hashes within an SBOM
    AuditHashes {
        /// SBOM file to audit
        file: PathBuf,
        #[command(flatten)]
        output: TableJsonArgs,
    },
    /// Verify ML-model weight files against the hashes recorded in an SBOM
    ModelWeights {
        /// SBOM file describing the model(s)
        file: PathBuf,
        /// Directory holding the weight files (supports the HuggingFace cache
        /// snapshot layout where blobs are named by their SHA-256)
        #[arg(long = "model-dir")]
        model_dir: PathBuf,
        #[command(flatten)]
        output: TableJsonArgs,
    },
    /// Validate a versioned pipeline shard receipt
    Receipt {
        /// Receipt JSON file (pipeline-shard-receipt/v1)
        file: PathBuf,
        #[command(flatten)]
        output: TableJsonArgs,
    },
    /// Aggregate receipts from a JSON file or directory using a strict policy JSON file.
    ReceiptAggregate {
        /// Receipt JSON file, or a directory whose *.json files are all receipts
        receipts: PathBuf,
        /// Aggregate policy JSON file (aggregate-policy/v1)
        #[arg(long)]
        policy: PathBuf,
        #[command(flatten)]
        output: TableJsonArgs,
    },
    /// Generate an unsigned receipt from a strict, digest-free JSON descriptor.
    ReceiptGenerate {
        /// Descriptor JSON file (pipeline-shard-receipt-input/v1); relative
        /// source_root/artifact_root paths resolve against the working directory
        #[arg(long)]
        input: PathBuf,
        /// Path for the new receipt; an existing file is never overwritten
        #[arg(short = 'O', long, required_unless_present = "old_output")]
        output_file: Option<PathBuf>,
        /// The old name of `--output-file`, for one more release.
        #[arg(
            long = "output",
            value_name = "OUTPUT_FILE",
            hide = true,
            conflicts_with = "output_file"
        )]
        old_output: Option<PathBuf>,
    },
}

/// Arguments for the `license-check` subcommand
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0    License policy passed
    3    Usage or operational error (unknown flag, unreadable SBOM, parse
         failure, invalid policy file)
    5    License policy violations (denied licenses; review-needed and
         undeclared licenses under --strict; propagation conflicts under
         --check-propagation)

EXAMPLES:
    sbom-tools license-check app.cdx.json                         # Default policy
    sbom-tools license-check app.cdx.json --strict                 # Permissive-only
    sbom-tools license-check app.cdx.json --policy policy.json     # Custom policy
    sbom-tools license-check app.cdx.json --check-propagation      # Dep tree analysis")]
struct LicenseCheckArgs {
    /// SBOM file to check
    file: PathBuf,

    /// Path to license policy config file (JSON)
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Check license propagation through dependency tree
    #[arg(long)]
    check_propagation: bool,

    /// Use strict permissive-only policy (default is permissive)
    #[arg(long)]
    strict: bool,

    #[command(flatten)]
    output: TableJsonArgs,
}

/// Arguments for the `enrich` subcommand
#[cfg(feature = "enrichment")]
#[derive(Parser)]
#[command(after_help = "EXIT CODES:
    0  Enriched SBOM written
    3  Usage or operational error. A source that did not answer, or an OSV
       lookup that failed, is one: nothing is written then

EXAMPLES:
    sbom-tools enrich app.cdx.json --enrich-vulns                  # Add OSV vulns
    sbom-tools enrich app.cdx.json --enrich-vulns --enrich-eol     # Vulns + EOL
    sbom-tools enrich app.cdx.json --enrich-vulns -O enriched.json # Save to file
    sbom-tools enrich app.cdx.json --vex vex.json --enrich-vulns   # With VEX overlay")]
struct EnrichArgs {
    /// SBOM file to enrich
    file: PathBuf,

    /// Output file (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    #[command(flatten)]
    enrichment: SharedEnrichmentArgs,

    #[command(flatten)]
    unread_rules: UnreadMatchingRules,
}

/// Arguments for the `tailor` subcommand
#[derive(Parser)]
#[command(after_help = "EXAMPLES:
    sbom-tools tailor app.cdx.json --exclude-ecosystems npm        # Remove npm deps
    sbom-tools tailor app.cdx.json --include-name \"my-org/*\"       # Keep only org pkgs
    sbom-tools tailor app.cdx.json --strip-vulns -O clean.json     # Remove vuln data
    sbom-tools tailor app.cdx.json --include-types library,framework")]
struct TailorArgs {
    /// SBOM file to tailor
    file: PathBuf,

    /// Output file (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Include only components matching this name pattern
    #[arg(long)]
    include_name: Option<String>,

    /// Include only these component types (comma-separated)
    #[arg(long)]
    include_types: Option<String>,

    /// Exclude these ecosystems (comma-separated; e.g., npm, go or golang)
    #[arg(long)]
    exclude_ecosystems: Option<String>,

    /// Strip vulnerability data from output
    #[arg(long)]
    strip_vulns: bool,

    /// Strip extension/property data
    #[arg(long)]
    strip_extensions: bool,
}

/// Arguments for the `merge` subcommand
#[derive(Parser)]
#[command(after_help = "EXAMPLES:
    sbom-tools merge primary.json secondary.json                   # Merge to stdout
    sbom-tools merge primary.json secondary.json -O combined.json  # Merge to file
    sbom-tools merge primary.json secondary.json --dedup purl      # Deduplicate by PURL")]
struct MergeArgs {
    /// Primary SBOM (provides document metadata)
    primary: PathBuf,

    /// Secondary SBOM to merge into primary
    secondary: PathBuf,

    /// Output file (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Deduplication strategy
    #[arg(long, value_enum, default_value = "name")]
    dedup: sbom_tools::serialization::DeduplicationStrategy,
}

/// Arguments for the `convert` subcommand
#[derive(Parser)]
#[command(after_help = "EXAMPLES:
    sbom-tools convert app.spdx.json --to cyclonedx                # SPDX → CycloneDX (stdout)
    sbom-tools convert app.cdx.json  --to spdx                     # CycloneDX → SPDX 2.3
    sbom-tools convert app.spdx.json --to cyclonedx -O out.cdx.json
    sbom-tools convert app.cdx.json --to cyclonedx --preserve      # Keep format-specific blocks

NOTE: Supported targets are --to cyclonedx (1.7 JSON) and --to spdx (2.3 JSON).
A fidelity report (synthesized/dropped fields) is written to stderr.")]
struct ConvertArgs {
    /// SBOM file to convert
    file: PathBuf,

    /// Target format: cyclonedx (1.7 JSON), spdx (2.3 JSON), or normalized
    /// (the canonical-model JSON payload, identical to what the C ABI and the
    /// language bindings return)
    #[arg(long = "to")]
    to: String,

    /// Output file (stdout if not specified)
    #[arg(short = 'O', long)]
    output_file: Option<PathBuf>,

    /// Capture verbatim source JSON before conversion so format-specific blocks
    /// (cryptoProperties, evidence) are spliced back where present
    #[arg(long)]
    preserve: bool,
}

/// Arguments for the `cra-standards-watch` subcommand. Curated, offline-first
/// catalogue of CRA-related standards bodies and their tracked artefacts.
#[derive(Parser)]
#[command(after_help = "EXAMPLES:
    sbom-tools cra-standards-watch                   # Print the curated catalogue
    sbom-tools cra-standards-watch -o json           # Machine-readable output
    sbom-tools cra-standards-watch --check-online    # HEAD-probe each URL")]
struct CraStandardsWatchArgs {
    #[command(flatten)]
    output: TableJsonArgs,

    /// Issue HEAD requests against each tracked URL and report HTTP status
    #[arg(long)]
    check_online: bool,

    /// Online-probe timeout in seconds
    #[arg(long, default_value = "10")]
    timeout: u64,
}

/// Arguments for the `cra-docs` subcommand — generates a CRA technical
/// documentation dossier (Annex V templates) prefilled from the SBOM and
/// optional CRA sidecar metadata.
#[derive(Parser)]
#[command(after_help = "EXAMPLES:
    sbom-tools cra-docs app.cdx.json -O dossier/                      # Markdown dossier
    sbom-tools cra-docs app.cdx.json -O dossier/ --cra-sidecar app.cra.yaml
    sbom-tools cra-docs app.cdx.json -O dossier/ --cra-product-class important-class-1")]
struct CraDocsArgs {
    /// Path to the SBOM file
    sbom: PathBuf,

    /// Output directory (will be created if it doesn't exist)
    #[arg(short = 'O', long, default_value = "cra-dossier")]
    output_dir: PathBuf,

    /// The old name of `-O`, for one more release.
    #[arg(
        short = 'o',
        long = "output",
        value_name = "OUTPUT_DIR",
        hide = true,
        conflicts_with = "output_dir"
    )]
    old_output: Option<PathBuf>,

    #[command(flatten)]
    cra_sidecar: CraSidecarArgs,

    #[command(flatten)]
    compliance: ComplianceRunArgs,

    /// Overwrite existing dossier files (by default a re-run refuses to
    /// clobber hand-completed documents)
    #[arg(long)]
    force: bool,
}

/// Advisory export format for `vex export`. Currently only CSAF v2.0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum VexExportFormatArg {
    /// CSAF v2.0 advisory document (default)
    #[default]
    Csaf,
}

/// Clap value parser for `--standard`.
///
/// Trims surrounding whitespace before matching so quoted comma lists like
/// `--standard "ntia, cra"` parse (the pre-typed hand parser applied
/// `str::trim`, and the config-file path still does via `FromStr`), then
/// delegates to [`StandardSelector`]'s alias-aware, case-insensitive
/// `FromStr`. `possible_values` forwards the ValueEnum table so `--help`
/// enumeration, shell completions, and clap's invalid-value error (with the
/// valid-value list) are identical to the plain `value_enum` parser.
#[derive(Clone)]
struct StandardSelectorParser;

impl clap::builder::TypedValueParser for StandardSelectorParser {
    type Value = StandardSelector;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> std::result::Result<Self::Value, clap::Error> {
        use clap::error::{ContextKind, ContextValue, ErrorKind};
        let raw = value
            .to_str()
            .ok_or_else(|| clap::Error::new(ErrorKind::InvalidUtf8).with_cmd(cmd))?;
        raw.trim().parse::<StandardSelector>().map_err(|_| {
            let mut err = clap::Error::new(ErrorKind::InvalidValue).with_cmd(cmd);
            if let Some(arg) = arg {
                err.insert(
                    ContextKind::InvalidArg,
                    ContextValue::String(arg.to_string()),
                );
            }
            err.insert(ContextKind::InvalidValue, ContextValue::String(raw.into()));
            err.insert(
                ContextKind::ValidValue,
                ContextValue::Strings(
                    StandardSelector::value_variants()
                        .iter()
                        .map(|v| v.canonical_name().to_string())
                        .collect(),
                ),
            );
            err
        })
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>> {
        Some(Box::new(
            StandardSelector::value_variants()
                .iter()
                .filter_map(clap::ValueEnum::to_possible_value),
        ))
    }
}

/// Parse a boolean environment/flag value leniently.
///
/// `SBOM_TOOLS_OFFLINE=1` (the natural spelling) used to hard-fail every
/// invocation because clap's default bool parser only accepts `true`/`false`.
/// Accepts 1/0, true/false, yes/no, on/off — case-insensitively. An empty
/// value (`SBOM_TOOLS_OFFLINE=`) counts as unset/false.
fn parse_env_bool(s: &str) -> std::result::Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "on" => Ok(true),
        "" | "0" | "false" | "no" | "n" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean value '{other}' \
             (accepted, case-insensitive: 1/0, true/false, yes/no, on/off)"
        )),
    }
}

/// Parse and validate `--cluster-threshold`: a finite similarity in 0.0..=1.0.
///
/// NaN, infinities, and out-of-range values used to be accepted silently and
/// produced nonsensical clustering.
fn parse_cluster_threshold(s: &str) -> std::result::Result<f64, String> {
    let value: f64 = s
        .parse()
        .map_err(|e| format!("invalid number '{s}': {e}"))?;
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(format!(
            "cluster threshold must be a finite value between 0.0 and 1.0, got '{s}'"
        ));
    }
    Ok(value)
}

/// Parse and validate `--min-score`: a finite score in 0..=100, as the config
/// file's `compliance.min_score` is checked.
///
/// `nan` was accepted, and no score is below it, so the gate always passed.
fn parse_min_score(s: &str) -> std::result::Result<f32, String> {
    let value: f32 = s
        .parse()
        .map_err(|e| format!("invalid number '{s}': {e}"))?;
    if !(0.0..=100.0).contains(&value) {
        return Err(format!("min score must be between 0 and 100, got '{s}'"));
    }
    Ok(value)
}

/// Parse and validate `--bom-type` at the CLI boundary.
///
/// An unrecognized value used to be silently dropped (falling back to content
/// auto-detection); it is now a hard error listing the valid spellings.
fn parse_bom_type(s: &str) -> std::result::Result<sbom_tools::BomProfile, String> {
    sbom_tools::BomProfile::from_str_opt(s).ok_or_else(|| {
        format!("invalid BOM type '{s}' (valid values: sbom, cbom, aibom; aliases: ai, mlbom)")
    })
}

/// Validate VEX state filter values at the CLI boundary.
fn validate_vex_state(s: &str) -> std::result::Result<String, String> {
    match s.to_lowercase().as_str() {
        "not_affected"
        | "notaffected"
        | "affected"
        | "fixed"
        | "under_investigation"
        | "underinvestigation"
        | "in_triage"
        | "none"
        | "missing" => Ok(s.to_string()),
        _ => Err(format!(
            "unknown VEX state: '{s}'. Valid values: \
             not_affected, affected, fixed, under_investigation, none"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parse_env_bool_accepts_common_spellings_case_insensitively() {
        for truthy in ["1", "true", "TRUE", "Yes", "y", "ON"] {
            assert_eq!(parse_env_bool(truthy), Ok(true), "{truthy}");
        }
        for falsy in ["0", "false", "False", "NO", "n", "off", "", " "] {
            assert_eq!(parse_env_bool(falsy), Ok(false), "{falsy:?}");
        }
    }

    #[test]
    fn parse_env_bool_rejects_garbage_with_accepted_values_listed() {
        let err = parse_env_bool("banana").unwrap_err();
        assert!(err.contains("banana"), "{err}");
        assert!(err.contains("1/0") && err.contains("true/false"), "{err}");
    }

    #[test]
    fn parse_cluster_threshold_accepts_finite_unit_interval() {
        assert_eq!(parse_cluster_threshold("0"), Ok(0.0));
        assert_eq!(parse_cluster_threshold("0.8"), Ok(0.8));
        assert_eq!(parse_cluster_threshold("1.0"), Ok(1.0));
    }

    #[test]
    fn parse_cluster_threshold_rejects_nan_infinite_and_out_of_range() {
        for bad in ["NaN", "nan", "-0.5", "1.5", "inf", "-inf", "1e300", "x"] {
            assert!(parse_cluster_threshold(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_min_score_takes_a_score_from_0_to_100() {
        for (good, value) in [("0", 0.0), ("72.5", 72.5), ("100", 100.0)] {
            assert_eq!(parse_min_score(good), Ok(value), "{good}");
        }
        for bad in ["nan", "NaN", "inf", "-1", "100.1", "700", "x", ""] {
            assert!(parse_min_score(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_bom_type_is_strict_and_lists_valid_values() {
        assert_eq!(parse_bom_type("sbom"), Ok(sbom_tools::BomProfile::Sbom));
        assert_eq!(parse_bom_type("CBOM"), Ok(sbom_tools::BomProfile::Cbom));
        assert_eq!(parse_bom_type("aibom"), Ok(sbom_tools::BomProfile::AiBom));
        let err = parse_bom_type("banana").unwrap_err();
        assert!(err.contains("banana"), "{err}");
        for valid in ["sbom", "cbom", "aibom"] {
            assert!(err.contains(valid), "must list '{valid}': {err}");
        }
    }

    /// The phantom `--no-fail-on-change` flag must not be advertised anywhere
    /// (it never existed), and the root exit-code table must document the
    /// central code 3 for usage and operational errors.
    #[test]
    fn help_text_matches_reality() {
        let mut cmd = Cli::command();
        cmd.build();
        let root = cmd.render_long_help().to_string();
        assert!(
            !root.contains("--no-fail-on-change"),
            "phantom flag in root help"
        );
        assert!(
            root.contains(
                "3  Usage error (unknown flag or value, missing argument) or operational"
            ),
            "root help must document exit 3 for usage and operational errors"
        );
        let diff = cmd
            .find_subcommand_mut("diff")
            .expect("diff subcommand")
            .render_long_help()
            .to_string();
        assert!(
            !diff.contains("--no-fail-on-change"),
            "phantom flag in diff help"
        );
        assert!(
            diff.contains("--fail-on-ml-regression"),
            "diff help must document exit 7 gate"
        );
    }
}
