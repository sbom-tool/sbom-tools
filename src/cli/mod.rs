//! CLI command handlers.
//!
//! This module provides testable command handlers that are invoked by the
//! binary (`src/command_line/dispatch.rs`).
//! Each handler implements the business logic for a specific CLI subcommand.

#[cfg(feature = "enrichment")]
mod cache;
mod convert;
mod cra_docs;
mod cra_standards_watch;
mod diff;
mod documents;
#[cfg(feature = "enrichment")]
mod enrich;
pub(crate) mod gates;
mod license_check;
mod log_fields;
mod merge;
mod multi;
mod quality;
mod query;
mod rules;
#[cfg(all(test, feature = "tui"))]
mod run_parity_tests;
mod tailor;
mod validate;
mod verify;
mod version_range;
mod vex;
mod view;
mod watch;

#[cfg(feature = "enrichment")]
pub use cache::{CacheAction, run_cache};
pub use convert::run_convert;
pub use cra_docs::{run_cra_docs, run_cra_docs_with_force};
pub use cra_standards_watch::{
    OnlineProbe, TrackedStandard, WatchOutputFormat, cra_catalogue, probe_cra_standards,
    run_cra_standards_watch,
};
pub use diff::run_diff;
#[cfg(feature = "enrichment")]
pub use enrich::run_enrich;
pub use license_check::run_license_check;
pub use log_fields::LogFields;
pub use merge::run_merge;
pub use multi::{MULTI_OUTPUT_FORMATS, run_diff_multi, run_matrix, run_timeline};
pub use quality::{QUALITY_OUTPUT_FORMATS, run_quality};
pub use query::{QUERY_OUTPUT_FORMATS, QueryFilter, run_query};
pub use rules::{RulesOutputFormat, parse_rule_id, run_rules, run_rules_explain};
pub use tailor::run_tailor;
pub use validate::{VALIDATE_OUTPUT_FORMATS, ValidateJsonSchema, run_validate};
pub use verify::{VerifyAction, run_verify};
pub use vex::{VEX_OUTPUT_FORMATS, VexAction, VexExportFormat, run_vex};
pub use view::run_view;
pub use watch::{WATCH_OUTPUT_FORMATS, run_watch};

// Re-export config types used by handlers
pub use crate::config::{DiffConfig, ViewConfig};

/// The formats `diff` and `view` render: every one but `oscal-json`, which is
/// an assessment (`validate`), and `sbomqs-json`, which is a score
/// (`quality`). A build without the `tui` feature has no `tui`.
pub const REPORT_OUTPUT_FORMATS: &[crate::reports::ReportFormat] = {
    use crate::reports::ReportFormat as F;
    &[
        F::Auto,
        #[cfg(feature = "tui")]
        F::Tui,
        F::SideBySide,
        F::Json,
        F::Sarif,
        F::Markdown,
        F::Html,
        F::Summary,
        F::Table,
        F::Csv,
        F::Ndjson,
    ]
};

/// Reject an output format the given command has no real renderer for.
///
/// Each command handler declares the formats it genuinely supports and calls
/// this before doing any work, so an unsupported `(command, format)` pair
/// fails with a clear error instead of silently substituting another format
/// (e.g. `validate -o html` used to fall through to the plain-text renderer,
/// and `diff -o oscal-json` used to emit plain JSON).
pub(crate) fn ensure_output_format_supported(
    command: &str,
    requested: crate::reports::ReportFormat,
    supported: &[crate::reports::ReportFormat],
) -> anyhow::Result<()> {
    use crate::reports::ReportFormat as F;
    if supported.contains(&requested) {
        return Ok(());
    }
    // The two that one command alone has, and the one a build may lack.
    let elsewhere = match requested {
        F::Tui if cfg!(not(feature = "tui")) => {
            ". This is a headless build of sbom-tools, without the terminal UI"
        }
        F::OscalJson => ". `sbom-tools validate -o oscal-json` writes the assessment results",
        F::SbomqsJson => ". `sbom-tools quality -o sbomqs-json` writes the sbomqs scores",
        _ => "",
    };
    anyhow::bail!(
        "output format '{requested}' is not supported by `sbom-tools {command}`; \
         supported formats: {}{elsewhere}",
        supported
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Resolve the CRA sidecar for a command.
///
/// A sidecar that fails to load is a hard error whether it was **explicitly**
/// requested (CLI flag or config file) or **auto-discovered** next to the
/// SBOM: silently scoring without discovered-but-broken metadata shifts the
/// verdict with only a stderr warning, and the identical file passed via
/// `--cra-sidecar` already hard-errors — the trust decision must not depend
/// on how the file was found.
pub(crate) fn load_cra_sidecar(
    explicit: Option<&std::path::Path>,
    sbom_path: &std::path::Path,
) -> anyhow::Result<Option<crate::model::CraSidecarMetadata>> {
    match explicit {
        Some(p) => crate::model::CraSidecarMetadata::from_file(p)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("Failed to load CRA sidecar from {}: {e}", p.display())),
        None => crate::model::CraSidecarMetadata::discover_for_sbom(sbom_path)
            .map_err(|e| anyhow::anyhow!("Failed to load auto-discovered CRA sidecar: {e}")),
    }
}

/// How the CNSA 2.0 and NIST PQC checks of a run judge quantum-vulnerable
/// cryptography: the shared `--pqc-mode`, `--pqc-profile` and
/// `--cnsa-category` flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PqcOptions {
    /// `--pqc-mode`; readiness unless set.
    pub mode: crate::quality::PqcMode,
    /// `--pqc-profile`, when given.
    pub profile: Option<crate::quality::PqcProfile>,
    /// `--cnsa-category`, when given.
    pub cnsa_category: Option<crate::quality::CnsaCategory>,
}

impl PqcOptions {
    /// The PQC inputs of a run: each flag (`mode`, `profile`,
    /// `cnsa_category`), else the config file's default for it
    /// (`compliance.pqc_mode`, `compliance.pqc_profile`,
    /// `compliance.cnsa_category`). The file's profile and category are
    /// defaults of deadline mode, so a run in readiness mode, such as one
    /// `--pqc-mode readiness` sets, ignores them.
    ///
    /// # Errors
    ///
    /// A config-file value that names no mode, profile or category (the
    /// config validator rejects it first).
    pub fn with_config_defaults(
        mode: Option<crate::quality::PqcMode>,
        profile: Option<crate::quality::PqcProfile>,
        cnsa_category: Option<crate::quality::CnsaCategory>,
        file: &crate::config::ComplianceConfig,
    ) -> anyhow::Result<Self> {
        let mode = match mode {
            Some(mode) => mode,
            None => config_value("pqc_mode", file.pqc_mode.as_deref())?.unwrap_or_default(),
        };
        let deadline = mode == crate::quality::PqcMode::Deadline;
        let profile = match profile {
            Some(profile) => Some(profile),
            None if deadline => config_value("pqc_profile", file.pqc_profile.as_deref())?,
            None => None,
        };
        let cnsa_category = match cnsa_category {
            Some(category) => Some(category),
            None if deadline => config_value("cnsa_category", file.cnsa_category.as_deref())?,
            None => None,
        };
        Ok(Self {
            mode,
            profile,
            cnsa_category,
        })
    }
}

/// The config file's `compliance.<key>` value, parsed as the flag of the
/// same name parses it (any case).
fn config_value<T: clap::ValueEnum>(key: &str, value: Option<&str>) -> anyhow::Result<Option<T>> {
    value
        .map(|v| T::from_str(v, true).map_err(|e| anyhow::anyhow!("invalid compliance.{key}: {e}")))
        .transpose()
}

/// The rule settings and the component scope of a run: the shared `--rule`
/// and `--include-excluded-scope` flags over the config file's
/// `compliance.rules` and `compliance.include_excluded_scope` (see
/// [`RuleOptions::from_flags`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleOptions {
    /// Per rule, off or the severity its findings get: the config file's
    /// settings, then each `--rule`, which wins for its rule.
    pub settings: crate::quality::RuleSettings,
    /// Whether the package rules judge components whose scope is excluded
    /// too; by default they leave them out.
    pub include_excluded_scope: bool,
}

impl RuleOptions {
    /// The rule options of a run: the config file's `compliance.rules`
    /// (rule id → setting), then each `--rule` value of `flags`, which wins
    /// over the file for its rule, and whether the package rules judge
    /// components whose scope is excluded (`--include-excluded-scope`, or
    /// the file's `compliance.include_excluded_scope`).
    ///
    /// # Errors
    ///
    /// A file entry that names no rule, a pass-only rule or no setting (the
    /// config validator rejects it first).
    pub fn from_flags(
        flags: &[(&'static str, crate::quality::RuleSetting)],
        include_excluded_scope: bool,
        file: &crate::config::ComplianceConfig,
    ) -> anyhow::Result<Self> {
        use crate::quality::{RuleSettings, SettingSource};
        let mut settings = RuleSettings::new();
        for (rule_id, value) in &file.rules {
            let setting = value
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid compliance.rules.{rule_id}: {e}"))?;
            settings
                .set(rule_id, setting, SettingSource::Config)
                .map_err(|e| anyhow::anyhow!("invalid compliance.rules.{rule_id}: {e}"))?;
        }
        for (rule_id, setting) in flags {
            settings
                .set(rule_id, *setting, SettingSource::Cli)
                .map_err(|e| anyhow::anyhow!("invalid --rule {rule_id}={setting}: {e}"))?;
        }
        Ok(Self {
            settings,
            include_excluded_scope: include_excluded_scope || file.include_excluded_scope,
        })
    }
}

/// Parse one `--rule RULE=SETTING` value: a rule id (any case) and `off`,
/// `info`, `warning` or `error`.
///
/// # Errors
///
/// No `=`, an unknown rule id (the message names the closest one), a
/// pass-only rule, whose passed checks have no severity, or an unknown
/// setting: a usage error (exit 3).
pub fn parse_rule_setting_arg(
    value: &str,
) -> std::result::Result<(&'static str, crate::quality::RuleSetting), String> {
    let Some((rule_id, setting)) = value.split_once('=') else {
        return Err(
            "expected RULE=SETTING, e.g. SBOM-NTIA-SUPPLIER=warning; SETTING is off, \
                    info, warning or error"
                .to_string(),
        );
    };
    let setting: crate::quality::RuleSetting = setting.parse()?;
    let rule_id = crate::quality::RuleSettings::new().set(
        rule_id,
        setting,
        crate::quality::SettingSource::Cli,
    )?;
    Ok((rule_id, setting))
}

/// Parse one `--fail-on RULE` value: a rule id (any case) that reports
/// findings.
///
/// # Errors
///
/// An unknown rule id (the message names the closest one) or a pass-only
/// rule, which never reports a finding: a usage error (exit 3).
pub fn parse_fail_on_arg(value: &str) -> std::result::Result<&'static str, String> {
    let rule_id = parse_rule_id(value)?;
    if crate::quality::rule_kind(rule_id) == Some(crate::quality::RuleKind::Pass) {
        return Err(format!(
            "{rule_id} reports passed checks, never a finding, so it can never fail a run"
        ));
    }
    Ok(rule_id)
}

/// The compliance inputs of a run, parsed strictly from the flags every
/// compliance-checking command shares: `--cra-product-class`, `--as-of`,
/// the PQC flags (`pqc`), and the rule settings and component scope
/// (`rules`). `diff`, `diff-multi`, `timeline` and `matrix` judge every
/// SBOM with these; the commands that judge one SBOM add its CRA sidecar
/// with [`compliance_run_config_for`].
///
/// # Errors
///
/// An unknown product class, an unparseable `--as-of`, or `--pqc-profile` or
/// `--cnsa-category` without `--pqc-mode deadline`, which only that mode
/// reads (usage errors, exit 3).
pub fn compliance_run_config(
    cra_product_class: Option<&str>,
    as_of: Option<&str>,
    pqc: PqcOptions,
    rules: &RuleOptions,
) -> anyhow::Result<crate::quality::ComplianceRunConfig> {
    let mut config = crate::quality::ComplianceRunConfig::new()
        .with_pqc_inputs(pqc.mode, pqc.profile, pqc.cnsa_category)
        .map_err(|_| {
            anyhow::anyhow!("--pqc-profile and --cnsa-category apply only with --pqc-mode deadline")
        })?
        .with_rule_settings(rules.settings.clone())
        .with_include_excluded_scope(rules.include_excluded_scope);
    if let Some(as_of) = as_of.map(parse_as_of).transpose()? {
        config = config.with_as_of(as_of);
    }
    if let Some(class) = parse_cra_product_class(cra_product_class)? {
        config = config.with_product_class(class);
    }
    Ok(config)
}

/// The compliance run of a command that judges the SBOM at `sbom_path`:
/// [`compliance_run_config`] plus the CRA sidecar from `explicit_sidecar`
/// (`--cra-sidecar` or the config file), else the one found next to the
/// SBOM (see [`load_cra_sidecar`]). `validate`, `quality`, `view` (and its
/// TUI) and `cra-docs` all build their run here, so they judge one SBOM with
/// the same inputs. A sidecar `productClass` that differs from
/// `--cra-product-class` wins, with a warning on stderr.
pub(crate) fn compliance_run_config_for(
    sbom_path: &std::path::Path,
    explicit_sidecar: Option<&std::path::Path>,
    cra_product_class: Option<&str>,
    as_of: Option<&str>,
    pqc: PqcOptions,
    rules: &RuleOptions,
) -> anyhow::Result<crate::quality::ComplianceRunConfig> {
    let mut config = compliance_run_config(cra_product_class, as_of, pqc, rules)?;
    if let Some(sidecar) = load_cra_sidecar(explicit_sidecar, sbom_path)? {
        config = config.with_sidecar(sidecar);
    }
    config.warn_on_product_class_conflict(sbom_path);
    Ok(config)
}

/// Parse an **explicitly** passed `--cra-product-class` value strictly.
///
/// A typo'd class used to be silently dropped (`parse_cli` → `None`, scored
/// as `Default` class), flipping CRA verdicts with zero diagnostics. An
/// unrecognized value is now a hard error listing the valid spellings —
/// matching the config-file validator. Sidecar-derived and auto-discovered
/// classes are unaffected (they never route through this helper).
pub(crate) fn parse_cra_product_class(
    value: Option<&str>,
) -> anyhow::Result<Option<crate::model::CraProductClass>> {
    value
        .map(|s| {
            crate::model::CraProductClass::parse_cli_strict(s)
                .map_err(|e| anyhow::anyhow!("invalid --cra-product-class: {e}"))
        })
        .transpose()
}

/// Check the `--sarif-base` and `--sarif-category` values before any SBOM is
/// read: the base must name a directory and the category must not be blank.
/// Only `-o sarif` reads them, so other formats skip the check.
pub(crate) fn check_sarif_flags(
    output: crate::reports::ReportFormat,
    base: Option<&std::path::Path>,
    category: Option<&str>,
) -> anyhow::Result<()> {
    if output != crate::reports::ReportFormat::Sarif {
        return Ok(());
    }
    if let Some(base) = base
        && !base.is_dir()
    {
        anyhow::bail!("invalid --sarif-base {}: not a directory", base.display());
    }
    if category.is_some_and(|c| c.trim().is_empty()) {
        anyhow::bail!("invalid --sarif-category: must not be blank");
    }
    Ok(())
}

/// The SBOM file a SARIF run's results point into: `sbom`, parsed from
/// `content` read at `path`, named relative to `sarif_base` or, by default,
/// to the repository the file is in (see
/// [`crate::reports::SarifArtifactLocation::for_sbom_path`]).
pub(crate) fn sarif_artifact(
    path: &std::path::Path,
    sarif_base: Option<&std::path::Path>,
    sbom: &crate::model::NormalizedSbom,
    content: &str,
) -> anyhow::Result<crate::reports::SarifArtifact> {
    let location =
        crate::reports::SarifArtifactLocation::for_sbom_path(path, sarif_base).map_err(|e| {
            anyhow::anyhow!(
                "cannot name {} for SARIF output relative to {}: {e}",
                path.display(),
                sarif_base
                    .map_or_else(|| "its repository".to_string(), |b| b.display().to_string())
            )
        })?;
    if location.uri_base_id().is_none() && location.uri() != "-" {
        tracing::warn!(
            "{} is outside the SARIF base directory; results name it by its absolute path",
            path.display()
        );
    }
    Ok(crate::reports::SarifArtifact::new(location, sbom, content))
}

/// The gates that judge the vulnerability list, and so need it complete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct VulnGates {
    pub fail_on_vuln: bool,
    pub fail_on_kev: bool,
    pub fail_on_vex_gap: bool,
}

impl VulnGates {
    /// The gates of a diff-style run.
    pub(crate) const fn of(
        behavior: &crate::config::BehaviorConfig,
        filtering: &crate::config::FilterConfig,
    ) -> Self {
        Self {
            fail_on_vuln: behavior.fail_on_vuln,
            fail_on_kev: behavior.fail_on_kev,
            fail_on_vex_gap: filtering.fail_on_vex_gap,
        }
    }

    /// Only `--fail-on-vuln`, for commands that have no other gate.
    pub(crate) const fn vuln_only(fail_on_vuln: bool) -> Self {
        Self {
            fail_on_vuln,
            fail_on_kev: false,
            fail_on_vex_gap: false,
        }
    }

    /// The flags of the gates that are set.
    fn flags(self) -> Vec<&'static str> {
        [
            (self.fail_on_vuln, "--fail-on-vuln"),
            (self.fail_on_kev, "--fail-on-kev"),
            (self.fail_on_vex_gap, "--fail-on-vex-gap"),
        ]
        .into_iter()
        .filter_map(|(set, flag)| set.then_some(flag))
        .collect()
    }
}

/// Stop a run whose vulnerability gates cannot be judged.
///
/// With `--enrich-vulns`, `--fail-on-vuln`, `--fail-on-kev` and
/// `--fail-on-vex-gap` all judge the vulnerabilities OSV adds. When OSV could
/// not be queried, or a lookup failed, that list is short and each gate would
/// pass on missing data (fail open): a KEV-listed CVE nobody looked up is not
/// in the list to be flagged. Like `--fail-on-kev` without the KEV catalog,
/// that is an operational error (exit 3), not a verdict.
pub(crate) fn require_vuln_data(gates: VulnGates, osv_missing: bool) -> anyhow::Result<()> {
    let flags = gates.flags();
    if osv_missing && !flags.is_empty() {
        let verb = if flags.len() == 1 {
            "requires"
        } else {
            "require"
        };
        anyhow::bail!(
            "{} {verb} vulnerability data: --enrich-vulns was requested but \
             OSV data is missing or incomplete (see the warning above for the cause; if running \
             offline, pre-populate the cache first)",
            flags.join(" and ")
        );
    }
    Ok(())
}

/// Stop a run whose `--fail-on-kev` gate cannot be judged.
///
/// The gate reads the flags the KEV catalog sets on the vulnerabilities. A
/// run that has no catalog (it was not asked for, it could not be loaded, or
/// this build cannot load one) flags nothing, and the gate would pass on
/// missing data (fail open). That is an operational error (exit 3). The
/// source has already printed why it failed.
pub(crate) fn require_kev_data(
    fail_on_kev: bool,
    outcomes: impl IntoIterator<Item = crate::pipeline::SourceOutcome>,
) -> anyhow::Result<()> {
    use crate::pipeline::SourceOutcome;

    if !fail_on_kev {
        return Ok(());
    }
    if cfg!(not(feature = "enrichment")) {
        anyhow::bail!(
            "--fail-on-kev requires KEV data: this binary was built without the \
             'enrichment' feature. Rebuild with: cargo build --features enrichment"
        );
    }
    for outcome in outcomes {
        match outcome {
            SourceOutcome::Done => {}
            // The CLI switches KEV on with the flag; a configuration built
            // by hand may not have.
            SourceOutcome::NotRequested => {
                anyhow::bail!("--fail-on-kev requires KEV data: KEV enrichment is not enabled")
            }
            SourceOutcome::Failed => anyhow::bail!(
                "--fail-on-kev requires KEV data: KEV catalog could not be loaded \
                 (see warning above for the cause; if running offline, pre-populate \
                 the KEV cache first)"
            ),
        }
    }
    Ok(())
}

/// Stop a run that was given VEX documents and could not read them.
///
/// Its report would read as if their statements had been applied: `vex` and
/// `enrich` stop too. The source has already printed which one and why.
pub(crate) fn require_vex_documents(
    config: &crate::config::EnrichmentConfig,
    runs: &[&crate::pipeline::AggregatedEnrichmentStats],
) -> anyhow::Result<()> {
    use crate::pipeline::{EnrichmentSource, SourceOutcome};

    if runs
        .iter()
        .any(|run| run.outcome(EnrichmentSource::Vex, config) == SourceOutcome::Failed)
    {
        anyhow::bail!(
            "the VEX documents were not applied, so there is no report (see the warning above \
             for the cause)"
        );
    }
    Ok(())
}

/// Stop a run that lacks data it was told to use, for any of the SBOMs in
/// `runs`: the VEX documents it was given ([`require_vex_documents`]), and
/// what its vulnerability gates judge, the vulnerabilities from OSV
/// ([`require_vuln_data`]) and the KEV catalog ([`require_kev_data`]).
/// `diff`, `diff-multi`, `timeline` and `matrix` all check here, so a gate
/// means the same in each.
pub(crate) fn require_gate_data(
    gates: VulnGates,
    config: &crate::config::EnrichmentConfig,
    runs: &[&crate::pipeline::AggregatedEnrichmentStats],
) -> anyhow::Result<()> {
    require_vex_documents(config, runs)?;
    require_vuln_data(gates, runs.iter().any(|run| run.osv_missing(config)))?;
    require_kev_data(
        gates.fail_on_kev,
        runs.iter()
            .map(|run| run.outcome(crate::pipeline::EnrichmentSource::Kev, config)),
    )
}

/// Say that the vulnerability gates have no data to judge: the SBOMs they
/// judge list no vulnerability, and OSV was not asked for any. A pass then
/// says nothing about the components. It is no error, since an SBOM that a
/// scanner found clean looks the same. `subject` is the SBOMs and their verb,
/// such as "the new SBOM lists".
pub(crate) fn warn_no_vuln_data<'a>(
    gates: VulnGates,
    config: &crate::config::EnrichmentConfig,
    subject: &str,
    judged: impl IntoIterator<Item = &'a crate::model::NormalizedSbom>,
) {
    if let Some(notice) = no_vuln_data_notice(gates, config, subject, judged) {
        eprintln!("{notice}");
    }
}

fn no_vuln_data_notice<'a>(
    gates: VulnGates,
    config: &crate::config::EnrichmentConfig,
    subject: &str,
    judged: impl IntoIterator<Item = &'a crate::model::NormalizedSbom>,
) -> Option<String> {
    let flags = gates.flags();
    let nothing_listed = || {
        judged
            .into_iter()
            .flat_map(|sbom| sbom.components.values())
            .all(|component| component.vulnerabilities.is_empty())
    };
    if flags.is_empty() || config.enabled || !nothing_listed() {
        return None;
    }
    Some(format!(
        "Warning: {} {} no vulnerability data to judge: {subject} none, and they are looked up \
         only with --enrich-vulns",
        flags.join(" and "),
        if flags.len() == 1 { "has" } else { "have" },
    ))
}

/// Stop a command that exists to fetch data, `enrich` and `cache warm`, when
/// a source it was asked for did not answer, or an OSV lookup failed, so that
/// vulnerabilities may be missing. Both used to say they were done and exit
/// 0. The source has already printed the cause; `outcome` is what the command
/// did not do.
///
/// Another source with some failed lookups has only warned: one package its
/// registry cannot answer for should not cost the data of all the others.
#[cfg(feature = "enrichment")]
pub(crate) fn require_enrichment(
    config: &crate::config::EnrichmentConfig,
    run: &crate::pipeline::AggregatedEnrichmentStats,
    outcome: &str,
) -> anyhow::Result<()> {
    use crate::pipeline::{EnrichmentSource, SourceOutcome};

    let problems: Vec<&str> = EnrichmentSource::ALL
        .into_iter()
        .filter_map(|source| match run.outcome(source, config) {
            SourceOutcome::Failed => Some(source.failure()),
            SourceOutcome::Done if source == EnrichmentSource::Osv && run.osv_missing(config) => {
                Some("OSV vulnerability data is incomplete")
            }
            _ => None,
        })
        .collect();
    if problems.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "{}: {outcome} (see the warnings above for the cause)",
        problems.join(", ")
    )
}

/// What a TUI's footer says of the sources that gave no data in `runs`: each
/// source once, in running order.
#[cfg(feature = "tui")]
pub(crate) fn failed_enrichment_notice(
    config: &crate::config::EnrichmentConfig,
    runs: &[&crate::pipeline::AggregatedEnrichmentStats],
) -> Option<String> {
    let failed: Vec<&str> = crate::pipeline::EnrichmentSource::ALL
        .into_iter()
        .filter(|source| {
            runs.iter()
                .any(|run| run.failed_sources(config).contains(source))
        })
        .map(crate::pipeline::EnrichmentSource::failure)
        .collect();
    (!failed.is_empty()).then(|| format!("Warning: {}", failed.join(", ")))
}

/// Say that a build without the `enrichment` feature ran no source. With the
/// feature, each source says why it failed as it runs.
pub(crate) fn warn_enrichment_unavailable(run: &crate::pipeline::AggregatedEnrichmentStats) {
    if cfg!(not(feature = "enrichment")) {
        for warning in &run.warnings {
            eprintln!("Warning: {warning}");
        }
    }
}

/// Say that no component is from the ecosystem a flag names, and which ones
/// the SBOMs have: a name with a typo otherwise reads as "none found".
pub(crate) fn warn_unmatched_ecosystem<'a>(
    flag: &str,
    name: &str,
    sboms: impl IntoIterator<Item = &'a crate::model::NormalizedSbom>,
) {
    if let Some(notice) = unmatched_ecosystem_notice(flag, name, sboms) {
        eprintln!("{notice}");
    }
}

fn unmatched_ecosystem_notice<'a>(
    flag: &str,
    name: &str,
    sboms: impl IntoIterator<Item = &'a crate::model::NormalizedSbom>,
) -> Option<String> {
    let mut seen = SeenEcosystems::looking_for(name);
    for sbom in sboms {
        seen.add(sbom);
    }
    seen.notice(flag, name)
}

/// The ecosystems of the SBOMs of a run, for the notice of
/// [`warn_unmatched_ecosystem`] when the SBOMs are not in memory together.
pub(crate) struct SeenEcosystems {
    wanted: crate::model::Ecosystem,
    found: bool,
    others: std::collections::BTreeSet<String>,
}

impl SeenEcosystems {
    pub(crate) fn looking_for(name: &str) -> Self {
        Self {
            wanted: crate::model::Ecosystem::from_name(name),
            found: false,
            others: std::collections::BTreeSet::new(),
        }
    }

    pub(crate) fn add(&mut self, sbom: &crate::model::NormalizedSbom) {
        for ecosystem in sbom
            .components
            .values()
            .filter_map(|c| c.ecosystem.as_ref())
        {
            if self.found {
                return;
            }
            if *ecosystem == self.wanted {
                self.found = true;
            } else {
                self.others.insert(ecosystem.to_string());
            }
        }
    }

    pub(crate) fn notice(&self, flag: &str, name: &str) -> Option<String> {
        use crate::reports::escape::sanitize_line;

        if self.found {
            return None;
        }
        let present = if self.others.is_empty() {
            "none is recorded".to_string()
        } else {
            // A purl can name any type, so the list has a limit.
            let names: Vec<&str> = self.others.iter().take(20).map(String::as_str).collect();
            format!("there are {}", sanitize_line(&names.join(", ")))
        };
        Some(format!(
            "Warning: {flag} {}: no component is from this ecosystem ({present})",
            sanitize_line(name)
        ))
    }
}

/// Parse an `--as-of` evaluation-clock value (shared by every command that
/// takes the flag, through [`compliance_run_config`]). The spellings are the
/// library's [`crate::quality::parse_as_of`], which the C ABI's `as_of`
/// option reads too:
/// - RFC 3339 datetime with offset (`2027-01-01T00:00:00Z`, `…+02:00`)
/// - offset-less datetime, taken as UTC (`2027-01-01T00:00:00`)
/// - bare date, meaning midnight UTC (`2027-01-01`)
pub(crate) fn parse_as_of(raw: &str) -> anyhow::Result<jiff::Timestamp> {
    crate::quality::parse_as_of(raw).map_err(|e| anyhow::anyhow!("invalid --as-of {raw:?}: {e}"))
}

/// `err` as the default `fn main() -> Result` termination prints it: the
/// message, then the "Caused by:" chain. Every line is cleaned like SBOM
/// text, since an error can quote a file name or a value from the SBOM, and
/// both can come from a pull request. Multi-line messages keep their breaks,
/// but no line can start a workflow command or carry a terminal escape.
///
/// A cause that the message above it ends with is left out: many errors of
/// the library quote their cause, and `Parse failed for a.json: Unknown SBOM
/// format` was followed by "Caused by: Unknown SBOM format".
#[must_use]
pub fn error_report(err: &anyhow::Error) -> String {
    let mut messages: Vec<String> = Vec::new();
    for cause in err.chain().map(ToString::to_string) {
        if !messages.last().is_some_and(|above| above.ends_with(&cause)) {
            messages.push(cause);
        }
    }
    let mut report = messages.remove(0);
    if !messages.is_empty() {
        report.push_str("\n\nCaused by:");
    }
    // The layout of anyhow's own report: causes are numbered when there are
    // several, and the lines of one are indented alike.
    let numbered = messages.len() > 1;
    for (n, cause) in messages.iter().enumerate() {
        let (first, rest) = if numbered {
            (format!("{n:>5}: "), "       ")
        } else {
            ("    ".to_string(), "    ")
        };
        report.push('\n');
        report.push_str(&first);
        report.push_str(&cause.replace('\n', &format!("\n{rest}")));
    }
    // `RUST_BACKTRACE=1`
    if err.backtrace().status() == std::backtrace::BacktraceStatus::Captured {
        report.push_str(&format!("\n\nStack backtrace:\n{}", err.backtrace()));
    }
    clean_lines(report.trim_end())
}

/// A message of more than one line that quotes untrusted text, such as a
/// usage error naming an argument: each line cleaned like SBOM text, the line
/// breaks kept.
#[must_use]
pub fn clean_lines(message: &str) -> String {
    message
        .split('\n')
        .map(crate::reports::escape::sanitize_line)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {

    /// `--fail-on-kev` is judged only when every SBOM has the catalog's
    /// answer; otherwise the run is an error, whichever SBOM lacks it.
    #[cfg(feature = "enrichment")]
    #[test]
    fn the_kev_gate_needs_the_catalog_for_every_sbom() {
        use crate::pipeline::SourceOutcome::{Done, Failed, NotRequested};

        assert!(super::require_kev_data(true, [Done, Done]).is_ok());
        // Without the gate, a failed source is a warning.
        assert!(super::require_kev_data(false, [Failed, NotRequested]).is_ok());

        let failed = super::require_kev_data(true, [Done, Failed])
            .unwrap_err()
            .to_string();
        assert!(failed.contains("could not be loaded"), "{failed}");
        let not_asked = super::require_kev_data(true, [NotRequested, NotRequested])
            .unwrap_err()
            .to_string();
        assert!(not_asked.contains("is not enabled"), "{not_asked}");
    }

    /// A gate that passes on an SBOM nobody scanned looks like a clean
    /// result, so the run says that it had nothing to judge.
    #[test]
    fn a_gate_without_vulnerability_data_says_so() {
        use crate::config::EnrichmentConfig;
        use crate::model::{Component, NormalizedSbom, VulnerabilityRef, VulnerabilitySource};

        let mut unscanned = NormalizedSbom::default();
        unscanned.add_component(Component::new("a".to_string(), "a".to_string()));
        let mut scanned = NormalizedSbom::default();
        let mut component = Component::new("b".to_string(), "b".to_string());
        component.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2026-0001".to_string(),
            VulnerabilitySource::Osv,
        ));
        scanned.add_component(component);

        let off = EnrichmentConfig::default();
        let gate = super::VulnGates::vuln_only(true);
        let notice = |gates, config, judged: &[&NormalizedSbom]| {
            super::no_vuln_data_notice(gates, config, "the SBOM lists", judged.iter().copied())
        };
        assert_eq!(
            notice(gate, &off, &[&unscanned]).as_deref(),
            Some(
                "Warning: --fail-on-vuln has no vulnerability data to judge: the SBOM lists \
                 none, and they are looked up only with --enrich-vulns"
            )
        );
        let both = super::VulnGates {
            fail_on_kev: true,
            ..gate
        };
        assert!(
            notice(both, &off, &[&unscanned])
                .is_some_and(|n| n.contains("--fail-on-vuln and --fail-on-kev have no"))
        );
        // Something to judge, a lookup, or no gate: nothing to say.
        assert_eq!(notice(gate, &off, &[&unscanned, &scanned]), None);
        let osv = EnrichmentConfig::osv();
        assert_eq!(notice(gate, &osv, &[&unscanned]), None);
        assert_eq!(
            notice(super::VulnGates::default(), &off, &[&unscanned]),
            None
        );
    }

    /// The footer names a source once, however many SBOMs it failed for,
    /// and in the order the sources run.
    #[cfg(feature = "tui")]
    #[test]
    fn the_footer_names_each_failed_source_once() {
        use crate::pipeline::AggregatedEnrichmentStats;

        let config = crate::config::EnrichmentConfig::osv().with_kev();
        let nothing_ran = AggregatedEnrichmentStats::default();

        assert_eq!(
            super::failed_enrichment_notice(&config, &[&nothing_ran, &nothing_ran]).as_deref(),
            Some("Warning: OSV vulnerability enrichment failed, KEV enrichment failed")
        );
        assert_eq!(
            super::failed_enrichment_notice(
                &crate::config::EnrichmentConfig::default(),
                &[&nothing_ran]
            ),
            None
        );
    }

    #[test]
    fn an_ecosystem_nobody_has_is_named_with_those_there_are() {
        use crate::model::{Component, Ecosystem, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let notice = |sbom: &NormalizedSbom, name: &str| {
            super::unmatched_ecosystem_notice("--ecosystem", name, [sbom])
        };
        assert_eq!(
            notice(&sbom, "npm").as_deref(),
            Some(
                "Warning: --ecosystem npm: no component is from this ecosystem \
                 (none is recorded)"
            )
        );
        for (name, ecosystem) in [
            ("a", Ecosystem::Npm),
            ("b", Ecosystem::Golang),
            ("c", Ecosystem::Unknown("x\n::error::y".to_string())),
        ] {
            let mut component = Component::new(name.to_string(), name.to_string());
            component.ecosystem = Some(ecosystem);
            sbom.add_component(component);
        }
        assert_eq!(notice(&sbom, "go"), None);
        assert_eq!(
            notice(&sbom, "gom").as_deref(),
            Some(
                "Warning: --ecosystem gom: no component is from this ecosystem \
                 (there are golang, npm, x\\n::error::y)"
            )
        );
    }

    #[test]
    fn parse_as_of_accepts_rfc3339_with_offset() {
        let t = super::parse_as_of("2027-01-01T02:00:00+02:00").unwrap();
        assert_eq!(t, crate::utils::time::utc(2027, 1, 1, 0, 0, 0));
    }

    #[test]
    fn parse_as_of_accepts_offsetless_datetime_as_utc() {
        // Regression: this spelling used to fail with a misleading
        // "trailing input" error from the bare-date fallback.
        let t = super::parse_as_of("2027-01-01T12:30:00").unwrap();
        assert_eq!(t, crate::utils::time::utc(2027, 1, 1, 12, 30, 0));
    }

    #[test]
    fn parse_as_of_accepts_bare_date_as_midnight_utc() {
        let t = super::parse_as_of("2027-01-01").unwrap();
        assert_eq!(t, crate::utils::time::utc(2027, 1, 1, 0, 0, 0));
    }

    #[test]
    fn parse_as_of_error_names_every_accepted_form() {
        let err = super::parse_as_of("not-a-date").unwrap_err().to_string();
        assert!(err.contains("not-a-date"));
        assert!(err.contains("RFC 3339"), "must name RFC 3339: {err}");
        assert!(
            err.contains("offset-less") && err.contains("UTC"),
            "must explain the offset-less form: {err}"
        );
        assert!(err.contains("YYYY-MM-DD"), "must name the date form: {err}");
    }

    /// The config file's PQC keys are defaults: each flag wins, and the
    /// file's profile and category reach only a run in deadline mode.
    #[test]
    fn pqc_options_take_the_config_file_as_defaults() {
        use crate::quality::{CnsaCategory, PqcMode, PqcProfile};
        let file = crate::config::ComplianceConfig {
            pqc_mode: Some("deadline".to_string()),
            pqc_profile: Some("federal".to_string()),
            cnsa_category: Some("niche".to_string()),
            ..Default::default()
        };
        let from_file = super::PqcOptions::with_config_defaults(None, None, None, &file).unwrap();
        assert_eq!(
            from_file,
            super::PqcOptions {
                mode: PqcMode::Deadline,
                profile: Some(PqcProfile::Federal),
                cnsa_category: Some(CnsaCategory::Niche),
            }
        );
        let flags = super::PqcOptions::with_config_defaults(
            None,
            Some(PqcProfile::Nist),
            Some(CnsaCategory::WebCloud),
            &file,
        )
        .unwrap();
        assert_eq!(flags.profile, Some(PqcProfile::Nist));
        assert_eq!(flags.cnsa_category, Some(CnsaCategory::WebCloud));
        // `--pqc-mode readiness` drops the file's deadline-mode defaults.
        let readiness =
            super::PqcOptions::with_config_defaults(Some(PqcMode::Readiness), None, None, &file)
                .unwrap();
        assert_eq!(readiness, super::PqcOptions::default());
        // No file value: readiness, as before.
        let none = super::PqcOptions::with_config_defaults(
            None,
            None,
            None,
            &crate::config::ComplianceConfig::default(),
        )
        .unwrap();
        assert_eq!(none, super::PqcOptions::default());
    }

    /// The `--rule` flags win over the config file's settings for their own
    /// rules, and each setting remembers where it comes from.
    #[test]
    fn rule_options_put_the_flags_over_the_file() {
        use crate::quality::{RuleSetting, SettingSource};
        let file = crate::config::ComplianceConfig {
            rules: [("sbom-ntia-supplier", "off"), ("SBOM-NTIA-VERSION", "info")]
                .into_iter()
                .map(|(id, setting)| (id.to_string(), setting.to_string()))
                .collect(),
            include_excluded_scope: true,
            ..Default::default()
        };
        let flag = super::parse_rule_setting_arg("SBOM-NTIA-SUPPLIER=Error").unwrap();
        assert_eq!(flag, ("SBOM-NTIA-SUPPLIER", RuleSetting::Error));
        let options = super::RuleOptions::from_flags(&[flag], false, &file).unwrap();
        assert!(options.include_excluded_scope, "the file's switch applies");
        assert_eq!(
            options.settings.get("SBOM-NTIA-SUPPLIER"),
            Some((RuleSetting::Error, SettingSource::Cli))
        );
        assert_eq!(
            options.settings.get("SBOM-NTIA-VERSION"),
            Some((RuleSetting::Info, SettingSource::Config))
        );

        let err = super::parse_rule_setting_arg("SBOM-NTIA-SUPPLIER:warning").unwrap_err();
        assert!(err.contains("RULE=SETTING"), "{err}");
        let err = super::parse_fail_on_arg("SBOM-PQC-009").unwrap_err();
        assert!(err.contains("never a finding"), "{err}");
        assert_eq!(
            super::parse_fail_on_arg("sbom-ntia-supplier"),
            Ok("SBOM-NTIA-SUPPLIER")
        );
    }

    #[test]
    fn parse_cra_product_class_is_strict_and_lists_valid_values() {
        assert_eq!(
            super::parse_cra_product_class(Some("critical")).unwrap(),
            Some(crate::model::CraProductClass::Critical)
        );
        assert_eq!(super::parse_cra_product_class(None).unwrap(), None);
        let err = super::parse_cra_product_class(Some("critcal"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("critcal"), "must name the bad value: {err}");
        for valid in [
            "default",
            "important-class-1",
            "important-class-2",
            "critical",
        ] {
            assert!(err.contains(valid), "must list '{valid}': {err}");
        }
    }

    /// A file name or SBOM value quoted in an error cannot start a workflow
    /// command or send a terminal escape, and the "Caused by:" chain keeps
    /// its layout.
    #[test]
    fn error_report_cleans_every_line() {
        let err = anyhow::anyhow!("Unknown SBOM format")
            .context("x\n::error file=a::FORGED\u{1b}[31m\u{202E}.cdx.json")
            .context("\r::warning::FORGED at line start");
        let report = super::error_report(&err);
        for line in report.lines() {
            assert!(
                !line.trim_start().starts_with("::"),
                "a line starts a workflow command: {line:?}\n{report}"
            );
        }
        assert!(!report.contains(['\u{1b}', '\r', '\u{202E}']), "{report:?}");
        // The CR shows as a visible `\n`, so the line starts with a backslash.
        assert!(report.starts_with("\\n::warning::FORGED"), "{report}");
        assert!(report.contains("\n\nCaused by:\n    0: x\n"), "{report}");
        assert!(report.contains("\n    1: Unknown SBOM format"), "{report}");
        // An error without hostile text prints exactly as anyhow prints it,
        // with one cause and with several, of more than one line too.
        for plain in [
            anyhow::anyhow!("inner").context("outer"),
            anyhow::anyhow!("one\ntwo")
                .context("middle")
                .context("outer"),
            anyhow::anyhow!("one\ntwo").context("outer"),
            anyhow::anyhow!("alone"),
        ] {
            assert_eq!(super::error_report(&plain), format!("{plain:?}"));
        }
    }

    /// Every failed read was reported twice: the error quotes its cause, and
    /// the chain gave the cause again.
    #[test]
    fn error_report_gives_a_quoted_cause_once() {
        let err = anyhow::Error::from(crate::pipeline::PipelineError::ParseFailed {
            path: "a.json".to_string(),
            source: anyhow::anyhow!("No such file").context("Failed to read SBOM file a.json"),
        });
        assert_eq!(
            super::error_report(&err)
                .split("\n\nStack backtrace:")
                .next(),
            Some(
                "Parse failed for a.json: Failed to read SBOM file a.json\n\n\
                 Caused by:\n    No such file"
            )
        );
    }
}
