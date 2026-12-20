//! The one place an SBOM is enriched.
//!
//! [`enrich_sbom_full`] runs every source a configuration asks for (OSV, KEV,
//! EPSS, end-of-life, staleness, the HuggingFace Hub, VEX documents) in one
//! order, builds each source's client from the same settings, and says what
//! became of each source ([`AggregatedEnrichmentStats::outcome`]). Every
//! command that enriches calls it: a source, a setting or a gate added here
//! reaches all of them.

use crate::config::EnrichmentConfig;
use crate::model::NormalizedSbom;

/// A source of enrichment data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnrichmentSource {
    /// Vulnerabilities from OSV
    Osv,
    /// CISA's Known Exploited Vulnerabilities catalog
    Kev,
    /// FIRST EPSS exploit-probability scores
    Epss,
    /// End-of-life dates from endoflife.date
    Eol,
    /// Staleness from the package registries
    Staleness,
    /// ML-model data from the HuggingFace Hub
    HuggingFace,
    /// VEX documents
    Vex,
}

impl EnrichmentSource {
    /// Every source, in the order they run: the overlays on vulnerabilities
    /// (KEV, EPSS, and VEX last) come after OSV, which finds them.
    pub const ALL: [Self; 7] = [
        Self::Osv,
        Self::Kev,
        Self::Epss,
        Self::Eol,
        Self::Staleness,
        Self::HuggingFace,
        Self::Vex,
    ];

    /// Whether `config` asks for this source.
    #[must_use]
    pub fn requested(self, config: &EnrichmentConfig) -> bool {
        match self {
            Self::Osv => config.enabled,
            Self::Kev => config.enable_kev,
            Self::Epss => config.enable_epss,
            Self::Eol => config.enable_eol,
            Self::Staleness => config.enable_staleness,
            Self::HuggingFace => config.enable_huggingface,
            Self::Vex => !config.vex_paths.is_empty(),
        }
    }

    /// What a run says when this source gave no data.
    #[must_use]
    pub const fn failure(self) -> &'static str {
        match self {
            Self::Osv => "OSV vulnerability enrichment failed",
            Self::Kev => "KEV enrichment failed",
            Self::Epss => "EPSS enrichment failed",
            Self::Eol => "EOL enrichment failed",
            Self::Staleness => "Staleness enrichment failed",
            Self::HuggingFace => "HuggingFace enrichment failed",
            Self::Vex => "VEX enrichment failed",
        }
    }
}

/// What became of one source in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOutcome {
    /// The configuration did not ask for it.
    NotRequested,
    /// It ran. For OSV this does not say every lookup succeeded: see
    /// [`AggregatedEnrichmentStats::osv_missing`].
    Done,
    /// It was asked for and gave no data: the source could not be reached,
    /// its data could not be read, or this build has no `enrichment`
    /// feature.
    Failed,
}

/// Aggregated enrichment statistics across all enrichment sources.
#[derive(Debug, Default, Clone)]
pub struct AggregatedEnrichmentStats {
    /// OSV vulnerability enrichment stats
    #[cfg(feature = "enrichment")]
    pub osv: Option<crate::enrichment::EnrichmentStats>,
    /// End-of-life enrichment stats
    #[cfg(feature = "enrichment")]
    pub eol: Option<crate::enrichment::EolEnrichmentStats>,
    /// VEX enrichment stats
    #[cfg(feature = "enrichment")]
    pub vex: Option<crate::enrichment::VexEnrichmentStats>,
    /// CISA KEV enrichment stats
    #[cfg(feature = "enrichment")]
    pub kev: Option<crate::enrichment::KevEnrichmentStats>,
    /// FIRST EPSS enrichment stats
    #[cfg(feature = "enrichment")]
    pub epss: Option<crate::enrichment::EpssEnrichmentStats>,
    /// Dependency staleness enrichment stats
    #[cfg(feature = "enrichment")]
    pub staleness: Option<crate::enrichment::StalenessEnrichmentStats>,
    /// HuggingFace Hub (ML-model) enrichment stats
    #[cfg(feature = "enrichment")]
    pub huggingface: Option<crate::enrichment::HuggingFaceEnrichmentStats>,
    /// Warnings for display (non-fatal enrichment failures)
    pub warnings: Vec<String>,
}

impl AggregatedEnrichmentStats {
    /// Extract the OSV `EnrichmentStats` if available (for backwards compat with TUI).
    #[cfg(feature = "enrichment")]
    #[must_use]
    pub fn osv_stats(&self) -> Option<crate::enrichment::EnrichmentStats> {
        self.osv.clone()
    }

    /// Whether OSV enrichment was asked for and its data is missing or
    /// incomplete: the API could not be reached, a lookup failed, or this
    /// build has no `enrichment` feature. A vulnerability gate cannot be judged on such a run.
    #[must_use]
    pub fn osv_missing(&self, config: &EnrichmentConfig) -> bool {
        #[cfg(feature = "enrichment")]
        {
            config.enabled
                && self
                    .osv
                    .as_ref()
                    .is_none_or(crate::enrichment::EnrichmentStats::is_incomplete)
        }
        #[cfg(not(feature = "enrichment"))]
        {
            config.enabled
        }
    }

    /// Whether any enrichment was actually performed.
    #[must_use]
    pub fn any_enrichment(&self) -> bool {
        #[cfg(feature = "enrichment")]
        {
            self.osv.is_some()
                || self.eol.is_some()
                || self.vex.is_some()
                || self.kev.is_some()
                || self.epss.is_some()
                || self.staleness.is_some()
                || self.huggingface.is_some()
        }
        #[cfg(not(feature = "enrichment"))]
        {
            false
        }
    }

    /// Whether the run has data from `source`.
    fn has(&self, source: EnrichmentSource) -> bool {
        #[cfg(feature = "enrichment")]
        {
            match source {
                EnrichmentSource::Osv => self.osv.is_some(),
                EnrichmentSource::Kev => self.kev.is_some(),
                EnrichmentSource::Epss => self.epss.is_some(),
                EnrichmentSource::Eol => self.eol.is_some(),
                EnrichmentSource::Staleness => self.staleness.is_some(),
                EnrichmentSource::HuggingFace => self.huggingface.is_some(),
                EnrichmentSource::Vex => self.vex.is_some(),
            }
        }
        #[cfg(not(feature = "enrichment"))]
        {
            let _ = source;
            false
        }
    }

    /// What became of `source` in the run `config` asked for.
    ///
    /// A gate that needs a source's data reads this: a source that was not
    /// asked for and one that failed both leave the gate without data, and
    /// neither may pass it.
    #[must_use]
    pub fn outcome(&self, source: EnrichmentSource, config: &EnrichmentConfig) -> SourceOutcome {
        if !source.requested(config) {
            SourceOutcome::NotRequested
        } else if self.has(source) {
            SourceOutcome::Done
        } else {
            SourceOutcome::Failed
        }
    }

    /// The sources `config` asked for that gave no data, in running order.
    #[must_use]
    pub fn failed_sources(&self, config: &EnrichmentConfig) -> Vec<EnrichmentSource> {
        EnrichmentSource::ALL
            .into_iter()
            .filter(|source| self.outcome(*source, config) == SourceOutcome::Failed)
            .collect()
    }
}

/// The settings every source's client takes from the configuration.
#[cfg(feature = "enrichment")]
struct ClientSettings {
    cache_dir: std::path::PathBuf,
    cache_ttl: std::time::Duration,
    bypass_cache: bool,
    timeout: std::time::Duration,
}

#[cfg(feature = "enrichment")]
impl ClientSettings {
    /// `default_dir` is where the source keeps its cache when the
    /// configuration names no directory.
    fn of(config: &EnrichmentConfig, default_dir: fn() -> std::path::PathBuf) -> Self {
        Self {
            cache_dir: config.cache_dir.clone().unwrap_or_else(default_dir),
            cache_ttl: std::time::Duration::from_secs(config.cache_ttl_hours * 3600),
            bypass_cache: config.bypass_cache,
            timeout: std::time::Duration::from_secs(config.timeout_secs),
        }
    }
}

#[cfg(feature = "enrichment")]
fn kev_config(config: &EnrichmentConfig) -> crate::enrichment::KevClientConfig {
    let settings = ClientSettings::of(config, super::dirs::kev_cache_dir);
    let mut client = crate::enrichment::KevClientConfig {
        cache_dir: settings.cache_dir,
        cache_ttl: settings.cache_ttl,
        bypass_cache: settings.bypass_cache,
        timeout: settings.timeout,
        ..Default::default()
    };
    if let Some(url) = &config.kev_url {
        client.kev_url.clone_from(url);
    }
    client
}

#[cfg(feature = "enrichment")]
fn epss_config(config: &EnrichmentConfig) -> crate::enrichment::EpssClientConfig {
    let settings = ClientSettings::of(config, super::dirs::epss_cache_dir);
    let mut client = crate::enrichment::EpssClientConfig {
        cache_dir: settings.cache_dir,
        cache_ttl: settings.cache_ttl,
        bypass_cache: settings.bypass_cache,
        timeout: settings.timeout,
        ..Default::default()
    };
    if let Some(url) = &config.epss_url {
        client.epss_url.clone_from(url);
    }
    client
}

#[cfg(feature = "enrichment")]
fn eol_config(config: &EnrichmentConfig) -> crate::enrichment::EolClientConfig {
    let settings = ClientSettings::of(config, super::dirs::eol_cache_dir);
    crate::enrichment::EolClientConfig {
        cache_dir: settings.cache_dir,
        cache_ttl: settings.cache_ttl,
        bypass_cache: settings.bypass_cache,
        timeout: settings.timeout,
        ..Default::default()
    }
}

#[cfg(feature = "enrichment")]
fn staleness_config(config: &EnrichmentConfig) -> crate::enrichment::RegistryConfig {
    let settings = ClientSettings::of(config, super::dirs::staleness_cache_dir);
    crate::enrichment::RegistryConfig {
        cache_dir: settings.cache_dir,
        cache_ttl: settings.cache_ttl,
        bypass_cache: settings.bypass_cache,
        timeout: settings.timeout,
        ..Default::default()
    }
}

#[cfg(feature = "enrichment")]
fn huggingface_config(config: &EnrichmentConfig) -> crate::enrichment::HuggingFaceConfig {
    let settings = ClientSettings::of(config, super::dirs::huggingface_cache_dir);
    let mut client = crate::enrichment::HuggingFaceConfig {
        cache_dir: settings.cache_dir,
        cache_ttl: settings.cache_ttl,
        bypass_cache: settings.bypass_cache,
        timeout: settings.timeout,
        ..Default::default()
    };
    if let Some(url) = &config.huggingface_url {
        client.api_url.clone_from(url);
    }
    client
}

/// Enrich a single SBOM with all configured enrichment sources.
///
/// Non-fatal: individual enrichment failures are captured as warnings,
/// not propagated as errors. Returns stats for display in TUI/reports.
#[cfg(feature = "enrichment")]
pub fn enrich_sbom_full(
    sbom: &mut NormalizedSbom,
    config: &EnrichmentConfig,
    quiet: bool,
) -> AggregatedEnrichmentStats {
    let mut stats = AggregatedEnrichmentStats::default();

    // Honor offline mode regardless of entry point: the process-wide switch
    // gates every source's network layer and flips cache reads to
    // stale-if-offline. `main` already sets this for the CLI; setting it here
    // makes library callers (and tests) offline-correct too.
    //
    // OR with the current process-wide flag so this can NEVER re-enable network
    // egress that a global `--offline` (set in `main`) already disabled — a
    // per-call `config.offline == false` must not override an air-gapped run.
    crate::enrichment::source::set_offline(
        crate::enrichment::source::is_offline() || config.offline,
    );
    if config.offline && !quiet {
        stats
            .warnings
            .push("Offline mode: enrichment served from cache only (no network)".into());
    }

    // The sources in running order (`EnrichmentSource::ALL`): KEV and EPSS
    // flag and score the vulnerabilities OSV found, and VEX documents speak
    // about all of them, so OSV is first and VEX last. The HuggingFace
    // hashes feed the model-integrity check of a quality run that follows.
    for source in EnrichmentSource::ALL {
        if !source.requested(config) {
            continue;
        }
        let done = match source {
            EnrichmentSource::Osv => {
                stats.osv =
                    super::enrich_sbom(sbom, &super::build_enrichment_config(config), quiet);
                stats.osv.is_some()
            }
            EnrichmentSource::Kev => {
                stats.kev = super::enrich_kev(sbom, &kev_config(config), quiet);
                stats.kev.is_some()
            }
            EnrichmentSource::Epss => {
                stats.epss = super::enrich_epss(sbom, &epss_config(config), quiet);
                stats.epss.is_some()
            }
            EnrichmentSource::Eol => {
                stats.eol = super::enrich_eol(sbom, &eol_config(config), quiet);
                stats.eol.is_some()
            }
            EnrichmentSource::Staleness => {
                stats.staleness = super::enrich_staleness(sbom, &staleness_config(config), quiet);
                stats.staleness.is_some()
            }
            EnrichmentSource::HuggingFace => {
                stats.huggingface =
                    super::enrich_huggingface(sbom, &huggingface_config(config), quiet);
                stats.huggingface.is_some()
            }
            EnrichmentSource::Vex => {
                stats.vex = super::enrich_vex(sbom, &config.vex_paths, quiet);
                stats.vex.is_some()
            }
        };
        if !done {
            stats.warnings.push(source.failure().into());
        }
    }

    // The hashes of the parsed document, now of the enriched one. A run
    // that asked for no source changed nothing.
    if config.any_source() {
        sbom.refresh_content_hashes();
    }

    stats
}

/// Enrich multiple SBOMs with all configured enrichment sources.
///
/// Returns per-SBOM stats in the same order as the input slice.
#[cfg(feature = "enrichment")]
pub fn enrich_sboms(
    sboms: &mut [NormalizedSbom],
    config: &EnrichmentConfig,
    quiet: bool,
) -> Vec<AggregatedEnrichmentStats> {
    sboms
        .iter_mut()
        .map(|sbom| enrich_sbom_full(sbom, config, quiet))
        .collect()
}

/// No-op enrichment when the `enrichment` feature is disabled.
#[cfg(not(feature = "enrichment"))]
pub fn enrich_sbom_full(
    _sbom: &mut NormalizedSbom,
    config: &EnrichmentConfig,
    _quiet: bool,
) -> AggregatedEnrichmentStats {
    let mut stats = AggregatedEnrichmentStats::default();
    if config.any_source() {
        stats.warnings.push(
            "Enrichment requested but the 'enrichment' feature is not enabled. \
             Rebuild with: cargo build --features enrichment"
                .into(),
        );
    }
    stats
}

/// No-op batch enrichment when the `enrichment` feature is disabled.
#[cfg(not(feature = "enrichment"))]
pub fn enrich_sboms(
    sboms: &mut [NormalizedSbom],
    config: &EnrichmentConfig,
    quiet: bool,
) -> Vec<AggregatedEnrichmentStats> {
    sboms
        .iter_mut()
        .map(|sbom| enrich_sbom_full(sbom, config, quiet))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "enrichment")]
    use std::path::Path;

    /// A configuration that asks for OSV, KEV and a VEX document.
    fn three_sources() -> EnrichmentConfig {
        EnrichmentConfig::osv()
            .with_kev()
            .with_vex_paths(vec!["statements.json".into()])
    }

    #[test]
    fn a_source_is_requested_by_its_own_switch() {
        let config = three_sources();
        let requested: Vec<_> = EnrichmentSource::ALL
            .into_iter()
            .filter(|source| source.requested(&config))
            .collect();
        assert_eq!(
            requested,
            [
                EnrichmentSource::Osv,
                EnrichmentSource::Kev,
                EnrichmentSource::Vex
            ]
        );
        assert!(config.any_source());
        assert!(!EnrichmentConfig::default().any_source());
        for source in EnrichmentSource::ALL {
            assert!(
                !source.requested(&EnrichmentConfig::default()),
                "{source:?}"
            );
        }
    }

    /// A configuration with the switch of `source` on and no other.
    fn only(source: EnrichmentSource) -> EnrichmentConfig {
        let config = EnrichmentConfig::default();
        match source {
            EnrichmentSource::Osv => EnrichmentConfig::osv(),
            EnrichmentSource::Kev => config.with_kev(),
            EnrichmentSource::Epss => config.with_epss(),
            EnrichmentSource::Eol => EnrichmentConfig {
                enable_eol: true,
                ..config
            },
            EnrichmentSource::Staleness => config.with_staleness(),
            EnrichmentSource::HuggingFace => config.with_huggingface(),
            EnrichmentSource::Vex => config.with_vex_paths(vec!["statements.json".into()]),
        }
    }

    /// The two lists of switches agree: each switch asks for its source and
    /// no other, and makes the configuration one that asks for a source.
    #[test]
    fn every_switch_is_a_source_and_counts_as_one() {
        for source in EnrichmentSource::ALL {
            let config = only(source);
            let requested: Vec<_> = EnrichmentSource::ALL
                .into_iter()
                .filter(|candidate| candidate.requested(&config))
                .collect();
            assert_eq!(requested, [source]);
            assert!(config.any_source(), "{source:?}");
        }
    }

    /// A source that was asked for and left no statistics failed, in a
    /// build without the `enrichment` feature as in one with it.
    #[test]
    fn a_requested_source_without_data_failed() {
        let config = three_sources();
        let nothing_ran = AggregatedEnrichmentStats::default();

        assert_eq!(
            nothing_ran.outcome(EnrichmentSource::Epss, &config),
            SourceOutcome::NotRequested
        );
        assert_eq!(
            nothing_ran.outcome(EnrichmentSource::Kev, &config),
            SourceOutcome::Failed
        );
        assert_eq!(
            nothing_ran.failed_sources(&config),
            [
                EnrichmentSource::Osv,
                EnrichmentSource::Kev,
                EnrichmentSource::Vex
            ]
        );
        assert!(
            nothing_ran
                .failed_sources(&EnrichmentConfig::default())
                .is_empty()
        );
    }

    #[cfg(feature = "enrichment")]
    #[test]
    fn a_source_with_data_is_done() {
        let config = three_sources();
        let run = AggregatedEnrichmentStats {
            kev: Some(crate::enrichment::KevEnrichmentStats::default()),
            ..Default::default()
        };

        assert_eq!(
            run.outcome(EnrichmentSource::Kev, &config),
            SourceOutcome::Done
        );
        assert_eq!(
            run.failed_sources(&config),
            [EnrichmentSource::Osv, EnrichmentSource::Vex]
        );
    }

    /// A run that asks for no source leaves the SBOM as it was parsed, and
    /// the hashes a reader computes are the ones a refresh computes: a
    /// command may call the function whether or not a source is asked for.
    #[cfg(feature = "enrichment")]
    #[test]
    fn a_run_without_sources_leaves_the_parsed_hashes() {
        for fixture in [
            "tests/fixtures/demo-old.cdx.json",
            "tests/fixtures/cyclonedx/minimal.cdx.json",
            "tests/fixtures/spdx/minimal.spdx.json",
            "tests/fixtures/spdx3/minimal.spdx3.json",
        ] {
            let parsed = crate::pipeline::parse_sbom_with_context(Path::new(fixture), true)
                .expect("fixture parses")
                .into_sbom();
            let hashes = |sbom: &NormalizedSbom| {
                let components: Vec<u64> =
                    sbom.components.values().map(|c| c.content_hash).collect();
                (sbom.content_hash, components)
            };

            let mut untouched = parsed.clone();
            let run = enrich_sbom_full(&mut untouched, &EnrichmentConfig::default(), true);
            assert!(!run.any_enrichment());
            assert_eq!(hashes(&untouched), hashes(&parsed), "{fixture}");

            let mut refreshed = parsed.clone();
            refreshed.refresh_content_hashes();
            assert_eq!(hashes(&refreshed), hashes(&parsed), "{fixture}");
        }
    }

    /// The run records a failure in the words of the source, once.
    #[cfg(feature = "enrichment")]
    #[test]
    fn a_vex_document_that_cannot_be_read_is_a_recorded_failure() {
        let config =
            EnrichmentConfig::default().with_vex_paths(vec!["no/such/statements.json".into()]);
        let mut sbom = NormalizedSbom::default();

        let run = enrich_sbom_full(&mut sbom, &config, true);

        assert_eq!(
            run.outcome(EnrichmentSource::Vex, &config),
            SourceOutcome::Failed
        );
        assert_eq!(run.warnings, [EnrichmentSource::Vex.failure()]);
    }
}
