//! SBOM parsing and enrichment pipeline.
//!
//! Provides functions for parsing SBOMs with context and optional enrichment.

#[cfg(feature = "enrichment")]
use super::enrich::{EnrichmentEvent, EnrichmentSource};
use crate::model::NormalizedSbom;
use crate::parsers::MAX_SBOM_FILE_SIZE;
use anyhow::{Context, Result, bail};
use std::io::Read;
use std::path::Path;

/// The path token that selects standard input instead of a file.
pub const STDIN_PATH: &str = "-";

/// Returns true when `path` refers to standard input (the `-` token).
#[must_use]
pub fn is_stdin_path(path: &Path) -> bool {
    path.as_os_str() == STDIN_PATH
}

/// Read an SBOM input to a string, applying the [`MAX_SBOM_FILE_SIZE`] guard.
///
/// `path` of `"-"` reads the full document from standard input (for CI pipelines
/// that pipe an SBOM in-flight, e.g. `syft -o cyclonedx-json | sbom-tools quality -`);
/// any other path reads the file. Either way the result is capped at 512 MB so a
/// runaway input cannot exhaust memory.
pub fn read_input(path: &Path) -> Result<String> {
    if is_stdin_path(path) {
        let mut buf = String::new();
        let limit = MAX_SBOM_FILE_SIZE + 1;
        let read = std::io::stdin()
            .lock()
            .take(limit)
            .read_to_string(&mut buf)
            .context("Failed to read SBOM from stdin")?;
        if read as u64 > MAX_SBOM_FILE_SIZE {
            bail!(
                "SBOM on stdin exceeds the {} MB limit. Split the document or filter it (e.g. `sbom-tools tailor`) before piping.",
                MAX_SBOM_FILE_SIZE / (1024 * 1024),
            );
        }
        return Ok(buf);
    }

    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_SBOM_FILE_SIZE {
        bail!(
            "SBOM file {} is {} MB, exceeding the {} MB limit. Split the document or filter it (e.g. `sbom-tools tailor`) before processing.",
            path.display(),
            size / (1024 * 1024),
            MAX_SBOM_FILE_SIZE / (1024 * 1024),
        );
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read SBOM file {}", path.display()))
}

/// A parsed SBOM with optional enrichment stats
pub struct ParsedSbom {
    /// The normalized SBOM
    pub sbom: NormalizedSbom,
    /// Original file content, preserved for Source tab rendering
    pub raw_content: String,
    /// Enrichment statistics (if enrichment was performed)
    #[cfg(feature = "enrichment")]
    pub enrichment_stats: Option<crate::enrichment::EnrichmentStats>,
}

impl ParsedSbom {
    /// Create a new `ParsedSbom` without enrichment
    #[must_use]
    pub const fn new(sbom: NormalizedSbom, raw_content: String) -> Self {
        Self {
            sbom,
            raw_content,
            #[cfg(feature = "enrichment")]
            enrichment_stats: None,
        }
    }

    /// Get a reference to the SBOM
    #[must_use]
    pub const fn sbom(&self) -> &NormalizedSbom {
        &self.sbom
    }

    /// Get a mutable reference to the SBOM
    pub const fn sbom_mut(&mut self) -> &mut NormalizedSbom {
        &mut self.sbom
    }

    /// Get a reference to the original file content
    #[must_use]
    pub fn raw_content(&self) -> &str {
        &self.raw_content
    }

    /// Consume and return the inner SBOM
    #[must_use]
    pub fn into_sbom(self) -> NormalizedSbom {
        self.sbom
    }

    /// Consume and return both the SBOM and the raw content
    #[must_use]
    pub fn into_parts(self) -> (NormalizedSbom, String) {
        (self.sbom, self.raw_content)
    }

    /// Drop the raw content to free memory. Only the TUI Source tab needs it.
    pub fn drop_raw_content(&mut self) {
        self.raw_content = String::new();
    }
}

/// Parse an SBOM with context for error messages.
///
/// Returns a [`PipelineError::ParseFailed`] with the file path on failure.
pub fn parse_sbom_with_context(path: &Path, quiet: bool) -> Result<ParsedSbom> {
    if !quiet {
        tracing::info!("Parsing SBOM: {:?}", path);
    }

    let path_display = if is_stdin_path(path) {
        "<stdin>".to_string()
    } else {
        path.display().to_string()
    };

    let raw_content = read_input(path).map_err(|e| super::PipelineError::ParseFailed {
        path: path_display.clone(),
        source: e,
    })?;
    let sbom = crate::parsers::parse_sbom_str(&raw_content).map_err(|e| {
        super::PipelineError::ParseFailed {
            path: path_display,
            source: e.into(),
        }
    })?;

    if !quiet {
        tracing::info!("Parsed {} components", sbom.component_count());
    }

    sbom.log_collision_summary();

    Ok(ParsedSbom::new(sbom, raw_content))
}

/// Build an `OsvEnricherConfig` from the user-facing `EnrichmentConfig`.
///
/// Centralizes the config construction that was previously duplicated in CLI handlers.
#[cfg(feature = "enrichment")]
#[must_use]
pub fn build_enrichment_config(
    config: &crate::config::EnrichmentConfig,
) -> crate::enrichment::OsvEnricherConfig {
    let mut osv_config = crate::enrichment::OsvEnricherConfig {
        cache_dir: config
            .cache_dir
            .clone()
            .unwrap_or_else(super::dirs::osv_cache_dir),
        cache_ttl: std::time::Duration::from_secs(config.cache_ttl_hours * 3600),
        bypass_cache: config.bypass_cache,
        timeout: std::time::Duration::from_secs(config.timeout_secs),
        ..Default::default()
    };
    if let Some(ref api_base) = config.api_base {
        osv_config.api_base = api_base.clone();
    }
    osv_config
}

/// Run an enricher over an SBOM's components without deep-cloning the map.
///
/// `NormalizedSbom::components` is an `IndexMap<CanonicalId, Component>`; the
/// enricher APIs all want a contiguous `&mut [Component]` slice, which the map's
/// non-contiguous bucket storage cannot provide directly. Rather than the old
/// pattern of `values().cloned().collect()` (a full deep clone of every
/// component — doubling peak memory) followed by a reinsert, this moves the
/// entries out (`mem::take`, no clone), splits them into a key vec plus a
/// component slice the enricher mutates in place, then re-zips the original
/// keys back. Keys are never cloned and component values are moved, not cloned.
///
/// The enricher must not change any component's `canonical_id`; the OSV/EOL/
/// staleness enrichers only populate `vulnerabilities`/`eol`/`staleness`, so the
/// key↔value pairing is preserved by index.
#[cfg(feature = "enrichment")]
fn enrich_components_in_place<S, E, F>(sbom: &mut NormalizedSbom, enrich: F) -> Result<S, E>
where
    F: FnOnce(&mut [crate::model::Component]) -> Result<S, E>,
{
    let (keys, mut comps): (Vec<_>, Vec<crate::model::Component>) =
        std::mem::take(&mut sbom.components).into_iter().unzip();
    let result = enrich(&mut comps);
    sbom.components = keys.into_iter().zip(comps).collect();
    result
}

/// Whether a source that looks components up one at a time has answered.
///
/// Such a source counts the lookups that failed and carries on. With its
/// server down every one fails, and the run read as "0 enriched". `answered`
/// is how many did not fail, "not found" included, since a registry that does
/// not have a private package has answered. With none, the source failed; with
/// some, its data is incomplete. Either is said here.
#[cfg(feature = "enrichment")]
fn has_answered(what: &str, answered: usize, errors: &[String], say: &mut Voice<'_>) -> bool {
    let Some(first) = errors.first() else {
        return true;
    };
    let lookups = format!("{} lookup(s) failed (first: {first})", errors.len());
    if answered == 0 {
        say.warning(format!("{what} enrichment failed: {lookups}"));
        return false;
    }
    say.warning(format!("{what} enrichment is incomplete: {lookups}"));
    true
}

/// Enrich an SBOM with vulnerability data from OSV
#[cfg(feature = "enrichment")]
pub fn enrich_sbom(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::OsvEnricherConfig,
    quiet: bool,
) -> Option<crate::enrichment::EnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    osv_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::Osv, &mut print),
    )
}

/// [`enrich_sbom`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn osv_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::OsvEnricherConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::EnrichmentStats> {
    use crate::enrichment::{OsvEnricher, VulnerabilityEnricher};

    say.progress(format!(
        "Enriching SBOM with OSV vulnerability data ({} components)...",
        sbom.component_count()
    ));

    match OsvEnricher::new(config.clone()) {
        Ok(enricher) => {
            // The availability probe is a live network call. In offline mode it
            // would always fail and wrongly skip cache-served enrichment, so it
            // is bypassed: enrichment proceeds straight to the cache. An SBOM
            // with nothing to look up misses nothing when the API is down.
            if !crate::enrichment::source::is_offline()
                && enricher.has_queries(sbom.components.values())
                && !enricher.is_available()
            {
                say.warning("OSV API unavailable, skipping vulnerability enrichment");
                return None;
            }

            match enrich_components_in_place(sbom, |comps| enricher.enrich(comps)) {
                Ok(stats) => {
                    say.progress(format!(
                        "Enriched: {} components with vulns, {} total vulns found",
                        stats.components_with_vulns, stats.total_vulns_found
                    ));
                    if stats.is_incomplete() {
                        let failed: Vec<_> = stats
                            .errors
                            .iter()
                            .filter(|e| {
                                !matches!(
                                    e,
                                    crate::enrichment::EnrichmentError::CacheError(_)
                                        | crate::enrichment::EnrichmentError::MissingIdentifiers(_)
                                )
                            })
                            .collect();
                        say.warning(format!(
                            "vulnerability enrichment is incomplete: {} OSV lookup(s) \
                             failed (first: {})",
                            failed.len(),
                            failed[0]
                        ));
                    }
                    Some(stats)
                }
                Err(e) => {
                    say.warning(format!("vulnerability enrichment failed: {e}"));
                    None
                }
            }
        }
        Err(e) => {
            say.warning(format!("failed to initialize OSV enricher: {e}"));
            None
        }
    }
}

/// Enrich an SBOM with end-of-life data from endoflife.date
#[cfg(feature = "enrichment")]
pub fn enrich_eol(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::EolClientConfig,
    quiet: bool,
) -> Option<crate::enrichment::EolEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    eol_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::Eol, &mut print),
    )
}

/// [`enrich_eol`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn eol_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::EolClientConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::EolEnrichmentStats> {
    use crate::enrichment::EolEnricher;

    say.progress("Enriching SBOM with end-of-life data from endoflife.date...");

    match EolEnricher::new(config.clone()) {
        Ok(mut enricher) => {
            match enrich_components_in_place(sbom, |comps| enricher.enrich_components(comps)) {
                Ok(stats) => {
                    say.progress(format!(
                            "EOL enrichment: {} enriched, {} EOL, {} approaching, {} supported, {} skipped",
                            stats.components_enriched,
                            stats.eol_count,
                            stats.approaching_eol_count,
                            stats.supported_count,
                            stats.skipped_count,
                        ));
                    has_answered("EOL", enricher.products_answered(), &stats.errors, say)
                        .then_some(stats)
                }
                Err(e) => {
                    say.warning(format!("EOL enrichment failed: {e}"));
                    None
                }
            }
        }
        Err(e) => {
            say.warning(format!("failed to initialize EOL enricher: {e}"));
            None
        }
    }
}

/// Enrich an SBOM's vulnerabilities with CISA KEV (Known Exploited
/// Vulnerabilities) catalog data.
///
/// Sets `is_kev` / `kev_info` on every CVE-identified `VulnerabilityRef` that
/// matches the catalog. Returns enrichment stats, or `None` if the catalog
/// could not be loaded (non-fatal).
#[cfg(feature = "enrichment")]
pub fn enrich_kev(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::KevClientConfig,
    quiet: bool,
) -> Option<crate::enrichment::KevEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    kev_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::Kev, &mut print),
    )
}

/// [`enrich_kev`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn kev_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::KevClientConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::KevEnrichmentStats> {
    use crate::enrichment::KevClient;

    say.progress("Enriching SBOM with CISA KEV (actively exploited) catalog...");

    let mut client = KevClient::new(config.clone());

    // Collect all vulnerability refs across components into one flat buffer so
    // the catalog is loaded once, then scatter the enriched refs back.
    let mut all_vulns: Vec<crate::model::VulnerabilityRef> = sbom
        .components
        .values()
        .flat_map(|c| c.vulnerabilities.iter().cloned())
        .collect();

    if all_vulns.is_empty() {
        return Some(crate::enrichment::KevEnrichmentStats::default());
    }

    match client.enrich_vulnerabilities(&mut all_vulns) {
        Ok(stats) => {
            say.progress(format!(
                "KEV enrichment: {} matched ({} ransomware, {} overdue) from a {}-entry catalog",
                stats.kev_matches,
                stats.ransomware_related,
                stats.overdue_count,
                stats.catalog_size,
            ));
            // Index enriched refs by vulnerability id so we can re-apply the KEV
            // flags onto the per-component vulnerability lists.
            let mut by_id: std::collections::HashMap<String, &crate::model::VulnerabilityRef> =
                std::collections::HashMap::new();
            for v in &all_vulns {
                if v.is_kev {
                    by_id.insert(v.id.clone(), v);
                }
            }
            for comp in sbom.components.values_mut() {
                for vuln in &mut comp.vulnerabilities {
                    if let Some(enriched) = by_id.get(&vuln.id) {
                        vuln.is_kev = true;
                        vuln.kev_info = enriched.kev_info.clone();
                    }
                }
            }
            Some(stats)
        }
        Err(e) => {
            say.warning(format!("KEV enrichment failed: {e}"));
            None
        }
    }
}

/// Enrich an SBOM's vulnerabilities with FIRST EPSS (Exploit Prediction Scoring
/// System) exploit-probability scores.
///
/// Sets `epss_score` / `epss_percentile` on every CVE-identified
/// `VulnerabilityRef` that matches the dataset. Returns enrichment stats, or
/// `None` if the dataset could not be loaded (non-fatal).
#[cfg(feature = "enrichment")]
pub fn enrich_epss(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::EpssClientConfig,
    quiet: bool,
) -> Option<crate::enrichment::EpssEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    epss_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::Epss, &mut print),
    )
}

/// [`enrich_epss`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn epss_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::EpssClientConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::EpssEnrichmentStats> {
    use crate::enrichment::EpssClient;

    say.progress("Enriching SBOM with FIRST EPSS (exploit-probability) scores...");

    let mut client = EpssClient::new(config.clone());

    // Collect all vulnerability refs across components into one flat buffer so
    // the dataset is loaded once, then scatter the enriched scores back.
    let mut all_vulns: Vec<crate::model::VulnerabilityRef> = sbom
        .components
        .values()
        .flat_map(|c| c.vulnerabilities.iter().cloned())
        .collect();

    if all_vulns.is_empty() {
        return Some(crate::enrichment::EpssEnrichmentStats::default());
    }

    match client.enrich_vulnerabilities(&mut all_vulns) {
        Ok(stats) => {
            say.progress(format!(
                "EPSS enrichment: {} matched ({} high-probability) from a {}-entry dataset",
                stats.epss_matches, stats.high_probability, stats.dataset_size,
            ));
            // Index enriched refs by vulnerability id so we can re-apply the EPSS
            // scores onto the per-component vulnerability lists.
            let mut by_id: std::collections::HashMap<String, &crate::model::VulnerabilityRef> =
                std::collections::HashMap::new();
            for v in &all_vulns {
                if v.epss_score.is_some() {
                    by_id.insert(v.id.clone(), v);
                }
            }
            for comp in sbom.components.values_mut() {
                for vuln in &mut comp.vulnerabilities {
                    if let Some(enriched) = by_id.get(&vuln.id) {
                        vuln.epss_score = enriched.epss_score;
                        vuln.epss_percentile = enriched.epss_percentile;
                    }
                }
            }
            Some(stats)
        }
        Err(e) => {
            say.warning(format!("EPSS enrichment failed: {e}"));
            None
        }
    }
}

/// Enrich an SBOM's components with dependency staleness data from package
/// registries (npm / `PyPI` / crates.io).
///
/// Populates `Component::staleness`, which feeds the Lifecycle quality metric.
/// Returns enrichment stats, or `None` when the registries did not answer
/// (non-fatal).
#[cfg(feature = "enrichment")]
pub fn enrich_staleness(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::RegistryConfig,
    quiet: bool,
) -> Option<crate::enrichment::StalenessEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    staleness_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::Staleness, &mut print),
    )
}

/// [`enrich_staleness`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn staleness_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::RegistryConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::StalenessEnrichmentStats> {
    use crate::enrichment::StalenessEnricher;

    say.progress("Enriching SBOM with dependency staleness data from package registries...");

    let mut enricher = StalenessEnricher::new(config.clone());

    match enrich_components_in_place(sbom, |comps| enricher.enrich_components(comps)) {
        Ok(stats) => {
            say.progress(format!(
                    "Staleness enrichment: {} enriched, {} stale, {} abandoned, {} deprecated, {} skipped",
                    stats.components_enriched,
                    stats.stale_count,
                    stats.abandoned_count,
                    stats.deprecated_count,
                    stats.skipped_count,
                ));
            // `api_calls` counts the lookups with an answer, cached ones too.
            has_answered("staleness", stats.api_calls, &stats.errors, say).then_some(stats)
        }
        Err(e) => {
            say.warning(format!("staleness enrichment failed: {e}"));
            None
        }
    }
}

/// Enrich an SBOM's `MachineLearningModel` components with HuggingFace Hub data.
///
/// Injects weight hashes (`siblings[].lfs.sha256`), `task` (from `pipeline_tag`),
/// a staleness signal (`lastModified`), and a declared license (only when none
/// is declared). Returns enrichment stats, or `None` when the Hub did not
/// answer (non-fatal).
#[cfg(feature = "enrichment")]
pub fn enrich_huggingface(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::HuggingFaceConfig,
    quiet: bool,
) -> Option<crate::enrichment::HuggingFaceEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    huggingface_step(
        sbom,
        config,
        &mut Voice::of(EnrichmentSource::HuggingFace, &mut print),
    )
}

/// [`enrich_huggingface`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn huggingface_step(
    sbom: &mut NormalizedSbom,
    config: &crate::enrichment::HuggingFaceConfig,
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::HuggingFaceEnrichmentStats> {
    use crate::enrichment::HuggingFaceClient;

    say.progress("Enriching ML-model components with HuggingFace Hub metadata...");

    let mut client = HuggingFaceClient::new(config.clone());

    match enrich_components_in_place(sbom, |comps| client.enrich_components(comps)) {
        Ok(stats) => {
            say.progress(format!(
                    "HuggingFace enrichment: {} models resolved, {} enriched, {} weight hashes, {} tasks, {} licenses, {} PURLs added",
                    stats.models_resolved,
                    stats.models_enriched,
                    stats.hashes_added,
                    stats.tasks_added,
                    stats.licenses_added,
                    stats.purls_added,
                ));
            let answered = stats.models_resolved.saturating_sub(stats.errors.len());
            has_answered("HuggingFace", answered, &stats.errors, say).then_some(stats)
        }
        Err(e) => {
            say.warning(format!("HuggingFace enrichment failed: {e}"));
            None
        }
    }
}

/// Load the VEX documents at `vex_paths` and put their statements on `sbom`.
#[cfg(feature = "enrichment")]
fn load_and_apply_vex(
    sbom: &mut NormalizedSbom,
    vex_paths: &[std::path::PathBuf],
    say: &mut Voice<'_>,
) -> Result<crate::enrichment::VexEnrichmentStats> {
    say.progress(format!(
        "Enriching SBOM with VEX data from {} document(s)...",
        vex_paths.len()
    ));

    let mut enricher = crate::enrichment::VexEnricher::from_files(vex_paths)
        .map_err(|e| anyhow::anyhow!("failed to load VEX documents: {e}"))?;
    let stats = enricher.enrich_sbom(sbom);
    say.progress(format!(
        "VEX enrichment: {} documents, {} statements, {} vulns matched, {} components",
        stats.documents_loaded,
        stats.statements_parsed,
        stats.vulns_matched,
        stats.components_with_vex,
    ));
    Ok(stats)
}

/// Apply the VEX documents at `vex_paths` to `sbom`.
///
/// A document that cannot be read is an error, and nothing is applied. The
/// content hashes are then those of the SBOM with the statements on it.
/// Progress goes to stderr unless `quiet`.
#[cfg(feature = "enrichment")]
pub fn apply_vex(
    sbom: &mut NormalizedSbom,
    vex_paths: &[std::path::PathBuf],
    quiet: bool,
) -> Result<crate::enrichment::VexEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    let stats = load_and_apply_vex(
        sbom,
        vex_paths,
        &mut Voice::of(EnrichmentSource::Vex, &mut print),
    )?;
    sbom.refresh_content_hashes();
    Ok(stats)
}

/// Enrich an SBOM with VEX data from external OpenVEX documents.
///
/// Returns enrichment statistics if the VEX documents were loaded. One that
/// cannot be read is a warning here; [`apply_vex`] makes it an error.
#[cfg(feature = "enrichment")]
pub fn enrich_vex(
    sbom: &mut NormalizedSbom,
    vex_paths: &[std::path::PathBuf],
    quiet: bool,
) -> Option<crate::enrichment::VexEnrichmentStats> {
    let mut print = |event: EnrichmentEvent| event.print(quiet);
    vex_step(
        sbom,
        vex_paths,
        &mut Voice::of(EnrichmentSource::Vex, &mut print),
    )
}

/// [`enrich_vex`], saying what it does to `say` instead of printing it.
#[cfg(feature = "enrichment")]
pub(super) fn vex_step(
    sbom: &mut NormalizedSbom,
    vex_paths: &[std::path::PathBuf],
    say: &mut Voice<'_>,
) -> Option<crate::enrichment::VexEnrichmentStats> {
    if vex_paths.is_empty() {
        return None;
    }

    match load_and_apply_vex(sbom, vex_paths, say) {
        Ok(stats) => Some(stats),
        Err(e) => {
            say.warning(e.to_string());
            None
        }
    }
}

/// How an enrichment step speaks: each line goes to whoever listens to the
/// run, marked with the step's source. The steps print nothing themselves.
#[cfg(feature = "enrichment")]
pub(super) struct Voice<'a> {
    source: EnrichmentSource,
    listener: &'a mut dyn FnMut(EnrichmentEvent),
}

#[cfg(feature = "enrichment")]
impl<'a> Voice<'a> {
    pub(super) fn of(
        source: EnrichmentSource,
        listener: &'a mut dyn FnMut(EnrichmentEvent),
    ) -> Self {
        Self { source, listener }
    }

    /// A line of progress: what is about to be asked, or what came of it.
    fn progress(&mut self, message: impl Into<String>) {
        (self.listener)(EnrichmentEvent::Progress {
            source: self.source,
            message: message.into(),
        });
    }

    /// The source failed, or its data is incomplete.
    fn warning(&mut self, message: impl Into<String>) {
        (self.listener)(EnrichmentEvent::Warning {
            source: self.source,
            message: message.into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registries are asked once per package. With their server down
    /// every lookup failed, and the run said "0 enriched" and nothing else.
    #[cfg(feature = "enrichment")]
    #[test]
    fn a_source_that_answered_no_lookup_has_failed() {
        let ask = |answered: usize, errors: &[&str]| {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            let mut said = Vec::new();
            let mut listen = |event| match event {
                EnrichmentEvent::Warning { message, .. } => said.push(message),
                EnrichmentEvent::Progress { .. } => panic!("only warnings are expected"),
            };
            let mut say = Voice::of(EnrichmentSource::Staleness, &mut listen);
            let answered = has_answered("staleness", answered, &errors, &mut say);
            (answered, said.join("\n"))
        };

        assert_eq!(ask(3, &[]), (true, String::new()));
        assert_eq!(
            ask(0, &[]),
            (true, String::new()),
            "nothing to look up is nothing missed"
        );
        assert_eq!(
            ask(0, &["a: timed out", "b: timed out"]),
            (
                false,
                "staleness enrichment failed: 2 lookup(s) failed (first: a: timed out)".to_string()
            )
        );
        assert_eq!(
            ask(1, &["a: timed out"]),
            (
                true,
                "staleness enrichment is incomplete: 1 lookup(s) failed (first: a: timed out)"
                    .to_string()
            )
        );
    }

    #[cfg(feature = "enrichment")]
    #[test]
    fn test_enrich_components_in_place_preserves_pairing() {
        use crate::model::{Component, VulnerabilityRef, VulnerabilitySource};

        // Three distinct components in a known insertion order.
        let mut sbom = NormalizedSbom::default();
        for name in ["alpha", "bravo", "charlie"] {
            sbom.add_component(Component::new(name.to_string(), format!("pkg:test/{name}")));
        }
        assert_eq!(sbom.component_count(), 3);

        // Enricher that only touches indices 0 and 2 — mirrors how the real
        // enrichers mutate a subset of the `&mut [Component]` slice in place.
        let result: Result<usize, std::convert::Infallible> =
            enrich_components_in_place(&mut sbom, |comps| {
                assert_eq!(comps.len(), 3);
                comps[0].vulnerabilities.push(VulnerabilityRef::new(
                    "CVE-A".into(),
                    VulnerabilitySource::Cve,
                ));
                comps[2].vulnerabilities.push(VulnerabilityRef::new(
                    "CVE-C".into(),
                    VulnerabilitySource::Cve,
                ));
                Ok(comps.len())
            });
        assert_eq!(result.unwrap(), 3);

        // Count, order, and key↔value pairing must survive the move-out/write-back.
        assert_eq!(sbom.component_count(), 3);
        let by_name: std::collections::HashMap<&str, &Component> = sbom
            .components
            .values()
            .map(|c| (c.name.as_str(), c))
            .collect();
        assert_eq!(by_name["alpha"].vulnerabilities.len(), 1);
        assert_eq!(by_name["alpha"].vulnerabilities[0].id, "CVE-A");
        assert!(by_name["bravo"].vulnerabilities.is_empty());
        assert_eq!(by_name["charlie"].vulnerabilities.len(), 1);
        assert_eq!(by_name["charlie"].vulnerabilities[0].id, "CVE-C");

        // Each component still maps to its own canonical id (no key/value swap).
        for (id, comp) in &sbom.components {
            assert_eq!(*id, comp.canonical_id);
        }
    }

    #[test]
    fn test_parsed_sbom_creation() {
        let sbom = NormalizedSbom::default();
        let parsed = ParsedSbom::new(sbom, String::new());
        assert_eq!(parsed.sbom().component_count(), 0);
    }

    #[test]
    fn test_parsed_sbom_into_sbom() {
        let sbom = NormalizedSbom::default();
        let parsed = ParsedSbom::new(sbom, String::new());
        let recovered = parsed.into_sbom();
        assert_eq!(recovered.component_count(), 0);
    }

    #[test]
    fn test_parsed_sbom_raw_content() {
        let sbom = NormalizedSbom::default();
        let parsed = ParsedSbom::new(sbom, "raw content".to_string());
        assert_eq!(parsed.raw_content(), "raw content");
    }

    #[test]
    fn test_parsed_sbom_into_parts() {
        let sbom = NormalizedSbom::default();
        let parsed = ParsedSbom::new(sbom, "test".to_string());
        let (recovered, raw) = parsed.into_parts();
        assert_eq!(recovered.component_count(), 0);
        assert_eq!(raw, "test");
    }

    #[test]
    fn test_is_stdin_path() {
        assert!(is_stdin_path(Path::new("-")));
        assert!(!is_stdin_path(Path::new("sbom.json")));
        assert!(!is_stdin_path(Path::new("./-")));
        assert!(!is_stdin_path(Path::new("-.json")));
    }

    #[test]
    fn test_read_input_reads_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("sbom_tools_read_input_test.json");
        std::fs::write(&path, "{\"hello\":\"world\"}").expect("write temp file");
        let content = read_input(&path).expect("read should succeed");
        assert_eq!(content, "{\"hello\":\"world\"}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_read_input_missing_file_errors() {
        let err = read_input(Path::new("/nonexistent/sbom_tools_missing.json"))
            .expect_err("missing file should error");
        assert!(err.to_string().contains("Failed to read SBOM file"));
    }
}
