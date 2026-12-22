//! EOL API client and enricher for the endoflife.date API.

use super::mapping::ProductMapper;
use crate::enrichment::source::{JsonCache, namespaced_cache_dir};
use crate::enrichment::stats::EnrichmentError;
use crate::model::{Component, EolInfo, EolStatus};
use crate::utils::time::TimestampExt as _;
use crate::utils::time::WholeDays as _;
use jiff::civil::Date;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

// ============================================================================
// API response types
// ============================================================================

/// Union type for endoflife.date fields that can be a date string or boolean.
///
/// The API returns `"eol": "2025-04-30"` or `"eol": true` or `"eol": false`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DateOrBool {
    /// A date string (e.g., "2025-04-30")
    Date(String),
    /// A boolean (true = already reached, false = not yet)
    Bool(bool),
}

impl DateOrBool {
    /// Parse as a `Date`, if the value is a date string.
    #[must_use]
    pub fn as_date(&self) -> Option<Date> {
        match self {
            Self::Date(s) => crate::utils::time::parse_date(s).ok(),
            Self::Bool(_) => None,
        }
    }

    /// Whether the milestone has been reached.
    ///
    /// - `Bool(true)` → reached
    /// - `Bool(false)` → not reached
    /// - `Date(d)` → reached if date is in the past
    #[must_use]
    pub fn is_reached(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Date(s) => {
                if let Ok(date) = crate::utils::time::parse_date(s) {
                    let today = jiff::Timestamp::now().date_utc();
                    date <= today
                } else {
                    false
                }
            }
        }
    }
}

/// A release cycle from the endoflife.date API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EolCycle {
    /// Release cycle identifier (e.g., "3.11", "22")
    pub cycle: String,
    /// Release date of this cycle
    pub release_date: Option<String>,
    /// EOL status/date
    pub eol: DateOrBool,
    /// Latest version in this cycle
    pub latest: Option<String>,
    /// Date of latest release
    pub latest_release_date: Option<String>,
    /// LTS status/date
    pub lts: Option<DateOrBool>,
    /// Active support end status/date
    pub support: Option<DateOrBool>,
    /// Extended support end status/date
    pub extended_support: Option<DateOrBool>,
}

// ============================================================================
// Configuration
// ============================================================================

/// Configuration for the EOL client.
#[derive(Debug, Clone)]
pub struct EolClientConfig {
    /// Cache directory for EOL data
    pub cache_dir: PathBuf,
    /// Cache TTL for per-product cycle data
    pub cache_ttl: Duration,
    /// Cache TTL for the product list
    pub product_list_ttl: Duration,
    /// HTTP request timeout
    pub timeout: Duration,
    /// Bypass cache and fetch fresh data
    pub bypass_cache: bool,
    /// Base URL for the API
    pub base_url: String,
}

impl Default for EolClientConfig {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            cache_ttl: Duration::from_secs(24 * 3600), // 24 hours
            product_list_ttl: Duration::from_secs(7 * 24 * 3600), // 7 days
            timeout: Duration::from_secs(15),
            bypass_cache: false,
            base_url: "https://endoflife.date".to_string(),
        }
    }
}

fn default_cache_dir() -> PathBuf {
    namespaced_cache_dir("eol")
}

// ============================================================================
// Statistics
// ============================================================================

/// Statistics from EOL enrichment.
#[derive(Debug, Default, Clone)]
pub struct EolEnrichmentStats {
    /// Number of components checked
    pub components_checked: usize,
    /// Number of components successfully enriched
    pub components_enriched: usize,
    /// Components with EOL status
    pub eol_count: usize,
    /// Components approaching EOL
    pub approaching_eol_count: usize,
    /// Components fully supported
    pub supported_count: usize,
    /// Components in security-only phase
    pub security_only_count: usize,
    /// Components with unknown cycle match
    pub unknown_count: usize,
    /// API calls made
    pub api_calls: usize,
    /// Cache hits
    pub cache_hits: usize,
    /// Errors encountered
    pub errors: Vec<String>,
    /// Skipped (no product mapping)
    pub skipped_count: usize,
}

// ============================================================================
// Client
// ============================================================================

/// HTTP client for the endoflife.date API with file-based caching.
struct EolClient {
    config: EolClientConfig,
}

impl EolClient {
    fn new(config: EolClientConfig) -> Self {
        Self { config }
    }

    /// Fetch the list of all known products.
    #[cfg(feature = "enrichment")]
    fn fetch_product_list(
        &self,
        stats: &mut EolEnrichmentStats,
    ) -> Result<Vec<String>, EnrichmentError> {
        let cache_key = "eol_products";
        let cache = self.cache::<Vec<String>>(self.config.product_list_ttl)?;
        if !self.config.bypass_cache
            && let Some(products) = cache.get_named(&cache_filename(cache_key))
        {
            stats.cache_hits += 1;
            return Ok(products);
        }

        let url = format!("{}/api/all.json", self.config.base_url);
        crate::enrichment::source::offline_guard(&url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        stats.api_calls += 1;
        let response = client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        if !response.status().is_success() {
            return Err(EnrichmentError::ApiError(format!(
                "endoflife.date API returned {}",
                response.status()
            )));
        }

        let bytes = crate::enrichment::source::read_bounded(response)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;
        let products: Vec<String> = serde_json::from_slice(&bytes)
            .map_err(|e| EnrichmentError::ParseError(e.to_string()))?;

        cache
            .set_named(&cache_filename(cache_key), &products)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))?;
        Ok(products)
    }

    #[cfg(not(feature = "enrichment"))]
    fn fetch_product_list(
        &self,
        _stats: &mut EolEnrichmentStats,
    ) -> Result<Vec<String>, EnrichmentError> {
        Err(EnrichmentError::ApiError(
            "enrichment feature not enabled".to_string(),
        ))
    }

    /// Fetch release cycles for a product.
    #[cfg(feature = "enrichment")]
    fn fetch_cycles(
        &self,
        product: &str,
        stats: &mut EolEnrichmentStats,
    ) -> Result<Vec<EolCycle>, EnrichmentError> {
        let cache_key = format!("eol_{product}");
        let cache = self.cache::<Vec<EolCycle>>(self.config.cache_ttl)?;
        if !self.config.bypass_cache
            && let Some(cycles) = cache.get_named(&cache_filename(&cache_key))
        {
            stats.cache_hits += 1;
            return Ok(cycles);
        }

        let url = format!("{}/api/{}.json", self.config.base_url, product);
        crate::enrichment::source::offline_guard(&url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        stats.api_calls += 1;
        let response = client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let cycles: Vec<EolCycle> = if response.status() == reqwest::StatusCode::NOT_FOUND {
            // The mapper knows some names without the product list, and the
            // server does not have them all (`flask`, say). That is an answer
            // and not a failed lookup.
            Vec::new()
        } else if response.status().is_success() {
            let bytes = crate::enrichment::source::read_bounded(response)
                .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| EnrichmentError::ParseError(e.to_string()))?
        } else {
            return Err(EnrichmentError::ApiError(format!(
                "endoflife.date API returned {} for product '{product}'",
                response.status()
            )));
        };

        cache
            .set_named(&cache_filename(&cache_key), &cycles)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))?;
        Ok(cycles)
    }

    #[cfg(not(feature = "enrichment"))]
    fn fetch_cycles(
        &self,
        _product: &str,
        _stats: &mut EolEnrichmentStats,
    ) -> Result<Vec<EolCycle>, EnrichmentError> {
        Err(EnrichmentError::ApiError(
            "enrichment feature not enabled".to_string(),
        ))
    }

    // ---- Cache helpers ----

    /// Open the shared file cache for payloads of type `T` with the given TTL.
    ///
    /// EOL uses two TTLs (a long one for the product list, a shorter one for
    /// per-product cycles), so the cache is built per call with the relevant
    /// TTL rather than stored on the client.
    fn cache<T>(&self, ttl: Duration) -> Result<JsonCache<T>, EnrichmentError>
    where
        T: Serialize + DeserializeOwned,
    {
        JsonCache::new(self.config.cache_dir.clone(), ttl)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))
    }
}

/// Collision-free cache file name for an EOL key (SHA256 of the key).
fn cache_filename(key: &str) -> String {
    crate::enrichment::source::key_to_filename(key)
}

// ============================================================================
// Enricher
// ============================================================================

/// Enriches SBOM components with end-of-life information.
pub struct EolEnricher {
    client: EolClient,
    mapper: ProductMapper,
    /// Cache of fetched cycles per product slug
    cycle_cache: HashMap<String, Vec<EolCycle>>,
}

impl EolEnricher {
    /// Create a new EOL enricher.
    ///
    /// Fetches the product list from the API (or cache) and initializes the
    /// mapper.
    ///
    /// # Errors
    ///
    /// The product list could not be fetched, or, in offline mode, is not in
    /// the cache. No component can be looked up without it: an enricher with
    /// an empty list skipped every one, and the run read as a complete one.
    pub fn new(config: EolClientConfig) -> Result<Self, EnrichmentError> {
        let client = EolClient::new(config);
        let mut stats = EolEnrichmentStats::default();
        let mapper = ProductMapper::new(client.fetch_product_list(&mut stats)?);

        Ok(Self {
            client,
            mapper,
            cycle_cache: HashMap::new(),
        })
    }

    /// How many products the server or the cache has answered for, "there is
    /// no such product" included.
    #[cfg(feature = "enrichment")]
    pub(crate) fn products_answered(&self) -> usize {
        self.cycle_cache.len()
    }

    /// Enrich components with EOL information.
    pub fn enrich_components(
        &mut self,
        components: &mut [Component],
    ) -> Result<EolEnrichmentStats, EnrichmentError> {
        let mut stats = EolEnrichmentStats::default();

        for component in components.iter_mut() {
            // Skip cryptographic assets — not software products with EOL dates.
            if component.component_type == crate::model::ComponentType::Cryptographic {
                stats.skipped_count += 1;
                continue;
            }
            stats.components_checked += 1;

            let resolved = match self.mapper.resolve(component) {
                Some(r) => r,
                None => {
                    stats.skipped_count += 1;
                    continue;
                }
            };

            let cycles = self.get_cycles(&resolved.product, &mut stats)?;
            if cycles.is_empty() {
                stats.skipped_count += 1;
                continue;
            }

            let matched_cycle = match match_cycle(&resolved.version, &cycles) {
                Some(c) => c,
                None => {
                    // Product found but could not match version to a cycle
                    component.eol = Some(EolInfo {
                        status: EolStatus::Unknown,
                        product: resolved.product,
                        cycle: String::new(),
                        eol_date: None,
                        support_end_date: None,
                        is_lts: false,
                        latest_in_cycle: None,
                        latest_release_date: None,
                        days_until_eol: None,
                    });
                    stats.components_enriched += 1;
                    stats.unknown_count += 1;
                    continue;
                }
            };

            let eol_info = compute_eol_info(&resolved.product, matched_cycle);

            match eol_info.status {
                EolStatus::Supported => stats.supported_count += 1,
                EolStatus::SecurityOnly => stats.security_only_count += 1,
                EolStatus::ApproachingEol => stats.approaching_eol_count += 1,
                EolStatus::EndOfLife => stats.eol_count += 1,
                EolStatus::Unknown => stats.unknown_count += 1,
            }

            component.eol = Some(eol_info);
            stats.components_enriched += 1;
        }

        Ok(stats)
    }

    /// Get cycles for a product, using local cache or fetching from API.
    fn get_cycles(
        &mut self,
        product: &str,
        stats: &mut EolEnrichmentStats,
    ) -> Result<Vec<EolCycle>, EnrichmentError> {
        if let Some(cycles) = self.cycle_cache.get(product) {
            return Ok(cycles.clone());
        }

        match self.client.fetch_cycles(product, stats) {
            Ok(cycles) => {
                self.cycle_cache.insert(product.to_string(), cycles.clone());
                Ok(cycles)
            }
            Err(e) => {
                stats.errors.push(format!("{product}: {e}"));
                // Return empty on error rather than failing the whole enrichment
                Ok(vec![])
            }
        }
    }
}

// ============================================================================
// Version-to-cycle matching
// ============================================================================

/// Match a version string to the best release cycle.
///
/// Strategies:
/// 1. Exact match: version == cycle name
/// 2. major.minor match: "3.11.5" → "3.11"
/// 3. major-only match: "22.0.1" → "22"
fn match_cycle<'a>(version: &str, cycles: &'a [EolCycle]) -> Option<&'a EolCycle> {
    // 1. Exact match
    if let Some(cycle) = cycles.iter().find(|c| c.cycle == version) {
        return Some(cycle);
    }

    // Parse version parts
    let parts: Vec<&str> = version.split('.').collect();

    // 2. major.minor match (e.g., "3.11.5" → "3.11")
    if parts.len() >= 2 {
        let major_minor = format!("{}.{}", parts[0], parts[1]);
        if let Some(cycle) = cycles.iter().find(|c| c.cycle == major_minor) {
            return Some(cycle);
        }
    }

    // 3. major-only match (e.g., "22.0.1" → "22")
    if !parts.is_empty() {
        let major = parts[0];
        if let Some(cycle) = cycles.iter().find(|c| c.cycle == major) {
            return Some(cycle);
        }
    }

    None
}

/// Compute EOL status and info from a matched cycle.
fn compute_eol_info(product: &str, cycle: &EolCycle) -> EolInfo {
    let today = jiff::Timestamp::now().date_utc();
    let eol_date = cycle.eol.as_date();
    let support_end_date = cycle.support.as_ref().and_then(DateOrBool::as_date);
    let latest_release_date = cycle
        .latest_release_date
        .as_ref()
        .and_then(|s| crate::utils::time::parse_date(s).ok());

    let is_lts = cycle.lts.as_ref().is_some_and(|v| match v {
        DateOrBool::Bool(b) => *b,
        DateOrBool::Date(_) => true, // If there's an LTS date, it's LTS
    });

    let days_until_eol = eol_date.map(|d| (d - today).whole_days());

    let status = compute_eol_status(&cycle.eol, cycle.support.as_ref(), days_until_eol);

    EolInfo {
        status,
        product: product.to_string(),
        cycle: cycle.cycle.clone(),
        eol_date,
        support_end_date,
        is_lts,
        latest_in_cycle: cycle.latest.clone(),
        latest_release_date,
        days_until_eol,
    }
}

/// Determine the EOL status from cycle data.
///
/// Priority:
/// 1. `cycle.eol.is_reached()` → `EndOfLife`
/// 2. EOL date within 180 days → `ApproachingEol`
/// 3. `cycle.support.is_reached()` → `SecurityOnly`
/// 4. Otherwise → `Supported`
fn compute_eol_status(
    eol: &DateOrBool,
    support: Option<&DateOrBool>,
    days_until_eol: Option<i64>,
) -> EolStatus {
    // 1. Past EOL
    if eol.is_reached() {
        return EolStatus::EndOfLife;
    }

    // 2. Approaching EOL (within 180 days)
    if let Some(days) = days_until_eol
        && (0..=180).contains(&days)
    {
        return EolStatus::ApproachingEol;
    }

    // 3. Active support ended → security-only phase
    if let Some(support) = support
        && support.is_reached()
    {
        return EolStatus::SecurityOnly;
    }

    // 4. Fully supported
    EolStatus::Supported
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_date_or_bool_date() {
        let d = DateOrBool::Date("2025-04-30".to_string());
        assert_eq!(d.as_date(), Some(jiff::civil::date(2025, 4, 30)));
    }

    #[test]
    fn test_date_or_bool_bool_true() {
        let d = DateOrBool::Bool(true);
        assert!(d.is_reached());
        assert!(d.as_date().is_none());
    }

    #[test]
    fn test_date_or_bool_bool_false() {
        let d = DateOrBool::Bool(false);
        assert!(!d.is_reached());
    }

    #[test]
    fn test_date_or_bool_past_date() {
        let d = DateOrBool::Date("2020-01-01".to_string());
        assert!(d.is_reached());
    }

    #[test]
    fn test_date_or_bool_future_date() {
        let d = DateOrBool::Date("2099-12-31".to_string());
        assert!(!d.is_reached());
    }

    #[test]
    fn test_date_or_bool_deserialization() {
        let date: DateOrBool = serde_json::from_str("\"2025-04-30\"").unwrap();
        assert!(matches!(date, DateOrBool::Date(_)));

        let bool_true: DateOrBool = serde_json::from_str("true").unwrap();
        assert!(matches!(bool_true, DateOrBool::Bool(true)));

        let bool_false: DateOrBool = serde_json::from_str("false").unwrap();
        assert!(matches!(bool_false, DateOrBool::Bool(false)));
    }

    #[test]
    fn test_eol_cycle_deserialization() {
        let json = r#"{
            "cycle": "3.11",
            "releaseDate": "2022-10-24",
            "eol": "2027-10-31",
            "latest": "3.11.8",
            "latestReleaseDate": "2024-02-06",
            "lts": false,
            "support": "2024-04-01"
        }"#;
        let cycle: EolCycle = serde_json::from_str(json).unwrap();
        assert_eq!(cycle.cycle, "3.11");
        assert_eq!(cycle.latest.as_deref(), Some("3.11.8"));
        // The parsed date, not `is_reached()`: 2027-10-31 is only in the
        // future until it passes (test_date_or_bool_future_date covers that).
        assert_eq!(cycle.eol.as_date(), Some(jiff::civil::date(2027, 10, 31)));
    }

    #[test]
    fn test_match_cycle_exact() {
        let cycles = vec![
            make_cycle("3.12", "2099-12-31"),
            make_cycle("3.11", "2027-10-31"),
            make_cycle("3.10", "2026-10-31"),
        ];
        let matched = match_cycle("3.11", &cycles);
        assert_eq!(matched.unwrap().cycle, "3.11");
    }

    #[test]
    fn test_match_cycle_major_minor() {
        let cycles = vec![
            make_cycle("3.12", "2099-12-31"),
            make_cycle("3.11", "2027-10-31"),
        ];
        let matched = match_cycle("3.11.5", &cycles);
        assert_eq!(matched.unwrap().cycle, "3.11");
    }

    #[test]
    fn test_match_cycle_major_only() {
        let cycles = vec![
            make_cycle("22", "2099-12-31"),
            make_cycle("20", "2026-04-30"),
            make_cycle("18", "2025-04-30"),
        ];
        let matched = match_cycle("22.0.1", &cycles);
        assert_eq!(matched.unwrap().cycle, "22");
    }

    #[test]
    fn test_match_cycle_no_match() {
        let cycles = vec![make_cycle("3.11", "2027-10-31")];
        assert!(match_cycle("4.0.0", &cycles).is_none());
    }

    #[test]
    fn test_compute_eol_status_supported() {
        let status = compute_eol_status(
            &DateOrBool::Date("2099-12-31".to_string()),
            Some(&DateOrBool::Date("2099-06-01".to_string())),
            Some(27000),
        );
        assert_eq!(status, EolStatus::Supported);
    }

    #[test]
    fn test_compute_eol_status_eol() {
        let status = compute_eol_status(&DateOrBool::Bool(true), None, None);
        assert_eq!(status, EolStatus::EndOfLife);
    }

    #[test]
    fn test_compute_eol_status_eol_past_date() {
        let status = compute_eol_status(
            &DateOrBool::Date("2020-01-01".to_string()),
            None,
            Some(-1800),
        );
        assert_eq!(status, EolStatus::EndOfLife);
    }

    #[test]
    fn test_compute_eol_status_approaching() {
        let status = compute_eol_status(
            &DateOrBool::Date("2099-01-01".to_string()), // Won't be reached
            None,
            Some(90), // 90 days until EOL
        );
        assert_eq!(status, EolStatus::ApproachingEol);
    }

    #[test]
    fn test_compute_eol_status_security_only() {
        let status = compute_eol_status(
            &DateOrBool::Date("2099-12-31".to_string()), // Far future EOL
            Some(&DateOrBool::Bool(true)),               // Support ended
            Some(27000),
        );
        assert_eq!(status, EolStatus::SecurityOnly);
    }

    fn make_cycle(cycle: &str, eol: &str) -> EolCycle {
        EolCycle {
            cycle: cycle.to_string(),
            release_date: None,
            eol: DateOrBool::Date(eol.to_string()),
            latest: None,
            latest_release_date: None,
            lts: None,
            support: None,
            extended_support: None,
        }
    }
}
