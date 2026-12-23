//! KEV catalog client with caching support.

use super::catalog::{KevCatalog, KevCatalogResponse};
use crate::enrichment::source::{JsonCache, namespaced_cache_dir};
use crate::enrichment::stats::EnrichmentError;
use crate::model::{KevInfo, VulnerabilityRef};
use std::path::PathBuf;
use std::time::Duration;

/// Cache file name for the serialized KEV catalog.
const KEV_CACHE_FILE: &str = "kev_catalog.json";

/// Default CISA KEV catalog URL
pub const KEV_CATALOG_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// KEV client configuration
#[derive(Debug, Clone)]
pub struct KevClientConfig {
    /// Cache directory
    pub cache_dir: PathBuf,
    /// Cache time-to-live
    pub cache_ttl: Duration,
    /// KEV catalog URL
    pub kev_url: String,
    /// Request timeout
    pub timeout: Duration,
    /// Bypass cache and fetch fresh data
    pub bypass_cache: bool,
}

impl Default for KevClientConfig {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            cache_ttl: Duration::from_secs(24 * 3600), // 24 hours
            kev_url: KEV_CATALOG_URL.to_string(),
            timeout: Duration::from_secs(30),
            bypass_cache: false,
        }
    }
}

/// Get the default cache directory
fn default_cache_dir() -> PathBuf {
    namespaced_cache_dir("kev")
}

/// KEV enrichment statistics
#[derive(Debug, Default, Clone)]
pub struct KevEnrichmentStats {
    /// Number of vulnerabilities checked
    pub vulns_checked: usize,
    /// Number of KEV matches found
    pub kev_matches: usize,
    /// Number of ransomware-related matches
    pub ransomware_related: usize,
    /// Number of overdue remediation deadlines
    pub overdue_count: usize,
    /// Whether catalog was loaded from cache
    pub cache_hit: bool,
    /// Catalog version
    pub catalog_version: Option<String>,
    /// Total entries in catalog
    pub catalog_size: usize,
}

/// KEV catalog client
pub struct KevClient {
    config: KevClientConfig,
    catalog: Option<KevCatalog>,
}

impl KevClient {
    /// Create a new KEV client
    #[must_use]
    pub const fn new(config: KevClientConfig) -> Self {
        Self {
            config,
            catalog: None,
        }
    }

    /// Create with default configuration
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(KevClientConfig::default())
    }

    /// Open the shared file cache for the serialized catalog.
    fn cache(&self) -> Result<JsonCache<KevCatalog>, EnrichmentError> {
        JsonCache::new(self.config.cache_dir.clone(), self.config.cache_ttl)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))
    }

    /// Check if a valid (unexpired, current-schema) cached catalog exists.
    fn is_cache_valid(&self) -> bool {
        if self.config.bypass_cache {
            return false;
        }
        self.cache()
            .ok()
            .is_some_and(|c| c.get_named(KEV_CACHE_FILE).is_some())
    }

    /// Load catalog from cache
    fn load_from_cache(&self) -> Option<KevCatalog> {
        self.cache().ok()?.get_named(KEV_CACHE_FILE)
    }

    /// Save catalog to cache
    fn save_to_cache(&self, catalog: &KevCatalog) -> Result<(), EnrichmentError> {
        self.cache()?
            .set_named(KEV_CACHE_FILE, catalog)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))
    }

    /// Fetch catalog from CISA API
    #[cfg(feature = "enrichment")]
    fn fetch_from_api(&self) -> Result<KevCatalog, EnrichmentError> {
        crate::enrichment::source::offline_guard(&self.config.kev_url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let response = client
            .get(&self.config.kev_url)
            .send()
            .map_err(|e| EnrichmentError::ApiError(crate::enrichment::source::request_error(e)))?;

        if !response.status().is_success() {
            return Err(EnrichmentError::ApiError(format!(
                "KEV API returned status {}",
                response.status()
            )));
        }

        // Bound the body before buffering it so a hostile endpoint cannot OOM us.
        let bytes = crate::enrichment::source::read_bounded(response)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let catalog_response: KevCatalogResponse = serde_json::from_slice(&bytes)
            .map_err(|e| EnrichmentError::ParseError(e.to_string()))?;

        Ok(KevCatalog::from_response(catalog_response))
    }

    /// Fetch catalog (stub for non-enrichment builds)
    #[cfg(not(feature = "enrichment"))]
    fn fetch_from_api(&self) -> Result<KevCatalog, EnrichmentError> {
        Err(EnrichmentError::ApiError(
            "Enrichment feature not enabled".to_string(),
        ))
    }

    /// Load the KEV catalog (from cache or API)
    pub fn load_catalog(&mut self) -> Result<(), EnrichmentError> {
        if self.catalog.is_some() {
            return Ok(());
        }

        // Try cache first
        if self.is_cache_valid()
            && let Some(catalog) = self.load_from_cache()
        {
            self.catalog = Some(catalog);
            return Ok(());
        }

        // Fetch from API
        let catalog = self.fetch_from_api()?;

        // Save to cache
        let _ = self.save_to_cache(&catalog);

        self.catalog = Some(catalog);
        Ok(())
    }

    /// Get the loaded catalog (if any)
    #[must_use]
    pub const fn catalog(&self) -> Option<&KevCatalog> {
        self.catalog.as_ref()
    }

    /// Check if a CVE is in the KEV catalog
    #[must_use]
    pub fn is_kev(&self, cve_id: &str) -> bool {
        self.catalog.as_ref().is_some_and(|c| c.contains(cve_id))
    }

    /// Enrich vulnerabilities with KEV information
    pub fn enrich_vulnerabilities(
        &mut self,
        vulnerabilities: &mut [VulnerabilityRef],
    ) -> Result<KevEnrichmentStats, EnrichmentError> {
        let mut stats = KevEnrichmentStats::default();

        // Check cache validity before loading (avoids borrow conflict)
        let was_cache_hit = self.is_cache_valid();

        // Load catalog if not already loaded
        self.load_catalog()?;

        let catalog = self
            .catalog
            .as_ref()
            .expect("catalog populated by load_catalog above");
        stats.catalog_version = Some(catalog.version.clone());
        stats.catalog_size = catalog.len();
        stats.cache_hit = was_cache_hit;

        // Enrich each vulnerability
        for vuln in vulnerabilities.iter_mut() {
            stats.vulns_checked += 1;

            // KEV is keyed by CVE id. A vulnerability filed under another
            // scheme (OSV reports GHSA ids) is found through its CVE alias.
            let kev_entry = vuln.cve_ids().find_map(|cve_id| catalog.get(cve_id));

            if let Some(kev_entry) = kev_entry {
                vuln.is_kev = true;
                vuln.kev_info = Some(KevInfo {
                    date_added: kev_entry.date_added,
                    due_date: kev_entry.due_date,
                    known_ransomware_use: kev_entry.known_ransomware_use,
                    required_action: kev_entry.required_action.clone(),
                    vendor_project: Some(kev_entry.vendor_project.clone()),
                    product: Some(kev_entry.product.clone()),
                });

                stats.kev_matches += 1;

                if kev_entry.known_ransomware_use {
                    stats.ransomware_related += 1;
                }

                if kev_entry.is_overdue() {
                    stats.overdue_count += 1;
                }
            }
        }

        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::VulnerabilitySource;
    use tempfile::TempDir;

    fn test_config(temp_dir: &TempDir) -> KevClientConfig {
        KevClientConfig {
            cache_dir: temp_dir.path().to_path_buf(),
            bypass_cache: true,
            ..Default::default()
        }
    }

    #[test]
    fn test_kev_client_creation() {
        let client = KevClient::with_defaults();
        assert!(client.catalog.is_none());
    }

    #[test]
    fn test_cache_validity() {
        let temp_dir = TempDir::new().unwrap();
        let mut config = test_config(&temp_dir);
        config.bypass_cache = false;

        let client = KevClient::new(config);
        assert!(!client.is_cache_valid());
    }

    #[test]
    fn test_enrich_non_cve() {
        let temp_dir = TempDir::new().unwrap();
        let config = test_config(&temp_dir);

        let mut client = KevClient::new(config);
        client.catalog = Some(KevCatalog::new());

        let mut vulns = vec![VulnerabilityRef::new(
            "GHSA-1234-abcd".to_string(),
            VulnerabilitySource::Ghsa,
        )];

        let stats = client.enrich_vulnerabilities(&mut vulns).unwrap();
        assert_eq!(stats.vulns_checked, 1);
        assert_eq!(stats.kev_matches, 0);
        assert!(!vulns[0].is_kev);
    }

    fn catalog_with(cve_id: &str) -> KevCatalog {
        use crate::enrichment::kev::{KevCatalogResponse, KevVulnerability};
        KevCatalog::from_response(KevCatalogResponse {
            title: "test".to_string(),
            catalog_version: "2024.01.01".to_string(),
            date_released: "2024-01-01T00:00:00Z".to_string(),
            count: 1,
            vulnerabilities: vec![KevVulnerability {
                cve_id: cve_id.to_string(),
                vendor_project: "Vendor".to_string(),
                product: "Product".to_string(),
                vulnerability_name: "Name".to_string(),
                date_added: "2024-01-01".to_string(),
                short_description: "Description".to_string(),
                required_action: "Apply updates".to_string(),
                due_date: "2024-02-01".to_string(),
                known_ransomware_campaign_use: "Known".to_string(),
                notes: None,
            }],
        })
    }

    /// OSV reports npm advisories under their GHSA id and lists the CVE as an
    /// alias. KEV is keyed by CVE id, so the alias has to be looked up too.
    #[test]
    fn kev_matches_through_a_cve_alias() {
        let temp_dir = TempDir::new().unwrap();
        let mut client = KevClient::new(test_config(&temp_dir));
        client.catalog = Some(catalog_with("CVE-2019-10744"));

        let mut ghsa =
            VulnerabilityRef::new("GHSA-jf85-cpcp-j695".to_string(), VulnerabilitySource::Osv);
        ghsa.add_alias("cve-2019-10744");
        let mut unrelated =
            VulnerabilityRef::new("GHSA-0000-0000-0000".to_string(), VulnerabilitySource::Osv);
        unrelated.add_alias("CVE-2000-0001");
        let mut vulns = vec![ghsa, unrelated];

        let stats = client.enrich_vulnerabilities(&mut vulns).unwrap();
        assert_eq!(stats.vulns_checked, 2);
        assert_eq!(stats.kev_matches, 1);
        assert_eq!(stats.ransomware_related, 1);
        assert!(vulns[0].is_kev, "the CVE alias is in the catalog");
        assert!(vulns[0].kev_info.is_some());
        assert!(
            !vulns[1].is_kev,
            "an alias outside the catalog must not match"
        );
    }
}
