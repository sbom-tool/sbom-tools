//! Package registry clients for staleness detection.

use crate::enrichment::source::{JsonCache, namespaced_cache_dir};
use crate::enrichment::stats::EnrichmentError;
use crate::model::{Component, Ecosystem, StalenessInfo, StalenessLevel};
use crate::utils::time::WholeDays as _;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

/// Registry client configuration
#[derive(Debug, Clone)]
pub struct RegistryConfig {
    /// Cache directory
    pub cache_dir: PathBuf,
    /// Cache time-to-live
    pub cache_ttl: Duration,
    /// Request timeout
    pub timeout: Duration,
    /// Bypass cache
    pub bypass_cache: bool,
    /// Threshold for "stale" classification (days)
    pub stale_threshold_days: u32,
    /// Threshold for "abandoned" classification (days)
    pub abandoned_threshold_days: u32,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            cache_ttl: Duration::from_secs(7 * 24 * 3600), // 7 days (registry data is stable)
            timeout: Duration::from_secs(10),
            bypass_cache: false,
            stale_threshold_days: 365,
            abandoned_threshold_days: 730,
        }
    }
}

fn default_cache_dir() -> PathBuf {
    namespaced_cache_dir("staleness")
}

/// Collision-free cache file name for a registry key (SHA256 of the key).
fn cache_filename(key: &str) -> String {
    crate::enrichment::source::key_to_filename(key)
}

/// Package metadata from registry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMetadata {
    /// Package name
    pub name: String,
    /// Ecosystem
    pub ecosystem: String,
    /// Latest version available
    pub latest_version: Option<String>,
    /// Last publish date
    pub last_published: Option<Timestamp>,
    /// Whether deprecated
    pub is_deprecated: bool,
    /// Whether archived
    pub is_archived: bool,
    /// Deprecation message
    pub deprecation_message: Option<String>,
    /// Repository URL
    pub repository_url: Option<String>,
}

/// Staleness enrichment statistics
#[derive(Debug, Default, Clone)]
pub struct StalenessEnrichmentStats {
    /// Components checked
    pub components_checked: usize,
    /// Components enriched
    pub components_enriched: usize,
    /// Fresh count
    pub fresh_count: usize,
    /// Aging count
    pub aging_count: usize,
    /// Stale count
    pub stale_count: usize,
    /// Abandoned count
    pub abandoned_count: usize,
    /// Deprecated count
    pub deprecated_count: usize,
    /// API calls made
    pub api_calls: usize,
    /// Cache hits
    pub cache_hits: usize,
    /// Errors encountered
    pub errors: Vec<String>,
    /// Skipped (unsupported ecosystem)
    pub skipped_count: usize,
}

/// Multi-registry client for staleness enrichment
pub struct RegistryClient {
    config: RegistryConfig,
    /// The answers so far; `None` for a package its registry does not have.
    cache: HashMap<String, Option<PackageMetadata>>,
}

impl RegistryClient {
    /// Create a new registry client
    #[must_use]
    pub fn new(config: RegistryConfig) -> Self {
        Self {
            config,
            cache: HashMap::new(),
        }
    }

    /// Get cache key for a package
    fn cache_key(&self, ecosystem: &str, name: &str) -> String {
        format!("{ecosystem}:{name}")
    }

    /// Open the shared file cache for package metadata. `None` is kept too:
    /// "there is no such package" is an answer, and an offline run needs it.
    fn disk_cache(&self) -> Result<JsonCache<Option<PackageMetadata>>, EnrichmentError> {
        JsonCache::new(self.config.cache_dir.clone(), self.config.cache_ttl)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))
    }

    /// Load the answer for a package from disk cache
    fn load_from_cache(&self, key: &str) -> Option<Option<PackageMetadata>> {
        if self.config.bypass_cache {
            return None;
        }
        self.disk_cache().ok()?.get_named(&cache_filename(key))
    }

    /// Save the answer for a package to disk cache
    fn save_to_cache(
        &self,
        key: &str,
        metadata: Option<&PackageMetadata>,
    ) -> Result<(), EnrichmentError> {
        self.disk_cache()?
            .set_named(&cache_filename(key), &metadata)
            .map_err(|e| EnrichmentError::CacheError(e.to_string()))
    }

    /// Query npm registry
    #[cfg(feature = "enrichment")]
    fn query_npm(&self, name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        let url = format!("https://registry.npmjs.org/{name}");

        crate::enrichment::source::offline_guard(&url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let response = client.get(&url).send();

        match response {
            Ok(resp) if resp.status().is_success() => {
                let bytes = crate::enrichment::source::read_bounded(resp)
                    .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;
                let json: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| EnrichmentError::ParseError(e.to_string()))?;

                let time = json.get("time").and_then(|t| t.as_object());
                let latest_version = json
                    .get("dist-tags")
                    .and_then(|d| d.get("latest"))
                    .and_then(|l| l.as_str())
                    .map(std::string::ToString::to_string);

                let last_published = time
                    .and_then(|t| latest_version.as_ref().and_then(|v| t.get(v.as_str())))
                    .and_then(|v| v.as_str())
                    .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());

                let is_deprecated = json.get("deprecated").is_some();
                let deprecation_message = json
                    .get("deprecated")
                    .and_then(|d| d.as_str())
                    .map(std::string::ToString::to_string);

                let repository_url = json
                    .get("repository")
                    .and_then(|r| r.get("url"))
                    .and_then(|u| u.as_str())
                    .map(std::string::ToString::to_string);

                Ok(Some(PackageMetadata {
                    name: name.to_string(),
                    ecosystem: "npm".to_string(),
                    latest_version,
                    last_published,
                    is_deprecated,
                    is_archived: false,
                    deprecation_message,
                    repository_url,
                }))
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => Ok(None),
            Ok(resp) => Err(EnrichmentError::ApiError(format!(
                "npm API returned {}",
                resp.status()
            ))),
            Err(e) => Err(EnrichmentError::ApiError(e.to_string())),
        }
    }

    /// Query `PyPI` registry
    #[cfg(feature = "enrichment")]
    fn query_pypi(&self, name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        let url = format!("https://pypi.org/pypi/{name}/json");

        crate::enrichment::source::offline_guard(&url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let response = client.get(&url).send();

        match response {
            Ok(resp) if resp.status().is_success() => {
                let bytes = crate::enrichment::source::read_bounded(resp)
                    .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;
                let json: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| EnrichmentError::ParseError(e.to_string()))?;

                let info = json.get("info");
                let latest_version = info
                    .and_then(|i| i.get("version"))
                    .and_then(|v| v.as_str())
                    .map(std::string::ToString::to_string);

                // Get release dates
                let releases = json.get("releases").and_then(|r| r.as_object());
                let last_published = releases.and_then(|r| {
                    r.values()
                        .filter_map(|v| v.as_array())
                        .flat_map(|arr| arr.iter())
                        .filter_map(|item| {
                            item.get("upload_time_iso_8601")
                                .and_then(|t| t.as_str())
                                .and_then(|s| crate::utils::time::parse_rfc3339(s).ok())
                        })
                        .max()
                });

                let is_deprecated = info
                    .and_then(|i| i.get("classifiers"))
                    .and_then(|c| c.as_array())
                    .is_some_and(|arr| {
                        arr.iter().any(|c| {
                            c.as_str()
                                .is_some_and(|s| s.contains("Inactive") || s.contains("Obsolete"))
                        })
                    });

                let repository_url = info
                    .and_then(|i| i.get("project_urls"))
                    .and_then(|u| {
                        u.get("Repository")
                            .or_else(|| u.get("Source"))
                            .or_else(|| u.get("Homepage"))
                    })
                    .and_then(|u| u.as_str())
                    .map(std::string::ToString::to_string);

                Ok(Some(PackageMetadata {
                    name: name.to_string(),
                    ecosystem: "pypi".to_string(),
                    latest_version,
                    last_published,
                    is_deprecated,
                    is_archived: false,
                    deprecation_message: None,
                    repository_url,
                }))
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => Ok(None),
            Ok(resp) => Err(EnrichmentError::ApiError(format!(
                "PyPI API returned {}",
                resp.status()
            ))),
            Err(e) => Err(EnrichmentError::ApiError(e.to_string())),
        }
    }

    /// Query crates.io registry
    #[cfg(feature = "enrichment")]
    fn query_crates_io(&self, name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        let url = format!("https://crates.io/api/v1/crates/{name}");

        crate::enrichment::source::offline_guard(&url)
            .map_err(|e| EnrichmentError::Offline(e.to_string()))?;
        // The shared client already sends a CARGO_PKG_NAME/CARGO_PKG_VERSION
        // User-Agent, which satisfies the crates.io UA requirement.
        let client = crate::enrichment::source::http_client(self.config.timeout)
            .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;

        let response = client.get(&url).send();

        match response {
            Ok(resp) if resp.status().is_success() => {
                let bytes = crate::enrichment::source::read_bounded(resp)
                    .map_err(|e| EnrichmentError::ApiError(e.to_string()))?;
                let json: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| EnrichmentError::ParseError(e.to_string()))?;

                let krate = json.get("crate");
                let latest_version = krate
                    .and_then(|c| c.get("newest_version"))
                    .and_then(|v| v.as_str())
                    .map(std::string::ToString::to_string);

                let last_published = krate
                    .and_then(|c| c.get("updated_at"))
                    .and_then(|u| u.as_str())
                    .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());

                let repository_url = krate
                    .and_then(|c| c.get("repository"))
                    .and_then(|r| r.as_str())
                    .map(std::string::ToString::to_string);

                Ok(Some(PackageMetadata {
                    name: name.to_string(),
                    ecosystem: "cargo".to_string(),
                    latest_version,
                    last_published,
                    is_deprecated: false,
                    is_archived: false,
                    deprecation_message: None,
                    repository_url,
                }))
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => Ok(None),
            Ok(resp) => Err(EnrichmentError::ApiError(format!(
                "crates.io API returned {}",
                resp.status()
            ))),
            Err(e) => Err(EnrichmentError::ApiError(e.to_string())),
        }
    }

    /// Stub implementations for non-enrichment builds
    #[cfg(not(feature = "enrichment"))]
    fn query_npm(&self, _name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        Ok(None)
    }

    #[cfg(not(feature = "enrichment"))]
    fn query_pypi(&self, _name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        Ok(None)
    }

    #[cfg(not(feature = "enrichment"))]
    fn query_crates_io(&self, _name: &str) -> Result<Option<PackageMetadata>, EnrichmentError> {
        Ok(None)
    }

    /// Query package metadata from appropriate registry
    pub fn query_package(
        &mut self,
        ecosystem: &Ecosystem,
        name: &str,
    ) -> Result<Option<PackageMetadata>, EnrichmentError> {
        let ecosystem_str = match ecosystem {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPi => "pypi",
            Ecosystem::Cargo => "cargo",
            _ => return Ok(None), // Unsupported ecosystem
        };

        let cache_key = self.cache_key(ecosystem_str, name);

        // Check memory cache first
        if let Some(answer) = self.cache.get(&cache_key) {
            return Ok(answer.clone());
        }

        // Check disk cache
        if let Some(answer) = self.load_from_cache(&cache_key) {
            self.cache.insert(cache_key, answer.clone());
            return Ok(answer);
        }

        // Query registry
        let answer = match ecosystem {
            Ecosystem::Npm => self.query_npm(name),
            Ecosystem::PyPi => self.query_pypi(name),
            Ecosystem::Cargo => self.query_crates_io(name),
            _ => Ok(None),
        }?;

        // Cache the answer. A build without the feature asks nobody, so its
        // "not found" is none.
        if cfg!(feature = "enrichment") {
            let _ = self.save_to_cache(&cache_key, answer.as_ref());
            self.cache.insert(cache_key, answer.clone());
        }

        Ok(answer)
    }
}

/// Staleness enricher
pub struct StalenessEnricher {
    client: RegistryClient,
    config: RegistryConfig,
}

impl StalenessEnricher {
    /// Create a new staleness enricher
    #[must_use]
    pub fn new(config: RegistryConfig) -> Self {
        Self {
            client: RegistryClient::new(config.clone()),
            config,
        }
    }

    /// Check if ecosystem is supported
    const fn is_supported(&self, ecosystem: Option<&Ecosystem>) -> bool {
        matches!(
            ecosystem,
            Some(Ecosystem::Npm | Ecosystem::PyPi | Ecosystem::Cargo)
        )
    }

    /// Calculate staleness level from metadata
    fn calculate_staleness(&self, metadata: &PackageMetadata) -> StalenessLevel {
        if metadata.is_archived {
            return StalenessLevel::Archived;
        }

        if metadata.is_deprecated {
            return StalenessLevel::Deprecated;
        }

        if let Some(last_published) = metadata.last_published {
            let days = (Timestamp::now() - last_published).whole_days().max(0) as u32;

            if days >= self.config.abandoned_threshold_days {
                return StalenessLevel::Abandoned;
            } else if days >= self.config.stale_threshold_days {
                return StalenessLevel::Stale;
            } else if days >= 182 {
                return StalenessLevel::Aging;
            }
            return StalenessLevel::Fresh;
        }

        // Unknown age - assume fresh (no data)
        StalenessLevel::Fresh
    }

    /// Enrich components with staleness information
    pub fn enrich_components(
        &mut self,
        components: &mut [Component],
    ) -> Result<StalenessEnrichmentStats, EnrichmentError> {
        let mut stats = StalenessEnrichmentStats::default();

        for component in components.iter_mut() {
            // Skip cryptographic assets — not registry-published packages.
            if component.component_type == crate::model::ComponentType::Cryptographic {
                stats.skipped_count += 1;
                continue;
            }
            stats.components_checked += 1;

            // Skip unsupported ecosystems
            if !self.is_supported(component.ecosystem.as_ref()) {
                stats.skipped_count += 1;
                continue;
            }

            let ecosystem = component
                .ecosystem
                .as_ref()
                .expect("ecosystem is Some after is_supported check");

            // Query registry
            match self.client.query_package(ecosystem, &component.name) {
                Ok(Some(metadata)) => {
                    stats.api_calls += 1;

                    let level = self.calculate_staleness(&metadata);
                    let days_since_update = metadata
                        .last_published
                        .map(|d| (Timestamp::now() - d).whole_days().max(0) as u32);

                    component.staleness = Some(StalenessInfo {
                        level,
                        last_published: metadata.last_published,
                        is_deprecated: metadata.is_deprecated,
                        is_archived: metadata.is_archived,
                        deprecation_message: metadata.deprecation_message.clone(),
                        days_since_update,
                        latest_version: metadata.latest_version.clone(),
                    });

                    stats.components_enriched += 1;

                    match level {
                        StalenessLevel::Fresh => stats.fresh_count += 1,
                        StalenessLevel::Aging => stats.aging_count += 1,
                        StalenessLevel::Stale => stats.stale_count += 1,
                        StalenessLevel::Abandoned => stats.abandoned_count += 1,
                        StalenessLevel::Deprecated | StalenessLevel::Archived => {
                            stats.deprecated_count += 1;
                        }
                    }
                }
                Ok(None) => {
                    // Package not found in registry
                    stats.api_calls += 1;
                }
                Err(e) => {
                    stats.errors.push(format!("{}: {}", component.name, e));
                }
            }
        }

        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "There is no such package" is an answer. It was not cached, so a run
    /// after `cache warm --all-sources` still missed something for every
    /// private package.
    #[test]
    fn a_package_the_registry_does_not_have_is_cached() {
        let dir = tempfile::tempdir().unwrap();
        let client = RegistryClient::new(RegistryConfig {
            cache_dir: dir.path().to_path_buf(),
            ..Default::default()
        });
        assert!(client.load_from_cache("npm:internal").is_none());
        client.save_to_cache("npm:internal", None).unwrap();
        assert!(matches!(client.load_from_cache("npm:internal"), Some(None)));

        // An entry written before "not found" was cached is read as before.
        let known = PackageMetadata {
            name: "known".to_string(),
            ecosystem: "npm".to_string(),
            latest_version: Some("1.0.0".to_string()),
            last_published: None,
            is_deprecated: false,
            is_archived: false,
            deprecation_message: None,
            repository_url: None,
        };
        JsonCache::<PackageMetadata>::new(dir.path().to_path_buf(), Duration::from_secs(3600))
            .unwrap()
            .set_named(&cache_filename("npm:known"), &known)
            .unwrap();
        let loaded = client.load_from_cache("npm:known").flatten();
        assert_eq!(loaded.map(|m| m.name).as_deref(), Some("known"));
    }

    #[test]
    fn test_staleness_level_calculation() {
        let config = RegistryConfig::default();
        let enricher = StalenessEnricher::new(config);

        // Fresh - 1 month ago
        let metadata = PackageMetadata {
            name: "test".to_string(),
            ecosystem: "npm".to_string(),
            latest_version: Some("1.0.0".to_string()),
            last_published: Some(Timestamp::now() - crate::utils::time::days(30)),
            is_deprecated: false,
            is_archived: false,
            deprecation_message: None,
            repository_url: None,
        };
        assert_eq!(
            enricher.calculate_staleness(&metadata),
            StalenessLevel::Fresh
        );

        // Stale - 400 days ago
        let metadata = PackageMetadata {
            last_published: Some(Timestamp::now() - crate::utils::time::days(400)),
            ..metadata.clone()
        };
        assert_eq!(
            enricher.calculate_staleness(&metadata),
            StalenessLevel::Stale
        );

        // Deprecated
        let metadata = PackageMetadata {
            is_deprecated: true,
            ..metadata.clone()
        };
        assert_eq!(
            enricher.calculate_staleness(&metadata),
            StalenessLevel::Deprecated
        );
    }

    #[test]
    fn test_supported_ecosystems() {
        let config = RegistryConfig::default();
        let enricher = StalenessEnricher::new(config);

        assert!(enricher.is_supported(Some(&Ecosystem::Npm)));
        assert!(enricher.is_supported(Some(&Ecosystem::PyPi)));
        assert!(enricher.is_supported(Some(&Ecosystem::Cargo)));
        assert!(!enricher.is_supported(Some(&Ecosystem::Maven)));
        assert!(!enricher.is_supported(None));
    }
}
