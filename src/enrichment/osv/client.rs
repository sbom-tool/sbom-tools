//! OSV API HTTP client.

use super::response::{OsvBatchRequest, OsvBatchResponse, OsvQuery};
use crate::enrichment::source::{backoff_delay, get_with_retry, http_client, read_bounded};
use crate::error::{EnrichmentErrorKind, Result, SbomDiffError};
use reqwest::blocking::Client;
use std::time::Duration;

/// OSV API client configuration.
#[derive(Debug, Clone)]
pub struct OsvClientConfig {
    /// Base URL for OSV API
    pub api_base: String,
    /// Request timeout
    pub timeout: Duration,
    /// Maximum retries for failed requests
    pub max_retries: u8,
    /// Maximum queries per batch request
    pub batch_size: usize,
}

impl Default for OsvClientConfig {
    fn default() -> Self {
        Self {
            api_base: "https://api.osv.dev".to_string(),
            timeout: Duration::from_secs(30),
            max_retries: 3,
            batch_size: 1000, // OSV API limit
        }
    }
}

/// HTTP client for OSV API.
pub struct OsvClient {
    client: Client,
    config: OsvClientConfig,
}

/// Helper to convert reqwest errors to enrichment errors
fn network_error(msg: &str, err: &reqwest::Error) -> SbomDiffError {
    SbomDiffError::enrichment(msg, EnrichmentErrorKind::NetworkError(err.to_string()))
}

/// Helper to create API errors
fn api_error(msg: impl Into<String>) -> SbomDiffError {
    SbomDiffError::enrichment("API request", EnrichmentErrorKind::ApiError(msg.into()))
}

impl OsvClient {
    /// Create a new OSV client.
    pub fn new(config: OsvClientConfig) -> Result<Self> {
        let client = http_client(config.timeout)
            .map_err(|e| network_error("Failed to create HTTP client", &e))?;

        Ok(Self { client, config })
    }

    /// Check if the OSV API is available.
    pub fn health_check(&self) -> Result<bool> {
        let url = format!("{}/v1/vulns/OSV-2020-1", self.config.api_base);
        let response = get_with_retry(&self.client, &url, self.config.max_retries)?;
        Ok(response.status().is_success() || response.status().as_u16() == 404)
    }

    /// Query vulnerabilities for a batch of packages.
    ///
    /// Automatically handles chunking if queries exceed `batch_size`.
    pub fn query_batch(&self, queries: &[OsvQuery]) -> Result<Vec<OsvBatchResponse>> {
        if queries.is_empty() {
            return Ok(vec![]);
        }

        let mut results = Vec::new();

        for chunk in queries.chunks(self.config.batch_size) {
            let response = self.query_batch_internal(chunk)?;
            // OSV querybatch returns exactly one result per query, in query
            // order (https://google.github.io/osv.dev/post-v1-querybatch/).
            // Attachment downstream is purely positional, so a response whose
            // result count does not match the query count would silently
            // misattribute vulnerabilities to the wrong components (or drop
            // them). Reject the contract violation instead — fail-safe: no
            // enrichment beats wrong enrichment.
            if response.results.len() != chunk.len() {
                return Err(SbomDiffError::enrichment(
                    "parsing response",
                    EnrichmentErrorKind::InvalidResponse(format!(
                        "OSV querybatch returned {} results for {} queries \
                         (expected one result per query, in order)",
                        response.results.len(),
                        chunk.len()
                    )),
                ));
            }
            results.push(response);
        }

        Ok(results)
    }

    /// Internal batch query implementation with retries.
    fn query_batch_internal(&self, queries: &[OsvQuery]) -> Result<OsvBatchResponse> {
        let url = format!("{}/v1/querybatch", self.config.api_base);
        let request_body = OsvBatchRequest {
            queries: queries.to_vec(),
        };

        // A refusal for being offline is not a failed request: nothing
        // changes between attempts, and retrying it only waits out the
        // backoff before it says the same.
        crate::enrichment::source::offline_guard(&url)?;

        let mut last_error = None;

        for attempt in 0..=self.config.max_retries {
            if attempt > 0 {
                // Shared checked/capped backoff (1s, 2s, 4s, … up to
                // MAX_BACKOFF). The previous `1 << (attempt - 1)` overflowed
                // for a large configured max_retries (debug panic / uncapped
                // multi-year sleep).
                let delay = backoff_delay(u32::from(attempt), None);
                std::thread::sleep(delay);
                tracing::debug!("Retry attempt {} after {:?}", attempt, delay);
            }

            match self.send_batch_request(&url, &request_body) {
                Ok(response) => return Ok(response),
                Err(e) => {
                    tracing::debug!("Batch request attempt {} failed: {}", attempt + 1, e);
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| api_error("Unknown error")))
    }

    /// Send a single batch request.
    fn send_batch_request(
        &self,
        url: &str,
        request_body: &OsvBatchRequest,
    ) -> Result<OsvBatchResponse> {
        crate::enrichment::source::offline_guard(url)?;
        let response = self
            .client
            .post(url)
            .json(request_body)
            .send()
            .map_err(|e| network_error("Failed to send batch request", &e))?;

        let status = response.status();
        if !status.is_success() {
            // Bound the error body too: an error response is still
            // attacker-controlled and unbounded text() would OOM.
            let body = read_bounded(response)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            return Err(api_error(format!(
                "OSV API returned error status {}: {}",
                status.as_u16(),
                body
            )));
        }

        // Bound the response body (256 MiB) before parsing — a hostile,
        // MITM'd, or config-overridden api_base could otherwise OOM the
        // process with an unbounded body. Matches the KEV/EPSS/HF path.
        let bytes = read_bounded(response)?;
        let batch_response: OsvBatchResponse = serde_json::from_slice(&bytes).map_err(|e| {
            SbomDiffError::enrichment(
                "parsing response",
                EnrichmentErrorKind::InvalidResponse(e.to_string()),
            )
        })?;

        Ok(batch_response)
    }

    /// Query a single vulnerability by ID.
    pub fn get_vulnerability(
        &self,
        vuln_id: &str,
    ) -> Result<Option<super::response::OsvVulnerability>> {
        let url = format!("{}/v1/vulns/{}", self.config.api_base, vuln_id);

        let response = get_with_retry(&self.client, &url, self.config.max_retries)?;

        if response.status().as_u16() == 404 {
            return Ok(None);
        }

        if !response.status().is_success() {
            return Err(api_error(format!(
                "OSV API returned error status {}",
                response.status().as_u16()
            )));
        }

        let bytes = read_bounded(response)?;
        let vuln = serde_json::from_slice(&bytes).map_err(|e| {
            SbomDiffError::enrichment(
                "parsing vulnerability",
                EnrichmentErrorKind::InvalidResponse(e.to_string()),
            )
        })?;

        Ok(Some(vuln))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_config_defaults() {
        let config = OsvClientConfig::default();
        assert_eq!(config.api_base, "https://api.osv.dev");
        assert_eq!(config.batch_size, 1000);
    }

    #[test]
    fn test_query_construction() {
        let query = OsvQuery::from_purl("pkg:npm/lodash@4.17.21".to_string());
        let json = serde_json::to_string(&query).unwrap();
        assert!(json.contains("lodash"));
    }
}
