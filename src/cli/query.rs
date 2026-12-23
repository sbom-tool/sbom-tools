//! Multi-SBOM query command handler.
//!
//! Searches for components across multiple SBOMs by name, PURL, version,
//! license, ecosystem, supplier, or vulnerability ID.

use super::gates::plural;
use super::version_range::VersionRange;
use crate::config::QueryConfig;
use crate::model::{
    Component, ComponentType, CryptoAssetType, Ecosystem, NormalizedSbom, NormalizedSbomIndex,
};
use crate::pipeline::{OutputTarget, auto_detect_format, exit_codes, write_output};
use crate::quality::QuantumPosture;
use crate::reports::escape::{sanitize_csv_field, sanitize_line};
use crate::reports::{ReportFormat, to_json_with_tool};
use crate::utils::name_key;
use anyhow::{Result, bail};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

/// Output formats `query` has a real renderer for.
///
/// `auto` resolves to the table renderer (there is no query TUI); JSON and
/// CSV are dedicated emitters; `summary` renders the same compact table.
/// Every other [`ReportFormat`] is rejected up front instead of silently
/// falling back to the table renderer.
pub const QUERY_OUTPUT_FORMATS: &[ReportFormat] = &[
    ReportFormat::Auto,
    ReportFormat::Table,
    ReportFormat::Json,
    ReportFormat::Csv,
    ReportFormat::Summary,
];

// ============================================================================
// Query Filter
// ============================================================================

/// Filter criteria for querying components across SBOMs.
///
/// All active filters are AND-combined: a component must match every
/// non-None filter to be included in results.
#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    /// Free-text pattern matching across name, purl, version, and id
    pub pattern: Option<String>,
    /// Name substring filter
    pub name: Option<String>,
    /// PURL substring filter
    pub purl: Option<String>,
    /// Version filter: exact match or a range (e.g., "<2.17.0"), which
    /// compares versions of every form by their numbers and counts a
    /// pre-release as lower than its release
    pub version: Option<String>,
    /// License substring filter
    pub license: Option<String>,
    /// Ecosystem filter: a purl type or the name OSV has for it, in any case
    /// ([`Ecosystem::from_name`])
    pub ecosystem: Option<String>,
    /// Supplier name substring filter
    pub supplier: Option<String>,
    /// Vulnerability ID filter (exact match on vuln IDs)
    pub affected_by: Option<String>,
    /// Crypto asset type filter (algorithm, certificate, key, protocol)
    pub crypto_type: Option<String>,
    /// Algorithm family filter (substring, e.g., "AES", "RSA", "ML-KEM")
    pub algorithm_family: Option<String>,
    /// Quantum safety filter: true = quantum-safe only, false = quantum-vulnerable only
    pub quantum_safe: Option<bool>,
    /// Component type filter (e.g., "machine-learning-model", "ml-model", "data", "library")
    pub component_type: Option<String>,
    /// ML model architecture family or name filter (substring)
    pub architecture: Option<String>,
    /// ML model task filter (substring)
    pub ml_task: Option<String>,
    /// Dataset sensitivity classification or confidentiality level filter (substring)
    pub dataset_sensitivity: Option<String>,
}

impl QueryFilter {
    /// Check if a component matches all active filters.
    ///
    /// A component whose version cannot be compared with a version range
    /// does not match; `run_query` names those that pass the other filters.
    pub fn matches(
        &self,
        component: &Component,
        sort_key: &crate::model::ComponentSortKey,
    ) -> bool {
        self.matches_besides_version(component, sort_key)
            && self.matches_version(component) == Some(true)
    }

    /// Check if a component matches all active filters but the version.
    fn matches_besides_version(
        &self,
        component: &Component,
        sort_key: &crate::model::ComponentSortKey,
    ) -> bool {
        if let Some(ref pattern) = self.pattern {
            let pattern_lower = pattern.to_lowercase();
            if !sort_key.contains(&pattern_lower) {
                return false;
            }
        }

        if let Some(ref name) = self.name {
            let name_lower = name.to_lowercase();
            if !sort_key.name_lower.contains(&name_lower) {
                return false;
            }
        }

        if let Some(ref purl) = self.purl {
            let purl_lower = purl.to_lowercase();
            if !sort_key.purl_lower.contains(&purl_lower) {
                return false;
            }
        }

        if let Some(ref license) = self.license
            && !self.matches_license(component, license)
        {
            return false;
        }

        if let Some(ref ecosystem) = self.ecosystem
            && !self.matches_ecosystem(component, ecosystem)
        {
            return false;
        }

        if let Some(ref supplier) = self.supplier
            && !self.matches_supplier(component, supplier)
        {
            return false;
        }

        if let Some(ref vuln_id) = self.affected_by
            && !self.matches_vuln(component, vuln_id)
        {
            return false;
        }

        if let Some(ref ct) = self.crypto_type
            && !self.matches_crypto_type(component, ct)
        {
            return false;
        }

        if let Some(ref af) = self.algorithm_family
            && !self.matches_algorithm_family(component, af)
        {
            return false;
        }

        if let Some(qs) = self.quantum_safe
            && !self.matches_quantum_safe(component, qs)
        {
            return false;
        }

        if let Some(ref ct) = self.component_type
            && !self.matches_component_type(component, ct)
        {
            return false;
        }

        if let Some(ref arch) = self.architecture
            && !self.matches_architecture(component, arch)
        {
            return false;
        }

        if let Some(ref task) = self.ml_task
            && !self.matches_ml_task(component, task)
        {
            return false;
        }

        if let Some(ref sens) = self.dataset_sensitivity
            && !self.matches_dataset_sensitivity(component, sens)
        {
            return false;
        }

        true
    }

    /// Whether the component's version passes the version filter. `None` when
    /// the filter is a range and the component has no version, or one without
    /// a number, to compare with it.
    fn matches_version(&self, component: &Component) -> Option<bool> {
        let Some(filter) = &self.version else {
            return Some(true);
        };
        let version = component.version.as_deref().unwrap_or_default();
        match VersionRange::parse(filter) {
            Ok(Some(range)) => range.contains(version, component.ecosystem.as_ref()),
            // Exact string match (case-insensitive)
            Ok(None) => {
                Some(component.version.is_some() && version.to_lowercase() == filter.to_lowercase())
            }
            // `run_query` refuses an invalid range before it reads an SBOM.
            Err(_) => Some(false),
        }
    }

    fn matches_license(&self, component: &Component, license_filter: &str) -> bool {
        let filter_lower = license_filter.to_lowercase();
        component
            .licenses
            .all_licenses()
            .iter()
            .any(|l| l.expression.to_lowercase().contains(&filter_lower))
    }

    fn matches_ecosystem(&self, component: &Component, ecosystem_filter: &str) -> bool {
        component.ecosystem.as_ref() == Some(&Ecosystem::from_name(ecosystem_filter))
    }

    fn matches_supplier(&self, component: &Component, supplier_filter: &str) -> bool {
        let filter_lower = supplier_filter.to_lowercase();
        match &component.supplier {
            Some(org) => org.name.to_lowercase().contains(&filter_lower),
            None => false,
        }
    }

    /// Whether the component carries `vuln_id`, under that id or as an
    /// alias: OSV files most advisories under a GHSA id, so a search for the
    /// CVE has to look at the aliases.
    fn matches_vuln(&self, component: &Component, vuln_id: &str) -> bool {
        component
            .vulnerabilities
            .iter()
            .any(|v| v.is_known_as(vuln_id))
    }

    fn matches_crypto_type(&self, component: &Component, crypto_type: &str) -> bool {
        if component.component_type != ComponentType::Cryptographic {
            return false;
        }
        let Some(cp) = &component.crypto_properties else {
            return false;
        };
        let wanted = name_key(crypto_type);
        match wanted.as_str() {
            "algorithm" | "algo" => cp.asset_type == CryptoAssetType::Algorithm,
            "certificate" | "cert" => cp.asset_type == CryptoAssetType::Certificate,
            "key" | "material" => cp.asset_type == CryptoAssetType::RelatedCryptoMaterial,
            "protocol" | "proto" => cp.asset_type == CryptoAssetType::Protocol,
            "" => false,
            _ => name_key(&cp.asset_type.to_string()).contains(&wanted),
        }
    }

    fn matches_algorithm_family(&self, component: &Component, family_filter: &str) -> bool {
        if component.component_type != ComponentType::Cryptographic {
            return false;
        }
        let Some(cp) = &component.crypto_properties else {
            return false;
        };
        let filter_lower = family_filter.to_lowercase();
        // Check algorithm_properties.algorithm_family
        if let Some(algo) = &cp.algorithm_properties
            && let Some(fam) = &algo.algorithm_family
            && fam.to_lowercase().contains(&filter_lower)
        {
            return true;
        }
        // Fallback: check component name
        component.name.to_lowercase().contains(&filter_lower)
    }

    fn matches_quantum_safe(&self, component: &Component, want_safe: bool) -> bool {
        if component.component_type != ComponentType::Cryptographic {
            return false;
        }
        let Some(cp) = &component.crypto_properties else {
            return false;
        };
        if cp.algorithm_properties.is_none() {
            // Non-algorithm crypto assets: include them if filtering for safe
            return want_safe;
        }
        // An algorithm is quantum-safe when the NIST PQC check finds it
        // so, whatever quantum security level it declares; everything
        // else (quantum-vulnerable, broken, or not verifiable) is listed
        // as not safe.
        let safe = QuantumPosture::of_asset(component) == QuantumPosture::Safe;
        safe == want_safe
    }

    fn matches_component_type(&self, component: &Component, filter: &str) -> bool {
        let wanted = ComponentType::key(filter);
        match wanted.as_str() {
            // `model` has the key of `machine-learning-model`.
            "ml" | "mlmodel" | "machinelearningmodel" => {
                component.component_type == ComponentType::MachineLearningModel
                    || component.ml_model.is_some()
            }
            "dataset" | "data" => {
                component.component_type == ComponentType::Data || component.dataset.is_some()
            }
            // As has `cryptographic-asset` that of `cryptographic`.
            "crypto" | "cryptographic" => component.component_type == ComponentType::Cryptographic,
            "" => false,
            _ => ComponentType::key(&component.component_type.to_string()).contains(&wanted),
        }
    }

    /// The type filters whose text is no type that an SBOM format has, nor a
    /// part of one. They can only match a component whose own type it is.
    fn unknown_types(&self) -> Vec<UnknownType<'_>> {
        let mut unknown = Vec::new();
        if let Some(name) = &self.component_type {
            let wanted = ComponentType::key(name);
            let known = matches!(wanted.as_str(), "ml" | "mlmodel" | "dataset")
                || ComponentType::known_keys().any(|key| key.contains(&wanted));
            if wanted.is_empty() || !known {
                unknown.push(UnknownType {
                    option: "--component-type",
                    name,
                    matches: Self::matches_component_type,
                    valid: ComponentType::valid_names(),
                });
            }
        }
        if let Some(name) = &self.crypto_type {
            let wanted = name_key(name);
            let known = wanted == "key"
                || CryptoAssetType::NAMES
                    .iter()
                    .any(|known| name_key(known).contains(&wanted));
            if wanted.is_empty() || !known {
                unknown.push(UnknownType {
                    option: "--crypto-type",
                    name,
                    matches: Self::matches_crypto_type,
                    valid: CryptoAssetType::NAMES.join(", "),
                });
            }
        }
        unknown
    }

    fn matches_architecture(&self, component: &Component, filter: &str) -> bool {
        let f = filter.trim().to_ascii_lowercase();
        let Some(ml) = component.ml_model.as_ref() else {
            return false;
        };
        ml.architecture_family
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(&f))
            || ml
                .architecture_name
                .as_deref()
                .is_some_and(|v| v.to_ascii_lowercase().contains(&f))
    }

    fn matches_ml_task(&self, component: &Component, filter: &str) -> bool {
        let f = filter.trim().to_ascii_lowercase();
        component
            .ml_model
            .as_ref()
            .and_then(|ml| ml.task.as_deref())
            .is_some_and(|t| t.to_ascii_lowercase().contains(&f))
    }

    fn matches_dataset_sensitivity(&self, component: &Component, filter: &str) -> bool {
        let f = filter.trim().to_ascii_lowercase();
        let Some(ds) = component.dataset.as_ref() else {
            return false;
        };
        ds.sensitivity_classifications
            .iter()
            .any(|s| s.to_ascii_lowercase().contains(&f))
            || ds
                .confidentiality_level
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains(&f))
    }

    /// Returns true if no filters are set (would match everything).
    pub fn is_empty(&self) -> bool {
        self.pattern.is_none()
            && self.name.is_none()
            && self.purl.is_none()
            && self.version.is_none()
            && self.license.is_none()
            && self.ecosystem.is_none()
            && self.supplier.is_none()
            && self.affected_by.is_none()
            && self.crypto_type.is_none()
            && self.algorithm_family.is_none()
            && self.quantum_safe.is_none()
            && self.component_type.is_none()
            && self.architecture.is_none()
            && self.ml_task.is_none()
            && self.dataset_sensitivity.is_none()
    }

    /// Build a human-readable description of the active filters.
    fn description(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref p) = self.pattern {
            parts.push(format!("\"{p}\""));
        }
        if let Some(ref n) = self.name {
            parts.push(format!("name=\"{n}\""));
        }
        if let Some(ref p) = self.purl {
            parts.push(format!("purl=\"{p}\""));
        }
        if let Some(ref v) = self.version {
            parts.push(format!("version={v}"));
        }
        if let Some(ref l) = self.license {
            parts.push(format!("license=\"{l}\""));
        }
        if let Some(ref e) = self.ecosystem {
            parts.push(format!("ecosystem={e}"));
        }
        if let Some(ref s) = self.supplier {
            parts.push(format!("supplier=\"{s}\""));
        }
        if let Some(ref v) = self.affected_by {
            parts.push(format!("affected-by={v}"));
        }
        if let Some(ref ct) = self.crypto_type {
            parts.push(format!("crypto-type={ct}"));
        }
        if let Some(ref af) = self.algorithm_family {
            parts.push(format!("algorithm-family=\"{af}\""));
        }
        if let Some(qs) = self.quantum_safe {
            parts.push(if qs {
                "quantum-safe".to_string()
            } else {
                "quantum-vulnerable".to_string()
            });
        }
        if let Some(ref ct) = self.component_type {
            parts.push(format!("component-type={ct}"));
        }
        if let Some(ref arch) = self.architecture {
            parts.push(format!("architecture=\"{arch}\""));
        }
        if let Some(ref task) = self.ml_task {
            parts.push(format!("ml-task=\"{task}\""));
        }
        if let Some(ref sens) = self.dataset_sensitivity {
            parts.push(format!("dataset-sensitivity=\"{sens}\""));
        }
        if parts.is_empty() {
            "*".to_string()
        } else {
            parts.join(" AND ")
        }
    }
}

/// How many components a notice names before it only counts them.
const NAMED_IN_A_NOTICE: usize = 10;

/// The notice about the components a version range says nothing about: they
/// pass every other filter, and leaving them out in silence would read as
/// "not affected".
fn uncompared_notice(range: &str, uncompared: &BTreeSet<String>) -> Option<String> {
    let count = uncompared.len();
    if count == 0 {
        return None;
    }
    let mut names: Vec<&str> = uncompared
        .iter()
        .take(NAMED_IN_A_NOTICE)
        .map(String::as_str)
        .collect();
    let rest = format!("and {} more", count - names.len());
    if count > names.len() {
        names.push(&rest);
    }
    Some(format!(
        "Warning: --version \"{range}\" cannot be compared with the version of {count} \
         component(s), which are not in the result: {}",
        names.join(", ")
    ))
}

/// A component as [`uncompared_notice`] names it.
fn uncompared_label(component: &Component) -> String {
    let name = sanitize_line(&component.name);
    match component.version.as_deref().map(str::trim) {
        None | Some("") => format!("{name} (no version)"),
        Some(version) => format!("{name} ({})", sanitize_line(version)),
    }
}

/// A type filter with a text that names no type we know.
struct UnknownType<'a> {
    option: &'static str,
    name: &'a str,
    matches: fn(&QueryFilter, &Component, &str) -> bool,
    valid: String,
}

// ============================================================================
// Query Results
// ============================================================================

/// Source SBOM where a component was found.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SbomSource {
    pub name: String,
    pub path: String,
}

/// A single matched component (possibly found in multiple SBOMs).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct QueryMatch {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub license: String,
    pub purl: String,
    pub supplier: String,
    pub vuln_count: usize,
    pub vuln_ids: Vec<String>,
    pub found_in: Vec<SbomSource>,
    pub eol_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_asset_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_quantum_level: Option<u8>,
    pub component_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ml_architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ml_task: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dataset_sensitivity: Option<Vec<String>>,
}

/// Summary of an SBOM that was searched.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SbomSummary {
    pub name: String,
    pub path: String,
    pub component_count: usize,
    pub matches: usize,
}

/// An SBOM that could not be read, and so was not searched.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct UnreadableSbom {
    pub path: String,
    pub error: String,
}

/// Full query result.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct QueryResult {
    pub filter: String,
    pub sboms_searched: usize,
    pub total_components: usize,
    /// How many components match. `matches` has fewer when `--limit` cut it.
    pub total_matches: usize,
    pub matches: Vec<QueryMatch>,
    pub sbom_summaries: Vec<SbomSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<UnreadableSbom>,
}

impl QueryResult {
    /// The last line of a table: `8 components found across 2 SBOMs, showing
    /// the first 3 (--limit)`. A limited run said "3 components found".
    fn footer(&self) -> String {
        let found = plural(self.total_matches, "component", "components");
        let sboms = plural(self.sboms_searched, "SBOM", "SBOMs");
        let shown = match self.matches.len() {
            all if all == self.total_matches => String::new(),
            0 => ", showing none (--limit)".to_string(),
            some => format!(", showing the first {some} (--limit)"),
        };
        format!("{found} found across {sboms}{shown}\n")
    }

    /// The first line of a table.
    fn heading(&self) -> String {
        format!(
            "Query: {} across {} ({} in total)\n\n",
            self.filter,
            plural(self.sboms_searched, "SBOM", "SBOMs"),
            plural(self.total_components, "component", "components"),
        )
    }
}

/// The error of a run that could not read all of its SBOMs.
///
/// One broken file in a fleet ended the run before it had searched any
/// other. The others are searched now and their result is printed, and the
/// run is still an error: "not found" would be a guess for the missing files.
fn unreadable_error(unreadable: &[UnreadableSbom], sboms: usize) -> anyhow::Error {
    let mut message = if unreadable.len() == sboms {
        format!("none of the {sboms} SBOMs could be read:")
    } else {
        format!(
            "{} of {sboms} SBOMs could not be read, and the result is without {}:",
            unreadable.len(),
            if unreadable.len() == 1 { "it" } else { "them" }
        )
    };
    for sbom in unreadable.iter().take(NAMED_IN_A_NOTICE) {
        message.push_str(&format!(
            "\n  {}: {}",
            sanitize_line(&sbom.path),
            sanitize_line(&sbom.error)
        ));
    }
    if unreadable.len() > NAMED_IN_A_NOTICE {
        message.push_str(&format!(
            "\n  and {} more",
            unreadable.len() - NAMED_IN_A_NOTICE
        ));
    }
    anyhow::anyhow!(message)
}

// ============================================================================
// Core Implementation
// ============================================================================

/// Run the query command, returning the desired exit code.
///
/// The SBOMs are read one after the other, and only one is in memory at a
/// time: a fleet of them needed all of its memory at once.
///
/// # Exit codes
/// - [`exit_codes::SUCCESS`] (0): at least one component matched the filter
/// - [`exit_codes::NO_MATCHES`] (1): no components matched the filter
///
/// # Errors
///
/// Among others, an SBOM that cannot be read. The rest is searched and the
/// result written before the error comes back.
///
/// The caller is responsible for calling `std::process::exit()` with the
/// returned code when it is non-zero.
#[allow(clippy::needless_pass_by_value)]
pub fn run_query(config: QueryConfig, filter: QueryFilter) -> Result<i32> {
    if config.sbom_paths.is_empty() {
        bail!("No SBOM files specified");
    }

    if filter.is_empty() {
        bail!(
            "No query filters specified. Provide a search pattern or use --name, --purl, --version, --license, --ecosystem, --supplier, --affected-by, --crypto-type, --algorithm-family, --quantum-safe, --quantum-vulnerable, --component-type, --architecture, --ml-task, or --dataset-sensitivity"
        );
    }

    // Reject unsupported output formats and an invalid --version range up
    // front, before any SBOM is parsed.
    super::ensure_output_format_supported("query", config.output.format, QUERY_OUTPUT_FORMATS)?;

    let target = OutputTarget::from_option(config.output.file.clone());
    let format = auto_detect_format(config.output.format, &target);

    if config.group_by_sbom && matches!(format, ReportFormat::Json | ReportFormat::Csv) {
        bail!(
            "--group-by-sbom is only supported with table output; \
             JSON output already lists per-SBOM sources in 'found_in' and 'sbom_summaries', \
             and CSV lists them in the 'Found In' column"
        );
    }

    if let Some(ref version_filter) = filter.version
        && let Err(e) = VersionRange::parse(version_filter)
    {
        bail!("invalid semver range '{version_filter}' for --version: {e}");
    }

    // Stdin can only be consumed once, so at most one input may be "-".
    if config
        .sbom_paths
        .iter()
        .filter(|p| crate::pipeline::is_stdin_path(p))
        .count()
        > 1
    {
        bail!("Cannot read more than one SBOM from stdin ('-')");
    }

    let mut ecosystems = filter
        .ecosystem
        .as_deref()
        .map(super::SeenEcosystems::looking_for);
    let mut unknown_types = filter.unknown_types();
    let mut total_components = 0;
    let mut uncompared = BTreeSet::new();
    let mut sbom_summaries: Vec<SbomSummary> = Vec::with_capacity(config.sbom_paths.len());
    let mut unreadable = Vec::new();

    // Deduplicate matches by (name_lower, version, identity), where identity
    // is the PURL (or the ecosystem when no PURL is present). Two components
    // that share a name and version but come from different ecosystems (e.g.
    // npm and pypi 'requests@2.0.0') are distinct and must not be collapsed
    // into one row carrying the first one's purl/license.
    let mut dedup_map: HashMap<(String, String, String), QueryMatch> = HashMap::new();

    // `a/sbom.json` and `b/sbom.json` are "a/sbom" and "b/sbom", as in the
    // multi-SBOM commands. Both were "sbom", in a column that is there to
    // tell them apart, and `--group-by-sbom` listed each one's components
    // under the other too.
    let names = super::multi::unique_sbom_names(&config.sbom_paths);
    for (path, sbom_name) in config.sbom_paths.iter().zip(names) {
        let mut sbom = match crate::pipeline::parse_sbom_with_context(path, false) {
            Ok(parsed) => parsed.into_sbom(),
            // The only SBOM: nothing to go on with.
            Err(err) if config.sbom_paths.len() == 1 => return Err(err),
            Err(err) => {
                unreadable.push(UnreadableSbom {
                    path: path.to_string_lossy().to_string(),
                    error: err.root_cause().to_string(),
                });
                continue;
            }
        };
        let is_first = sbom_summaries.is_empty();
        enrich_for_query(&mut sbom, &config.enrichment, &filter, is_first)?;
        if let Some(ecosystems) = &mut ecosystems {
            ecosystems.add(&sbom);
        }
        unknown_types.retain(|unknown| {
            !sbom
                .components
                .values()
                .any(|c| (unknown.matches)(&filter, c, unknown.name))
        });

        let index = NormalizedSbomIndex::build(&sbom);
        let component_count = sbom.component_count();
        total_components += component_count;

        let mut match_count = 0;

        for (_id, component) in &sbom.components {
            let sort_key = index
                .sort_key(&component.canonical_id)
                .cloned()
                .unwrap_or_default();

            if !filter.matches_besides_version(component, &sort_key) {
                continue;
            }
            match filter.matches_version(component) {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    uncompared.insert(uncompared_label(component));
                    continue;
                }
            }

            match_count += 1;
            let dedup_key = (
                component.name.to_lowercase(),
                component.version.clone().unwrap_or_default(),
                component_identity(component),
            );

            let source = SbomSource {
                name: sbom_name.clone(),
                path: path.to_string_lossy().to_string(),
            };

            dedup_map
                .entry(dedup_key)
                .and_modify(|existing| {
                    // Merge: add source, union vuln IDs. An SBOM that lists
                    // the component twice is one source.
                    if existing.found_in.last().map(|last| &last.name) != Some(&source.name) {
                        existing.found_in.push(source.clone());
                    }
                    for vid in &component.vulnerabilities {
                        let id_upper = vid.id.to_uppercase();
                        if !existing
                            .vuln_ids
                            .iter()
                            .any(|v| v.to_uppercase() == id_upper)
                        {
                            existing.vuln_ids.push(vid.id.clone());
                        }
                    }
                    existing.vuln_count = existing.vuln_ids.len();
                })
                .or_insert_with(|| build_query_match(component, source));
        }

        sbom_summaries.push(SbomSummary {
            name: sbom_name,
            path: path.to_string_lossy().to_string(),
            component_count,
            matches: match_count,
        });
    }

    if sbom_summaries.is_empty() {
        return Err(unreadable_error(&unreadable, config.sbom_paths.len()));
    }

    // "Not found" is the answer for a type that exists, not for a typo.
    if let Some(unknown) = unknown_types.first() {
        bail!(
            "invalid {} value '{}'; valid types: {}",
            unknown.option,
            sanitize_line(unknown.name),
            unknown.valid
        );
    }

    if let (Some(ecosystems), Some(name)) = (&ecosystems, &filter.ecosystem)
        && let Some(notice) = ecosystems.notice("--ecosystem", name)
    {
        eprintln!("{notice}");
    }

    if let Some(ref range) = filter.version
        && let Some(notice) = uncompared_notice(range, &uncompared)
    {
        eprintln!("{notice}");
    }

    let mut matches: Vec<QueryMatch> = dedup_map.into_values().collect();
    matches.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.version.cmp(&b.version))
            // Two packages can share both: without the rest, their order was
            // that of a hash map, and `--limit` kept a different one each run.
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.ecosystem.cmp(&b.ecosystem))
            .then_with(|| a.purl.cmp(&b.purl))
            .then_with(|| a.supplier.cmp(&b.supplier))
            .then_with(|| a.license.cmp(&b.license))
    });

    // The limit is on what is shown, not on what was found: the count, and
    // the exit code, are those of the whole result.
    let total_matches = matches.len();
    if let Some(limit) = config.limit {
        matches.truncate(limit);
    }

    let result = QueryResult {
        filter: filter.description(),
        sboms_searched: sbom_summaries.len(),
        total_components,
        total_matches,
        matches,
        sbom_summaries,
        unreadable,
    };

    let output = match format {
        ReportFormat::Json => to_json_with_tool(&result)?,
        ReportFormat::Csv => format_csv_output(&result),
        _ => {
            if config.group_by_sbom {
                format_table_grouped(&result)
            } else {
                format_table_output(&result)
            }
        }
    };

    write_output(&output, &target, false)?;

    if !result.unreadable.is_empty() {
        return Err(unreadable_error(
            &result.unreadable,
            config.sbom_paths.len(),
        ));
    }
    if result.total_matches == 0 {
        return Ok(exit_codes::NO_MATCHES);
    }

    Ok(exit_codes::SUCCESS)
}

/// Identity discriminator for deduplication beyond (name, version): the PURL
/// when present, otherwise the ecosystem. Components with neither collapse
/// together (matching the old behavior for purl-less, ecosystem-less entries).
fn component_identity(component: &Component) -> String {
    component
        .identifiers
        .purl
        .as_ref()
        .map(|p| p.to_lowercase())
        .or_else(|| {
            component
                .ecosystem
                .as_ref()
                .map(|e| e.to_string().to_lowercase())
        })
        .unwrap_or_default()
}

/// Build a `QueryMatch` from a component and its source.
fn build_query_match(component: &Component, source: SbomSource) -> QueryMatch {
    let vuln_ids: Vec<String> = component
        .vulnerabilities
        .iter()
        .map(|v| v.id.clone())
        .collect();
    let license = component
        .licenses
        .all_licenses()
        .iter()
        .map(|l| l.expression.as_str())
        .collect::<Vec<_>>()
        .join(", ");

    QueryMatch {
        name: component.name.clone(),
        version: component.version.clone().unwrap_or_default(),
        ecosystem: component
            .ecosystem
            .as_ref()
            .map_or_else(String::new, ToString::to_string),
        license,
        purl: component.identifiers.purl.clone().unwrap_or_default(),
        supplier: component
            .supplier
            .as_ref()
            .map_or_else(String::new, |o| o.name.clone()),
        vuln_count: vuln_ids.len(),
        vuln_ids,
        found_in: vec![source],
        eol_status: component
            .eol
            .as_ref()
            .map_or_else(String::new, |e| format!("{:?}", e.status)),
        crypto_asset_type: component
            .crypto_properties
            .as_ref()
            .map(|cp| cp.asset_type.to_string()),
        crypto_quantum_level: component
            .crypto_properties
            .as_ref()
            .and_then(|cp| cp.algorithm_properties.as_ref())
            .and_then(|a| a.nist_quantum_security_level),
        component_type: component.component_type.to_string(),
        ml_architecture: component.ml_model.as_ref().and_then(|ml| {
            match (
                ml.architecture_family.as_deref(),
                ml.architecture_name.as_deref(),
            ) {
                (Some(f), Some(n)) => Some(format!("{f}/{n}")),
                (Some(v), None) | (None, Some(v)) => Some(v.to_string()),
                (None, None) => None,
            }
        }),
        ml_task: component.ml_model.as_ref().and_then(|ml| ml.task.clone()),
        dataset_sensitivity: component.dataset.as_ref().and_then(|ds| {
            (!ds.sensitivity_classifications.is_empty())
                .then(|| ds.sensitivity_classifications.clone())
        }),
    }
}

// ============================================================================
// Enrichment
// ============================================================================

/// Look up what `config` asks for. `is_first` is the first SBOM of the run.
fn enrich_for_query(
    sbom: &mut NormalizedSbom,
    config: &crate::config::EnrichmentConfig,
    filter: &QueryFilter,
    is_first: bool,
) -> Result<()> {
    // Delegate to the central pipeline so OSV / KEV / EOL / staleness / VEX are
    // all sequenced consistently with the other commands. A build without
    // the `enrichment` feature runs no source: it says so once, and the
    // check below then holds for it as for a lookup that failed.
    let stats = crate::pipeline::enrich_sbom_full(sbom, config, false);
    if is_first {
        super::warn_enrichment_unavailable(&stats);
    }
    super::require_vex_documents(config, &[&stats])?;
    // `--affected-by` answers from the vulnerabilities OSV adds. When
    // OSV could not be queried, or a lookup failed, "no component is
    // affected" would be reported for an SBOM nobody looked up: an
    // operational error (exit 3), not a result. The pipeline has already
    // printed the cause.
    if filter.affected_by.is_some() && stats.osv_missing(config) {
        bail!(
            "--affected-by requires vulnerability data: --enrich-vulns was requested but \
             OSV data is missing or incomplete (see the warning above for the cause; if \
             running offline, pre-populate the cache first)"
        );
    }
    Ok(())
}

// ============================================================================
// Output Formatting
// ============================================================================

/// Format results as a table for terminal output.
fn format_table_output(result: &QueryResult) -> String {
    let mut out = result.heading();

    if result.matches.is_empty() {
        out.push_str(&result.footer());
        return out;
    }

    // SBOM text is sanitized before anything is measured: a line break or
    // a leading `:` must not let a component name start an output line.
    let cells: Vec<[Cow<'_, str>; 4]> = result
        .matches
        .iter()
        .map(|m| {
            [
                sanitize_line(&m.name),
                sanitize_line(&m.version),
                sanitize_line(&m.ecosystem),
                sanitize_line(&m.license),
            ]
        })
        .collect();

    // Calculate column widths (in characters, not bytes, so multi-byte
    // UTF-8 names don't inflate the column or break truncation)
    let width = |col: usize, min: usize, max: usize| {
        cells
            .iter()
            .map(|row| row[col].chars().count())
            .max()
            .unwrap_or(min)
            .clamp(min, max)
    };
    let name_w = width(0, 9, 40);
    let ver_w = width(1, 7, 20);
    let eco_w = width(2, 9, 15);
    let lic_w = width(3, 7, 20);

    // Header
    out.push_str(&format!(
        "{:<name_w$}  {:<ver_w$}  {:<eco_w$}  {:<lic_w$}  {:>5}  FOUND IN\n",
        "COMPONENT", "VERSION", "ECOSYSTEM", "LICENSE", "VULNS",
    ));

    // Rows
    for (m, [name, ver, eco, lic]) in result.matches.iter().zip(&cells) {
        let name = truncate(name, name_w);
        let ver = truncate(ver, ver_w);
        let eco = truncate(eco, eco_w);
        let lic = truncate(lic, lic_w);
        let found_in: Vec<Cow<'_, str>> =
            m.found_in.iter().map(|s| sanitize_line(&s.name)).collect();

        out.push_str(&format!(
            "{name:<name_w$}  {ver:<ver_w$}  {eco:<eco_w$}  {lic:<lic_w$}  {:>5}  {}\n",
            m.vuln_count,
            found_in.join(", "),
        ));
    }

    out.push('\n');
    out.push_str(&result.footer());

    out
}

/// Format results grouped by SBOM source.
fn format_table_grouped(result: &QueryResult) -> String {
    let mut out = result.heading();

    if result.matches.is_empty() {
        out.push_str(&result.footer());
        return out;
    }

    // Group matches by SBOM
    for summary in &result.sbom_summaries {
        if summary.matches == 0 {
            continue;
        }

        out.push_str(&format!(
            "── {} ({} / {}) ──\n",
            sanitize_line(&summary.name),
            plural(summary.matches, "match", "matches"),
            plural(summary.component_count, "component", "components"),
        ));

        for m in &result.matches {
            if m.found_in.iter().any(|s| s.name == summary.name) {
                let vuln_str = if m.vuln_count > 0 {
                    format!(" [{} vulns]", m.vuln_count)
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  {} {} ({}){}\n",
                    sanitize_line(&m.name),
                    sanitize_line(&m.version),
                    sanitize_line(&m.ecosystem),
                    vuln_str
                ));
            }
        }
        out.push('\n');
    }

    out.push_str(&result.footer());

    out
}

/// Format results as CSV.
fn format_csv_output(result: &QueryResult) -> String {
    let mut out = String::from(
        "Component,Version,Ecosystem,License,Vulns,Vulnerability IDs,Supplier,EOL Status,Found In\n",
    );

    for m in &result.matches {
        let found_in: Vec<&str> = m.found_in.iter().map(|s| s.name.as_str()).collect();
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&m.name),
            csv_escape(&m.version),
            csv_escape(&m.ecosystem),
            csv_escape(&m.license),
            m.vuln_count,
            csv_escape(&m.vuln_ids.join("; ")),
            csv_escape(&m.supplier),
            csv_escape(&m.eol_status),
            csv_escape(&found_in.join("; ")),
        ));
    }

    out
}

/// Escape a CSV field value: [`sanitize_csv_field`] flattens line breaks,
/// removes control and bidi characters, and guards formula triggers and a
/// leading `:`; the result is quoted if it contains a comma or quote.
fn csv_escape(s: &str) -> String {
    let s = sanitize_csv_field(s);
    if s.contains(',') || s.contains('"') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Truncate a string to the given display width (in characters).
///
/// Operates on `char` boundaries, never byte offsets: slicing at a byte
/// offset panics when it lands inside a multi-byte UTF-8 character.
pub(super) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max > 3 {
        let kept: String = s.chars().take(max - 3).collect();
        format!("{kept}...")
    } else {
        s.chars().take(max).collect()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, ComponentSortKey};

    fn make_component(name: &str, version: &str, purl: Option<&str>) -> Component {
        let mut c = Component::new(name.to_string(), format!("{name}@{version}"));
        c.version = Some(version.to_string());
        if let Some(p) = purl {
            c.identifiers.purl = Some(p.to_string());
        }
        c
    }

    #[test]
    fn test_filter_pattern_match() {
        let filter = QueryFilter {
            pattern: Some("log4j".to_string()),
            ..Default::default()
        };

        let comp = make_component(
            "log4j-core",
            "2.14.1",
            Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
        );
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("openssl", "1.1.1", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    #[test]
    fn test_filter_name_match() {
        let filter = QueryFilter {
            name: Some("openssl".to_string()),
            ..Default::default()
        };

        let comp = make_component("openssl", "3.0.0", None);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("libssl", "1.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    #[test]
    fn test_filter_version_exact() {
        let filter = QueryFilter {
            version: Some("2.14.1".to_string()),
            ..Default::default()
        };

        let comp = make_component("log4j-core", "2.14.1", None);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("log4j-core", "2.17.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    #[test]
    fn test_filter_version_semver_range() {
        let filter = QueryFilter {
            version: Some("<2.17.0".to_string()),
            ..Default::default()
        };

        let comp = make_component("log4j-core", "2.14.1", None);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("log4j-core", "2.17.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));

        let comp3 = make_component("log4j-core", "2.18.0", None);
        let key3 = ComponentSortKey::from_component(&comp3);
        assert!(!filter.matches(&comp3, &key3));
    }

    #[test]
    fn test_filter_license_match() {
        let filter = QueryFilter {
            license: Some("Apache".to_string()),
            ..Default::default()
        };

        let mut comp = make_component("log4j-core", "2.14.1", None);
        comp.licenses
            .add_declared(crate::model::LicenseExpression::new(
                "Apache-2.0".to_string(),
            ));
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("some-lib", "1.0.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    #[test]
    fn test_filter_ecosystem_match() {
        let filter = QueryFilter {
            ecosystem: Some("npm".to_string()),
            ..Default::default()
        };

        let mut comp = make_component("lodash", "4.17.21", None);
        comp.ecosystem = Some(crate::model::Ecosystem::Npm);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let mut comp2 = make_component("serde", "1.0", None);
        comp2.ecosystem = Some(crate::model::Ecosystem::Cargo);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    #[test]
    fn test_filter_affected_by() {
        let filter = QueryFilter {
            affected_by: Some("CVE-2021-44228".to_string()),
            ..Default::default()
        };

        let mut comp = make_component("log4j-core", "2.14.1", None);
        comp.vulnerabilities
            .push(crate::model::VulnerabilityRef::new(
                "CVE-2021-44228".to_string(),
                crate::model::VulnerabilitySource::Osv,
            ));
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        let comp2 = make_component("log4j-core", "2.17.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));
    }

    /// OSV files Log4Shell under its GHSA id with the CVE as an alias. A
    /// search for the CVE must find the component; it compared ids only.
    #[test]
    fn affected_by_matches_a_vulnerability_through_its_alias() {
        let filter = QueryFilter {
            affected_by: Some("cve-2021-44228".to_string()),
            ..Default::default()
        };

        let mut comp = make_component("log4j-core", "2.14.1", None);
        let mut advisory = crate::model::VulnerabilityRef::new(
            "GHSA-jfh8-c2jp-5v3q".to_string(),
            crate::model::VulnerabilitySource::Osv,
        );
        advisory.add_alias("CVE-2021-44228");
        comp.vulnerabilities.push(advisory);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));
    }

    #[test]
    fn test_filter_combined() {
        let filter = QueryFilter {
            name: Some("log4j".to_string()),
            version: Some("<2.17.0".to_string()),
            ..Default::default()
        };

        let comp = make_component("log4j-core", "2.14.1", None);
        let key = ComponentSortKey::from_component(&comp);
        assert!(filter.matches(&comp, &key));

        // Name matches but version doesn't
        let comp2 = make_component("log4j-core", "2.17.0", None);
        let key2 = ComponentSortKey::from_component(&comp2);
        assert!(!filter.matches(&comp2, &key2));

        // Version matches but name doesn't
        let comp3 = make_component("openssl", "2.14.1", None);
        let key3 = ComponentSortKey::from_component(&comp3);
        assert!(!filter.matches(&comp3, &key3));
    }

    #[test]
    fn test_dedup_merges_sources() {
        let source1 = SbomSource {
            name: "sbom1".to_string(),
            path: "sbom1.json".to_string(),
        };
        let source2 = SbomSource {
            name: "sbom2".to_string(),
            path: "sbom2.json".to_string(),
        };

        let comp = make_component("lodash", "4.17.21", None);

        let mut dedup_map: HashMap<(String, String, String), QueryMatch> = HashMap::new();
        let key = (
            "lodash".to_string(),
            "4.17.21".to_string(),
            component_identity(&comp),
        );

        dedup_map.insert(key.clone(), build_query_match(&comp, source1));
        dedup_map.entry(key).and_modify(|existing| {
            existing.found_in.push(source2);
        });

        let match_entry = dedup_map.values().next().expect("should have one entry");
        assert_eq!(match_entry.found_in.len(), 2);
        assert_eq!(match_entry.found_in[0].name, "sbom1");
        assert_eq!(match_entry.found_in[1].name, "sbom2");
    }

    #[test]
    fn test_filter_is_empty() {
        let filter = QueryFilter::default();
        assert!(filter.is_empty());

        let filter = QueryFilter {
            pattern: Some("test".to_string()),
            ..Default::default()
        };
        assert!(!filter.is_empty());
    }

    #[test]
    fn test_filter_description() {
        let filter = QueryFilter {
            pattern: Some("log4j".to_string()),
            version: Some("<2.17.0".to_string()),
            ..Default::default()
        };
        let desc = filter.description();
        assert!(desc.contains("\"log4j\""));
        assert!(desc.contains("version=<2.17.0"));
        assert!(desc.contains("AND"));
    }

    #[test]
    fn test_csv_escape() {
        assert_eq!(csv_escape("hello"), "hello");
        assert_eq!(csv_escape("hello,world"), "\"hello,world\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        // SBOM text cannot start a CSV line printed to a CI log
        assert_eq!(csv_escape("x\n::error::forged"), "x ::error::forged");
        assert_eq!(csv_escape("::warning::forged"), "'::warning::forged");
        assert_eq!(csv_escape("=HYPERLINK(1)"), "'=HYPERLINK(1)");
    }

    #[test]
    fn test_truncate() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("long string here", 10), "long st...");
        assert_eq!(truncate("ab", 2), "ab");
    }

    #[test]
    fn test_truncate_multibyte_no_panic() {
        // Regression: a byte-offset slice panicked when the cut landed inside
        // a multi-byte UTF-8 char ('a'*36 + 'é' + 'x'*10 truncated to 40).
        let name = format!("{}é{}", "a".repeat(36), "x".repeat(10));
        let out = truncate(&name, 40);
        assert!(out.ends_with("..."));
        assert_eq!(out.chars().count(), 40);

        // Cut exactly at the multi-byte char
        let s = format!("{}é", "a".repeat(36));
        assert_eq!(truncate(&s, 37), s);
        assert_eq!(truncate("ééééé", 2), "éé");
    }

    #[test]
    fn a_version_range_compares_versions_that_are_not_semver() {
        let filter = QueryFilter {
            version: Some("<2.0.0".to_string()),
            ..Default::default()
        };
        let verdict = |version: &str| {
            let component = make_component("foo", version, None);
            let key = ComponentSortKey::from_component(&component);
            let verdict = filter.matches_version(&component);
            assert_eq!(
                filter.matches(&component, &key),
                verdict == Some(true),
                "{version}"
            );
            verdict
        };

        assert_eq!(verdict("1.5"), Some(true));
        assert_eq!(verdict("1.5.0"), Some(true));
        assert_eq!(verdict("2.0.0-rc1"), Some(true));
        assert_eq!(verdict("2.0"), Some(false));
        // Nothing to compare: not a match, and not a silent one either.
        assert_eq!(verdict("latest"), None);
        // A version string literally equal to the range expression must NOT
        // exact-match (the old fallback compared version vs. range text).
        assert_eq!(verdict("<2.0.0"), None);

        let mut unversioned = make_component("foo", "", None);
        unversioned.version = None;
        assert_eq!(filter.matches_version(&unversioned), None);
        let exact = QueryFilter {
            version: Some("1.5".to_string()),
            ..Default::default()
        };
        assert_eq!(exact.matches_version(&unversioned), Some(false));
    }

    #[test]
    fn the_notice_names_ten_components_and_counts_the_rest() {
        assert_eq!(uncompared_notice("<2", &BTreeSet::new()), None);

        let hostile = make_component("a\n::error::FORGED", "latest", None);
        let one = BTreeSet::from([uncompared_label(&hostile)]);
        let notice = uncompared_notice("<2", &one).unwrap();
        assert!(
            notice.ends_with("not in the result: a\\n::error::FORGED (latest)"),
            "{notice}"
        );

        let many: BTreeSet<String> = (10..25).map(|i| format!("c{i} (latest)")).collect();
        let notice = uncompared_notice("<2", &many).unwrap();
        assert!(notice.contains("of 15 component(s)"), "{notice}");
        assert!(notice.contains("c19 (latest), and 5 more"), "{notice}");
        assert!(!notice.contains("c20"), "{notice}");
    }

    /// `golang` is the purl type and `go` the name everyone uses; `query`
    /// took only the first, and `view` found Cargo packages for the second.
    #[test]
    fn an_ecosystem_goes_by_its_purl_type_and_its_common_name() {
        let mut component = make_component("cobra", "1.8.0", None);
        component.ecosystem = Some(Ecosystem::Golang);
        let key = ComponentSortKey::from_component(&component);
        for (name, expected) in [
            ("go", true),
            ("Go", true),
            ("golang", true),
            ("cargo", false),
            ("g", false),
        ] {
            let filter = QueryFilter {
                ecosystem: Some(name.to_string()),
                ..Default::default()
            };
            assert_eq!(filter.matches(&component, &key), expected, "{name}");
        }
    }

    #[test]
    fn test_component_identity_purl_over_ecosystem() {
        let npm = make_component("requests", "2.0.0", Some("pkg:npm/requests@2.0.0"));
        let pypi = make_component("requests", "2.0.0", Some("pkg:pypi/requests@2.0.0"));
        assert_ne!(component_identity(&npm), component_identity(&pypi));

        // No purl: fall back to ecosystem
        let mut a = make_component("requests", "2.0.0", None);
        a.ecosystem = Some(crate::model::Ecosystem::Npm);
        let mut b = make_component("requests", "2.0.0", None);
        b.ecosystem = Some(crate::model::Ecosystem::PyPi);
        assert_ne!(component_identity(&a), component_identity(&b));

        // Neither: identical (collapse, matching old behavior)
        let c = make_component("requests", "2.0.0", None);
        let d = make_component("requests", "2.0.0", None);
        assert_eq!(component_identity(&c), component_identity(&d));
    }

    #[test]
    fn test_format_table_empty_results() {
        let result = QueryResult {
            filter: "\"nonexistent\"".to_string(),
            sboms_searched: 1,
            total_components: 100,
            ..Default::default()
        };
        let output = format_table_output(&result);
        assert!(output.contains("0 components found"));
    }

    #[test]
    fn test_format_csv_output() {
        let result = QueryResult {
            filter: "test".to_string(),
            sboms_searched: 1,
            total_components: 10,
            total_matches: 1,
            unreadable: vec![],
            matches: vec![QueryMatch {
                name: "lodash".to_string(),
                version: "4.17.21".to_string(),
                ecosystem: "npm".to_string(),
                license: "MIT".to_string(),
                purl: "pkg:npm/lodash@4.17.21".to_string(),
                supplier: String::new(),
                vuln_count: 0,
                vuln_ids: vec![],
                found_in: vec![SbomSource {
                    name: "sbom1".to_string(),
                    path: "sbom1.json".to_string(),
                }],
                eol_status: String::new(),
                crypto_asset_type: None,
                crypto_quantum_level: None,
                component_type: "library".to_string(),
                ml_architecture: None,
                ml_task: None,
                dataset_sensitivity: None,
            }],
            sbom_summaries: vec![],
        };
        let csv = format_csv_output(&result);
        assert!(csv.starts_with("Component,Version"));
        assert!(csv.contains("lodash,4.17.21,npm,MIT"));
    }

    fn make_crypto_component(
        name: &str,
        asset_type: crate::model::CryptoAssetType,
        ql: Option<u8>,
    ) -> Component {
        let mut c = Component::new(name.to_string(), format!("{name}@1.0"));
        c.component_type = ComponentType::Cryptographic;
        let mut props = crate::model::CryptoProperties::new(asset_type);
        if let Some(level) = ql {
            props = props.with_algorithm_properties(
                crate::model::AlgorithmProperties::new(crate::model::CryptoPrimitive::Ae)
                    .with_nist_quantum_security_level(level),
            );
        }
        c.crypto_properties = Some(Box::new(props));
        c
    }

    #[test]
    fn test_filter_crypto_type_algorithm() {
        let comp = make_crypto_component("AES-256", CryptoAssetType::Algorithm, Some(1));
        let key = ComponentSortKey::from_component(&comp);
        let filter = QueryFilter {
            crypto_type: Some("algorithm".to_string()),
            ..Default::default()
        };
        assert!(filter.matches(&comp, &key));

        let filter2 = QueryFilter {
            crypto_type: Some("certificate".to_string()),
            ..Default::default()
        };
        assert!(!filter2.matches(&comp, &key));
    }

    #[test]
    fn test_filter_quantum_safe() {
        let safe = make_crypto_component("ML-KEM-1024", CryptoAssetType::Algorithm, Some(5));
        let key_safe = ComponentSortKey::from_component(&safe);
        let vuln = make_crypto_component("RSA-2048", CryptoAssetType::Algorithm, Some(0));
        let key_vuln = ComponentSortKey::from_component(&vuln);

        let filter = QueryFilter {
            quantum_safe: Some(true),
            ..Default::default()
        };
        assert!(filter.matches(&safe, &key_safe));
        assert!(!filter.matches(&vuln, &key_vuln));
    }

    #[test]
    fn test_filter_quantum_vulnerable() {
        let vuln = make_crypto_component("RSA-2048", CryptoAssetType::Algorithm, Some(0));
        let key = ComponentSortKey::from_component(&vuln);

        let filter = QueryFilter {
            quantum_safe: Some(false),
            ..Default::default()
        };
        assert!(filter.matches(&vuln, &key));
    }

    /// The filter follows the algorithm, not the level it declares: AES-256
    /// that declares level 0 is quantum-safe, and RSA-2048 that declares
    /// level 3 is not. An algorithm that cannot be identified is not shown
    /// to be safe, whatever it declares.
    #[test]
    fn the_quantum_filter_follows_the_algorithm_not_its_declared_level() {
        let safe_filter = QueryFilter {
            quantum_safe: Some(true),
            ..Default::default()
        };
        let vulnerable_filter = QueryFilter {
            quantum_safe: Some(false),
            ..Default::default()
        };
        for (name, level, safe) in [
            ("AES-256-GCM", 0, true),
            ("ML-KEM-1024", 0, true),
            ("RSA-2048", 3, false),
            ("acme-cipher", 5, false),
            ("MD5", 1, false),
        ] {
            let comp = make_crypto_component(name, CryptoAssetType::Algorithm, Some(level));
            let key = ComponentSortKey::from_component(&comp);
            assert_eq!(
                safe_filter.matches(&comp, &key),
                safe,
                "{name} at level {level}: --quantum-safe"
            );
            assert_eq!(
                vulnerable_filter.matches(&comp, &key),
                !safe,
                "{name} at level {level}: --quantum-vulnerable"
            );
        }
    }

    #[test]
    fn test_filter_algorithm_family() {
        let mut comp = make_crypto_component("AES-256-GCM", CryptoAssetType::Algorithm, Some(1));
        if let Some(ref mut cp) = comp.crypto_properties
            && let Some(ref mut algo) = cp.algorithm_properties
        {
            algo.algorithm_family = Some("AES".to_string());
        }
        let key = ComponentSortKey::from_component(&comp);

        let filter = QueryFilter {
            algorithm_family: Some("AES".to_string()),
            ..Default::default()
        };
        assert!(filter.matches(&comp, &key));

        let filter2 = QueryFilter {
            algorithm_family: Some("RSA".to_string()),
            ..Default::default()
        };
        assert!(!filter2.matches(&comp, &key));
    }

    #[test]
    fn test_filter_aibom_component_type_architecture_task_and_sensitivity() {
        use crate::model::{DatasetInfo, MlModelInfo};

        let mut model = Component::new("llama-3".to_string(), "llama-3@1.0".to_string());
        model.component_type = ComponentType::MachineLearningModel;
        model.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            architecture_name: Some("LlamaForCausalLM".to_string()),
            task: Some("text-generation".to_string()),
            ..Default::default()
        }));
        let model_key = ComponentSortKey::from_component(&model);

        let mut dataset = Component::new("reviews".to_string(), "reviews@1.0".to_string());
        dataset.component_type = ComponentType::Data;
        dataset.dataset = Some(DatasetInfo {
            sensitivity_classifications: vec!["pii".to_string()],
            confidentiality_level: Some("restricted".to_string()),
            ..Default::default()
        });
        let ds_key = ComponentSortKey::from_component(&dataset);

        // --component-type ml-model matches model, not dataset
        let f_type = QueryFilter {
            component_type: Some("ml-model".to_string()),
            ..Default::default()
        };
        assert!(f_type.matches(&model, &model_key));
        assert!(!f_type.matches(&dataset, &ds_key));

        // --architecture matches family or name
        let f_arch = QueryFilter {
            architecture: Some("llama".to_string()),
            ..Default::default()
        };
        assert!(f_arch.matches(&model, &model_key));
        assert!(!f_arch.matches(&dataset, &ds_key));

        // --ml-task matches declared task
        let f_task = QueryFilter {
            ml_task: Some("text-generation".to_string()),
            ..Default::default()
        };
        assert!(f_task.matches(&model, &model_key));
        assert!(!f_task.matches(&dataset, &ds_key));

        // --dataset-sensitivity matches sensitivity tags or confidentiality level
        let f_sens = QueryFilter {
            dataset_sensitivity: Some("pii".to_string()),
            ..Default::default()
        };
        assert!(f_sens.matches(&dataset, &ds_key));
        assert!(!f_sens.matches(&model, &model_key));

        let f_conf = QueryFilter {
            dataset_sensitivity: Some("restricted".to_string()),
            ..Default::default()
        };
        assert!(f_conf.matches(&dataset, &ds_key));
    }
}
