//! CLI handler for the `enrich` command.
//!
//! Enriches an SBOM with vulnerability and EOL data, writing the result
//! back in the original format.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::documents::{read_json_sbom, write_sbom};
use crate::pipeline::exit_codes;

/// Run the enrich command.
///
/// Parses, enriches, and serializes the SBOM back to its original format.
///
/// # Errors
///
/// A source it was asked for that did not answer, or an OSV lookup that failed:
/// nothing is written, since the next step would take a file without the data
/// for an enriched one.
#[cfg(feature = "enrichment")]
pub fn run_enrich(
    file: &Path,
    output_file: Option<&PathBuf>,
    enrichment: crate::config::EnrichmentConfig,
    quiet: bool,
) -> Result<i32> {
    use crate::serialization::enrich_sbom_json;

    let (raw_json, mut sbom) = read_json_sbom(file, "enrich")?;

    // Route through the unified orchestrator so every advertised source
    // (OSV / KEV / EPSS / EOL / staleness / HuggingFace / VEX) and the config
    // file's `enrichment:` block are honored. Hand-rolling individual sources
    // here silently dropped --kev/--epss/--enrich-staleness/--huggingface.
    let stats = crate::pipeline::enrich_sbom_full(&mut sbom, &enrichment, quiet);
    super::require_enrichment(&enrichment, &stats, "no SBOM was written")?;

    let enriched_json = enrich_sbom_json(&raw_json, &sbom)?;

    write_sbom(&enriched_json, output_file, "Enriched SBOM", quiet)?;
    Ok(exit_codes::SUCCESS)
}
