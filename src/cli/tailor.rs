//! CLI handler for the `tailor` command.
//!
//! Filters an SBOM by removing components that don't match criteria.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::documents::{read_json_sbom, write_sbom};
use crate::pipeline::exit_codes;
use crate::serialization::{TailorConfig, tailor_sbom_json};

/// Run the tailor command.
pub fn run_tailor(
    file: &Path,
    output_file: Option<&PathBuf>,
    config: TailorConfig,
    quiet: bool,
) -> Result<i32> {
    let (raw_json, sbom) = read_json_sbom(file, "tailor")?;
    for ecosystem in &config.exclude_ecosystems {
        super::warn_unmatched_ecosystem("--exclude-ecosystems", ecosystem, [&sbom]);
    }
    let tailored = tailor_sbom_json(&raw_json, &sbom, &config)?;

    write_sbom(&tailored, output_file, "Tailored SBOM", quiet)?;
    Ok(exit_codes::SUCCESS)
}
