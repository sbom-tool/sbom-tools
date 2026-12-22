//! CLI handler for the `merge` command.
//!
//! Merges two SBOMs into one, deduplicating components.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::documents::{read_json_sbom, write_sbom};
use crate::pipeline::exit_codes;
use crate::serialization::{MergeConfig, merge_sbom_json};

/// Run the merge command.
pub fn run_merge(
    primary: &Path,
    secondary: &Path,
    output_file: Option<&PathBuf>,
    config: MergeConfig,
    quiet: bool,
) -> Result<i32> {
    // Either input may be piped via stdin (only one of the two can actually
    // be '-'). Each is read as an SBOM first: a JSON file that is none was
    // taken for one of the other format, and the error named neither file.
    let (primary_json, _) = read_json_sbom(primary, "merge")?;
    let (secondary_json, _) = read_json_sbom(secondary, "merge")?;
    let merged = merge_sbom_json(&primary_json, &secondary_json, &config).with_context(|| {
        format!(
            "cannot merge {} into {}",
            secondary.display(),
            primary.display()
        )
    })?;

    write_sbom(&merged, output_file, "Merged SBOM", quiet)?;

    Ok(exit_codes::SUCCESS)
}
