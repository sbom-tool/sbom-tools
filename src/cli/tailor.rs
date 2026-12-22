//! CLI handler for the `tailor` command.
//!
//! Filters an SBOM by removing components that don't match criteria.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use super::documents::{read_json_sbom, write_sbom};
use crate::model::{ComponentType, NormalizedSbom};
use crate::pipeline::exit_codes;
use crate::reports::escape::sanitize_line;
use crate::serialization::{TailorConfig, tailor_sbom_json};

/// Run the tailor command.
pub fn run_tailor(
    file: &Path,
    output_file: Option<&PathBuf>,
    mut config: TailorConfig,
    quiet: bool,
) -> Result<i32> {
    if !config.include_types.is_empty() {
        // A comma at the end is not a type. A list of nothing but commas, or
        // of an unset variable, names none and would keep no component.
        config.include_types.retain(|name| !name.trim().is_empty());
        if config.include_types.is_empty() {
            bail!(
                "--include-types names no component type; valid types: {}",
                ComponentType::valid_names()
            );
        }
    }

    let (raw_json, sbom) = read_json_sbom(file, "tailor")?;
    if let Some(name) = unknown_type(&config.include_types, &sbom) {
        bail!(
            "invalid --include-types value '{}'; valid types: {}",
            sanitize_line(name),
            ComponentType::valid_names()
        );
    }
    for ecosystem in &config.exclude_ecosystems {
        super::warn_unmatched_ecosystem("--exclude-ecosystems", ecosystem, [&sbom]);
    }
    if !sbom.components.is_empty() && !sbom.components.values().any(|c| config.keeps(c)) {
        eprintln!(
            "Warning: no component passes the filters (the SBOM has {})",
            sbom.components.len()
        );
    }
    let tailored = tailor_sbom_json(&raw_json, &sbom, &config)?;

    write_sbom(&tailored, output_file, "Tailored SBOM", quiet)?;
    Ok(exit_codes::SUCCESS)
}

/// The first of `names` that is a component type of no SBOM format, nor of
/// this SBOM. It would keep no component, and say nothing.
fn unknown_type<'a>(names: &'a [String], sbom: &NormalizedSbom) -> Option<&'a str> {
    names.iter().map(String::as_str).find(|name| {
        let key = ComponentType::key(name);
        !ComponentType::known_keys().any(|known| known == key)
            && !sbom
                .components
                .values()
                .any(|c| ComponentType::key(&c.component_type.to_string()) == key)
    })
}
