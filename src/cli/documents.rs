//! Reading and writing the SBOM documents that a command changes.
//!
//! `enrich`, `tailor` and `merge` edit the JSON of an SBOM in place, so that
//! what the model does not hold survives, and `convert` writes a new
//! document. Each of the four read and wrote its files by itself, and an error
//! from three of them did not name the file: a failed write said "No such file
//! or directory", and an SBOM in XML, which every other command reads,
//! "expected value at line 1 column 1".

use crate::model::NormalizedSbom;
use crate::pipeline::{OutputTarget, is_stdin_path, parse_sbom_with_context};
use crate::pipeline::{write_file, write_output};
use crate::reports::escape::sanitize_path;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

/// The JSON of the SBOM at `path` (`-` for standard input) and what it says,
/// for `command`, which edits it.
///
/// # Errors
///
/// A file that cannot be read or is no SBOM, as in every other command, and
/// an SBOM that is not JSON, with the conversion that makes it so.
pub(crate) fn read_json_sbom(path: &Path, command: &str) -> Result<(String, NormalizedSbom)> {
    let (sbom, content) = parse_sbom_with_context(path, true)?.into_parts();
    // A byte-order mark, which PowerShell writes, is no part of the JSON.
    if content
        .trim_start_matches('\u{FEFF}')
        .trim_start()
        .starts_with('{')
    {
        return Ok((content, sbom));
    }
    let name = if is_stdin_path(path) {
        "the SBOM on standard input".to_string()
    } else {
        path.display().to_string()
    };
    let detected = crate::parsers::detect_format(&content);
    let (format, target) = match &detected {
        Some(format) => (
            format!(
                "{} {}",
                format.format_name,
                format.variant.as_deref().unwrap_or_default()
            ),
            if format.format_name.starts_with("SPDX") {
                "spdx"
            } else {
                "cyclonedx"
            },
        ),
        None => ("another format".to_string(), "cyclonedx"),
    };
    bail!(
        "{name} is {}, and `sbom-tools {command}` edits an SBOM in JSON. Convert it first: \
         `sbom-tools convert FILE --to {target} -O NEW.json`",
        format.trim_end()
    )
}

/// Write the SBOM a command made to `output_file`, or to standard output.
/// `what` is the document in the confirmation, such as "Merged SBOM".
pub(crate) fn write_sbom(
    content: &str,
    output_file: Option<&PathBuf>,
    what: &str,
    quiet: bool,
) -> Result<()> {
    let Some(path) = output_file else {
        return write_output(content, &OutputTarget::Stdout, quiet);
    };
    write_file(path, content)?;
    if !quiet {
        eprintln!("{what} written to {}", sanitize_path(path));
    }
    Ok(())
}
