//! Telling the pattern of `query [PATTERN] SBOM_FILES...` from the files.
//!
//! The first argument is a file when a file of that name exists. When none
//! does, its form decides, and there were two ways to be wrong. A package
//! name that looks like a path or a file (`@angular/core`, `pkg:npm/lodash`,
//! `github.com/spf13/cobra`, `Newtonsoft.Json`) was taken for a file, and the
//! run ended with "No query filters specified". A file name with a typo
//! (`app.jsn`) was taken for a pattern, and the run searched the other files
//! for that text and answered "0 components found".

use anyhow::{Result, bail};
use std::path::{MAIN_SEPARATOR, Path, PathBuf};

/// Split the positional arguments into the pattern, if the first one is one,
/// and the files.
///
/// # Errors
///
/// A first argument that is nearly the name of an SBOM in this folder: it
/// could be either, so the run does not guess.
pub(super) fn split(args: &[String]) -> Result<(Option<String>, Vec<PathBuf>)> {
    let Some((first, rest)) = args.split_first() else {
        return Ok((None, Vec::new()));
    };
    if first == sbom_tools::pipeline::STDIN_PATH
        || Path::new(first).is_file()
        || is_meant_as_file(first)
    {
        return Ok((None, args.iter().map(PathBuf::from).collect()));
    }
    if let Some(file) = similar_file(first) {
        bail!(
            "there is no file {first}. Did you mean {file}? To search for a component with \
             this name, use --name {first}"
        );
    }
    Ok((
        Some(first.clone()),
        rest.iter().map(PathBuf::from).collect(),
    ))
}

/// Why a run has nothing to search for, when its first argument reads as a
/// file and there is none.
pub(super) fn missing_first_file(args: &[String]) -> Option<String> {
    let first = args.first()?;
    if first == sbom_tools::pipeline::STDIN_PATH || Path::new(first).exists() {
        return None;
    }
    let meant = similar_file(first)
        .map(|file| format!(" (did you mean {file}?)"))
        .unwrap_or_default();
    Some(format!(
        "there is no file {first}{meant}, and no other search pattern is given. To search for \
         a component with this name, use --name {first}"
    ))
}

/// What to add when nothing matched a pattern that could be a file name: it
/// may have been meant as one.
pub(super) fn searched_as_text(pattern: &str) -> Option<String> {
    let extension = pattern.rsplit('.').next().unwrap_or_default();
    let reads_as_file = has_separator(pattern)
        || (pattern.contains('.')
            && (2..=5).contains(&extension.len())
            && extension.chars().all(|c| c.is_ascii_alphabetic()));
    (reads_as_file && !is_package_name(pattern))
        .then(|| format!("Warning: there is no file {pattern}, so it was the text to search for"))
}

/// Whether a name that is no file here can only be meant as one.
fn is_meant_as_file(name: &str) -> bool {
    if is_package_name(name) {
        return false;
    }
    if has_separator(name) {
        // `github.com/spf13/cobra` and `library/nginx` are names. A path
        // starts in a folder that exists, or ends like an SBOM.
        return has_sbom_extension(name) || starts_in_a_folder(name);
    }
    has_sbom_extension(name) && !has_capitalized_extension(name)
}

/// A purl, or the name of an npm package in a scope.
fn is_package_name(name: &str) -> bool {
    let is_purl = name
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("pkg:"));
    is_purl || (name.starts_with('@') && name.contains('/'))
}

fn has_separator(name: &str) -> bool {
    name.contains(['/', MAIN_SEPARATOR])
}

fn starts_in_a_folder(name: &str) -> bool {
    Path::new(name)
        .components()
        .next()
        .is_some_and(|first| Path::new(first.as_os_str()).is_dir())
}

/// Check if a string has a known SBOM file extension.
fn has_sbom_extension(s: &str) -> bool {
    let lower = s.to_lowercase();
    [".json", ".xml", ".spdx", ".cdx", ".yaml", ".yml", ".rdf"]
        .iter()
        .any(|extension| lower.ends_with(extension))
}

/// `Newtonsoft.Json` and `System.Xml` are packages. No tool writes the
/// extension of a file this way.
fn has_capitalized_extension(name: &str) -> bool {
    let extension = name.rsplit('.').next().unwrap_or_default();
    let mut letters = extension.chars();
    letters.next().is_some_and(char::is_uppercase) && letters.all(char::is_lowercase)
}

/// The SBOM in this folder whose name is nearly `name`, if there is one.
fn similar_file(name: &str) -> Option<String> {
    if has_separator(name) {
        return None;
    }
    let files = std::fs::read_dir(".").ok()?.flatten();
    files
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|file| Some((typing_mistakes(name, &file)?, file)))
        .min()
        .map(|(_, file)| file)
}

/// How many typing mistakes make `file`, an SBOM, into `typed`, if that is
/// likely: at most one in the extension and one in the rest. A mistake is a
/// letter too many, one too few, a wrong one, or two that changed places.
///
/// Two in the extension would make the package `chart.js` a misspelled
/// `chart.json`, and one letter for another makes every short name like
/// every other.
fn typing_mistakes(typed: &str, file: &str) -> Option<usize> {
    if !has_sbom_extension(file) {
        return None;
    }
    let (typed, file) = (typed.to_lowercase(), file.to_lowercase());
    let (typed_stem, typed_extension) = typed.rsplit_once('.')?;
    let (stem, extension) = file.rsplit_once('.')?;
    let in_stem = strsim::osa_distance(typed_stem, stem);
    let in_extension = strsim::osa_distance(typed_extension, extension);
    let likely = in_extension <= 1 && (in_stem == 0 || (in_stem == 1 && stem.len() >= 3));
    likely.then_some(in_stem + in_extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names of packages that look like a path or a file. None of them is a
    /// file in the folder the tests run in.
    #[test]
    fn a_package_name_is_a_pattern() {
        for name in [
            "log4j",
            "log4j-core-2.14.1",
            "org.apache.logging.log4j",
            "@angular/core",
            "pkg:npm/lodash",
            "PKG:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "github.com/spf13/cobra",
            "library/nginx",
            "Newtonsoft.Json",
            "System.Text.Json",
            "System.Xml",
            "chart.js",
        ] {
            assert!(!is_meant_as_file(name), "{name}");
        }
    }

    #[test]
    fn a_path_and_an_sbom_extension_are_a_file() {
        for name in [
            "missing.json",
            "missing.cdx.json",
            "MISSING.JSON",
            "bom.xml",
            "app.spdx",
            "no-such-folder/missing.json",
            // `src` is a folder where the tests run.
            "src/missing",
            "./missing",
            "../missing",
        ] {
            assert!(is_meant_as_file(name), "{name}");
        }
    }

    #[test]
    fn a_name_with_a_typing_mistake_is_nearly_the_file() {
        for (typed, mistakes) in [
            ("app.jsn", 1),
            ("app.jsno", 1),
            ("ap.jsn", 2),
            ("app.cdx.jso", 1),
            ("App.Jsn", 1),
        ] {
            let file = if typed.contains("cdx") {
                "app.cdx.json"
            } else {
                "app.json"
            };
            assert_eq!(typing_mistakes(typed, file), Some(mistakes), "{typed}");
        }
        for (typed, file) in [
            ("chart.js", "chart.json"),
            ("log4j", "log4j.json"),
            ("2.17.1", "2.17.json"),
            ("a.jsn", "b.json"),
            ("app.jsn", "web.json"),
            ("app.txt", "app.text"),
        ] {
            assert_eq!(typing_mistakes(typed, file), None, "{typed} and {file}");
        }
    }

    #[test]
    fn only_a_pattern_that_reads_as_a_file_gets_the_hint() {
        for name in ["app.jsn", "sboms/app", "chart.js"] {
            assert!(searched_as_text(name).is_some(), "{name}");
        }
        for name in [
            "log4j",
            "2.17.1",
            "log4j-core-2.14.1",
            "@angular/core",
            "pkg:npm/lodash",
            "org.apache.logging",
        ] {
            assert_eq!(searched_as_text(name), None, "{name}");
        }
    }
}
