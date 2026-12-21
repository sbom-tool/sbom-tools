//! Per-ecosystem name normalisation: the built-in rules and the rules file.
//!
//! Two names are one package when their ecosystem's normalisation makes them
//! equal: `python_dateutil` and `python-dateutil` on `PyPI`, `k8s.io/klog`
//! and `k8s.io/klog/v2` in Go. This module holds those rules. They are built
//! in, and a rules file (`--ecosystem-rules`) changes them.
//!
//! A rules file sets normalisation and nothing else. Each setting it names
//! replaces the built-in value of that setting; everything it leaves out
//! keeps the built-in value:
//!
//! ```yaml
//! version: "1.0"
//! ecosystems:
//!   golang:
//!     normalization:
//!       strip_version_suffix: false
//! ```
//!
//! To declare that two differently named packages are the same one, use a
//! matching rules file (`--matching-rules`) instead.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// The format version this module reads.
const VERSION: &str = "1.0";

/// Name normalisation for every ecosystem that has rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemRulesConfig {
    /// Per-ecosystem rules, keyed by the lowercase ecosystem name (`pypi`,
    /// `npm`, `golang`, ...).
    pub ecosystems: HashMap<String, EcosystemConfig>,
}

/// The rules of one ecosystem.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EcosystemConfig {
    /// How names of this ecosystem are normalised before comparison.
    pub normalization: NormalizationConfig,
}

/// How the names of one ecosystem are normalised before comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalizationConfig {
    /// Whether names differing only in case are different names.
    pub case_sensitive: bool,

    /// Groups of strings that are the same in a name. Every later member of
    /// a group is replaced by the first: `["-", "_", "."]` turns `_` and `.`
    /// into `-`.
    pub equivalent_chars: Vec<Vec<String>>,

    /// Whether a run of separators (`-`, `_`, `.`) counts as one, and
    /// separators at either end are dropped.
    pub collapse_separators: bool,

    /// Whether a trailing Go major-version element (`/v2`, `/v3`, ...) is
    /// dropped, so that a module is the same package across major versions.
    pub strip_version_suffix: bool,

    /// Whether a name may be given without its leading path elements
    /// (`gin-gonic/gin` for the Go module `github.com/gin-gonic/gin`) by a
    /// component that has no PURL. At least two elements must be left.
    pub shortened_path: bool,

    /// How a scoped name (`@scope/name`) is normalised.
    pub scope_handling: ScopeHandling,
}

/// How a scoped package name (`@scope/name`) is normalised.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopeHandling {
    /// Lowercase the scope and the name.
    #[default]
    Lowercase,
    /// Lowercase the scope and the name. The same as `lowercase`: the value
    /// is read for files that already use it.
    PreserveScopeCase,
    /// Leave the scope and the name as they are.
    PreserveCase,
}

/// The rules file as written: every setting is optional, and an unknown key
/// is an error rather than a setting that silently does nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    version: Option<String>,
    #[serde(default)]
    ecosystems: HashMap<String, EcosystemFile>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EcosystemFile {
    #[serde(default)]
    normalization: NormalizationFile,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NormalizationFile {
    case_sensitive: Option<bool>,
    equivalent_chars: Option<Vec<Vec<String>>>,
    collapse_separators: Option<bool>,
    strip_version_suffix: Option<bool>,
    shortened_path: Option<bool>,
    scope_handling: Option<ScopeHandling>,
}

/// Sections an ecosystem rules file could hold before the format was cut
/// down to normalisation. None of them was ever applied to matching, so a
/// file that still has one is refused: accepting it would keep promising a
/// behaviour that does not exist.
const REMOVED_TOP_LEVEL: &[&str] = &["settings", "cross_ecosystem", "custom_rules"];
const REMOVED_PER_ECOSYSTEM: &[&str] = &[
    "strip_prefixes",
    "strip_suffixes",
    "aliases",
    "package_groups",
    "versioning",
    "security",
    "import_mappings",
    "group_migrations",
];
const REMOVED_NORMALIZATION: &[&str] = &["use_full_coordinate"];

#[derive(Clone, Copy)]
enum Format {
    Yaml,
    Json,
}

impl EcosystemRulesConfig {
    /// The built-in rules.
    #[must_use]
    pub fn builtin() -> Self {
        let separators = |members: &[&str]| vec![members.iter().map(ToString::to_string).collect()];
        let rules = [
            (
                "pypi",
                NormalizationConfig {
                    equivalent_chars: separators(&["-", "_", "."]),
                    collapse_separators: true,
                    ..NormalizationConfig::default()
                },
            ),
            (
                "npm",
                NormalizationConfig {
                    scope_handling: ScopeHandling::PreserveScopeCase,
                    ..NormalizationConfig::default()
                },
            ),
            (
                "cargo",
                NormalizationConfig {
                    equivalent_chars: separators(&["_", "-"]),
                    ..NormalizationConfig::default()
                },
            ),
            (
                "maven",
                NormalizationConfig {
                    case_sensitive: true,
                    ..NormalizationConfig::default()
                },
            ),
            (
                "golang",
                NormalizationConfig {
                    case_sensitive: true,
                    strip_version_suffix: true,
                    shortened_path: true,
                    ..NormalizationConfig::default()
                },
            ),
            ("nuget", NormalizationConfig::default()),
            (
                "rubygems",
                NormalizationConfig {
                    case_sensitive: true,
                    ..NormalizationConfig::default()
                },
            ),
            ("composer", NormalizationConfig::default()),
            ("huggingface", NormalizationConfig::default()),
        ];
        Self {
            ecosystems: rules
                .into_iter()
                .map(|(name, normalization)| (name.to_string(), EcosystemConfig { normalization }))
                .collect(),
        }
    }

    /// The built-in rules with the settings of a YAML rules file applied.
    pub fn from_yaml(yaml: &str) -> Result<Self, ConfigError> {
        Self::parse(yaml, Format::Yaml)
    }

    /// The built-in rules with the settings of a JSON rules file applied.
    pub fn from_json(json: &str) -> Result<Self, ConfigError> {
        Self::parse(json, Format::Json)
    }

    /// The built-in rules with the settings of a rules file applied. The
    /// format follows the extension (`.json`, otherwise YAML).
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(ConfigError::Io)?;
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        Self::parse(&content, if is_json { Format::Json } else { Format::Yaml })
    }

    fn parse(content: &str, format: Format) -> Result<Self, ConfigError> {
        // Read the document untyped first, to name the sections that are no
        // longer part of the format before the typed read rejects them one
        // unknown key at a time.
        let document: serde_json::Value = match format {
            Format::Yaml => serde_yaml_ng::from_str(content).map_err(ConfigError::Yaml)?,
            Format::Json => serde_json::from_str(content).map_err(ConfigError::Json)?,
        };
        let removed = removed_sections(&document);
        if !removed.is_empty() {
            return Err(ConfigError::Unsupported(removed));
        }

        let file: RulesFile = match format {
            Format::Yaml => serde_yaml_ng::from_str(content).map_err(ConfigError::Yaml)?,
            Format::Json => serde_json::from_str(content).map_err(ConfigError::Json)?,
        };
        if let Some(version) = &file.version
            && version != VERSION
        {
            return Err(ConfigError::Version(version.clone()));
        }

        let mut config = Self::builtin();
        for (name, ecosystem) in file.ecosystems {
            let target = &mut config
                .ecosystems
                .entry(name.to_lowercase())
                .or_default()
                .normalization;
            let NormalizationFile {
                case_sensitive,
                equivalent_chars,
                collapse_separators,
                strip_version_suffix,
                shortened_path,
                scope_handling,
            } = ecosystem.normalization;
            if let Some(value) = case_sensitive {
                target.case_sensitive = value;
            }
            if let Some(value) = equivalent_chars {
                target.equivalent_chars = value;
            }
            if let Some(value) = collapse_separators {
                target.collapse_separators = value;
            }
            if let Some(value) = strip_version_suffix {
                target.strip_version_suffix = value;
            }
            if let Some(value) = shortened_path {
                target.shortened_path = value;
            }
            if let Some(value) = scope_handling {
                target.scope_handling = value;
            }
        }
        Ok(config)
    }

    /// The rules of one ecosystem, by name in any case.
    #[must_use]
    pub fn get_ecosystem(&self, ecosystem: &str) -> Option<&EcosystemConfig> {
        self.ecosystems.get(&ecosystem.to_lowercase())
    }
}

impl Default for EcosystemRulesConfig {
    fn default() -> Self {
        Self::builtin()
    }
}

/// The sections of `document` that are no longer part of the format, as
/// dotted paths, sorted.
fn removed_sections(document: &serde_json::Value) -> Vec<String> {
    let mut found = Vec::new();
    let Some(root) = document.as_object() else {
        return found;
    };
    for key in REMOVED_TOP_LEVEL {
        if root.contains_key(*key) {
            found.push((*key).to_string());
        }
    }
    if let Some(ecosystems) = root.get("ecosystems").and_then(|e| e.as_object()) {
        for (name, ecosystem) in ecosystems {
            let Some(ecosystem) = ecosystem.as_object() else {
                continue;
            };
            for key in REMOVED_PER_ECOSYSTEM {
                if ecosystem.contains_key(*key) {
                    found.push(format!("ecosystems.{name}.{key}"));
                }
            }
            if let Some(normalization) = ecosystem.get("normalization").and_then(|n| n.as_object())
            {
                for key in REMOVED_NORMALIZATION {
                    if normalization.contains_key(*key) {
                        found.push(format!("ecosystems.{name}.normalization.{key}"));
                    }
                }
            }
        }
    }
    found.sort();
    found
}

/// Why a rules file could not be loaded.
#[derive(Debug)]
pub enum ConfigError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The file is not valid YAML, or has a key the format does not have.
    Yaml(serde_yaml_ng::Error),
    /// The file is not valid JSON, or has a key the format does not have.
    Json(serde_json::Error),
    /// The file has sections that are no longer part of the format; the
    /// dotted paths of those sections.
    Unsupported(Vec<String>),
    /// The file declares a format version this build does not read.
    Version(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::Yaml(e) => write!(f, "YAML parse error: {e}"),
            Self::Json(e) => write!(f, "JSON parse error: {e}"),
            Self::Unsupported(sections) => write!(
                f,
                "an ecosystem rules file sets name normalisation only; these sections are not \
                 supported: {}. Remove them. To declare that two names are the same package, \
                 use a matching rules file (--matching-rules)",
                sections.join(", ")
            ),
            Self::Version(version) => write!(
                f,
                "unsupported ecosystem rules version \"{version}\" (this build reads \"{VERSION}\")"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalization<'a>(config: &'a EcosystemRulesConfig, name: &str) -> &'a NormalizationConfig {
        &config
            .get_ecosystem(name)
            .unwrap_or_else(|| panic!("no rules for {name}"))
            .normalization
    }

    #[test]
    fn builtin_rules_cover_the_package_ecosystems() {
        let config = EcosystemRulesConfig::builtin();
        for name in [
            "pypi", "npm", "cargo", "maven", "golang", "nuget", "rubygems", "composer",
        ] {
            assert!(config.get_ecosystem(name).is_some(), "{name}");
        }

        let pypi = normalization(&config, "PyPI");
        assert!(!pypi.case_sensitive);
        assert!(pypi.collapse_separators);
        assert_eq!(pypi.equivalent_chars, [["-", "_", "."]]);

        assert!(normalization(&config, "maven").case_sensitive);
        assert!(normalization(&config, "golang").strip_version_suffix);
        // A shortened module path is Go's alone.
        assert!(normalization(&config, "golang").shortened_path);
        assert!(!normalization(&config, "maven").shortened_path);
    }

    /// A setting the file names replaces the built-in value; every setting
    /// and every ecosystem it leaves out keeps it.
    #[test]
    fn a_file_setting_overrides_the_builtin_value_and_nothing_else() {
        let config = EcosystemRulesConfig::from_yaml(
            "ecosystems:\n  golang:\n    normalization:\n      strip_version_suffix: false\n",
        )
        .expect("valid rules");

        let golang = normalization(&config, "golang");
        assert!(!golang.strip_version_suffix);
        assert!(golang.case_sensitive, "an unnamed setting keeps its value");

        let mut expected = EcosystemRulesConfig::builtin();
        expected
            .ecosystems
            .get_mut("golang")
            .unwrap()
            .normalization
            .strip_version_suffix = false;
        assert_eq!(config, expected, "the other ecosystems are untouched");
    }

    #[test]
    fn an_empty_file_is_the_builtin_rules() {
        for content in ["version: \"1.0\"\n", "{}", "ecosystems: {}\n"] {
            assert_eq!(
                EcosystemRulesConfig::from_yaml(content).expect("valid rules"),
                EcosystemRulesConfig::builtin(),
                "{content:?}"
            );
        }
    }

    /// The example file documents the built-in rules: it must load, and
    /// loading it must change nothing.
    #[test]
    fn the_example_file_is_the_builtin_rules() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/ecosystem-rules.yaml");
        assert_eq!(
            EcosystemRulesConfig::from_file(&example).expect("the example file loads"),
            EcosystemRulesConfig::builtin()
        );
    }

    #[test]
    fn a_file_can_add_rules_for_an_ecosystem_without_builtin_ones() {
        let config = EcosystemRulesConfig::from_json(
            r#"{"ecosystems": {"Hex": {"normalization": {"equivalent_chars": [["_", "-"]]}}}}"#,
        )
        .expect("valid rules");
        assert_eq!(normalization(&config, "hex").equivalent_chars, [["_", "-"]]);
    }

    #[test]
    fn sections_the_format_no_longer_has_are_named() {
        let error = EcosystemRulesConfig::from_yaml(
            "settings:\n  enable_security_checks: true\n\
             ecosystems:\n  pypi:\n    aliases:\n      pillow: [PIL]\n    \
             normalization:\n      use_full_coordinate: true\n  npm:\n    package_groups: {}\n\
             cross_ecosystem: {}\n",
        )
        .expect_err("unsupported sections");
        let ConfigError::Unsupported(sections) = &error else {
            panic!("{error}");
        };
        assert_eq!(
            sections,
            &[
                "cross_ecosystem",
                "ecosystems.npm.package_groups",
                "ecosystems.pypi.aliases",
                "ecosystems.pypi.normalization.use_full_coordinate",
                "settings",
            ]
        );
        assert!(error.to_string().contains("--matching-rules"), "{error}");
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        for content in [
            "ecosystems:\n  golang:\n    normalization:\n      strip_version_sufix: false\n",
            "ecosystems:\n  golang:\n    normalisation: {}\n",
            "ecosystem: {}\n",
        ] {
            assert!(
                matches!(
                    EcosystemRulesConfig::from_yaml(content),
                    Err(ConfigError::Yaml(_))
                ),
                "{content:?}"
            );
        }
    }

    #[test]
    fn another_format_version_is_an_error() {
        let error = EcosystemRulesConfig::from_yaml("version: \"2.0\"\n").expect_err("version");
        assert!(
            matches!(error, ConfigError::Version(ref v) if v == "2.0"),
            "{error}"
        );
    }

    #[test]
    fn a_file_is_read_as_json_or_yaml_by_its_extension() {
        let dir = tempfile::tempdir().expect("temp dir");
        let json = dir.path().join("rules.json");
        std::fs::write(
            &json,
            r#"{"ecosystems": {"golang": {"normalization": {"strip_version_suffix": false}}}}"#,
        )
        .expect("write");
        let yaml = dir.path().join("rules.yml");
        std::fs::write(
            &yaml,
            "ecosystems:\n  golang:\n    normalization:\n      strip_version_suffix: false\n",
        )
        .expect("write");

        let from_json = EcosystemRulesConfig::from_file(&json).expect("json");
        let from_yaml = EcosystemRulesConfig::from_file(&yaml).expect("yaml");
        assert_eq!(from_json, from_yaml);
        assert!(!normalization(&from_json, "golang").strip_version_suffix);

        assert!(matches!(
            EcosystemRulesConfig::from_file(&dir.path().join("missing.yaml")),
            Err(ConfigError::Io(_))
        ));
    }
}
