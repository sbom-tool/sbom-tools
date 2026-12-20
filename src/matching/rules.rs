//! Ecosystem-specific name normalisation.
//!
//! Applies the per-ecosystem rules of [`EcosystemRulesConfig`] to a package
//! name, so that two spellings of one package compare equal.

use crate::model::{Component, Ecosystem};
use regex::Regex;

use super::ecosystem_config::{
    ConfigError, EcosystemConfig, EcosystemRulesConfig, NormalizationConfig, ScopeHandling,
};

/// Ecosystem-specific name normalisation.
#[derive(Debug, Clone)]
pub struct EcosystemRules {
    config: EcosystemRulesConfig,
}

impl EcosystemRules {
    /// The built-in rules.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(EcosystemRulesConfig::builtin())
    }

    /// The given rules.
    #[must_use]
    pub const fn with_config(config: EcosystemRulesConfig) -> Self {
        Self { config }
    }

    /// The built-in rules with the settings of a rules file applied.
    pub fn from_file(path: &std::path::Path) -> Result<Self, ConfigError> {
        Ok(Self::with_config(EcosystemRulesConfig::from_file(path)?))
    }

    /// Whether `a` and `b` name one package once each name has its
    /// namespace in front of it (see [`Component::qualified_name`]): a Maven
    /// group folded into the name, or a Go module path split into a group
    /// and a name.
    ///
    /// A component without a PURL may also give the path without its
    /// leading elements, where its counterpart's ecosystem allows that
    /// (`shortened_path`).
    #[must_use]
    pub fn same_qualified_name(&self, a: &Component, b: &Component) -> bool {
        // The namespace goes in front, so two names that are one qualified
        // name end in the same element. Nearly every pair fails here,
        // before anything is allocated.
        let last = |name: &str| name.rsplit(['/', ':']).next().unwrap_or(name).len();
        let (tail_a, tail_b) = (last(&a.name), last(&b.name));
        if tail_a != tail_b
            || !a.name[a.name.len() - tail_a..]
                .eq_ignore_ascii_case(&b.name[b.name.len() - tail_b..])
        {
            return false;
        }
        let name_a = a.qualified_name().to_ascii_lowercase();
        let name_b = b.qualified_name().to_ascii_lowercase();
        name_a == name_b
            || self.is_shortened(a, &name_a, b, &name_b)
            || self.is_shortened(b, &name_b, a, &name_a)
    }

    /// Whether `short_name` is `long_name` without its leading elements:
    /// cut at an element, with two or more left, by a component that has no
    /// PURL to say which package it is.
    fn is_shortened(
        &self,
        long: &Component,
        long_name: &str,
        short: &Component,
        short_name: &str,
    ) -> bool {
        let allowed = long
            .ecosystem
            .as_ref()
            .and_then(|ecosystem| self.config.ecosystems.get(&Self::ecosystem_key(ecosystem)))
            .is_some_and(|config| config.normalization.shortened_path);
        allowed
            && short.identifiers.purl.is_none()
            && short_name.contains('/')
            && long_name
                .strip_suffix(short_name)
                .is_some_and(|leading| leading.ends_with('/'))
    }

    /// Get the underlying configuration
    #[must_use]
    pub const fn config(&self) -> &EcosystemRulesConfig {
        &self.config
    }

    /// Normalize a package name according to ecosystem rules
    #[must_use]
    pub fn normalize_name(&self, name: &str, ecosystem: &Ecosystem) -> String {
        let eco_key = Self::ecosystem_key(ecosystem);

        self.config.ecosystems.get(&eco_key).map_or_else(
            || {
                // Fallback to basic normalization
                name.to_lowercase()
            },
            |eco_config| self.apply_normalization(name, eco_config),
        )
    }

    /// Apply normalization rules from config
    fn apply_normalization(&self, name: &str, config: &EcosystemConfig) -> String {
        let norm = &config.normalization;
        let mut result = name.to_string();

        // Handle scoped packages (npm @scope/name)
        if result.starts_with('@') {
            result = self.normalize_scoped_name(&result, norm);
        } else {
            // Apply case sensitivity
            if !norm.case_sensitive {
                result = result.to_lowercase();
            }
        }

        // Apply character equivalence
        for char_group in &norm.equivalent_chars {
            if char_group.len() >= 2 {
                let target = &char_group[0];
                for source in &char_group[1..] {
                    result = result.replace(source.as_str(), target);
                }
            }
        }

        // Collapse separators if enabled
        if norm.collapse_separators {
            result = self.collapse_separators(&result);
        }

        // Strip version suffix for Go modules
        if norm.strip_version_suffix {
            result = self.strip_go_version_suffix(&result);
        }

        result
    }

    /// Normalize scoped package name (npm @scope/name)
    fn normalize_scoped_name(&self, name: &str, norm: &NormalizationConfig) -> String {
        match norm.scope_handling {
            ScopeHandling::Lowercase => name.to_lowercase(),
            ScopeHandling::PreserveScopeCase => name.find('/').map_or_else(
                || name.to_lowercase(),
                |slash_pos| {
                    let scope = &name[..slash_pos];
                    let pkg_name = &name[slash_pos + 1..];
                    format!("{}/{}", scope.to_lowercase(), pkg_name.to_lowercase())
                },
            ),
            ScopeHandling::PreserveCase => name.to_string(),
        }
    }

    /// Collapse repeated separators (hyphens, underscores, dots)
    fn collapse_separators(&self, name: &str) -> String {
        let mut result = String::with_capacity(name.len());
        let mut last_was_sep = false;

        for c in name.chars() {
            let is_sep = c == '-' || c == '_' || c == '.';
            if is_sep {
                if !last_was_sep {
                    result.push(c);
                }
                last_was_sep = true;
            } else {
                result.push(c);
                last_was_sep = false;
            }
        }

        // Trim separators from ends
        result
            .trim_matches(|c| c == '-' || c == '_' || c == '.')
            .to_string()
    }

    /// Strip Go module version suffix (/v2, /v3, etc.)
    fn strip_go_version_suffix(&self, name: &str) -> String {
        use std::sync::LazyLock;
        static GO_VERSION_SUFFIX: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"/v\d+$").expect("static regex"));
        GO_VERSION_SUFFIX.replace(name, "").to_string()
    }

    fn ecosystem_key(ecosystem: &Ecosystem) -> String {
        match ecosystem {
            Ecosystem::Npm => "npm".to_string(),
            Ecosystem::PyPi => "pypi".to_string(),
            Ecosystem::Cargo => "cargo".to_string(),
            Ecosystem::Maven => "maven".to_string(),
            Ecosystem::Golang => "golang".to_string(),
            Ecosystem::Nuget => "nuget".to_string(),
            Ecosystem::RubyGems => "rubygems".to_string(),
            Ecosystem::Composer => "composer".to_string(),
            Ecosystem::CocoaPods => "cocoapods".to_string(),
            Ecosystem::Swift => "swift".to_string(),
            Ecosystem::Hex => "hex".to_string(),
            Ecosystem::Pub => "pub".to_string(),
            Ecosystem::Hackage => "hackage".to_string(),
            Ecosystem::Cpan => "cpan".to_string(),
            Ecosystem::Cran => "cran".to_string(),
            Ecosystem::Conda => "conda".to_string(),
            Ecosystem::Conan => "conan".to_string(),
            Ecosystem::Deb => "deb".to_string(),
            Ecosystem::Rpm => "rpm".to_string(),
            Ecosystem::Apk => "apk".to_string(),
            Ecosystem::HuggingFace => "huggingface".to_string(),
            Ecosystem::Generic => "generic".to_string(),
            Ecosystem::Unknown(s) => s.to_lowercase(),
        }
    }
}

impl Default for EcosystemRules {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, group: Option<&str>, purl: Option<&str>) -> Component {
        let mut component = Component::new(name.to_string(), name.to_string());
        component.group = group.map(ToString::to_string);
        match purl {
            Some(purl) => component.with_purl(purl.to_string()),
            None => component,
        }
    }

    #[test]
    fn a_namespace_in_the_name_or_beside_it_is_one_name() {
        let rules = EcosystemRules::new();
        let split = package("commons-lang3", Some("org.apache.commons"), None);
        let folded = package("org.apache.commons:commons-lang3", None, None);
        assert!(rules.same_qualified_name(&split, &folded));
        assert!(rules.same_qualified_name(&folded, &split));

        // Case is not what tells two packages apart here.
        let shouting = package("Org.Apache.Commons:Commons-Lang3", None, None);
        assert!(rules.same_qualified_name(&split, &shouting));

        // Another group is another package.
        let other = package("org.mortbay.jetty:commons-lang3", None, None);
        assert!(!rules.same_qualified_name(&split, &other));
    }

    #[test]
    fn a_go_module_path_may_lose_its_leading_elements() {
        let rules = EcosystemRules::new();
        let gin = package(
            "github.com/gin-gonic/gin",
            None,
            Some("pkg:golang/github.com/gin-gonic/gin@v1.9.1"),
        );
        let shortened = package("gin-gonic/gin", None, None);
        assert!(rules.same_qualified_name(&gin, &shortened));
        assert!(rules.same_qualified_name(&shortened, &gin));

        // One element is left, or the cut is inside an element.
        assert!(!rules.same_qualified_name(&gin, &package("gin", None, None)));
        assert!(!rules.same_qualified_name(&gin, &package("onic/gin", None, None)));
        // A component with a PURL says which package it is.
        let elsewhere = package(
            "gin-gonic/gin",
            None,
            Some("pkg:golang/gitlab.com/gin-gonic/gin@v1.9.1"),
        );
        assert!(!rules.same_qualified_name(&gin, &elsewhere));
        // The rule is Go's: a Maven name is not shortened.
        let maven = package(
            "commons-lang3",
            Some("org.apache/commons"),
            Some("pkg:maven/org.apache/commons/commons-lang3@3.12.0"),
        );
        assert!(!rules.same_qualified_name(&maven, &package("commons/commons-lang3", None, None)));

        // And it can be switched off.
        let mut config = EcosystemRulesConfig::builtin();
        config
            .ecosystems
            .get_mut("golang")
            .expect("built-in Go rules")
            .normalization
            .shortened_path = false;
        assert!(!EcosystemRules::with_config(config).same_qualified_name(&gin, &shortened));
    }

    #[test]
    fn test_pypi_normalization() {
        let rules = EcosystemRules::new();

        assert_eq!(
            rules.normalize_name("python-dateutil", &Ecosystem::PyPi),
            "python-dateutil"
        );
        assert_eq!(
            rules.normalize_name("python_dateutil", &Ecosystem::PyPi),
            "python-dateutil"
        );
        assert_eq!(
            rules.normalize_name("Python.Dateutil", &Ecosystem::PyPi),
            "python-dateutil"
        );
    }

    #[test]
    fn test_cargo_normalization() {
        let rules = EcosystemRules::new();

        assert_eq!(
            rules.normalize_name("serde-json", &Ecosystem::Cargo),
            "serde_json"
        );
        assert_eq!(
            rules.normalize_name("serde_json", &Ecosystem::Cargo),
            "serde_json"
        );
    }

    #[test]
    fn test_npm_scoped_normalization() {
        let rules = EcosystemRules::new();

        assert_eq!(
            rules.normalize_name("@Angular/Core", &Ecosystem::Npm),
            "@angular/core"
        );
    }

    #[test]
    fn test_go_version_suffix() {
        let rules = EcosystemRules::new();

        assert_eq!(
            rules.normalize_name("github.com/foo/bar/v2", &Ecosystem::Golang),
            "github.com/foo/bar"
        );
        assert_eq!(
            rules.normalize_name("github.com/foo/bar", &Ecosystem::Golang),
            "github.com/foo/bar"
        );
    }

    /// An ecosystem with no rules gets the plain lowercase name.
    #[test]
    fn an_ecosystem_without_rules_is_lowercased() {
        let rules = EcosystemRules::new();
        assert_eq!(rules.normalize_name("Foo_Bar", &Ecosystem::Hex), "foo_bar");
    }

    /// Rules from a file replace the built-in behaviour they name.
    #[test]
    fn rules_from_a_file_change_the_normalisation() {
        let config = EcosystemRulesConfig::from_yaml(
            "ecosystems:\n  golang:\n    normalization:\n      strip_version_suffix: false\n  \
             hex:\n    normalization:\n      equivalent_chars: [[\"_\", \"-\"]]\n",
        )
        .expect("valid rules");
        let rules = EcosystemRules::with_config(config);

        assert_eq!(
            rules.normalize_name("k8s.io/klog/v2", &Ecosystem::Golang),
            "k8s.io/klog/v2"
        );
        assert_eq!(rules.normalize_name("Foo-Bar", &Ecosystem::Hex), "foo_bar");
        // An ecosystem the file does not name keeps the built-in rules.
        assert_eq!(
            rules.normalize_name("Python.Dateutil", &Ecosystem::PyPi),
            "python-dateutil"
        );
    }
}
