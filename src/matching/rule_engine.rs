//! Rule engine for applying custom matching rules.
//!
//! This module provides the engine that applies custom matching rules
//! to components during the diff process.

use indexmap::IndexMap;
use regex::Regex;
use std::collections::{HashMap, HashSet};

use crate::model::{CanonicalId, Component, Ecosystem};

use super::custom_rules::{AliasPattern, EquivalenceGroup, ExclusionRule, MatchingRulesConfig};

/// Result of applying matching rules to components
#[derive(Debug, Clone, Default)]
pub struct RuleApplicationResult {
    /// Original ID -> Canonical ID mapping (for equivalences)
    pub canonical_map: HashMap<CanonicalId, CanonicalId>,
    /// IDs that should be excluded from diff
    pub excluded: HashSet<CanonicalId>,
    /// Log of which rules were applied
    pub applied_rules: Vec<AppliedRule>,
}

/// Record of a rule being applied to a component
#[derive(Debug, Clone)]
pub struct AppliedRule {
    /// The component that was affected
    pub component_id: CanonicalId,
    /// The component name
    pub component_name: String,
    /// The type of rule applied
    pub rule_type: AppliedRuleType,
    /// Index of the rule in the config
    pub rule_index: usize,
    /// Name of the rule (if any)
    pub rule_name: Option<String>,
}

/// Type of rule that was applied
#[derive(Debug, Clone)]
pub enum AppliedRuleType {
    /// Component was mapped to a canonical ID
    Equivalence { canonical: String },
    /// Component was excluded
    Exclusion { reason: Option<String> },
}

/// Engine for applying custom matching rules
pub struct RuleEngine {
    config: MatchingRulesConfig,
    /// Compiled regex patterns for exclusions
    compiled_exclusion_regexes: Vec<Option<Regex>>,
    /// Compiled glob patterns for exclusions (converted to regex)
    compiled_exclusion_globs: Vec<Option<Regex>>,
    /// Compiled regex patterns for equivalence aliases
    compiled_alias_regexes: Vec<Vec<Option<Regex>>>,
    /// Compiled glob patterns for equivalence aliases (converted to regex)
    compiled_alias_globs: Vec<Vec<Option<Regex>>>,
}

/// Whether the PURL a rule states names the component's PURL.
///
/// A rule's PURL without a version names the package in every version, and
/// one with a version names that version. Qualifiers and a subpath on the
/// component (`?type=jar`) are passed over, unless the rule states its own:
/// then the two must be equal as written.
///
/// Comparing the two as strings made a rule match only a component whose
/// PURL was the same character for character. Components carry a version in
/// theirs, so a rule written without one matched nothing.
fn exact_purl_matches(rule: &str, purl: &str) -> bool {
    if rule == purl {
        return true;
    }
    if rule.contains(['?', '#']) {
        return false;
    }
    let package = purl.split(['?', '#']).next().unwrap_or(purl);
    package == rule || crate::model::purl_package(purl) == rule
}

impl RuleEngine {
    /// Create a new rule engine from configuration.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::SbomDiffError::Matching`] when an exclusion or alias
    /// pattern fails to compile, and when an exclusion has a `scope`.
    pub fn new(config: MatchingRulesConfig) -> Result<Self, crate::error::SbomDiffError> {
        Self::build(config).map_err(|message| crate::error::SbomDiffError::Matching {
            context: "invalid matching rules configuration".to_string(),
            source: crate::error::MatchingErrorKind::InvalidRule(message),
        })
    }

    fn build(config: MatchingRulesConfig) -> Result<Self, String> {
        // The scope was passed over: `ecosystem: npm, scope: dev` took every
        // npm package out of the diff, and a gate passed on them.
        if let Some(rule) = config
            .exclusions
            .iter()
            .find(|rule| matches!(rule, ExclusionRule::Conditional { scope: Some(_), .. }))
        {
            return Err(format!(
                "the exclusion `{}` has a scope, which is not supported: the rule would exclude \
                 the packages of every scope",
                rule.description()
            ));
        }

        // Pre-compile regex patterns for exclusions
        let compiled_exclusion_regexes = config
            .exclusions
            .iter()
            .map(|rule| match rule {
                ExclusionRule::Exact(_) => Ok(None),
                ExclusionRule::Conditional { regex, .. } => regex.as_ref().map_or_else(
                    || Ok(None),
                    |re| {
                        Regex::new(re)
                            .map(Some)
                            .map_err(|e| format!("Invalid exclusion regex '{re}': {e}"))
                    },
                ),
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Pre-compile glob patterns for exclusions
        let compiled_exclusion_globs = config
            .exclusions
            .iter()
            .map(|rule| match rule {
                ExclusionRule::Exact(_) => Ok(None),
                ExclusionRule::Conditional { pattern, .. } => pattern
                    .as_ref()
                    .map_or_else(|| Ok(None), |pat| compile_glob(pat).map(Some)),
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Pre-compile regex patterns for equivalence aliases
        let compiled_alias_regexes = config
            .equivalences
            .iter()
            .map(|eq| {
                eq.aliases
                    .iter()
                    .map(|alias| match alias {
                        AliasPattern::Exact(_) => Ok(None),
                        AliasPattern::Pattern { regex, .. } => regex.as_ref().map_or_else(
                            || Ok(None),
                            |re| {
                                Regex::new(re)
                                    .map(Some)
                                    .map_err(|e| format!("Invalid alias regex '{re}': {e}"))
                            },
                        ),
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Pre-compile glob patterns for equivalence aliases
        let compiled_alias_globs = config
            .equivalences
            .iter()
            .map(|eq| {
                eq.aliases
                    .iter()
                    .map(|alias| match alias {
                        AliasPattern::Exact(_) => Ok(None),
                        AliasPattern::Pattern { pattern, .. } => pattern
                            .as_ref()
                            .map_or_else(|| Ok(None), |pat| compile_glob(pat).map(Some)),
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            config,
            compiled_exclusion_regexes,
            compiled_exclusion_globs,
            compiled_alias_regexes,
            compiled_alias_globs,
        })
    }

    /// Apply rules to a set of components
    #[must_use]
    pub fn apply(&self, components: &IndexMap<CanonicalId, Component>) -> RuleApplicationResult {
        let mut result = RuleApplicationResult::default();

        for (id, component) in components {
            // Check exclusions first
            if let Some(applied) = self.check_exclusions(id, component) {
                result.excluded.insert(id.clone());
                result.applied_rules.push(applied);
                continue;
            }

            // Check equivalences
            if let Some((canonical_id, applied)) = self.check_equivalences(id, component) {
                result.canonical_map.insert(id.clone(), canonical_id);
                result.applied_rules.push(applied);
            }
        }

        result
    }

    /// Check if a component should be excluded
    fn check_exclusions(&self, id: &CanonicalId, component: &Component) -> Option<AppliedRule> {
        for (idx, rule) in self.config.exclusions.iter().enumerate() {
            if self.exclusion_matches(rule, idx, component) {
                return Some(AppliedRule {
                    component_id: id.clone(),
                    component_name: component.name.clone(),
                    rule_type: AppliedRuleType::Exclusion {
                        reason: rule.get_reason().map(std::string::ToString::to_string),
                    },
                    rule_index: idx,
                    rule_name: None,
                });
            }
        }
        None
    }

    /// Check if an exclusion rule matches a component
    fn exclusion_matches(
        &self,
        rule: &ExclusionRule,
        rule_idx: usize,
        component: &Component,
    ) -> bool {
        match rule {
            ExclusionRule::Exact(purl) => component
                .identifiers
                .purl
                .as_ref()
                .is_some_and(|p| exact_purl_matches(purl, p)),
            ExclusionRule::Conditional {
                pattern,
                regex: _,
                ecosystem,
                name,
                // `build` refuses a rule with a scope.
                scope: _,
                reason: _,
            } => {
                // Check ecosystem
                if let Some(eco) = ecosystem
                    && component.ecosystem.as_ref() != Some(&Ecosystem::from_name(eco))
                {
                    return false;
                }

                // Check name
                if let Some(n) = name
                    && !component.name.to_lowercase().contains(&n.to_lowercase())
                {
                    return false;
                }

                // Check pre-compiled glob pattern
                if pattern.is_some() {
                    if let Some(purl) = &component.identifiers.purl {
                        if let Some(Some(re)) = self.compiled_exclusion_globs.get(rule_idx)
                            && !re.is_match(purl)
                        {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }

                // Check compiled regex
                if let Some(Some(re)) = self.compiled_exclusion_regexes.get(rule_idx) {
                    if let Some(purl) = &component.identifiers.purl {
                        if !re.is_match(purl) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }

                // If we get here and at least one condition was specified, it matched
                ecosystem.is_some()
                    || name.is_some()
                    || pattern.is_some()
                    || self
                        .compiled_exclusion_regexes
                        .get(rule_idx)
                        .is_some_and(std::option::Option::is_some)
            }
        }
    }

    /// Check if a component matches any equivalence group
    fn check_equivalences(
        &self,
        id: &CanonicalId,
        component: &Component,
    ) -> Option<(CanonicalId, AppliedRule)> {
        let purl = component.identifiers.purl.as_ref()?;

        for (eq_idx, eq) in self.config.equivalences.iter().enumerate() {
            // Check if the PURL matches the canonical or any alias
            let matches_canonical = exact_purl_matches(&eq.canonical, purl);
            let matches_alias = self.alias_matches(eq_idx, eq, purl);

            if matches_canonical || matches_alias {
                // version_sensitive scopes the equivalence to matching
                // versions: the canonical identity is qualified with the
                // component's version, so foo-fork@1.0.0 bridges to
                // foo@1.0.0 but not to foo@2.0.0. (The flag was previously
                // accepted from config and silently ignored.)
                let canonical_id = if eq.version_sensitive {
                    let version = component.version.as_deref().unwrap_or("");
                    CanonicalId::from_purl(&format!("{}@{version}", eq.canonical))
                } else {
                    CanonicalId::from_purl(&eq.canonical)
                };
                let applied = AppliedRule {
                    component_id: id.clone(),
                    component_name: component.name.clone(),
                    rule_type: AppliedRuleType::Equivalence {
                        canonical: eq.canonical.clone(),
                    },
                    rule_index: eq_idx,
                    rule_name: eq.name.clone(),
                };
                return Some((canonical_id, applied));
            }
        }

        None
    }

    /// Check if a PURL matches any alias in an equivalence group
    fn alias_matches(&self, eq_idx: usize, eq: &EquivalenceGroup, purl: &str) -> bool {
        let alias_regexes = self.compiled_alias_regexes.get(eq_idx);
        let alias_globs = self.compiled_alias_globs.get(eq_idx);

        for (alias_idx, alias) in eq.aliases.iter().enumerate() {
            let matches = match alias {
                AliasPattern::Exact(exact_purl) => exact_purl_matches(exact_purl, purl),
                AliasPattern::Pattern {
                    pattern: _,
                    regex: _,
                    ecosystem,
                    name,
                } => {
                    let mut matched = false;

                    // Check pre-compiled glob pattern
                    if let Some(Some(re)) = alias_globs.and_then(|v| v.get(alias_idx))
                        && re.is_match(purl)
                    {
                        matched = true;
                    }

                    // Check regex
                    if let Some(Some(re)) = alias_regexes.and_then(|v| v.get(alias_idx))
                        && re.is_match(purl)
                    {
                        matched = true;
                    }

                    // Check ecosystem match in PURL
                    if let Some(eco) = ecosystem
                        && let Some((purl_type, _)) = purl
                            .to_lowercase()
                            .strip_prefix("pkg:")
                            .and_then(|rest| rest.split_once('/'))
                        && Ecosystem::from_name(purl_type) == Ecosystem::from_name(eco)
                    {
                        matched = true;
                    }

                    // Check name match in PURL
                    if let Some(n) = name
                        && purl.to_lowercase().contains(&n.to_lowercase())
                    {
                        matched = true;
                    }

                    matched
                }
            };

            if matches {
                return true;
            }
        }

        false
    }

    /// Get the configuration
    #[must_use]
    pub const fn config(&self) -> &MatchingRulesConfig {
        &self.config
    }

    /// The configuration, which this engine has shown to be one it can apply.
    #[cfg(feature = "cli-headless")]
    pub(crate) fn into_config(self) -> MatchingRulesConfig {
        self.config
    }

    /// Check if a PURL is excluded by any rule
    #[must_use]
    pub fn is_excluded(&self, purl: &str) -> bool {
        for (idx, rule) in self.config.exclusions.iter().enumerate() {
            match rule {
                ExclusionRule::Exact(exact) => {
                    if purl == exact {
                        return true;
                    }
                }
                ExclusionRule::Conditional { pattern, .. } => {
                    // Check pre-compiled glob pattern
                    if pattern.is_some()
                        && let Some(Some(re)) = self.compiled_exclusion_globs.get(idx)
                        && re.is_match(purl)
                    {
                        return true;
                    }
                    // Check pre-compiled regex
                    if let Some(Some(re)) = self.compiled_exclusion_regexes.get(idx)
                        && re.is_match(purl)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Get the canonical PURL for a given PURL, if any equivalence applies
    #[must_use]
    pub fn get_canonical(&self, purl: &str) -> Option<String> {
        for (eq_idx, eq) in self.config.equivalences.iter().enumerate() {
            if purl == eq.canonical {
                return Some(eq.canonical.clone());
            }
            if self.alias_matches(eq_idx, eq, purl) {
                return Some(eq.canonical.clone());
            }
        }
        None
    }
}

/// Compile a glob pattern to a regex at construction time.
fn compile_glob(pattern: &str) -> Result<Regex, String> {
    let regex_pattern = pattern
        .replace('.', "\\.")
        .replace('*', ".*")
        .replace('?', ".");

    Regex::new(&format!("^{regex_pattern}$"))
        .map_err(|e| format!("Invalid glob pattern '{pattern}': {e}"))
}

/// Simple glob pattern matching (supports * and ?) - used only in tests
#[cfg(test)]
fn glob_matches(pattern: &str, text: &str) -> bool {
    compile_glob(pattern)
        .map(|re| re.is_match(text))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_purl_names_a_package_or_one_version_of_it() {
        let junit = "pkg:maven/junit/junit";
        // Every version, with or without qualifiers.
        assert!(exact_purl_matches(junit, "pkg:maven/junit/junit"));
        assert!(exact_purl_matches(junit, "pkg:maven/junit/junit@4.13.2"));
        assert!(exact_purl_matches(
            junit,
            "pkg:maven/junit/junit@4.13.2?type=jar"
        ));
        // Another package, however alike.
        assert!(!exact_purl_matches(junit, "pkg:maven/junit/junit-dep@4.11"));
        assert!(!exact_purl_matches(
            junit,
            "pkg:maven/org.junit/junit@4.13.2"
        ));

        // One version.
        let pinned = "pkg:maven/junit/junit@4.13.2";
        assert!(exact_purl_matches(pinned, "pkg:maven/junit/junit@4.13.2"));
        assert!(exact_purl_matches(
            pinned,
            "pkg:maven/junit/junit@4.13.2?type=jar"
        ));
        assert!(!exact_purl_matches(pinned, "pkg:maven/junit/junit@4.13.1"));
        assert!(!exact_purl_matches(pinned, "pkg:maven/junit/junit"));

        // A rule with qualifiers is taken as written.
        let jar = "pkg:maven/junit/junit@4.13.2?type=jar";
        assert!(exact_purl_matches(jar, jar));
        assert!(!exact_purl_matches(jar, "pkg:maven/junit/junit@4.13.2"));
        assert!(!exact_purl_matches(
            jar,
            "pkg:maven/junit/junit@4.13.2?type=pom"
        ));

        // The `@` of an npm scope is not a version.
        assert!(exact_purl_matches(
            "pkg:npm/@types/node",
            "pkg:npm/@types/node@20.11.0"
        ));
        assert!(!exact_purl_matches(
            "pkg:npm/@types/node",
            "pkg:npm/node@20.11.0"
        ));
        assert!(!exact_purl_matches("pkg:npm", "pkg:npm/@types/node"));
        assert_eq!(
            crate::model::purl_package("pkg:npm/@types/node"),
            "pkg:npm/@types/node"
        );
    }

    fn create_test_component(name: &str, purl: Option<&str>) -> Component {
        use crate::model::*;
        let mut comp = Component::new(name.to_string(), purl.unwrap_or(name).to_string());
        comp.version = Some("1.0.0".to_string());
        comp.identifiers.purl = purl.map(|s| s.to_string());
        comp.ecosystem = Some(Ecosystem::Npm);
        comp
    }

    #[test]
    fn test_glob_matches() {
        assert!(glob_matches("pkg:npm/*", "pkg:npm/lodash"));
        assert!(glob_matches("pkg:npm/lodash*", "pkg:npm/lodash-es"));
        assert!(!glob_matches("pkg:npm/*", "pkg:maven/test"));
        assert!(glob_matches("*.json", "test.json"));
    }

    /// A rule takes the names of an ecosystem that `--ecosystem` takes.
    /// `ecosystem: go` matched nothing: a Go module is `golang` in a PURL.
    #[test]
    fn a_rule_names_an_ecosystem_as_the_options_do() {
        let engine = |rules: &str| {
            let rules = MatchingRulesConfig::from_yaml(rules).expect("rules");
            RuleEngine::new(rules).expect("rules that can be applied")
        };
        for (names, purl) in [
            (["go", "Go", "golang"], "pkg:golang/github.com/spf13/cobra"),
            (["gem", "RubyGems", "rubygems"], "pkg:gem/rails"),
            (["npm", "NPM", "Npm"], "pkg:npm/lodash"),
        ] {
            let mut component = create_test_component("it", Some(purl));
            component.ecosystem = purl
                .strip_prefix("pkg:")
                .and_then(|rest| rest.split_once('/'))
                .map(|(purl_type, _)| Ecosystem::from_purl_type(purl_type));
            let id = CanonicalId::from_purl(purl);
            for name in names {
                let excluding = engine(&format!("exclusions: [{{ecosystem: {name}}}]"));
                assert!(
                    excluding.check_exclusions(&id, &component).is_some(),
                    "{name} {purl}"
                );
                let pairing = engine(&format!(
                    "equivalences: [{{canonical: 'pkg:npm/a', aliases: [{{ecosystem: {name}}}]}}]"
                ));
                assert!(
                    pairing.check_equivalences(&id, &component).is_some(),
                    "{name} {purl}"
                );
            }
            let other = engine("exclusions: [{ecosystem: cargo}]");
            assert!(other.check_exclusions(&id, &component).is_none(), "{purl}");
        }
    }

    #[test]
    fn test_exact_exclusion() {
        let config = MatchingRulesConfig {
            exclusions: vec![ExclusionRule::exact("pkg:npm/jest")],
            ..Default::default()
        };
        let engine = RuleEngine::new(config).unwrap();

        assert!(engine.is_excluded("pkg:npm/jest"));
        assert!(!engine.is_excluded("pkg:npm/lodash"));
    }

    #[test]
    fn test_pattern_exclusion() {
        let config = MatchingRulesConfig {
            exclusions: vec![ExclusionRule::pattern("pkg:npm/test-*")],
            ..Default::default()
        };
        let engine = RuleEngine::new(config).unwrap();

        assert!(engine.is_excluded("pkg:npm/test-utils"));
        assert!(engine.is_excluded("pkg:npm/test-runner"));
        assert!(!engine.is_excluded("pkg:npm/lodash"));
    }

    #[test]
    fn test_equivalence_matching() {
        let config = MatchingRulesConfig {
            equivalences: vec![EquivalenceGroup {
                name: Some("Lodash".to_string()),
                canonical: "pkg:npm/lodash".to_string(),
                aliases: vec![
                    AliasPattern::exact("pkg:npm/lodash-es"),
                    AliasPattern::glob("pkg:npm/lodash.*"),
                ],
                version_sensitive: false,
            }],
            ..Default::default()
        };
        let engine = RuleEngine::new(config).unwrap();

        assert_eq!(
            engine.get_canonical("pkg:npm/lodash"),
            Some("pkg:npm/lodash".to_string())
        );
        assert_eq!(
            engine.get_canonical("pkg:npm/lodash-es"),
            Some("pkg:npm/lodash".to_string())
        );
        assert_eq!(
            engine.get_canonical("pkg:npm/lodash.min"),
            Some("pkg:npm/lodash".to_string())
        );
        assert_eq!(engine.get_canonical("pkg:npm/underscore"), None);
    }

    #[test]
    fn test_apply_rules() {
        let config = MatchingRulesConfig {
            equivalences: vec![EquivalenceGroup {
                name: Some("Lodash".to_string()),
                canonical: "pkg:npm/lodash".to_string(),
                aliases: vec![AliasPattern::exact("pkg:npm/lodash-es")],
                version_sensitive: false,
            }],
            exclusions: vec![ExclusionRule::exact("pkg:npm/jest")],
            ..Default::default()
        };
        let engine = RuleEngine::new(config).unwrap();

        let mut components = IndexMap::new();
        components.insert(
            CanonicalId::from_purl("pkg:npm/lodash-es"),
            create_test_component("lodash-es", Some("pkg:npm/lodash-es")),
        );
        components.insert(
            CanonicalId::from_purl("pkg:npm/jest"),
            create_test_component("jest", Some("pkg:npm/jest")),
        );
        components.insert(
            CanonicalId::from_purl("pkg:npm/react"),
            create_test_component("react", Some("pkg:npm/react")),
        );

        let result = engine.apply(&components);

        // lodash-es should be mapped to canonical lodash
        assert!(
            result
                .canonical_map
                .contains_key(&CanonicalId::from_purl("pkg:npm/lodash-es"))
        );

        // jest should be excluded
        assert!(
            result
                .excluded
                .contains(&CanonicalId::from_purl("pkg:npm/jest"))
        );

        // react should have no rules applied
        assert!(
            !result
                .canonical_map
                .contains_key(&CanonicalId::from_purl("pkg:npm/react"))
        );
        assert!(
            !result
                .excluded
                .contains(&CanonicalId::from_purl("pkg:npm/react"))
        );

        // Check applied rules
        assert_eq!(result.applied_rules.len(), 2);
    }
}
