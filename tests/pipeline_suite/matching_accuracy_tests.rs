//! Matching accuracy against known answers.
//!
//! A diff is only as good as its pairing of old and new components. A missed
//! pairing costs one extra added and one extra removed line. A false pairing
//! hides a new package behind a "modified" entry, and with it the package's
//! vulnerabilities. These tests pin both directions for the default
//! configuration:
//!
//! - real package names that are different packages and must never be paired,
//! - real rename shapes that must stay paired,
//! - a synthetic SBOM pair with a known ground truth.

use sbom_tools::diff::{DiffEngine, DiffResult};
use sbom_tools::matching::FuzzyMatchConfig;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::parse_sbom_str;
use std::collections::{BTreeSet, HashSet};

/// One component of a test SBOM.
#[derive(Clone, Debug)]
struct Pkg {
    ecosystem: &'static str,
    group: Option<&'static str>,
    name: String,
    version: String,
    with_purl: bool,
}

impl Pkg {
    fn new(ecosystem: &'static str, name: &str, version: &str) -> Self {
        Self {
            ecosystem,
            group: None,
            name: name.to_string(),
            version: version.to_string(),
            with_purl: true,
        }
    }
}

/// Build a CycloneDX SBOM from `packages` and parse it, so the test goes
/// through the same parser and normalization as a real run.
fn sbom(packages: &[(String, Pkg)]) -> NormalizedSbom {
    let components: Vec<serde_json::Value> = packages
        .iter()
        .map(|(reference, pkg)| {
            let mut component = serde_json::json!({
                "type": "library",
                "bom-ref": reference,
                "name": pkg.name,
                "version": pkg.version,
            });
            if let Some(group) = pkg.group {
                component["group"] = serde_json::json!(group);
            }
            if pkg.with_purl {
                let namespace = pkg.group.map(|g| format!("{g}/")).unwrap_or_default();
                component["purl"] = serde_json::json!(format!(
                    "pkg:{}/{namespace}{}@{}",
                    pkg.ecosystem, pkg.name, pkg.version
                ));
            }
            component
        })
        .collect();
    let document = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {"type": "application", "bom-ref": "root", "name": "app", "version": "1.0.0"}
        },
        "components": components,
    });
    parse_sbom_str(&document.to_string()).expect("the test SBOM parses")
}

fn diff_with(engine: DiffEngine, old: &NormalizedSbom, new: &NormalizedSbom) -> DiffResult {
    engine.diff(old, new).expect("the diff succeeds")
}

/// The (old name, new name) of every modified entry whose name changed.
fn renames(result: &DiffResult) -> Vec<(String, String)> {
    result
        .components
        .modified
        .iter()
        .filter_map(|change| {
            change
                .field_changes
                .iter()
                .find(|field| field.field == "name")
                .map(|field| {
                    (
                        field.old_value.clone().unwrap_or_default(),
                        field.new_value.clone().unwrap_or_default(),
                    )
                })
        })
        .collect()
}

/// How the diff reported `old` → `new` when each SBOM holds that one package
/// next to an unchanged anchor.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// One "modified" entry: the two were paired.
    Paired,
    /// One removed and one added entry: two different packages.
    AddedAndRemoved,
}

fn verdict(engine: DiffEngine, old: &Pkg, new: &Pkg) -> Verdict {
    let anchor = Pkg::new("npm", "express", "4.18.2");
    let old_sbom = sbom(&[("anchor".into(), anchor.clone()), ("x".into(), old.clone())]);
    let new_sbom = sbom(&[("anchor".into(), anchor), ("x".into(), new.clone())]);
    let result = diff_with(engine, &old_sbom, &new_sbom);

    let added: Vec<&str> = result
        .components
        .added
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    let removed: Vec<&str> = result
        .components
        .removed
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    if added == [new.name.as_str()] && removed == [old.name.as_str()] {
        return Verdict::AddedAndRemoved;
    }
    assert!(
        added.is_empty() && removed.is_empty(),
        "{} -> {}: unexpected added {added:?} / removed {removed:?}",
        old.name,
        new.name
    );
    Verdict::Paired
}

/// Different packages with similar names. Each was reported as one
/// "modified" component by v0.4.0's default matching; the score it paired at
/// is in the comment. Versions are the ones the packages really had.
fn different_packages() -> Vec<(Pkg, Pkg)> {
    vec![
        // 0.85, on a shared Soundex code alone.
        (
            Pkg::new("npm", "glob", "10.3.0"),
            Pkg::new("npm", "gulp", "4.0.2"),
        ),
        // 0.85: a transposition typosquat.
        (
            Pkg::new("npm", "lodash", "4.17.21"),
            Pkg::new("npm", "lodahs", "1.0.0"),
        ),
        // 0.94: a plural typosquat.
        (
            Pkg::new("npm", "request", "2.88.2"),
            Pkg::new("npm", "requests", "0.3.0"),
        ),
        // 0.94: the 2017 `crossenv` typosquat of `cross-env`.
        (
            Pkg::new("npm", "cross-env", "7.0.3"),
            Pkg::new("npm", "crossenv", "1.0.0"),
        ),
        // 0.86: two plugins of one family.
        (
            Pkg::new("npm", "eslint-plugin-import", "2.29.0"),
            Pkg::new("npm", "eslint-plugin-react", "7.33.0"),
        ),
        // 0.90: two packages of one family, at the same version.
        (
            Pkg::new("npm", "react-dom", "18.2.0"),
            Pkg::new("npm", "react-is", "18.2.0"),
        ),
        // 0.89: two packages of one family.
        (
            Pkg::new("npm", "babel-core", "6.26.3"),
            Pkg::new("npm", "babel-cli", "6.26.0"),
        ),
    ]
}

/// The same package under a changed spelling.
fn renamed_packages() -> Vec<(Pkg, Pkg)> {
    vec![
        // Separator changes.
        (
            Pkg::new("npm", "foo_bar", "1.2.0"),
            Pkg::new("npm", "foo-bar", "1.2.1"),
        ),
        (
            Pkg::new("npm", "lodash.merge", "4.6.2"),
            Pkg::new("npm", "lodash-merge", "4.6.2"),
        ),
        // Case, where the registry ignores it.
        (
            Pkg::new("nuget", "Newtonsoft.Json", "13.0.1"),
            Pkg::new("nuget", "newtonsoft.json", "13.0.3"),
        ),
        // PyPI treats `-`, `_` and `.` as one character.
        (
            Pkg::new("pypi", "python-dateutil", "2.8.2"),
            Pkg::new("pypi", "python_dateutil", "2.9.0"),
        ),
    ]
}

#[test]
fn different_packages_are_never_paired_by_default() {
    for (old, new) in different_packages() {
        assert_eq!(
            verdict(DiffEngine::new(), &old, &new),
            Verdict::AddedAndRemoved,
            "{} and {} are different packages",
            old.name,
            new.name
        );
    }
}

#[test]
fn different_packages_are_never_paired_by_the_strict_preset() {
    for (old, new) in different_packages() {
        let engine = DiffEngine::new().with_fuzzy_config(FuzzyMatchConfig::strict());
        assert_eq!(
            verdict(engine, &old, &new),
            Verdict::AddedAndRemoved,
            "{} and {} are different packages",
            old.name,
            new.name
        );
    }
}

/// The pairs above carry the versions the packages really had. A look-alike
/// copies the version of the package it imitates. Agreeing versions used to
/// add up to 0.10 to the name score, which lifted `request`/`requests` and
/// `cross-env`/`crossenv` (0.93 and 0.94 on the names) over 0.95: the pair
/// was a rename, and the look-alike was not reported as added. Versions now
/// count only between names that reach the threshold by themselves.
#[test]
fn look_alikes_that_copy_the_version_are_never_paired_by_default() {
    let mut paired = Vec::new();
    for (old, mut new) in different_packages() {
        new.version = old.version.clone();
        if verdict(DiffEngine::new(), &old, &new) == Verdict::Paired {
            paired.push(format!("{} -> {}", old.name, new.name));
        }
    }
    assert!(paired.is_empty(), "paired at a copied version: {paired:?}");
}

/// The presets named for strictness and for security never pair two
/// different packages, at the packages' own versions or at a copied one.
///
/// `security-focused` had a threshold of 0.85 on a score that is half the
/// name and half the other fields. A look-alike in the same ecosystem at the
/// same version therefore paired on a name score of 0.80: `lodash`/`lodahs`,
/// which even `balanced` keeps apart, and three more of the pairs above.
#[test]
fn the_strict_and_security_presets_never_pair_different_packages() {
    for preset in ["strict", "strict-multi", "security-focused"] {
        let config = FuzzyMatchConfig::from_preset(preset).expect(preset);
        for copy_version in [false, true] {
            let mut paired = Vec::new();
            for (old, mut new) in different_packages() {
                if copy_version {
                    new.version = old.version.clone();
                }
                let engine = DiffEngine::new().with_fuzzy_config(config.clone());
                if verdict(engine, &old, &new) == Verdict::Paired {
                    paired.push(format!("{} -> {}", old.name, new.name));
                }
            }
            assert!(
                paired.is_empty(),
                "{preset}, copied version: {copy_version}: paired {paired:?}"
            );
        }
    }
}

/// A package whose name does not begin with two ASCII letters is diffed
/// like any other. The search for similar names cut the name's first three
/// characters at the second byte, which is inside a letter of more than one
/// byte: `diff` stopped with a panic whenever such a component had no exact
/// match in the other SBOM.
#[test]
fn a_name_that_does_not_begin_with_ascii_letters_is_diffed() {
    for name in [
        "möbius",
        "zürich-utils",
        "naïve-bayes",
        "ñu",
        "é",
        "日本語-parser",
        "строка",
    ] {
        for ecosystem in ["npm", "pypi"] {
            let old = Pkg::new(ecosystem, name, "1.0.0");
            let new = Pkg::new(ecosystem, "lodash", "4.17.21");
            assert_eq!(
                verdict(DiffEngine::new(), &old, &new),
                Verdict::AddedAndRemoved,
                "{name} ({ecosystem}) removed, lodash added"
            );
            assert_eq!(
                verdict(DiffEngine::new(), &new, &old),
                Verdict::AddedAndRemoved,
                "lodash removed, {name} ({ecosystem}) added"
            );
        }
    }
}

#[test]
fn renamed_packages_stay_paired_under_every_preset() {
    for (old, new) in renamed_packages() {
        for (preset, config) in [
            ("default", None),
            ("strict", Some(FuzzyMatchConfig::strict())),
            ("balanced", Some(FuzzyMatchConfig::balanced())),
            ("permissive", Some(FuzzyMatchConfig::permissive())),
        ] {
            let engine = match config {
                Some(config) => DiffEngine::new().with_fuzzy_config(config),
                None => DiffEngine::new(),
            };
            assert_eq!(
                verdict(engine, &old, &new),
                Verdict::Paired,
                "{} -> {} is one package ({preset} preset)",
                old.name,
                new.name
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Synthetic pair with a known ground truth
// ---------------------------------------------------------------------------

/// xorshift64*: a fixed-seed generator, so the pair is the same on every run
/// and platform without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
}

const ECOSYSTEMS: [(&str, Option<&str>); 5] = [
    ("npm", None),
    ("pypi", None),
    ("cargo", None),
    ("maven", Some("org.example")),
    ("golang", Some("github.com/acme")),
];

const WORDS: [&str; 44] = [
    "core", "util", "http", "json", "yaml", "xml", "crypto", "async", "stream", "parser", "logger",
    "config", "client", "server", "cache", "queue", "router", "codec", "proto", "auth", "token",
    "hash", "tree", "graph", "table", "index", "store", "runtime", "macro", "derive", "sys", "ffi",
    "test", "mock", "bench", "cli", "tui", "net", "io", "fs", "time", "date", "uuid", "lock",
];

/// How synthetic component names are built.
#[derive(Clone, Copy, Debug)]
enum NameShape {
    /// Three words, such as `http-client-cache`.
    Words,
    /// Two words and a serial number, such as `http-client-000417`: many
    /// names one or two characters apart, as in numbered package families.
    Numbered,
}

/// What really changed between the two synthetic SBOMs.
struct Truth {
    removed: BTreeSet<String>,
    added: BTreeSet<String>,
    /// (old name, new name) of the components renamed by changing the first
    /// `-` to `_`.
    renamed: BTreeSet<(String, String)>,
    bumped: usize,
}

struct SyntheticPair {
    old: NormalizedSbom,
    new: NormalizedSbom,
    truth: Truth,
}

/// Hands out component names that are unique in both spellings (as written,
/// and with the first `-` changed to `_`), so a rename never collides with
/// another component.
struct Names {
    shape: NameShape,
    taken: HashSet<String>,
    serial: usize,
}

impl Names {
    fn claim(&mut self, name: &str) -> bool {
        let renamed = name.replacen('-', "_", 1);
        if self.taken.contains(name) || self.taken.contains(&renamed) {
            return false;
        }
        self.taken.insert(name.to_string());
        self.taken.insert(renamed);
        true
    }

    fn last_token(&mut self, rng: &mut Rng) -> String {
        match self.shape {
            NameShape::Words => rng.pick(&WORDS).to_string(),
            NameShape::Numbered => {
                self.serial += 1;
                format!("{:06}", self.serial)
            }
        }
    }

    fn fresh(&mut self, rng: &mut Rng) -> String {
        loop {
            let name = format!(
                "{}-{}-{}",
                rng.pick(&WORDS),
                rng.pick(&WORDS),
                self.last_token(rng)
            );
            if self.claim(&name) {
                return name;
            }
        }
    }

    /// Another member of `name`'s family: the same first two tokens and a
    /// different last one.
    fn sibling(&mut self, rng: &mut Rng, name: &str) -> String {
        let family = name.rsplit_once('-').expect("three tokens").0;
        loop {
            let sibling = format!("{family}-{}", self.last_token(rng));
            if self.claim(&sibling) {
                return sibling;
            }
        }
    }
}

/// A pair of SBOMs of `count` components in five ecosystems. The new one
/// removes about 2% of them, bumps the minor version of 5%, renames 1%, and
/// adds `count / 50` new ones.
///
/// With [`NameShape::Words`], every third removed component also gets a
/// different member of its family added in the same ecosystem (the shape of
/// `babel-cli` appearing as `babel-core` goes): a real removal next to a real
/// addition with a similar name. Numbered names get no such sibling, because
/// there the right answer is not known: `linux-headers-5.15.0-91` giving way
/// to `linux-headers-5.15.0-92` is one package under a versioned name.
fn synthetic_pair(count: usize, with_purl: bool, shape: NameShape) -> SyntheticPair {
    let mut rng = Rng(0x5B0A_7001_D1FF_5EED);
    let mut names = Names {
        shape,
        taken: HashSet::new(),
        serial: 0,
    };
    let package = |rng: &mut Rng, name: String, version: String| {
        let (ecosystem, group) = rng.pick(&ECOSYSTEMS);
        Pkg {
            ecosystem,
            group,
            name,
            version,
            with_purl,
        }
    };

    let mut old_packages = Vec::with_capacity(count);
    for index in 0..count {
        let name = names.fresh(&mut rng);
        let version = format!("{}.{}.{}", rng.below(10), rng.below(31), rng.below(41));
        old_packages.push((format!("ref-{index}"), package(&mut rng, name, version)));
    }

    let mut truth = Truth {
        removed: BTreeSet::new(),
        added: BTreeSet::new(),
        renamed: BTreeSet::new(),
        bumped: 0,
    };
    let mut new_packages = Vec::with_capacity(count);
    let mut removed_packages = Vec::new();
    for (reference, pkg) in &old_packages {
        let roll = rng.below(100);
        let mut pkg = pkg.clone();
        if roll < 2 {
            truth.removed.insert(pkg.name.clone());
            removed_packages.push(pkg);
            continue;
        } else if roll < 7 {
            let mut parts = pkg
                .version
                .split('.')
                .map(str::to_string)
                .collect::<Vec<_>>();
            parts[1] = (parts[1].parse::<u32>().expect("numeric minor") + 1).to_string();
            pkg.version = parts.join(".");
            truth.bumped += 1;
        } else if roll < 8 {
            let renamed = pkg.name.replacen('-', "_", 1);
            truth.renamed.insert((pkg.name.clone(), renamed.clone()));
            pkg.name = renamed;
        }
        new_packages.push((reference.clone(), pkg));
    }
    let mut next_reference = count;
    for _ in 0..(count / 50).max(1) {
        let name = names.fresh(&mut rng);
        truth.added.insert(name.clone());
        new_packages.push((
            format!("ref-{next_reference}"),
            package(&mut rng, name, "1.0.0".to_string()),
        ));
        next_reference += 1;
    }
    if matches!(shape, NameShape::Words) {
        for removed in removed_packages.iter().step_by(3) {
            let name = names.sibling(&mut rng, &removed.name);
            truth.added.insert(name.clone());
            new_packages.push((
                format!("ref-{next_reference}"),
                Pkg {
                    name,
                    version: "1.0.0".to_string(),
                    ..removed.clone()
                },
            ));
            next_reference += 1;
        }
    }
    // Document order must not matter to the matcher.
    for index in (1..new_packages.len()).rev() {
        new_packages.swap(index, rng.below(index as u64 + 1) as usize);
    }

    SyntheticPair {
        old: sbom(&old_packages),
        new: sbom(&new_packages),
        truth,
    }
}

/// The diff's answer measured against the truth.
#[derive(Debug)]
struct Accuracy {
    /// Pairings of two different components.
    false_merges: Vec<(String, String)>,
    /// True renames the diff did not pair.
    missed_renames: Vec<(String, String)>,
    added: usize,
    removed: usize,
}

fn accuracy(pair: &SyntheticPair, config: Option<FuzzyMatchConfig>) -> Accuracy {
    let engine = match config {
        Some(config) => DiffEngine::new().with_fuzzy_config(config),
        None => DiffEngine::new(),
    };
    let result = diff_with(engine, &pair.old, &pair.new);
    let reported: BTreeSet<(String, String)> = renames(&result).into_iter().collect();
    Accuracy {
        false_merges: reported.difference(&pair.truth.renamed).cloned().collect(),
        missed_renames: pair.truth.renamed.difference(&reported).cloned().collect(),
        added: result.components.added.len(),
        removed: result.components.removed.len(),
    }
}

const SYNTHETIC_COMPONENTS: usize = 1500;

const SHAPES: [(NameShape, bool); 4] = [
    (NameShape::Words, true),
    (NameShape::Words, false),
    (NameShape::Numbered, true),
    (NameShape::Numbered, false),
];

/// The default configuration reproduces the ground truth exactly, for both
/// name shapes, with and without PURLs: every rename paired, nothing else
/// paired.
#[test]
fn default_matching_reproduces_the_synthetic_ground_truth() {
    for (shape, with_purl) in SHAPES {
        let pair = synthetic_pair(SYNTHETIC_COMPONENTS, with_purl, shape);
        let case = format!("{shape:?}, with_purl={with_purl}");
        assert!(
            pair.truth.renamed.len() >= 5 && pair.truth.removed.len() >= 10,
            "{case}: the pair exercises renames and removals"
        );
        let measured = accuracy(&pair, None);
        assert!(
            measured.false_merges.is_empty(),
            "{case}: different components were paired: {:?}",
            measured.false_merges
        );
        assert!(
            measured.missed_renames.is_empty(),
            "{case}: renames were not paired: {:?}",
            measured.missed_renames
        );
        assert_eq!(measured.added, pair.truth.added.len(), "{case}");
        assert_eq!(measured.removed, pair.truth.removed.len(), "{case}");
    }
}

/// The suite can see a false pairing: the permissive preset makes some on
/// every shape, and they hide real additions and removals. No preset loses a
/// true rename.
#[test]
fn the_permissive_preset_pairs_different_components() {
    for (shape, with_purl) in SHAPES {
        let pair = synthetic_pair(SYNTHETIC_COMPONENTS, with_purl, shape);
        let case = format!("{shape:?}, with_purl={with_purl}");
        let permissive = accuracy(&pair, Some(FuzzyMatchConfig::permissive()));
        assert!(
            !permissive.false_merges.is_empty(),
            "{case}: expected the permissive preset to pair some different components"
        );
        assert!(
            permissive.added < pair.truth.added.len()
                && permissive.removed < pair.truth.removed.len(),
            "{case}: false pairings hide additions and removals"
        );
        for config in [
            FuzzyMatchConfig::strict(),
            FuzzyMatchConfig::balanced(),
            FuzzyMatchConfig::permissive(),
        ] {
            let threshold = config.threshold;
            let measured = accuracy(&pair, Some(config));
            assert!(
                measured.missed_renames.is_empty(),
                "{case}, threshold {threshold}: renames were not paired: {:?}",
                measured.missed_renames
            );
        }
    }
}

/// Prints false pairings and missed renames for each preset, for tuning a
/// threshold or a scoring change. Not an assertion. Run with:
///
/// ```text
/// cargo test --test pipeline_suite matching_accuracy_tests -- --ignored --nocapture
/// ```
#[test]
#[ignore = "prints measurements; asserts nothing"]
fn print_accuracy_per_preset() {
    for (shape, with_purl) in SHAPES {
        let pair = synthetic_pair(SYNTHETIC_COMPONENTS, with_purl, shape);
        eprintln!(
            "{shape:?}, with_purl={with_purl}: {} renamed, {} removed, {} added, {} bumped",
            pair.truth.renamed.len(),
            pair.truth.removed.len(),
            pair.truth.added.len(),
            pair.truth.bumped
        );
        for (name, config) in all_presets() {
            let measured = accuracy(&pair, Some(config));
            eprintln!(
                "  {name}: {} false pairings, {} missed renames, e.g. {:?}",
                measured.false_merges.len(),
                measured.missed_renames.len(),
                measured.false_merges.iter().take(3).collect::<Vec<_>>()
            );
        }
    }
    for (name, config) in all_presets() {
        let paired = |pairs: Vec<(Pkg, Pkg)>, copy_version: bool| -> Vec<String> {
            pairs
                .into_iter()
                .filter_map(|(old, mut new)| {
                    if copy_version {
                        new.version = old.version.clone();
                    }
                    let engine = DiffEngine::new().with_fuzzy_config(config.clone());
                    (verdict(engine, &old, &new) == Verdict::Paired)
                        .then(|| format!("{}/{}", old.name, new.name))
                })
                .collect()
        };
        eprintln!(
            "{name} (threshold {}): different packages paired {:?}; at a copied version {:?}; renames paired {} of {}",
            config.threshold,
            paired(different_packages(), false),
            paired(different_packages(), true),
            paired(renamed_packages(), false).len(),
            renamed_packages().len()
        );
    }
}

/// Every named preset, as `--fuzzy-preset` takes them.
fn all_presets() -> Vec<(&'static str, FuzzyMatchConfig)> {
    [
        "strict",
        "balanced",
        "permissive",
        "strict-multi",
        "balanced-multi",
        "security-focused",
    ]
    .into_iter()
    .map(|name| (name, FuzzyMatchConfig::from_preset(name).expect(name)))
    .collect()
}
