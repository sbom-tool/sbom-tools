//! Which component versions a `query --version` range covers.
//!
//! The range is written as a semver requirement (`<2.17.0`, `>=1.0, <2.0`,
//! `^1.2`). The versions it is compared with come from every ecosystem, and
//! many are not semver: `2.14`, `2.0-beta9`, `1.2.3.4`, `5.3.9.RELEASE`,
//! `1.1.1k`. A search for the versions below a fix must not leave those out,
//! so a version is compared by what every scheme agrees on: its numbers, and
//! that a pre-release comes before its release.

use std::cmp::Ordering;

use semver::{Comparator, Op, VersionReq};

use crate::model::Ecosystem;

/// A range of versions.
#[derive(Debug, Clone)]
pub(super) struct VersionRange(VersionReq);

impl VersionRange {
    /// The range `filter` stands for, or `None` when it has no operator and
    /// names one version.
    ///
    /// # Errors
    ///
    /// It has an operator and is not a semver requirement.
    pub(super) fn parse(filter: &str) -> Result<Option<Self>, semver::Error> {
        let filter = filter.trim();
        if filter.starts_with(['<', '>', '=', '~', '^']) || filter.contains(',') {
            VersionReq::parse(filter).map(|req| Some(Self(req)))
        } else {
            Ok(None)
        }
    }

    /// Whether `version`, of a component from `ecosystem`, is in the range.
    /// `None` when it does not start with a number (`latest`, a commit hash),
    /// so nothing can be said.
    pub(super) fn contains(&self, version: &str, ecosystem: Option<&Ecosystem>) -> Option<bool> {
        let version = LooseVersion::parse(version, ecosystem)?;
        Some(self.0.comparators.iter().all(|c| version.satisfies(c)))
    }
}

/// A version as a range compares it. Build metadata and suffixes that do not
/// mark a pre-release (`-jre`, `.Final`, `k`, `-4ubuntu1`) are left out: such a
/// version counts as the release with its numbers.
#[derive(Debug, PartialEq, Eq)]
struct LooseVersion {
    /// `1.2.3.4` has four. Missing ones are zero.
    numbers: Vec<u64>,
    /// `[rc, 1]` for `-rc1` and `-rc.1`
    pre_release: Option<Vec<Token>>,
}

/// A part of a suffix. Ordered as semver orders identifiers: a number is lower
/// than a word. Unlike semver's, `rc10` is two parts, so it is above `rc2`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Number(u64),
    Word(String),
}

impl LooseVersion {
    fn parse(version: &str, ecosystem: Option<&Ecosystem>) -> Option<Self> {
        let version = version.trim();
        // The epoch of a Debian, RPM (`1:2.3`) or Python (`1!2.3`) version is
        // not part of the number a range is written against.
        let version = match version.split_once([':', '!']) {
            Some((epoch, rest)) if epoch.bytes().all(|b| b.is_ascii_digit()) => rest,
            _ => version,
        };
        let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
        let version = version.split('+').next().unwrap_or(version);

        let mut numbers = Vec::new();
        let mut suffix = version;
        loop {
            let rest = if numbers.is_empty() {
                suffix
            } else {
                suffix.strip_prefix('.').unwrap_or("")
            };
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                break;
            }
            numbers.push(rest[..digits].parse().ok()?);
            suffix = &rest[digits..];
        }
        if numbers.is_empty() {
            return None;
        }

        let tokens = tokens(suffix);
        // One number with letters right behind it is a version only when it is
        // as plain as `3rc1`; `7f3a2b1` is a commit hash.
        if numbers.len() == 1
            && suffix.starts_with(|c: char| c.is_ascii_alphabetic())
            && !(tokens.len() <= 2 && marks_pre_release(&tokens))
        {
            return None;
        }
        // `~` sorts before everything in Debian and RPM versions, and an npm,
        // Cargo or Go version is semver, where `-` starts a pre-release
        // whatever comes after it. Elsewhere `-` can start a revision or a
        // variant, so the words decide.
        let is_pre_release = !tokens.is_empty()
            && (suffix.starts_with('~')
                || (suffix.starts_with('-') && numbers.len() == 3 && is_semver(ecosystem))
                || marks_pre_release(&tokens));
        Some(Self {
            numbers,
            pre_release: is_pre_release.then_some(tokens),
        })
    }

    /// The order of this version against the bound of `comparator`, whose
    /// missing numbers are zero.
    fn order(&self, bound: &[u64], pre_release: &str) -> Ordering {
        let len = self.numbers.len().max(bound.len());
        self.first_numbers(len, bound).then_with(|| {
            let bound = (!pre_release.is_empty()).then(|| tokens(pre_release));
            match (&self.pre_release, &bound) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(own), Some(bound)) => own.cmp(bound),
            }
        })
    }

    /// The order of the first `len` numbers alone.
    fn first_numbers(&self, len: usize, bound: &[u64]) -> Ordering {
        let at = |numbers: &[u64], i: usize| numbers.get(i).copied().unwrap_or(0);
        (0..len)
            .map(|i| at(&self.numbers, i).cmp(&at(bound, i)))
            .find(|order| order.is_ne())
            .unwrap_or(Ordering::Equal)
    }

    /// `semver`'s meaning of each operator, with a plain order:
    /// `VersionReq::matches` leaves out every pre-release unless the range
    /// names one of the same numbers.
    fn satisfies(&self, comparator: &Comparator) -> bool {
        let bound: Vec<u64> = std::iter::once(comparator.major)
            .chain(comparator.minor)
            .chain(comparator.patch)
            .collect();
        let given = bound.len();
        let order = self.order(&bound, comparator.pre.as_str());
        // `1.2` without a patch stands for every 1.2.x.
        let partial = given < 3;
        let at_least = |fixed: usize| order.is_ge() && self.first_numbers(fixed, &bound).is_eq();
        match comparator.op {
            Op::Less => order.is_lt(),
            Op::GreaterEq => order.is_ge(),
            Op::Greater if partial => self.first_numbers(given, &bound).is_gt(),
            Op::Greater => order.is_gt(),
            Op::LessEq if partial => self.first_numbers(given, &bound).is_le(),
            Op::LessEq => order.is_le(),
            Op::Exact if !partial => order.is_eq(),
            Op::Exact | Op::Wildcard => at_least(given),
            Op::Tilde => at_least(given.min(2)),
            // Up to the next change of the first number that is not zero
            Op::Caret => {
                let first = bound.iter().position(|&n| n != 0);
                at_least(first.map_or(given, |i| i + 1))
            }
            // `Op` is non-exhaustive; the parser makes no other operator.
            _ => false,
        }
    }
}

/// Whether versions of `ecosystem` are semver.
const fn is_semver(ecosystem: Option<&Ecosystem>) -> bool {
    matches!(
        ecosystem,
        Some(
            Ecosystem::Npm
                | Ecosystem::Cargo
                | Ecosystem::Golang
                | Ecosystem::Nuget
                | Ecosystem::Hex
                | Ecosystem::Pub
                | Ecosystem::Swift
                | Ecosystem::CocoaPods
        )
    )
}

/// The numbers and the lower-cased words of `suffix`; what separates them is
/// left out.
fn tokens(suffix: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut rest = suffix;
    while let Some(first) = rest.chars().next() {
        let run = |same: fn(char) -> bool| rest.find(|c| !same(c)).unwrap_or(rest.len());
        let len = if first.is_ascii_digit() {
            let len = run(|c| c.is_ascii_digit());
            tokens.push(Token::Number(rest[..len].parse().unwrap_or(u64::MAX)));
            len
        } else if first.is_alphabetic() {
            let len = run(char::is_alphabetic);
            tokens.push(Token::Word(rest[..len].to_lowercase()));
            len
        } else {
            first.len_utf8()
        };
        rest = &rest[len..];
    }
    tokens
}

/// Whether a suffix marks a pre-release: one of the words the package managers
/// use for it, or Python's and Maven's short forms, a letter and a number
/// (`1.0b2`, `6.0.0-M1`). OpenSSL's `1.1.1b` has no number and is a release.
fn marks_pre_release(tokens: &[Token]) -> bool {
    let word = |token: &Token| {
        matches!(token, Token::Word(word) if matches!(
            word.as_str(),
            "alpha" | "beta" | "milestone" | "rc" | "cr" | "snapshot" | "pre" | "prerelease"
                | "preview" | "dev" | "nightly" | "canary" | "ea"
        ))
    };
    let short = matches!(
        tokens,
        [Token::Word(letter), Token::Number(_), ..]
            if matches!(letter.as_str(), "a" | "b" | "c" | "m")
    );
    short || tokens.iter().any(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains(range: &str, version: &str, ecosystem: Option<Ecosystem>) -> Option<bool> {
        VersionRange::parse(range)
            .expect("a valid range")
            .expect("a range")
            .contains(version, ecosystem.as_ref())
    }

    #[track_caller]
    fn check(range: &str, ecosystem: Option<Ecosystem>, inside: &[&str], outside: &[&str]) {
        for version in inside {
            assert_eq!(
                contains(range, version, ecosystem.clone()),
                Some(true),
                "{version} is in {range}"
            );
        }
        for version in outside {
            assert_eq!(
                contains(range, version, ecosystem.clone()),
                Some(false),
                "{version} is not in {range}"
            );
        }
    }

    /// The search the README opens with. `2.14`, `2.0-beta9` and `2.15.0-rc1`
    /// were left out: the first two are not semver, and `VersionReq::matches`
    /// refuses a pre-release.
    #[test]
    fn a_search_below_the_fix_finds_every_older_version() {
        check(
            "<2.17.0",
            Some(Ecosystem::Maven),
            &[
                "2.14",
                "2.0-beta9",
                "2.15.0-rc1",
                "2.16.0",
                "2",
                "1.2.17",
                "2.17.0-rc1",
            ],
            &[
                "2.17.0",
                "2.17",
                "2.17.1",
                "2.18.0-beta1",
                "3.0.0-alpha1",
                "10.0",
            ],
        );
    }

    #[test]
    fn a_suffix_that_marks_no_pre_release_is_the_release() {
        // Guava's fixed version is 32.0.0-jre, not something below 32.0.0.
        check(
            "<32.0.0",
            Some(Ecosystem::Maven),
            &["31.1-jre", "31.1-android", "32.0.0-M1", "32.0.0-SNAPSHOT"],
            &["32.0.0-jre", "32.0.0.Final", "32.0.0.RELEASE", "32.0.1-jre"],
        );
        check(
            "<=1.1.1",
            None,
            &["1.1.1", "1.1.1k", "1.1.1b", "1.1.0l", "1.1.1-beta2"],
            &["1.1.2", "3.0"],
        );
        check(
            ">=1.2.3",
            Some(Ecosystem::Deb),
            &["1.2.3-4ubuntu1", "1:1.2.3-1", "1.2.3+dfsg-2", "1.10"],
            &["1.2.3~rc1-1", "1.2.2-9"],
        );
        check(
            "<1.0",
            Some(Ecosystem::PyPi),
            &["1.0a1", "1.0b2", "1.0rc1", "1.0.dev3", "0.9.post1"],
            &["1.0.post1", "1.0", "1.0+local"],
        );
    }

    /// In a semver ecosystem `-` starts a pre-release whatever follows it.
    /// The Go toolchain names a commit before v1.2.4 that way.
    #[test]
    fn a_hyphen_starts_a_pre_release_where_versions_are_semver() {
        let pseudo = "v1.2.4-0.20210921155107-089bfa567519";
        check(
            "<1.2.4",
            Some(Ecosystem::Golang),
            &[pseudo, "v1.2.3"],
            &["v1.2.4"],
        );
        check(">=1.2.3", Some(Ecosystem::Golang), &[pseudo], &[]);
        check(
            "<5.0.0",
            Some(Ecosystem::Npm),
            &["5.0.0-0", "5.0.0-foo.1"],
            &["5.0.0"],
        );
        // Python's `-1` is a post-release, an RPM's a build of the release.
        check(">=5.0.0", Some(Ecosystem::PyPi), &["5.0.0-1"], &[]);
        check(">=5.0.0", Some(Ecosystem::Rpm), &["5.0.0-1.el8"], &[]);
    }

    /// Where the version is a full semver release, every operator says what
    /// `VersionReq::matches` says.
    #[test]
    fn releases_match_as_semver_matches_them() {
        let versions = [
            "0.0.0", "0.0.3", "0.0.4", "0.1.0", "0.2.0", "0.2.3", "0.3.0", "1.0.0", "1.2.0",
            "1.2.3", "1.2.4", "1.3.0", "2.0.0", "10.0.0",
        ];
        for bound in ["0", "0.0", "0.0.3", "0.2", "0.2.3", "1", "1.2", "1.2.3"] {
            for op in ["<", "<=", ">", ">=", "=", "~", "^"] {
                let range = format!("{op}{bound}");
                let req = VersionReq::parse(&range).unwrap();
                for version in versions {
                    let expected = req.matches(&semver::Version::parse(version).unwrap());
                    assert_eq!(
                        contains(&range, version, None),
                        Some(expected),
                        "{version} in {range}"
                    );
                }
            }
        }
        check(">=1.0, <2.0", None, &["1.0", "1.9.9"], &["0.9", "2.0"]);
        check(">=1.0, 1.*", None, &["1.7"], &["2.0"]);
    }

    /// A pre-release is in a range when it lies between its ends, and `^` and
    /// `~` do not reach into the next version.
    #[test]
    fn pre_releases_are_ordered_like_other_versions() {
        check("^1.2.3", None, &["1.3.0-rc1"], &["1.2.3-rc1", "2.0.0-rc1"]);
        check(
            "~1.2.3",
            None,
            &["1.2.4-beta"],
            &["1.3.0-beta", "1.2.3-beta"],
        );
        check(">1.2", None, &["1.3.0-rc1"], &["1.2.9", "1.2.0-rc1"]);
        check("<=1.2", None, &["1.2.9", "1.2.0-rc1"], &["1.3.0-rc1"]);
        check(
            "<2.0.0-rc10",
            None,
            &["2.0.0-rc2", "2.0.0-rc.9", "2.0.0-beta11"],
            &["2.0.0-rc10", "2.0.0-RC.10", "2.0.0-rc11", "2.0.0"],
        );
    }

    #[test]
    fn four_numbers_are_compared_as_four() {
        check(
            "<1.2.4",
            None,
            &["1.2.3.4", "1.2.3.99"],
            &["1.2.4.0", "1.2.4.1"],
        );
        check(">1.2.3", None, &["1.2.3.1"], &["1.2.3.0", "1.2.3"]);
        check("=1.2.3", None, &["1.2.3.0", "v1.2.3"], &["1.2.3.1"]);
    }

    #[test]
    fn what_has_no_number_cannot_be_compared() {
        for version in [
            "",
            " ",
            "latest",
            "main",
            "NOASSERTION",
            "7f3a2b1",
            "2b1e5c0",
            "sha256:7f3a",
            "rc1",
            "99999999999999999999999.1",
        ] {
            assert_eq!(contains("<2.0.0", version, None), None, "{version:?}");
        }
        for version in ["3rc1", "9", "2023-01-01", "1x"] {
            let comparable = contains("<9999", version, None);
            assert_eq!(comparable.is_some(), version != "1x", "{version:?}");
        }
    }

    #[test]
    fn a_filter_without_an_operator_names_one_version() {
        for filter in ["1.2.3", "2.0.0-beta.1", "latest", "1.2.*"] {
            assert!(VersionRange::parse(filter).unwrap().is_none(), "{filter}");
        }
        for filter in ["<2.0.0", " >=1.0, <2.0", "^1.2", "~1.2", "=1.2.3"] {
            assert!(VersionRange::parse(filter).unwrap().is_some(), "{filter}");
        }
        for filter in ["<", "<1.1.1k", ">=1.0 <2.0", "<abc"] {
            assert!(VersionRange::parse(filter).is_err(), "{filter}");
        }
    }
}
