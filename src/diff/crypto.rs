//! Cryptographic downgrades between two CBOMs.
//!
//! A diff of two CBOMs lists crypto assets as components that came and
//! went. This reads the same two inventories for what the change means:
//! whether the new SBOM's cryptography is worse than the old one's.
//!
//! The comparison is between the inventories, not between matched assets:
//! an asset renamed from `AES-256-GCM` to `AES-128-GCM` is one asset
//! removed and one added, and a CBOM generator may give every asset a new
//! `bom-ref` on each run. So each side is reduced to the algorithms it
//! uses, each read as the NIST PQC check reads it
//! ([`AlgorithmStanding`]), and the two sets are compared family by
//! family.
//!
//! They are compared twice: with what the protocols name, and by the
//! algorithm assets alone. The second finds what the first would hide, such
//! as an asset for an algorithm that only a protocol of the old SBOM named. `diff` therefore calls a change a downgrade exactly when
//! `validate --standard pqc` thinks less of the new algorithm.

use std::collections::BTreeMap;

use super::result::{CryptoRegression, CryptoRegressionKind};
use crate::model::{ComponentType, NormalizedSbom};
use crate::quality::{AlgorithmStanding, QuantumPosture, protocol_uses, tls_version_of};

/// The cryptographic downgrades from `old` to `new`, in a stable order: by
/// kind, then by algorithm.
///
/// - [`CryptoRegressionKind::PostQuantumRemoved`]: `old` had a post-quantum
///   algorithm for key establishment (or for signatures), `new` has none,
///   and `new` still establishes keys (or signs) with a quantum-vulnerable
///   one. A hybrid counts as post-quantum.
/// - [`CryptoRegressionKind::Weakened`]: `new` uses an algorithm below the
///   weakest of its family in `old`: a worse posture (RSA-1024 where the
///   weakest was RSA-2048), or the same posture and a lower strength
///   (AES-128 where it was AES-256, ML-KEM-768 where it was ML-KEM-1024).
///   Also a TLS or DTLS version below the lowest `old` had.
/// - [`CryptoRegressionKind::Introduced`]: `new` uses a broken or
///   quantum-vulnerable algorithm of a family `old` did not have.
///
/// An algorithm the check cannot verify (unknown, a parameter set its
/// standard does not define, no standard as named) is on neither side:
/// nothing is known of it to compare. And when `old` has no algorithm or
/// TLS asset to compare with, the result is empty: an SBOM that lists no
/// cryptography does not say it had none.
#[must_use]
pub fn crypto_regressions(old: &NormalizedSbom, new: &NormalizedSbom) -> Vec<CryptoRegression> {
    let mut regressions = between(&Inventory::of(old, true), &Inventory::of(new, true));
    // What the assets alone show and the protocols did not already report.
    for found in between(&Inventory::of(old, false), &Inventory::of(new, false)) {
        if !regressions.iter().any(|reported| covers(reported, &found)) {
            regressions.push(found);
        }
    }
    regressions.sort_by(|a, b| (a.kind, &a.algorithm).cmp(&(b.kind, &b.algorithm)));
    regressions
}

/// The downgrades from one inventory to another.
fn between(old: &Inventory<'_>, new: &Inventory<'_>) -> Vec<CryptoRegression> {
    if old.is_empty() {
        return Vec::new();
    }
    let mut regressions = Vec::new();
    post_quantum_removed(old, new, &mut regressions);
    for (family, used) in &new.families {
        match old.families.get(family) {
            Some(before) => weakened(family, before, used, &mut regressions),
            None => introduced(family, used, &mut regressions),
        }
    }
    lower_tls_versions(old, new, &mut regressions);
    regressions
}

/// Whether `reported` already says what `found` says: it names every
/// algorithm of `found`, and both are about removed post-quantum
/// cryptography or neither is.
fn covers(reported: &CryptoRegression, found: &CryptoRegression) -> bool {
    let removed = |r: &CryptoRegression| r.kind == CryptoRegressionKind::PostQuantumRemoved;
    removed(reported) == removed(found)
        && found
            .algorithm
            .split(", ")
            .all(|name| reported.algorithm.split(", ").any(|other| other == name))
}

/// An algorithm of an inventory, and the asset that names it.
struct Used<'a> {
    standing: AlgorithmStanding,
    asset: &'a str,
}

/// The TLS or DTLS versions an SBOM's protocol assets state, each with the
/// asset's name.
type Versions<'a> = Vec<((u32, u32), &'a str)>;

/// What one SBOM's crypto assets say it uses.
struct Inventory<'a> {
    /// Per family ([`AlgorithmStanding::family`]): its algorithms, in the
    /// order of the inventory.
    families: BTreeMap<String, Vec<Used<'a>>>,
    /// Per protocol ("TLS", "DTLS"): the versions its assets state.
    tls: BTreeMap<&'static str, Versions<'a>>,
}

impl<'a> Inventory<'a> {
    /// What the assets of `sbom` say it uses, and with `protocols` what its
    /// protocols name as well.
    fn of(sbom: &'a NormalizedSbom, protocols: bool) -> Self {
        let mut families: BTreeMap<String, Vec<Used<'a>>> = BTreeMap::new();
        let mut tls: BTreeMap<&'static str, Versions<'a>> = BTreeMap::new();
        for component in sbom.components.values() {
            if component.component_type != ComponentType::Cryptographic {
                continue;
            }
            let asset = component.name.as_str();
            if let Some(standing) = AlgorithmStanding::of_asset(component) {
                families
                    .entry(standing.family.clone())
                    .or_default()
                    .push(Used { standing, asset });
            } else if let Some((protocol, version)) = tls_version_of(component) {
                tls.entry(protocol).or_default().push((version, asset));
            }
        }
        for (standing, asset) in protocols.then(|| protocol_uses(sbom)).into_iter().flatten() {
            families
                .entry(standing.family.clone())
                .or_default()
                .push(Used { standing, asset });
        }
        Self { families, tls }
    }

    fn is_empty(&self) -> bool {
        self.families.is_empty() && self.tls.is_empty()
    }

    fn algorithms(&self) -> impl Iterator<Item = &Used<'a>> {
        self.families.values().flatten()
    }
}

/// A posture as a rank: the higher, the better.
const fn rank(posture: QuantumPosture) -> u8 {
    match posture {
        QuantumPosture::Broken => 0,
        // An unverified algorithm has no standing, so none is ranked.
        QuantumPosture::Vulnerable | QuantumPosture::Unverified => 1,
        QuantumPosture::Safe => 2,
    }
}

const fn posture_words(posture: QuantumPosture) -> &'static str {
    match posture {
        QuantumPosture::Broken => "broken or disallowed",
        QuantumPosture::Vulnerable => "quantum-vulnerable",
        QuantumPosture::Unverified => "not verifiable",
        QuantumPosture::Safe => "not quantum-vulnerable",
    }
}

/// The distinct labels of `used`, each with the assets that name it, in
/// the order they first appear.
fn by_label<'u, 'a: 'u>(
    used: impl IntoIterator<Item = &'u Used<'a>>,
) -> Vec<(&'u AlgorithmStanding, Vec<String>)> {
    let mut labels: Vec<(&AlgorithmStanding, Vec<String>)> = Vec::new();
    for entry in used {
        let position = labels
            .iter()
            .position(|(standing, _)| standing.label == entry.standing.label);
        let assets = match position {
            Some(position) => &mut labels[position].1,
            None => {
                labels.push((&entry.standing, Vec::new()));
                &mut labels.last_mut().expect("just pushed").1
            }
        };
        if !assets.iter().any(|name| name == entry.asset) {
            assets.push(entry.asset.to_string());
        }
    }
    labels
}

fn joined(labels: &[(&AlgorithmStanding, Vec<String>)]) -> String {
    let labels: Vec<&str> = labels.iter().map(|(s, _)| s.label.as_str()).collect();
    labels.join(", ")
}

/// The weakest algorithm of a family: the worst posture, and among those
/// the lowest strength that is stated.
fn weakest<'u>(used: &'u [Used<'_>]) -> Option<&'u AlgorithmStanding> {
    let worst = used.iter().map(|u| rank(u.standing.posture)).min()?;
    let of_worst = || {
        used.iter()
            .map(|u| &u.standing)
            .filter(move |s| rank(s.posture) == worst)
    };
    of_worst()
        .filter(|s| s.strength.is_some())
        .min_by_key(|s| s.strength)
        .or_else(|| of_worst().next())
}

/// The algorithms of `used` below `floor`, the weakest of the family in
/// the old SBOM.
fn weakened(family: &str, before: &[Used<'_>], used: &[Used<'_>], out: &mut Vec<CryptoRegression>) {
    let Some(floor) = weakest(before) else {
        return;
    };
    let below = used.iter().filter(|u| {
        let now = &u.standing;
        match rank(now.posture).cmp(&rank(floor.posture)) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Equal => {
                matches!((now.strength, floor.strength), (Some(n), Some(f)) if n < f)
            }
            std::cmp::Ordering::Greater => false,
        }
    });
    for (now, components) in by_label(below) {
        let detail = if rank(now.posture) < rank(floor.posture) {
            format!(
                "{} is {}, where the weakest {family} the old SBOM had was {} ({})",
                now.label,
                posture_words(now.posture),
                floor.label,
                posture_words(floor.posture)
            )
        } else {
            format!(
                "{} is weaker than {}, the weakest {family} the old SBOM had",
                now.label, floor.label
            )
        };
        out.push(CryptoRegression {
            kind: CryptoRegressionKind::Weakened,
            algorithm: now.label.clone(),
            previous: Some(floor.label.clone()),
            detail,
            components,
        });
    }
}

/// The broken and quantum-vulnerable algorithms of a family the old SBOM
/// did not have.
fn introduced(family: &str, used: &[Used<'_>], out: &mut Vec<CryptoRegression>) {
    let failing = used.iter().filter(|u| {
        matches!(
            u.standing.posture,
            QuantumPosture::Broken | QuantumPosture::Vulnerable
        )
    });
    for (now, components) in by_label(failing) {
        out.push(CryptoRegression {
            kind: CryptoRegressionKind::Introduced,
            algorithm: now.label.clone(),
            previous: None,
            detail: format!(
                "{} is {}, and the old SBOM had no {family}",
                now.label,
                posture_words(now.posture)
            ),
            components,
        });
    }
}

/// Post-quantum key establishment, or post-quantum signatures, that the
/// old SBOM had and the new one has not, while the new one still uses a
/// quantum-vulnerable algorithm for the same purpose.
fn post_quantum_removed(old: &Inventory<'_>, new: &Inventory<'_>, out: &mut Vec<CryptoRegression>) {
    for (establishes_keys, purpose, verb) in [
        (true, "key establishment", "establishes keys"),
        (false, "signature", "signs"),
    ] {
        let post_quantum = |inventory: &Inventory<'_>| {
            let safe: Vec<&Used<'_>> = inventory
                .algorithms()
                .filter(|u| {
                    u.standing.post_quantum
                        && u.standing.posture == QuantumPosture::Safe
                        && u.standing.establishes_keys == establishes_keys
                })
                .collect();
            joined(&by_label(safe))
        };
        let had = post_quantum(old);
        if had.is_empty() || !post_quantum(new).is_empty() {
            continue;
        }
        let still = by_label(new.algorithms().filter(|u| {
            u.standing.posture == QuantumPosture::Vulnerable
                && u.standing.establishes_keys == establishes_keys
        }));
        if still.is_empty() {
            continue;
        }
        let algorithm = joined(&still);
        let mut components: Vec<String> = Vec::new();
        for name in still.into_iter().flat_map(|(_, names)| names) {
            if !components.contains(&name) {
                components.push(name);
            }
        }
        out.push(CryptoRegression {
            kind: CryptoRegressionKind::PostQuantumRemoved,
            detail: format!(
                "no post-quantum {purpose} is left: the old SBOM had {had}, and the new one \
                 still {verb} with {algorithm} (quantum-vulnerable)"
            ),
            algorithm,
            previous: Some(had),
            components,
        });
    }
}

/// TLS and DTLS versions below the lowest the old SBOM had.
fn lower_tls_versions(old: &Inventory<'_>, new: &Inventory<'_>, out: &mut Vec<CryptoRegression>) {
    for (protocol, versions) in &new.tls {
        let Some(lowest) = old
            .tls
            .get(protocol)
            .and_then(|before| before.iter().map(|(version, _)| *version).min())
        else {
            continue;
        };
        let mut lower: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
        for (version, asset) in versions {
            if *version < lowest {
                let assets = lower.entry(*version).or_default();
                if !assets.iter().any(|name| name == asset) {
                    assets.push((*asset).to_string());
                }
            }
        }
        let shown = |(major, minor): (u32, u32)| format!("{protocol} {major}.{minor}");
        for (version, components) in lower {
            out.push(CryptoRegression {
                kind: CryptoRegressionKind::Weakened,
                algorithm: shown(version),
                previous: Some(shown(lowest)),
                detail: format!(
                    "{} is below {}, the lowest {protocol} version the old SBOM had",
                    shown(version),
                    shown(lowest)
                ),
                components,
            });
        }
    }
}
