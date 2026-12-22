//! Cryptographic downgrades between two CBOMs
//! (`sbom_tools::diff::crypto_regressions`): what the new SBOM's
//! cryptography does worse than the old one's, by the verdicts of the NIST
//! PQC check. The comparison is between the two inventories, so it does not
//! depend on how the diff pairs assets, on their names or on their
//! `bom-ref`s.

use sbom_tools::diff::{CryptoRegression, CryptoRegressionKind, crypto_regressions};
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parse_sbom_str;

/// A CBOM of algorithm assets, one per name, and of protocol assets, one
/// per `(type, version)`. A name written `ECDSA@P-384` is the asset
/// `ECDSA` with that curve declared. `prefix` starts every `bom-ref`, so
/// two CBOMs of the same algorithms share no reference.
fn cbom_with(prefix: &str, algorithms: &[&str], protocols: &[(&str, &str)]) -> NormalizedSbom {
    let mut components = vec![
        r#"{"type": "library", "bom-ref": "lib", "name": "some-library", "version": "1.0"}"#
            .to_string(),
    ];
    for (index, name) in algorithms.iter().enumerate() {
        let (name, curve) = match name.split_once('@') {
            Some((name, curve)) => (name, format!(r#", "curve": "{curve}""#)),
            None => (*name, String::new()),
        };
        components.push(format!(
            r#"{{"type": "cryptographic-asset", "bom-ref": "{prefix}-a{index}", "name": "{name}",
                "cryptoProperties": {{"assetType": "algorithm",
                "algorithmProperties": {{"primitive": "other"{curve}}}}}}}"#
        ));
    }
    for (index, (protocol, version)) in protocols.iter().enumerate() {
        components.push(format!(
            r#"{{"type": "cryptographic-asset", "bom-ref": "{prefix}-p{index}",
                "name": "{protocol} {version}",
                "cryptoProperties": {{"assetType": "protocol",
                "protocolProperties": {{"type": "{protocol}", "version": "{version}"}}}}}}"#
        ));
    }
    let json = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-10-01T00:00:00Z"}},
            "components": [{}]}}"#,
        components.join(",")
    );
    parse_sbom_str(&json).expect("the CBOM parses")
}

fn cbom(prefix: &str, algorithms: &[&str]) -> NormalizedSbom {
    cbom_with(prefix, algorithms, &[])
}

fn regressions(old: &[&str], new: &[&str]) -> Vec<CryptoRegression> {
    crypto_regressions(&cbom("old", old), &cbom("new", new))
}

/// Each regression as `kind: algorithm <- previous`.
fn brief(regressions: &[CryptoRegression]) -> Vec<String> {
    regressions
        .iter()
        .map(|r| {
            format!(
                "{}: {} <- {}",
                r.kind.as_str(),
                r.algorithm,
                r.previous.as_deref().unwrap_or("-")
            )
        })
        .collect()
}

#[test]
fn a_weaker_algorithm_of_the_same_family_is_a_downgrade() {
    for (old, new, expected) in [
        (
            &["AES-256-GCM"][..],
            &["AES-128-GCM"][..],
            "weakened: AES-128 <- AES-256",
        ),
        (
            &["ML-KEM-1024"],
            &["ML-KEM-768"],
            "weakened: ML-KEM-768 <- ML-KEM-1024",
        ),
        (
            &["ML-DSA-87"],
            &["ML-DSA-87", "ML-DSA-44"],
            "weakened: ML-DSA-44 <- ML-DSA-87",
        ),
        (&["SHA-384"], &["SHA-256"], "weakened: SHA-256 <- SHA-384"),
        (
            &["RSA-4096"],
            &["RSA-2048"],
            "weakened: RSA-2048 <- RSA-4096",
        ),
        // A curve the asset declares is the algorithm's size.
        (
            &["ECDSA@P-384"],
            &["ECDSA@P-256"],
            "weakened: EC-P-256 <- EC-P-384",
        ),
        // A hybrid is compared by its post-quantum part.
        (
            &["X25519MLKEM768"],
            &["ML-KEM-512"],
            "weakened: ML-KEM-512 <- X25519 + ML-KEM-768",
        ),
    ] {
        assert_eq!(
            brief(&regressions(old, new)),
            [expected],
            "{old:?} -> {new:?}"
        );
    }
}

/// The sentence names both algorithms and the family. A strength is
/// compared only where both names state one: an `ECDSA` asset that names
/// no curve is not below one that does.
#[test]
fn a_weaker_algorithm_says_what_it_is_weaker_than() {
    let found = regressions(&["RSA-2048", "RSA-4096"], &["RSA-1024"]);
    assert_eq!(brief(&found), ["weakened: RSA-1024 <- RSA-2048"]);
    assert_eq!(
        found[0].detail,
        "RSA-1024 is weaker than RSA-2048, the weakest RSA the old SBOM had"
    );
    // ECDSA, ECDH and a curve of unstated use are one family: an asset
    // that declares its curve is read as "EC-P-384" whichever it is.
    assert!(regressions(&["ECDSA@P-384"], &["ECDSA"]).is_empty());
    assert!(regressions(&["ECDSA"], &["ECDSA@P-256"]).is_empty());
    assert!(regressions(&["ECDSA@P-384"], &["ECDH@P-384", "ECDH"]).is_empty());
    assert_eq!(
        brief(&regressions(&["ECDSA@P-384"], &["ECDH@P-256"])),
        ["weakened: EC-P-256 <- EC-P-384"]
    );
}

#[test]
fn a_new_broken_or_quantum_vulnerable_family_is_a_downgrade() {
    let found = regressions(
        &["ML-KEM-768", "AES-256-GCM"],
        &["ML-KEM-768", "AES-256-GCM", "RSA-2048", "MD5", "SHA-256"],
    );
    assert_eq!(
        brief(&found),
        ["introduced: MD5 <- -", "introduced: RSA-2048 <- -"]
    );
    assert_eq!(
        found[1].detail,
        "RSA-2048 is quantum-vulnerable, and the old SBOM had no RSA"
    );
    assert_eq!(found[1].components, ["RSA-2048"]);
}

/// The downgrade a PQC migration fears: the hybrid is gone and its
/// classical half stays. X25519 is no new algorithm here, so only this
/// kind sees it.
#[test]
fn losing_the_post_quantum_algorithm_is_a_downgrade() {
    let found = regressions(
        &["X25519MLKEM768", "X25519", "AES-256-GCM"],
        &["X25519", "AES-256-GCM"],
    );
    assert_eq!(
        brief(&found),
        ["post_quantum_removed: X25519 <- X25519 + ML-KEM-768"]
    );
    assert_eq!(
        found[0].detail,
        "no post-quantum key establishment is left: the old SBOM had X25519 + ML-KEM-768, and \
         the new one still establishes keys with X25519 (quantum-vulnerable)"
    );

    let found = regressions(
        &["ML-DSA-65", "ECDSA@P-256", "ML-KEM-768"],
        &["ECDSA@P-256", "ML-KEM-768"],
    );
    assert_eq!(
        brief(&found),
        ["post_quantum_removed: EC-P-256 <- ML-DSA-65"]
    );
    assert!(
        found[0].detail.contains("signs with EC-P-256"),
        "{}",
        found[0].detail
    );
}

/// Post-quantum key establishment that goes away together with every
/// quantum-vulnerable one is no downgrade: nothing establishes keys now.
/// And one that is replaced by another post-quantum algorithm is none.
#[test]
fn removing_a_post_quantum_algorithm_is_not_always_a_downgrade() {
    assert!(regressions(&["ML-KEM-768", "AES-256-GCM"], &["AES-256-GCM"]).is_empty());
    assert!(regressions(&["ML-KEM-768", "X25519"], &["ML-KEM-1024", "X25519"]).is_empty());
    assert!(
        regressions(
            &["ML-DSA-65", "ECDSA@P-256"],
            &["SLH-DSA-SHA2-128s", "ECDSA@P-256"]
        )
        .is_empty()
    );
}

#[test]
fn upgrades_and_unchanged_inventories_are_not_downgrades() {
    for (old, new) in [
        (&["AES-128-GCM"][..], &["AES-256-GCM"][..]),
        (&["ECDSA@P-256"], &["ECDSA@P-384"]),
        (&["RSA-2048"], &["RSA-4096"]),
        (&["X25519"], &["X25519MLKEM768"]),
        (
            &["X25519", "ML-KEM-768"],
            &["X25519", "ML-KEM-768", "ML-KEM-1024"],
        ),
        (&["ML-KEM-768"], &["X25519MLKEM768"]),
        // The same algorithms under other names and references.
        (
            &["AES-256-GCM", "RSA-2048", "SHA-1"],
            &["AES-256-CBC", "RSA-2048", "SHA1"],
        ),
        // Safe algorithms of a new family.
        (
            &["AES-256-GCM"],
            &["AES-256-GCM", "SHA-256", "ML-KEM-512", "ChaCha20-Poly1305"],
        ),
        // An HMAC is not measured against a bare hash.
        (&["SHA-384"], &["SHA-384", "HMAC-SHA-256"]),
    ] {
        let found = regressions(old, new);
        assert!(found.is_empty(), "{old:?} -> {new:?}: {:#?}", brief(&found));
    }
}

/// An algorithm the check cannot verify has no standing: nothing is known
/// of it to compare.
#[test]
fn an_unverifiable_algorithm_is_on_neither_side() {
    for new in [
        &["AES-256-GCM", "FooCipher"][..],
        &["AES-256-GCM", "HQC-128"],
        &["AES-256-GCM", "Kyber768"],
        &["AES-256-GCM", "ML-KEM-999"],
    ] {
        let found = regressions(&["AES-256-GCM"], new);
        assert!(found.is_empty(), "{new:?}: {:#?}", brief(&found));
    }
}

/// An SBOM that lists no cryptography does not say it had none.
#[test]
fn nothing_is_compared_with_an_sbom_that_has_no_crypto_asset() {
    assert!(regressions(&[], &["RSA-1024", "MD5"]).is_empty());
    assert!(regressions(&["FooCipher"], &["RSA-1024", "MD5"]).is_empty());
    assert!(regressions(&["RSA-2048"], &[]).is_empty());
}

#[test]
fn a_lower_tls_version_is_a_downgrade() {
    let old = cbom_with("old", &[], &[("tls", "1.3"), ("tls", "TLSv1.3")]);
    let new = cbom_with(
        "new",
        &[],
        &[("tls", "1.3"), ("tls", "1.2"), ("dtls", "1.0")],
    );
    let found = crypto_regressions(&old, &new);
    assert_eq!(brief(&found), ["weakened: TLS 1.2 <- TLS 1.3"]);
    assert_eq!(
        found[0].detail,
        "TLS 1.2 is below TLS 1.3, the lowest TLS version the old SBOM had"
    );
    assert_eq!(found[0].components, ["tls 1.2"]);
    assert!(crypto_regressions(&new, &old).is_empty());
}

/// One entry per algorithm, naming every asset of the new SBOM that
/// carries it, in a stable order: by kind, then by algorithm.
#[test]
fn regressions_are_grouped_by_algorithm_and_ordered() {
    let found = regressions(
        &["AES-256-GCM", "ML-KEM-768", "X25519"],
        &[
            "AES-128-GCM",
            "AES-128-CBC",
            "AES-192-GCM",
            "X25519",
            "DES",
            "RSA-2048",
        ],
    );
    assert_eq!(
        brief(&found),
        [
            "post_quantum_removed: X25519 <- ML-KEM-768",
            "weakened: AES-128 <- AES-256",
            "weakened: AES-192 <- AES-256",
            "introduced: DES <- -",
            "introduced: RSA-2048 <- -",
        ]
    );
    assert_eq!(found[1].components, ["AES-128-GCM", "AES-128-CBC"]);
    assert_eq!(found[0].kind, CryptoRegressionKind::PostQuantumRemoved);
}

/// A lateral move between quantum-vulnerable families is reported as a
/// new family: the tool cannot tell a replacement from an addition.
#[test]
fn a_new_quantum_vulnerable_family_is_reported_even_as_a_replacement() {
    let found = regressions(&["ECDSA@P-384"], &["RSA-3072"]);
    assert_eq!(brief(&found), ["introduced: RSA-3072 <- -"]);
}

/// The diff engine fills the list in on every diff, so the library, the
/// bindings and the watch mode have it as the `diff` command does.
#[test]
fn the_diff_engine_reports_the_downgrades() {
    let old = cbom("old", &["AES-256-GCM", "ML-KEM-1024"]);
    let new = cbom("new", &["AES-128-GCM", "ML-KEM-1024"]);
    let result = sbom_tools::diff::DiffEngine::new()
        .diff(&old, &new)
        .expect("diff");
    assert_eq!(
        brief(&result.crypto_regressions),
        ["weakened: AES-128 <- AES-256"]
    );
    let json = serde_json::to_value(&result).expect("JSON");
    assert_eq!(json["crypto_regressions"][0]["kind"], "weakened");
    // No downgrade, no key: an older reader sees the result it knows.
    let same = sbom_tools::diff::DiffEngine::new()
        .diff(&new, &old)
        .expect("diff");
    assert!(same.crypto_regressions.is_empty());
    let json = serde_json::to_value(&same).expect("JSON");
    assert!(json.get("crypto_regressions").is_none());
}

/// A curve in the name orders elliptic-curve algorithms as a declared one
/// does.
#[test]
fn a_curve_in_the_name_is_compared() {
    assert_eq!(
        brief(&regressions(&["ECDSA-P384"], &["ECDSA-P256"])),
        ["weakened: ECDSA-P-256 <- ECDSA-P-384"]
    );
    assert!(regressions(&["ECDSA-P256"], &["ECDH-secp384r1"]).is_empty());
}
