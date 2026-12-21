//! The algorithm-name classifier reads text from the SBOM: a component
//! name, a `bom-ref`. Its time must grow with the length of that text, not
//! with its square.
//!
//! A name that no separator breaks up was tried at every split, as the two
//! halves of a glued hybrid ("X25519MLKEM768"), and each try reads the whole
//! name again. A name of 64,000 characters took four seconds in an optimised
//! build, one of a megabyte a quarter of an hour, and `quality`, `view` and
//! the compliance checks classify every such name of a CBOM.

use std::sync::mpsc;
use std::time::Duration;

use sbom_tools::model::{
    AlgorithmClass, classify_algorithm_names, classify_algorithm_names_guarded,
};

/// The classes found in `name`, or `None` when the classifier is still at
/// work after `limit`.
fn classes_within(name: String, limit: Duration) -> Option<Vec<AlgorithmClass>> {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let mut classes: Vec<AlgorithmClass> = classify_algorithm_names(&name)
            .into_iter()
            .map(|m| m.class)
            .collect();
        classes.extend(
            classify_algorithm_names_guarded(&name)
                .into_iter()
                .map(|m| m.class),
        );
        let _ = done.send(classes);
    });
    result.recv_timeout(limit).ok()
}

#[test]
fn a_long_name_takes_time_in_proportion_to_its_length() {
    // Half a megabyte each. Before the cap the first three needed minutes
    // even in an optimised build; they take a fraction of a second now, so
    // the limit is far from both.
    let length = 500_000;
    let shapes = [
        ("one token", "A".repeat(length)),
        ("an algorithm repeated", "X25519".repeat(length / 6)),
        ("digits", "7".repeat(length)),
        ("glued with", "SHA256WITH".repeat(length / 10)),
        ("many short tokens", "ab-".repeat(length / 3)),
        ("many algorithms", "X25519MLKEM768 ".repeat(length / 15)),
    ];
    for (shape, name) in shapes {
        assert!(
            classes_within(name, Duration::from_secs(20)).is_some(),
            "{shape}: {length} characters were not classified in 20 seconds"
        );
    }
}

/// The cap is on the length of one glued token, far above any two
/// algorithm names: the glued hybrids are read as before.
#[test]
fn glued_hybrids_are_still_read() {
    for name in [
        "X25519MLKEM768",
        "MLKEM768X25519",
        "RSA3072MLDSA65",
        "mlkem1024secp384r1",
        "MLKEM1024brainpoolP384r1",
        "secp521r1MLDSA87",
        "lib-X25519MLKEM768-provider",
    ] {
        let classes: Vec<AlgorithmClass> = classify_algorithm_names(name)
            .into_iter()
            .map(|m| m.class)
            .collect();
        assert_eq!(classes, [AlgorithmClass::Hybrid], "{name}");
    }
}

/// A long token names no algorithm; the algorithms beside it are still found.
#[test]
fn a_long_token_does_not_hide_the_algorithms_beside_it() {
    let blob = "0123456789abcdef".repeat(64);
    let name = format!("{blob}-X25519MLKEM768-{blob}");
    let classes: Vec<AlgorithmClass> = classify_algorithm_names(&name)
        .into_iter()
        .map(|m| m.class)
        .collect();
    assert_eq!(classes, [AlgorithmClass::Hybrid]);
}

/// A brainpool curve glued before the post-quantum part is the hybrid it is
/// when glued after it. Every token that began with "brainpool" was read as
/// the curve, so "brainpoolP384r1MLKEM1024" was classical elliptic-curve
/// cryptography and its ML-KEM half was lost.
#[test]
fn a_brainpool_curve_glued_before_the_post_quantum_part_is_a_hybrid() {
    let read = |name: &str| -> Vec<(AlgorithmClass, String)> {
        classify_algorithm_names(name)
            .into_iter()
            .map(|m| (m.class, m.label()))
            .collect()
    };

    for (curve, post_quantum) in [
        ("brainpoolP384r1", "MLKEM1024"),
        ("brainpoolP256r1", "MLKEM768"),
        ("brainpoolP512r1", "MLDSA87"),
        ("BRAINPOOLP384T1", "mlkem1024"),
    ] {
        let curve_first = read(&format!("{curve}{post_quantum}"));
        assert_eq!(
            curve_first
                .iter()
                .map(|(class, _)| *class)
                .collect::<Vec<_>>(),
            [AlgorithmClass::Hybrid],
            "{curve}{post_quantum}: {curve_first:?}"
        );
        assert_eq!(
            curve_first,
            read(&format!("{post_quantum}{curve}")),
            "the order of the two parts does not change the hybrid"
        );
    }

    // The curves of RFC 5639 on their own, and their TLS 1.3 names
    // (RFC 8734), are classical elliptic-curve cryptography as before.
    for name in [
        "brainpoolP160r1",
        "brainpoolP192t1",
        "brainpoolP224r1",
        "brainpoolP256r1",
        "brainpoolP320t1",
        "brainpoolP384r1",
        "brainpoolP512t1",
        "brainpoolP256r1tls13",
        "brainpool",
    ] {
        let classes: Vec<AlgorithmClass> = read(name).into_iter().map(|(class, _)| class).collect();
        assert_eq!(
            classes,
            [AlgorithmClass::ClassicalQuantumVulnerable],
            "{name}"
        );
    }

    // A word that only begins like one names no algorithm.
    for name in ["brainpooling", "brainpoolP384r1x"] {
        assert_eq!(read(name), [], "{name}");
    }
}
