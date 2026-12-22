//! The names CycloneDX gives algorithms. The CycloneDX 1.7 cryptography
//! registry (`cryptography-defs.json`, vendored unmodified under
//! `tests/fixtures/cyclonedx-spec/1.7/`) lists, per algorithm family, the
//! patterns a CBOM generator builds an algorithm's name from
//! ("RSA-PSS[-{digestAlgorithm}][-{saltLength}][-{keyLength}]"). A name
//! built that way reads as the algorithm it names.
//!
//! The defects this file was written for were found by running the tool on
//! CBOMs of other generators: the official CycloneDX example names an RSA
//! signature "RSA-PKCS1-1.5-SHA256-2048", which read as "RSA-1" (the
//! version of PKCS #1 taken for a key size) and so contradicted the
//! 2048-bit key that refers to it.

use crate::clock::checker;
use sbom_tools::model::{AlgorithmClass, AlgorithmClassification, PqcKind, classify_algorithm};
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::ComplianceLevel;

/// The reading of an asset that declares `family` and is named `name`, as
/// a generator following the registry writes it.
fn declared(family: &str, name: &str) -> AlgorithmClassification {
    classify_algorithm(Some(family), Some(name), None, None, None)
}

/// The reading of an asset that has a name and nothing else.
fn named(name: &str) -> AlgorithmClassification {
    classify_algorithm(None, Some(name), None, None, None)
}

#[test]
fn the_version_of_pkcs1_is_no_key_size() {
    for name in [
        "RSA-PKCS1-1.5",
        "RSA-PKCS1-1.5-SHA512",
        "RSASSA-PKCS1-1.5-SHA256",
        "RSAES-PKCS1-1.5",
        "RSASSA-PKCS1-v1_5",
        "RSAES-PKCS1-v1.5",
    ] {
        assert_eq!(named(name).label(), "RSA", "{name}");
        assert_eq!(declared("RSASSA-PKCS1", name).label(), "RSA", "{name}");
    }
}

#[test]
fn an_rsa_scheme_name_ends_with_its_key_length() {
    for (name, label) in [
        ("RSA-PKCS1-1.5-SHA512-2048", "RSA-2048"),
        ("RSA-PKCS1-1.5-2048", "RSA-2048"),
        ("RSA-PKCS1-1.5-SHA-256-3072", "RSA-3072"),
        ("RSA-PSS-SHA512-32-2048", "RSA-2048"),
        ("RSA-PSS-SHA384-48-4096", "RSA-4096"),
        ("RSA-OAEP-SHA256-MGF1-2048", "RSA-2048"),
        ("RSA-OAEP-SHA256-MGF1-SHA256-3072", "RSA-3072"),
        ("RSA-OAEP-3072", "RSA-3072"),
        ("RSA-2048", "RSA-2048"),
        // A salt length and a digest size are no key length.
        ("RSA-PSS-SHA256-32", "RSA"),
        ("RSA-PSS-SHA256", "RSA"),
        ("RSA-SHA-512", "RSA"),
        ("RSA-PSS-SHA3-384", "RSA"),
        ("SHA512withRSA", "RSA"),
        // Something else between the scheme and the number: not its size.
        ("RSA-AES-256-KEYWRAP-4096", "RSA"),
    ] {
        assert_eq!(named(name).label(), label, "{name}");
    }
    assert_eq!(
        declared("RSASSA-PSS", "RSA-PSS-SHA512-32-2048").label(),
        "RSA-2048"
    );
}

/// `parameterSetIdentifier` on an RSA signature is written by more than
/// one generator as the size of the digest ("512" beside SHA-512): the
/// official CycloneDX example does, and so does cbomkit-theia. It is the
/// key size only when no digest of that size is named beside it.
#[test]
fn a_digest_size_declared_as_the_parameter_set_is_not_the_rsa_key_size() {
    let sha512_rsa = Some("1.2.840.113549.1.1.13");
    // The official CycloneDX example (bom-examples, CBOM/Algorithm).
    let official = classify_algorithm(
        Some("RSASSA-PKCS1"),
        Some("RSA-PKCS1-1.5-SHA512-2048"),
        sha512_rsa,
        Some("512"),
        None,
    );
    assert_eq!(official.label(), "RSA-2048");
    // cbomkit-theia: no family, the same OID.
    let theia = classify_algorithm(None, Some("SHA512withRSA"), sha512_rsa, Some("512"), None);
    assert_eq!(theia.label(), "RSA");
    // A key that is 512 bits long keeps its size.
    for (family, name) in [
        ("RSA", "RSA-512"),
        ("RSASSA-PKCS1", "signing key"),
        ("RSA", "RSA"),
    ] {
        let weak = classify_algorithm(Some(family), Some(name), None, Some("512"), None);
        assert_eq!(weak.label(), "RSA-512", "{family} / {name}");
    }
    // And a stated key size beside a digest of another size is the key's.
    let sized = classify_algorithm(
        Some("RSASSA-PKCS1"),
        Some("RSA-PKCS1-1.5-SHA256"),
        None,
        Some("3072"),
        None,
    );
    assert_eq!(sized.label(), "RSA-3072");
}

#[test]
fn a_named_group_sizes_the_diffie_hellman_it_follows() {
    for (name, label) in [
        ("FFDHE-ffdhe3072", "DH-3072"),
        ("FFDH-modp2048", "DH-2048"),
        ("DH-ffdhe4096", "DH-4096"),
        ("FFDHE", "DH"),
    ] {
        assert_eq!(named(name).label(), label, "{name}");
        assert_eq!(declared("FFDH", name).label(), label, "{name}");
    }
}

#[test]
fn a_prehash_slh_dsa_named_with_its_digest_is_slh_dsa() {
    for (name, label) in [
        ("HashSLH-DSA-SHA2-128s-SHA256", "HashSLH-DSA-SHA2-128s"),
        ("HashSLH-DSA-SHAKE-256f-SHAKE256", "HashSLH-DSA-SHAKE-256f"),
        ("HashSLH-DSA-SHAKE-256f", "HashSLH-DSA-SHAKE-256f"),
    ] {
        for cls in [named(name), declared("SLH-DSA", name)] {
            assert_eq!(
                cls.class,
                AlgorithmClass::PostQuantum(PqcKind::SlhDsa),
                "{name}"
            );
            assert_eq!(cls.label(), label, "{name}");
        }
    }
}

/// CycloneDX has one family, "GOST", for the signature (GOST R 34.10), the
/// hash (GOST R 34.11) and the block cipher (GOST 28147-89, which the
/// registry spells "GOST38147"): the name says which. Read by the family
/// alone, the hash and the cipher were quantum-vulnerable signatures.
#[test]
fn the_gost_family_is_the_algorithm_its_name_says() {
    const QV: AlgorithmClass = AlgorithmClass::ClassicalQuantumVulnerable;
    for (name, class) in [
        ("GOSTR3410", QV),
        ("GOSTR3411", AlgorithmClass::OtherHash),
        ("GOSTR3411_HMAC", AlgorithmClass::OtherHash),
        ("GOST38147", AlgorithmClass::Symmetric),
        ("GOST38147-CBC-PKCS7", AlgorithmClass::Symmetric),
        ("GOST38147_MAC", AlgorithmClass::Symmetric),
        ("GOST28147", AlgorithmClass::Symmetric),
        ("GOST 28147-89", AlgorithmClass::Symmetric),
    ] {
        assert_eq!(named(name).class, class, "{name}");
        assert_eq!(declared("GOST", name).class, class, "GOST / {name}");
    }
    // The family alone, or beside a name that says nothing, stays the
    // signature: what "GOST" most often means.
    assert_eq!(declared("GOST", "signing").class, QV);
    // A hash or cipher named beside what signs or agrees keys does not
    // stand for the whole.
    for name in [
        "GOSTR3411-with-GOSTR3410",
        "id-GostR3411-94-with-GostR3410-2001",
        "GOSTR3411-GOSTR3410-2012",
        "GOSTR3411_2012_256-GOSTR3410",
        "Streebog-GOSTR3410",
        "GOSTR3411withGOSTR3410",
        "GOSTR3411-with-ECGOST",
        "GOSTR3411-ECGOST",
        "Magma-wrap-GOSTR3410-2012",
        "VKO-GOSTR3411-2012-256",
    ] {
        assert_eq!(declared("GOST", name).class, QV, "GOST / {name}");
    }
}

#[test]
fn the_sp_800_185_functions_and_tuak_are_classified_by_name() {
    for name in [
        "TupleHashXOF128",
        "TupleHashXOF256",
        "ParallelHashXOF128",
        "ParallelHashXOF256",
        "KMACXOF128",
        "KMACXOF256",
        // The registry's spelling of TUAK.
        "TUAC",
        "TUAC-MAC",
    ] {
        assert_eq!(named(name).class, AlgorithmClass::Sha3, "{name}");
    }
}

/// CycloneDX has one family, "XMSS", for XMSS and XMSS^MT. An XMSS^MT
/// named with its parameter set keeps the set: without it the asset names
/// no parameter set to hold against SP 800-208.
#[test]
fn an_xmss_mt_under_the_family_xmss_keeps_its_parameter_set() {
    let cls = declared("XMSS", "XMSSMT-SHA2_20/2_256");
    assert_eq!(cls.class, AlgorithmClass::PostQuantum(PqcKind::XmssMt));
    assert_eq!(cls.label(), named("XMSSMT-SHA2_20/2_256").label());
    assert_eq!(cls.label(), "XMSS^MT-SHA2_20_2_256");
}

/// The shape of the official CycloneDX example (bom-examples,
/// CBOM/Protocol): a 2048-bit RSA public key whose algorithm is named
/// "RSA-PKCS1-1.5-SHA256-2048". The key and its algorithm agree.
#[test]
fn an_rsa_key_agrees_with_its_registry_named_algorithm() {
    let json = r#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {"timestamp": "2026-10-01T00:00:00Z"},
        "components": [
            {"type": "cryptographic-asset", "bom-ref": "alg", "name": "RSA-PKCS1-1.5-SHA256-2048",
             "cryptoProperties": {"assetType": "algorithm", "oid": "1.2.840.113549.1.1.11",
                "algorithmProperties": {"algorithmFamily": "RSASSA-PKCS1", "primitive": "signature",
                    "cryptoFunctions": ["sign", "verify"]}}},
            {"type": "cryptographic-asset", "bom-ref": "key", "name": "RSA-2048",
             "cryptoProperties": {"assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "public-key", "state": "active",
                    "size": 2048, "algorithmRef": "alg"}}}]}"#;
    let sbom = parse_sbom_str(json).expect("the CBOM parses");
    for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
        let result = checker(level).check(&sbom);
        let on_key: Vec<_> = result
            .violations
            .iter()
            .filter(|v| v.message.contains("declares a size"))
            .map(|v| v.message.as_str())
            .collect();
        assert!(on_key.is_empty(), "{level:?}: {on_key:?}");
        assert!(
            result
                .violations
                .iter()
                .any(|v| v.message.contains("(RSA-2048)")),
            "{level:?}: the algorithm is RSA-2048: {:?}",
            result
                .violations
                .iter()
                .map(|v| &v.message)
                .collect::<Vec<_>>()
        );
    }
}

/// cbomkit and the CycloneDX examples build a `bom-ref` from the name and
/// the OID ("crypto/algorithm/sha512-rsa@1.2.840.113549.1.1.13"). When a
/// reference dangles, its text is all there is to read, and the first arc
/// of the OID is no key size: it read as "RSA-1".
#[test]
fn an_object_identifier_inside_a_name_is_no_size() {
    for (name, label) in [
        ("crypto/algorithm/sha512-rsa@1.2.840.113549.1.1.13", "RSA"),
        ("crypto/algorithm/rsa-2048@1.2.840.113549.1.1.1", "RSA-2048"),
        (
            "crypto/algorithm/aes-256-gcm@2.16.840.1.101.3.4.1.46",
            "AES-256",
        ),
        ("crypto/algorithm/ecdh-curve25519@1.3.132.1.12", "ECDH"),
        ("RSA (1.2.840.113549.1.1.1)", "RSA"),
        ("ML-KEM 2.16.840.1.101.3.4.4.3", "ML-KEM"),
        // A version or a size written with dots is no object identifier.
        ("RSA-PKCS1-1.5-2048", "RSA-2048"),
        ("AES 256", "AES-256"),
    ] {
        assert_eq!(named(name).label(), label, "{name}");
    }
}

/// The shape of cbomkit-theia's test CBOM: a certificate whose
/// `signatureAlgorithmRef` matches no asset.
#[test]
fn a_dangling_signature_reference_is_read_without_its_oid() {
    let json = r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"timestamp": "2026-10-01T00:00:00Z"},
        "components": [
            {"type": "cryptographic-asset", "bom-ref": "cert", "name": "example.com",
             "cryptoProperties": {"assetType": "certificate",
                "certificateProperties": {"subjectName": "CN = example.com",
                    "notValidBefore": "2026-01-01T00:00:00Z",
                    "notValidAfter": "2027-01-01T00:00:00Z",
                    "signatureAlgorithmRef":
                        "crypto/algorithm/sha512-rsa@1.2.840.113549.1.1.13"}}}]}"#;
    let sbom = parse_sbom_str(json).expect("the CBOM parses");
    for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
        let result = checker(level).check(&sbom);
        let messages: Vec<_> = result
            .violations
            .iter()
            .map(|v| v.message.as_str())
            .collect();
        assert!(
            messages.iter().any(|m| m.contains("RSA")),
            "{level:?}: the signature is RSA: {messages:?}"
        );
        assert!(
            !messages.iter().any(|m| m.contains("RSA-1")),
            "{level:?}: no one-bit key: {messages:?}"
        );
    }
}

/// The vendored CycloneDX 1.7 cryptography registry.
const REGISTRY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/cyclonedx-spec/1.7/cryptography-defs.json"
);

/// Every name pattern of the registry, as (family, pattern, a name built
/// from the pattern, what an asset of that family and name reads as). Each
/// pattern has its longest form, with every optional part, and its
/// shortest.
///
/// The labels are the classifier's: its own family names ("DH" for FFDH,
/// "MAGMA" for the GOST 28147-89 cipher), in upper case.
#[rustfmt::skip]
const REGISTRY_NAMES: &[(&str, &str, &str, &str)] = &[
    ("RSASSA-PKCS1", "RSA-PKCS1-1.5[-{digestAlgorithm}][-{keyLength}]", "RSA-PKCS1-1.5-SHA512-2048", "RSA-2048"),
    ("RSASSA-PKCS1", "RSA-PKCS1-1.5[-{digestAlgorithm}][-{keyLength}]", "RSA-PKCS1-1.5", "RSA"),
    ("RSASSA-PSS", "RSA-PSS[-{digestAlgorithm}][-{saltLength}][-{keyLength}]", "RSA-PSS-SHA512-32-2048", "RSA-2048"),
    ("RSASSA-PSS", "RSA-PSS[-{digestAlgorithm}][-{saltLength}][-{keyLength}]", "RSA-PSS", "RSA"),
    ("RSAES-PKCS1", "RSA-PKCS1-1.5[-{keyLength}]", "RSA-PKCS1-1.5-2048", "RSA-2048"),
    ("RSAES-PKCS1", "RSA-PKCS1-1.5[-{keyLength}]", "RSA-PKCS1-1.5", "RSA"),
    ("RSAES-OAEP", "RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]", "RSA-OAEP-SHA256-MGF1-2048", "RSA-2048"),
    ("RSAES-OAEP", "RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]", "RSA-OAEP", "RSA"),
    ("EdDSA", "Ed(25519|448)[-(ph|ctx)]", "Ed25519-ph", "EDDSA"),
    ("EdDSA", "Ed(25519|448)[-(ph|ctx)]", "Ed448", "EDDSA"),
    ("ECDSA", "ECDSA[-{ellipticCurve}][-{hash}]", "ECDSA-secp384r1-SHA384", "ECDSA-P-384"),
    ("ECDSA", "ECDSA[-{ellipticCurve}][-{hash}]", "ECDSA", "ECDSA"),
    ("ECIES", "ECIES[-{ellipticCurve}][-{kdf}][-{symmetricCipher}][-{mac}]", "ECIES-secp384r1-HKDF-AES256-HMAC", "ECIES"),
    ("ECIES", "ECIES[-{ellipticCurve}][-{kdf}][-{symmetricCipher}][-{mac}]", "ECIES", "ECIES"),
    ("MQV", "FFMQV[-{namedGroup}]", "FFMQV-ffdhe3072", "MQV"),
    ("MQV", "FFMQV[-{namedGroup}]", "FFMQV", "MQV"),
    ("MQV", "ECMQV[-{ellipticCurve}]", "ECMQV-secp384r1", "MQV"),
    ("MQV", "ECMQV[-{ellipticCurve}]", "ECMQV", "MQV"),
    ("ElGamal", "ElGamal[-{keyLength}]", "ElGamal-2048", "ELGAMAL-2048"),
    ("ElGamal", "ElGamal[-{keyLength}]", "ElGamal", "ELGAMAL"),
    ("ElGamal", "EC-ElGamal[-{ellipticCurve}]", "EC-ElGamal-secp384r1", "ELGAMAL"),
    ("ElGamal", "EC-ElGamal[-{ellipticCurve}]", "EC-ElGamal", "ELGAMAL"),
    ("DSA", "DSA[-{length}][-{hash}]", "DSA-2048-SHA384", "DSA-2048"),
    ("DSA", "DSA[-{length}][-{hash}]", "DSA", "DSA"),
    ("ECDH", "ECDH[E][-{ellipticCurve}]", "ECDHE-secp384r1", "ECDH-P-384"),
    ("ECDH", "ECDH[E][-{ellipticCurve}]", "ECDH", "ECDH"),
    ("ECDH", "x25519|x448", "x25519", "ECDH"),
    ("ECDH", "x25519|x448", "x448", "ECDH"),
    ("FFDH", "FFDH(E)[-{namedGroup}]", "FFDHE-ffdhe3072", "DH-3072"),
    ("FFDH", "FFDH(E)[-{namedGroup}]", "FFDHE", "DH"),
    ("SHA-1", "SHA-1", "SHA-1", "SHA-1"),
    ("SHA-2", "SHA-(224|256|384|512|512/224|512/256)", "SHA-224", "SHA-224"),
    ("SHA-2", "SHA-(224|256|384|512|512/224|512/256)", "SHA-512/256", "SHA-256"), // the truncated SHA-512 is labelled by its digest size
    ("SHA-3", "SHA-3-(224|256|384|512)", "SHA-3-224", "SHA3-224"),
    ("SHA-3", "SHA-3-(224|256|384|512)", "SHA-3-512", "SHA3-512"),
    ("SHA-3", "SHAKE(128|256)", "SHAKE128", "SHA-3"),
    ("SHA-3", "SHAKE(128|256)", "SHAKE256", "SHA-3"),
    ("SHA-3", "cSHAKE(128|256)", "cSHAKE128", "SHA-3"),
    ("SHA-3", "cSHAKE(128|256)", "cSHAKE256", "SHA-3"),
    ("SHA-3", "KMAC(128|256)", "KMAC128", "SHA-3"),
    ("SHA-3", "KMAC(128|256)", "KMAC256", "SHA-3"),
    ("SHA-3", "HMACXOF(128|256)", "HMACXOF128", "SHA-3"),
    ("SHA-3", "HMACXOF(128|256)", "HMACXOF256", "SHA-3"),
    ("SHA-3", "TupleHash(128|256)", "TupleHash128", "SHA-3"),
    ("SHA-3", "TupleHash(128|256)", "TupleHash256", "SHA-3"),
    ("SHA-3", "TupleHashXOF(128|256)", "TupleHashXOF128", "SHA-3"),
    ("SHA-3", "TupleHashXOF(128|256)", "TupleHashXOF256", "SHA-3"),
    ("SHA-3", "ParallelHash(128|256)", "ParallelHash128", "SHA-3"),
    ("SHA-3", "ParallelHash(128|256)", "ParallelHash256", "SHA-3"),
    ("SHA-3", "ParallelHashXOF(128|256)", "ParallelHashXOF128", "SHA-3"),
    ("SHA-3", "ParallelHashXOF(128|256)", "ParallelHashXOF256", "SHA-3"),
    ("AES", "AES[-(128|192|256)][-(ECB|CBC|CFB(1|8|64|128)|OFB|CTR|XTS|CTS)][-{padding}][-{ivlen}]", "AES-128-ECB-PKCS7-16", "AES-128"),
    ("AES", "AES[-(128|192|256)][-(ECB|CBC|CFB(1|8|64|128)|OFB|CTR|XTS|CTS)][-{padding}][-{ivlen}]", "AES", "AES"),
    ("AES", "AES[-(128|192|256)][-(GCM|CCM)][-{tagLength}][-{ivLength}]", "AES-128-GCM-128-12", "AES-128"),
    ("AES", "AES[-(128|192|256)][-(GCM|CCM)][-{tagLength}][-{ivLength}]", "AES", "AES"),
    ("AES", "AES[-(128|192|256)]-Wrap[-(PAD|KWP|PKCS7)]", "AES-128-Wrap-PAD", "AES-128"),
    ("AES", "AES[-(128|192|256)]-Wrap[-(PAD|KWP|PKCS7)]", "AES-Wrap", "AES"),
    ("AES", "AES[-(128|192|256)][-(GMAC|CMAC)]", "AES-128-GMAC", "AES-128"),
    ("AES", "AES[-(128|192|256)][-(GMAC|CMAC)]", "AES", "AES"),
    ("AES", "AES[-(128|192|256)][-(XCBC_MAC[_96])]", "AES-128-XCBC_MAC_96", "AES-128"),
    ("AES", "AES[-(128|192|256)][-(XCBC_MAC[_96])]", "AES", "AES"),
    ("HKDF", "HKDF[-{hashFunction}]", "HKDF-SHA256", "HKDF-SHA-256"),
    ("HKDF", "HKDF[-{hashFunction}]", "HKDF", "HKDF"),
    ("HMAC", "HMAC[-{hashFunction}][-{tagLength}]", "HMAC-SHA256-128", "HMAC-SHA-256"),
    ("HMAC", "HMAC[-{hashFunction}][-{tagLength}]", "HMAC", "HMAC"),
    ("CMAC", "CMAC[-{cipherAlgorithm}][-{length}]", "CMAC-AES-128", "CMAC-AES-128"),
    ("CMAC", "CMAC[-{cipherAlgorithm}][-{length}]", "CMAC", "CMAC"),
    ("KMAC", "KMAC[-(128|256)]", "KMAC-128", "KMAC-128"),
    ("KMAC", "KMAC[-(128|256)]", "KMAC", "KMAC"),
    ("ChaCha", "ChaCha20[-(AES|{otherBlockCipher})]", "ChaCha20-AES", "CHACHA20"),
    ("ChaCha", "ChaCha20[-(AES|{otherBlockCipher})]", "ChaCha20", "CHACHA20"),
    ("Poly1305", "Poly1305", "Poly1305", "POLY1305"),
    ("ChaCha20", "ChaCha20", "ChaCha20", "CHACHA20"),
    ("ChaCha20", "ChaCha20-Poly1305", "ChaCha20-Poly1305", "CHACHA20"),
    ("Salsa20", "Salsa20", "Salsa20", "SALSA20"),
    ("Salsa20", "Salsa20-Poly1305", "Salsa20-Poly1305", "SALSA20"),
    ("MD5", "MD5", "MD5", "MD5"),
    ("MD4", "MD4", "MD4", "MD4"),
    ("RC4", "RC4[-{keyLength}]", "RC4-128", "RC4-128"),
    ("RC4", "RC4[-{keyLength}]", "RC4", "RC4"),
    ("3DES", "3DES[-{keyLength}][-{mode}]", "3DES-168-CBC", "3DES-168"),
    ("3DES", "3DES[-{keyLength}][-{mode}]", "3DES", "3DES"),
    ("DES", "DES[-{keyLength}][-{mode}]", "DES-56-CBC", "DES-56"),
    ("DES", "DES[-{keyLength}][-{mode}]", "DES", "DES"),
    ("IDEA", "IDEA[-{mode}]", "IDEA-CBC", "IDEA"),
    ("IDEA", "IDEA[-{mode}]", "IDEA", "IDEA"),
    ("RC2", "RC2[-{keyLength}][-{mode}]", "RC2-40-CBC", "RC2-40"),
    ("RC2", "RC2[-{keyLength}][-{mode}]", "RC2", "RC2"),
    ("ML-DSA", "ML-DSA-(44|65|87)", "ML-DSA-44", "ML-DSA-44"),
    ("ML-DSA", "ML-DSA-(44|65|87)", "ML-DSA-87", "ML-DSA-87"),
    ("ML-DSA", "HashML-DSA-(44|65|87)[-{hashFunction}]", "HashML-DSA-44-SHA256", "HashML-DSA-44"),
    ("ML-DSA", "HashML-DSA-(44|65|87)[-{hashFunction}]", "HashML-DSA-87", "HashML-DSA-87"),
    ("SLH-DSA", "SLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"),
    ("SLH-DSA", "SLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)", "SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f"),
    ("SLH-DSA", "HashSLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)[-{hashFunction}]", "HashSLH-DSA-SHA2-128s-SHA256", "HashSLH-DSA-SHA2-128s"),
    ("SLH-DSA", "HashSLH-DSA-(SHA2|SHAKE)-(128s|128f|192s|192f|256s|256f)[-{hashFunction}]", "HashSLH-DSA-SHAKE-256f", "HashSLH-DSA-SHAKE-256f"),
    ("XMSS", "XMSS-(SHA2|SHAKE)[_{h}][_{nbits}]", "XMSS-SHA2_10_256", "XMSS-SHA2_10_256"),
    ("XMSS", "XMSS-(SHA2|SHAKE)[_{h}][_{nbits}]", "XMSS-SHAKE", "XMSS-SHAKE"),
    ("XMSS", "XMSSMT-(SHA2|SHAKE)[_{h}/{d}][_{nbits}]", "XMSSMT-SHA2_10/2_256", "XMSS^MT-SHA2_10_2_256"),
    ("XMSS", "XMSSMT-(SHA2|SHAKE)[_{h}/{d}][_{nbits}]", "XMSSMT-SHAKE", "XMSS^MT-SHAKE"),
    ("XMSS", "WOTSP-(SHA2|SHAKE)[_{nbits}]", "WOTSP-SHA2_256", "XMSS"),
    ("XMSS", "WOTSP-(SHA2|SHAKE)[_{nbits}]", "WOTSP-SHAKE", "XMSS"),
    ("LMS", "LMS[_{hashFunction}][_M{bytesPerNode}][_H{treeHeight}]", "LMS_SHA256_M32_H10", "LMS-SHA256_M32_H10"),
    ("LMS", "LMS[_{hashFunction}][_M{bytesPerNode}][_H{treeHeight}]", "LMS", "LMS"),
    ("LMS", "LMOTS[_{hashfun}][_N{bytespernode}][_H{treeheight}]", "LMOTS_SHA256_N32_H10", "LMS"),
    ("LMS", "LMOTS[_{hashfun}][_N{bytespernode}][_H{treeheight}]", "LMOTS", "LMS"),
    ("ML-KEM", "ML-KEM-(512|768|1024)", "ML-KEM-512", "ML-KEM-512"),
    ("ML-KEM", "ML-KEM-(512|768|1024)", "ML-KEM-1024", "ML-KEM-1024"),
    ("IKE-PRF", "IKE_PRF_DERIVE", "IKE_PRF_DERIVE", "IKE-PRF"),
    ("IKE-PRF", "IKE1_(PRF|Extended)_DERIVE", "IKE1_PRF_DERIVE", "IKE-PRF"),
    ("IKE-PRF", "IKE1_(PRF|Extended)_DERIVE", "IKE1_Extended_DERIVE", "IKE-PRF"),
    ("IKE-PRF", "IKE2_PRF_PLUS_DERIVE", "IKE2_PRF_PLUS_DERIVE", "IKE-PRF"),
    ("GOST", "GOSTR3410", "GOSTR3410", "GOST-R-34.10"),
    ("GOST", "GOSTR3411", "GOSTR3411", "GOST-R-34.11"),
    ("GOST", "GOSTR3411_HMAC", "GOSTR3411_HMAC", "HMAC-GOST-R-34.11"),
    ("GOST", "GOST38147[-{mode}][-{padding}]", "GOST38147-CBC-PKCS7", "MAGMA"),
    ("GOST", "GOST38147[-{mode}][-{padding}]", "GOST38147", "MAGMA"),
    ("GOST", "GOST38147_MAC", "GOST38147_MAC", "MAGMA"),
    ("SEED", "SEED-128[-{mode}][-{padding}]", "SEED-128-CBC-PKCS7", "SEED-128"),
    ("SEED", "SEED-128[-{mode}][-{padding}]", "SEED-128", "SEED-128"),
    ("SEED", "SEED-128[-{mode}][-{padding}]-HMAC[-{hashFunction}][-{tagLength}]", "SEED-128-CBC-PKCS7-HMAC-SHA256-128", "SEED-128"),
    ("SEED", "SEED-128[-{mode}][-{padding}]-HMAC[-{hashFunction}][-{tagLength}]", "SEED-128-HMAC", "SEED-128"),
    ("SEED", "SEED-128-(CCM|GCM)", "SEED-128-CCM", "SEED-128"),
    ("SEED", "SEED-128-(CCM|GCM)", "SEED-128-GCM", "SEED-128"),
    ("ARIA", "ARIA-(128|192|256)[-{mode}][-{padding}]", "ARIA-128-CBC-PKCS7", "ARIA-128"),
    ("ARIA", "ARIA-(128|192|256)[-{mode}][-{padding}]", "ARIA-256", "ARIA-256"),
    ("ARIA", "ARIA-(128|192|256)[-{authmode}][-{padding}]", "ARIA-128-GCM-PKCS7", "ARIA-128"),
    ("ARIA", "ARIA-(128|192|256)[-{authmode}][-{padding}]", "ARIA-256", "ARIA-256"),
    ("CAMELLIA", "CAMELLIA-(128|192|256)[-{mode}][-{padding}]", "CAMELLIA-128-CBC-PKCS7", "CAMELLIA-128"),
    ("CAMELLIA", "CAMELLIA-(128|192|256)[-{mode}][-{padding}]", "CAMELLIA-256", "CAMELLIA-256"),
    ("CAMELLIA", "CAMELLIA-(128|192|256)[-{authmode}][-{padding}]", "CAMELLIA-128-GCM-PKCS7", "CAMELLIA-128"),
    ("CAMELLIA", "CAMELLIA-(128|192|256)[-{authmode}][-{padding}]", "CAMELLIA-256", "CAMELLIA-256"),
    ("Twofish", "Twofish-(128|192|256)[-{mode}][-{padding}]", "Twofish-128-CBC-PKCS7", "TWOFISH-128"),
    ("Twofish", "Twofish-(128|192|256)[-{mode}][-{padding}]", "Twofish-256", "TWOFISH-256"),
    ("Blowfish", "Blowfish[-{keyLength}][-{mode}][-{padding}]", "Blowfish-128-CBC-PKCS7", "BLOWFISH-128"),
    ("Blowfish", "Blowfish[-{keyLength}][-{mode}][-{padding}]", "Blowfish", "BLOWFISH"),
    ("Skipjack", "Skipjack[-{mode}][-{padding}]", "Skipjack-CBC-PKCS7", "SKIPJACK"),
    ("Skipjack", "Skipjack[-{mode}][-{padding}]", "Skipjack", "SKIPJACK"),
    ("SP800-108", "SP800_108_(CounterKDF|FeedbackKDF|DoublePipelineKDF)[-{prfFunction}][-{dkmLength}]", "SP800_108_CounterKDF-HMAC-SHA256-256", "SP800-108-HMAC-SHA-256"),
    ("SP800-108", "SP800_108_(CounterKDF|FeedbackKDF|DoublePipelineKDF)[-{prfFunction}][-{dkmLength}]", "SP800_108_DoublePipelineKDF", "SP800-108"),
    ("BLAKE2", "BLAKE2b-(160|256|384|512)", "BLAKE2b-160", "BLAKE2-160"),
    ("BLAKE2", "BLAKE2b-(160|256|384|512)", "BLAKE2b-512", "BLAKE2-512"),
    ("BLAKE2", "BLAKE2b-(160|256|384|512)-HMAC", "BLAKE2b-160-HMAC", "BLAKE2-160"),
    ("BLAKE2", "BLAKE2b-(160|256|384|512)-HMAC", "BLAKE2b-512-HMAC", "BLAKE2-512"),
    ("BLAKE2", "BLAKE2s-(160|256)", "BLAKE2s-160", "BLAKE2-160"),
    ("BLAKE2", "BLAKE2s-(160|256)", "BLAKE2s-256", "BLAKE2-256"),
    ("BLAKE3", "BLAKE3[-{outputLength}]", "BLAKE3-256", "BLAKE3-256"),
    ("BLAKE3", "BLAKE3[-{outputLength}]", "BLAKE3", "BLAKE3"),
    ("X3DH", "X3DH[-{hashFunction}]", "X3DH-SHA256", "X3DH"),
    ("X3DH", "X3DH[-{hashFunction}]", "X3DH", "X3DH"),
    ("BLS", "BLS(13-381|13-377|BN254)", "BLS13-381", "BLS-13"), // the registry's spelling of BLS12-381; the label keeps its first number
    ("BLS", "BLS(13-381|13-377|BN254)", "BLSBN254", "BLS"),
    ("BLS", "BLS[-{ellipticCurve}]", "BLS-secp384r1", "BLS"),
    ("BLS", "BLS[-{ellipticCurve}]", "BLS", "BLS"),
    ("MILENAGE", "MILENAGE[-MAC]", "MILENAGE-MAC", "MILENAGE"),
    ("MILENAGE", "MILENAGE[-MAC]", "MILENAGE", "MILENAGE"),
    ("MILENAGE", "MILENAGE[-KDF]", "MILENAGE-KDF", "MILENAGE"),
    ("MILENAGE", "MILENAGE[-KDF]", "MILENAGE", "MILENAGE"),
    ("TUAK", "TUAC[-MAC]", "TUAC-MAC", "TUAK"),
    ("TUAK", "TUAC[-MAC]", "TUAC", "TUAK"),
    ("TUAK", "TUAC[-KDF]", "TUAC-KDF", "TUAK"),
    ("TUAK", "TUAC[-KDF]", "TUAC", "TUAK"),
    ("ZUC", "128-EEA3", "128-EEA3", "ZUC"),
    ("ZUC", "128-EIA3", "128-EIA3", "ZUC"),
    ("SNOW3G", "128-EEA1", "128-EEA1", "SNOW3G"),
    ("SNOW3G", "128-EIA1", "128-EIA1", "SNOW3G"),
    ("3GPP-XOR", "3GPP-XOR[-MAC]", "3GPP-XOR-MAC", "3GPP-XOR"),
    ("3GPP-XOR", "3GPP-XOR[-MAC]", "3GPP-XOR", "3GPP-XOR"),
    ("3GPP-XOR", "3GPP-XOR[-KDF]", "3GPP-XOR-KDF", "3GPP-XOR"),
    ("3GPP-XOR", "3GPP-XOR[-KDF]", "3GPP-XOR", "3GPP-XOR"),
    ("MD2", "MD2", "MD2", "MD2"),
    ("RIPEMD", "RIPEMD-(128|160|256|320)", "RIPEMD-128", "RIPEMD-128"),
    ("RIPEMD", "RIPEMD-(128|160|256|320)", "RIPEMD-320", "RIPEMD-320"),
    ("Whirlpool", "Whirlpool", "Whirlpool", "WHIRLPOOL"),
    ("Serpent", "Serpent-(128|192|256)[-{mode}][-{padding}]", "Serpent-128-CBC-PKCS7", "SERPENT-128"),
    ("Serpent", "Serpent-(128|192|256)[-{mode}][-{padding}]", "Serpent-256", "SERPENT-256"),
    ("CAST5", "CAST5[-{keyLength}][-{mode}]", "CAST5-128-CBC", "CAST5-128"),
    ("CAST5", "CAST5[-{keyLength}][-{mode}]", "CAST5", "CAST5"),
    ("CAST6", "CAST6[-{keyLength}][-{mode}]", "CAST6-256-CBC", "CAST6-256"),
    ("CAST6", "CAST6[-{keyLength}][-{mode}]", "CAST6", "CAST6"),
    ("RC5", "RC5[-{keyLength}][-{mode}]", "RC5-64-CBC", "RC5-64"),
    ("RC5", "RC5[-{keyLength}][-{mode}]", "RC5", "RC5"),
    ("RC6", "RC6[-{keyLength}][-{mode}]", "RC6-128-CBC", "RC6-128"),
    ("RC6", "RC6[-{keyLength}][-{mode}]", "RC6", "RC6"),
    ("HC", "HC-128", "HC-128", "HC-128"),
    ("HC", "HC-256", "HC-256", "HC-256"),
    ("RABBIT", "RABBIT", "RABBIT", "RABBIT"),
    ("Ascon", "Ascon-AEAD128", "Ascon-AEAD128", "ASCON-128"),
    ("Ascon", "Ascon-Hash256", "Ascon-Hash256", "ASCON-256"),
    ("Ascon", "Ascon-XOF128", "Ascon-XOF128", "ASCON-128"),
    ("Ascon", "Ascon-CXOF128", "Ascon-CXOF128", "ASCON-128"),
    ("SipHash", "SipHash[-{compressionRounds}-{finalizationRounds}]", "SipHash-2-4", "SIPHASH-2"), // the rounds, not a size
    ("SipHash", "SipHash[-{compressionRounds}-{finalizationRounds}]", "SipHash", "SIPHASH"),
    ("PBKDF1", "PBKDF1[-{hashFunction}][-{iterations}][-{dkLen}]", "PBKDF1-SHA256-10000-32", "PBKDF1"),
    ("PBKDF1", "PBKDF1[-{hashFunction}][-{iterations}][-{dkLen}]", "PBKDF1", "PBKDF1"),
    ("PBKDF2", "PBKDF2[-{hashFunction}][-{iterations}][-{dkLen}]", "PBKDF2-SHA256-10000-32", "PBKDF2-SHA-256"),
    ("PBKDF2", "PBKDF2[-{hashFunction}][-{iterations}][-{dkLen}]", "PBKDF2", "PBKDF2"),
    ("PBES1", "PBES1[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]", "PBES1-AES256-HKDF-32-10000", "PBES1"),
    ("PBES1", "PBES1[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]", "PBES1", "PBES1"),
    ("PBES2", "PBES2[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]", "PBES2-AES256-HKDF-32-10000", "PBES2-AES-256"),
    ("PBES2", "PBES2[-{encryptionAlgorithm}][-{kdf}][-{dkLen}][-{iterations}]", "PBES2", "PBES2"),
    ("PBMAC1", "PBMAC1[-{macAlgorithm}][-{hashFunction}][-{iterations}][-{dkLen}]", "PBMAC1-HMAC-SHA256-10000-32", "PBMAC1-HMAC-SHA-256"),
    ("PBMAC1", "PBMAC1[-{macAlgorithm}][-{hashFunction}][-{iterations}][-{dkLen}]", "PBMAC1", "PBMAC1"),
    ("bcrypt", "bcrypt[-{cost)]", "bcrypt-12", "BCRYPT-12"),
    ("bcrypt", "bcrypt[-{cost)]", "bcrypt", "BCRYPT"),
    ("A5/1", "A5/1", "A5/1", "A5/1"),
    ("A5/2", "A5/2", "A5/2", "A5/2"),
    ("CMEA", "CMEA", "CMEA", "CMEA"),
    ("Fortuna", "Fortuna[-{blockCipher}][-{hashFunction}]", "Fortuna-AES-SHA256", "FORTUNA"),
    ("Fortuna", "Fortuna[-{blockCipher}][-{hashFunction}]", "Fortuna", "FORTUNA"),
    ("Yarrow", "Yarrow[-{blockCipher}][-{hashFunction}]", "Yarrow-AES-SHA256", "YARROW"),
    ("Yarrow", "Yarrow[-{blockCipher}][-{hashFunction}]", "Yarrow", "YARROW"),
];

/// The names of [`REGISTRY_NAMES`] that read differently when the asset
/// declares no family, and what they read as.
#[rustfmt::skip]
const READ_ALONE: &[(&str, &str)] = &[
    // A finer name than the family: the same algorithm.
    ("x25519", "X25519"),
    ("x448", "X448"),
    ("Ed25519-ph", "ED25519"),
    ("Ed448", "ED448"),
    ("ECMQV", "ECMQV"),
    ("ECMQV-secp384r1", "ECMQV"),
    ("KMAC128", "KMAC-128"),
    ("KMAC256", "KMAC-256"),
    // The construction is part of the reading when no family says what the asset is.
    ("AES-128-GMAC", "GMAC-AES-128"),
    ("BLAKE2b-160-HMAC", "HMAC-BLAKE2-160"),
    ("BLAKE2b-512-HMAC", "HMAC-BLAKE2-512"),
    // "SEED" and "Rabbit" are words: a name alone is not read as the cipher
    // (see `crypto_name_limits_tests`), which leaves the HMAC beside it.
    ("SEED-128", "unclassified"),
    ("SEED-128-CBC-PKCS7", "unclassified"),
    ("SEED-128-CCM", "unclassified"),
    ("SEED-128-GCM", "unclassified"),
    ("SEED-128-CBC-PKCS7-HMAC-SHA256-128", "HMAC-SHA-256"),
    ("SEED-128-HMAC", "HMAC"),
    ("RABBIT", "unclassified"),
    // Not read by name: the one-time signatures inside LMS and XMSS (the hash
    // in the name is read instead), and three spellings only the registry has.
    ("LMOTS", "unclassified"),
    ("LMOTS_SHA256_N32_H10", "SHA-256"),
    ("WOTSP-SHA2_256", "SHA-256"),
    ("WOTSP-SHAKE", "SHA-3"),
    ("HMACXOF128", "HMAC"),
    ("HMACXOF256", "HMAC"),
    ("BLSBN254", "unclassified"),
    ("IKE1_Extended_DERIVE", "unclassified"),
];

/// The (family, pattern) pairs of the registry.
fn registry_patterns() -> std::collections::BTreeSet<(String, String)> {
    let raw = std::fs::read_to_string(REGISTRY).expect("vendored registry readable");
    let registry: serde_json::Value = serde_json::from_str(&raw).expect("the registry is JSON");
    let text = |value: &serde_json::Value| value.as_str().expect("a string").to_string();
    registry["algorithms"]
        .as_array()
        .expect("the registry lists algorithms")
        .iter()
        .flat_map(|algorithm| {
            let family = text(&algorithm["family"]);
            algorithm["variant"]
                .as_array()
                .expect("an algorithm has variants")
                .iter()
                .map(move |variant| (family.clone(), text(&variant["pattern"])))
        })
        .collect()
}

/// A pattern the registry gains has no row here until someone adds one and
/// checks what a name built from it reads as.
#[test]
fn every_pattern_of_the_registry_has_a_row() {
    let registry = registry_patterns();
    let table: std::collections::BTreeSet<(String, String)> = REGISTRY_NAMES
        .iter()
        .map(|(family, pattern, _, _)| ((*family).to_string(), (*pattern).to_string()))
        .collect();
    let missing: Vec<_> = registry.difference(&table).collect();
    let gone: Vec<_> = table.difference(&registry).collect();
    assert!(
        missing.is_empty(),
        "registry patterns with no row: {missing:?}"
    );
    assert!(
        gone.is_empty(),
        "rows for patterns the registry does not have: {gone:?}"
    );
    assert!(
        registry.len() > 100,
        "the registry was read: {} patterns",
        registry.len()
    );
}

#[test]
fn a_name_built_from_a_registry_pattern_reads_as_its_algorithm() {
    let wrong: Vec<String> = REGISTRY_NAMES
        .iter()
        .filter_map(|(family, _, name, label)| {
            let got = declared(family, name).label();
            (got != *label).then(|| format!("{family} / {name}: expected {label}, got {got}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "misread registry names:\n  {}",
        wrong.join("\n  ")
    );
}

/// Without the family the name reads the same, but for the names listed in
/// [`READ_ALONE`]: none of them reads as an algorithm of another kind.
#[test]
fn a_registry_name_alone_reads_the_same_or_as_listed() {
    let listed = |name: &str| READ_ALONE.iter().find(|(n, _)| *n == name).map(|(_, l)| *l);
    let wrong: Vec<String> = REGISTRY_NAMES
        .iter()
        .filter_map(|(_, _, name, label)| {
            let expected = listed(name).unwrap_or(label);
            let got = named(name).label();
            (got != expected).then(|| format!("{name}: expected {expected}, got {got}"))
        })
        .collect();
    assert!(wrong.is_empty(), "misread names:\n  {}", wrong.join("\n  "));
    for (name, _) in READ_ALONE {
        assert!(
            REGISTRY_NAMES.iter().any(|(_, _, n, _)| n == name),
            "{name} is in no row"
        );
    }
}
