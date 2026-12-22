//! One table of the post-quantum algorithms the standards define: every
//! parameter set of FIPS 203, FIPS 204, FIPS 205 and SP 800-208 by name,
//! every object identifier registered for them, and the TLS groups of RFC
//! 10024, each with what it reads as and with its verdict in `cnsa2` and in
//! `pqc`.
//!
//! The verdicts are stated once here so that a change to the classifier or
//! to a checker that moves one of them fails a test that names the
//! standard. Where a verdict rests on more than the standard that defines
//! the algorithm, the row group says on what:
//!
//! - CNSA 2.0 lists ML-KEM-1024, ML-DSA-87, LMS and XMSS (NSA, "Announcing
//!   the Commercial National Security Algorithm Suite 2.0"). Every other
//!   parameter set and SLH-DSA are outside it.
//! - That CNSA 2.0 permits neither the pre-hash forms nor the multi-tree
//!   schemes HSS and XMSS^MT is NSA's CNSA 2.0 FAQ as others quote it; the
//!   FAQ itself was not read (see `cnsa2_verdict`).
//! - That a hybrid TLS group is not CNSA 2.0 compliant in a TLS protocol,
//!   whatever its parts, is NIAP TD1069 (see `check_cnsa2_protocol`).
//! - The object identifiers are the NIST Computer Security Objects
//!   Register arcs, as RFC 9909 lists them for SLH-DSA, and RFC 9802 for
//!   XMSS and XMSS^MT.

use crate::clock::checker;
use sbom_tools::model::classify_algorithm;
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{ComplianceLevel, ViolationSeverity};

/// What a standard says of an asset: nothing, or one finding.
type Verdict = Option<(ViolationSeverity, &'static str)>;

const PASS: Verdict = None;

const fn error(rule: &'static str) -> Verdict {
    Some((ViolationSeverity::Error, rule))
}

const fn warning(rule: &'static str) -> Verdict {
    Some((ViolationSeverity::Warning, rule))
}

/// ML-KEM below 1024, and a hybrid with it.
const CNSA_KEM: Verdict = error("SBOM-CNSA2-ALG-003");
/// ML-DSA below 87, a pre-hash ML-DSA, a multi-tree scheme, and a
/// parameter set SP 800-208 does not define.
const CNSA_SIGNATURE: Verdict = error("SBOM-CNSA2-ALG-004");
/// SLH-DSA: a NIST standard that CNSA 2.0 does not list.
const CNSA_NOT_LISTED: Verdict = error("SBOM-CNSA2-ALG-008");
/// A name that is no parameter set of its standard.
const PQC_NO_SUCH_SET: Verdict = warning("SBOM-PQC-ALG-PARAM");

/// How a row states the algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// The asset's name.
    Name,
    /// The asset's `oid`, beside a name that says nothing.
    Oid,
}

#[derive(Debug)]
struct Row {
    /// The standard that defines the algorithm, and for an object
    /// identifier the document that assigns it.
    source: &'static str,
    by: By,
    value: String,
    primitive: &'static str,
    /// What the classifier reads the asset as.
    reads: String,
    cnsa2: Verdict,
    pqc: Verdict,
}

const NIST_ARC: &str = "2.16.840.1.101.3.4";

/// The twelve SLH-DSA parameter sets in the order of their object
/// identifiers (RFC 9909 section 3), each with the digest its pre-hash
/// identifier names.
const SLH_DSA_SETS: [(&str, &str); 12] = [
    ("SHA2-128s", "SHA256"),
    ("SHA2-128f", "SHA256"),
    ("SHA2-192s", "SHA512"),
    ("SHA2-192f", "SHA512"),
    ("SHA2-256s", "SHA512"),
    ("SHA2-256f", "SHA512"),
    ("SHAKE-128s", "SHAKE128"),
    ("SHAKE-128f", "SHAKE128"),
    ("SHAKE-192s", "SHAKE256"),
    ("SHAKE-192f", "SHAKE256"),
    ("SHAKE-256s", "SHAKE256"),
    ("SHAKE-256f", "SHAKE256"),
];

fn table() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut row = |source, by, value: String, primitive, reads: &str, cnsa2, pqc| {
        rows.push(Row {
            source,
            by,
            value,
            primitive,
            reads: reads.to_string(),
            cnsa2,
            pqc,
        });
    };

    // FIPS 203: ML-KEM. CNSA 2.0 lists ML-KEM-1024.
    for (arc, set, cnsa2) in [
        (1, "512", CNSA_KEM),
        (2, "768", CNSA_KEM),
        (3, "1024", PASS),
    ] {
        let name = format!("ML-KEM-{set}");
        row(
            "FIPS 203",
            By::Name,
            name.clone(),
            "kem",
            &name,
            cnsa2,
            PASS,
        );
        let oid = format!("{NIST_ARC}.4.{arc}");
        row(
            "FIPS 203; OID: NIST CSOR",
            By::Oid,
            oid,
            "kem",
            &name,
            cnsa2,
            PASS,
        );
    }

    // FIPS 204: ML-DSA and its pre-hash form. CNSA 2.0 lists ML-DSA-87,
    // and not its pre-hash form.
    for (arc, set, cnsa2) in [
        (17, "44", CNSA_SIGNATURE),
        (18, "65", CNSA_SIGNATURE),
        (19, "87", PASS),
    ] {
        let name = format!("ML-DSA-{set}");
        row(
            "FIPS 204",
            By::Name,
            name.clone(),
            "signature",
            &name,
            cnsa2,
            PASS,
        );
        let oid = format!("{NIST_ARC}.3.{arc}");
        row(
            "FIPS 204; OID: NIST CSOR",
            By::Oid,
            oid,
            "signature",
            &name,
            cnsa2,
            PASS,
        );

        let hashed = format!("HashML-DSA-{set}");
        for name in [hashed.clone(), format!("{hashed}-SHA512")] {
            row(
                "FIPS 204",
                By::Name,
                name,
                "signature",
                &hashed,
                CNSA_SIGNATURE,
                PASS,
            );
        }
        // id-hash-ml-dsa-44/65/87-with-sha512.
        let oid = format!("{NIST_ARC}.3.{}", arc + 15);
        row(
            "FIPS 204; OID: NIST CSOR",
            By::Oid,
            oid,
            "signature",
            &hashed,
            CNSA_SIGNATURE,
            PASS,
        );
    }

    // FIPS 205: SLH-DSA and its pre-hash form. CNSA 2.0 does not list it.
    for (at, (set, digest)) in (0u32..).zip(SLH_DSA_SETS) {
        let name = format!("SLH-DSA-{set}");
        let hashed = format!("HashSLH-DSA-{set}");
        for (value, reads) in [
            (name.clone(), &name),
            (hashed.clone(), &hashed),
            (format!("{hashed}-{digest}"), &hashed),
        ] {
            row(
                "FIPS 205",
                By::Name,
                value,
                "signature",
                reads,
                CNSA_NOT_LISTED,
                PASS,
            );
        }
        for (arc, reads) in [(20 + at, &name), (35 + at, &hashed)] {
            row(
                "FIPS 205; OID: RFC 9909 section 3",
                By::Oid,
                format!("{NIST_ARC}.3.{arc}"),
                "signature",
                reads,
                CNSA_NOT_LISTED,
                PASS,
            );
        }
    }

    // SP 800-208: LMS, twenty parameter sets. CNSA 2.0 lists LMS.
    for function in ["SHA256_M32", "SHA256_M24", "SHAKE_M32", "SHAKE_M24"] {
        for height in [5, 10, 15, 20, 25] {
            let set = format!("{function}_H{height}");
            row(
                "SP 800-208",
                By::Name,
                format!("LMS_{set}"),
                "signature",
                &format!("LMS-{set}"),
                PASS,
                PASS,
            );
        }
    }
    // SP 800-208: XMSS, twelve parameter sets. CNSA 2.0 lists XMSS.
    for function in ["SHA2", "SHAKE256"] {
        for n in [256, 192] {
            for height in [10, 16, 20] {
                let name = format!("XMSS-{function}_{height}_{n}");
                row(
                    "SP 800-208",
                    By::Name,
                    name.clone(),
                    "signature",
                    &name,
                    PASS,
                    PASS,
                );
            }
        }
    }
    // SP 800-208: XMSS^MT, thirty-two parameter sets, and HSS. They are
    // NIST-approved; CNSA 2.0 allows the single-tree schemes only.
    for function in ["SHA2", "SHAKE256"] {
        for n in [256, 192] {
            for (height, layers) in [
                (20, 2),
                (20, 4),
                (40, 2),
                (40, 4),
                (40, 8),
                (60, 3),
                (60, 6),
                (60, 12),
            ] {
                row(
                    "SP 800-208",
                    By::Name,
                    format!("XMSSMT-{function}_{height}/{layers}_{n}"),
                    "signature",
                    &format!("XMSS^MT-{function}_{height}_{layers}_{n}"),
                    CNSA_SIGNATURE,
                    PASS,
                );
            }
        }
    }
    for (value, reads, cnsa2) in [
        ("LMS", "LMS", PASS),
        ("XMSS", "XMSS", PASS),
        ("HSS", "HSS", CNSA_SIGNATURE),
        ("XMSSMT", "XMSS^MT", CNSA_SIGNATURE),
        // RFC 8554 calls the scheme as a whole "HSS/LMS", one tree included.
        ("HSS/LMS", "LMS", PASS),
    ] {
        row(
            "SP 800-208",
            By::Name,
            value.to_string(),
            "signature",
            reads,
            cnsa2,
            PASS,
        );
    }
    for (source, oid, reads, cnsa2) in [
        (
            "SP 800-208; OID: RFC 9802 section 4.1",
            "1.2.840.113549.1.9.16.3.17",
            "LMS",
            PASS,
        ),
        (
            "SP 800-208; OID: RFC 9802 section 4.2",
            "1.3.6.1.5.5.7.6.34",
            "XMSS",
            PASS,
        ),
        (
            "SP 800-208; OID: RFC 9802 section 4.3",
            "1.3.6.1.5.5.7.6.35",
            "XMSS^MT",
            CNSA_SIGNATURE,
        ),
    ] {
        row(
            source,
            By::Oid,
            oid.to_string(),
            "signature",
            reads,
            cnsa2,
            PASS,
        );
    }

    // RFC 10024: the hybrid TLS groups, named as algorithm assets. As an
    // algorithm, a hybrid of a CNSA 1.0 and a CNSA 2.0 algorithm passes;
    // offered by a TLS protocol it does not (see the test below).
    for (value, reads, cnsa2) in [
        ("X25519MLKEM768", "X25519 + ML-KEM-768", CNSA_KEM),
        ("SecP256r1MLKEM768", "ECDH-P-256 + ML-KEM-768", CNSA_KEM),
        ("SecP384r1MLKEM1024", "ECDH-P-384 + ML-KEM-1024", PASS),
    ] {
        row(
            "RFC 10024",
            By::Name,
            value.to_string(),
            "kem",
            reads,
            cnsa2,
            PASS,
        );
    }

    // Names that look like a parameter set and are none: outside CNSA 2.0,
    // and `pqc` cannot hold them against their standard.
    for (source, value, primitive, reads, cnsa2) in [
        ("FIPS 203", "ML-KEM-2048", "kem", "ML-KEM-2048", CNSA_KEM),
        (
            "FIPS 204",
            "ML-DSA-99",
            "signature",
            "ML-DSA-99",
            CNSA_SIGNATURE,
        ),
        (
            "SP 800-208",
            "LMS_SHA256_M32_H30",
            "signature",
            "LMS-SHA256_M32_H30",
            CNSA_SIGNATURE,
        ),
        // RFC 8391 defines these two; SP 800-208 approves neither.
        (
            "SP 800-208",
            "XMSS-SHA2_10_512",
            "signature",
            "XMSS-SHA2_10_512",
            CNSA_SIGNATURE,
        ),
        (
            "SP 800-208",
            "XMSS-SHAKE_10_256",
            "signature",
            "XMSS-SHAKE_10_256",
            CNSA_SIGNATURE,
        ),
        (
            "SP 800-208",
            "XMSSMT-SHA2_20/2_512",
            "signature",
            "XMSS^MT-SHA2_20_2_512",
            CNSA_SIGNATURE,
        ),
    ] {
        row(
            source,
            By::Name,
            value.to_string(),
            primitive,
            reads,
            cnsa2,
            PQC_NO_SUCH_SET,
        );
    }
    rows
}

/// The findings of `level` on a CBOM of the one algorithm asset `row`
/// states, but for the note that it declares no quantum security level
/// (`SBOM-PQC-012`), which no row declares.
fn findings(level: ComplianceLevel, row: &Row) -> Vec<(ViolationSeverity, String)> {
    let (name, oid) = match row.by {
        By::Name => (row.value.as_str(), None),
        By::Oid => ("asset", Some(row.value.as_str())),
    };
    let mut crypto = serde_json::json!({
        "assetType": "algorithm",
        "algorithmProperties": { "primitive": row.primitive },
    });
    if let Some(oid) = oid {
        crypto["oid"] = oid.into();
    }
    let doc = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": { "timestamp": "2026-10-01T00:00:00Z" },
        "components": [{
            "type": "cryptographic-asset",
            "bom-ref": "asset",
            "name": name,
            "cryptoProperties": crypto,
        }],
    });
    let sbom = parse_sbom_str(&doc.to_string()).expect("the CBOM parses");
    checker(level)
        .check(&sbom)
        .violations
        .iter()
        .filter(|v| v.rule_id != "SBOM-PQC-012")
        .map(|v| (v.severity, v.rule_id.to_string()))
        .collect()
}

#[test]
fn every_standard_name_and_oid_reads_as_its_algorithm() {
    let wrong: Vec<String> = table()
        .iter()
        .filter_map(|row| {
            let got = match row.by {
                By::Name => classify_algorithm(None, Some(&row.value), None, None, None),
                By::Oid => classify_algorithm(None, Some("asset"), Some(&row.value), None, None),
            }
            .label();
            (got != row.reads).then(|| {
                format!(
                    "{} ({}): expected {}, got {got}",
                    row.value, row.source, row.reads
                )
            })
        })
        .collect();
    assert!(wrong.is_empty(), "misread:\n  {}", wrong.join("\n  "));
}

#[test]
fn every_standard_name_and_oid_has_its_verdict_in_both_standards() {
    let mut wrong = Vec::new();
    for row in table() {
        for (level, expected) in [
            (ComplianceLevel::Cnsa2, row.cnsa2),
            (ComplianceLevel::NistPqc, row.pqc),
        ] {
            let expected: Vec<_> = expected
                .iter()
                .map(|(severity, rule)| (*severity, (*rule).to_string()))
                .collect();
            let got = findings(level, &row);
            if got != expected {
                wrong.push(format!(
                    "{level:?} on {} ({}): expected {expected:?}, got {got:?}",
                    row.value, row.source
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "wrong verdicts:\n  {}",
        wrong.join("\n  ")
    );
}

/// The table has every parameter set the standards define: a row dropped
/// by mistake is noticed.
#[test]
fn the_table_has_every_parameter_set() {
    let rows = table();
    let count = |by: By, source: &str, reads: &str| {
        rows.iter()
            .filter(|row| row.by == by && row.source.starts_with(source))
            .filter(|row| row.reads.starts_with(reads) && row.pqc == PASS)
            .map(|row| row.reads.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    for (source, reads, sets) in [
        ("FIPS 203", "ML-KEM-", 3),
        ("FIPS 204", "ML-DSA-", 3),
        ("FIPS 204", "HashML-DSA-", 3),
        ("FIPS 205", "SLH-DSA-", 12),
        ("FIPS 205", "HashSLH-DSA-", 12),
    ] {
        assert_eq!(
            count(By::Name, source, reads),
            sets,
            "{source} {reads} by name"
        );
        assert_eq!(
            count(By::Oid, source, reads),
            sets,
            "{source} {reads} by OID"
        );
    }
    for (reads, sets) in [("LMS-", 20), ("XMSS-", 12), ("XMSS^MT-", 32)] {
        assert_eq!(
            count(By::Name, "SP 800-208", reads),
            sets,
            "SP 800-208 {reads}"
        );
    }
}

/// RFC 10024's groups offered by a TLS 1.3 protocol: `pqc` accepts each by
/// its ML-KEM part, and `cnsa2` fails each, SecP384r1MLKEM1024 included,
/// because NIAP TD1069 lists the hybrid groups as not CNSA 2.0 compliant.
#[test]
fn an_rfc_10024_group_offered_by_tls_fails_cnsa2_and_passes_pqc() {
    for group in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
        let doc = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "metadata": { "timestamp": "2026-10-01T00:00:00Z" },
            "components": [{
                "type": "cryptographic-asset",
                "bom-ref": "tls",
                "name": "TLS 1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "version": "1.3", "cipherSuites": [{
                        "name": "TLS_AES_256_GCM_SHA384",
                        "tlsGroups": [group],
                    }]},
                },
            }],
        });
        let sbom = parse_sbom_str(&doc.to_string()).expect("the CBOM parses");
        let rules = |level| -> Vec<String> {
            checker(level)
                .check(&sbom)
                .violations
                .iter()
                .map(|v| v.rule_id.to_string())
                .collect()
        };
        assert_eq!(
            rules(ComplianceLevel::Cnsa2),
            ["SBOM-CNSA2-PROTO-002"],
            "{group}"
        );
        assert!(rules(ComplianceLevel::NistPqc).is_empty(), "{group}");
    }
}
