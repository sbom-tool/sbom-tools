//! Cryptographic-suite compliance: NSA CNSA 2.0 and NIST PQC readiness.
//!
//! Both checkers classify algorithms through the shared, input-robust
//! [`crate::model::classify_algorithm`] (family + OID + parameter +
//! elliptic-curve + guarded name fallback), so CycloneDX 1.6 CBOMs — which
//! have no `algorithmFamily` field — are evaluated instead of silently
//! passing. CNSA 2.0 is enforced as the exclusive **allowlist** it is
//! (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, SP 800-208 LMS/XMSS/HSS);
//! anything recognized-but-not-approved is an Error and anything
//! unrecognizable is a Warning, never an implicit pass. Protocol assets
//! (TLS version, cipher suites, IKEv2 transforms, crypto references) are
//! evaluated under both standards by resolving bom-refs to the components
//! they name, word-boundary-scanning cipher-suite names, and looking up the
//! TLS groups and signature schemes each suite offers in their IANA
//! registries.
//!
//! Both checkers read only the run's evidence ([`super::evidence`]): the
//! crypto assets, the component a bom-ref names, and each component's
//! classification and declarations, which the evidence derives once per
//! run, so the two standards of a run share them. The verdicts stay here,
//! with the calendar deadline mode judges by, built for the evidence's
//! instant.
//!
//! A PQ/T hybrid (X25519MLKEM768, an RFC 9370 IKEv2 additional key
//! exchange, composite ML-DSA) is judged by its parts, not by the weaker
//! one: NIST PQC by its post-quantum part ([`pqc_subject`]), CNSA 2.0 by
//! both ([`cnsa2_hybrid_verdict`]).
//!
//! Under `--pqc-mode deadline` both standards judge the algorithms they
//! reject by their migration deadlines instead of failing them all now
//! ([`super::pqc_calendar`]): the finding takes the severity its schedule
//! gives on the evaluation date, a certificate's on the later of that date
//! and its `notValidAfter`, and records the deadline. Readiness mode, the
//! default, is unchanged.

use crate::utils::time::TimestampExt as _;
use std::collections::{BTreeMap, HashSet};

use jiff::civil::Date;

use super::evidence::ComponentView;
use super::pqc_calendar::{CalendarVerdict, PkUse};
use super::*;
use crate::model::{
    AlgorithmClass, AlgorithmClassification, AlgorithmIdentity, AlgorithmProperties,
    AlgorithmVariant, CanonicalId, CertificateProperties, CipherSuite, Component, ComponentType,
    CryptoAssetType, CryptoMaterialType, CryptoPrimitive, CryptoProperties, HybridParts,
    Ikev2Transform, Ikev2TransformKind, Ikev2TransformTypes, ParameterSetStatus, PqcKind,
    ProtocolProperties, ProtocolType, RelatedCryptoMaterialProperties, TlsRegistryEntry,
    classify_algorithm, classify_algorithm_identity, classify_algorithm_names,
    classify_algorithm_names_guarded, ikev2_key_exchange_group, is_tls_grease, tls_named_group,
    tls_signature_scheme, worst_classification,
};

/// Outcome of checking one classified algorithm against the CNSA 2.0
/// allowlist.
enum CnsaVerdict {
    /// On the CNSA 2.0 allowlist.
    Approved,
    /// Recognized and definitively not CNSA 2.0; `detail` completes the
    /// sentence "'<component>' <detail>".
    NotApproved {
        rule_id: &'static str,
        detail: String,
    },
    /// Not recognizable — cannot verify (Warning, never a silent pass).
    Unknown,
}

/// The algorithm identity of a crypto-asset component: its classification,
/// and the contradiction between the fields that name it, if any.
///
/// A declared hybrid combiner (`primitive: combiner`) whose identity names
/// no hybrid takes the one its name names, when the two agree: the family
/// "Hybrid-KEM" (no CycloneDX family) or "ML-KEM" (one of its parts) with
/// the name "X25519-ML-KEM-768" is that hybrid. A declared part keeps its
/// declared parameter set, as a declared family always does. A combiner
/// names its parts in several fields by design, so it carries no
/// contradiction.
pub(crate) fn crypto_component_identity(comp: &Component) -> AlgorithmIdentity {
    let cp = comp.crypto_properties.as_ref();
    let algo = cp.and_then(|c| c.algorithm_properties.as_ref());
    let family = algo.and_then(|a| a.algorithm_family.as_deref());
    // The family "GOST" covers the hash and the cipher too, and a name can
    // say which. One declared as signing or establishing keys is neither.
    let gost_public_key = family.is_some_and(|f| f.trim().eq_ignore_ascii_case("GOST"))
        && algo.is_some_and(|a| {
            matches!(
                a.primitive,
                CryptoPrimitive::Signature
                    | CryptoPrimitive::KeyAgree
                    | CryptoPrimitive::Kem
                    | CryptoPrimitive::Pke
            )
        });
    let identity = classify_algorithm_identity(
        family,
        (!gost_public_key).then_some(comp.name.as_str()),
        cp.and_then(|c| c.oid.as_deref()),
        algo.and_then(|a| a.parameter_set_identifier.as_deref()),
        algo.and_then(|a| a.elliptic_curve.as_deref()),
    );
    if !algo.is_some_and(AlgorithmProperties::is_hybrid_pqc) {
        return identity;
    }
    // A combiner is read by its most authoritative field: its family names
    // one part and its name both, which is no contradiction.
    let primary = match identity.conflict {
        Some(conflict) => conflict
            .readings
            .into_iter()
            .next()
            .map_or(identity.classification, |(_, first)| first),
        None => identity.classification,
    };
    let classification = if primary.class == AlgorithmClass::Hybrid {
        primary
    } else {
        combiner_classification(comp, primary)
    };
    AlgorithmIdentity {
        classification,
        conflict: None,
    }
}

/// The classification of a declared hybrid combiner whose identity names
/// no hybrid: the hybrid its name names, when the two agree.
fn combiner_classification(
    comp: &Component,
    cls: AlgorithmClassification,
) -> AlgorithmClassification {
    let named = classify_algorithm_names_guarded(&comp.name)
        .into_iter()
        .find_map(|m| m.hybrid.map(|parts| *parts));
    let Some(HybridParts {
        mut classical,
        mut post_quantum,
    }) = named
    else {
        return cls;
    };
    if cls.class != AlgorithmClass::Unknown {
        let declared = if cls.family == post_quantum.family {
            &mut post_quantum
        } else if cls.family == classical.family {
            &mut classical
        } else {
            return cls;
        };
        if cls.parameter.is_some() {
            declared.parameter = cls.parameter;
        }
    }
    AlgorithmClassification::hybrid(classical, post_quantum)
}

/// The declared `classicalSecurityLevel` of a component's algorithm
/// properties — evidence of the key size (e.g., AES-256) that must survive
/// bom-ref resolution so referenced assets are judged with the same
/// evidence as directly evaluated ones.
pub(crate) fn classical_bits_of(comp: &Component) -> Option<u32> {
    comp.crypto_properties
        .as_ref()
        .and_then(|c| c.algorithm_properties.as_ref())
        .and_then(|a| a.classical_security_level)
}

/// Classify whatever a crypto bom-ref (signatureAlgorithmRef, cipher-suite
/// algorithm ref, IKEv2 transform ref, …) points at: resolve it to the
/// referenced component when possible — taking the evidence's
/// classification of it, and its declared `classicalSecurityLevel` —
/// otherwise fall back to guarded word-boundary token matching on the raw
/// ref string, reporting the most severe mention (opaque refs like
/// "sig-algo-42" classify as Unknown rather than silently passing checks).
fn classify_bom_ref<'e>(
    bom_ref: &str,
    ev: &'e SbomEvidence<'_>,
) -> (Cow<'e, AlgorithmClassification>, Option<u32>) {
    match ev.resolve_bom_ref(bom_ref) {
        Some(target) => (Cow::Borrowed(target.algorithm()), target.classical_bits()),
        None => (
            Cow::Owned(
                worst_classification(classify_algorithm_names_guarded(bom_ref))
                    .unwrap_or_else(AlgorithmClassification::unknown),
            ),
            None,
        ),
    }
}

/// Classify one IKEv2 transform: its algorithm bom-ref when that resolves or
/// token-matches, else its IANA transform name (with the declared key length
/// as size evidence, so `ENCR_AES_CBC` + 128 is judged as AES-128), else its
/// key-exchange group through the IANA registry. `Err` carries the label to
/// report as unverifiable.
fn classify_ike_transform(
    t: &Ikev2Transform,
    ev: &SbomEvidence<'_>,
) -> Result<(AlgorithmClassification, Option<u32>), String> {
    // The declared key length sizes an otherwise unsized family, so it is
    // both judged and reported ("AES-128", not "AES"), and so does the IANA
    // group of a key exchange of the group's own family (an unsized ECDH
    // asset in group 20 is ECDH over secp384r1) — the curve or modulus
    // decides the classical half of an RFC 9370 hybrid under CNSA 2.0.
    let group = t.group.and_then(ikev2_key_exchange_group);
    let sized = |mut cls: AlgorithmClassification| {
        if cls.parameter.is_none() {
            cls.parameter = t.key_length.map(|k| k.to_string());
        }
        if cls.parameter.is_none()
            && let Some((family, Some(parameter))) = group
            && cls.family.as_deref() == Some(family)
        {
            cls.parameter = Some(parameter.to_string());
        }
        cls
    };
    if let Some(r) = &t.algorithm_ref {
        let (cls, bits) = classify_bom_ref(r, ev);
        if cls.class != AlgorithmClass::Unknown {
            return Ok((sized(cls.into_owned()), bits.or(t.key_length)));
        }
    }
    if let Some(name) = &t.name
        && let Some(cls) = worst_classification(classify_algorithm_names_guarded(name))
        && cls.class != AlgorithmClass::Unknown
    {
        return Ok((sized(cls), t.key_length));
    }
    if let Some((family, param)) = group {
        return Ok((
            classify_algorithm(Some(family), None, None, param, None),
            None,
        ));
    }
    Err(t
        .algorithm_ref
        .clone()
        .or_else(|| t.name.clone())
        .or_else(|| t.group.map(|g| format!("IKEv2 group {g}")))
        .unwrap_or_else(|| "(unidentified IKEv2 transform)".to_string()))
}

/// One IKEv2 transform (or RFC 9370 hybrid) to judge: its classification
/// and declared key size, or the label to report as unverifiable.
type IkeJudged = Result<(AlgorithmClassification, Option<u32>), String>;

/// Whether an IKEv2 transform is Transform ID NONE (0), which in an
/// additional key exchange type makes that exchange optional (RFC 9370
/// §2.2.2).
fn is_none_transform(t: &Ikev2Transform) -> bool {
    t.algorithm_ref.is_none()
        && (t.group == Some(0)
            || t.name
                .as_deref()
                .is_some_and(|n| n.trim().eq_ignore_ascii_case("NONE")))
}

/// The transforms of an IKEv2 SA to judge, each classified by
/// [`classify_ike_transform`] — except that a key exchange method
/// (Transform Type 4) and the RFC 9370 additional key exchanges
/// (ADDKE1–ADDKE7) are judged together. Every SA performs one KE method in
/// IKE_SA_INIT and then one method of each proposed ADDKE type
/// (RFC 9370 §2.2.2), so a classical KE method followed by a post-quantum
/// additional exchange is a PQ/T hybrid: NSA's CNSA 2.0 IPsec profile is
/// P-384 (or a 3072/4096-bit MODP group) then ML-KEM-1024
/// (draft-guthrie-cnsa2-ipsec-profile-04 §4, §6.2). Each KE method is also
/// judged alone when every ADDKE type offers NONE, since the SA may then
/// skip them all.
fn ike_judged_transforms(ike: &Ikev2TransformTypes, ev: &SbomEvidence<'_>) -> Vec<IkeJudged> {
    let mut judged = Vec::new();
    let mut key_exchanges = Vec::new();
    // Per ADDKE round: its methods other than NONE, and whether NONE is one.
    let mut additional: BTreeMap<u8, (Vec<IkeJudged>, bool)> = BTreeMap::new();
    for t in ike.judged_transforms() {
        if let Some(round) = t.kind.additional_key_exchange() {
            let (methods, optional) = additional.entry(round).or_default();
            if is_none_transform(&t) {
                *optional = true;
            } else {
                methods.push(classify_ike_transform(&t, ev));
            }
        } else if t.kind == Ikev2TransformKind::Ke {
            key_exchanges.push(classify_ike_transform(&t, ev));
        } else {
            judged.push(classify_ike_transform(&t, ev));
        }
    }
    let skippable = additional.values().all(|(_, optional)| *optional);
    let added: Vec<IkeJudged> = additional
        .into_values()
        .flat_map(|(methods, _)| methods)
        .collect();
    if key_exchanges.is_empty() {
        judged.extend(added);
        return judged;
    }
    for ke in &key_exchanges {
        if skippable {
            judged.push(ke.clone());
        }
        for add in &added {
            judged.extend(paired_key_exchanges(ke, add));
        }
    }
    judged
}

/// What a KE method and an additional key exchange performed after it are
/// judged as: their hybrid when one is classical and the other
/// post-quantum, else each on its own. An exchange that cannot be
/// identified beside a classical KE method (or a post-quantum additional
/// exchange) is the hybrid's unidentified part, named by its label.
fn paired_key_exchanges(ke: &IkeJudged, add: &IkeJudged) -> Vec<IkeJudged> {
    use AlgorithmClass as C;
    let unidentified = |label: &str| AlgorithmClassification {
        family: Some(label.to_string()),
        ..AlgorithmClassification::unknown()
    };
    let hybrid = |classical: AlgorithmClassification, post_quantum: AlgorithmClassification| {
        vec![Ok((
            AlgorithmClassification::hybrid(classical, post_quantum),
            None,
        ))]
    };
    match (ke, add) {
        (Ok((k, _)), Ok((a, _))) => match (k.class, a.class) {
            (C::ClassicalQuantumVulnerable, C::PostQuantum(_)) => hybrid(k.clone(), a.clone()),
            (C::PostQuantum(_), C::ClassicalQuantumVulnerable) => hybrid(a.clone(), k.clone()),
            _ => vec![ke.clone(), add.clone()],
        },
        (Ok((k, _)), Err(label)) if k.class == C::ClassicalQuantumVulnerable => {
            hybrid(k.clone(), unidentified(label))
        }
        (Err(label), Ok((a, _))) if matches!(a.class, C::PostQuantum(_)) => {
            hybrid(unidentified(label), a.clone())
        }
        _ => vec![ke.clone(), add.clone()],
    }
}

/// One TLS group or signature scheme a cipher suite offers: the algorithm
/// it stands for, or the label to report as unverifiable.
type TlsOffer = Result<AlgorithmClassification, String>;

/// The TLS groups and the TLS signature schemes a cipher suite offers
/// (CycloneDX 1.7 `tlsGroups` and `tlsSignatureSchemes`), each list with the
/// words that name it in a finding, the suffix that tells its PROTO-002
/// finding apart from the suite's other ones (see [`cipher_suite_detail`]),
/// and what its entries are for: key agreement or signatures.
/// TLS 1.3 negotiates its key exchange and
/// its authentication through exactly these, so every entry — an
/// alternative a peer may negotiate — is judged on its own, by the
/// algorithm its IANA registry entry stands for. An entry the registry does
/// not identify, or that names an obsolete pre-standard draft (the Kyber
/// groups, which are not ML-KEM), is reported as unverifiable. A GREASE
/// value (RFC 8701 §2) is skipped: no peer negotiates it, so it is no
/// alternative at all.
fn tls_offers(
    suite: &CipherSuite,
) -> [(&'static str, &'static str, CryptoPrimitive, Vec<TlsOffer>); 2] {
    let judge = |kind: &str, ids: &[String], lookup: fn(&str) -> Option<TlsRegistryEntry>| {
        ids.iter()
            .filter(|id| !is_tls_grease(id))
            .map(|id| match lookup(id) {
                Some(TlsRegistryEntry {
                    classification: Some(cls),
                    ..
                }) => Ok(cls),
                Some(entry) => {
                    let named = if entry.name.eq_ignore_ascii_case(id.trim()) {
                        String::new()
                    } else {
                        format!("{}, ", entry.name)
                    };
                    Err(format!(
                        "{kind} '{id}' ({named}an obsolete pre-standard draft)"
                    ))
                }
                None => Err(format!("{kind} '{id}'")),
            })
            .collect()
    };
    [
        (
            "TLS groups",
            "tls-groups",
            CryptoPrimitive::KeyAgree,
            judge("TLS group", &suite.tls_groups, tls_named_group),
        ),
        (
            "TLS signature schemes",
            "tls-signature-schemes",
            CryptoPrimitive::Signature,
            judge(
                "TLS signature scheme",
                &suite.tls_signature_schemes,
                tls_signature_scheme,
            ),
        ),
    ]
}

/// The digest size of a SHA-2 or SHA-3 hash in bits, which CNSA 2.0 and
/// NIST PQC both read: its parameter, or for SHA-2 the truncated output
/// of a SHA-512/t parameter set ("512/224", "512/256"), as the family
/// "SHA-512/224" classifies.
fn digest_bits(cls: &AlgorithmClassification) -> Option<u32> {
    cls.parameter_bits().or_else(|| {
        let (base, t) = cls.parameter.as_deref()?.split_once(['/', '-', '_'])?;
        match (cls.class, base.trim(), t.trim()) {
            (AlgorithmClass::Sha2, "512", t @ ("224" | "256")) => t.parse().ok(),
            _ => None,
        }
    })
}

/// Judge a classified algorithm against the CNSA 2.0 exclusive allowlist:
/// AES-256, SHA-384/SHA-512, ML-KEM-1024, ML-DSA-87, and the SP 800-208
/// stateful hash-based signatures (LMS/XMSS/HSS). `classical_bits` is the
/// declared `classicalSecurityLevel`, accepted as evidence of the AES key
/// size when no parameter set is present. A keyed construction (HMAC,
/// HKDF, CMAC, …) is judged by the primitive it is built on: CNSA 2.0
/// approves only SHA-384 and SHA-512 for hashing and AES-256 as the block
/// cipher (CNSA 2.0 FAQ, Dec 2024), so HMAC-SHA-384 passes and
/// HMAC-SHA-256 fails on its SHA-256.
fn cnsa2_verdict(cls: &AlgorithmClassification, classical_bits: Option<u32>) -> CnsaVerdict {
    use AlgorithmClass as C;
    if cls.family.is_none()
        && let Some(construction) = cls.construction.as_deref()
    {
        return unspecified_construction_verdict(construction);
    }
    match cls.class {
        C::Broken => CnsaVerdict::NotApproved {
            rule_id: "SBOM-CNSA2-ALG-005",
            detail: format!(
                "uses {}, a broken legacy algorithm not permitted by CNSA 2.0",
                cls.label()
            ),
        },
        C::ClassicalQuantumVulnerable => CnsaVerdict::NotApproved {
            rule_id: "SBOM-CNSA2-ALG-006",
            detail: format!(
                "({}) is quantum-vulnerable, must migrate to CNSA 2.0 approved algorithm",
                cls.label()
            ),
        },
        C::Symmetric => {
            if cls.family.as_deref() == Some("AES") {
                let bits = cls.parameter_bits().or(classical_bits);
                if bits == Some(256) {
                    CnsaVerdict::Approved
                } else {
                    let shown = bits.map_or_else(|| "unspecified".to_string(), |b| b.to_string());
                    let built_with = cls
                        .construction
                        .as_deref()
                        .map(|c| format!("{c}-"))
                        .unwrap_or_default();
                    CnsaVerdict::NotApproved {
                        rule_id: "SBOM-CNSA2-ALG-001",
                        detail: format!(
                            "uses {built_with}AES-{shown}, CNSA 2.0 requires AES-256 only"
                        ),
                    }
                }
            } else {
                CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-008",
                    detail: format!(
                        "uses {}, which is not a CNSA 2.0 approved algorithm",
                        cls.label()
                    ),
                }
            }
        }
        C::Sha2 => match digest_bits(cls) {
            Some(384 | 512) => CnsaVerdict::Approved,
            Some(_) => {
                // Name the digest itself, also when a construction wraps it:
                // "HMAC-SHA-256, built on SHA-256, a SHA-2 digest …".
                let subject = match cls.construction {
                    Some(_) => format!("{}, built on {}", cls.label(), cls.primitive_label()),
                    None => cls.label(),
                };
                CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-002",
                    detail: format!(
                        "uses {subject}, a SHA-2 digest < 384 bits, CNSA 2.0 requires \
                         SHA-384 or SHA-512"
                    ),
                }
            }
            None => CnsaVerdict::NotApproved {
                rule_id: "SBOM-CNSA2-ALG-002",
                detail: format!(
                    "uses {} with an unspecified digest size, CNSA 2.0 requires SHA-384 or \
                     SHA-512",
                    cls.label()
                ),
            },
        },
        C::Sha3 | C::OtherHash => CnsaVerdict::NotApproved {
            rule_id: "SBOM-CNSA2-ALG-008",
            detail: format!(
                "uses {}, which is not a CNSA 2.0 approved algorithm (CNSA 2.0 hashes \
                 are SHA-384 and SHA-512)",
                cls.label()
            ),
        },
        // The submission a standard replaced is not the standard: CNSA 2.0
        // names ML-KEM (FIPS 203) and ML-DSA (FIPS 204), which do not
        // interoperate with round-3 Kyber and Dilithium.
        C::PostQuantum(kind @ (PqcKind::MlKem | PqcKind::MlDsa))
            if cls.variant == Some(AlgorithmVariant::PreStandard) =>
        {
            let (rule_id, required) = if kind == PqcKind::MlKem {
                ("SBOM-CNSA2-ALG-003", "ML-KEM-1024 (FIPS 203)")
            } else {
                ("SBOM-CNSA2-ALG-004", "ML-DSA-87 (FIPS 204)")
            };
            CnsaVerdict::NotApproved {
                rule_id,
                detail: format!(
                    "uses {}, the submission the standard replaced (read as {}); CNSA 2.0 \
                     requires {required}",
                    cls.pre_standard_name()
                        .unwrap_or("a pre-standard algorithm"),
                    cls.label()
                ),
            }
        }
        // NSA's CNSA 2.0 certificate profile: "HashML-DSA is not permitted"
        // (draft-jenkins-cnsa2-pkix-profile-05 §4); where hashing must
        // happen elsewhere, the external-μ form of pure ML-DSA may be used.
        C::PostQuantum(PqcKind::MlDsa) if cls.variant == Some(AlgorithmVariant::PreHash) => {
            CnsaVerdict::NotApproved {
                rule_id: "SBOM-CNSA2-ALG-004",
                detail: format!(
                    "uses {}, the pre-hash form of ML-DSA, which CNSA 2.0 does not permit; it \
                     requires pure ML-DSA-87",
                    cls.label()
                ),
            }
        }
        C::PostQuantum(kind) => match kind {
            PqcKind::MlKem => match cls.parameter.as_deref() {
                Some("1024") => CnsaVerdict::Approved,
                Some(p) => CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-003",
                    detail: format!("uses ML-KEM-{p}, CNSA 2.0 requires ML-KEM-1024 only"),
                },
                None => CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-003",
                    detail: "uses ML-KEM with an unspecified parameter set, CNSA 2.0 \
                             requires ML-KEM-1024 only"
                        .to_string(),
                },
            },
            PqcKind::MlDsa => match cls.parameter.as_deref() {
                Some("87") => CnsaVerdict::Approved,
                Some(p) => CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-004",
                    detail: format!("uses ML-DSA-{p}, CNSA 2.0 requires ML-DSA-87 only"),
                },
                None => CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-004",
                    detail: "uses ML-DSA with an unspecified parameter set, CNSA 2.0 \
                             requires ML-DSA-87 only"
                        .to_string(),
                },
            },
            // The SP 800-208 single-tree schemes are CNSA 2.0 approved (the
            // mandated firmware/software-signing algorithms), with any of
            // the parameter sets SP 800-208 approves.
            PqcKind::Lms | PqcKind::Xmss => match cls.parameter_set_status() {
                ParameterSetStatus::NotDefined { defined } => CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-004",
                    detail: format!(
                        "uses {}, which is no SP 800-208 parameter set ({defined})",
                        cls.label()
                    ),
                },
                ParameterSetStatus::Defined | ParameterSetStatus::Unchecked => {
                    CnsaVerdict::Approved
                }
            },
            // Not the multi-tree ones: NSA's CNSA 2.0 FAQ answers that "the
            // multi-tree algorithms HSS and XMSSMT are not allowed" (as
            // wolfSSL and Entrust quote it; the FAQ itself was not read).
            PqcKind::Hss | PqcKind::XmssMt => {
                let (single, one_level) = if kind == PqcKind::Hss {
                    (
                        "LMS",
                        " (an HSS of one level is LMS, and is declared as LMS)",
                    )
                } else {
                    ("XMSS", "")
                };
                CnsaVerdict::NotApproved {
                    rule_id: "SBOM-CNSA2-ALG-004",
                    detail: format!(
                        "uses {}, the multi-tree form of {single}; of the SP 800-208 schemes \
                         CNSA 2.0 allows the single-tree LMS and XMSS only{one_level}",
                        cls.label()
                    ),
                }
            }
            PqcKind::SlhDsa => CnsaVerdict::NotApproved {
                rule_id: "SBOM-CNSA2-ALG-008",
                detail: "uses SLH-DSA, which is NIST-approved (FIPS 205) but not part of \
                         CNSA 2.0"
                    .to_string(),
            },
            PqcKind::FnDsa => CnsaVerdict::NotApproved {
                rule_id: "SBOM-CNSA2-ALG-008",
                detail: "uses FN-DSA/Falcon, which is not a CNSA 2.0 approved algorithm"
                    .to_string(),
            },
            // A post-quantum KEM is not thereby a CNSA 2.0 one: the suite
            // names ML-KEM-1024 alone for key establishment.
            PqcKind::Hqc
            | PqcKind::ClassicMcEliece
            | PqcKind::FrodoKem
            | PqcKind::Bike
            | PqcKind::Ntru
            | PqcKind::NtruPrime => CnsaVerdict::NotApproved {
                rule_id: "SBOM-CNSA2-ALG-003",
                detail: format!(
                    "uses {}, a post-quantum KEM that is not part of CNSA 2.0, which requires \
                     ML-KEM-1024 for key establishment",
                    cls.label()
                ),
            },
        },
        C::Hybrid => cls.hybrid_parts().map_or(CnsaVerdict::Unknown, |parts| {
            cnsa2_hybrid_verdict(cls, parts)
        }),
        C::Unknown => CnsaVerdict::Unknown,
    }
}

/// CNSA 2.0 verdict on a PQ/T hybrid. CNSA 2.0 admits hybrids without
/// requiring them — NSA "will not require NSS developers to use hybrid
/// certified products for security purposes" (CNSA 2.0 FAQ, Dec 2024) — and
/// its IPsec profile is one: an RFC 9370 additional ML-KEM-1024 exchange
/// after a CNSA 1.0 key exchange, ECDH P-384 or a 3072/4096-bit MODP group
/// (draft-guthrie-cnsa2-ipsec-profile-04 §4, §6.2). So a hybrid is
/// approved when its post-quantum part is on the CNSA 2.0 allowlist
/// (ML-KEM-1024, ML-DSA-87, …) and its classical part is a CNSA 1.0
/// algorithm ([`cnsa1_acceptable`]); otherwise the verdict names the parts
/// that fail. A part that cannot be identified leaves the verdict unknown
/// unless the other part already fails.
///
/// This judges algorithms, not conformance to a protocol profile: NSA's
/// TLS 1.3 and SSH profiles negotiate ML-KEM-1024 alone
/// (draft-becker-cnsa2-tls-profile-05 §7.2, draft-becker-cnsa2-ssh-profile-05
/// §5.1), so SecP384r1MLKEM1024 passes here as an algorithm. A TLS or DTLS
/// protocol that uses it fails PROTO-002 instead (NIAP TD1069; see
/// `check_cnsa2_protocol`).
fn cnsa2_hybrid_verdict(cls: &AlgorithmClassification, parts: &HybridParts) -> CnsaVerdict {
    use AlgorithmClass as C;
    let (classical, pq) = (&parts.classical, &parts.post_quantum);
    let (pq_rule, pq_problem) = match cnsa2_verdict(pq, None) {
        CnsaVerdict::Approved => (None, None),
        CnsaVerdict::NotApproved { rule_id, .. } => {
            (Some(rule_id), Some(cnsa2_hybrid_pq_problem(pq)))
        }
        CnsaVerdict::Unknown => (
            None,
            Some(format!(
                "{} is not a recognized post-quantum algorithm",
                pq.label()
            )),
        ),
    };
    let classical_ok = cnsa1_acceptable(classical);
    let classical_fails = !classical_ok && classical.class != C::Unknown;
    if pq_problem.is_none() && classical_ok {
        return CnsaVerdict::Approved;
    }
    // Nothing that is known fails, yet a part cannot be identified.
    if !classical_fails && (pq_problem.is_none() || pq.class == C::Unknown) {
        return CnsaVerdict::Unknown;
    }
    let mut problems: Vec<String> = pq_problem.into_iter().collect();
    if !classical_ok {
        problems.push(if classical.class == C::Unknown {
            format!("{} cannot be identified", classical.label())
        } else {
            format!(
                "{} is not a CNSA 1.0 algorithm (ECDH or ECDSA over P-384, or RSA or DH of \
                 3072 bits or more)",
                classical.label()
            )
        });
    }
    CnsaVerdict::NotApproved {
        rule_id: pq_rule.unwrap_or_else(|| cnsa2_hybrid_rule(parts)),
        detail: format!(
            "uses the hybrid {}, which CNSA 2.0 does not approve: {}",
            cls.label(),
            problems.join(", and ")
        ),
    }
}

/// Why a recognized post-quantum part keeps a hybrid off the CNSA 2.0
/// allowlist.
fn cnsa2_hybrid_pq_problem(pq: &AlgorithmClassification) -> String {
    if let Some(submission) = pq.pre_standard_name() {
        return format!(
            "{submission} (read as {}) is the submission the standard replaced",
            pq.label()
        );
    }
    if pq.variant == Some(AlgorithmVariant::PreHash) {
        return format!(
            "{} is the pre-hash form, which CNSA 2.0 does not permit",
            pq.label()
        );
    }
    let (required, family) = match pq.class {
        AlgorithmClass::PostQuantum(PqcKind::MlKem) => ("ML-KEM-1024", "ML-KEM"),
        AlgorithmClass::PostQuantum(PqcKind::MlDsa) => ("ML-DSA-87", "ML-DSA"),
        _ => return format!("{} is not a CNSA 2.0 algorithm", pq.label()),
    };
    match pq.parameter.as_deref() {
        Some(_) => format!("{} is not {required}", pq.label()),
        None => format!("{family} of an unspecified parameter set is not shown to be {required}"),
    }
}

/// Whether `cls` is a PQ/T hybrid key establishment whose post-quantum part
/// is ML-KEM: what the RFC 10024 TLS groups are, under any name.
fn is_ml_kem_hybrid(cls: &AlgorithmClassification) -> bool {
    cls.hybrid.as_deref().is_some_and(|parts| {
        parts.post_quantum.class == AlgorithmClass::PostQuantum(PqcKind::MlKem)
    })
}

/// The rule a hybrid fails when its post-quantum part passes or cannot be
/// identified: the key-establishment rule for a KEM hybrid, the signature
/// rule for a composite signature (by the post-quantum part, else the
/// classical one), and the general rule when neither tells.
fn cnsa2_hybrid_rule(parts: &HybridParts) -> &'static str {
    match parts.post_quantum.class {
        AlgorithmClass::PostQuantum(kind) if kind.is_kem() => "SBOM-CNSA2-ALG-003",
        AlgorithmClass::PostQuantum(_) => "SBOM-CNSA2-ALG-004",
        _ => match parts.classical.family.as_deref() {
            Some("ECDH" | "X25519" | "X448" | "DH" | "MQV" | "ECMQV") => "SBOM-CNSA2-ALG-003",
            Some("ECDSA" | "EDDSA" | "ED25519" | "ED448" | "DSA") => "SBOM-CNSA2-ALG-004",
            _ => "SBOM-CNSA2-ALG-008",
        },
    }
}

/// Whether the classical part of a hybrid is a CNSA 1.0 algorithm — what
/// NSA's IPsec profile pairs with ML-KEM-1024 (ECDH P-384, DH with a
/// 3072/4096-bit MODP group) and CNSA 1.0's signatures (ECDSA P-384, RSA
/// of 3072 bits or more). CNSA 1.0 sets RSA and DH at a 3072-bit minimum,
/// so larger moduli pass too; P-521, brainpool, X25519/X448 and EdDSA were
/// never CNSA. AES-256 and SHA-384/512 complete the CNSA 1.0 list.
fn cnsa1_acceptable(classical: &AlgorithmClassification) -> bool {
    match classical.family.as_deref() {
        Some("ECDH" | "ECDSA" | "EC") => classical.parameter.as_deref().is_some_and(|curve| {
            let curve = curve.rsplit('/').next().unwrap_or(curve);
            ["P-384", "P384", "secp384r1", "nistp384", "ansip384r1"]
                .iter()
                .any(|p384| curve.eq_ignore_ascii_case(p384))
        }),
        Some("RSA" | "DH") => classical.parameter_bits().is_some_and(|bits| bits >= 3072),
        _ => {
            matches!(
                classical.class,
                AlgorithmClass::Symmetric | AlgorithmClass::Sha2
            ) && matches!(cnsa2_verdict(classical, None), CnsaVerdict::Approved)
        }
    }
}

/// What NIST PQC readiness judges a classification by: a PQ/T hybrid by
/// its post-quantum part, anything else by itself. NIST approves the
/// combination when one part is approved — SP 800-227 §4.6.2 approves key
/// combiners when at least one shared secret comes from an approved KEM
/// such as ML-KEM, and NIST IR 8547 §3.2.2 (final, Oct 2026) accommodates
/// dual signatures "provided that at least one component digital signature
/// algorithm is NIST-approved" — while the quantum resistance is the
/// post-quantum part's alone. So a hybrid whose post-quantum part is
/// approved passes, and one whose post-quantum part is not approved or not
/// recognized is no better than that part.
fn pqc_subject(cls: &AlgorithmClassification) -> &AlgorithmClassification {
    cls.hybrid_parts().map_or(cls, |parts| &parts.post_quantum)
}

/// Whether the NIST PQC check reports an algorithm as quantum-vulnerable
/// (`SBOM-PQC-001`): a classical public-key algorithm, which Shor's
/// algorithm breaks whatever its key size, or an asset nothing identifies
/// that declares quantum security level 0. On an algorithm that is
/// identified the level is a claim, not a verdict.
fn pqc_quantum_vulnerable(
    cls: &AlgorithmClassification,
    subject: &AlgorithmClassification,
    declared_level: Option<u8>,
) -> bool {
    cls.class == AlgorithmClass::ClassicalQuantumVulnerable
        || (declared_level == Some(0) && subject.class == AlgorithmClass::Unknown)
}

/// Whether a post-quantum algorithm is not a NIST standard in the form it
/// is named (`SBOM-PQC-ALG-DRAFT`): one NIST has not standardized — FN-DSA
/// and HQC, which it has selected, and the KEMs it did not select — or a
/// round-3 submission name.
fn pqc_not_standardized(subject: &AlgorithmClassification) -> bool {
    pqc_not_standardized_reason(subject).is_some()
}

/// Why [`pqc_not_standardized`] holds, as a phrase that completes "'name'
/// …"; `None` for a NIST standard named as one, and for anything that is
/// no post-quantum algorithm.
fn pqc_not_standardized_reason(subject: &AlgorithmClassification) -> Option<String> {
    let AlgorithmClass::PostQuantum(kind) = subject.class else {
        return None;
    };
    if let Some(submission) = subject.pre_standard_name() {
        return Some(format!(
            "is named as {submission} (read as {}), the submission the standard replaced: the \
             two do not interoperate, so declare the standardized algorithm if that is what is \
             in use",
            subject.label()
        ));
    }
    if kind.nist_standard().is_some() {
        return None;
    }
    Some(match kind {
        PqcKind::FnDsa => format!(
            "uses {} (Falcon), which NIST has selected and not yet standardized (FIPS 206 is \
             not final)",
            subject.label()
        ),
        PqcKind::Hqc => format!(
            "uses {}, which NIST has selected and not yet standardized (FIPS 207 is in \
             development)",
            subject.label()
        ),
        _ => format!(
            "uses {}, a post-quantum algorithm that is not a NIST standard: NIST did not \
             select it",
            subject.label()
        ),
    })
}

/// What the NIST PQC check makes of an algorithm asset, in the terms the
/// quality metrics count and `query` filters by. One function decides it
/// from the classification the check judges, so a score can be neither
/// softer nor harder than `validate` on the same asset: what the asset
/// declares of itself (a quantum security level, a name that begins like a
/// weak cipher's) decides nothing, except for an asset nothing identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuantumPosture {
    /// Broken or disallowed: `SBOM-PQC-005`.
    Broken,
    /// Quantum-vulnerable: `SBOM-PQC-001`.
    Vulnerable,
    /// Not shown to be an algorithm the check accepts: it cannot be
    /// identified (`SBOM-PQC-ALG-UNKNOWN`), names a parameter set its
    /// standard does not define (`-ALG-PARAM`), or is no standard as named
    /// (`-ALG-DRAFT`).
    Unverified,
    /// Identified, and neither broken nor quantum-vulnerable: a
    /// standardized post-quantum algorithm, a hybrid by its post-quantum
    /// part, a symmetric cipher or a hash.
    Safe,
}

impl QuantumPosture {
    /// The posture of the algorithm asset `comp`.
    pub(crate) fn of_asset(comp: &Component) -> Self {
        let declared_level = comp
            .crypto_properties
            .as_ref()
            .and_then(|cp| cp.algorithm_properties.as_ref())
            .and_then(|algo| algo.nist_quantum_security_level);
        Self::of(
            &crypto_component_identity(comp).classification,
            declared_level,
        )
    }

    fn of(cls: &AlgorithmClassification, declared_level: Option<u8>) -> Self {
        let subject = pqc_subject(cls);
        if cls.class == AlgorithmClass::Broken {
            Self::Broken
        } else if pqc_quantum_vulnerable(cls, subject, declared_level) {
            Self::Vulnerable
        } else if subject.class == AlgorithmClass::Unknown
            || pqc_not_standardized(subject)
            || matches!(
                subject.parameter_set_status(),
                ParameterSetStatus::NotDefined { .. }
            )
        {
            Self::Unverified
        } else {
            Self::Safe
        }
    }
}

/// What a diff of two CBOMs compares of an algorithm asset: the algorithm
/// as the NIST PQC check reads it, its posture, and how strong it is
/// beside the others of its family. Built from the classification the
/// check judges, so `diff` calls a change a downgrade exactly when
/// `validate` thinks less of the new algorithm than of the old one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlgorithmStanding {
    /// The algorithm, as findings name it: "AES-128", "HMAC-SHA-256",
    /// "X25519 + ML-KEM-768".
    pub(crate) label: String,
    /// The family it is compared within: the family of the part it is
    /// judged by (a hybrid by its post-quantum part), under its
    /// construction, so an HMAC is not measured against a bare hash:
    /// "AES", "RSA", "ML-KEM", "HMAC-SHA-2". ECDSA, ECDH and a curve
    /// algorithm of unstated use ("EC") are one family, "ECC": they are
    /// ordered by the same curves, and an asset that declares its curve
    /// and no family is read as "EC" whichever of the two it is.
    pub(crate) family: String,
    /// Broken, quantum-vulnerable or safe. Never
    /// [`QuantumPosture::Unverified`]: an algorithm the check cannot verify
    /// has no standing.
    pub(crate) posture: QuantumPosture,
    /// Its strength beside the others of its family, where the family has
    /// an order: the NIST security category of a parameter set, else a
    /// size in bits (a key, a modulus, a digest, a curve). `None` where
    /// the name states none.
    pub(crate) strength: Option<u32>,
    /// Whether it is post-quantum: a NIST post-quantum algorithm, or a
    /// hybrid with one.
    pub(crate) post_quantum: bool,
    /// Whether it establishes keys (a KEM, a key agreement, or a hybrid of
    /// the two), as opposed to signing or encrypting.
    pub(crate) establishes_keys: bool,
}

impl AlgorithmStanding {
    /// The standing of an algorithm as classified, with the declared quantum
    /// level and primitive beside it. `None` for one the check cannot verify
    /// (see [`QuantumPosture::Unverified`]) or cannot name.
    pub(super) fn of(
        cls: &AlgorithmClassification,
        declared_level: Option<u8>,
        primitive: Option<&CryptoPrimitive>,
    ) -> Option<Self> {
        let posture = QuantumPosture::of(cls, declared_level);
        if posture == QuantumPosture::Unverified {
            return None;
        }
        let subject = pqc_subject(cls);
        let family = match subject.family.as_deref()? {
            "ECDSA" | "ECDH" | "EC" => "ECC",
            family => family,
        };
        let family = match subject.construction.as_deref() {
            Some(construction) => format!("{construction}-{family}"),
            None => family.to_string(),
        };
        Some(Self {
            label: cls.label(),
            family,
            posture,
            strength: comparable_strength(subject),
            post_quantum: matches!(subject.class, AlgorithmClass::PostQuantum(_)),
            establishes_keys: establishes_keys(cls, primitive),
        })
    }
}

/// How strong an algorithm is beside the others of its family (see
/// [`AlgorithmStanding::strength`]): its NIST security category, else its
/// numeric parameter (AES-128, RSA-2048, SHA-384), else the size its curve
/// is named by (P-256, secp384r1, brainpoolP512r1).
fn comparable_strength(subject: &AlgorithmClassification) -> Option<u32> {
    if let Some(category) = security_category(subject) {
        return Some(u32::from(category));
    }
    if let Some(bits) = subject.parameter_bits() {
        return Some(bits);
    }
    if subject.class != AlgorithmClass::ClassicalQuantumVulnerable {
        return None;
    }
    // A curve's name states its size as its first run of digits.
    let parameter = subject.parameter.as_deref()?;
    let digits: String = parameter
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    (digits.len() >= 3).then(|| digits.parse().ok()).flatten()
}

/// The version of a TLS or DTLS protocol asset, for a diff of two CBOMs:
/// the protocol as findings name it ("TLS", "DTLS") and its version as the
/// version gates of both crypto checks read it. `None` for any other
/// asset, and for a version that cannot be read.
pub(crate) fn tls_version_of(comp: &Component) -> Option<(&'static str, (u32, u32))> {
    let proto = comp
        .crypto_properties
        .as_ref()?
        .protocol_properties
        .as_ref()?;
    let protocol = match proto.protocol_type {
        ProtocolType::Tls => "TLS",
        ProtocolType::Dtls => "DTLS",
        _ => return None,
    };
    Some((protocol, parse_tls_version(proto.version.as_deref()?)?))
}

/// CNSA 2.0 verdict on a keyed construction that names no primitive: it
/// cannot be shown to be built on an approved one. Like a SHA-2 or AES
/// asset of unspecified size, it fails the rule of the primitive it is
/// missing — the hash for HMAC, the constructions built on it and the
/// hash-based DRBGs, the block cipher for CMAC and CTR_DRBG — and the
/// general rule when it takes either.
fn unspecified_construction_verdict(construction: &str) -> CnsaVerdict {
    let (rule_id, primitive, required) = if ["CMAC", "CTR-DRBG"]
        .iter()
        .any(|cipher_based| construction.ends_with(cipher_based))
    {
        ("SBOM-CNSA2-ALG-001", "block cipher", "AES-256")
    } else if ["HMAC", "HKDF", "PBKDF2", "PBMAC1", "Hash-DRBG", "HMAC-DRBG"]
        .iter()
        .any(|hash_based| construction.ends_with(hash_based))
    {
        ("SBOM-CNSA2-ALG-002", "hash function", "SHA-384 or SHA-512")
    } else {
        (
            "SBOM-CNSA2-ALG-008",
            "hash function or block cipher",
            "SHA-384, SHA-512 or AES-256",
        )
    };
    CnsaVerdict::NotApproved {
        rule_id,
        detail: format!(
            "uses {construction} with an unspecified {primitive}, CNSA 2.0 requires {required}"
        ),
    }
}

// ════════════════════════════════════════════════════════════════════
// Deadline mode (`--pqc-mode deadline`, see `pqc_calendar`)
// ════════════════════════════════════════════════════════════════════

/// The quantum-vulnerable public-key families NIST IR 8547 lists: ECDSA,
/// EdDSA and RSA signatures (Table 2), finite-field and elliptic-curve DH
/// and MQV and RSA key establishment (Table 4), and the bare curve
/// classification EC, which names one of them. X25519 and X448 are
/// elliptic-curve DH. DSA is not listed: FIPS 186-5 no longer approves it
/// for signature generation.
const IR8547_PUBLIC_KEY_FAMILIES: &[&str] = &[
    "RSA", "ECDSA", "EDDSA", "ED25519", "ED448", "ECDH", "X25519", "X448", "DH", "MQV", "ECMQV",
    "EC",
];

/// What a component declares beside its algorithm's identity, which
/// deadline mode reads for the algorithm's use and size.
#[derive(Debug, Clone, Default)]
pub(crate) struct Declared {
    /// The CycloneDX `primitive`.
    pub(super) primitive: Option<CryptoPrimitive>,
    /// The declared `classicalSecurityLevel`.
    classical_bits: Option<u32>,
    /// The declared `ellipticCurve`, which a declared family hides from the
    /// classification.
    curve: Option<String>,
    /// A hash function at 112 bits of collision strength the identity
    /// names beside the algorithm ([`digest_112_named`]), which the
    /// classification hides: for a signature, the digest it is computed
    /// over.
    digest_112: Option<String>,
}

impl Declared {
    pub(crate) fn of(comp: &Component) -> Self {
        let cp = comp.crypto_properties.as_ref();
        let algo = cp.and_then(|c| c.algorithm_properties.as_ref());
        let family = algo.and_then(|a| a.algorithm_family.as_deref());
        Self {
            primitive: algo.map(|a| a.primitive.clone()),
            classical_bits: algo.and_then(|a| a.classical_security_level),
            curve: algo.and_then(|a| a.elliptic_curve.clone()),
            digest_112: digest_112_named(
                std::iter::once(comp.name.as_str()).chain(family),
                cp.and_then(|c| c.oid.as_deref()),
            ),
        }
    }

    /// What the component a bom-ref resolves to declares (the evidence's
    /// [`ComponentView::algorithm_declared`]). A ref that resolves nowhere
    /// declares the curve and the 112-bit digest it names, if any:
    /// "ecdsa-p384" is classified as ECDSA, its first mention, beside the
    /// curve P-384.
    fn of_ref<'e>(bom_ref: &str, ev: &'e SbomEvidence<'_>) -> Cow<'e, Self> {
        ev.resolve_bom_ref(bom_ref).map_or_else(
            || {
                Cow::Owned(Self {
                    curve: classify_algorithm_names_guarded(bom_ref)
                        .into_iter()
                        .find(|m| m.family.as_deref() == Some("EC"))
                        .and_then(|m| m.parameter),
                    digest_112: digest_112_named([bom_ref], None),
                    ..Self::default()
                })
            },
            |target| Cow::Borrowed(target.algorithm_declared()),
        )
    }

    /// One whose only declaration is its primitive, as a TLS signature
    /// scheme or group declares what it is for.
    const fn used_for(primitive: CryptoPrimitive) -> Self {
        Self {
            primitive: Some(primitive),
            classical_bits: None,
            curve: None,
            digest_112: None,
        }
    }

    /// Declared to sign: a signature asset, or a TLS signature scheme.
    fn signs(&self) -> bool {
        self.primitive == Some(CryptoPrimitive::Signature)
    }
}

/// What a quantum-vulnerable algorithm is used for: its declared primitive,
/// else what its family does. RSA and a bare curve can do either.
fn pk_use(cls: &AlgorithmClassification, declared: &Declared) -> PkUse {
    match &declared.primitive {
        Some(CryptoPrimitive::Signature) => return PkUse::Signature,
        Some(CryptoPrimitive::Kem | CryptoPrimitive::KeyAgree | CryptoPrimitive::Pke) => {
            return PkUse::KeyEstablishment;
        }
        _ => {}
    }
    match cls.family.as_deref() {
        Some("ECDSA" | "EDDSA" | "ED25519" | "ED448") => PkUse::Signature,
        Some("ECDH" | "X25519" | "X448" | "DH" | "MQV" | "ECMQV") => PkUse::KeyEstablishment,
        _ => PkUse::Unstated,
    }
}

/// The classical security strength of an RSA or finite-field modulus of
/// `bits` (SP 800-57 Part 1 Rev. 5 Table 2), or 0 below 1024 bits.
const fn modulus_strength(bits: u32) -> u32 {
    match bits {
        0..1024 => 0,
        1024..2048 => 80,
        2048..3072 => 112,
        3072..7680 => 128,
        7680..15360 => 192,
        _ => 256,
    }
}

/// The classical security strength of an elliptic curve, from the field
/// size its name carries ("secp192r1", "P-521", "brainpoolP256r1"; SP
/// 800-57 Part 1 Rev. 5 Table 2), and 128 or 224 bits for Curve25519 and
/// Curve448. `None` when the name carries no size.
fn curve_strength(curve: &str) -> Option<u32> {
    let name = curve.rsplit('/').next().unwrap_or(curve);
    let sizes: Vec<u32> = name
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|run| run.parse().ok())
        .collect();
    if sizes.contains(&25519) {
        return Some(128);
    }
    if sizes.contains(&448) {
        return Some(224);
    }
    let field = sizes.into_iter().find(|f| *f >= 100)?;
    Some(match field {
        0..160 => 0,
        160..224 => 80,
        224..256 => 112,
        256..384 => 128,
        384..512 => 192,
        _ => 256,
    })
}

/// Whether the SBOM shows a quantum-vulnerable algorithm below 112 bits of
/// classical security, the floor of IR 8547's transition: its declared
/// `classicalSecurityLevel`, else what its modulus or curve gives.
fn below_112_bits(cls: &AlgorithmClassification, declared: &Declared) -> bool {
    let strength = declared
        .classical_bits
        .or_else(|| match cls.family.as_deref()? {
            "RSA" | "DH" | "MQV" => cls.parameter_bits().map(modulus_strength),
            "ED25519" | "X25519" => Some(128),
            "ED448" | "X448" => Some(224),
            _ => cls
                .parameter
                .as_deref()
                .or(declared.curve.as_deref())
                .and_then(curve_strength),
        });
    strength.is_some_and(|bits| bits < 112)
}

/// How deadline mode judges, on `on`, an algorithm NIST PQC reports as
/// quantum-vulnerable: a scheme IR 8547 lists, at 112 bits or more (or of
/// unknown strength), by its transition (or the federal deadline), and by
/// the earlier deadline of a 112-bit digest it names unless it establishes
/// keys; anything else is due now.
fn nist_quantum_vulnerable(
    calendar: &Calendar,
    cls: &AlgorithmClassification,
    declared: &Declared,
    on: Date,
) -> CalendarVerdict {
    let family = cls.family.as_deref();
    if cls.class != AlgorithmClass::ClassicalQuantumVulnerable {
        return CalendarVerdict::Undated(match family {
            Some(_) => format!(
                "no transition applies: it declares quantum security level 0, and NIST IR \
                 8547 lists no transition for {}",
                cls.label()
            ),
            None => "no transition applies: its algorithm cannot be identified".to_string(),
        });
    }
    match family {
        Some("DSA") => CalendarVerdict::Undated(
            "no transition applies: FIPS 186-5 no longer approves DSA for signature \
             generation, and NIST IR 8547 lists none for it"
                .to_string(),
        ),
        Some(f) if IR8547_PUBLIC_KEY_FAMILIES.contains(&f) => {
            if below_112_bits(cls, declared) {
                CalendarVerdict::Undated(
                    "no transition applies: below 112 bits of classical security it is \
                     already disallowed (SP 800-131A Rev. 2)"
                        .to_string(),
                )
            } else {
                // A signature relies on the collision resistance of its
                // digest; key establishment does not rest on that of a
                // hash it names (a KDF's, OAEP's). An unstated use takes
                // the earlier deadline, as for the federal ones.
                let purpose = pk_use(cls, declared);
                let scheme = calendar.public_key(purpose, on);
                CalendarVerdict::Dated(match &declared.digest_112 {
                    Some(digest) if purpose != PkUse::KeyEstablishment => {
                        Calendar::over_112_bit_digest(scheme, digest, on)
                    }
                    _ => scheme,
                })
            }
        }
        _ => CalendarVerdict::Undated(format!(
            "no transition applies: NIST IR 8547 lists none for {}",
            cls.label()
        )),
    }
}

/// How deadline mode judges, on `on`, a broken algorithm under NIST PQC:
/// SHA-1 outside a signature by IR 8547 Table 8; anything else, SHA-1
/// signatures included, is disallowed now.
fn nist_broken(cls: &AlgorithmClassification, signs: bool, on: Date) -> CalendarVerdict {
    match cls.family.as_deref() {
        Some("SHA-1") if !signs => CalendarVerdict::Dated(Calendar::sha1(on)),
        Some("SHA-1") => CalendarVerdict::Undated(
            "no transition applies: SHA-1 signatures are disallowed already \
             (SP 800-131A Rev. 2)"
                .to_string(),
        ),
        _ => CalendarVerdict::Undated(format!(
            "no transition applies: no NIST standard allows {}",
            cls.label()
        )),
    }
}

/// Whether an algorithm is used as a hash function: no keyed construction
/// (HMAC, HKDF, PBKDF2) is built on it, and it is not declared a MAC, KDF
/// or DRBG. Only that use rests on the hash's collision resistance, which
/// NIST IR 8547 Table 8 rates apart from its preimage strength.
fn used_as_hash(cls: &AlgorithmClassification, declared: &Declared) -> bool {
    cls.construction.is_none()
        && !matches!(
            declared.primitive,
            Some(CryptoPrimitive::Mac | CryptoPrimitive::Kdf | CryptoPrimitive::Drbg)
        )
}

/// Whether an algorithm is a hash function NIST IR 8547 Table 8 gives 112
/// bits of collision strength, SHA-224, SHA-512/224 or SHA3-224, used as a
/// hash ([`used_as_hash`]): a keyed use does not rest on collision
/// resistance, so it is not judged at the 112-bit level.
fn is_112_bit_hash(cls: &AlgorithmClassification, declared: &Declared) -> bool {
    let hash = cls.class == AlgorithmClass::Sha2
        || (cls.class == AlgorithmClass::Sha3 && cls.family.as_deref() == Some("SHA-3"));
    hash && used_as_hash(cls, declared) && digest_bits(cls) == Some(224)
}

/// Whether an algorithm is a SHA-2 hash function used as a hash whose
/// digest size the SBOM does not state: it could be SHA-224. (A SHA-3 one
/// is not judged: SHAKE128 and SHAKE256 classify so.)
fn is_unsized_sha2(cls: &AlgorithmClassification, declared: &Declared) -> bool {
    cls.class == AlgorithmClass::Sha2 && used_as_hash(cls, declared) && digest_bits(cls).is_none()
}

/// The hash function at 112 bits of collision strength that an algorithm's
/// identity names beside it, as the digest of a signature: one its signature
/// OID ([`signature_oid_digest_112`]) or one of `texts` (its name, its family
/// string, an unresolved reference) names, as in "SHA224withRSA",
/// "ecdsa-with-SHA224" or "RSASSA-PSS-SHA3-224". Its label, or `None`.
fn digest_112_named<'a>(
    texts: impl IntoIterator<Item = &'a str>,
    oid: Option<&str>,
) -> Option<String> {
    if let Some(digest) = oid.and_then(signature_oid_digest_112) {
        return Some(digest.to_string());
    }
    texts
        .into_iter()
        .flat_map(classify_algorithm_names_guarded)
        .find(|m| is_112_bit_hash(m, &Declared::default()))
        .map(|m| m.label())
}

/// The digest of a signature OID at 112 bits of collision strength, which
/// the classification reads as the scheme alone: sha224WithRSAEncryption
/// and sha512-224WithRSAEncryption (RFC 8017 Appendix C), ecdsa-with-SHA224
/// (RFC 5758), and ECDSA and RSA PKCS #1 v1.5 with SHA3-224 (NIST CSOR
/// 2.16.840.1.101.3.4.3.9 and .13). The DSA ones are not listed: no
/// transition dates DSA.
fn signature_oid_digest_112(oid: &str) -> Option<&'static str> {
    match oid.trim() {
        "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => Some("SHA-224"),
        "1.2.840.113549.1.1.15" => Some("SHA-512/224"),
        "2.16.840.1.101.3.4.3.9" | "2.16.840.1.101.3.4.3.13" => Some("SHA3-224"),
        _ => None,
    }
}

/// Whether a classified algorithm is CNSA 1.0 ([`cnsa1_acceptable`]), with
/// what its component declares standing in for what the classification
/// lacks: the `ellipticCurve` for the curve, and 128 bits of classical
/// security or more for the RSA or DH modulus (3072 bits give 128).
fn cnsa1_with_evidence(cls: &AlgorithmClassification, declared: &Declared) -> bool {
    if cnsa1_acceptable(cls) {
        return true;
    }
    match cls.family.as_deref() {
        Some("ECDH" | "ECDSA" | "EC") if cls.parameter.is_none() => {
            declared.curve.as_deref().is_some_and(|curve| {
                cnsa1_acceptable(&AlgorithmClassification {
                    parameter: Some(curve.to_string()),
                    ..cls.clone()
                })
            })
        }
        Some("RSA" | "DH") if cls.parameter_bits().is_none() => {
            declared.classical_bits.is_some_and(|bits| bits >= 128)
        }
        _ => false,
    }
}

/// How deadline mode judges, on `on`, an algorithm CNSA 2.0 does not
/// approve: a quantum-vulnerable CNSA 1.0 algorithm by the timeline of its
/// equipment category; anything else is outside CNSA 1.0 as well, and due
/// now.
fn cnsa_not_approved(
    calendar: &Calendar,
    cls: &AlgorithmClassification,
    declared: &Declared,
    on: Date,
) -> CalendarVerdict {
    if cls.class == AlgorithmClass::ClassicalQuantumVulnerable && cnsa1_with_evidence(cls, declared)
    {
        CalendarVerdict::Dated(calendar.cnsa1(on))
    } else {
        CalendarVerdict::Undated(format!(
            "no transition applies: {} is not a CNSA 1.0 algorithm",
            cls.label()
        ))
    }
}

/// A certificate's `notValidAfter`, when it falls after the evaluation date:
/// the certificate keeps its signature until it expires, so deadline mode
/// judges it on the later of the two dates.
fn certificate_expiry_after_today(
    calendar: &Calendar,
    cert: Option<&CertificateProperties>,
) -> Option<Date> {
    cert.and_then(|c| c.not_valid_after)
        .map(|expiry| expiry.date_utc())
        .filter(|expiry| *expiry > calendar.today)
}

/// What a finding takes from deadline mode: its severity, the note its
/// message ends with, and its deadline. Readiness mode keeps the Error and
/// adds neither.
struct Calendared {
    severity: ViolationSeverity,
    note: String,
    deadline: Option<Deadline>,
}

impl Calendared {
    /// The finding as `verdict` judges it (`None` in readiness mode), on a
    /// certificate's later `expiry` when it was judged on that date.
    fn of(verdict: Option<CalendarVerdict>, expiry: Option<Date>) -> Self {
        match verdict {
            None => Self {
                severity: ViolationSeverity::Error,
                note: String::new(),
                deadline: None,
            },
            Some(CalendarVerdict::Dated(dated)) => Self {
                severity: dated.severity,
                note: match expiry {
                    Some(on) => format!(
                        "; valid until {on}, so judged on that date: {}",
                        dated.status
                    ),
                    None => format!("; {}", dated.status),
                },
                deadline: Some(dated.deadline),
            },
            Some(CalendarVerdict::Undated(reason)) => Self {
                severity: ViolationSeverity::Error,
                note: format!("; {reason}"),
                deadline: None,
            },
        }
    }

    /// The finding as the most urgent of `verdicts` judges it, for a
    /// protocol finding that names several algorithms; readiness mode when
    /// there are none.
    fn most_urgent(verdicts: impl IntoIterator<Item = Option<CalendarVerdict>>) -> Self {
        let verdict = verdicts
            .into_iter()
            .flatten()
            .reduce(CalendarVerdict::most_urgent);
        Self::of(verdict, None)
    }
}

/// One algorithm a protocol finding names, and how deadline mode judges it
/// (`None` in readiness mode).
struct Offender {
    label: String,
    verdict: Option<CalendarVerdict>,
}

/// Add `label` to a protocol finding's offenders, once.
fn add_offender(
    offenders: &mut Vec<Offender>,
    label: String,
    verdict: impl FnOnce() -> Option<CalendarVerdict>,
) {
    if !offenders.iter().any(|o| o.label == label) {
        offenders.push(Offender {
            label,
            verdict: verdict(),
        });
    }
}

/// Why SBOM-PQC-PROTO-003 did not run: the federal TLS 1.3 deadline applies
/// to the federal profile of deadline mode only.
const FEDERAL_TLS13_NOT_RUN: &str = "the federal TLS 1.3 deadline is checked only under \
     --pqc-mode deadline --pqc-profile federal";

/// What a protocol asset declares of itself, as a finding's observed value:
/// its type and version (`tls 1.2`), or its type alone.
fn observed_protocol(proto: &ProtocolProperties) -> Option<String> {
    match proto.version.as_deref() {
        Some(version) => observed(&format!("{} {version}", proto.protocol_type)),
        None => observed(&proto.protocol_type.to_string()),
    }
}

/// The algorithm identity a crypto asset declares, as the observed value of
/// a finding about an algorithm the classifier cannot name: its
/// `algorithmFamily`, else its OID (from its crypto properties `cp`). `None`
/// when it declares neither (its name is the finding's element).
fn observed_identity(cp: &CryptoProperties) -> Option<String> {
    cp.algorithm_properties
        .as_ref()
        .and_then(|a| a.algorithm_family.as_deref())
        .or(cp.oid.as_deref())
        .and_then(observed)
}

/// The requirement string displayed for each CNSA 2.0 rule.
fn cnsa2_requirement(rule_id: &str) -> &'static str {
    match rule_id {
        "SBOM-CNSA2-ALG-001" => "CNSA 2.0 Symmetric",
        "SBOM-CNSA2-ALG-002" => "CNSA 2.0 Hash",
        "SBOM-CNSA2-ALG-003" => "CNSA 2.0 KEM",
        "SBOM-CNSA2-ALG-004" => "CNSA 2.0 Signature",
        "SBOM-CNSA2-ALG-005" => "CNSA 2.0: broken algorithm",
        "SBOM-CNSA2-ALG-006" => "CNSA 2.0 PQC Migration",
        _ => "CNSA 2.0 Approved Algorithms",
    }
}

/// Parse a TLS/DTLS version string tolerantly, shared by the CNSA 2.0 and
/// PQC version gates so the two standards cannot disagree on the same
/// input: "1.3", "TLSv1.3", "tls1.3", "TLS 1.3", "v1.3", "1.3.0", and
/// "DTLSv1.3" all yield `(1, 3)`; "TLSv1" yields `(1, 0)`. Returns `None`
/// when no leading major version can be parsed.
fn parse_tls_version(v: &str) -> Option<(u32, u32)> {
    let s = v.trim().to_ascii_lowercase();
    let s = s
        .strip_prefix("dtls")
        .or_else(|| s.strip_prefix("tls"))
        .unwrap_or(&s)
        .trim_start();
    let s = s.strip_prefix('v').unwrap_or(s).trim_start();
    let mut parts = s.split('.');
    let major: u32 = parts.next()?.trim().parse().ok()?;
    let minor: u32 = parts.next().map_or(Some(0), |p| p.trim().parse().ok())?;
    Some((major, minor))
}

/// Whether the TLS/DTLS `version` string is below `min`. Unparseable
/// versions return `false` (the callers report them as "cannot verify").
fn tls_version_below(version: &str, min: (u32, u32)) -> bool {
    parse_tls_version(version).is_some_and(|v| v < min)
}

/// Why a protocol offers nothing to evaluate: what it does declare (type
/// and version) and exactly which evaluable fields are absent. A declared
/// version alone names no algorithm, so the asset still cannot be judged —
/// but the message must not claim the version is missing.
fn unevaluable_protocol_detail(comp_name: &str, proto: &ProtocolProperties) -> String {
    let declared = match proto.version.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => format!("{} {v}", proto.protocol_type),
        _ => format!("{}, no version", proto.protocol_type),
    };
    let missing = if proto.protocol_type.is_ike_family() {
        "cipher suites, algorithm references (cryptoRefArray / \
         relatedCryptographicAssets) or IKEv2 transform types"
    } else {
        "cipher suites or algorithm references (cryptoRefArray / \
         relatedCryptographicAssets)"
    };
    format!("Protocol '{comp_name}' ({declared}) declares no {missing}")
}

/// Whether a protocol asset is SSL (obsolete under every profile here).
fn is_ssl_protocol(proto: &ProtocolProperties) -> bool {
    matches!(&proto.protocol_type, ProtocolType::Other(s) if s.to_lowercase().contains("ssl"))
}

/// Finding detail of a PROTO-002 finding about one cipher suite, so a
/// protocol's suites keep a finding key each: what the SBOM calls the suite
/// — its name, else its IANA identifiers, else its algorithm references.
/// The suite's TLS groups and its signature schemes are judged in findings
/// of their own, whose details add `/tls-groups` and
/// `/tls-signature-schemes` to this one ([`tls_offers`]).
fn cipher_suite_detail(suite: &CipherSuite) -> String {
    match suite.name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ if !suite.identifiers.is_empty() => suite.identifiers.join(","),
        _ => suite.algorithms.join(","),
    }
}

// ════════════════════════════════════════════════════════════════════
// Declarations that contradict the algorithm
// ════════════════════════════════════════════════════════════════════

/// The NIST security category of a classified algorithm, where its
/// standard states one for the parameter set: FIPS 203 §8 (ML-KEM),
/// FIPS 204 Table 1 (ML-DSA), FIPS 205 Table 2 (SLH-DSA), and the AES key
/// sizes that define categories 1, 3 and 5.
fn security_category(cls: &AlgorithmClassification) -> Option<u8> {
    use AlgorithmClass::PostQuantum as Pq;
    let parameter = cls.parameter.as_deref()?;
    match cls.class {
        Pq(PqcKind::MlKem) => match parameter {
            "512" => Some(1),
            "768" => Some(3),
            "1024" => Some(5),
            _ => None,
        },
        Pq(PqcKind::MlDsa) => match parameter {
            "44" => Some(2),
            "65" => Some(3),
            "87" => Some(5),
            _ => None,
        },
        Pq(PqcKind::SlhDsa) if cls.parameter_set_status() == ParameterSetStatus::Defined => {
            ["128", "192", "256"]
                .iter()
                .zip([1, 3, 5])
                .find_map(|(bits, category)| parameter.contains(bits).then_some(category))
        }
        AlgorithmClass::Symmetric if cls.family.as_deref() == Some("AES") => match parameter {
            "128" => Some(1),
            "192" => Some(3),
            "256" => Some(5),
            _ => None,
        },
        _ => None,
    }
}

/// How a declared `nistQuantumSecurityLevel` contradicts the algorithm the
/// asset is classified as, as a phrase that completes "… declares
/// nistQuantumSecurityLevel N, but …"; `None` when the two can both be
/// right, or the classification says nothing of the level.
///
/// The classification decides what the algorithm is; the declared level
/// is a claim about it. A level that contradicts a classified algorithm is
/// a faulty declaration, not a property of the algorithm: ML-KEM-1024
/// declared at level 0 is not quantum-vulnerable, and RSA-2048 declared at
/// level 5 is not quantum-safe. A PQ/T hybrid is read by its post-quantum
/// part.
///
/// A post-quantum parameter set fixes its category, so a level that
/// differs either way says the two fields describe different parameter
/// sets. A symmetric cipher is held only to a level it does not reach, or
/// to level 0: AES-256 is widely declared at level 1, which claims less
/// than the cipher gives and misleads nobody.
fn level_contradiction(cls: &AlgorithmClassification, declared: u8) -> Option<String> {
    use AlgorithmClass as C;
    let subject = pqc_subject(cls);
    if let Some(category) = security_category(subject) {
        let contradicts = if subject.class == C::Symmetric {
            declared == 0 || declared > category
        } else {
            declared != category
        };
        return contradicts.then(|| format!("{} is security category {category}", subject.label()));
    }
    match subject.class {
        C::PostQuantum(_) if declared == 0 => Some(format!(
            "{} is a post-quantum algorithm, which level 0 (quantum-vulnerable) denies",
            subject.label()
        )),
        C::Sha2 | C::Sha3 if declared == 0 && digest_bits(subject).is_some_and(|b| b >= 256) => {
            Some(format!(
                "{} is no quantum-vulnerable algorithm (level 0)",
                subject.label()
            ))
        }
        C::ClassicalQuantumVulnerable if declared > 0 => Some(format!(
            "{} is quantum-vulnerable (level 0), whatever its key size",
            subject.label()
        )),
        _ => None,
    }
}

/// What a declared `primitive` contradicts in the algorithm, as a phrase
/// that completes "… is declared as the primitive P, but …": a signature
/// scheme declared as a KEM, a KEM or key agreement declared as a
/// signature. Only the families that do one thing are judged; RSA, a bare
/// curve and the symmetric primitives serve several uses.
fn primitive_contradiction(
    cls: &AlgorithmClassification,
    primitive: &CryptoPrimitive,
) -> Option<String> {
    use CryptoPrimitive as P;
    if cls.hybrid.is_some() || cls.construction.is_some() {
        return None;
    }
    let family = cls.family.as_deref()?;
    let signs = matches!(
        family,
        "ML-DSA"
            | "SLH-DSA"
            | "FN-DSA"
            | "LMS"
            | "HSS"
            | "XMSS"
            | "XMSS^MT"
            | "ECDSA"
            | "EDDSA"
            | "ED25519"
            | "ED448"
            | "DSA"
    );
    let establishes = matches!(
        family,
        "ML-KEM" | "ECDH" | "X25519" | "X448" | "DH" | "MQV" | "ECMQV"
    );
    // What the declaration says the asset does.
    let declared_signs = matches!(primitive, P::Signature);
    let declared_establishes = matches!(primitive, P::Kem | P::KeyAgree | P::Pke);
    let declared_symmetric = matches!(
        primitive,
        P::Ae | P::BlockCipher | P::StreamCipher | P::Hash | P::Mac | P::Xof
    );
    if signs && (declared_establishes || declared_symmetric) {
        Some(format!("{} is a signature scheme", cls.label()))
    } else if establishes && (declared_signs || declared_symmetric) {
        Some(format!("{} is a key-establishment scheme", cls.label()))
    } else {
        None
    }
}

/// A contradiction in how an algorithm asset identifies itself.
struct Contradiction {
    /// Whether the asset's fields name different algorithms, so that which
    /// algorithm it is cannot be told; else the primitive alone is off.
    which_algorithm: bool,
    /// The contradiction, as a sentence without its subject.
    sentence: String,
    /// What was read, for the finding's `observed`.
    observed: String,
}

/// The contradictions in how an algorithm asset identifies itself: the
/// fields that name different algorithms, and a primitive the algorithm
/// cannot be.
fn identity_contradictions(
    comp: &ComponentView<'_, '_>,
    cp: &CryptoProperties,
) -> Vec<Contradiction> {
    let mut found = Vec::new();
    if let Some(conflict) = comp.algorithm_conflict() {
        // The most severe reading is judged; among readings of one
        // severity, the one of the most authoritative field.
        let judged = comp.algorithm();
        let why = match conflict.readings.first() {
            Some((source, first)) if first == judged => {
                format!("as its {} names it", source.field())
            }
            _ => "the most severe of them".to_string(),
        };
        found.push(Contradiction {
            which_algorithm: true,
            sentence: format!(
                "names different algorithms in its fields ({}); it is judged as {}, {why}",
                conflict.describe(),
                judged.label()
            ),
            observed: conflict.describe(),
        });
    }
    if let Some(algo) = &cp.algorithm_properties
        && let Some(but) = primitive_contradiction(comp.algorithm(), &algo.primitive)
    {
        found.push(Contradiction {
            which_algorithm: false,
            sentence: format!("is declared as the primitive {}, but {but}", algo.primitive),
            observed: format!("{} as {}", comp.algorithm().label(), algo.primitive),
        });
    }
    found
}

/// A finding on one cryptographic asset, with the fields every such
/// finding shares.
fn asset_finding(
    comp: &ComponentView<'_, '_>,
    severity: ViolationSeverity,
    rule_id: &'static str,
    requirement: &str,
    message: String,
    observed_value: Option<String>,
) -> Violation {
    Violation {
        severity,
        category: ViolationCategory::CryptographyInfo,
        message,
        element: Some(comp.name().to_string()),
        requirement: requirement.to_string(),
        rule_id,
        component_id: Some(comp.canonical_id().value().to_string()),
        counts: None,
        standard_refs: Cow::Borrowed(&[]),
        remediation: None,
        finding_detail: None,
        severity_override: None,
        deadline: None,
        field: None,
        observed: observed_value,
    }
}

/// How many components [`origin_note`] names in a list before it counts
/// the rest.
const ORIGIN_NAMED: usize = 3;

/// Where a cryptographic asset comes from, as the end of a finding's
/// message: the components that implement it and the ones that use it, as
/// the SBOM's relationships state them ("; implemented by openssl 3.2.1;
/// used by payments-core 2.4.0"). Empty when no relationship names the
/// asset. A finding says an algorithm is in the product; this says which
/// dependency to replace or reconfigure.
fn origin_note(comp: &ComponentView<'_, '_>) -> String {
    fn named<'e, 'a: 'e>(
        components: impl ExactSizeIterator<Item = ComponentView<'e, 'a>>,
    ) -> Option<String> {
        let rest = components.len().saturating_sub(ORIGIN_NAMED);
        let names: Vec<String> = components
            .take(ORIGIN_NAMED)
            .map(|c| match c.version().value.known() {
                Some(version) => format!("{} {version}", c.name()),
                None => c.name().to_string(),
            })
            .collect();
        if names.is_empty() {
            return None;
        }
        let names = names.join(", ");
        Some(if rest == 0 {
            names
        } else {
            format!("{names} and {rest} more")
        })
    }
    let implemented = named(comp.implemented_by()).map(|names| format!("; implemented by {names}"));
    let used = named(comp.used_by()).map(|names| format!("; used by {names}"));
    [implemented, used].into_iter().flatten().collect()
}

/// End the message of each of `findings`, which are the findings on the
/// cryptographic asset `comp`, with where the asset comes from
/// ([`origin_note`]). A message is no part of a finding's key, so the note
/// changes no finding id.
fn note_origin(comp: &ComponentView<'_, '_>, findings: &mut [Violation]) {
    if findings.is_empty() {
        return;
    }
    let note = origin_note(comp);
    if note.is_empty() {
        return;
    }
    for finding in findings {
        finding.message.push_str(&note);
    }
}

// ════════════════════════════════════════════════════════════════════
// Keys: a certificate's subject key, key material, the TLS 1.3 key exchange
// ════════════════════════════════════════════════════════════════════

/// The severity of a finding of a check that is new in this release: at
/// most a Warning, so that a CBOM that passed a gate still passes it.
/// `--rule` raises it for a gate that wants it.
fn at_most_warning(severity: ViolationSeverity) -> ViolationSeverity {
    match severity {
        ViolationSeverity::Error => ViolationSeverity::Warning,
        other => other,
    }
}

/// The reference that names the algorithm of the key `bom_ref` points at:
/// the `algorithmRef` of key material, else the reference itself (an
/// algorithm asset, or a name to read).
fn key_algorithm_ref<'r>(bom_ref: &'r str, ev: &'r SbomEvidence<'_>) -> &'r str {
    ev.resolve_bom_ref(bom_ref)
        .and_then(|target| target.crypto_properties())
        .and_then(|cp| cp.related_crypto_material_properties.as_ref())
        .and_then(|material| material.algorithm_ref.as_deref())
        .unwrap_or(bom_ref)
}

/// Whether `bom_ref` resolves to an algorithm asset of the inventory, which
/// the algorithm checks judge themselves.
fn is_inventory_algorithm(bom_ref: &str, ev: &SbomEvidence<'_>) -> bool {
    ev.resolve_bom_ref(bom_ref).is_some_and(|target| {
        target
            .crypto_properties()
            .is_some_and(|cp| cp.asset_type == CryptoAssetType::Algorithm)
    })
}

/// Whether related crypto material is a key, as opposed to a digest, a
/// nonce, a password and the like.
fn is_key(material: &CryptoMaterialType) -> bool {
    use CryptoMaterialType as M;
    matches!(
        material,
        M::PublicKey | M::PrivateKey | M::SymmetricKey | M::SecretKey | M::KeyPair
    )
}

/// Whether key material is a symmetric key.
fn is_symmetric_key(material: &CryptoMaterialType) -> bool {
    matches!(
        material,
        CryptoMaterialType::SymmetricKey | CryptoMaterialType::SecretKey
    )
}

/// What a key's declared size contradicts in the algorithm its
/// `algorithmRef` names, as a phrase that completes "… declares a size of
/// N bits, but …". Only the families whose parameter is the key size are
/// compared: RSA, DH and DSA (the modulus) and AES.
fn key_size_contradiction(cls: &AlgorithmClassification, size: Option<u32>) -> Option<String> {
    let size = size?;
    if cls.construction.is_some() || !matches!(cls.family.as_deref()?, "RSA" | "DH" | "DSA" | "AES")
    {
        return None;
    }
    let stated: u32 = cls.parameter.as_deref()?.trim().parse().ok()?;
    (stated != size).then(|| format!("its algorithm is {}", cls.label()))
}

/// Whether an algorithm establishes keys: a KEM, a key agreement, or a
/// hybrid of the two. `primitive` is what its asset declares, if anything.
fn establishes_keys(cls: &AlgorithmClassification, primitive: Option<&CryptoPrimitive>) -> bool {
    if matches!(
        primitive,
        Some(CryptoPrimitive::Kem | CryptoPrimitive::KeyAgree)
    ) {
        return true;
    }
    // A hybrid by its post-quantum part: a KEM, or a signature scheme.
    let subject = pqc_subject(cls);
    matches!(subject.class, AlgorithmClass::PostQuantum(kind) if kind.is_kem())
        || matches!(
            subject.family.as_deref(),
            Some("ECDH" | "X25519" | "X448" | "DH" | "MQV" | "ECMQV")
        )
}

/// Whether a protocol asset is TLS 1.3 or DTLS 1.3.
fn is_tls13(proto: &ProtocolProperties) -> bool {
    matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
        && proto.version.as_deref().and_then(parse_tls_version) == Some((1, 3))
}

/// Whether a TLS 1.3 protocol asset says how it establishes keys. A TLS
/// 1.3 cipher suite names the cipher and the hash only (RFC 8446 §B.4), so
/// the key exchange has to come from somewhere else: the groups the suite
/// offers (CycloneDX 1.7 `tlsGroups`), or a key-establishment algorithm the
/// suite or the protocol references, names or depends on.
fn tls13_names_key_exchange(
    comp: &ComponentView<'_, '_>,
    proto: &ProtocolProperties,
    ev: &SbomEvidence<'_>,
) -> bool {
    let referenced = |bom_ref: &String| {
        let (cls, _) = classify_bom_ref(bom_ref, ev);
        establishes_keys(&cls, Declared::of_ref(bom_ref, ev).primitive.as_ref())
    };
    proto.cipher_suites.iter().any(|suite| {
        suite.tls_groups.iter().any(|group| !is_tls_grease(group))
            || suite.algorithms.iter().any(referenced)
            || suite.name.as_deref().is_some_and(|name| {
                classify_algorithm_names(name)
                    .iter()
                    .any(|cls| establishes_keys(cls, None))
            })
    }) || proto.crypto_ref_array.iter().any(referenced)
        || algorithms_depended_on(comp, proto).iter().any(|target| {
            establishes_keys(
                target.algorithm(),
                target.algorithm_declared().primitive.as_ref(),
            )
        })
}

/// The algorithm assets that are in the inventory only as the classical part
/// of a PQ/T hybrid, such as the X25519 a CBOM lists under X25519MLKEM768.
///
/// An asset is one when something depends on it, everything that does is a
/// hybrid algorithm asset that passes and has it as its classical part,
/// whoever `provides` it also provides such a hybrid, and no protocol,
/// certificate or key refers to it. Any other use takes it out, so
/// `validate` rejects it and `diff` compares it as any other algorithm.
pub(super) fn hybrid_part_assets(ev: &SbomEvidence<'_>) -> HashSet<CanonicalId> {
    let mut parts = HashSet::new();
    for part in ev.components() {
        if !is_algorithm_asset(&part) || part.dependents().len() == 0 {
            continue;
        }
        if !part
            .dependents()
            .all(|whole| is_algorithm_asset(&whole) && has_part(&whole, &part))
        {
            continue;
        }
        // A library that provides the part and no hybrid offers it alone.
        let of_hybrid: HashSet<&CanonicalId> = part
            .dependents()
            .flat_map(|whole| whole.implemented_by())
            .map(|provider| provider.canonical_id())
            .collect();
        if part
            .implemented_by()
            .all(|provider| of_hybrid.contains(provider.canonical_id()))
        {
            parts.insert(part.canonical_id().clone());
        }
    }
    if !parts.is_empty() {
        for comp in ev.components() {
            let Some(cp) = comp.crypto_properties() else {
                continue;
            };
            for named in crypto_refs(cp) {
                if let Some(target) = ev.resolve_bom_ref(&named) {
                    parts.remove(target.canonical_id());
                }
            }
        }
    }
    parts
}

fn is_algorithm_asset(comp: &ComponentView<'_, '_>) -> bool {
    *comp.component_type() == ComponentType::Cryptographic
        && comp
            .crypto_properties()
            .is_some_and(|c| c.asset_type == CryptoAssetType::Algorithm)
}

/// Whether the algorithm asset `part` is the classical part of the hybrid
/// asset `whole`, one that passes.
fn has_part(whole: &ComponentView<'_, '_>, part: &ComponentView<'_, '_>) -> bool {
    let posture = |comp: &ComponentView<'_, '_>| {
        let level = comp
            .crypto_properties()
            .and_then(|c| c.algorithm_properties.as_ref())
            .and_then(|a| a.nist_quantum_security_level);
        QuantumPosture::of(comp.algorithm(), level)
    };
    let part_cls = part.algorithm();
    let Some(classical) = whole.algorithm().hybrid_parts().map(|p| &p.classical) else {
        return false;
    };
    let family = |cls: &AlgorithmClassification| {
        cls.family.as_deref().map(|f| match f {
            "ECDSA" | "ECDH" | "EC" => "ECC".to_string(),
            f => f.to_ascii_uppercase(),
        })
    };
    // ECDSA over P-384 is no part of a hybrid over P-256.
    let same_strength = match (
        comparable_strength(classical),
        comparable_strength(part_cls),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    posture(whole) == QuantumPosture::Safe
        && posture(part) == QuantumPosture::Vulnerable
        && family(classical).is_some()
        && family(classical) == family(part_cls)
        && same_strength
}

/// Every bom-ref a crypto asset names another one by.
fn crypto_refs(cp: &CryptoProperties) -> Vec<String> {
    let mut refs: Vec<String> = Vec::new();
    if let Some(proto) = &cp.protocol_properties {
        refs.extend(
            proto
                .cipher_suites
                .iter()
                .flat_map(|suite| suite.algorithms.iter().cloned()),
        );
        refs.extend(proto.crypto_ref_array.iter().cloned());
        if let Some(ike) = &proto.ikev2_transform_types {
            refs.extend(
                ike.judged_transforms()
                    .into_iter()
                    .filter_map(|t| t.algorithm_ref),
            );
        }
    }
    if let Some(cert) = &cp.certificate_properties {
        refs.extend(cert.signature_algorithm_ref.clone());
        refs.extend(cert.subject_public_key_ref.clone());
        refs.extend(cert.related_crypto_assets.iter().map(|a| a.bom_ref.clone()));
    }
    if let Some(material) = &cp.related_crypto_material_properties {
        refs.extend(material.algorithm_ref.clone());
        refs.extend(
            material
                .secured_by
                .as_ref()
                .and_then(|s| s.algorithm_ref.clone()),
        );
        refs.extend(
            material
                .related_crypto_assets
                .iter()
                .map(|a| a.bom_ref.clone()),
        );
    }
    refs
}

/// Finding details of the PROTO-002 findings that judge a protocol's IKEv2
/// transforms and its crypto references as a whole (one each per protocol,
/// beside one per cipher suite).
const IKEV2_TRANSFORMS_DETAIL: &str = "ikev2-transforms";
const CRYPTO_REFS_DETAIL: &str = "crypto-refs";
/// Finding detail of the PROTO-002 finding on the algorithms a protocol's
/// specification fixes ([`fixed_suite`]).
const FIXED_SUITE_DETAIL: &str = "fixed-suite";
/// The finding detail of a protocol judged by the algorithm assets it
/// depends on.
const DEPENDS_ON_DETAIL: &str = "depends-on";

/// The algorithm assets a protocol depends on (CycloneDX
/// `dependencies[].dependsOn`) and names nowhere else: cdxgen states a
/// protocol's algorithms that way, with no cipher suite. One the protocol
/// also names in a cipher suite or in its references is judged there.
fn algorithms_depended_on<'e, 'a>(
    comp: &ComponentView<'e, 'a>,
    proto: &ProtocolProperties,
) -> Vec<ComponentView<'e, 'a>> {
    comp.uses()
        .filter(|target| {
            target
                .crypto_properties()
                .is_some_and(|c| c.asset_type == CryptoAssetType::Algorithm)
        })
        .filter(|target| {
            !proto
                .cipher_suites
                .iter()
                .flat_map(|suite| &suite.algorithms)
                .chain(&proto.crypto_ref_array)
                .any(|named| target.is_named_by(named))
        })
        .collect()
}

/// The algorithms a protocol asset names in one place.
pub(super) struct ProtocolSource {
    /// Completes "Protocol '<name>' ... broken or quantum-vulnerable
    /// algorithms".
    context: String,
    /// The finding detail of a PROTO-002 finding on this source.
    detail: String,
    /// Each algorithm, with what is declared beside it.
    pub(super) algorithms: Vec<(AlgorithmClassification, Declared)>,
}

/// Every algorithm a protocol asset names, source by source: its cipher
/// suites, the TLS groups and signature schemes they offer, its IKEv2
/// transforms, its crypto references, the algorithm assets it depends on,
/// and, when it names none, the suite its specification fixes. The NIST PQC
/// check judges these and `diff` compares them, so that the two read the same
/// protocol. What cannot be read is added to `unverifiable`.
pub(super) fn protocol_sources(
    comp: &ComponentView<'_, '_>,
    proto: &ProtocolProperties,
    ev: &SbomEvidence<'_>,
    unverifiable: &mut Vec<String>,
) -> Vec<ProtocolSource> {
    let mut sources = Vec::new();
    let referenced = |bom_ref: &str, cls: &AlgorithmClassification| {
        (cls.clone(), Declared::of_ref(bom_ref, ev).into_owned())
    };

    for suite in &proto.cipher_suites {
        let name = suite.name.as_deref().unwrap_or("(unnamed)");
        let mut algorithms = Vec::new();
        for algo_ref in &suite.algorithms {
            let (cls, _) = classify_bom_ref(algo_ref, ev);
            if cls.class == AlgorithmClass::Unknown {
                unverifiable.push(algo_ref.clone());
            } else {
                algorithms.push(referenced(algo_ref, &cls));
            }
        }
        // A suite name's SHA is its record MAC, not a signature.
        if let Some(name) = &suite.name {
            for cls in classify_algorithm_names(name) {
                algorithms.push((cls, Declared::default()));
            }
        }
        sources.push(ProtocolSource {
            context: format!("cipher suite '{name}' includes"),
            detail: cipher_suite_detail(suite),
            algorithms,
        });
        // The TLS groups and signature schemes offered with the suite.
        for (offered, detail_suffix, primitive, offers) in tls_offers(suite) {
            let declared = Declared::used_for(primitive);
            let mut algorithms = Vec::new();
            for offer in offers {
                match offer {
                    Ok(cls) => algorithms.push((cls, declared.clone())),
                    Err(label) => unverifiable.push(label),
                }
            }
            sources.push(ProtocolSource {
                context: format!("cipher suite '{name}' offers {offered} with"),
                detail: format!("{}/{detail_suffix}", cipher_suite_detail(suite)),
                algorithms,
            });
        }
    }

    // IKEv2 key exchange methods establish keys; its SHA-1 is a PRF or an
    // integrity MAC.
    if let Some(ike) = &proto.ikev2_transform_types {
        let key_exchange = Declared::used_for(CryptoPrimitive::KeyAgree);
        let mut algorithms = Vec::new();
        for judged_transform in ike_judged_transforms(ike, ev) {
            match judged_transform {
                Ok((cls, _)) => algorithms.push((cls, key_exchange.clone())),
                Err(label) => unverifiable.push(label),
            }
        }
        sources.push(ProtocolSource {
            context: "IKEv2 transforms include".to_string(),
            detail: IKEV2_TRANSFORMS_DETAIL.to_string(),
            algorithms,
        });
    }

    let mut algorithms = Vec::new();
    for r in &proto.crypto_ref_array {
        match ev.resolve_bom_ref(r) {
            Some(target) => {
                if target
                    .crypto_properties()
                    .is_some_and(|c| c.asset_type == CryptoAssetType::Algorithm)
                {
                    algorithms.push((
                        target.algorithm().clone(),
                        target.algorithm_declared().clone(),
                    ));
                }
            }
            None => {
                if let Some(cls) = worst_classification(classify_algorithm_names_guarded(r)) {
                    algorithms.push(referenced(r, &cls));
                } else {
                    unverifiable.push(r.clone());
                }
            }
        }
    }
    sources.push(ProtocolSource {
        context: "references".to_string(),
        detail: CRYPTO_REFS_DETAIL.to_string(),
        algorithms,
    });
    // The algorithm assets the protocol depends on.
    sources.push(ProtocolSource {
        context: "depends on".to_string(),
        detail: DEPENDS_ON_DETAIL.to_string(),
        algorithms: algorithms_depended_on(comp, proto)
            .iter()
            .map(|target| {
                (
                    target.algorithm().clone(),
                    target.algorithm_declared().clone(),
                )
            })
            .collect(),
    });
    // A protocol with no cipher agility that names no algorithm is judged by
    // the suite its specification fixes.
    let names_one = sources.iter().flat_map(|s| &s.algorithms).any(|(cls, _)| {
        cls.class != AlgorithmClass::Unknown
            && !(cls.class == AlgorithmClass::Hybrid
                && pqc_subject(cls).class == AlgorithmClass::Unknown)
    });
    if !names_one && let Some(suite) = fixed_suite(proto) {
        sources.push(ProtocolSource {
            context: format!(
                "is {}, whose fixed suite ({}) uses",
                suite.protocol, suite.name
            ),
            detail: FIXED_SUITE_DETAIL.to_string(),
            algorithms: suite.algorithms,
        });
    }
    sources
}

/// The suite a protocol's specification fixes ([`fixed_suite`]).
struct FixedSuite {
    /// The protocol, as findings name it.
    protocol: &'static str,
    /// The name of the suite.
    name: &'static str,
    /// Its algorithms, each with what the protocol uses it for.
    algorithms: Vec<(AlgorithmClassification, Declared)>,
}

/// The algorithms of a protocol whose specification fixes them. `None` for
/// a protocol that negotiates its algorithms, which is every other one.
///
/// WireGuard has no cipher agility. Every tunnel runs the Noise handshake
/// `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: Curve25519 for the key
/// exchange, ChaCha20-Poly1305 for authenticated encryption and BLAKE2s for
/// hashing (Donenfeld, "WireGuard: Next Generation Kernel Network Tunnel",
/// §5.4; wireguard.com/protocol). The pre-shared key the handshake can mix
/// in is optional and symmetric: it changes none of the three.
fn fixed_suite(proto: &ProtocolProperties) -> Option<FixedSuite> {
    let algorithms: &[(&str, CryptoPrimitive)] = match proto.protocol_type {
        ProtocolType::Wireguard => &[
            ("X25519", CryptoPrimitive::KeyAgree),
            ("ChaCha20-Poly1305", CryptoPrimitive::Ae),
            ("BLAKE2s", CryptoPrimitive::Hash),
        ],
        _ => return None,
    };
    let algorithms = algorithms
        .iter()
        .filter_map(|(name, primitive)| {
            let cls = worst_classification(classify_algorithm_names(name))?;
            Some((cls, Declared::used_for(primitive.clone())))
        })
        .collect();
    Some(FixedSuite {
        protocol: "WireGuard",
        name: "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
        algorithms,
    })
}
/// Finding detail of the PROTO-UNKNOWN finding on a TLS 1.3 protocol that
/// names no key exchange.
const TLS13_KEY_EXCHANGE_DETAIL: &str = "tls13-key-exchange";

impl ComplianceChecker {
    // ════════════════════════════════════════════════════════════════════
    // CNSA 2.0 compliance checks
    // ════════════════════════════════════════════════════════════════════

    pub(crate) fn check_cnsa2(&self, ctx: &ComplianceContext<'_, '_>, findings: &mut Findings) {
        use crate::model::ComponentType;

        let violations = &mut findings.violations;
        // Deadline mode's calendar; `None` in readiness mode.
        let calendar = self.pqc_calendar(ctx.ev.as_of().date_utc());
        let calendar = calendar.as_ref();

        // Count only assets the classifier could actually judge against the
        // CNSA 2.0 allowlist, so an inventory of unidentifiable assets
        // cannot satisfy the CNSA2-000 gate.
        let mut crypto_assets_evaluated = 0usize;

        // All components: the loop selects cryptographic assets by type.
        for comp in ctx.ev.components() {
            if *comp.component_type() != ComponentType::Cryptographic {
                continue;
            }
            let Some(cp) = comp.crypto_properties() else {
                continue;
            };
            let first_finding = violations.len();

            match cp.asset_type {
                CryptoAssetType::Algorithm => {
                    if Self::check_cnsa2_algorithm(&comp, cp, calendar, violations) {
                        crypto_assets_evaluated += 1;
                    }
                }
                CryptoAssetType::Certificate => {
                    // CNSA2-CERT-001: cert must use a CNSA 2.0 signature
                    // algorithm. Only certificates carrying a signature
                    // algorithm reference are verifiable (and counted). A
                    // CycloneDX 1.7 certificate may relate several
                    // algorithms without naming the signing one: judge all.
                    let sig_refs = cp
                        .certificate_properties
                        .as_ref()
                        .map(CertificateProperties::signature_algorithm_refs)
                        .unwrap_or_default();
                    // CERT-UNKNOWN: a certificate that names no signature
                    // algorithm at all was passed over in silence.
                    if sig_refs.is_empty() {
                        violations.push(asset_finding(
                            &comp,
                            ViolationSeverity::Warning,
                            "SBOM-CNSA2-CERT-UNKNOWN",
                            "CNSA 2.0: certificate signature identification",
                            format!(
                                "Certificate '{}' names no signature algorithm (no \
                                 signatureAlgorithmRef and no related algorithm asset), so its \
                                 signature cannot be shown to be on the CNSA 2.0 allowlist",
                                comp.name()
                            ),
                            None,
                        ));
                    }
                    Self::check_cnsa2_subject_key(
                        &comp,
                        cp.certificate_properties.as_ref(),
                        ctx.ev,
                        calendar,
                        violations,
                    );
                    // Counted only when at least one signing candidate
                    // could be classified.
                    let mut judged = false;
                    for sig_ref in sig_refs {
                        let (cls, bits) = classify_bom_ref(sig_ref, ctx.ev);
                        let verdict = cnsa2_verdict(&cls, bits);
                        judged |= !matches!(verdict, CnsaVerdict::Unknown);
                        match verdict {
                            CnsaVerdict::Approved => {}
                            CnsaVerdict::NotApproved { detail, .. } => {
                                // Deadline mode judges a CNSA 1.0 signature
                                // on the later of the evaluation date and
                                // the certificate's expiry.
                                let expiry = calendar.and_then(|cal| {
                                    certificate_expiry_after_today(
                                        cal,
                                        cp.certificate_properties.as_ref(),
                                    )
                                });
                                let calendared = Calendared::of(
                                    calendar.map(|cal| {
                                        let declared = Declared::of_ref(sig_ref, ctx.ev);
                                        let on = expiry.unwrap_or(cal.today);
                                        cnsa_not_approved(cal, &cls, &declared, on)
                                    }),
                                    expiry,
                                );
                                violations.push(Violation {
                                    severity: calendared.severity,
                                    category: ViolationCategory::CryptographyInfo,
                                    message: format!(
                                        "Certificate '{}' signed with non-CNSA 2.0 algorithm: \
                                         {detail}{} (ref: {sig_ref})",
                                        comp.name(),
                                        calendared.note
                                    ),
                                    element: Some(comp.name().to_string()),
                                    requirement: "CNSA 2.0 Certificate".to_string(),
                                    rule_id: "SBOM-CNSA2-CERT-001",
                                    component_id: Some(comp.canonical_id().value().to_string()),
                                    counts: None,
                                    standard_refs: Cow::Borrowed(&[]),
                                    remediation: None,
                                    finding_detail: Some(sig_ref.to_string()),
                                    severity_override: None,
                                    deadline: calendared.deadline,
                                    field: None,
                                    observed: observed(&cls.label()),
                                });
                            }
                            // An unclassifiable signature ref fails closed —
                            // CNSA 2.0 is an allowlist, so a signature that
                            // cannot be identified cannot be shown to comply.
                            CnsaVerdict::Unknown => {
                                violations.push(Violation {
                                    severity: ViolationSeverity::Error,
                                    category: ViolationCategory::CryptographyInfo,
                                    message: format!(
                                        "Certificate '{}' signature algorithm ref '{sig_ref}' \
                                         cannot be resolved or classified, so it cannot be \
                                         shown to be on the CNSA 2.0 allowlist",
                                        comp.name()
                                    ),
                                    element: Some(comp.name().to_string()),
                                    requirement: "CNSA 2.0: certificate signature identification"
                                        .to_string(),
                                    rule_id: "SBOM-CNSA2-CERT-UNKNOWN",
                                    component_id: Some(comp.canonical_id().value().to_string()),
                                    counts: None,
                                    standard_refs: Cow::Borrowed(&[]),
                                    remediation: None,
                                    finding_detail: Some(sig_ref.to_string()),
                                    severity_override: None,
                                    deadline: None,
                                    field: None,
                                    observed: observed(sig_ref),
                                });
                            }
                        }
                    }
                    if judged {
                        crypto_assets_evaluated += 1;
                    }
                }
                CryptoAssetType::Protocol => {
                    if let Some(proto) = &cp.protocol_properties
                        && Self::check_cnsa2_protocol(&comp, proto, ctx.ev, calendar, violations)
                    {
                        crypto_assets_evaluated += 1;
                    }
                }
                // Key material is judged by what it states of itself (its
                // size, the algorithm its reference names), and does NOT
                // count toward the inventory gate: an SBOM documenting only
                // keys would otherwise "pass" a standard that looked at no
                // algorithm in use.
                CryptoAssetType::RelatedCryptoMaterial => {
                    if let Some(material) = &cp.related_crypto_material_properties {
                        Self::check_cnsa2_key(&comp, material, ctx.ev, calendar, violations);
                    }
                }
                // Unrecognized asset kinds get no CNSA 2.0 evaluation.
                _ => {}
            }
            note_origin(&comp, &mut violations[first_finding..]);
        }

        // CNSA2-000: no cryptographic inventory to evaluate — a "compliant"
        // verdict here would be a false CNSA 2.0 claim, so fail.
        if crypto_assets_evaluated == 0 {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: "No cryptographic asset the CNSA 2.0 check could identify; \
                          compliance cannot be asserted. Provide algorithm, certificate, or \
                          protocol assets with a recognizable algorithm family, OID, or name."
                    .to_string(),
                element: None,
                requirement: "CNSA 2.0: cryptographic inventory required".to_string(),
                rule_id: "SBOM-CNSA2-000",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// CERT-002: the public key a certificate certifies
    /// (`subjectPublicKeyRef`) is judged as its signature is. NSA's
    /// certificate profile (draft-jenkins-cnsa2-pkix-profile-05 §4) wants
    /// an ML-DSA-87 or ML-KEM-1024 subject key; the check applies the
    /// allowlist, so an LMS or XMSS key passes too. New in this release, so
    /// at most a Warning.
    fn check_cnsa2_subject_key(
        comp: &ComponentView<'_, '_>,
        cert: Option<&CertificateProperties>,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) {
        let Some(key_ref) = cert.and_then(|c| c.subject_public_key_ref.as_deref()) else {
            return;
        };
        let algorithm_ref = key_algorithm_ref(key_ref, ev);
        let (cls, bits) = classify_bom_ref(algorithm_ref, ev);
        match cnsa2_verdict(&cls, bits) {
            CnsaVerdict::Approved => {}
            CnsaVerdict::NotApproved { detail, .. } => {
                // Deadline mode: as for the signature, on the later of the
                // evaluation date and the certificate's expiry.
                let expiry = calendar.and_then(|cal| certificate_expiry_after_today(cal, cert));
                let calendared = Calendared::of(
                    calendar.map(|cal| {
                        let declared = Declared::of_ref(algorithm_ref, ev);
                        cnsa_not_approved(cal, &cls, &declared, expiry.unwrap_or(cal.today))
                    }),
                    expiry,
                );
                violations.push(Violation {
                    finding_detail: Some(key_ref.to_string()),
                    deadline: calendared.deadline,
                    ..asset_finding(
                        comp,
                        at_most_warning(calendared.severity),
                        "SBOM-CNSA2-CERT-002",
                        "CNSA 2.0: certificate subject public key",
                        format!(
                            "Certificate '{}' certifies a public key of a non-CNSA 2.0 \
                             algorithm: {detail}{} (ref: {key_ref})",
                            comp.name(),
                            calendared.note
                        ),
                        observed(&cls.label()),
                    )
                });
            }
            CnsaVerdict::Unknown => {
                violations.push(Violation {
                    finding_detail: Some(key_ref.to_string()),
                    ..asset_finding(
                        comp,
                        ViolationSeverity::Warning,
                        "SBOM-CNSA2-CERT-002",
                        "CNSA 2.0: certificate subject public key",
                        format!(
                            "Certificate '{}' subject public key ref '{key_ref}' cannot be \
                             resolved or classified, so the key cannot be shown to be CNSA 2.0",
                            comp.name()
                        ),
                        observed(key_ref),
                    )
                });
            }
        }
    }

    /// KEY-001 and KEY-UNKNOWN: key material under CNSA 2.0, by what it
    /// states of itself.
    ///
    /// - A size that contradicts the algorithm the key names is reported,
    ///   in both modes alike.
    /// - The algorithm an `algorithmRef` names is judged here only when it
    ///   is no algorithm asset of the inventory, which is judged as its own
    ///   asset; a reference that names nothing readable cannot be verified.
    /// - A symmetric key below 256 bits cannot be a key of AES-256, the one
    ///   symmetric cipher of CNSA 2.0. The size speaks only where no
    ///   algorithm does: CNSA 2.0 states no key size for a MAC, so a key
    ///   that names HMAC is left to its algorithm.
    ///
    /// A key that states no algorithm reference and no telling size is left
    /// alone: a CBOM may tie a key to its algorithm through `dependencies`
    /// instead. New in this release, so at most Warnings.
    fn check_cnsa2_key(
        comp: &ComponentView<'_, '_>,
        material: &RelatedCryptoMaterialProperties,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) {
        if !is_key(&material.material_type) {
            return;
        }
        let requirement = "CNSA 2.0: key material";
        let algorithm = material.algorithm_ref.as_deref().map(|algorithm_ref| {
            let (cls, bits) = classify_bom_ref(algorithm_ref, ev);
            (algorithm_ref, cls, bits)
        });

        if let Some((algorithm_ref, cls, _)) = &algorithm
            && let Some(size) = material.size
            && let Some(but) = key_size_contradiction(cls, material.size)
        {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-CNSA2-KEY-001",
                requirement,
                format!(
                    "'{}' declares a size of {size} bits, but {but} (ref: {algorithm_ref}); \
                     the key cannot be both",
                    comp.name()
                ),
                observed(&format!("{size} bits")),
            ));
        }

        // The size speaks where no algorithm does: none named, one that
        // cannot be read, or AES with no key size of its own.
        let size_speaks = algorithm.as_ref().is_none_or(|(_, cls, _)| {
            cls.class == AlgorithmClass::Unknown
                || (cls.family.as_deref() == Some("AES") && cls.parameter.is_none())
        });
        if size_speaks
            && is_symmetric_key(&material.material_type)
            && let Some(size) = material.size.filter(|size| *size < 256)
        {
            // CNSA 1.0 names AES-256 as well, so no transition dates it.
            let calendared = Calendared::of(
                calendar.map(|_| {
                    CalendarVerdict::Undated(
                        "no transition applies: CNSA 1.0 names AES-256 as well".to_string(),
                    )
                }),
                None,
            );
            violations.push(asset_finding(
                comp,
                at_most_warning(calendared.severity),
                "SBOM-CNSA2-KEY-001",
                requirement,
                format!(
                    "'{}' is a symmetric key of {size} bits, which cannot be a key of \
                     AES-256, the symmetric cipher of CNSA 2.0{}",
                    comp.name(),
                    calendared.note
                ),
                observed(&format!("{size} bits")),
            ));
        }

        let Some((algorithm_ref, cls, bits)) = algorithm else {
            return;
        };
        match cnsa2_verdict(&cls, bits) {
            CnsaVerdict::Approved => {}
            CnsaVerdict::NotApproved { detail, .. } => {
                if !is_inventory_algorithm(algorithm_ref, ev) {
                    let calendared = Calendared::of(
                        calendar.map(|cal| {
                            let declared = Declared::of_ref(algorithm_ref, ev);
                            cnsa_not_approved(cal, &cls, &declared, cal.today)
                        }),
                        None,
                    );
                    violations.push(Violation {
                        finding_detail: Some(algorithm_ref.to_string()),
                        deadline: calendared.deadline,
                        ..asset_finding(
                            comp,
                            at_most_warning(calendared.severity),
                            "SBOM-CNSA2-KEY-001",
                            requirement,
                            format!(
                                "'{}' is a key of a non-CNSA 2.0 algorithm: {detail}{} (ref: \
                                 {algorithm_ref})",
                                comp.name(),
                                calendared.note
                            ),
                            observed(&cls.label()),
                        )
                    });
                }
            }
            CnsaVerdict::Unknown => {
                violations.push(Violation {
                    finding_detail: Some(algorithm_ref.to_string()),
                    ..asset_finding(
                        comp,
                        ViolationSeverity::Warning,
                        "SBOM-CNSA2-KEY-UNKNOWN",
                        "CNSA 2.0: key algorithm identification",
                        format!(
                            "'{}' names its algorithm by a reference that cannot be resolved \
                             or classified ('{algorithm_ref}'), so the key cannot be shown to \
                             be CNSA 2.0",
                            comp.name()
                        ),
                        observed(algorithm_ref),
                    )
                });
            }
        }
    }

    /// Evaluate a single algorithm asset against the CNSA 2.0 allowlist.
    /// Returns whether the asset was judged — classified, or declared
    /// quantum-vulnerable — which is what the CNSA2-000 inventory gate
    /// counts. Deadline mode (`calendar`) dates a rejected CNSA 1.0
    /// algorithm.
    ///
    /// The classification decides; what the asset declares beside it is
    /// checked against it. A declared `nistQuantumSecurityLevel` that
    /// contradicts the algorithm is a Warning (ALG-007), never a verdict:
    /// CNSA 2.0 lists algorithms and parameter sets, not security
    /// categories, and it approves every SP 800-208 parameter set of LMS
    /// and XMSS, the 192-bit ones included. Only an asset that cannot be
    /// classified is judged by its declaration: level 0 says it is
    /// quantum-vulnerable (ALG-006). Fields that name different algorithms
    /// leave open which one the asset is, so it cannot be shown to comply
    /// (ALG-CONFLICT).
    fn check_cnsa2_algorithm(
        comp: &ComponentView<'_, '_>,
        cp: &CryptoProperties,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) -> bool {
        let cls = comp.algorithm();
        let algo = cp.algorithm_properties.as_ref();
        let ql = algo.and_then(|a| a.nist_quantum_security_level);
        let classical_bits = algo.and_then(|a| a.classical_security_level);
        let declared_vulnerable = ql == Some(0);

        let judged = match cnsa2_verdict(cls, classical_bits) {
            CnsaVerdict::Approved => true,
            CnsaVerdict::NotApproved { rule_id, detail } => {
                // Deadline mode: a CNSA 1.0 algorithm keeps its place until
                // its category's exclusive-use date.
                let calendared = Calendared::of(
                    calendar.map(|cal| {
                        cnsa_not_approved(cal, cls, comp.algorithm_declared(), cal.today)
                    }),
                    None,
                );
                violations.push(Violation {
                    deadline: calendared.deadline,
                    ..asset_finding(
                        comp,
                        calendared.severity,
                        rule_id,
                        cnsa2_requirement(rule_id),
                        format!("'{}' {detail}{}", comp.name(), calendared.note),
                        observed(&cls.label()),
                    )
                });
                true
            }
            // Nothing identifies the algorithm. A declared level 0 judges
            // it: the asset says it is quantum-vulnerable.
            CnsaVerdict::Unknown if declared_vulnerable => {
                violations.push(asset_finding(
                    comp,
                    ViolationSeverity::Error,
                    "SBOM-CNSA2-ALG-006",
                    "CNSA 2.0 PQC Migration",
                    format!(
                        "'{}' is declared quantum-vulnerable (nistQuantumSecurityLevel 0), must \
                         migrate to a CNSA 2.0 approved algorithm",
                        comp.name()
                    ),
                    None,
                ));
                true
            }
            // Otherwise fail closed: CNSA 2.0 is an allowlist, so an
            // algorithm that cannot be identified cannot be shown to comply.
            CnsaVerdict::Unknown => {
                let hybrid = algo.is_some_and(AlgorithmProperties::is_hybrid_pqc);
                let what = if let Some(parts) = cls.hybrid_parts() {
                    let unidentified = if parts.post_quantum.class == AlgorithmClass::Unknown {
                        &parts.post_quantum
                    } else {
                        &parts.classical
                    };
                    format!(
                        "is a hybrid ({}) whose part {} cannot be identified",
                        cls.label(),
                        unidentified.label()
                    )
                } else if hybrid {
                    "is a hybrid combiner whose component algorithms cannot be identified"
                        .to_string()
                } else {
                    "cannot be classified (no recognizable algorithm family, OID, or name)"
                        .to_string()
                };
                violations.push(asset_finding(
                    comp,
                    ViolationSeverity::Error,
                    "SBOM-CNSA2-ALG-UNKNOWN",
                    "CNSA 2.0: algorithm identification",
                    format!(
                        "'{}' {what}, so it cannot be shown to be on the CNSA 2.0 allowlist",
                        comp.name()
                    ),
                    observed_identity(cp),
                ));
                false
            }
        };

        // ALG-CONFLICT: the asset contradicts itself. Fields that name
        // different algorithms fail closed, as an unidentified one does; a
        // primitive the algorithm cannot be is a faulty declaration.
        for contradiction in identity_contradictions(comp, cp) {
            let (severity, consequence) = if contradiction.which_algorithm {
                (
                    ViolationSeverity::Error,
                    ", so it cannot be shown to be on the CNSA 2.0 allowlist",
                )
            } else {
                (ViolationSeverity::Warning, "")
            };
            violations.push(asset_finding(
                comp,
                severity,
                "SBOM-CNSA2-ALG-CONFLICT",
                "CNSA 2.0: algorithm identification",
                format!("'{}' {}{consequence}", comp.name(), contradiction.sentence),
                observed(&contradiction.observed),
            ));
        }

        // ALG-007: the declared quantum security level contradicts the
        // algorithm.
        if let Some(ql) = ql
            && let Some(but) = level_contradiction(cls, ql)
        {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-CNSA2-ALG-007",
                "CNSA 2.0: declared quantum security level",
                format!(
                    "'{}' declares nistQuantumSecurityLevel {ql}, but {but}; the verdict follows \
                     the algorithm, not the declaration",
                    comp.name()
                ),
                observed(&format!("level {ql} on {}", cls.label())),
            ));
        }

        // ALG-009: ECB. CNSA 2.0 names the cipher and its key size, not the
        // mode, so this is a Warning: ECB encrypts equal blocks alike, and
        // the draft of SP 800-131A Rev. 3 (October 2024) retires it as a
        // confidentiality mode.
        if algo.and_then(|a| a.mode.as_ref()) == Some(&crate::model::CryptoMode::Ecb) {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-CNSA2-ALG-009",
                "CNSA 2.0: mode of operation",
                format!(
                    "'{}' uses ECB mode, which encrypts equal plaintext blocks alike; CNSA 2.0 \
                     names the cipher, not the mode, and the draft of SP 800-131A Rev. 3 \
                     disallows ECB for encryption",
                    comp.name()
                ),
                observed("ecb"),
            ));
        }

        judged
    }

    /// Evaluate a protocol asset under CNSA 2.0: TLS 1.3 required, and every
    /// resolvable cipher-suite algorithm / offered TLS group or signature
    /// scheme / IKEv2 transform / crypto reference must be on the
    /// allowlist. Returns whether the protocol was judged —
    /// failed on its version, or had at least one algorithm classified —
    /// which is what the CNSA2-000 inventory gate counts. Deadline mode
    /// (`calendar`) dates TLS 1.2 and the CNSA 1.0 algorithms, which CNSA 1.0
    /// still allows (RFC 9151 profiles TLS 1.2 and 1.3).
    fn check_cnsa2_protocol(
        comp: &ComponentView<'_, '_>,
        proto: &ProtocolProperties,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) -> bool {
        // PROTO-001: version gate — CNSA 2.0 network guidance requires TLS 1.3.
        let violations_before = violations.len();
        if is_ssl_protocol(proto) {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' uses SSL, which is obsolete; CNSA 2.0 requires TLS 1.3",
                    comp.name()
                ),
                element: Some(comp.name().to_string()),
                requirement: "CNSA 2.0 Protocol".to_string(),
                rule_id: "SBOM-CNSA2-PROTO-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed_protocol(proto),
            });
        } else if matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
            && proto.version.as_deref().and_then(parse_tls_version) != Some((1, 3))
        {
            // Tolerant version parsing: "TLSv1.3", "tls1.3", "1.3.0", … all
            // count as TLS 1.3 (previously exact string equality with "1.3"
            // failed spec-compliant spellings). Missing or unparseable
            // versions remain an Error: an allowlist standard cannot
            // affirm TLS 1.3 from a version it cannot read.
            let shown = proto.version.as_deref().map_or_else(
                || "and states no version".to_string(),
                |v| format!("version {v}"),
            );
            // Deadline mode: TLS 1.2, which CNSA 1.0 still allows, keeps its
            // place until the category's exclusive-use date.
            let tls12 = proto.version.as_deref().and_then(parse_tls_version) == Some((1, 2));
            let calendared = Calendared::of(
                calendar
                    .filter(|_| tls12)
                    .map(|cal| CalendarVerdict::Dated(cal.cnsa1(cal.today))),
                None,
            );
            violations.push(Violation {
                severity: calendared.severity,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' uses {} {shown}, CNSA 2.0 requires TLS 1.3{}",
                    comp.name(),
                    proto.protocol_type.to_string().to_uppercase(),
                    calendared.note
                ),
                element: Some(comp.name().to_string()),
                requirement: "CNSA 2.0 Protocol".to_string(),
                rule_id: "SBOM-CNSA2-PROTO-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: calendared.deadline,
                field: None,
                observed: observed_protocol(proto),
            });
        }
        let version_rejected = violations.len() > violations_before;

        // Collect non-allowlisted algorithms per source, deduplicated by label.
        // One finding per source on the protocol, which `detail` names; in
        // deadline mode it takes the most urgent of its algorithms' verdicts.
        let mut push_proto_violation =
            |context: String, detail: String, offenders: Vec<Offender>| {
                if offenders.is_empty() {
                    return;
                }
                let labels: Vec<&str> = offenders.iter().map(|o| o.label.as_str()).collect();
                let labels = labels.join(", ");
                let message = format!(
                    "Protocol '{}' {context} non-CNSA 2.0 algorithms: {labels}",
                    comp.name()
                );
                let calendared = Calendared::most_urgent(offenders.into_iter().map(|o| o.verdict));
                violations.push(Violation {
                    severity: calendared.severity,
                    category: ViolationCategory::CryptographyInfo,
                    message: format!("{message}{}", calendared.note),
                    element: Some(comp.name().to_string()),
                    requirement: "CNSA 2.0 Protocol".to_string(),
                    rule_id: "SBOM-CNSA2-PROTO-002",
                    component_id: Some(comp.canonical_id().value().to_string()),
                    counts: None,
                    standard_refs: Cow::Borrowed(&[]),
                    remediation: None,
                    finding_detail: Some(detail),
                    severity_override: None,
                    deadline: calendared.deadline,
                    field: None,
                    observed: observed(&labels),
                });
            };
        // References that resolve nowhere and carry no recognizable token
        // receive no effective check — collect them so the protocol warns
        // instead of silently satisfying the CNSA2-000 inventory gate.
        let mut unverifiable: Vec<String> = Vec::new();
        // How many algorithms the classifier could identify, approved or not.
        let judged = std::cell::Cell::new(0usize);
        // Hybrids with a part that cannot be identified, and no known part
        // that fails: unverifiable, like an opaque reference.
        let unidentified_hybrids = std::cell::RefCell::new(Vec::new());
        let record = |cls: &AlgorithmClassification,
                      bits: Option<u32>,
                      declared: &Declared,
                      offenders: &mut Vec<Offender>| {
            let verdict = cnsa2_verdict(cls, bits);
            if cls.class == AlgorithmClass::Hybrid && matches!(verdict, CnsaVerdict::Unknown) {
                unidentified_hybrids.borrow_mut().push(cls.label());
                return;
            }
            if cls.class != AlgorithmClass::Unknown {
                judged.set(judged.get() + 1);
            }
            if let CnsaVerdict::NotApproved { .. } = verdict {
                add_offender(offenders, cls.label(), || {
                    calendar.map(|cal| cnsa_not_approved(cal, cls, declared, cal.today))
                });
            }
        };
        // NIAP TD1069 (2026-11-10) lists the RFC 10024 hybrid groups as
        // non-CNSA compliant TLS supported_groups: only MLKEM1024 is CNSA 2.0
        // compliant. The CNSA 2.0 FAQ v2.2 counts a hybrid only where NSA
        // identified it, which is IKEv2 (RFC 9370). So an ML-KEM hybrid fails
        // in a TLS or DTLS protocol however the SBOM states it: as an offered
        // group, or as an algorithm the protocol or a cipher suite names or
        // references. The algorithm asset itself keeps the hybrid rule.
        let tls = matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls);
        let record_tls_hybrid = |cls: &AlgorithmClassification, offenders: &mut Vec<Offender>| {
            judged.set(judged.get() + 1);
            add_offender(offenders, cls.label(), || {
                calendar.map(|_| {
                    CalendarVerdict::Undated(format!(
                        "no transition applies: {} is a hybrid TLS group, which NIAP TD1069 \
                         lists as non-CNSA compliant",
                        cls.label()
                    ))
                })
            });
        };
        let record_named = |cls: &AlgorithmClassification,
                            bits: Option<u32>,
                            declared: &Declared,
                            offenders: &mut Vec<Offender>| {
            if tls && is_ml_kem_hybrid(cls) {
                record_tls_hybrid(cls, offenders);
            } else {
                record(cls, bits, declared, offenders);
            }
        };

        // PROTO-002: cipher suites — both the algorithm refs (resolved to
        // the components they name, with the referenced asset's declared
        // classicalSecurityLevel as key-size evidence, or token-scanned when
        // unresolvable) and a word-boundary scan of the suite name — and the
        // TLS groups and signature schemes each suite offers.
        for suite in &proto.cipher_suites {
            let mut offenders = Vec::new();
            for algo_ref in &suite.algorithms {
                let (cls, bits) = classify_bom_ref(algo_ref, ev);
                if cls.class == AlgorithmClass::Unknown {
                    unverifiable.push(algo_ref.clone());
                } else {
                    let declared = Declared::of_ref(algo_ref, ev);
                    record_named(&cls, bits, &declared, &mut offenders);
                }
            }
            if let Some(name) = &suite.name {
                for cls in classify_algorithm_names(name) {
                    record_named(&cls, None, &Declared::default(), &mut offenders);
                }
            }
            push_proto_violation(
                format!(
                    "cipher suite '{}' includes",
                    suite.name.as_deref().unwrap_or("(unnamed)")
                ),
                cipher_suite_detail(suite),
                offenders,
            );
            for (offered, detail_suffix, primitive, offers) in tls_offers(suite) {
                let key_agree = primitive == CryptoPrimitive::KeyAgree;
                let declared = Declared::used_for(primitive);
                let mut offenders = Vec::new();
                for offer in offers {
                    match offer {
                        // Every hybrid group the registry defines, judged as
                        // a TLS group (NIAP TD1069, above).
                        Ok(cls) if key_agree && cls.class == AlgorithmClass::Hybrid => {
                            record_tls_hybrid(&cls, &mut offenders);
                        }
                        Ok(cls) => record(&cls, None, &declared, &mut offenders),
                        Err(label) => unverifiable.push(label),
                    }
                }
                push_proto_violation(
                    format!(
                        "cipher suite '{}' offers {offered} with",
                        suite.name.as_deref().unwrap_or("(unnamed)")
                    ),
                    format!("{}/{detail_suffix}", cipher_suite_detail(suite)),
                    offenders,
                );
            }
        }

        // PROTO-002: IKEv2 transform types, with RFC 9370 additional key
        // exchanges judged as hybrids with the key exchange method.
        if let Some(ike) = &proto.ikev2_transform_types {
            let mut offenders = Vec::new();
            let key_exchange = Declared::used_for(CryptoPrimitive::KeyAgree);
            for judged_transform in ike_judged_transforms(ike, ev) {
                match judged_transform {
                    Ok((cls, bits)) => record(&cls, bits, &key_exchange, &mut offenders),
                    Err(label) => unverifiable.push(label),
                }
            }
            push_proto_violation(
                "IKEv2 transforms include".to_string(),
                IKEV2_TRANSFORMS_DETAIL.to_string(),
                offenders,
            );
        }

        // PROTO-002: crypto reference array. Only algorithm assets are judged
        // here — referenced certificates/keys are evaluated as their own
        // assets. Unresolvable refs get the token-scan fallback.
        let mut offenders = Vec::new();
        for r in &proto.crypto_ref_array {
            match ev.resolve_bom_ref(r) {
                Some(target) => {
                    if target
                        .crypto_properties()
                        .is_some_and(|c| c.asset_type == CryptoAssetType::Algorithm)
                    {
                        record_named(
                            target.algorithm(),
                            target.classical_bits(),
                            target.algorithm_declared(),
                            &mut offenders,
                        );
                    }
                }
                None => {
                    if let Some(cls) = worst_classification(classify_algorithm_names_guarded(r)) {
                        let declared = Declared::of_ref(r, ev);
                        record_named(&cls, None, &declared, &mut offenders);
                    } else {
                        unverifiable.push(r.clone());
                    }
                }
            }
        }
        push_proto_violation(
            "references".to_string(),
            CRYPTO_REFS_DETAIL.to_string(),
            offenders,
        );
        // PROTO-002: the algorithm assets the protocol depends on.
        let mut offenders = Vec::new();
        for target in algorithms_depended_on(comp, proto) {
            record_named(
                target.algorithm(),
                target.classical_bits(),
                target.algorithm_declared(),
                &mut offenders,
            );
        }
        push_proto_violation(
            "depends on".to_string(),
            DEPENDS_ON_DETAIL.to_string(),
            offenders,
        );
        // PROTO-002: a protocol with no cipher agility that names no
        // algorithm is judged by the suite its specification fixes.
        if judged.get() == 0
            && let Some(suite) = fixed_suite(proto)
        {
            let mut offenders = Vec::new();
            for (cls, declared) in &suite.algorithms {
                record(cls, None, declared, &mut offenders);
            }
            push_proto_violation(
                format!(
                    "is {}, whose fixed suite ({}) uses",
                    suite.protocol, suite.name
                ),
                FIXED_SUITE_DETAIL.to_string(),
                offenders,
            );
        }
        unverifiable.extend(unidentified_hybrids.take());

        // Fail closed when the protocol's algorithms cannot be verified:
        // opaque references, or nothing the classifier can name at all (a
        // TLS 1.3 asset whose suites carry no recognizable algorithm passed
        // silently). A protocol already rejected on its version is judged.
        let judged = judged.get();
        let substantive = is_ssl_protocol(proto)
            || matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
            || !proto.cipher_suites.is_empty()
            || proto.ikev2_transform_types.is_some()
            || !proto.crypto_ref_array.is_empty();
        if !unverifiable.is_empty() {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' has crypto references that cannot be resolved or \
                     classified: {}; they cannot be shown to be on the CNSA 2.0 allowlist",
                    comp.name(),
                    unverifiable.join(", ")
                ),
                element: Some(comp.name().to_string()),
                requirement: "CNSA 2.0: protocol algorithm identification".to_string(),
                rule_id: "SBOM-CNSA2-PROTO-UNKNOWN",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed(&unverifiable.join(", ")),
            });
        } else if judged == 0 && !version_rejected {
            let detail = if substantive {
                format!(
                    "Protocol '{}' declares no cipher suite, transform or algorithm the \
                     classifier can name",
                    comp.name()
                )
            } else {
                unevaluable_protocol_detail(comp.name(), proto)
            };
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "{detail}; its algorithms cannot be shown to be on the CNSA 2.0 allowlist"
                ),
                element: Some(comp.name().to_string()),
                requirement: "CNSA 2.0: protocol algorithm identification".to_string(),
                rule_id: "SBOM-CNSA2-PROTO-UNKNOWN",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        } else if is_tls13(proto) && !tls13_names_key_exchange(comp, proto, ev) {
            // The suites were judged, and they do not say how keys are
            // established: the part of TLS 1.3 that CNSA 2.0 changes. New
            // in this release, so a Warning.
            violations.push(Violation {
                finding_detail: Some(TLS13_KEY_EXCHANGE_DETAIL.to_string()),
                ..asset_finding(
                    comp,
                    ViolationSeverity::Warning,
                    "SBOM-CNSA2-PROTO-UNKNOWN",
                    "CNSA 2.0: protocol algorithm identification",
                    format!(
                        "Protocol '{}' is {} 1.3 and names no key exchange: its cipher suites \
                         name the cipher and the hash only, so the key exchange cannot be \
                         shown to be ML-KEM-1024. State the groups it offers (tlsGroups, \
                         CycloneDX 1.7) or reference the key exchange algorithm",
                        comp.name(),
                        proto.protocol_type.to_string().to_uppercase()
                    ),
                    observed_protocol(proto),
                )
            });
        }
        version_rejected || judged > 0
    }

    // ════════════════════════════════════════════════════════════════════
    // NIST PQC Readiness checks
    // ════════════════════════════════════════════════════════════════════

    pub(crate) fn check_nist_pqc(&self, ctx: &ComplianceContext<'_, '_>, findings: &mut Findings) {
        use crate::model::ComponentType;

        let Findings {
            violations,
            passed,
            not_evaluated,
            ..
        } = findings;
        // Deadline mode's calendar; `None` in readiness mode.
        let calendar = self.pqc_calendar(ctx.ev.as_of().date_utc());
        let calendar = calendar.as_ref();
        // The federal TLS 1.3 deadline (PQC-PROTO-003) is judged under the
        // federal profile of deadline mode only.
        if calendar.and_then(Calendar::federal_tls13).is_none() {
            not_evaluated.push("SBOM-PQC-PROTO-003", FEDERAL_TLS13_NOT_RUN);
        }

        // Track whether we actually evaluated any cryptographic asset. A tool
        // asserting PQC compliance must not report "compliant" when it found
        // no cryptographic inventory to evaluate. Only assets that receive a
        // substantive check are counted.
        let mut crypto_assets_evaluated = 0usize;

        let hybrid_parts = hybrid_part_assets(ctx.ev);

        // All components: the loop selects cryptographic assets by type.
        for comp in ctx.ev.components() {
            if *comp.component_type() != ComponentType::Cryptographic {
                continue;
            }
            let Some(cp) = comp.crypto_properties() else {
                continue;
            };
            let first_finding = violations.len();

            match cp.asset_type {
                CryptoAssetType::Algorithm if hybrid_parts.contains(comp.canonical_id()) => {
                    violations.push(asset_finding(
                        &comp,
                        ViolationSeverity::Info,
                        "SBOM-PQC-014",
                        "IR 8547: part of a hybrid",
                        format!(
                            "'{}' is quantum-vulnerable and is listed only as the classical \
                             part of a hybrid",
                            comp.name()
                        ),
                        None,
                    ));
                    crypto_assets_evaluated += 1;
                }
                CryptoAssetType::Algorithm => {
                    if Self::check_pqc_algorithm(&comp, cp, calendar, violations, passed) {
                        crypto_assets_evaluated += 1;
                    }
                }
                CryptoAssetType::Certificate => {
                    // PQC-CERT-001: certificate signature algorithm must not be
                    // broken or quantum-vulnerable. Resolved through the
                    // bom-ref index, with a token-match fallback on the raw
                    // ref string. Every related signing candidate is judged,
                    // as for CNSA2-CERT-001.
                    let sig_refs = cp
                        .certificate_properties
                        .as_ref()
                        .map(CertificateProperties::signature_algorithm_refs)
                        .unwrap_or_default();
                    // CERT-UNKNOWN: a certificate that names no signature
                    // algorithm at all was passed over in silence.
                    if sig_refs.is_empty() {
                        violations.push(asset_finding(
                            &comp,
                            ViolationSeverity::Warning,
                            "SBOM-PQC-CERT-UNKNOWN",
                            "IR 8547: certificate signature identification",
                            format!(
                                "Certificate '{}' names no signature algorithm (no \
                                 signatureAlgorithmRef and no related algorithm asset); unable \
                                 to verify PQC readiness",
                                comp.name()
                            ),
                            None,
                        ));
                    }
                    Self::check_pqc_subject_key(
                        &comp,
                        cp.certificate_properties.as_ref(),
                        ctx.ev,
                        calendar,
                        violations,
                    );
                    // Counted only when at least one signing candidate
                    // could be classified.
                    let mut judged = false;
                    for sig_ref in sig_refs {
                        let (cls, _) = classify_bom_ref(sig_ref, ctx.ev);
                        // A composite signature is judged by its
                        // post-quantum part.
                        let subject = pqc_subject(&cls);
                        judged |= subject.class != AlgorithmClass::Unknown;
                        let problem = match subject.class {
                            AlgorithmClass::Broken => Some("broken algorithm (SP 800-131A)"),
                            AlgorithmClass::ClassicalQuantumVulnerable => {
                                Some("quantum-vulnerable algorithm, must migrate to PQC (IR 8547)")
                            }
                            _ => None,
                        };
                        if let Some(problem) = problem {
                            // Deadline mode judges the signature on the later
                            // of the evaluation date and the certificate's
                            // expiry: it signs until then.
                            let expiry = calendar.and_then(|cal| {
                                certificate_expiry_after_today(
                                    cal,
                                    cp.certificate_properties.as_ref(),
                                )
                            });
                            let calendared = Calendared::of(
                                calendar.map(|cal| {
                                    let on = expiry.unwrap_or(cal.today);
                                    let declared = Declared {
                                        primitive: Some(CryptoPrimitive::Signature),
                                        ..Declared::of_ref(sig_ref, ctx.ev).into_owned()
                                    };
                                    if subject.class == AlgorithmClass::Broken {
                                        nist_broken(subject, true, on)
                                    } else {
                                        nist_quantum_vulnerable(cal, subject, &declared, on)
                                    }
                                }),
                                expiry,
                            );
                            violations.push(Violation {
                                severity: calendared.severity,
                                category: ViolationCategory::CryptographyInfo,
                                message: format!(
                                    "Certificate '{}' signed with {} — {problem}{} (ref: {sig_ref})",
                                    comp.name(),
                                    cls.label(),
                                    calendared.note
                                ),
                                element: Some(comp.name().to_string()),
                                requirement: "IR 8547: certificate signature".to_string(),
                                rule_id: "SBOM-PQC-CERT-001",
                                component_id: Some(comp.canonical_id().value().to_string()),
                                counts: None,
                                standard_refs: Cow::Borrowed(&[]),
                                remediation: None,
                                finding_detail: Some(sig_ref.to_string()),
                                severity_override: None,
                                deadline: calendared.deadline,
                                field: None,
                                observed: observed(&cls.label()),
                            });
                        } else if subject.class == AlgorithmClass::Unknown {
                            // An unclassifiable signature ref must warn, never
                            // silently pass — mirrors SBOM-CNSA2-ALG-UNKNOWN
                            // (previously a certificate-only CBOM whose sig
                            // ref was opaque reported 100% PQC-ready).
                            violations.push(Violation {
                                severity: ViolationSeverity::Warning,
                                category: ViolationCategory::CryptographyInfo,
                                message: format!(
                                    "Certificate '{}' signature algorithm ref '{sig_ref}' \
                                     cannot be resolved or classified; unable to verify \
                                     PQC readiness",
                                    comp.name()
                                ),
                                element: Some(comp.name().to_string()),
                                requirement: "IR 8547: certificate signature identification"
                                    .to_string(),
                                rule_id: "SBOM-PQC-CERT-UNKNOWN",
                                component_id: Some(comp.canonical_id().value().to_string()),
                                counts: None,
                                standard_refs: Cow::Borrowed(&[]),
                                remediation: None,
                                finding_detail: Some(sig_ref.to_string()),
                                severity_override: None,
                                deadline: None,
                                field: None,
                                observed: observed(sig_ref),
                            });
                        }
                    }
                    if judged {
                        crypto_assets_evaluated += 1;
                    }
                }
                CryptoAssetType::Protocol => {
                    if let Some(proto) = &cp.protocol_properties
                        && Self::check_pqc_protocol(&comp, proto, ctx.ev, calendar, violations)
                    {
                        crypto_assets_evaluated += 1;
                    }
                }
                CryptoAssetType::RelatedCryptoMaterial => {
                    // PQC-KEY-002 and PQC-KEY-UNKNOWN: the algorithm the
                    // key names.
                    if let Some(material) = &cp.related_crypto_material_properties {
                        Self::check_pqc_key(&comp, material, ctx.ev, calendar, violations);
                    }
                    // PQC-KEY-001: symmetric key < 128 bits. Only material we
                    // actually evaluate (symmetric keys with a declared size)
                    // counts toward the inventory gate.
                    if let Some(mat) = &cp.related_crypto_material_properties
                        && let Some(size) = mat.size
                    {
                        let is_symmetric = matches!(
                            mat.material_type,
                            crate::model::CryptoMaterialType::SymmetricKey
                                | crate::model::CryptoMaterialType::SecretKey
                        );
                        if is_symmetric {
                            crypto_assets_evaluated += 1;
                            if size < 128 {
                                // Deadline mode: IR 8547 §4.1.3 disallows the
                                // 112-bit security level after 2030; a
                                // smaller key is disallowed already.
                                let calendared = Calendared::of(
                                    calendar.map(|cal| {
                                        if size >= 112 {
                                            CalendarVerdict::Dated(Calendar::symmetric_112(
                                                cal.today,
                                            ))
                                        } else {
                                            CalendarVerdict::Undated(
                                                "no transition applies: below 112 bits it is \
                                                 already disallowed (SP 800-131A Rev. 2)"
                                                    .to_string(),
                                            )
                                        }
                                    }),
                                    None,
                                );
                                violations.push(Violation {
                                    severity: calendared.severity,
                                    category: ViolationCategory::CryptographyInfo,
                                    message: format!(
                                        "'{}' symmetric key size {} bits < 128 minimum{}",
                                        comp.name(),
                                        size,
                                        calendared.note
                                    ),
                                    element: Some(comp.name().to_string()),
                                    requirement: "NIST: minimum key size".to_string(),
                                    rule_id: "SBOM-PQC-KEY-001",
                                    component_id: Some(comp.canonical_id().value().to_string()),
                                    counts: None,
                                    standard_refs: Cow::Borrowed(&[]),
                                    remediation: None,
                                    finding_detail: None,
                                    severity_override: None,
                                    deadline: calendared.deadline,
                                    field: None,
                                    observed: observed(&format!("{size} bits")),
                                });
                            }
                        }
                    }
                }
                // Unrecognized asset kinds receive no evaluation and do not
                // count toward the inventory gate.
                _ => {}
            }
            note_origin(&comp, &mut violations[first_finding..]);
        }

        // PQC-000: no cryptographic inventory. Reporting "compliant" when there
        // was nothing to evaluate is a false PQC-readiness claim, so fail.
        if crypto_assets_evaluated == 0 {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: "No cryptographic asset the PQC check could identify; NIST PQC \
                          readiness cannot be asserted. Provide algorithm, certificate, or \
                          protocol assets with a recognizable algorithm family, OID, or name."
                    .to_string(),
                element: None,
                requirement: "IR 8547: cryptographic inventory required".to_string(),
                rule_id: "SBOM-PQC-000",
                component_id: None,
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }
    }

    /// What makes an algorithm a finding where a key uses it: it is broken,
    /// or a quantum computer breaks it. A hybrid is read by its
    /// post-quantum part.
    fn pqc_key_problem(subject: &AlgorithmClassification) -> Option<&'static str> {
        match subject.class {
            AlgorithmClass::Broken => Some("a broken algorithm (SP 800-131A)"),
            AlgorithmClass::ClassicalQuantumVulnerable => {
                Some("a quantum-vulnerable algorithm, which must migrate to PQC (IR 8547)")
            }
            _ => None,
        }
    }

    /// CERT-002: the public key a certificate certifies
    /// (`subjectPublicKeyRef`) is judged as its signature is: a certificate
    /// signed with ML-DSA that certifies an RSA key still puts a
    /// quantum-vulnerable key to use. New in this release, so at most a
    /// Warning.
    fn check_pqc_subject_key(
        comp: &ComponentView<'_, '_>,
        cert: Option<&CertificateProperties>,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) {
        let Some(key_ref) = cert.and_then(|c| c.subject_public_key_ref.as_deref()) else {
            return;
        };
        let algorithm_ref = key_algorithm_ref(key_ref, ev);
        let (cls, _) = classify_bom_ref(algorithm_ref, ev);
        let subject = pqc_subject(&cls);
        let requirement = "IR 8547: certificate subject public key";
        if let Some(problem) = Self::pqc_key_problem(subject) {
            // Deadline mode: on the later of the evaluation date and the
            // certificate's expiry, as for the signature.
            let expiry = calendar.and_then(|cal| certificate_expiry_after_today(cal, cert));
            let calendared = Calendared::of(
                calendar.map(|cal| {
                    let on = expiry.unwrap_or(cal.today);
                    if subject.class == AlgorithmClass::Broken {
                        nist_broken(subject, false, on)
                    } else {
                        let declared = Declared::of_ref(algorithm_ref, ev);
                        nist_quantum_vulnerable(cal, subject, &declared, on)
                    }
                }),
                expiry,
            );
            violations.push(Violation {
                finding_detail: Some(key_ref.to_string()),
                deadline: calendared.deadline,
                ..asset_finding(
                    comp,
                    at_most_warning(calendared.severity),
                    "SBOM-PQC-CERT-002",
                    requirement,
                    format!(
                        "Certificate '{}' certifies a public key of {}, {problem}{} (ref: \
                         {key_ref})",
                        comp.name(),
                        cls.label(),
                        calendared.note
                    ),
                    observed(&cls.label()),
                )
            });
        } else if subject.class == AlgorithmClass::Unknown {
            violations.push(Violation {
                finding_detail: Some(key_ref.to_string()),
                ..asset_finding(
                    comp,
                    ViolationSeverity::Warning,
                    "SBOM-PQC-CERT-002",
                    requirement,
                    format!(
                        "Certificate '{}' subject public key ref '{key_ref}' cannot be \
                         resolved or classified; unable to verify PQC readiness",
                        comp.name()
                    ),
                    observed(key_ref),
                )
            });
        }
    }

    /// KEY-002 and KEY-UNKNOWN: the algorithm key material names. It is
    /// judged here only when it is no algorithm asset of the inventory,
    /// which is judged as its own asset; a reference that names nothing
    /// readable cannot be verified, and a size that contradicts the
    /// algorithm is reported. A key that states no algorithm reference is
    /// left alone: a CBOM may tie a key to its algorithm through
    /// `dependencies` instead. New in this release, so at most Warnings.
    fn check_pqc_key(
        comp: &ComponentView<'_, '_>,
        material: &RelatedCryptoMaterialProperties,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) {
        if !is_key(&material.material_type) {
            return;
        }
        let Some(algorithm_ref) = material.algorithm_ref.as_deref() else {
            return;
        };
        let (cls, _) = classify_bom_ref(algorithm_ref, ev);
        let subject = pqc_subject(&cls);
        let requirement = "IR 8547: key material";

        if let (Some(size), Some(but)) =
            (material.size, key_size_contradiction(&cls, material.size))
        {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-PQC-KEY-002",
                requirement,
                format!(
                    "'{}' declares a size of {size} bits, but {but} (ref: {algorithm_ref}); \
                     the key cannot be both",
                    comp.name()
                ),
                observed(&format!("{size} bits")),
            ));
        }

        if subject.class == AlgorithmClass::Unknown {
            violations.push(Violation {
                finding_detail: Some(algorithm_ref.to_string()),
                ..asset_finding(
                    comp,
                    ViolationSeverity::Warning,
                    "SBOM-PQC-KEY-UNKNOWN",
                    "IR 8547: key algorithm identification",
                    format!(
                        "'{}' names its algorithm by a reference that cannot be resolved or \
                         classified ('{algorithm_ref}'); unable to verify PQC readiness",
                        comp.name()
                    ),
                    observed(algorithm_ref),
                )
            });
        } else if let Some(problem) = Self::pqc_key_problem(subject)
            && !is_inventory_algorithm(algorithm_ref, ev)
        {
            let calendared = Calendared::of(
                calendar.map(|cal| {
                    if subject.class == AlgorithmClass::Broken {
                        nist_broken(subject, false, cal.today)
                    } else {
                        let declared = Declared::of_ref(algorithm_ref, ev);
                        nist_quantum_vulnerable(cal, subject, &declared, cal.today)
                    }
                }),
                None,
            );
            violations.push(Violation {
                finding_detail: Some(algorithm_ref.to_string()),
                deadline: calendared.deadline,
                ..asset_finding(
                    comp,
                    at_most_warning(calendared.severity),
                    "SBOM-PQC-KEY-002",
                    requirement,
                    format!(
                        "'{}' is a key of {}, {problem}{} (ref: {algorithm_ref})",
                        comp.name(),
                        cls.label(),
                        calendared.note
                    ),
                    observed(&cls.label()),
                )
            });
        }
    }

    /// Evaluate a single algorithm asset for NIST PQC readiness: problems go
    /// to `violations`, the approvals of SBOM-PQC-009 and SBOM-PQC-010 to
    /// `passed`. Returns whether the asset was judged — classified, or
    /// declared quantum-vulnerable — which is what the PQC-000 inventory gate
    /// counts. Deadline mode (`calendar`) dates the quantum-vulnerable
    /// algorithms IR 8547 lists, SHA-1 and the 112-bit hash functions.
    fn check_pqc_algorithm(
        comp: &ComponentView<'_, '_>,
        cp: &CryptoProperties,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
        passed: &mut Vec<PassedCheck>,
    ) -> bool {
        let algo = cp.algorithm_properties.as_ref();
        let cls = comp.algorithm();
        let ql = algo.and_then(|a| a.nist_quantum_security_level);
        // A PQ/T hybrid is judged by its post-quantum part.
        let subject = pqc_subject(cls);
        let declared = comp.algorithm_declared();
        let hash_112 = is_112_bit_hash(cls, declared);

        // PQC-ALG-UNKNOWN: an algorithm the classifier cannot name used to
        // pass silently whenever it declared a quantum level. It cannot be
        // verified, so it warns and does not count as inventory. A declared
        // level 0 is judged by PQC-001 below instead. A hybrid whose
        // post-quantum part is not recognized is as unverifiable, and so is
        // a declared hybrid combiner whose parts cannot be identified.
        let combiner = algo.is_some_and(AlgorithmProperties::is_hybrid_pqc);
        if subject.class == AlgorithmClass::Unknown && ql != Some(0) {
            let what = if cls.class == AlgorithmClass::Hybrid {
                format!(
                    "is a hybrid ({}) whose post-quantum part {} is not a recognized \
                     post-quantum algorithm",
                    cls.label(),
                    subject.label()
                )
            } else if combiner {
                "is a hybrid combiner whose component algorithms cannot be identified".to_string()
            } else {
                "cannot be classified (no recognizable algorithm family, OID, or name)".to_string()
            };
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::CryptographyInfo,
                message: format!("'{}' {what}; unable to verify PQC readiness", comp.name()),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: algorithm identification".to_string(),
                rule_id: "SBOM-PQC-ALG-UNKNOWN",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed_identity(cp),
            });
        }

        // PQC-001: quantum-vulnerable algorithm. A classical public-key
        // algorithm (RSA/ECDSA/ECDH/DH/DSA/EdDSA/…) is broken by Shor's
        // algorithm regardless of key size, so the classification alone is
        // authoritative — including via OID, elliptic-curve field, or name
        // when algorithmFamily is absent (CycloneDX 1.6). A declared level 0
        // judges only an asset nothing else identifies: on a classified
        // algorithm it is a claim, checked by PQC-013 below (ML-KEM-1024
        // and AES-256 declared at level 0 were reported as
        // quantum-vulnerable).
        if pqc_quantum_vulnerable(cls, subject, ql) {
            let shown = if cls.family.is_some() {
                cls.label()
            } else {
                "classical".to_string()
            };
            // Deadline mode: IR 8547 Tables 2 and 4 (or the federal
            // deadlines) date the schemes they list.
            let calendared = Calendared::of(
                calendar.map(|cal| nist_quantum_vulnerable(cal, cls, declared, cal.today)),
                None,
            );
            violations.push(Violation {
                severity: calendared.severity,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "'{}' ({shown}) is quantum-vulnerable and must migrate to PQC (IR 8547){}",
                    comp.name(),
                    calendared.note
                ),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: quantum-vulnerable".to_string(),
                rule_id: "SBOM-PQC-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: calendared.deadline,
                field: None,
                observed: cls
                    .family
                    .is_some()
                    .then(|| cls.label())
                    .and_then(|label| observed(&label)),
            });
        }

        // PQC-012: missing quantum security level
        if ql.is_none() {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::CryptographyInfo,
                message: format!("'{}' missing nistQuantumSecurityLevel field", comp.name()),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: quantum assessment required".to_string(),
                rule_id: "SBOM-PQC-012",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // PQC-013: the declared quantum security level contradicts the
        // algorithm.
        if let Some(ql) = ql
            && let Some(but) = level_contradiction(cls, ql)
        {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-PQC-013",
                "IR 8547: quantum assessment consistent",
                format!(
                    "'{}' declares nistQuantumSecurityLevel {ql}, but {but}; the verdict follows \
                     the algorithm, not the declaration",
                    comp.name()
                ),
                observed(&format!("level {ql} on {}", cls.label())),
            ));
        }

        // PQC-ALG-PARAM: a parameter set the algorithm's standard does not
        // define ("ML-KEM-2048", "ML-DSA-99") names no approved algorithm.
        let undefined_set = match subject.parameter_set_status() {
            ParameterSetStatus::NotDefined { defined } => Some(defined),
            ParameterSetStatus::Defined | ParameterSetStatus::Unchecked => None,
        };
        if let Some(defined) = undefined_set {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-PQC-ALG-PARAM",
                "FIPS 203/204/205, SP 800-208: parameter set",
                format!(
                    "'{}' names {}, which is no parameter set of its standard ({defined}); \
                     unable to verify PQC readiness",
                    comp.name(),
                    subject.label()
                ),
                observed(&subject.label()),
            ));
        }

        // PQC-ALG-DRAFT: a post-quantum algorithm NIST has not standardized
        // in the form the asset names. FN-DSA and HQC are selected, and
        // FIPS 206 and FIPS 207 are not final (IR 8547 lists neither);
        // Classic McEliece, FrodoKEM, BIKE, NTRU and NTRU Prime were not
        // selected; a round-3 submission is not the standard that replaced
        // it, and the two do not interoperate. A hybrid is no better than
        // its post-quantum part.
        let not_standardized = pqc_not_standardized_reason(subject);
        if let Some(what) = &not_standardized {
            let message = if cls.class == AlgorithmClass::Hybrid {
                format!(
                    "'{}' is a hybrid ({}) whose post-quantum part {what}",
                    comp.name(),
                    cls.label()
                )
            } else {
                format!("'{}' {what}", comp.name())
            };
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-PQC-ALG-DRAFT",
                "IR 8547: approved post-quantum algorithms",
                message,
                observed(&subject.label()),
            ));
        }

        // PQC-ALG-CONFLICT: the asset contradicts itself; it is judged by
        // the most severe reading of its fields.
        for contradiction in identity_contradictions(comp, cp) {
            violations.push(asset_finding(
                comp,
                ViolationSeverity::Warning,
                "SBOM-PQC-ALG-CONFLICT",
                "IR 8547: algorithm identification",
                format!("'{}' {}", comp.name(), contradiction.sentence),
                observed(&contradiction.observed),
            ));
        }

        // PQC-005: broken/disallowed algorithms per SP 800-131A, via the
        // shared classifier (catches spelling variants like "SHA1"/"TDES"/
        // "ARC4" and OID/name-only CycloneDX 1.6 assets).
        if cls.class == AlgorithmClass::Broken {
            // Deadline mode: IR 8547 Table 8 dates SHA-1 outside a
            // signature; everything else here is disallowed already.
            let signs = declared.signs();
            let calendared =
                Calendared::of(calendar.map(|cal| nist_broken(cls, signs, cal.today)), None);
            violations.push(Violation {
                severity: calendared.severity,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "'{}' ({}) is broken/disallowed per SP 800-131A{}",
                    comp.name(),
                    cls.label(),
                    calendared.note
                ),
                element: Some(comp.name().to_string()),
                requirement: "SP 800-131A: disallowed".to_string(),
                rule_id: "SBOM-PQC-005",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: calendared.deadline,
                field: None,
                observed: observed(&cls.label()),
            });
        }

        // PQC-HASH-001: a hash function at the 112-bit security level. IR
        // 8547 Table 8 gives SHA-224, SHA-512/224 and SHA3-224 112 bits of
        // collision strength, and §4.1.3 disallows that level after 2030;
        // deadline mode dates it so, as it does a 112-bit key (KEY-001). A
        // SHA-2 hash that states no digest size could be SHA-224: it fails
        // closed, but as a Warning in either mode, with SHA-224's deadline.
        let unsized_sha2 = is_unsized_sha2(cls, declared);
        if hash_112 || unsized_sha2 {
            let (verdict, finding) = if hash_112 {
                (
                    calendar.map(|cal| CalendarVerdict::Dated(Calendar::hash_112(cal.today))),
                    " has 112 bits of collision strength, below post-quantum security category 1 \
                     (IR 8547 Table 8)",
                )
            } else {
                (
                    calendar.map(|_| CalendarVerdict::Dated(Calendar::sha2_unsized())),
                    ": digest size not stated; SHA-224 would be disallowed after 2030 (IR 8547 \
                     Table 8, §4.1.3)",
                )
            };
            let calendared = Calendared::of(verdict, None);
            violations.push(Violation {
                severity: if unsized_sha2 {
                    ViolationSeverity::Warning
                } else {
                    calendared.severity
                },
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "'{}' ({}){finding}{}",
                    comp.name(),
                    cls.label(),
                    calendared.note
                ),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: 112-bit hash function".to_string(),
                rule_id: "SBOM-PQC-HASH-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: calendared.deadline,
                field: None,
                observed: observed(&cls.label()),
            });
        }

        // PQC-008: ECB mode. A Warning while the document that disallows it
        // for encryption is a draft (SP 800-131A Rev. 3, October 2024): the
        // revision in force, Rev. 2, does not. To make it an Error, NIST has
        // to publish Rev. 3 with that clause.
        if algo.and_then(|a| a.mode.as_ref()) == Some(&crate::model::CryptoMode::Ecb) {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "'{}' uses ECB mode, which the draft of SP 800-131A Rev. 3 disallows for \
                     encryption",
                    comp.name()
                ),
                element: Some(comp.name().to_string()),
                requirement: "SP 800-131A Rev. 3 (draft): ECB disallowed for encryption"
                    .to_string(),
                rule_id: "SBOM-PQC-008",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        }

        // PQC-009: approved PQC, a passed check. FIPS 203/204/205 finals and
        // the SP 800-208 stateful hash-based signatures both qualify; an
        // algorithm that is not standardized as named (PQC-ALG-DRAFT) or
        // names no parameter set of its standard (PQC-ALG-PARAM) passes no
        // approval.
        let approvable = not_standardized.is_none() && undefined_set.is_none();
        if let AlgorithmClass::PostQuantum(kind) = cls.class
            && approvable
        {
            let approval = kind.nist_standard().map(|standard| {
                if standard == "SP 800-208" {
                    "SP 800-208 stateful hash-based signature"
                } else {
                    "FIPS 203/204/205"
                }
            });
            if let Some(approval) = approval {
                passed.push(PassedCheck {
                    rule_id: "SBOM-PQC-009",
                    message: format!(
                        "'{}' uses NIST-approved PQC algorithm ({approval})",
                        comp.name()
                    ),
                    element: Some(comp.name().to_string()),
                    component_id: Some(comp.canonical_id().value().to_string()),
                    finding_detail: None,
                    requirement: "FIPS 203/204/205: approved".to_string(),
                    standard_refs: Cow::Borrowed(&[]),
                });
            }
        }

        // PQC-010: a PQ/T hybrid whose post-quantum part NIST approves is an
        // approved combination, a passed check — SP 800-227 §4.6.2 for key
        // establishment, IR 8547 §3.2.2 for composite signatures — and
        // so is a declared combiner classified as an approved post-quantum
        // algorithm. A hybrid whose post-quantum part is not approved passes
        // no approval, like that part alone.
        let approval = match subject.class {
            AlgorithmClass::PostQuantum(kind) => kind.nist_standard(),
            _ => None,
        };
        if let Some(approval) = approval
            && approvable
            && (cls.class == AlgorithmClass::Hybrid || combiner)
        {
            let message = if cls.class == AlgorithmClass::Hybrid {
                let combination = if subject.class == AlgorithmClass::PostQuantum(PqcKind::MlKem) {
                    "SP 800-227 §4.6.2 approves the key combination"
                } else {
                    "IR 8547 §3.2.2 accepts the composite signature"
                };
                format!(
                    "'{}' is a PQ/T hybrid ({}) whose post-quantum part is NIST-approved \
                     ({approval}); {combination}",
                    comp.name(),
                    cls.label()
                )
            } else {
                format!(
                    "'{}' is a hybrid PQC combiner with a NIST-approved post-quantum part \
                     ({approval}) — good migration practice",
                    comp.name()
                )
            };
            passed.push(PassedCheck {
                rule_id: "SBOM-PQC-010",
                message,
                element: Some(comp.name().to_string()),
                component_id: Some(comp.canonical_id().value().to_string()),
                finding_detail: None,
                requirement: "SP 800-227 / IR 8547: PQ/T hybrid".to_string(),
                standard_refs: Cow::Borrowed(&[]),
            });
        }
        subject.class != AlgorithmClass::Unknown || ql == Some(0)
    }

    /// Evaluate a protocol asset for PQC readiness: no SSL / TLS below 1.2,
    /// and no broken or quantum-vulnerable algorithms in cipher suites, the
    /// TLS groups and signature schemes they offer, IKEv2 transforms, or
    /// crypto references. Deadline mode (`calendar`) dates those
    /// algorithms, and under the federal profile reports TLS 1.2 against
    /// the TLS 1.3 deadline (SBOM-PQC-PROTO-003).
    ///
    /// Returns whether the protocol was judged — failed on its version, or
    /// had at least one algorithm classified — which is what the PQC-000
    /// inventory gate counts.
    fn check_pqc_protocol(
        comp: &ComponentView<'_, '_>,
        proto: &ProtocolProperties,
        ev: &SbomEvidence<'_>,
        calendar: Option<&Calendar>,
        violations: &mut Vec<Violation>,
    ) -> bool {
        // PQC-PROTO-001: SSL anything, or TLS/DTLS below 1.2.
        let violations_before = violations.len();
        if is_ssl_protocol(proto) {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' uses SSL, which is disallowed; use TLS 1.2 or higher \
                     (SP 800-52 Rev. 2)",
                    comp.name()
                ),
                element: Some(comp.name().to_string()),
                requirement: "SP 800-52: protocol version".to_string(),
                rule_id: "SBOM-PQC-PROTO-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed_protocol(proto),
            });
        } else if matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
            && let Some(version) = proto.version.as_deref()
            && tls_version_below(version, (1, 2))
        {
            violations.push(Violation {
                severity: ViolationSeverity::Error,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' uses {} {version}, which is disallowed; use TLS 1.2 or \
                     higher (SP 800-52 Rev. 2)",
                    comp.name(),
                    proto.protocol_type.to_string().to_uppercase()
                ),
                element: Some(comp.name().to_string()),
                requirement: "SP 800-52: protocol version".to_string(),
                rule_id: "SBOM-PQC-PROTO-001",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed_protocol(proto),
            });
        }
        let version_rejected = violations.len() > violations_before;

        // PQC-PROTO-003, under `--pqc-profile federal` only: federal
        // agencies support TLS 1.3 by 2030-01-02 (EO 14306, OMB M-26-15).
        // TLS below 1.2 already fails PQC-PROTO-001; DTLS is not named.
        if let Some(dated) = calendar.and_then(Calendar::federal_tls13)
            && proto.protocol_type == ProtocolType::Tls
            && proto.version.as_deref().and_then(parse_tls_version) == Some((1, 2))
        {
            let version = proto.version.as_deref().unwrap_or_default();
            violations.push(Violation {
                severity: dated.severity,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' uses TLS version {version}; {}",
                    comp.name(),
                    dated.status
                ),
                element: Some(comp.name().to_string()),
                requirement: "OMB M-26-15: TLS 1.3".to_string(),
                rule_id: "SBOM-PQC-PROTO-003",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: Some(dated.deadline),
                field: None,
                observed: observed_protocol(proto),
            });
        }

        // Unverifiable evidence: opaque references and unparseable TLS
        // versions receive no effective check, so they are collected for a
        // Warning instead of silently passing the SP 800-52 / IR 8547 gates.
        let mut unverifiable: Vec<String> = Vec::new();
        if matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
            && let Some(version) = proto.version.as_deref()
            && parse_tls_version(version).is_none()
        {
            unverifiable.push(format!("version '{version}'"));
        }

        // One finding per source on the protocol, which `detail` names; in
        // deadline mode it takes the most urgent of its algorithms' verdicts.
        let mut push_proto_violation =
            |context: String, detail: String, offenders: Vec<Offender>| {
                if offenders.is_empty() {
                    return;
                }
                let labels: Vec<&str> = offenders.iter().map(|o| o.label.as_str()).collect();
                let labels = labels.join(", ");
                let message = format!(
                    "Protocol '{}' {context} broken or quantum-vulnerable algorithms: {labels}",
                    comp.name()
                );
                let calendared = Calendared::most_urgent(offenders.into_iter().map(|o| o.verdict));
                violations.push(Violation {
                    severity: calendared.severity,
                    category: ViolationCategory::CryptographyInfo,
                    message: format!("{message}{}", calendared.note),
                    element: Some(comp.name().to_string()),
                    requirement: "IR 8547 / SP 800-131A: protocol algorithms".to_string(),
                    rule_id: "SBOM-PQC-PROTO-002",
                    component_id: Some(comp.canonical_id().value().to_string()),
                    counts: None,
                    standard_refs: Cow::Borrowed(&[]),
                    remediation: None,
                    finding_detail: Some(detail),
                    severity_override: None,
                    deadline: calendared.deadline,
                    field: None,
                    observed: observed(&labels),
                });
            };
        // How many algorithms the classifier could identify, ready or not.
        let judged = std::cell::Cell::new(0usize);
        // Hybrids whose post-quantum part is not recognized: unverifiable,
        // like an opaque reference.
        let unidentified_hybrids = std::cell::RefCell::new(Vec::new());
        let record =
            |cls: &AlgorithmClassification, declared: &Declared, offenders: &mut Vec<Offender>| {
                // A PQ/T hybrid is judged by its post-quantum part.
                let subject = pqc_subject(cls);
                if cls.class == AlgorithmClass::Hybrid && subject.class == AlgorithmClass::Unknown {
                    unidentified_hybrids.borrow_mut().push(cls.label());
                    return;
                }
                if cls.class != AlgorithmClass::Unknown {
                    judged.set(judged.get() + 1);
                }
                let tag = match subject.class {
                    AlgorithmClass::Broken => Some("broken"),
                    AlgorithmClass::ClassicalQuantumVulnerable => Some("quantum-vulnerable"),
                    _ => None,
                };
                if let Some(tag) = tag {
                    add_offender(offenders, format!("{} ({tag})", cls.label()), || {
                        calendar.map(|cal| {
                            if subject.class == AlgorithmClass::Broken {
                                nist_broken(subject, declared.signs(), cal.today)
                            } else {
                                nist_quantum_vulnerable(cal, subject, declared, cal.today)
                            }
                        })
                    });
                }
            };

        for source in protocol_sources(comp, proto, ev, &mut unverifiable) {
            let mut offenders = Vec::new();
            for (cls, declared) in &source.algorithms {
                record(cls, declared, &mut offenders);
            }
            push_proto_violation(source.context, source.detail, offenders);
        }
        unverifiable.extend(unidentified_hybrids.take());

        // A protocol whose evidence is all opaque, or that documents nothing
        // evaluable at all, must warn rather than silently satisfying the
        // PQC-000 inventory gate — mirrors SBOM-CNSA2-ALG-UNKNOWN. For the
        // version gate only a parseable TLS/DTLS version counts as evidence
        // (SSL is substantively rejected above).
        let version_evaluated = is_ssl_protocol(proto)
            || (matches!(proto.protocol_type, ProtocolType::Tls | ProtocolType::Dtls)
                && proto
                    .version
                    .as_deref()
                    .is_some_and(|v| parse_tls_version(v).is_some()));
        let substantive = version_evaluated
            || !proto.cipher_suites.is_empty()
            || proto.ikev2_transform_types.is_some()
            || !proto.crypto_ref_array.is_empty();
        if !unverifiable.is_empty() {
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::CryptographyInfo,
                message: format!(
                    "Protocol '{}' has crypto evidence that cannot be resolved or \
                     classified: {}; unable to verify PQC readiness",
                    comp.name(),
                    unverifiable.join(", ")
                ),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: protocol algorithm identification".to_string(),
                rule_id: "SBOM-PQC-PROTO-UNKNOWN",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: observed(&unverifiable.join(", ")),
            });
        } else if judged.get() == 0 && !version_rejected {
            // Nothing the classifier can name: a TLS 1.3 asset whose suites
            // carry no recognizable algorithm used to pass silently.
            let detail = if substantive {
                format!(
                    "Protocol '{}' declares no cipher suite, transform or algorithm the \
                     classifier can name",
                    comp.name()
                )
            } else {
                unevaluable_protocol_detail(comp.name(), proto)
            };
            violations.push(Violation {
                severity: ViolationSeverity::Warning,
                category: ViolationCategory::CryptographyInfo,
                message: format!("{detail}; its algorithms cannot be verified for PQC readiness"),
                element: Some(comp.name().to_string()),
                requirement: "IR 8547: protocol algorithm identification".to_string(),
                rule_id: "SBOM-PQC-PROTO-UNKNOWN",
                component_id: Some(comp.canonical_id().value().to_string()),
                counts: None,
                standard_refs: Cow::Borrowed(&[]),
                remediation: None,
                finding_detail: None,
                severity_override: None,
                deadline: None,
                field: None,
                observed: None,
            });
        } else if is_tls13(proto) && !tls13_names_key_exchange(comp, proto, ev) {
            // The suites were judged, and they do not say how keys are
            // established: the part of TLS 1.3 a quantum computer breaks.
            violations.push(Violation {
                finding_detail: Some(TLS13_KEY_EXCHANGE_DETAIL.to_string()),
                ..asset_finding(
                    comp,
                    ViolationSeverity::Warning,
                    "SBOM-PQC-PROTO-UNKNOWN",
                    "IR 8547: protocol algorithm identification",
                    format!(
                        "Protocol '{}' is {} 1.3 and names no key exchange: its cipher suites \
                         name the cipher and the hash only, so the key exchange, which is \
                         what a quantum computer breaks, cannot be verified for PQC \
                         readiness. State the groups it offers (tlsGroups, CycloneDX 1.7) or \
                         reference the key exchange algorithm",
                        comp.name(),
                        proto.protocol_type.to_string().to_uppercase()
                    ),
                    observed_protocol(proto),
                )
            });
        }
        version_rejected || judged.get() > 0
    }
}
