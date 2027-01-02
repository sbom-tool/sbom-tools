//! Cryptographic assets (`CycloneDX` 1.6+): algorithms, certificates, key
//! material and protocols.

use super::CycloneDxParser;
use super::wire::{
    CdxAlgorithmProperties, CdxCertificateProperties, CdxCryptoProperties, CdxIkev2TransformTypes,
    CdxProtocolProperties, CdxRelatedCryptoAsset, CdxRelatedCryptoMaterialProperties,
};
use crate::model::{
    AlgorithmProperties, CertificateProperties, CertificationLevel, CipherSuite, CryptoAssetType,
    CryptoFunction, CryptoMaterialState, CryptoMaterialType, CryptoMode, CryptoPadding,
    CryptoPrimitive, CryptoProperties, ExecutionEnvironment, Ikev2Transform, Ikev2TransformKind,
    Ikev2TransformTypes, ImplementationPlatform, ProtocolProperties, ProtocolType,
    RelatedCryptoAsset, RelatedCryptoMaterialProperties, SecuredBy, ikev2_key_exchange_group,
};
use jiff::Timestamp;

impl CycloneDxParser {
    /// Convert CycloneDX crypto properties to canonical model.
    pub(super) fn convert_crypto_properties(cdx: &CdxCryptoProperties) -> CryptoProperties {
        let asset_type =
            cdx.asset_type
                .as_deref()
                .map_or(CryptoAssetType::Other("unknown".to_string()), |s| match s {
                    "algorithm" => CryptoAssetType::Algorithm,
                    "certificate" => CryptoAssetType::Certificate,
                    "related-crypto-material" => CryptoAssetType::RelatedCryptoMaterial,
                    "protocol" => CryptoAssetType::Protocol,
                    other => CryptoAssetType::Other(other.to_string()),
                });

        let mut props = CryptoProperties::new(asset_type);
        props.oid.clone_from(&cdx.oid);

        if let Some(algo) = &cdx.algorithm_properties {
            props.algorithm_properties = Some(Self::convert_algorithm_properties(algo));
        }
        if let Some(cert) = &cdx.certificate_properties {
            props.certificate_properties = Some(Self::convert_certificate_properties(cert));
        }
        if let Some(mat) = &cdx.related_crypto_material_properties {
            props.related_crypto_material_properties =
                Some(Self::convert_related_crypto_material_properties(mat));
        }
        if let Some(proto) = &cdx.protocol_properties {
            props.protocol_properties = Some(Self::convert_protocol_properties(proto));
        }

        props
    }

    fn convert_algorithm_properties(cdx: &CdxAlgorithmProperties) -> AlgorithmProperties {
        let primitive = cdx
            .primitive
            .as_deref()
            .map_or(CryptoPrimitive::Unknown, |s| match s {
                "ae" => CryptoPrimitive::Ae,
                "block-cipher" => CryptoPrimitive::BlockCipher,
                "stream-cipher" => CryptoPrimitive::StreamCipher,
                "hash" => CryptoPrimitive::Hash,
                "mac" => CryptoPrimitive::Mac,
                "signature" => CryptoPrimitive::Signature,
                "pke" => CryptoPrimitive::Pke,
                "kem" => CryptoPrimitive::Kem,
                "kdf" => CryptoPrimitive::Kdf,
                "key-agree" => CryptoPrimitive::KeyAgree,
                "xof" => CryptoPrimitive::Xof,
                "drbg" => CryptoPrimitive::Drbg,
                "combiner" => CryptoPrimitive::Combiner,
                "unknown" => CryptoPrimitive::Unknown,
                other => CryptoPrimitive::Other(other.to_string()),
            });

        let mut algo = AlgorithmProperties::new(primitive);
        algo.algorithm_family.clone_from(&cdx.algorithm_family);
        algo.parameter_set_identifier
            .clone_from(&cdx.parameter_set_identifier);
        algo.classical_security_level = cdx.classical_security_level;
        algo.nist_quantum_security_level = cdx.nist_quantum_security_level;
        // CycloneDX 1.7 `ellipticCurve` wins over the 1.6 `curve` it
        // deprecates; a blank 1.7 value must not hide a real 1.6 one.
        algo.elliptic_curve = first_non_blank([&cdx.elliptic_curve, &cdx.curve]);

        if let Some(mode) = cdx.mode.as_deref() {
            algo.mode = Some(match mode {
                "ecb" => CryptoMode::Ecb,
                "cbc" => CryptoMode::Cbc,
                "ofb" => CryptoMode::Ofb,
                "cfb" => CryptoMode::Cfb,
                "ctr" => CryptoMode::Ctr,
                "gcm" => CryptoMode::Gcm,
                "ccm" => CryptoMode::Ccm,
                "xts" => CryptoMode::Xts,
                other => CryptoMode::Other(other.to_string()),
            });
        }

        if let Some(padding) = cdx.padding.as_deref() {
            algo.padding = Some(match padding {
                "pkcs5" => CryptoPadding::Pkcs5,
                "oaep" => CryptoPadding::Oaep,
                "pss" => CryptoPadding::Pss,
                other => CryptoPadding::Other(other.to_string()),
            });
        }

        if let Some(funcs) = &cdx.crypto_functions {
            algo.crypto_functions = funcs
                .iter()
                .map(|s| match s.as_str() {
                    "keygen" => CryptoFunction::Keygen,
                    "encrypt" => CryptoFunction::Encrypt,
                    "decrypt" => CryptoFunction::Decrypt,
                    "sign" => CryptoFunction::Sign,
                    "verify" => CryptoFunction::Verify,
                    "digest" => CryptoFunction::Digest,
                    "tag" => CryptoFunction::Tag,
                    "keyderive" => CryptoFunction::KeyDerive,
                    "encapsulate" => CryptoFunction::Encapsulate,
                    "decapsulate" => CryptoFunction::Decapsulate,
                    "wrap" => CryptoFunction::Wrap,
                    "unwrap" => CryptoFunction::Unwrap,
                    other => CryptoFunction::Other(other.to_string()),
                })
                .collect();
        }

        if let Some(env) = cdx.execution_environment.as_deref() {
            algo.execution_environment = Some(match env {
                "software-plain-ram" => ExecutionEnvironment::SoftwarePlainRam,
                "software-encrypted-ram" => ExecutionEnvironment::SoftwareEncryptedRam,
                "software-tee" => ExecutionEnvironment::SoftwareTee,
                "hardware" => ExecutionEnvironment::Hardware,
                other => ExecutionEnvironment::Other(other.to_string()),
            });
        }

        if let Some(platform) = cdx.implementation_platform.as_deref() {
            algo.implementation_platform = Some(match platform {
                "x86_32" => ImplementationPlatform::X86_32,
                "x86_64" => ImplementationPlatform::X86_64,
                "armv7-a" => ImplementationPlatform::Armv7A,
                "armv7-m" => ImplementationPlatform::Armv7M,
                "armv8-a" => ImplementationPlatform::Armv8A,
                "s390x" => ImplementationPlatform::S390x,
                "generic" => ImplementationPlatform::Generic,
                other => ImplementationPlatform::Other(other.to_string()),
            });
        }

        if let Some(levels) = &cdx.certification_level {
            algo.certification_level = levels
                .iter()
                .map(|s| match s.as_str() {
                    "none" => CertificationLevel::None,
                    "fips140-1-l1" => CertificationLevel::Fips140_1L1,
                    "fips140-1-l2" => CertificationLevel::Fips140_1L2,
                    "fips140-1-l3" => CertificationLevel::Fips140_1L3,
                    "fips140-1-l4" => CertificationLevel::Fips140_1L4,
                    "fips140-2-l1" => CertificationLevel::Fips140_2L1,
                    "fips140-2-l2" => CertificationLevel::Fips140_2L2,
                    "fips140-2-l3" => CertificationLevel::Fips140_2L3,
                    "fips140-2-l4" => CertificationLevel::Fips140_2L4,
                    "fips140-3-l1" => CertificationLevel::Fips140_3L1,
                    "fips140-3-l2" => CertificationLevel::Fips140_3L2,
                    "fips140-3-l3" => CertificationLevel::Fips140_3L3,
                    "fips140-3-l4" => CertificationLevel::Fips140_3L4,
                    "cc-eal1" => CertificationLevel::CcEal1,
                    "cc-eal2" => CertificationLevel::CcEal2,
                    "cc-eal3" => CertificationLevel::CcEal3,
                    "cc-eal4" => CertificationLevel::CcEal4,
                    "cc-eal5" => CertificationLevel::CcEal5,
                    "cc-eal6" => CertificationLevel::CcEal6,
                    "cc-eal7" => CertificationLevel::CcEal7,
                    other => CertificationLevel::Other(other.to_string()),
                })
                .collect();
        }

        algo
    }

    fn convert_certificate_properties(cdx: &CdxCertificateProperties) -> CertificateProperties {
        let mut cert = CertificateProperties::new();
        cert.subject_name.clone_from(&cdx.subject_name);
        cert.issuer_name.clone_from(&cdx.issuer_name);
        cert.not_valid_before = cdx
            .not_valid_before
            .as_deref()
            .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());
        cert.not_valid_after = cdx
            .not_valid_after
            .as_deref()
            .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());
        cert.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        // The deprecated single-ref fields stay populated for consumers that
        // read them, falling back to the first matching 1.7 typed reference.
        cert.signature_algorithm_ref = cdx
            .signature_algorithm_ref
            .clone()
            .or_else(|| first_related_ref(&cert.related_crypto_assets, "algorithm"));
        cert.subject_public_key_ref = cdx
            .subject_public_key_ref
            .clone()
            .or_else(|| first_related_ref(&cert.related_crypto_assets, "publicKey"));
        cert.certificate_format.clone_from(&cdx.certificate_format);
        cert.certificate_extension =
            first_non_blank([&cdx.certificate_file_extension, &cdx.certificate_extension]);
        cert
    }

    fn convert_related_crypto_material_properties(
        cdx: &CdxRelatedCryptoMaterialProperties,
    ) -> RelatedCryptoMaterialProperties {
        let material_type = cdx
            .material_type
            .as_deref()
            .map_or(CryptoMaterialType::Unknown, |s| match s {
                "public-key" => CryptoMaterialType::PublicKey,
                "private-key" => CryptoMaterialType::PrivateKey,
                "symmetric-key" => CryptoMaterialType::SymmetricKey,
                "secret-key" => CryptoMaterialType::SecretKey,
                "key-pair" => CryptoMaterialType::KeyPair,
                "ciphertext" => CryptoMaterialType::Ciphertext,
                "signature" => CryptoMaterialType::Signature,
                "digest" => CryptoMaterialType::Digest,
                "initialization-vector" => CryptoMaterialType::Iv,
                "nonce" => CryptoMaterialType::Nonce,
                "seed" => CryptoMaterialType::Seed,
                "salt" => CryptoMaterialType::Salt,
                "shared-secret" => CryptoMaterialType::SharedSecret,
                "tag" => CryptoMaterialType::Tag,
                "password" => CryptoMaterialType::Password,
                "credential" => CryptoMaterialType::Credential,
                "token" => CryptoMaterialType::Token,
                "unknown" => CryptoMaterialType::Unknown,
                other => CryptoMaterialType::Other(other.to_string()),
            });

        let mut mat = RelatedCryptoMaterialProperties::new(material_type);
        mat.id.clone_from(&cdx.id);
        mat.size = cdx.size;
        mat.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        mat.algorithm_ref = cdx
            .algorithm_ref
            .clone()
            .or_else(|| first_related_ref(&mat.related_crypto_assets, "algorithm"));
        mat.format.clone_from(&cdx.format);

        if let Some(state) = cdx.state.as_deref() {
            // Unknown/unrecognized state stays None: defaulting to Active
            // asserts key material is live/usable, a dangerous claim to
            // fabricate from a typo or hostile value.
            mat.state = match state {
                "pre-activation" => Some(CryptoMaterialState::PreActivation),
                "active" => Some(CryptoMaterialState::Active),
                "suspended" => Some(CryptoMaterialState::Suspended),
                "deactivated" => Some(CryptoMaterialState::Deactivated),
                "compromised" => Some(CryptoMaterialState::Compromised),
                "destroyed" => Some(CryptoMaterialState::Destroyed),
                _ => None,
            };
        }

        if let Some(sb) = &cdx.secured_by {
            mat.secured_by = Some(SecuredBy {
                mechanism: sb.mechanism.clone().unwrap_or_default(),
                algorithm_ref: sb.algorithm_ref.clone(),
            });
        }

        let parse_dt = |s: &Option<String>| -> Option<Timestamp> {
            s.as_deref()
                .and_then(|v| crate::utils::time::parse_rfc3339(v).ok())
        };
        mat.creation_date = parse_dt(&cdx.creation_date);
        mat.activation_date = parse_dt(&cdx.activation_date);
        mat.update_date = parse_dt(&cdx.update_date);
        mat.expiration_date = parse_dt(&cdx.expiration_date);

        mat
    }

    fn convert_ikev2_transform_types(cdx: &CdxIkev2TransformTypes) -> Ikev2TransformTypes {
        let lists = [
            (Ikev2TransformKind::Encr, &cdx.encr),
            (Ikev2TransformKind::Prf, &cdx.prf),
            (Ikev2TransformKind::Integ, &cdx.integ),
            (Ikev2TransformKind::Ke, &cdx.ke),
            (Ikev2TransformKind::Auth, &cdx.auth),
            (Ikev2TransformKind::Addke1, &cdx.addke1),
            (Ikev2TransformKind::Addke2, &cdx.addke2),
            (Ikev2TransformKind::Addke3, &cdx.addke3),
            (Ikev2TransformKind::Addke4, &cdx.addke4),
            (Ikev2TransformKind::Addke5, &cdx.addke5),
            (Ikev2TransformKind::Addke6, &cdx.addke6),
            (Ikev2TransformKind::Addke7, &cdx.addke7),
        ];
        let transforms: Vec<Ikev2Transform> = lists
            .into_iter()
            .flat_map(|(kind, entries)| {
                entries.iter().map(move |t| Ikev2Transform {
                    kind,
                    name: first_non_blank([&t.name]),
                    key_length: t.key_length,
                    group: t.group,
                    algorithm_ref: first_non_blank([&t.algorithm]),
                })
            })
            .filter(|t| t.name.is_some() || t.group.is_some() || t.algorithm_ref.is_some())
            .collect();

        // One display/compat identifier per transform: reference, else name,
        // else the key-exchange group.
        let ids = |kind: Ikev2TransformKind| -> Vec<String> {
            transforms
                .iter()
                .filter(|t| t.kind == kind)
                .filter_map(|t| {
                    t.algorithm_ref
                        .clone()
                        .or_else(|| t.name.clone())
                        .or_else(|| {
                            t.group.map(|g| match ikev2_key_exchange_group(g) {
                                Some((family, Some(param))) => format!("{family}-{param}"),
                                Some((family, None)) => family.to_string(),
                                None => format!("IKEv2 group {g}"),
                            })
                        })
                })
                .collect()
        };

        Ikev2TransformTypes {
            encr: ids(Ikev2TransformKind::Encr),
            prf: ids(Ikev2TransformKind::Prf),
            integ: ids(Ikev2TransformKind::Integ),
            ke: ids(Ikev2TransformKind::Ke),
            auth: ids(Ikev2TransformKind::Auth),
            transforms,
        }
    }

    fn convert_protocol_properties(cdx: &CdxProtocolProperties) -> ProtocolProperties {
        let protocol_type =
            cdx.protocol_type
                .as_deref()
                .map_or(ProtocolType::Unknown, |s| match s {
                    "tls" => ProtocolType::Tls,
                    "dtls" => ProtocolType::Dtls,
                    "ipsec" => ProtocolType::Ipsec,
                    "ssh" => ProtocolType::Ssh,
                    "srtp" => ProtocolType::Srtp,
                    "wireguard" => ProtocolType::Wireguard,
                    "ikev1" => ProtocolType::Ikev1,
                    "ikev2" => ProtocolType::Ikev2,
                    "zrtp" => ProtocolType::Zrtp,
                    "mikey" => ProtocolType::Mikey,
                    "ike" => ProtocolType::Ike,
                    "sstp" => ProtocolType::Sstp,
                    "wpa" => ProtocolType::Wpa,
                    "quic" => ProtocolType::Quic,
                    "eap-aka" => ProtocolType::EapAka,
                    "eap-aka-prime" => ProtocolType::EapAkaPrime,
                    "prins" => ProtocolType::Prins,
                    "5g-aka" => ProtocolType::FiveGAka,
                    "unknown" => ProtocolType::Unknown,
                    other => ProtocolType::Other(other.to_string()),
                });

        let mut proto = ProtocolProperties::new(protocol_type);
        proto.version.clone_from(&cdx.version);

        if let Some(suites) = &cdx.cipher_suites {
            proto.cipher_suites = suites
                .iter()
                .map(|s| CipherSuite {
                    name: s.name.clone(),
                    algorithms: s.algorithms.clone().unwrap_or_default(),
                    identifiers: s.identifiers.clone().unwrap_or_default(),
                    tls_groups: s.tls_groups.clone().unwrap_or_default(),
                    tls_signature_schemes: s.tls_signature_schemes.clone().unwrap_or_default(),
                })
                .collect();
        }

        if let Some(ike) = &cdx.ikev2_transform_types {
            proto.ikev2_transform_types = Some(Self::convert_ikev2_transform_types(ike));
        }

        // `cryptoRefArray` (1.6) and `relatedCryptographicAssets` (1.7) may
        // both be present while the former is deprecated: judge the union.
        proto.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        let mut refs: Vec<String> = Vec::new();
        for r in cdx
            .crypto_ref_array
            .iter()
            .flatten()
            .chain(proto.related_crypto_assets.iter().map(|a| &a.bom_ref))
        {
            if !refs.contains(r) {
                refs.push(r.clone());
            }
        }
        proto.crypto_ref_array = refs;
        proto
    }
}

/// The first candidate that is present and non-blank, trimmed. Used to
/// merge a CycloneDX 1.7 field with the deprecated 1.6 field it replaces,
/// in precedence order.
fn first_non_blank<const N: usize>(candidates: [&Option<String>; N]) -> Option<String> {
    candidates
        .into_iter()
        .flatten()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(str::to_string)
}

/// Typed related-asset references with a usable (non-blank) bom-ref; an
/// entry without one names nothing that could be resolved or judged.
fn convert_related_crypto_assets(cdx: &[CdxRelatedCryptoAsset]) -> Vec<RelatedCryptoAsset> {
    cdx.iter()
        .filter_map(|a| {
            Some(RelatedCryptoAsset {
                asset_type: a.asset_type.clone(),
                bom_ref: first_non_blank([&a.ref_field])?,
            })
        })
        .collect()
}

/// The bom-ref of the first related asset of the given kind.
fn first_related_ref(assets: &[RelatedCryptoAsset], kind: &str) -> Option<String> {
    assets
        .iter()
        .find(|a| a.is_type(kind))
        .map(|a| a.bom_ref.clone())
}
