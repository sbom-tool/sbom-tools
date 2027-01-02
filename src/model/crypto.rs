//! Cryptographic Bill of Materials (CBOM) data structures.
//!
//! Format-agnostic representation of cryptographic assets as defined by
//! CycloneDX 1.6+ `cryptoProperties`. Supports four asset types:
//! algorithms, certificates, key material, and protocols.

use crate::utils::time::WholeDays as _;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

// ── Top-level CryptoProperties ──────────────────────────────────────────

/// Cryptographic properties for a component of type `cryptographic-asset`.
///
/// Mirrors the CycloneDX 1.6+ `cryptoProperties` object. Exactly one of
/// the four property sub-structs should be populated, matching `asset_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CryptoProperties {
    /// The type of cryptographic asset.
    pub asset_type: CryptoAssetType,
    /// Object Identifier (OID) for unambiguous algorithm identification.
    pub oid: Option<String>,
    /// Properties specific to algorithm assets.
    pub algorithm_properties: Option<AlgorithmProperties>,
    /// Properties specific to certificate assets.
    pub certificate_properties: Option<CertificateProperties>,
    /// Properties specific to key material assets.
    pub related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
    /// Properties specific to protocol assets.
    pub protocol_properties: Option<ProtocolProperties>,
}

impl CryptoProperties {
    /// Create new crypto properties with the given asset type.
    #[must_use]
    pub fn new(asset_type: CryptoAssetType) -> Self {
        Self {
            asset_type,
            oid: None,
            algorithm_properties: None,
            certificate_properties: None,
            related_crypto_material_properties: None,
            protocol_properties: None,
        }
    }

    #[must_use]
    pub fn with_oid(mut self, oid: String) -> Self {
        self.oid = Some(oid);
        self
    }

    #[must_use]
    pub fn with_algorithm_properties(mut self, props: AlgorithmProperties) -> Self {
        self.algorithm_properties = Some(props);
        self
    }

    #[must_use]
    pub fn with_certificate_properties(mut self, props: CertificateProperties) -> Self {
        self.certificate_properties = Some(props);
        self
    }

    #[must_use]
    pub fn with_related_crypto_material_properties(
        mut self,
        props: RelatedCryptoMaterialProperties,
    ) -> Self {
        self.related_crypto_material_properties = Some(props);
        self
    }

    #[must_use]
    pub fn with_protocol_properties(mut self, props: ProtocolProperties) -> Self {
        self.protocol_properties = Some(props);
        self
    }
}

// ── Asset Type ──────────────────────────────────────────────────────────

/// Type of cryptographic asset.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoAssetType {
    Algorithm,
    Certificate,
    RelatedCryptoMaterial,
    Protocol,
    Other(String),
}

#[cfg(feature = "cli-headless")]
impl CryptoAssetType {
    /// The names of the types that CycloneDX has.
    pub(crate) const NAMES: [&'static str; 4] = [
        "algorithm",
        "certificate",
        "protocol",
        "related-crypto-material",
    ];
}

impl std::fmt::Display for CryptoAssetType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Algorithm => write!(f, "algorithm"),
            Self::Certificate => write!(f, "certificate"),
            Self::RelatedCryptoMaterial => write!(f, "related-crypto-material"),
            Self::Protocol => write!(f, "protocol"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

// ── Algorithm Properties ────────────────────────────────────────────────

/// Properties of a cryptographic algorithm asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AlgorithmProperties {
    /// Cryptographic primitive category.
    pub primitive: CryptoPrimitive,
    /// Algorithm family name (e.g., "AES", "ML-KEM", "SHA-2"). CycloneDX 1.7+.
    pub algorithm_family: Option<String>,
    /// Parameter set identifier (e.g., "256", "1024", "P-384").
    pub parameter_set_identifier: Option<String>,
    /// Block cipher mode of operation.
    pub mode: Option<CryptoMode>,
    /// Padding scheme.
    pub padding: Option<CryptoPadding>,
    /// Cryptographic functions this algorithm supports.
    pub crypto_functions: Vec<CryptoFunction>,
    /// Execution environment.
    pub execution_environment: Option<ExecutionEnvironment>,
    /// Implementation platform.
    pub implementation_platform: Option<ImplementationPlatform>,
    /// Certification levels achieved.
    pub certification_level: Vec<CertificationLevel>,
    /// Classical security level in bits.
    pub classical_security_level: Option<u32>,
    /// NIST post-quantum security category (0 = vulnerable, 1-5 = increasing resistance).
    pub nist_quantum_security_level: Option<u8>,
    /// Elliptic curve identifier (CycloneDX 1.7+, e.g., "secg/secp521r1").
    pub elliptic_curve: Option<String>,
}

impl AlgorithmProperties {
    /// Create new algorithm properties with the given primitive.
    #[must_use]
    pub fn new(primitive: CryptoPrimitive) -> Self {
        Self {
            primitive,
            algorithm_family: None,
            parameter_set_identifier: None,
            mode: None,
            padding: None,
            crypto_functions: Vec::new(),
            execution_environment: None,
            implementation_platform: None,
            certification_level: Vec::new(),
            classical_security_level: None,
            nist_quantum_security_level: None,
            elliptic_curve: None,
        }
    }

    /// Returns `true` if this algorithm has post-quantum security
    /// (`nistQuantumSecurityLevel > 0`).
    #[must_use]
    pub fn is_quantum_safe(&self) -> bool {
        self.nist_quantum_security_level.is_some_and(|l| l > 0)
    }

    /// Returns `true` if this is a hybrid PQC scheme (combiner primitive).
    #[must_use]
    pub fn is_hybrid_pqc(&self) -> bool {
        self.primitive == CryptoPrimitive::Combiner
    }

    /// Returns `true` if this is a CLASSICAL public-key algorithm broken by a
    /// cryptographically-relevant quantum computer (Shor's algorithm): RSA,
    /// finite-field / elliptic-curve Diffie-Hellman, DSA/ECDSA/EdDSA, ElGamal.
    ///
    /// These are quantum-vulnerable regardless of key size or a declared
    /// `nistQuantumSecurityLevel` — the family alone is authoritative. Matched
    /// on `algorithm_family` (case-insensitive); the PQC families (ML-KEM,
    /// ML-DSA, SLH-DSA, …) are not in the list and correctly return `false`.
    #[must_use]
    pub fn is_classical_quantum_vulnerable(&self) -> bool {
        const CLASSICAL_PK: &[&str] = &[
            "RSA", "DSA", "DH", "DHE", "ECDH", "ECDHE", "ECDSA", "EDDSA", "ED25519", "ED448",
            "X25519", "X448", "ELGAMAL", "ECIES", "ECMQV",
        ];
        self.algorithm_family.as_deref().is_some_and(|f| {
            let upper = f.to_uppercase();
            CLASSICAL_PK.iter().any(|c| upper == *c)
        })
    }

    /// Returns `true` if the algorithm is considered broken or weak.
    /// Checks `algorithm_family` first, then falls back to matching
    /// common weak names in the `parameter_set_identifier`.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        /// Unconditionally broken/weak algorithm families.
        const WEAK_FAMILIES: &[&str] = &[
            "MD5", "MD4", "MD2", "SHA-1", "DES", "3DES", "TDEA", "RC2", "RC4", "BLOWFISH", "IDEA",
            "CAST5",
        ];

        if let Some(family) = &self.algorithm_family {
            let upper = family.to_uppercase();
            if WEAK_FAMILIES.iter().any(|w| upper == *w) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if the algorithm is considered broken or weak,
    /// using the component name as a fallback when `algorithm_family` is absent.
    #[must_use]
    pub fn is_weak_by_name(&self, component_name: &str) -> bool {
        if self.is_weak() {
            return true;
        }
        // Fallback: check component name for weak algorithm patterns
        let upper = component_name.to_uppercase();
        upper.starts_with("MD5")
            || upper.starts_with("MD4")
            || upper.starts_with("SHA-1")
            || upper.starts_with("DES")
            || upper.starts_with("3DES")
            || upper.starts_with("RC4")
            || upper.starts_with("RC2")
            || upper.starts_with("BLOWFISH")
    }

    /// Returns the classical security level in bits, if known.
    #[must_use]
    pub fn effective_security_bits(&self) -> Option<u32> {
        self.classical_security_level
    }

    #[must_use]
    pub fn with_algorithm_family(mut self, family: String) -> Self {
        self.algorithm_family = Some(family);
        self
    }

    #[must_use]
    pub fn with_parameter_set_identifier(mut self, id: String) -> Self {
        self.parameter_set_identifier = Some(id);
        self
    }

    #[must_use]
    pub fn with_mode(mut self, mode: CryptoMode) -> Self {
        self.mode = Some(mode);
        self
    }

    #[must_use]
    pub fn with_padding(mut self, padding: CryptoPadding) -> Self {
        self.padding = Some(padding);
        self
    }

    #[must_use]
    pub fn with_crypto_functions(mut self, funcs: Vec<CryptoFunction>) -> Self {
        self.crypto_functions = funcs;
        self
    }

    #[must_use]
    pub fn with_execution_environment(mut self, env: ExecutionEnvironment) -> Self {
        self.execution_environment = Some(env);
        self
    }

    #[must_use]
    pub fn with_implementation_platform(mut self, platform: ImplementationPlatform) -> Self {
        self.implementation_platform = Some(platform);
        self
    }

    #[must_use]
    pub fn with_certification_level(mut self, levels: Vec<CertificationLevel>) -> Self {
        self.certification_level = levels;
        self
    }

    #[must_use]
    pub fn with_classical_security_level(mut self, bits: u32) -> Self {
        self.classical_security_level = Some(bits);
        self
    }

    #[must_use]
    pub fn with_nist_quantum_security_level(mut self, level: u8) -> Self {
        self.nist_quantum_security_level = Some(level);
        self
    }

    #[must_use]
    pub fn with_elliptic_curve(mut self, curve: String) -> Self {
        self.elliptic_curve = Some(curve);
        self
    }
}

// ── Certificate Properties ──────────────────────────────────────────────

/// Properties of a digital certificate asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CertificateProperties {
    /// Certificate subject distinguished name.
    pub subject_name: Option<String>,
    /// Certificate issuer distinguished name.
    pub issuer_name: Option<String>,
    /// Start of validity period.
    pub not_valid_before: Option<Timestamp>,
    /// End of validity period.
    pub not_valid_after: Option<Timestamp>,
    /// Bom-ref of the signature algorithm component.
    pub signature_algorithm_ref: Option<String>,
    /// Bom-ref of the subject public key component.
    pub subject_public_key_ref: Option<String>,
    /// Certificate format (e.g., "X.509").
    pub certificate_format: Option<String>,
    /// Certificate file extension (e.g., "pem", "crt", "der").
    pub certificate_extension: Option<String>,
    /// Typed references to related crypto assets (CycloneDX 1.7
    /// `relatedCryptographicAssets`, which supersedes the deprecated
    /// signature-algorithm and public-key refs).
    #[serde(default)]
    pub related_crypto_assets: Vec<RelatedCryptoAsset>,
}

impl CertificateProperties {
    #[must_use]
    pub fn new() -> Self {
        Self {
            subject_name: None,
            issuer_name: None,
            not_valid_before: None,
            not_valid_after: None,
            signature_algorithm_ref: None,
            subject_public_key_ref: None,
            certificate_format: None,
            certificate_extension: None,
            related_crypto_assets: Vec::new(),
        }
    }

    /// Bom-refs of the algorithm(s) that sign this certificate: the
    /// `signature_algorithm_ref` followed by every `algorithm`-typed related
    /// crypto asset, deduplicated in order. A CycloneDX 1.7 certificate may
    /// list several algorithms and does not say which one signs it, so
    /// callers that gate on the signature must judge all of them.
    #[must_use]
    pub fn signature_algorithm_refs(&self) -> Vec<&str> {
        let mut refs: Vec<&str> = Vec::new();
        let related = self
            .related_crypto_assets
            .iter()
            .filter(|a| a.is_type("algorithm"))
            .map(|a| a.bom_ref.as_str());
        for r in self
            .signature_algorithm_ref
            .as_deref()
            .into_iter()
            .chain(related)
        {
            if !refs.contains(&r) {
                refs.push(r);
            }
        }
        refs
    }

    /// Returns `true` if the certificate has expired by now (wall clock).
    /// Use [`Self::is_expired_at`] to judge at a pinned instant.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Timestamp::now())
    }

    /// Returns `true` if the certificate had expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: jiff::Timestamp) -> bool {
        self.not_valid_after.is_some_and(|expiry| expiry < now)
    }

    /// Returns `true` if the certificate expires within the given number of
    /// days from now (wall clock).
    #[must_use]
    pub fn is_expiring_soon(&self, days: u32) -> bool {
        self.is_expiring_soon_at(days, Timestamp::now())
    }

    /// Returns `true` if, at `now`, the certificate is still valid but
    /// expires within `days`.
    #[must_use]
    pub fn is_expiring_soon_at(&self, days: u32, now: jiff::Timestamp) -> bool {
        self.not_valid_after.is_some_and(|expiry| {
            let threshold = now
                .checked_add(crate::utils::time::days(i64::from(days)))
                .unwrap_or(Timestamp::MAX);
            expiry <= threshold && expiry > now
        })
    }

    /// Returns remaining days until expiry from now (wall clock), or `None`
    /// if no expiry date is set. Negative for already-expired certificates.
    #[must_use]
    pub fn validity_days(&self) -> Option<i64> {
        self.validity_days_at(Timestamp::now())
    }

    /// Returns remaining days until expiry at `now`, or `None` if no expiry
    /// date is set. Negative for certificates already expired at `now`.
    #[must_use]
    pub fn validity_days_at(&self, now: jiff::Timestamp) -> Option<i64> {
        self.not_valid_after
            .map(|expiry| (expiry - now).whole_days())
    }

    #[must_use]
    pub fn with_subject_name(mut self, name: String) -> Self {
        self.subject_name = Some(name);
        self
    }

    #[must_use]
    pub fn with_issuer_name(mut self, name: String) -> Self {
        self.issuer_name = Some(name);
        self
    }

    #[must_use]
    pub fn with_not_valid_before(mut self, dt: Timestamp) -> Self {
        self.not_valid_before = Some(dt);
        self
    }

    #[must_use]
    pub fn with_not_valid_after(mut self, dt: Timestamp) -> Self {
        self.not_valid_after = Some(dt);
        self
    }

    #[must_use]
    pub fn with_signature_algorithm_ref(mut self, r: String) -> Self {
        self.signature_algorithm_ref = Some(r);
        self
    }

    #[must_use]
    pub fn with_subject_public_key_ref(mut self, r: String) -> Self {
        self.subject_public_key_ref = Some(r);
        self
    }

    #[must_use]
    pub fn with_certificate_format(mut self, fmt: String) -> Self {
        self.certificate_format = Some(fmt);
        self
    }

    #[must_use]
    pub fn with_certificate_extension(mut self, ext: String) -> Self {
        self.certificate_extension = Some(ext);
        self
    }
}

impl Default for CertificateProperties {
    fn default() -> Self {
        Self::new()
    }
}

// ── Related Crypto Material Properties ──────────────────────────────────

/// Properties of a cryptographic key or related material asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RelatedCryptoMaterialProperties {
    /// Type of key material.
    pub material_type: CryptoMaterialType,
    /// Unique identifier for the material.
    pub id: Option<String>,
    /// Lifecycle state of the material.
    pub state: Option<CryptoMaterialState>,
    /// Key size in bits.
    pub size: Option<u32>,
    /// Bom-ref of the associated algorithm component.
    pub algorithm_ref: Option<String>,
    /// How this material is protected.
    pub secured_by: Option<SecuredBy>,
    /// Key encoding format (e.g., "PEM", "DER").
    pub format: Option<String>,
    /// When the material was created.
    pub creation_date: Option<Timestamp>,
    /// When the material was activated.
    pub activation_date: Option<Timestamp>,
    /// When the material was last updated.
    pub update_date: Option<Timestamp>,
    /// When the material expires.
    pub expiration_date: Option<Timestamp>,
    /// Typed references to related crypto assets (CycloneDX 1.7
    /// `relatedCryptographicAssets`, which supersedes `algorithmRef`).
    #[serde(default)]
    pub related_crypto_assets: Vec<RelatedCryptoAsset>,
}

impl RelatedCryptoMaterialProperties {
    #[must_use]
    pub fn new(material_type: CryptoMaterialType) -> Self {
        Self {
            material_type,
            id: None,
            state: None,
            size: None,
            algorithm_ref: None,
            secured_by: None,
            format: None,
            creation_date: None,
            activation_date: None,
            update_date: None,
            expiration_date: None,
            related_crypto_assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_id(mut self, id: String) -> Self {
        self.id = Some(id);
        self
    }

    #[must_use]
    pub fn with_state(mut self, state: CryptoMaterialState) -> Self {
        self.state = Some(state);
        self
    }

    #[must_use]
    pub fn with_size(mut self, bits: u32) -> Self {
        self.size = Some(bits);
        self
    }

    #[must_use]
    pub fn with_algorithm_ref(mut self, r: String) -> Self {
        self.algorithm_ref = Some(r);
        self
    }

    #[must_use]
    pub fn with_secured_by(mut self, secured: SecuredBy) -> Self {
        self.secured_by = Some(secured);
        self
    }

    #[must_use]
    pub fn with_format(mut self, fmt: String) -> Self {
        self.format = Some(fmt);
        self
    }

    #[must_use]
    pub fn with_creation_date(mut self, dt: Timestamp) -> Self {
        self.creation_date = Some(dt);
        self
    }

    #[must_use]
    pub fn with_activation_date(mut self, dt: Timestamp) -> Self {
        self.activation_date = Some(dt);
        self
    }

    #[must_use]
    pub fn with_expiration_date(mut self, dt: Timestamp) -> Self {
        self.expiration_date = Some(dt);
        self
    }
}

// ── Protocol Properties ─────────────────────────────────────────────────

/// Properties of a cryptographic protocol asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProtocolProperties {
    /// Protocol type.
    pub protocol_type: ProtocolType,
    /// Protocol version (e.g., "1.3" for TLS).
    pub version: Option<String>,
    /// Cipher suites supported by this protocol.
    pub cipher_suites: Vec<CipherSuite>,
    /// IKEv2 transform types (for IPsec protocols).
    pub ikev2_transform_types: Option<Ikev2TransformTypes>,
    /// Bom-refs of related crypto assets used by this protocol: the
    /// CycloneDX 1.6 `cryptoRefArray` merged with the refs of the 1.7
    /// `relatedCryptographicAssets` that supersedes it.
    pub crypto_ref_array: Vec<String>,
    /// Typed references to related crypto assets (CycloneDX 1.7
    /// `relatedCryptographicAssets`), as declared.
    #[serde(default)]
    pub related_crypto_assets: Vec<RelatedCryptoAsset>,
}

impl ProtocolProperties {
    #[must_use]
    pub fn new(protocol_type: ProtocolType) -> Self {
        Self {
            protocol_type,
            version: None,
            cipher_suites: Vec::new(),
            ikev2_transform_types: None,
            crypto_ref_array: Vec::new(),
            related_crypto_assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_version(mut self, version: String) -> Self {
        self.version = Some(version);
        self
    }

    #[must_use]
    pub fn with_cipher_suites(mut self, suites: Vec<CipherSuite>) -> Self {
        self.cipher_suites = suites;
        self
    }

    #[must_use]
    pub fn with_ikev2_transform_types(mut self, types: Ikev2TransformTypes) -> Self {
        self.ikev2_transform_types = Some(types);
        self
    }

    #[must_use]
    pub fn with_crypto_ref_array(mut self, refs: Vec<String>) -> Self {
        self.crypto_ref_array = refs;
        self
    }
}

// ── Supporting Structs ──────────────────────────────────────────────────

/// A cipher suite within a protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherSuite {
    /// Cipher suite name (e.g., `"TLS_AES_256_GCM_SHA384"`).
    pub name: Option<String>,
    /// Bom-refs of the constituent algorithm components.
    pub algorithms: Vec<String>,
    /// IANA cipher suite identifiers (e.g., `["0x13", "0x02"]`).
    pub identifiers: Vec<String>,
    /// TLS named groups offered with the suite (CycloneDX 1.7 `tlsGroups`),
    /// as declared: IANA "TLS Supported Groups" names or codepoints (e.g.,
    /// `["x25519", "X25519MLKEM768"]`). See [`tls_named_group`].
    #[serde(default)]
    pub tls_groups: Vec<String>,
    /// TLS signature schemes offered with the suite (CycloneDX 1.7
    /// `tlsSignatureSchemes`), as declared: IANA "TLS SignatureScheme" names
    /// or codepoints (e.g., `["ecdsa_secp384r1_sha384", "mldsa87"]`). See
    /// [`tls_signature_scheme`].
    #[serde(default)]
    pub tls_signature_schemes: Vec<String>,
}

/// IKEv2 transform types for IPsec protocols (RFC 9370).
///
/// The per-type string lists hold one identifier per transform: its
/// algorithm bom-ref (the CycloneDX 1.6 string form, or the 1.7 object's
/// `algorithm`), else its IANA transform name, else its key-exchange group
/// label. [`transforms`](Self::transforms) keeps every transform as declared,
/// including the RFC 9370 additional key exchanges (ADDKE1–ADDKE7), which
/// have no identifier list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ikev2TransformTypes {
    /// Encryption algorithm identifiers (Transform Type 1).
    pub encr: Vec<String>,
    /// Pseudorandom function identifiers (Transform Type 2).
    pub prf: Vec<String>,
    /// Integrity algorithm identifiers (Transform Type 3).
    pub integ: Vec<String>,
    /// Key exchange method identifiers (Transform Type 4).
    pub ke: Vec<String>,
    /// Authentication method identifiers (CycloneDX 1.7 `auth`).
    #[serde(default)]
    pub auth: Vec<String>,
    /// Every transform as declared, typed. Empty when the value was built
    /// from identifier lists alone.
    #[serde(default)]
    pub transforms: Vec<Ikev2Transform>,
}

impl Ikev2TransformTypes {
    /// The transforms to evaluate: [`transforms`](Self::transforms) when
    /// present, otherwise one reference-only transform per identifier.
    #[must_use]
    pub fn judged_transforms(&self) -> Vec<Ikev2Transform> {
        if !self.transforms.is_empty() {
            return self.transforms.clone();
        }
        let lists = [
            (Ikev2TransformKind::Encr, &self.encr),
            (Ikev2TransformKind::Prf, &self.prf),
            (Ikev2TransformKind::Integ, &self.integ),
            (Ikev2TransformKind::Ke, &self.ke),
            (Ikev2TransformKind::Auth, &self.auth),
        ];
        lists
            .into_iter()
            .flat_map(|(kind, ids)| {
                ids.iter().map(move |id| Ikev2Transform {
                    kind,
                    name: None,
                    key_length: None,
                    group: None,
                    algorithm_ref: Some(id.clone()),
                })
            })
            .collect()
    }
}

/// Which IKEv2 transform list a transform belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ikev2TransformKind {
    /// Encryption algorithm (Transform Type 1).
    Encr,
    /// Pseudorandom function (Transform Type 2).
    Prf,
    /// Integrity algorithm (Transform Type 3).
    Integ,
    /// Key exchange method (Transform Type 4).
    Ke,
    /// Authentication method.
    Auth,
    /// Additional Key Exchange 1 (Transform Type 6, RFC 9370 §2.2.2). The
    /// seven ADDKE types share the Transform Type 4 IDs. CycloneDX 1.7 has
    /// no field for them; they are read from `addke1`…`addke7`.
    Addke1,
    /// Additional Key Exchange 2 (Transform Type 7).
    Addke2,
    /// Additional Key Exchange 3 (Transform Type 8).
    Addke3,
    /// Additional Key Exchange 4 (Transform Type 9).
    Addke4,
    /// Additional Key Exchange 5 (Transform Type 10).
    Addke5,
    /// Additional Key Exchange 6 (Transform Type 11).
    Addke6,
    /// Additional Key Exchange 7 (Transform Type 12).
    Addke7,
}

impl Ikev2TransformKind {
    /// The round (1–7) of an RFC 9370 additional key exchange, or `None`
    /// for any other transform type.
    #[must_use]
    pub const fn additional_key_exchange(self) -> Option<u8> {
        match self {
            Self::Addke1 => Some(1),
            Self::Addke2 => Some(2),
            Self::Addke3 => Some(3),
            Self::Addke4 => Some(4),
            Self::Addke5 => Some(5),
            Self::Addke6 => Some(6),
            Self::Addke7 => Some(7),
            Self::Encr | Self::Prf | Self::Integ | Self::Ke | Self::Auth => None,
        }
    }
}

/// One IKEv2 transform. CycloneDX 1.6 declares only a bom-ref; 1.7 declares
/// an object with a name, key length or group, and an optional reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ikev2Transform {
    /// Transform list this entry belongs to.
    pub kind: Ikev2TransformKind,
    /// IANA transform name (e.g. `"ENCR_AES_GCM_16"`).
    pub name: Option<String>,
    /// Encryption key length in bits.
    pub key_length: Option<u32>,
    /// Key-exchange group identifier (IANA Transform Type 4).
    pub group: Option<u32>,
    /// Bom-ref of the algorithm component.
    pub algorithm_ref: Option<String>,
}

/// The algorithm family and parameter behind an IKEv2 key-exchange group,
/// per the IANA "Transform Type 4 - Key Exchange Method Transform IDs"
/// registry, in terms [`classify_algorithm`] understands. Unassigned and
/// private-use groups return `None`.
#[must_use]
pub fn ikev2_key_exchange_group(group: u32) -> Option<(&'static str, Option<&'static str>)> {
    Some(match group {
        1 => ("DH", Some("768")),
        2 | 22 => ("DH", Some("1024")),
        5 => ("DH", Some("1536")),
        14 | 23 | 24 => ("DH", Some("2048")),
        15 => ("DH", Some("3072")),
        16 => ("DH", Some("4096")),
        17 => ("DH", Some("6144")),
        18 => ("DH", Some("8192")),
        19 => ("ECDH", Some("secp256r1")),
        20 => ("ECDH", Some("secp384r1")),
        21 => ("ECDH", Some("secp521r1")),
        25 => ("ECDH", Some("secp192r1")),
        26 => ("ECDH", Some("secp224r1")),
        27 => ("ECDH", Some("brainpoolP224r1")),
        28 => ("ECDH", Some("brainpoolP256r1")),
        29 => ("ECDH", Some("brainpoolP384r1")),
        30 => ("ECDH", Some("brainpoolP512r1")),
        31 => ("X25519", None),
        32 => ("X448", None),
        33 => ("GOST-R-34.10", Some("256")),
        34 => ("GOST-R-34.10", Some("512")),
        35 => ("ML-KEM", Some("512")),
        36 => ("ML-KEM", Some("768")),
        37 => ("ML-KEM", Some("1024")),
        _ => return None,
    })
}

// ── TLS named groups and signature schemes ──────────────────────────────
//
// A TLS 1.3 cipher suite names only its AEAD and HKDF hash; the key exchange
// is a named group and the authentication a signature scheme, negotiated on
// their own. CycloneDX 1.7 lists both with each suite (`tlsGroups`,
// `tlsSignatureSchemes`), by IANA name or codepoint. The tables below
// transcribe every assigned entry of the IANA "TLS Supported Groups" and
// "TLS SignatureScheme" registries
// (<https://www.iana.org/assignments/tls-parameters/>, last updated
// 2026-10-21, checked 2026-10-26) with the algorithm each stands for.

/// What an IANA TLS registry entry stands for.
#[derive(Debug, Clone, Copy)]
enum TlsAlgorithm {
    /// One algorithm: its canonical family and parameter.
    Single(&'static str, Option<&'static str>),
    /// A PQ/T hybrid group, classified by its registered name like any other
    /// hybrid (see `registered_hybrid`).
    Hybrid,
    /// A pre-standard draft the registry marks obsolete.
    Obsolete,
}

/// One algorithm of a canonical family, with no parameter.
const fn tls_one(family: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single(family, None)
}

/// ECDH(E) over a named curve, by its canonical name.
const fn tls_ecdh(curve: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("ECDH", Some(curve))
}

/// Finite-field Diffie-Hellman over an RFC 7919 group of `bits`.
const fn tls_ffdhe(bits: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("DH", Some(bits))
}

/// GOST R 34.10-2012 over one of its 256- or 512-bit curves.
const fn tls_gost(bits: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("GOST-R-34.10", Some(bits))
}

/// ML-KEM (FIPS 203) of a parameter set.
const fn tls_mlkem(set: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("ML-KEM", Some(set))
}

/// ECDSA over a named curve, by its canonical name.
const fn tls_ecdsa(curve: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("ECDSA", Some(curve))
}

/// RSASSA-PKCS1-v1_5 or RSASSA-PSS: a TLS scheme fixes the padding and
/// hash, never the modulus size.
const TLS_RSA: TlsAlgorithm = tls_one("RSA");

/// ML-DSA (FIPS 204) of a parameter set.
const fn tls_mldsa(set: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("ML-DSA", Some(set))
}

/// SLH-DSA (FIPS 205) of a parameter set.
const fn tls_slhdsa(set: &'static str) -> TlsAlgorithm {
    TlsAlgorithm::Single("SLH-DSA", Some(set))
}

/// Every assigned entry of the IANA "TLS Supported Groups" registry
/// (tls-parameters-8), by codepoint and name, with the key exchange it
/// stands for. References are the registry's: RFC 8422 (the SEC 2 curves
/// and the explicit-curve markers; RFC 9847 marks the smaller curves
/// discouraged), RFC 7027 and RFC 8734 (brainpool), RFC 9846 §4.3.7
/// (x25519, x448), RFC 9189 (the GOST curves), RFC 8998 (curveSM2), RFC
/// 7919 (FFDHE), draft-ietf-tls-mlkem-10 (pure ML-KEM; approved, in the RFC
/// Editor queue), RFC 10024 (the hybrids 4587-4589),
/// draft-rosomakho-tls-ecdhe-mlkem512-00 (4585, 4586) and
/// draft-yang-tls-hybrid-sm2-mlkem-03 (4590). The two Kyber draft groups
/// (draft-tls-westerbaan-xyber768d00-02,
/// draft-kwiatkowski-tls-ecdhe-kyber-01) combine round-3 Kyber, not ML-KEM;
/// RFC 10024 obsoletes them. GREASE values (RFC 8701) and the private-use
/// ranges 508-511 and 65024-65279 name no group.
const TLS_SUPPORTED_GROUPS: &[(u16, &str, TlsAlgorithm)] = &[
    (1, "sect163k1", tls_ecdh("sect163k1")),
    (2, "sect163r1", tls_ecdh("sect163r1")),
    (3, "sect163r2", tls_ecdh("sect163r2")),
    (4, "sect193r1", tls_ecdh("sect193r1")),
    (5, "sect193r2", tls_ecdh("sect193r2")),
    (6, "sect233k1", tls_ecdh("sect233k1")),
    (7, "sect233r1", tls_ecdh("sect233r1")),
    (8, "sect239k1", tls_ecdh("sect239k1")),
    (9, "sect283k1", tls_ecdh("sect283k1")),
    (10, "sect283r1", tls_ecdh("sect283r1")),
    (11, "sect409k1", tls_ecdh("sect409k1")),
    (12, "sect409r1", tls_ecdh("sect409r1")),
    (13, "sect571k1", tls_ecdh("sect571k1")),
    (14, "sect571r1", tls_ecdh("sect571r1")),
    (15, "secp160k1", tls_ecdh("secp160k1")),
    (16, "secp160r1", tls_ecdh("secp160r1")),
    (17, "secp160r2", tls_ecdh("secp160r2")),
    (18, "secp192k1", tls_ecdh("secp192k1")),
    (19, "secp192r1", tls_ecdh("P-192")),
    (20, "secp224k1", tls_ecdh("secp224k1")),
    (21, "secp224r1", tls_ecdh("P-224")),
    (22, "secp256k1", tls_ecdh("secp256k1")),
    (23, "secp256r1", tls_ecdh("P-256")),
    (24, "secp384r1", tls_ecdh("P-384")),
    (25, "secp521r1", tls_ecdh("P-521")),
    (26, "brainpoolP256r1", tls_ecdh("brainpoolP256r1")),
    (27, "brainpoolP384r1", tls_ecdh("brainpoolP384r1")),
    (28, "brainpoolP512r1", tls_ecdh("brainpoolP512r1")),
    (29, "x25519", tls_one("X25519")),
    (30, "x448", tls_one("X448")),
    (31, "brainpoolP256r1tls13", tls_ecdh("brainpoolP256r1")),
    (32, "brainpoolP384r1tls13", tls_ecdh("brainpoolP384r1")),
    (33, "brainpoolP512r1tls13", tls_ecdh("brainpoolP512r1")),
    (34, "GC256A", tls_gost("256")),
    (35, "GC256B", tls_gost("256")),
    (36, "GC256C", tls_gost("256")),
    (37, "GC256D", tls_gost("256")),
    (38, "GC512A", tls_gost("512")),
    (39, "GC512B", tls_gost("512")),
    (40, "GC512C", tls_gost("512")),
    (41, "curveSM2", tls_one("SM2")),
    (256, "ffdhe2048", tls_ffdhe("2048")),
    (257, "ffdhe3072", tls_ffdhe("3072")),
    (258, "ffdhe4096", tls_ffdhe("4096")),
    (259, "ffdhe6144", tls_ffdhe("6144")),
    (260, "ffdhe8192", tls_ffdhe("8192")),
    (512, "MLKEM512", tls_mlkem("512")),
    (513, "MLKEM768", tls_mlkem("768")),
    (514, "MLKEM1024", tls_mlkem("1024")),
    (4585, "SecP256r1MLKEM512", TlsAlgorithm::Hybrid),
    (4586, "MLKEM512X25519", TlsAlgorithm::Hybrid),
    (4587, "SecP256r1MLKEM768", TlsAlgorithm::Hybrid),
    (4588, "X25519MLKEM768", TlsAlgorithm::Hybrid),
    (4589, "SecP384r1MLKEM1024", TlsAlgorithm::Hybrid),
    (4590, "curveSM2MLKEM768", TlsAlgorithm::Hybrid),
    (25497, "X25519Kyber768Draft00", TlsAlgorithm::Obsolete),
    (25498, "SecP256r1Kyber768Draft00", TlsAlgorithm::Obsolete),
    (65281, "arbitrary_explicit_prime_curves", tls_one("ECDH")),
    (65282, "arbitrary_explicit_char2_curves", tls_one("ECDH")),
];

/// Every assigned entry of the IANA "TLS SignatureScheme" registry, by
/// codepoint and name, with the signature algorithm it stands for. The
/// hash a scheme names is part of the scheme, not an algorithm judged on
/// its own ("rsa_pss_rsae_sha256" is RSA, "slhdsa_sha2_128s" SLH-DSA),
/// except that the two SHA-1 schemes are judged by SHA-1, which breaks
/// them, as the JCA names SHA1withRSA and SHA1withECDSA are (RFC 9155;
/// SP 800-131A Rev. 2 disallows SHA-1 signatures). References are the
/// registry's: RFC 9846 §4.3.3 (TLS 1.3), RFC 9963 (the "_legacy"
/// RSASSA-PKCS1-v1_5 schemes), draft-wang-tls-raw-public-key-with-ibc-02
/// (ECCSI per RFC 6507, ISO/IEC 14888-3 IBS-1 and IBS-2 — elliptic-curve
/// and pairing-based — and the SM9 "Chinese IBS"), RFC 8998 (SM2), RFC 9367
/// (GOST), RFC 8734 (brainpool), draft-ietf-tls-mldsa-06 (ML-DSA; approved,
/// in the RFC Editor queue) and draft-reddy-tls-slhdsa-01 (SLH-DSA). No
/// composite ML-DSA scheme is registered yet. The TLS 1.2 (hash,
/// signature) pairs reserved for backward compatibility and the private-use
/// range 0xFE00-0xFFFF name no scheme.
const TLS_SIGNATURE_SCHEMES: &[(u16, &str, TlsAlgorithm)] = &[
    (0x0201, "rsa_pkcs1_sha1", tls_one("SHA-1")),
    (0x0203, "ecdsa_sha1", tls_one("SHA-1")),
    (0x0401, "rsa_pkcs1_sha256", TLS_RSA),
    (0x0403, "ecdsa_secp256r1_sha256", tls_ecdsa("P-256")),
    (0x0420, "rsa_pkcs1_sha256_legacy", TLS_RSA),
    (0x0501, "rsa_pkcs1_sha384", TLS_RSA),
    (0x0503, "ecdsa_secp384r1_sha384", tls_ecdsa("P-384")),
    (0x0520, "rsa_pkcs1_sha384_legacy", TLS_RSA),
    (0x0601, "rsa_pkcs1_sha512", TLS_RSA),
    (0x0603, "ecdsa_secp521r1_sha512", tls_ecdsa("P-521")),
    (0x0620, "rsa_pkcs1_sha512_legacy", TLS_RSA),
    (0x0704, "eccsi_sha256", tls_one("EC")),
    (0x0705, "iso_ibs1", tls_one("EC")),
    (0x0706, "iso_ibs2", tls_one("EC")),
    (0x0707, "iso_chinese_ibs", tls_one("SM9")),
    (0x0708, "sm2sig_sm3", tls_one("SM2")),
    (0x0709, "gostr34102012_256a", tls_gost("256")),
    (0x070A, "gostr34102012_256b", tls_gost("256")),
    (0x070B, "gostr34102012_256c", tls_gost("256")),
    (0x070C, "gostr34102012_256d", tls_gost("256")),
    (0x070D, "gostr34102012_512a", tls_gost("512")),
    (0x070E, "gostr34102012_512b", tls_gost("512")),
    (0x070F, "gostr34102012_512c", tls_gost("512")),
    (0x0804, "rsa_pss_rsae_sha256", TLS_RSA),
    (0x0805, "rsa_pss_rsae_sha384", TLS_RSA),
    (0x0806, "rsa_pss_rsae_sha512", TLS_RSA),
    (0x0807, "ed25519", tls_one("ED25519")),
    (0x0808, "ed448", tls_one("ED448")),
    (0x0809, "rsa_pss_pss_sha256", TLS_RSA),
    (0x080A, "rsa_pss_pss_sha384", TLS_RSA),
    (0x080B, "rsa_pss_pss_sha512", TLS_RSA),
    (
        0x081A,
        "ecdsa_brainpoolP256r1tls13_sha256",
        tls_ecdsa("brainpoolP256r1"),
    ),
    (
        0x081B,
        "ecdsa_brainpoolP384r1tls13_sha384",
        tls_ecdsa("brainpoolP384r1"),
    ),
    (
        0x081C,
        "ecdsa_brainpoolP512r1tls13_sha512",
        tls_ecdsa("brainpoolP512r1"),
    ),
    (0x0904, "mldsa44", tls_mldsa("44")),
    (0x0905, "mldsa65", tls_mldsa("65")),
    (0x0906, "mldsa87", tls_mldsa("87")),
    (0x0911, "slhdsa_sha2_128s", tls_slhdsa("SHA2-128s")),
    (0x0912, "slhdsa_sha2_128f", tls_slhdsa("SHA2-128f")),
    (0x0913, "slhdsa_sha2_192s", tls_slhdsa("SHA2-192s")),
    (0x0914, "slhdsa_sha2_192f", tls_slhdsa("SHA2-192f")),
    (0x0915, "slhdsa_sha2_256s", tls_slhdsa("SHA2-256s")),
    (0x0916, "slhdsa_sha2_256f", tls_slhdsa("SHA2-256f")),
    (0x0917, "slhdsa_shake_128s", tls_slhdsa("SHAKE-128s")),
    (0x0918, "slhdsa_shake_128f", tls_slhdsa("SHAKE-128f")),
    (0x0919, "slhdsa_shake_192s", tls_slhdsa("SHAKE-192s")),
    (0x091A, "slhdsa_shake_192f", tls_slhdsa("SHAKE-192f")),
    (0x091B, "slhdsa_shake_256s", tls_slhdsa("SHAKE-256s")),
    (0x091C, "slhdsa_shake_256f", tls_slhdsa("SHAKE-256f")),
];

/// Spellings outside the IANA "TLS Supported Groups" registry that each
/// name exactly one of its entries, as (alias, registered name): the NIST
/// names of the prime curves (FIPS 186-5 "P-256", also unhyphenated) and
/// their SSH (RFC 5656 "nistp256"), ANSI X9.62 ("prime256v1") and Go
/// `crypto/tls` ("CurveP256") names; the FIPS 203 names of the ML-KEM
/// parameter sets ("ML-KEM-768"); and the hybrid group names with a
/// separator between their parts, the ML-KEM part written either way
/// ("X25519-MLKEM768", "X25519-ML-KEM-768"). An alias matches ignoring
/// ASCII case, with `_` and ` ` read as `-` ("X25519_MLKEM768"). Nothing
/// outside this table and the registry is guessed at — there is no fallback
/// to the generic name classifier — and no Kyber spelling is an alias:
/// round-3 Kyber ("X25519Kyber768", "kyber768") is not ML-KEM, so it stays
/// unverifiable.
const TLS_GROUP_ALIASES: &[(&str, &str)] = &[
    ("P-192", "secp192r1"),
    ("P-224", "secp224r1"),
    ("P-256", "secp256r1"),
    ("P-384", "secp384r1"),
    ("P-521", "secp521r1"),
    ("P192", "secp192r1"),
    ("P224", "secp224r1"),
    ("P256", "secp256r1"),
    ("P384", "secp384r1"),
    ("P521", "secp521r1"),
    ("nistp192", "secp192r1"),
    ("nistp224", "secp224r1"),
    ("nistp256", "secp256r1"),
    ("nistp384", "secp384r1"),
    ("nistp521", "secp521r1"),
    ("prime192v1", "secp192r1"),
    ("prime256v1", "secp256r1"),
    ("CurveP256", "secp256r1"),
    ("CurveP384", "secp384r1"),
    ("CurveP521", "secp521r1"),
    ("ML-KEM-512", "MLKEM512"),
    ("ML-KEM-768", "MLKEM768"),
    ("ML-KEM-1024", "MLKEM1024"),
    ("SecP256r1-MLKEM512", "SecP256r1MLKEM512"),
    ("SecP256r1-ML-KEM-512", "SecP256r1MLKEM512"),
    ("MLKEM512-X25519", "MLKEM512X25519"),
    ("ML-KEM-512-X25519", "MLKEM512X25519"),
    ("SecP256r1-MLKEM768", "SecP256r1MLKEM768"),
    ("SecP256r1-ML-KEM-768", "SecP256r1MLKEM768"),
    ("X25519-MLKEM768", "X25519MLKEM768"),
    ("X25519-ML-KEM-768", "X25519MLKEM768"),
    ("SecP384r1-MLKEM1024", "SecP384r1MLKEM1024"),
    ("SecP384r1-ML-KEM-1024", "SecP384r1MLKEM1024"),
    ("curveSM2-MLKEM768", "curveSM2MLKEM768"),
    ("curveSM2-ML-KEM-768", "curveSM2MLKEM768"),
];

/// Spellings outside the IANA "TLS SignatureScheme" registry that each name
/// exactly one of its entries, as (alias, registered name): the FIPS 204
/// names of the ML-DSA parameter sets ("ML-DSA-87") and the FIPS 205 names
/// of the SLH-DSA ones ("SLH-DSA-SHA2-128s"). Matched like
/// `TLS_GROUP_ALIASES`.
const TLS_SIGNATURE_SCHEME_ALIASES: &[(&str, &str)] = &[
    ("ML-DSA-44", "mldsa44"),
    ("ML-DSA-65", "mldsa65"),
    ("ML-DSA-87", "mldsa87"),
    ("SLH-DSA-SHA2-128s", "slhdsa_sha2_128s"),
    ("SLH-DSA-SHA2-128f", "slhdsa_sha2_128f"),
    ("SLH-DSA-SHA2-192s", "slhdsa_sha2_192s"),
    ("SLH-DSA-SHA2-192f", "slhdsa_sha2_192f"),
    ("SLH-DSA-SHA2-256s", "slhdsa_sha2_256s"),
    ("SLH-DSA-SHA2-256f", "slhdsa_sha2_256f"),
    ("SLH-DSA-SHAKE-128s", "slhdsa_shake_128s"),
    ("SLH-DSA-SHAKE-128f", "slhdsa_shake_128f"),
    ("SLH-DSA-SHAKE-192s", "slhdsa_shake_192s"),
    ("SLH-DSA-SHAKE-192f", "slhdsa_shake_192f"),
    ("SLH-DSA-SHAKE-256s", "slhdsa_shake_256s"),
    ("SLH-DSA-SHAKE-256f", "slhdsa_shake_256f"),
];

/// An entry of an IANA TLS registry — "TLS Supported Groups" or "TLS
/// SignatureScheme" — as found by [`tls_named_group`] or
/// [`tls_signature_scheme`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsRegistryEntry {
    /// The codepoint (the registry's Value column).
    pub codepoint: u16,
    /// The registered name (the Description column), without the
    /// "(OBSOLETE)" marker.
    pub name: &'static str,
    /// Whether the registry marks the entry obsolete.
    pub obsolete: bool,
    /// The algorithm the entry stands for, as [`classify_algorithm`] would
    /// classify it: a group's key exchange (ECDH over its curve,
    /// finite-field DH, ML-KEM, or a PQ/T hybrid of two of them) or a
    /// signature scheme's signature algorithm. `None` for the obsolete
    /// pre-standard Kyber groups, which are not ML-KEM.
    pub classification: Option<AlgorithmClassification>,
}

/// Look up a TLS named group — a CycloneDX 1.7 `tlsGroups` entry — in the
/// IANA "TLS Supported Groups" registry, by its registered name ignoring
/// ASCII case, by its codepoint in decimal or in hexadecimal with a `0x`
/// prefix, or by one of the unambiguous spellings of an explicit alias
/// table (the curve names "P-256", "nistp256", "prime256v1"; the FIPS 203
/// "ML-KEM-768"; separated hybrid names such as "X25519_MLKEM768"):
/// "x25519", "29" and "0x001D" are the same group, and so are
/// "secp256r1" and "P-256". Returns `None` for any other name and for an
/// unassigned, reserved (including GREASE, see [`is_tls_grease`]) or
/// private-use codepoint.
#[must_use]
pub fn tls_named_group(id: &str) -> Option<TlsRegistryEntry> {
    tls_registry_entry(TLS_SUPPORTED_GROUPS, TLS_GROUP_ALIASES, id)
}

/// Look up a TLS signature scheme — a CycloneDX 1.7 `tlsSignatureSchemes`
/// entry — in the IANA "TLS SignatureScheme" registry, by its registered
/// name ignoring ASCII case, by its codepoint in decimal or in hexadecimal
/// with a `0x` prefix, or by the FIPS 204 or FIPS 205 name of an ML-DSA or
/// SLH-DSA parameter set: "ecdsa_secp256r1_sha256", "1027" and "0x0403"
/// are the same scheme, and so are "mldsa87" and "ML-DSA-87". Returns
/// `None` for any other name and for an unassigned, reserved (including
/// GREASE, see [`is_tls_grease`]) or private-use codepoint.
#[must_use]
pub fn tls_signature_scheme(id: &str) -> Option<TlsRegistryEntry> {
    tls_registry_entry(TLS_SIGNATURE_SCHEMES, TLS_SIGNATURE_SCHEME_ALIASES, id)
}

/// Whether a TLS named group or signature scheme entry is a GREASE value:
/// one of the codepoints 0x0A0A, 0x1A1A, …, 0xFAFA that RFC 8701 §2
/// reserves in both the named-group and the signature-algorithm spaces,
/// written in decimal or in hexadecimal with a `0x` prefix. Clients
/// advertise them so that peers keep tolerating unknown values, and no
/// peer ever negotiates one (RFC 8701 §3.2), so a GREASE value offers
/// nothing to judge. It is no registry entry: [`tls_named_group`] and
/// [`tls_signature_scheme`] return `None` for it.
#[must_use]
pub fn is_tls_grease(id: &str) -> bool {
    tls_codepoint(id.trim()).is_some_and(|cp| cp >> 8 == cp & 0xFF && cp & 0x0F == 0x0A)
}

/// The entry of `registry` that `id` names by codepoint, by registered
/// name, or by one of `aliases`.
fn tls_registry_entry(
    registry: &[(u16, &'static str, TlsAlgorithm)],
    aliases: &[(&str, &str)],
    id: &str,
) -> Option<TlsRegistryEntry> {
    let id = id.trim();
    let &(codepoint, name, algorithm) = match tls_codepoint(id) {
        Some(value) => registry.iter().find(|(c, ..)| *c == value),
        None => registry
            .iter()
            .find(|(_, n, algorithm)| {
                let bare = match algorithm {
                    TlsAlgorithm::Obsolete => without_obsolete_marker(id),
                    TlsAlgorithm::Single(..) | TlsAlgorithm::Hybrid => None,
                };
                n.eq_ignore_ascii_case(id) || bare.is_some_and(|bare| n.eq_ignore_ascii_case(bare))
            })
            .or_else(|| {
                let target = tls_alias_target(aliases, id)?;
                registry.iter().find(|(_, n, _)| *n == target)
            }),
    }?;
    let classification = match algorithm {
        TlsAlgorithm::Single(family, parameter) => Some(AlgorithmClassification::primitive(
            family,
            parameter.map(str::to_string),
        )),
        TlsAlgorithm::Hybrid => registered_hybrid(&name.to_ascii_uppercase()),
        TlsAlgorithm::Obsolete => None,
    };
    Some(TlsRegistryEntry {
        codepoint,
        name,
        obsolete: matches!(algorithm, TlsAlgorithm::Obsolete),
        classification,
    })
}

/// The registered name the alias `id` stands for in `aliases`, matched
/// ignoring ASCII case, with `_` and ` ` read as `-`.
fn tls_alias_target<'a>(aliases: &[(&str, &'a str)], id: &str) -> Option<&'a str> {
    let hyphenated: String = id
        .chars()
        .map(|c| if c == '_' || c == ' ' { '-' } else { c })
        .collect();
    aliases
        .iter()
        .find(|(alias, _)| alias.eq_ignore_ascii_case(&hyphenated))
        .map(|&(_, target)| target)
}

/// A name written as the registry writes an obsolete entry,
/// "X25519Kyber768Draft00 (OBSOLETE)", without that marker.
fn without_obsolete_marker(id: &str) -> Option<&str> {
    const MARKER: &str = "(OBSOLETE";
    let rest = id.strip_suffix(')')?.trim_end();
    let split = rest.len().checked_sub(MARKER.len())?;
    let (bare, marker) = (rest.get(..split)?, rest.get(split..)?);
    marker.eq_ignore_ascii_case(MARKER).then(|| bare.trim_end())
}

/// A TLS registry codepoint written in decimal ("29") or in hexadecimal
/// with a `0x` prefix ("0x001D"), or `None` when `id` is neither.
fn tls_codepoint(id: &str) -> Option<u16> {
    let (digits, radix) = match id.strip_prefix("0x").or_else(|| id.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (id, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    u16::from_str_radix(digits, radix).ok()
}

/// A typed reference to a related cryptographic asset (CycloneDX 1.7
/// `relatedCryptographicAsset`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedCryptoAsset {
    /// Declared kind of the related asset (e.g. "algorithm", "publicKey",
    /// "privateKey"), as written in the document.
    pub asset_type: Option<String>,
    /// Bom-ref of the related asset.
    pub bom_ref: String,
}

impl RelatedCryptoAsset {
    /// Whether the declared kind is `kind`, ignoring ASCII case.
    #[must_use]
    pub fn is_type(&self, kind: &str) -> bool {
        self.asset_type
            .as_deref()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(kind))
    }
}

/// How a cryptographic material is secured/protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuredBy {
    /// Protection mechanism (e.g., "Software", "HSM").
    pub mechanism: String,
    /// Bom-ref of the protection algorithm, if applicable.
    pub algorithm_ref: Option<String>,
}

// ── Enums ───────────────────────────────────────────────────────────────

/// Cryptographic primitive type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoPrimitive {
    /// Authenticated encryption (e.g., AES-GCM).
    Ae,
    /// Block cipher (e.g., AES-CBC).
    BlockCipher,
    /// Stream cipher (e.g., ChaCha20).
    StreamCipher,
    /// Hash function (e.g., SHA-256).
    Hash,
    /// Message authentication code (e.g., HMAC).
    Mac,
    /// Digital signature (e.g., ECDSA, ML-DSA).
    Signature,
    /// Public-key encryption (e.g., RSA).
    Pke,
    /// Key encapsulation mechanism (e.g., ML-KEM).
    Kem,
    /// Key derivation function (e.g., HKDF).
    Kdf,
    /// Key agreement (e.g., ECDH, X25519).
    KeyAgree,
    /// Extendable output function (e.g., SHAKE).
    Xof,
    /// Deterministic random bit generator.
    Drbg,
    /// Hybrid combiner (classical + PQC).
    Combiner,
    Other(String),
    Unknown,
}

impl std::fmt::Display for CryptoPrimitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ae => write!(f, "ae"),
            Self::BlockCipher => write!(f, "block-cipher"),
            Self::StreamCipher => write!(f, "stream-cipher"),
            Self::Hash => write!(f, "hash"),
            Self::Mac => write!(f, "mac"),
            Self::Signature => write!(f, "signature"),
            Self::Pke => write!(f, "pke"),
            Self::Kem => write!(f, "kem"),
            Self::Kdf => write!(f, "kdf"),
            Self::KeyAgree => write!(f, "key-agree"),
            Self::Xof => write!(f, "xof"),
            Self::Drbg => write!(f, "drbg"),
            Self::Combiner => write!(f, "combiner"),
            Self::Other(s) => write!(f, "{s}"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

/// Block cipher mode of operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoMode {
    Ecb,
    Cbc,
    Ofb,
    Cfb,
    Ctr,
    Gcm,
    Ccm,
    Xts,
    Other(String),
}

impl std::fmt::Display for CryptoMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ecb => write!(f, "ecb"),
            Self::Cbc => write!(f, "cbc"),
            Self::Ofb => write!(f, "ofb"),
            Self::Cfb => write!(f, "cfb"),
            Self::Ctr => write!(f, "ctr"),
            Self::Gcm => write!(f, "gcm"),
            Self::Ccm => write!(f, "ccm"),
            Self::Xts => write!(f, "xts"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Padding scheme.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoPadding {
    Pkcs5,
    Oaep,
    Pss,
    Other(String),
}

impl std::fmt::Display for CryptoPadding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pkcs5 => write!(f, "pkcs5"),
            Self::Oaep => write!(f, "oaep"),
            Self::Pss => write!(f, "pss"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Cryptographic function capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoFunction {
    Keygen,
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Digest,
    Tag,
    KeyDerive,
    Encapsulate,
    Decapsulate,
    Wrap,
    Unwrap,
    Other(String),
}

impl std::fmt::Display for CryptoFunction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keygen => write!(f, "keygen"),
            Self::Encrypt => write!(f, "encrypt"),
            Self::Decrypt => write!(f, "decrypt"),
            Self::Sign => write!(f, "sign"),
            Self::Verify => write!(f, "verify"),
            Self::Digest => write!(f, "digest"),
            Self::Tag => write!(f, "tag"),
            Self::KeyDerive => write!(f, "keyderive"),
            Self::Encapsulate => write!(f, "encapsulate"),
            Self::Decapsulate => write!(f, "decapsulate"),
            Self::Wrap => write!(f, "wrap"),
            Self::Unwrap => write!(f, "unwrap"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Execution environment for the cryptographic implementation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ExecutionEnvironment {
    SoftwarePlainRam,
    SoftwareEncryptedRam,
    SoftwareTee,
    Hardware,
    Other(String),
}

impl std::fmt::Display for ExecutionEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SoftwarePlainRam => write!(f, "software-plain-ram"),
            Self::SoftwareEncryptedRam => write!(f, "software-encrypted-ram"),
            Self::SoftwareTee => write!(f, "software-tee"),
            Self::Hardware => write!(f, "hardware"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Hardware/software platform of the implementation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ImplementationPlatform {
    X86_32,
    X86_64,
    Armv7A,
    Armv7M,
    Armv8A,
    S390x,
    Generic,
    Other(String),
}

impl std::fmt::Display for ImplementationPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X86_32 => write!(f, "x86_32"),
            Self::X86_64 => write!(f, "x86_64"),
            Self::Armv7A => write!(f, "armv7-a"),
            Self::Armv7M => write!(f, "armv7-m"),
            Self::Armv8A => write!(f, "armv8-a"),
            Self::S390x => write!(f, "s390x"),
            Self::Generic => write!(f, "generic"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Certification or validation level achieved.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CertificationLevel {
    None,
    Fips140_1L1,
    Fips140_1L2,
    Fips140_1L3,
    Fips140_1L4,
    Fips140_2L1,
    Fips140_2L2,
    Fips140_2L3,
    Fips140_2L4,
    Fips140_3L1,
    Fips140_3L2,
    Fips140_3L3,
    Fips140_3L4,
    CcEal1,
    CcEal2,
    CcEal3,
    CcEal4,
    CcEal5,
    CcEal6,
    CcEal7,
    Other(String),
}

impl std::fmt::Display for CertificationLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Fips140_1L1 => write!(f, "fips140-1-l1"),
            Self::Fips140_1L2 => write!(f, "fips140-1-l2"),
            Self::Fips140_1L3 => write!(f, "fips140-1-l3"),
            Self::Fips140_1L4 => write!(f, "fips140-1-l4"),
            Self::Fips140_2L1 => write!(f, "fips140-2-l1"),
            Self::Fips140_2L2 => write!(f, "fips140-2-l2"),
            Self::Fips140_2L3 => write!(f, "fips140-2-l3"),
            Self::Fips140_2L4 => write!(f, "fips140-2-l4"),
            Self::Fips140_3L1 => write!(f, "fips140-3-l1"),
            Self::Fips140_3L2 => write!(f, "fips140-3-l2"),
            Self::Fips140_3L3 => write!(f, "fips140-3-l3"),
            Self::Fips140_3L4 => write!(f, "fips140-3-l4"),
            Self::CcEal1 => write!(f, "cc-eal1"),
            Self::CcEal2 => write!(f, "cc-eal2"),
            Self::CcEal3 => write!(f, "cc-eal3"),
            Self::CcEal4 => write!(f, "cc-eal4"),
            Self::CcEal5 => write!(f, "cc-eal5"),
            Self::CcEal6 => write!(f, "cc-eal6"),
            Self::CcEal7 => write!(f, "cc-eal7"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Type of cryptographic key material.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoMaterialType {
    PublicKey,
    PrivateKey,
    SymmetricKey,
    SecretKey,
    KeyPair,
    Ciphertext,
    Signature,
    Digest,
    Iv,
    Nonce,
    Seed,
    Salt,
    SharedSecret,
    Tag,
    Password,
    Credential,
    Token,
    Other(String),
    Unknown,
}

impl std::fmt::Display for CryptoMaterialType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey => write!(f, "public-key"),
            Self::PrivateKey => write!(f, "private-key"),
            Self::SymmetricKey => write!(f, "symmetric-key"),
            Self::SecretKey => write!(f, "secret-key"),
            Self::KeyPair => write!(f, "key-pair"),
            Self::Ciphertext => write!(f, "ciphertext"),
            Self::Signature => write!(f, "signature"),
            Self::Digest => write!(f, "digest"),
            Self::Iv => write!(f, "initialization-vector"),
            Self::Nonce => write!(f, "nonce"),
            Self::Seed => write!(f, "seed"),
            Self::Salt => write!(f, "salt"),
            Self::SharedSecret => write!(f, "shared-secret"),
            Self::Tag => write!(f, "tag"),
            Self::Password => write!(f, "password"),
            Self::Credential => write!(f, "credential"),
            Self::Token => write!(f, "token"),
            Self::Other(s) => write!(f, "{s}"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

/// Lifecycle state of cryptographic material.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CryptoMaterialState {
    PreActivation,
    Active,
    Suspended,
    Deactivated,
    Compromised,
    Destroyed,
}

impl std::fmt::Display for CryptoMaterialState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreActivation => write!(f, "pre-activation"),
            Self::Active => write!(f, "active"),
            Self::Suspended => write!(f, "suspended"),
            Self::Deactivated => write!(f, "deactivated"),
            Self::Compromised => write!(f, "compromised"),
            Self::Destroyed => write!(f, "destroyed"),
        }
    }
}

/// Cryptographic protocol type. The CycloneDX 1.7 `protocolType` values
/// (`tls` … `5g-aka`) plus earlier, non-spec spellings still accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtocolType {
    Tls,
    Dtls,
    Ipsec,
    Ssh,
    Srtp,
    Wireguard,
    Ikev1,
    Ikev2,
    Zrtp,
    Mikey,
    /// Internet Key Exchange (CycloneDX `ike`; the version carries v1/v2).
    Ike,
    /// Secure Socket Tunneling Protocol.
    Sstp,
    /// Wi-Fi Protected Access.
    Wpa,
    /// QUIC.
    Quic,
    /// EAP-AKA (RFC 4187).
    EapAka,
    /// EAP-AKA' (RFC 9048).
    EapAkaPrime,
    /// Privacy-preserving roaming identity (3GPP PRINS).
    Prins,
    /// 5G Authentication and Key Agreement.
    FiveGAka,
    Other(String),
    Unknown,
}

impl ProtocolType {
    /// Whether this is IKE or IPsec, the protocols that carry IKEv2
    /// transform types.
    #[must_use]
    pub const fn is_ike_family(&self) -> bool {
        matches!(self, Self::Ike | Self::Ikev1 | Self::Ikev2 | Self::Ipsec)
    }
}

impl std::fmt::Display for ProtocolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls => write!(f, "tls"),
            Self::Dtls => write!(f, "dtls"),
            Self::Ipsec => write!(f, "ipsec"),
            Self::Ssh => write!(f, "ssh"),
            Self::Srtp => write!(f, "srtp"),
            Self::Wireguard => write!(f, "wireguard"),
            Self::Ikev1 => write!(f, "ikev1"),
            Self::Ikev2 => write!(f, "ikev2"),
            Self::Zrtp => write!(f, "zrtp"),
            Self::Mikey => write!(f, "mikey"),
            Self::Ike => write!(f, "ike"),
            Self::Sstp => write!(f, "sstp"),
            Self::Wpa => write!(f, "wpa"),
            Self::Quic => write!(f, "quic"),
            Self::EapAka => write!(f, "eap-aka"),
            Self::EapAkaPrime => write!(f, "eap-aka-prime"),
            Self::Prins => write!(f, "prins"),
            Self::FiveGAka => write!(f, "5g-aka"),
            Self::Other(s) => write!(f, "{s}"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

// ── Algorithm Classification ────────────────────────────────────────────
//
// Canonical, input-robust algorithm classification shared by the compliance
// checkers (`src/quality/compliance/crypto.rs`). Real-world CBOMs vary wildly
// in how they identify algorithms: CycloneDX 1.7 has `algorithmFamily`, 1.6
// does not (only name/OID/primitive/parameter), spellings drift ("SHA1" vs
// "SHA-1", "TDES" vs "3DES"), and pre-standardization PQC names (Kyber,
// Dilithium, SPHINCS+) are still common. [`classify_algorithm`] normalizes
// all of these into one structured classification so no checker needs its own
// family table. (`CryptographyMetrics` in
// `src/quality/metrics/crypto.rs` still uses the narrower
// `is_weak`/`is_classical_quantum_vulnerable` helpers below; prefer
// [`classify_algorithm`] for new code.)

/// Post-quantum algorithm kind: the NIST standards (FIPS 203 to 205, SP
/// 800-208), the algorithms NIST has selected and not yet standardized, and
/// the KEMs in use that are no NIST standard
/// ([`PqcKind::nist_standard`] tells them apart).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PqcKind {
    /// FIPS 203 module-lattice KEM (formerly CRYSTALS-Kyber).
    MlKem,
    /// FIPS 204 module-lattice signature (formerly CRYSTALS-Dilithium).
    MlDsa,
    /// FIPS 205 stateless hash-based signature (formerly SPHINCS+).
    SlhDsa,
    /// FN-DSA (Falcon) — selected by NIST but not yet standardized.
    FnDsa,
    /// SP 800-208 Leighton-Micali signature system.
    Lms,
    /// SP 800-208 eXtended Merkle signature scheme, one tree.
    Xmss,
    /// SP 800-208 hierarchical signature system: LMS trees in several
    /// levels.
    Hss,
    /// SP 800-208 multi-tree XMSS (XMSS^MT).
    XmssMt,
    /// HQC, the code-based KEM NIST selected in March 2025 (NIST IR 8545);
    /// its standard, FIPS 207, is in development.
    Hqc,
    /// Classic McEliece, a code-based KEM: a fourth-round candidate NIST
    /// did not select, standardized by ISO/IEC in 2026 (ISO/IEC
    /// 18033-2:2006/Amd 2, as draft-josefsson-mceliece-05 cites it).
    ClassicMcEliece,
    /// FrodoKEM, an unstructured-lattice KEM: a third-round alternate NIST
    /// did not select. Its ephemeral form, eFrodoKEM, is the same family.
    FrodoKem,
    /// BIKE, a code-based KEM: a fourth-round candidate NIST did not
    /// select.
    Bike,
    /// NTRU (NTRU-HPS, NTRU-HRSS), a lattice KEM: a third-round finalist
    /// NIST did not select.
    Ntru,
    /// NTRU Prime — Streamlined NTRU Prime (sntrup761, the post-quantum
    /// half of the OpenSSH key exchange sntrup761x25519-sha512) and NTRU
    /// LPRime: a third-round alternate NIST did not select.
    NtruPrime,
}

impl PqcKind {
    /// Whether the algorithm is a key-encapsulation mechanism; the others
    /// are signature schemes.
    #[must_use]
    pub const fn is_kem(self) -> bool {
        matches!(
            self,
            Self::MlKem
                | Self::Hqc
                | Self::ClassicMcEliece
                | Self::FrodoKem
                | Self::Bike
                | Self::Ntru
                | Self::NtruPrime
        )
    }

    /// The NIST publication that standardizes the algorithm, or `None` for
    /// one NIST has not standardized: FN-DSA and HQC, which it has selected
    /// (FIPS 206 and FIPS 207 are in development), and the KEMs it did not
    /// select.
    #[must_use]
    pub const fn nist_standard(self) -> Option<&'static str> {
        match self {
            Self::MlKem => Some("FIPS 203"),
            Self::MlDsa => Some("FIPS 204"),
            Self::SlhDsa => Some("FIPS 205"),
            Self::Lms | Self::Xmss | Self::Hss | Self::XmssMt => Some("SP 800-208"),
            Self::FnDsa
            | Self::Hqc
            | Self::ClassicMcEliece
            | Self::FrodoKem
            | Self::Bike
            | Self::Ntru
            | Self::NtruPrime => None,
        }
    }
}

/// How an algorithm departs from the standardized form its family names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmVariant {
    /// Named as the submission the standard replaced: CRYSTALS-Kyber for
    /// ML-KEM, CRYSTALS-Dilithium for ML-DSA, SPHINCS+ for SLH-DSA, Falcon
    /// for FN-DSA. The final standards changed the algorithms, so the two
    /// do not interoperate.
    PreStandard,
    /// The pre-hash form of a signature scheme: HashML-DSA (FIPS 204 §5.4)
    /// or HashSLH-DSA (FIPS 205 §10.2).
    PreHash,
}

/// Whether the parameter set of a classification is one its standard
/// defines ([`AlgorithmClassification::parameter_set_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterSetStatus {
    /// A parameter set of the standard.
    Defined,
    /// Not one: `defined` names the sets the standard has.
    NotDefined {
        /// The parameter sets the standard defines, as a phrase.
        defined: &'static str,
    },
    /// No parameter set is stated, the family has no closed list, or the
    /// parameter is written in a form that is not read.
    Unchecked,
}

/// Coarse security class produced by [`classify_algorithm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmClass {
    /// Classically broken or disallowed per SP 800-131A (MD5, SHA-1, DES,
    /// 3DES, RC2, RC4, Blowfish, IDEA, CAST5, Dual_EC_DRBG, …), or an
    /// obsolete cipher with a published break (A5/1, A5/2, CMEA).
    Broken,
    /// Classical public-key algorithm broken by Shor's algorithm (RSA,
    /// DSA, DH/DHE, ECDH/ECDHE, ECDSA, EdDSA/Ed25519/Ed448, X25519/X448,
    /// ElGamal, ECIES, MQV/ECMQV, generic EC/ECC and named curves), and
    /// the PAKEs and protocols built on those groups (SRP, SPAKE2, OPAQUE,
    /// CPace, X3DH, …).
    ClassicalQuantumVulnerable,
    /// Modern symmetric primitive — cipher (AES, ChaCha20, Camellia, ARIA,
    /// …), MAC (Poly1305, UMAC) or symmetric DRBG (Fortuna, Yarrow) — and a
    /// keyed construction (HMAC, HKDF, CMAC, …) whose underlying primitive
    /// is not named; strength judgments (e.g., CNSA 2.0's AES-256-only
    /// rule) are up to the caller.
    Symmetric,
    /// SHA-2 family hash; the digest size, when known, is in `parameter`.
    Sha2,
    /// SHA-3 family hash/XOF (SHA3-*, SHAKE, Keccak) and the Keccak-based
    /// functions derived from it (KMAC, cSHAKE, TUAK).
    Sha3,
    /// Recognized modern hash outside the SHA-2/SHA-3 families (SM3,
    /// GOST R 34.11 "Streebog", BLAKE2/3, RIPEMD, Whirlpool, SipHash) and
    /// the password hashes scrypt, yescrypt, Argon2 and bcrypt — not
    /// broken, but not on approval lists such as CNSA 2.0.
    OtherHash,
    /// Post-quantum algorithm; the parameter set, when known, is in
    /// `parameter` (e.g., "1024" for ML-KEM-1024, "87" for ML-DSA-87).
    PostQuantum(PqcKind),
    /// PQ/T hybrid: a post-quantum algorithm combined with a classical one
    /// so that the result holds while either part does — a hybrid key
    /// exchange (the TLS group X25519MLKEM768, the SSH method
    /// mlkem768x25519-sha256, an RFC 9370 IKEv2 additional key exchange) or
    /// a composite signature (ML-DSA-87 with ECDSA P-384). The parts are in
    /// [`AlgorithmClassification::hybrid`]; a hybrid is judged by its parts,
    /// never by the weaker one alone.
    Hybrid,
    /// Not recognized — callers should treat as "cannot verify", never as
    /// implicitly compliant.
    Unknown,
}

impl AlgorithmClass {
    /// Rank for "report the most severe mention" selection (higher is
    /// worse): Broken > ClassicalQuantumVulnerable > Hybrid > recognized
    /// symmetric/hash (not necessarily approved) > post-quantum >
    /// Unknown. Used to pick the worst algorithm out of multi-algorithm
    /// identities like "sha384-rsa-cert-chain", where reporting the first
    /// token (SHA-384, CNSA-approved) would hide the quantum-vulnerable
    /// RSA. A hybrid outranks the hash named with it ("mlkem768x25519-
    /// sha256") but not a classical algorithm named outside it, which is
    /// quantum-vulnerable whatever else the name holds.
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Broken => 5,
            Self::ClassicalQuantumVulnerable => 4,
            Self::Hybrid => 3,
            Self::Symmetric | Self::Sha2 | Self::Sha3 | Self::OtherHash => 2,
            Self::PostQuantum(_) => 1,
            Self::Unknown => 0,
        }
    }
}

/// The two parts of a PQ/T hybrid ([`AlgorithmClass::Hybrid`]), each
/// classified on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridParts {
    /// The classical (traditional, quantum-vulnerable) part: X25519, ECDH
    /// over P-384, ECDSA P-384, RSA-3072, …. A curve is recorded under its
    /// canonical name ("P-384" for secp384r1).
    pub classical: AlgorithmClassification,
    /// The post-quantum part: ML-KEM-768, ML-DSA-87, sntrup761, …. A part
    /// that is not recognized is [`AlgorithmClass::Unknown`] and keeps the
    /// name it was given in `family`, so reports can name it.
    pub post_quantum: AlgorithmClassification,
}

/// Structured result of [`classify_algorithm`]: canonical family name,
/// extracted parameter/size, and coarse security class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmClassification {
    /// Canonical family (e.g., "AES", "SHA-2", "ML-KEM", "RSA"), if known.
    /// For a keyed construction this is the primitive it is built on.
    pub family: Option<String>,
    /// Parameter set / key size / digest size (e.g., "256", "1024", "87").
    pub parameter: Option<String>,
    /// Coarse security class.
    pub class: AlgorithmClass,
    /// The keyed construction (MAC, KDF or PRF) built on `family` — "HMAC"
    /// for HMAC-SHA-384, "PBKDF2-HMAC" for PBKDF2 with HMAC-SHA-512 — or
    /// `None` for a bare primitive. A construction is judged by its
    /// primitive, so `family`, `parameter` and `class` describe that
    /// primitive; when none is named, `family` is `None` and `class` is
    /// [`AlgorithmClass::Symmetric`].
    pub construction: Option<String>,
    /// The parts of a PQ/T hybrid, set exactly when `class` is
    /// [`AlgorithmClass::Hybrid`]. `family`, `parameter` and `construction`
    /// describe single algorithms, so a hybrid leaves them `None`.
    pub hybrid: Option<Box<HybridParts>>,
    /// How the algorithm departs from the standardized form of `family`,
    /// if it does: "Kyber768" is ML-KEM-768 named as the round-3 submission,
    /// "HashML-DSA-87" the pre-hash form of ML-DSA-87.
    pub variant: Option<AlgorithmVariant>,
}

impl AlgorithmClassification {
    /// An unknown classification (no recognizable identity).
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            family: None,
            parameter: None,
            class: AlgorithmClass::Unknown,
            construction: None,
            hybrid: None,
            variant: None,
        }
    }

    /// A PQ/T hybrid of a `classical` and a `post_quantum` part. A curve the
    /// classical part names by an alias ("secp384r1", "nistp384",
    /// "secg/secp384r1") is recorded under its canonical name ("P-384").
    #[must_use]
    pub fn hybrid(mut classical: Self, post_quantum: Self) -> Self {
        if let Some(p) = classical.parameter.as_deref()
            && let Some(("EC", Some(curve))) = classify_token(p.rsplit('/').next().unwrap_or(p))
        {
            classical.parameter = Some(curve);
        }
        Self {
            family: None,
            parameter: None,
            class: AlgorithmClass::Hybrid,
            construction: None,
            hybrid: Some(Box::new(HybridParts {
                classical,
                post_quantum,
            })),
            variant: None,
        }
    }

    /// The parts of a PQ/T hybrid, or `None` for a single algorithm.
    #[must_use]
    pub fn hybrid_parts(&self) -> Option<&HybridParts> {
        self.hybrid.as_deref()
    }

    /// The parameter parsed as a bit/size number, when numeric.
    #[must_use]
    pub fn parameter_bits(&self) -> Option<u32> {
        self.parameter.as_deref().and_then(|p| p.parse().ok())
    }

    /// Human-readable label, e.g. "AES-128", "SHA-384", "ML-KEM-1024",
    /// "RSA", "HMAC-SHA-256" — or just the construction ("HMAC") when it
    /// names no primitive, and "X25519 + ML-KEM-768" for a hybrid.
    #[must_use]
    pub fn label(&self) -> String {
        if let Some(parts) = &self.hybrid {
            return format!(
                "{} + {}",
                parts.classical.label(),
                parts.post_quantum.label()
            );
        }
        match (self.construction.as_deref(), self.family.is_some()) {
            (Some(c), true) => format!("{c}-{}", self.primitive_label()),
            (Some(c), false) => c.to_string(),
            (None, _) => self.primitive_label(),
        }
    }

    /// Label of the primitive alone, without any construction: "SHA-256"
    /// for HMAC-SHA-256.
    #[must_use]
    pub fn primitive_label(&self) -> String {
        let Some(family) = self.family.as_deref() else {
            return "unclassified".to_string();
        };
        let prefix = match self.variant {
            Some(AlgorithmVariant::PreHash) => "Hash",
            _ => "",
        };
        match (family, self.parameter.as_deref()) {
            // "SHA-2" + 384 reads better as "SHA-384".
            ("SHA-2", Some(p)) => format!("SHA-{p}"),
            ("SHA-3", Some(p)) => format!("SHA3-{p}"),
            // A parameter set of NTRU Prime is the algorithm's whole name
            // ("sntrup761", "ntrulpr857").
            ("NTRU-Prime", Some(p)) if p.starts_with(|c: char| c.is_ascii_alphabetic()) => {
                p.to_string()
            }
            (f, Some(p)) => format!("{prefix}{f}-{p}"),
            (f, None) => format!("{prefix}{f}"),
        }
    }

    /// The name of the submission a [`AlgorithmVariant::PreStandard`]
    /// classification was named as, or `None` for any other.
    #[must_use]
    pub fn pre_standard_name(&self) -> Option<&'static str> {
        if self.variant != Some(AlgorithmVariant::PreStandard) {
            return None;
        }
        match self.class {
            AlgorithmClass::PostQuantum(PqcKind::MlKem) => Some("CRYSTALS-Kyber"),
            AlgorithmClass::PostQuantum(PqcKind::MlDsa) => Some("CRYSTALS-Dilithium"),
            AlgorithmClass::PostQuantum(PqcKind::SlhDsa) => Some("SPHINCS+"),
            AlgorithmClass::PostQuantum(PqcKind::FnDsa) => Some("Falcon"),
            _ => None,
        }
    }

    /// Whether the parameter set is one the family's standard defines:
    /// FIPS 203 (ML-KEM-512, -768, -1024), FIPS 204 (ML-DSA-44, -65, -87),
    /// FIPS 205 (the twelve SLH-DSA-SHA2 and SLH-DSA-SHAKE sets) and, for a
    /// parameter written as RFC 8391 or RFC 8554 names it, SP 800-208 (XMSS
    /// and LMS over SHA-256 or SHAKE256 with 256-bit or 192-bit outputs).
    /// A pre-standard name is not checked: its sets are its submission's.
    #[must_use]
    pub fn parameter_set_status(&self) -> ParameterSetStatus {
        use ParameterSetStatus as S;
        let AlgorithmClass::PostQuantum(kind) = self.class else {
            return S::Unchecked;
        };
        if self.variant == Some(AlgorithmVariant::PreStandard) {
            return S::Unchecked;
        }
        let Some(parameter) = self.parameter.as_deref() else {
            return S::Unchecked;
        };
        let known = |sets: &[&str], defined: &'static str| {
            if sets.contains(&parameter.trim()) {
                S::Defined
            } else {
                S::NotDefined { defined }
            }
        };
        match kind {
            PqcKind::MlKem => known(
                &["512", "768", "1024"],
                "FIPS 203 defines ML-KEM-512, ML-KEM-768 and ML-KEM-1024",
            ),
            PqcKind::MlDsa => known(
                &["44", "65", "87"],
                "FIPS 204 defines ML-DSA-44, ML-DSA-65 and ML-DSA-87",
            ),
            PqcKind::SlhDsa => slh_dsa_parameter_status(parameter),
            PqcKind::Xmss | PqcKind::XmssMt => xmss_parameter_status(parameter),
            PqcKind::Lms | PqcKind::Hss => lms_parameter_status(parameter),
            // No NIST standard defines their parameter sets.
            PqcKind::FnDsa
            | PqcKind::Hqc
            | PqcKind::ClassicMcEliece
            | PqcKind::FrodoKem
            | PqcKind::Bike
            | PqcKind::Ntru
            | PqcKind::NtruPrime => S::Unchecked,
        }
    }

    /// A primitive classification of the canonical `family`.
    fn primitive(family: &'static str, parameter: Option<String>) -> Self {
        Self {
            family: Some(family.to_string()),
            parameter,
            class: family_class(family),
            construction: None,
            hybrid: None,
            variant: None,
        }
    }

    /// A primitive classification of what an alias names: its family, and
    /// the variant the alias implies.
    fn of_alias((family, parameter, note): (&'static str, Option<String>, AliasNote)) -> Self {
        Self {
            variant: note.variant(),
            ..Self::primitive(family, parameter)
        }
    }
}

/// A parameter-set string in one spelling: uppercase, every separator an
/// underscore, without the family name it may begin with
/// ("SLH-DSA-SHA2-128s" → "SHA2_128S", "XMSSMT-SHA2_20/2_256" →
/// "SHA2_20_2_256").
fn normalized_parameter_set(parameter: &str, prefixes: &[&str]) -> String {
    let mut text: String = parameter
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    for prefix in prefixes {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.trim_start_matches('_').to_string();
            break;
        }
    }
    text
}

/// FIPS 205 Table 2: SLH-DSA over SHA2 or SHAKE, at 128, 192 or 256 bits,
/// small ("s") or fast ("f"). A bare security size ("128") or size and
/// letter ("128s") names a set of either hash.
fn slh_dsa_parameter_status(parameter: &str) -> ParameterSetStatus {
    let text = normalized_parameter_set(parameter, &["SLH_DSA", "SLHDSA"]);
    let size = text
        .strip_prefix("SHA2_")
        .or_else(|| text.strip_prefix("SHAKE_"))
        .unwrap_or(&text);
    let size = size
        .strip_suffix('S')
        .or_else(|| size.strip_suffix('F'))
        .unwrap_or(size);
    if matches!(size, "128" | "192" | "256") {
        ParameterSetStatus::Defined
    } else {
        ParameterSetStatus::NotDefined {
            defined: "FIPS 205 defines SLH-DSA over SHA2 or SHAKE at 128, 192 or 256 bits, \
                      each small (s) or fast (f)",
        }
    }
}

/// SP 800-208 §5: XMSS and XMSS^MT over SHA-256 or SHAKE256, with 256-bit
/// or 192-bit outputs. RFC 8391 also names sets over SHA-512 and SHAKE128
/// ("XMSS-SHA2_10_512", "XMSS-SHAKE_10_256"), which SP 800-208 does not
/// approve. Only a parameter written as RFC 8391 writes it is read:
/// `<function>_<height>[/<layers>]_<bits>`.
fn xmss_parameter_status(parameter: &str) -> ParameterSetStatus {
    let text = normalized_parameter_set(parameter, &["XMSSMT", "XMSS_MT", "XMSS"]);
    let mut fields = text.split('_');
    let function = fields.next().unwrap_or_default();
    let numbers: Vec<&str> = fields.collect();
    let numeric = numbers
        .iter()
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if !matches!(function, "SHA2" | "SHAKE" | "SHAKE256")
        || !numeric
        || !(2..=3).contains(&numbers.len())
    {
        return ParameterSetStatus::Unchecked;
    }
    let bits = numbers.last().copied().unwrap_or_default();
    if matches!(function, "SHA2" | "SHAKE256") && matches!(bits, "256" | "192") {
        ParameterSetStatus::Defined
    } else {
        ParameterSetStatus::NotDefined {
            defined: "SP 800-208 approves XMSS over SHA-256 or SHAKE256 with 256-bit or 192-bit \
                      outputs",
        }
    }
}

/// SP 800-208 §4: LMS over SHA-256 or SHAKE256 with 32-byte or 24-byte
/// outputs and a tree of height 5, 10, 15, 20 or 25. Only a parameter
/// written as RFC 8554 writes it is read: `<function>_M<bytes>_H<height>`.
fn lms_parameter_status(parameter: &str) -> ParameterSetStatus {
    let text = normalized_parameter_set(parameter, &["HSS", "LMS"]);
    let fields: Vec<&str> = text.split('_').collect();
    let [function, bytes, height] = fields.as_slice() else {
        return ParameterSetStatus::Unchecked;
    };
    if !matches!(*function, "SHA256" | "SHAKE" | "SHAKE256")
        || !bytes.starts_with('M')
        || !height.starts_with('H')
    {
        return ParameterSetStatus::Unchecked;
    }
    if matches!(*bytes, "M32" | "M24") && matches!(*height, "H5" | "H10" | "H15" | "H20" | "H25") {
        ParameterSetStatus::Defined
    } else {
        ParameterSetStatus::NotDefined {
            defined: "SP 800-208 approves LMS over SHA-256 or SHAKE256 with 32-byte or 24-byte \
                      outputs and a height of 5, 10, 15, 20 or 25",
        }
    }
}

/// Map a canonical family name to its security class.
fn family_class(canonical: &str) -> AlgorithmClass {
    use AlgorithmClass as C;
    match canonical {
        // RC5 (in its usual RC5-32 form) joins the other legacy 64-bit-block
        // ciphers. PBES1/PBKDF1 allow only MD2/MD5/SHA-1 with DES/RC2 (RFC
        // 8018 §5.1, §6.1), and Dual_EC_DRBG is disallowed (SP 800-131A
        // Rev. 2 Table 3). The 3GPP XOR algorithm is a plain-XOR test
        // algorithm with no cryptographic strength.
        "MD2" | "MD4" | "MD5" | "SHA-1" | "DES" | "3DES" | "RC2" | "RC4" | "RC5" | "BLOWFISH"
        | "IDEA" | "CAST5" | "SKIPJACK" | "A5/1" | "A5/2" | "CMEA" | "3GPP-XOR" | "PBES1"
        | "PBKDF1" | "DUAL-EC-DRBG" => C::Broken,
        // Every standardized PAKE runs over a classical finite-field or
        // elliptic-curve group, so Shor's algorithm breaks it like DH.
        "RSA" | "DSA" | "DH" | "ECDH" | "ECDSA" | "EDDSA" | "ED25519" | "ED448" | "X25519"
        | "X448" | "ELGAMAL" | "ECIES" | "MQV" | "ECMQV" | "EC" | "SM2" | "SM9"
        | "GOST-R-34.10" | "BLS" | "X3DH" | "SRP" | "SPAKE2" | "SPAKE2+" | "OPAQUE" | "CPACE"
        | "AUCPACE" | "J-PAKE" | "EKE" | "PACE" | "DRAGONFLY" | "SAE" => {
            C::ClassicalQuantumVulnerable
        }
        "AES" | "CHACHA20" | "SALSA20" | "CAMELLIA" | "ARIA" | "SEED" | "SERPENT" | "TWOFISH"
        | "RC6" | "CAST6" | "SM4" | "MAGMA" | "KUZNYECHIK" | "ASCON" | "HC" | "RABBIT"
        | "SNOW3G" | "ZUC" | "MILENAGE" | "POLY1305" | "UMAC" | "FORTUNA" | "YARROW" => {
            C::Symmetric
        }
        "SHA-2" => C::Sha2,
        "SHA-3" | "KMAC" | "TUAK" => C::Sha3,
        "SM3" | "GOST-R-34.11" | "BLAKE2" | "BLAKE3" | "RIPEMD" | "WHIRLPOOL" | "SIPHASH"
        | "SCRYPT" | "YESCRYPT" | "ARGON2" | "BCRYPT" => C::OtherHash,
        "ML-KEM" => C::PostQuantum(PqcKind::MlKem),
        "ML-DSA" => C::PostQuantum(PqcKind::MlDsa),
        "SLH-DSA" => C::PostQuantum(PqcKind::SlhDsa),
        "FN-DSA" => C::PostQuantum(PqcKind::FnDsa),
        "LMS" => C::PostQuantum(PqcKind::Lms),
        "XMSS" => C::PostQuantum(PqcKind::Xmss),
        "HSS" => C::PostQuantum(PqcKind::Hss),
        "XMSS^MT" => C::PostQuantum(PqcKind::XmssMt),
        "HQC" => C::PostQuantum(PqcKind::Hqc),
        "Classic-McEliece" => C::PostQuantum(PqcKind::ClassicMcEliece),
        "FrodoKEM" => C::PostQuantum(PqcKind::FrodoKem),
        "BIKE" => C::PostQuantum(PqcKind::Bike),
        "NTRU" => C::PostQuantum(PqcKind::Ntru),
        "NTRU-Prime" => C::PostQuantum(PqcKind::NtruPrime),
        _ => C::Unknown,
    }
}

/// What an alias says beyond the family it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasNote {
    /// The family's own name.
    Plain,
    /// The name of the round-3 submission the standard replaced.
    Round3,
    /// Round-3 Dilithium, whose parameter sets 2, 3 and 5 became ML-DSA-44,
    /// -65 and -87.
    Round3Dilithium,
    /// The pre-hash form of the signature scheme.
    PreHash,
}

impl AliasNote {
    const fn variant(self) -> Option<AlgorithmVariant> {
        match self {
            Self::Plain => None,
            Self::Round3 | Self::Round3Dilithium => Some(AlgorithmVariant::PreStandard),
            Self::PreHash => Some(AlgorithmVariant::PreHash),
        }
    }
}

/// Alias table: normalized token → (canonical family, implied parameter,
/// what the alias says beyond the family). Tokens are uppercased with `_`,
/// ` `, `/`, and `.` already mapped to `-` by [`normalize_algo_token`].
fn alias_lookup(token: &str) -> Option<(&'static str, Option<&'static str>, AliasNote)> {
    let hit: (&'static str, Option<&'static str>) = match token {
        // Broken / legacy.
        "MD2" => ("MD2", None),
        "MD4" => ("MD4", None),
        "MD5" => ("MD5", None),
        // Bare "SHA" appears in TLS cipher-suite names and means SHA-1.
        "SHA-1" | "SHA1" | "SHA" => ("SHA-1", None),
        "DES" => ("DES", None),
        "3DES" | "TDES" | "TDEA" | "DES3" | "DESEDE" | "DESEDE3" | "DES-EDE" | "DES-EDE2"
        | "DES-EDE3" | "3DES-EDE" | "TRIPLE-DES" | "TRIPLEDES" | "DESEDEWRAP" => ("3DES", None),
        "RC2" => ("RC2", None),
        "RC4" | "ARC4" | "ARCFOUR" => ("RC4", None),
        "RC5" => ("RC5", None),
        "BLOWFISH" => ("BLOWFISH", None),
        "IDEA" => ("IDEA", None),
        "CAST5" | "CAST-128" | "CAST128" => ("CAST5", None),
        "SKIPJACK" => ("SKIPJACK", None),
        // GSM (A5/1, A5/2) and cdmaOne (CMEA) ciphers with published breaks,
        // and the 3GPP XOR test algorithm; the CycloneDX "A5/1" spelling
        // arrives as "A5-1".
        "A5-1" => ("A5/1", None),
        "A5-2" => ("A5/2", None),
        "CMEA" => ("CMEA", None),
        "3GPP-XOR" => ("3GPP-XOR", None),
        "PBES1" => ("PBES1", None),
        "PBKDF1" => ("PBKDF1", None),
        "DUAL-EC-DRBG" | "DUAL-EC" | "DUALEC" | "DUALECDRBG" => ("DUAL-EC-DRBG", None),
        // Classical public-key (quantum-vulnerable). The glued forms are
        // the signature halves of JCA and X.509 names ("SHA256withRSAandMGF1",
        // "SHAKE128withRSAPSS", "sha256WithRSAEncryption",
        // "…withECDSAinP1363Format", the deterministic "…withECDDSA").
        "RSA" | "RSAES" | "RSASSA" | "RSA-PSS" | "RSA-OAEP" | "RSAES-OAEP" | "RSASSA-PSS"
        | "RSAES-PKCS1" | "RSASSA-PKCS1" | "RSA-PKCS1" | "RSAES-PKCS1-V1-5"
        | "RSASSA-PKCS1-V1-5" | "RSA-PKCS1-1-5" | "RSAENCRYPTION" | "RSAANDMGF1" | "RSAPSS" => {
            ("RSA", None)
        }
        "DSA" | "DSS" | "DSAINP1363FORMAT" | "DDSA" | "DETDSA" => ("DSA", None),
        // MODP: the IKE / RFC 3526 finite-field groups ("modp1024", "MODP-2048").
        "DH" | "DHE" | "FFDH" | "FFDHE" | "EDH" | "ADH" | "DIFFIE-HELLMAN" | "DIFFIEHELLMAN"
        | "MODP" => ("DH", None),
        // ECP: the IKE random-ECP groups over the NIST curves ("ecp256").
        // ECCDH is cofactor ECDH, and the RFC 9180 DHKEMs (JCA "DHKEM") run
        // over the NIST curves and X25519/X448 only.
        "ECDH" | "ECDHE" | "ECCDH" | "XDH" | "ECP" | "DHKEM" => ("ECDH", None),
        "ECDSA" | "ECDDSA" | "DETECDSA" | "ECDSAINP1363FORMAT" => ("ECDSA", None),
        "EDDSA" => ("EDDSA", None),
        "ED25519" => ("ED25519", None),
        "ED448" => ("ED448", None),
        "X25519" | "CURVE25519" => ("X25519", None),
        "X448" | "CURVE448" => ("X448", None),
        "ELGAMAL" | "EL-GAMAL" => ("ELGAMAL", None),
        "ECIES" => ("ECIES", None),
        // SP 800-56A MQV over finite fields, and its EC form.
        "MQV" | "FFMQV" | "HMQV" | "FHMQV" => ("MQV", None),
        "ECMQV" => ("ECMQV", None),
        "EC" | "ECC" | "ECNR" => ("EC", None),
        // NIST prime curves under their SEC 2, X9.62 and SSH (RFC 5656)
        // names, one canonical name each, plus the other common groups.
        "P-192" | "P192" | "SECP192R1" | "PRIME192V1" | "NISTP192" => ("EC", Some("P-192")),
        "P-224" | "P224" | "SECP224R1" | "NISTP224" => ("EC", Some("P-224")),
        "P-256" | "P256" | "SECP256R1" | "PRIME256V1" | "NISTP256" => ("EC", Some("P-256")),
        "P-384" | "P384" | "SECP384R1" | "NISTP384" => ("EC", Some("P-384")),
        "P-521" | "P521" | "SECP521R1" | "NISTP521" => ("EC", Some("P-521")),
        "SECP256K1" => ("EC", Some("secp256k1")),
        "RISTRETTO255" | "RISTRETTO" => ("EC", Some("ristretto255")),
        "DECAF448" => ("EC", Some("decaf448")),
        "BLS" => ("BLS", None),
        "X3DH" => ("X3DH", None),
        // PAKEs, by name; each is judged by the classical group it runs on.
        "SRP" | "SRP6A" | "SRP-6A" => ("SRP", None),
        "SPAKE2" => ("SPAKE2", None),
        "SPAKE2+" | "SPAKE2PLUS" | "SPAKE2-PLUS" => ("SPAKE2+", None),
        "OPAQUE" => ("OPAQUE", None),
        "CPACE" => ("CPACE", None),
        "AUCPACE" => ("AUCPACE", None),
        "J-PAKE" | "JPAKE" | "EC-JPAKE" | "ECJPAKE" => ("J-PAKE", None),
        "EKE" => ("EKE", None),
        "PACE" => ("PACE", None),
        "DRAGONFLY" => ("DRAGONFLY", None),
        "SAE" => ("SAE", None),
        // National classical public-key algorithms (quantum-vulnerable):
        // Chinese SM2/SM9 and Russian GOST R 34.10. `normalize_algo_token`
        // maps '.'/' '/'_' to '-', so "GOST R 34.10" arrives as
        // "GOST-R-34-10"; bare "GOST" most commonly denotes the signature
        // scheme and is classified conservatively as such.
        "SM2" => ("SM2", None),
        "SM9" => ("SM9", None),
        "GOST" | "GOST3410" | "GOSTR3410" | "GOST-R-34-10" | "ECGOST3410" => ("GOST-R-34.10", None),
        // Symmetric, including the JCA key-wrap ciphers ("AESWrap_256",
        // "AESWrapPad", "DESedeWrap").
        "AES" | "RIJNDAEL" | "AESWRAP" | "AESWRAPPAD" => ("AES", None),
        "CHACHA" | "CHACHA20" | "XCHACHA20" | "CHACHA20-POLY1305" => ("CHACHA20", None),
        "SALSA20" | "XSALSA20" => ("SALSA20", None),
        "CAMELLIA" => ("CAMELLIA", None),
        "ARIA" => ("ARIA", None),
        "SEED" => ("SEED", None),
        "SERPENT" => ("SERPENT", None),
        "TWOFISH" => ("TWOFISH", None),
        "RC6" => ("RC6", None),
        "CAST6" | "CAST-256" | "CAST256" => ("CAST6", None),
        "ASCON" | "ASCON-AEAD" | "ASCON-HASH" | "ASCON-XOF" | "ASCON-CXOF" => ("ASCON", None),
        "HC" => ("HC", None),
        "RABBIT" => ("RABBIT", None),
        // 3GPP ciphers and MACs (TS 35.216 SNOW 3G, TS 35.221 ZUC,
        // TS 35.206 MILENAGE), including their UEA/EEA/EIA names.
        "SNOW3G" | "SNOW-3G" | "UEA2" | "UIA2" | "128-EEA1" | "128-EIA1" | "EEA1" | "EIA1" => {
            ("SNOW3G", None)
        }
        "ZUC" | "128-EEA3" | "128-EIA3" | "EEA3" | "EIA3" => ("ZUC", None),
        "MILENAGE" => ("MILENAGE", None),
        "POLY1305" => ("POLY1305", None),
        "UMAC" => ("UMAC", None),
        "FORTUNA" => ("FORTUNA", None),
        "YARROW" => ("YARROW", None),
        // National symmetric ciphers (SM4 is fixed 128-bit; GOST R 34.12
        // Magma/Kuznyechik).
        "SM4" => ("SM4", None),
        // GOST 28147-89 is the cipher GOST R 34.12-2015 names Magma (RFC
        // 8891); the CycloneDX registry spells it "GOST38147". It is a
        // block cipher, not the GOST R 34.10 signature a "GOST" followed
        // by a number was read as.
        "MAGMA" | "GOST28147" | "GOST-28147" | "GOST-28147-89" | "GOST28147-89" | "GOST38147" => {
            ("MAGMA", None)
        }
        "KUZNYECHIK" | "KUZNECHIK" => ("KUZNYECHIK", None),
        // National hashes — recognized, but not CNSA 2.0-approved.
        "SM3" => ("SM3", None),
        "GOST3411" | "GOSTR3411" | "GOST-R-34-11" | "STREEBOG" => ("GOST-R-34.11", None),
        // Other recognized hashes and password hashes.
        "BLAKE2" | "BLAKE2B" | "BLAKE2S" | "BLAKE2BP" | "BLAKE2SP" => ("BLAKE2", None),
        "BLAKE3" => ("BLAKE3", None),
        "RIPEMD" | "RMD" => ("RIPEMD", None),
        "WHIRLPOOL" => ("WHIRLPOOL", None),
        "SIPHASH" => ("SIPHASH", None),
        "SCRYPT" => ("SCRYPT", None),
        "YESCRYPT" => ("YESCRYPT", None),
        "ARGON2" | "ARGON2I" | "ARGON2D" | "ARGON2ID" => ("ARGON2", None),
        "BCRYPT" => ("BCRYPT", None),
        // SHA-2 (digest size carried in the token where present).
        "SHA-2" | "SHA2" => ("SHA-2", None),
        "SHA-224" | "SHA224" => ("SHA-2", Some("224")),
        "SHA-256" | "SHA256" => ("SHA-2", Some("256")),
        "SHA-384" | "SHA384" => ("SHA-2", Some("384")),
        "SHA-512" | "SHA512" => ("SHA-2", Some("512")),
        // FIPS 180-4 truncated variants ('/' is folded to '-' by
        // normalize_algo_token). These must classify by their truncated
        // OUTPUT size — SHA-512/256 is a 256-bit digest and NOT on the
        // CNSA 2.0 hash allowlist, unlike full SHA-512 (finding: the
        // generic rsplit branch preferred the alias-implied 512).
        "SHA-512-256" | "SHA512-256" => ("SHA-2", Some("256")),
        "SHA-512-224" | "SHA512-224" => ("SHA-2", Some("224")),
        // SHA-3 family, including the SP 800-185 derived functions; KMAC
        // and TUAK (3GPP TS 35.231) keep their own names.
        "SHA-3" | "SHA3" | "KECCAK" | "SHAKE" | "SHAKE128" | "SHAKE256" | "CSHAKE"
        | "CSHAKE128" | "CSHAKE256" | "TUPLEHASH" | "TUPLEHASH128" | "TUPLEHASH256"
        | "PARALLELHASH" | "PARALLELHASH128" | "PARALLELHASH256" | "TUPLEHASHXOF"
        | "TUPLEHASHXOF128" | "TUPLEHASHXOF256" | "PARALLELHASHXOF" | "PARALLELHASHXOF128"
        | "PARALLELHASHXOF256" => ("SHA-3", None),
        "KMAC" | "KMACXOF" => ("KMAC", None),
        "KMACXOF128" => ("KMAC", Some("128")),
        "KMACXOF256" => ("KMAC", Some("256")),
        // "TUAC" is how the CycloneDX registry spells it.
        "TUAK" | "TUAC" => ("TUAK", None),
        "SHA3-224" => ("SHA-3", Some("224")),
        "SHA3-256" => ("SHA-3", Some("256")),
        "SHA3-384" => ("SHA-3", Some("384")),
        "SHA3-512" => ("SHA-3", Some("512")),
        // Post-quantum, by the names of the standards.
        "ML-KEM" | "MLKEM" => ("ML-KEM", None),
        "ML-DSA" | "MLDSA" => ("ML-DSA", None),
        "SLH-DSA" | "SLHDSA" => ("SLH-DSA", None),
        "FN-DSA" | "FNDSA" => ("FN-DSA", None),
        // The submissions the standards replaced: the family is the
        // standard's, and the classification records the older name.
        "KYBER" | "CRYSTALS-KYBER" => return Some(("ML-KEM", None, AliasNote::Round3)),
        "DILITHIUM" | "CRYSTALS-DILITHIUM" => {
            return Some(("ML-DSA", None, AliasNote::Round3Dilithium));
        }
        "SPHINCS" | "SPHINCS+" | "SPHINCSPLUS" => {
            return Some(("SLH-DSA", None, AliasNote::Round3));
        }
        "FALCON" => return Some(("FN-DSA", None, AliasNote::Round3)),
        // The pre-hash forms (FIPS 204 §5.4, FIPS 205 §10.2).
        "HASHML-DSA" | "HASH-ML-DSA" | "HASHMLDSA" => {
            return Some(("ML-DSA", None, AliasNote::PreHash));
        }
        "HASHSLH-DSA" | "HASH-SLH-DSA" | "HASHSLHDSA" => {
            return Some(("SLH-DSA", None, AliasNote::PreHash));
        }
        // SP 800-208. "HSS/LMS" is the name RFC 8554 gives the scheme as a
        // whole, a single LMS tree included, so it reads as LMS; HSS alone
        // and XMSS^MT name the multi-tree forms.
        "LMS" | "HSS-LMS" | "LMS-HSS" => ("LMS", None),
        "XMSS" => ("XMSS", None),
        "HSS" => ("HSS", None),
        "XMSS-MT" | "XMSSMT" | "XMSS^MT" => ("XMSS^MT", None),
        // Post-quantum KEMs that are no NIST standard; their parameter
        // sets are read by [`other_kem_parameter_set`]. "Frodo" alone is a
        // name, not the KEM.
        "HQC" | "HQC-KEM" => ("HQC", None),
        "CLASSIC-MCELIECE" | "CLASSICMCELIECE" | "MCELIECE" => ("Classic-McEliece", None),
        "FRODOKEM" | "EFRODOKEM" => ("FrodoKEM", None),
        "BIKE" | "BIKE-KEM" => ("BIKE", None),
        "NTRU" | "NTRU-HPS" | "NTRU-HRSS" | "NTRUENCRYPT" => ("NTRU", None),
        "NTRU-PRIME" | "NTRUPRIME" | "SNTRUP" | "NTRULPR" => ("NTRU-Prime", None),
        _ => return None,
    };
    Some((hit.0, hit.1, AliasNote::Plain))
}

/// Uppercase and map separator characters (`_`, ` `, `/`, `.`) to `-`.
fn normalize_algo_token(s: &str) -> String {
    s.trim()
        .chars()
        .map(|c| match c {
            '_' | ' ' | '/' | '.' => '-',
            other => other.to_ascii_uppercase(),
        })
        .collect()
}

/// Map round-3 Dilithium parameter sets to the final ML-DSA ones.
fn map_dilithium_param(p: &str) -> String {
    match p {
        "2" => "44".to_string(),
        "3" => "65".to_string(),
        "5" => "87".to_string(),
        other => other.to_string(),
    }
}

/// Whether a normalized token names the brainpool family or one of its
/// curves: "BRAINPOOL" alone, a curve of RFC 5639 ("BRAINPOOLP384R1", the
/// twisted "BRAINPOOLP384T1"), or the name RFC 8734 gives one in TLS 1.3
/// ("BRAINPOOLP384R1TLS13"). A longer token is not the curve: it may be the
/// curve glued to another algorithm ("BRAINPOOLP384R1MLKEM1024").
fn is_brainpool_curve(token: &str) -> bool {
    let Some(rest) = token.strip_prefix("BRAINPOOL") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let rest = rest.strip_suffix("TLS13").unwrap_or(rest);
    let Some(size) = rest.strip_prefix('P').and_then(|sized| {
        sized
            .strip_suffix("R1")
            .or_else(|| sized.strip_suffix("T1"))
    }) else {
        return false;
    };
    matches!(size, "160" | "192" | "224" | "256" | "320" | "384" | "512")
}

/// Classify one normalized token (a family string, or a joined name-token
/// span): direct alias, then trailing `-<digits>` size split, then a trailing
/// digit run without separator ("AES128").
fn classify_token(token: &str) -> Option<(&'static str, Option<String>)> {
    classify_token_noted(token).map(|(family, parameter, _)| (family, parameter))
}

/// [`classify_token`], with what the alias says beyond the family.
fn classify_token_noted(token: &str) -> Option<(&'static str, Option<String>, AliasNote)> {
    let t = normalize_algo_token(token);

    let finish = |family: &'static str, param: Option<String>, note: AliasNote| {
        let param = if note == AliasNote::Round3Dilithium {
            param.map(|p| map_dilithium_param(&p))
        } else {
            param
        };
        Some((family, param, note))
    };

    if let Some((family, param, note)) = alias_lookup(&t) {
        return finish(family, param.map(str::to_string), note);
    }

    // A KEM that is no NIST standard, named with its parameter set
    // ("mceliece6960119f", "FrodoKEM-640-AES", "sntrup761").
    if let Some((family, set)) = other_kem_parameter_set(&t) {
        return Some((family, Some(set), AliasNote::Plain));
    }

    // Brainpool named curves ("brainpoolP256r1", "brainpoolP384t1", …):
    // the whole RFC 5639 family is classical elliptic-curve crypto.
    if is_brainpool_curve(&t) {
        return Some(("EC", None, AliasNote::Plain));
    }

    // SEC 2, ANSI X9.62 and X9.63 named curves ("secp112r1", "sect571k1",
    // "prime239v3", "c2pnb163v1", "ansip521r1"): classical EC crypto too.
    if is_secg_or_x9_curve(&t) {
        return Some(("EC", Some(t.to_ascii_lowercase()), AliasNote::Plain));
    }

    // Trailing "-<digits>" size: "ML-KEM-1024", "AES-128", "RSA-2048", "KYBER-768".
    if let Some((base, digits)) = t.rsplit_once('-')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Some((family, param, note)) = alias_lookup(base)
    {
        // "RSA-PKCS1-1" is how "RSA-PKCS1-1.5" starts: the version of
        // PKCS #1, not a key of one bit.
        if digits == "1" && base.ends_with("PKCS1") {
            return finish(family, None, note);
        }
        let param = param
            .map(str::to_string)
            .or_else(|| Some(digits.to_string()));
        return finish(family, param, note);
    }

    // Trailing digit run without separator: "AES128", "KYBER768", "RSA2048".
    // (Counting trailing ASCII-digit bytes keeps the split on a char boundary
    // even for non-ASCII input.)
    let digit_start = t.len() - t.bytes().rev().take_while(u8::is_ascii_digit).count();
    if digit_start > 0 && digit_start < t.len() {
        let (alpha, digits) = t.split_at(digit_start);
        if let Some((family, param, note)) = alias_lookup(alpha.trim_end_matches('-')) {
            let param = param
                .map(str::to_string)
                .or_else(|| Some(digits.to_string()));
            return finish(family, param, note);
        }
    }

    None
}

/// A post-quantum KEM that is no NIST standard, named with a parameter set
/// the alias table cannot split off, by normalized token span: its family
/// and the set as its specification spells it.
///
/// - Classic McEliece: the size, then `f`, `pc` or `pcf`
///   ("mceliece6960119f", "Classic-McEliece-8192128pcf").
/// - FrodoKEM and eFrodoKEM: 640, 976 or 1344, then AES or SHAKE
///   ("FrodoKEM-640-AES", the OQS group "frodo976shake"). The cipher or XOF
///   is part of the set, not an algorithm of its own: read apart,
///   "FrodoKEM-640-AES" was judged as an AES of unstated key size.
/// - BIKE: its level ("BIKE-L1", "bikel3").
/// - NTRU: "NTRU-HPS-2048-509", "ntruhrss701".
/// - NTRU Prime: "sntrup761", "ntrulpr857", whose set is the whole name.
fn other_kem_parameter_set(t: &str) -> Option<(&'static str, String)> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // What follows the first of `prefixes` the token begins with, past one
    // separator.
    let after = |prefixes: &[&str]| {
        prefixes
            .iter()
            .find_map(|prefix| t.strip_prefix(prefix))
            .map(|rest| rest.strip_prefix('-').unwrap_or(rest))
    };

    if let Some(set) = after(&["CLASSIC-MCELIECE", "CLASSICMCELIECE", "MCELIECE"]) {
        let size = set.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        let variant = &set[size.len()..];
        return (digits(size) && matches!(variant, "" | "F" | "PC" | "PCF"))
            .then(|| ("Classic-McEliece", set.to_ascii_lowercase()));
    }
    if let Some(set) = after(&["EFRODOKEM", "FRODOKEM", "EFRODO", "FRODO"]) {
        let (size, hash) = set.split_at(set.bytes().take_while(u8::is_ascii_digit).count());
        let hash = hash.strip_prefix('-').unwrap_or(hash);
        if !matches!(size, "640" | "976" | "1344") {
            return None;
        }
        return match hash {
            "" => Some(("FrodoKEM", size.to_string())),
            "AES" | "SHAKE" => Some(("FrodoKEM", format!("{size}-{hash}"))),
            _ => None,
        };
    }
    if let Some(level @ ("L1" | "L3" | "L5")) = after(&["BIKE"]) {
        return Some(("BIKE", level.to_string()));
    }
    for (prefix, name) in [("SNTRUP", "sntrup"), ("NTRULPR", "ntrulpr")] {
        if let Some(size) = after(&[prefix])
            && digits(size)
        {
            return Some(("NTRU-Prime", format!("{name}{size}")));
        }
    }
    let set = after(&["NTRU"])?;
    if let Some(sizes) = set.strip_prefix("HPS") {
        let sizes: String = sizes.chars().filter(|c| *c != '-').collect();
        let (q, n) = sizes.split_at_checked(4)?;
        return (matches!(q, "2048" | "4096") && digits(n))
            .then(|| ("NTRU", format!("HPS-{q}-{n}")));
    }
    let n = set.strip_prefix("HRSS")?;
    let n = n.strip_prefix('-').unwrap_or(n);
    digits(n).then(|| ("NTRU", format!("HRSS-{n}")))
}

/// Whether a normalized token is a SEC 2 / ANSI X9.62 / X9.63 curve name:
/// a fixed prefix, the field size, then a letter-digit suffix.
fn is_secg_or_x9_curve(t: &str) -> bool {
    const SHAPES: &[(&str, &[u8])] = &[
        ("SECP", b"RK"),
        ("SECT", b"RK"),
        ("ANSIP", b"RK"),
        ("ANSIT", b"RK"),
        ("PRIME", b"V"),
        ("C2PNB", b"VW"),
        ("C2TNB", b"VR"),
        ("C2ONB", b"V"),
    ];
    SHAPES.iter().any(|(prefix, letters)| {
        t.strip_prefix(prefix).is_some_and(|rest| {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            match &rest.as_bytes()[digits..] {
                [letter, n] => digits > 0 && letters.contains(letter) && n.is_ascii_digit(),
                _ => false,
            }
        })
    })
}

/// Keyed constructions — MACs, KDFs, PRFs and the SP 800-90A DRBGs — that
/// take their security from an underlying hash function or block cipher,
/// by normalized token span. KMAC is not one: it is a SHA-3 family function
/// in its own right.
fn construction_alias(span: &str) -> Option<&'static str> {
    Some(match span {
        // SP 800-90A Rev. 1 §10: Hash_DRBG and HMAC_DRBG over a hash
        // function, CTR_DRBG over a block cipher. ("HMACDRBG" arrives as
        // the tokens HMAC and DRBG.)
        "CTR-DRBG" | "CTRDRBG" => "CTR-DRBG",
        "HASH-DRBG" | "HASHDRBG" => "Hash-DRBG",
        "HMAC-DRBG" => "HMAC-DRBG",
        "HMAC" => "HMAC",
        "HKDF" => "HKDF",
        "PBKDF2" => "PBKDF2",
        "PBMAC1" => "PBMAC1",
        "PBES2" => "PBES2",
        "CMAC" => "CMAC",
        "GMAC" => "GMAC",
        "IKE-PRF" | "IKE1-PRF" | "IKE2-PRF" => "IKE-PRF",
        // SP 800-108 KBKDF, including the CycloneDX mode spellings
        // ("SP800_108_CounterKDF").
        "SP800-108"
        | "KBKDF"
        | "SP800-108-COUNTERKDF"
        | "SP800-108-FEEDBACKKDF"
        | "SP800-108-DOUBLEPIPELINEKDF" => "SP800-108",
        _ => return None,
    })
}

/// Whether the keyed `construction` can be built on `primitive`: HMAC, the
/// constructions defined over it and the hash-based DRBGs take a hash
/// function, CMAC, GMAC and CTR_DRBG a block cipher, and the PRF-agnostic
/// KDFs (PBES2, IKE-PRF, SP 800-108) either.
fn builds_on(construction: &str, primitive: &AlgorithmClassification) -> bool {
    use AlgorithmClass as C;
    let hash = matches!(primitive.class, C::Sha2 | C::Sha3 | C::OtherHash)
        || matches!(
            primitive.family.as_deref(),
            Some("MD2" | "MD4" | "MD5" | "SHA-1")
        );
    let cipher = !hash && matches!(primitive.class, C::Symmetric | C::Broken);
    match construction {
        "HMAC" | "HKDF" | "PBKDF2" | "PBMAC1" | "Hash-DRBG" | "HMAC-DRBG" => hash,
        "CMAC" | "GMAC" | "CTR-DRBG" => cipher,
        _ => hash || cipher,
    }
}

/// A keyed construction (`chain`, outermost first) that names no
/// primitive. GMAC is specified only for AES (SP 800-38D), so it still
/// names that cipher, just not its key size.
fn bare_construction(chain: &[&'static str]) -> AlgorithmClassification {
    AlgorithmClassification {
        family: (chain.last() == Some(&"GMAC")).then(|| "AES".to_string()),
        parameter: None,
        class: AlgorithmClass::Symmetric,
        construction: Some(chain.join("-")),
        hybrid: None,
        variant: None,
    }
}

// ── PQ/T hybrids ────────────────────────────────────────────────────────
//
// A hybrid names a classical and a post-quantum algorithm together. It is
// recognized from a registered name (TLS groups, SSH methods, composite
// ML-DSA and ML-KEM), from a composite OID, from one token gluing the two
// parts ("X25519MLKEM768"), from the two parts named side by side ("X25519
// + ML-KEM-768", "ECDH P-384 ML-KEM-1024"), and — outside this module —
// from an RFC 9370 IKEv2 additional key exchange paired with the classical
// one.

/// One part of a named hybrid: its canonical family and parameter.
type NamedPart = (&'static str, Option<&'static str>);

/// The composite ML-DSA signature or composite ML-KEM an id-alg OID arc
/// (1.3.6.1.5.5.7.6.<arc>) names, by the normalized name of its algorithm
/// identifier without the "id-" prefix: arcs 37–54 per
/// draft-ietf-lamps-pq-composite-sigs-19 §6 and 55–66 per
/// draft-ietf-lamps-pq-composite-kem-23 §6. Both drafts are approved and in
/// the RFC Editor queue; IANA allocated the OIDs early, on 2025-10-20, in
/// "SMI Security for PKIX Algorithms".
fn composite_name(arc: u32) -> Option<&'static str> {
    Some(match arc {
        37 => "MLDSA44-RSA2048-PSS-SHA256",
        38 => "MLDSA44-RSA2048-PKCS15-SHA256",
        39 => "MLDSA44-ED25519-SHA512",
        40 => "MLDSA44-ECDSA-P256-SHA256",
        41 => "MLDSA65-RSA3072-PSS-SHA512",
        42 => "MLDSA65-RSA3072-PKCS15-SHA512",
        43 => "MLDSA65-RSA4096-PSS-SHA512",
        44 => "MLDSA65-RSA4096-PKCS15-SHA512",
        45 => "MLDSA65-ECDSA-P256-SHA512",
        46 => "MLDSA65-ECDSA-P384-SHA512",
        47 => "MLDSA65-ECDSA-BRAINPOOLP256R1-SHA512",
        48 => "MLDSA65-ED25519-SHA512",
        49 => "MLDSA87-ECDSA-P384-SHA512",
        50 => "MLDSA87-ECDSA-BRAINPOOLP384R1-SHA512",
        51 => "MLDSA87-ED448-SHAKE256",
        52 => "MLDSA87-RSA3072-PSS-SHA512",
        53 => "MLDSA87-RSA4096-PSS-SHA512",
        54 => "MLDSA87-ECDSA-P521-SHA512",
        55 => "MLKEM768-RSA2048-SHA3-256",
        56 => "MLKEM768-RSA3072-SHA3-256",
        57 => "MLKEM768-RSA4096-SHA3-256",
        58 => "MLKEM768-X25519-SHA3-256",
        59 => "MLKEM768-ECDH-P256-SHA3-256",
        60 => "MLKEM768-ECDH-P384-SHA3-256",
        61 => "MLKEM768-ECDH-BRAINPOOLP256R1-SHA3-256",
        62 => "MLKEM1024-RSA3072-SHA3-256",
        63 => "MLKEM1024-ECDH-P384-SHA3-256",
        64 => "MLKEM1024-ECDH-BRAINPOOLP384R1-SHA3-256",
        65 => "MLKEM1024-X448-SHA3-256",
        66 => "MLKEM1024-ECDH-P521-SHA3-256",
        _ => return None,
    })
}

/// The traditional and post-quantum parts of a composite, by normalized
/// name (see [`composite_name`]); the composite ML-DSA signature labels
/// spell the brainpool curves "BP256" and "BP384". The pre-hash of a
/// composite signature and the SHA3-256 combiner of a composite KEM are
/// internal to the composite, not algorithms judged on their own.
fn composite_parts(name: &str) -> Option<(NamedPart, NamedPart)> {
    let ml_dsa = |set| ("ML-DSA", Some(set));
    let ml_kem = |set| ("ML-KEM", Some(set));
    Some(match name {
        "MLDSA44-RSA2048-PSS-SHA256" | "MLDSA44-RSA2048-PKCS15-SHA256" => {
            (("RSA", Some("2048")), ml_dsa("44"))
        }
        "MLDSA44-ED25519-SHA512" => (("ED25519", None), ml_dsa("44")),
        "MLDSA44-ECDSA-P256-SHA256" => (("ECDSA", Some("P-256")), ml_dsa("44")),
        "MLDSA65-RSA3072-PSS-SHA512" | "MLDSA65-RSA3072-PKCS15-SHA512" => {
            (("RSA", Some("3072")), ml_dsa("65"))
        }
        "MLDSA65-RSA4096-PSS-SHA512" | "MLDSA65-RSA4096-PKCS15-SHA512" => {
            (("RSA", Some("4096")), ml_dsa("65"))
        }
        "MLDSA65-ECDSA-P256-SHA512" => (("ECDSA", Some("P-256")), ml_dsa("65")),
        "MLDSA65-ECDSA-P384-SHA512" => (("ECDSA", Some("P-384")), ml_dsa("65")),
        "MLDSA65-ECDSA-BRAINPOOLP256R1-SHA512" | "MLDSA65-ECDSA-BP256-SHA512" => {
            (("ECDSA", Some("brainpoolP256r1")), ml_dsa("65"))
        }
        "MLDSA65-ED25519-SHA512" => (("ED25519", None), ml_dsa("65")),
        "MLDSA87-ECDSA-P384-SHA512" => (("ECDSA", Some("P-384")), ml_dsa("87")),
        "MLDSA87-ECDSA-BRAINPOOLP384R1-SHA512" | "MLDSA87-ECDSA-BP384-SHA512" => {
            (("ECDSA", Some("brainpoolP384r1")), ml_dsa("87"))
        }
        "MLDSA87-ED448-SHAKE256" => (("ED448", None), ml_dsa("87")),
        "MLDSA87-RSA3072-PSS-SHA512" => (("RSA", Some("3072")), ml_dsa("87")),
        "MLDSA87-RSA4096-PSS-SHA512" => (("RSA", Some("4096")), ml_dsa("87")),
        "MLDSA87-ECDSA-P521-SHA512" => (("ECDSA", Some("P-521")), ml_dsa("87")),
        "MLKEM768-RSA2048-SHA3-256" => (("RSA", Some("2048")), ml_kem("768")),
        "MLKEM768-RSA3072-SHA3-256" => (("RSA", Some("3072")), ml_kem("768")),
        "MLKEM768-RSA4096-SHA3-256" => (("RSA", Some("4096")), ml_kem("768")),
        "MLKEM768-X25519-SHA3-256" => (("X25519", None), ml_kem("768")),
        "MLKEM768-ECDH-P256-SHA3-256" => (("ECDH", Some("P-256")), ml_kem("768")),
        "MLKEM768-ECDH-P384-SHA3-256" => (("ECDH", Some("P-384")), ml_kem("768")),
        "MLKEM768-ECDH-BRAINPOOLP256R1-SHA3-256" => {
            (("ECDH", Some("brainpoolP256r1")), ml_kem("768"))
        }
        "MLKEM1024-RSA3072-SHA3-256" => (("RSA", Some("3072")), ml_kem("1024")),
        "MLKEM1024-ECDH-P384-SHA3-256" => (("ECDH", Some("P-384")), ml_kem("1024")),
        "MLKEM1024-ECDH-BRAINPOOLP384R1-SHA3-256" => {
            (("ECDH", Some("brainpoolP384r1")), ml_kem("1024"))
        }
        "MLKEM1024-X448-SHA3-256" => (("X448", None), ml_kem("1024")),
        "MLKEM1024-ECDH-P521-SHA3-256" => (("ECDH", Some("P-521")), ml_kem("1024")),
        _ => return None,
    })
}

/// The hybrid of two named parts.
fn named_hybrid((classical, post_quantum): (NamedPart, NamedPart)) -> AlgorithmClassification {
    let part = |(family, parameter): NamedPart| {
        AlgorithmClassification::primitive(family, parameter.map(str::to_string))
    };
    AlgorithmClassification::hybrid(part(classical), part(post_quantum))
}

/// A composite ML-DSA or ML-KEM OID (1.3.6.1.5.5.7.6.37 – .66).
fn composite_oid(oid: &str) -> Option<AlgorithmClassification> {
    let arc: u32 = oid.trim().strip_prefix("1.3.6.1.5.5.7.6.")?.parse().ok()?;
    composite_name(arc)
        .and_then(composite_parts)
        .map(named_hybrid)
}

/// X-Wing by the OID its specification gives it: id-XWing,
/// 1.3.6.1.4.1.62253.25722 (draft-connolly-cfrg-xwing-kem-11 §5.8), in the
/// authors' private enterprise arc.
fn x_wing_oid(oid: &str) -> Option<AlgorithmClassification> {
    if oid.trim() == "1.3.6.1.4.1.62253.25722" {
        registered_hybrid("X-WING")
    } else {
        None
    }
}

/// A registered hybrid, by normalized token span (tokens joined with `-`):
/// the TLS 1.3 hybrid groups (RFC 10024 §7: IANA TLS Supported Groups
/// 4587–4589; the provisional 4585, 4586 and 4590 from their drafts), the
/// SSH hybrid key exchange methods (RFC 10042 §2.3; RFC 9941 §3 for
/// sntrup761x25519-sha512, also known by its "@openssh.com" name), X-Wing,
/// and the composites, named with or without the "id-" or "COMPSIG-" prefix.
/// The SSH
/// exchange hash in the method name is not judged: it is SHA-384 or SHA-512
/// wherever both parts would pass. The obsolete pre-standard groups
/// X25519Kyber768Draft00 and SecP256r1Kyber768Draft00 used round-3 Kyber,
/// not ML-KEM, and stay unclassified.
fn registered_hybrid(span: &str) -> Option<AlgorithmClassification> {
    let ml_kem = |set| ("ML-KEM", Some(set));
    let parts: (NamedPart, NamedPart) = match span {
        "X25519MLKEM768" | "MLKEM768X25519-SHA256" => (("X25519", None), ml_kem("768")),
        "SECP256R1MLKEM768" | "MLKEM768NISTP256-SHA256" => (("ECDH", Some("P-256")), ml_kem("768")),
        "SECP384R1MLKEM1024" | "MLKEM1024NISTP384-SHA384" => {
            (("ECDH", Some("P-384")), ml_kem("1024"))
        }
        "SECP256R1MLKEM512" => (("ECDH", Some("P-256")), ml_kem("512")),
        "MLKEM512X25519" => (("X25519", None), ml_kem("512")),
        "CURVESM2MLKEM768" => (("SM2", None), ml_kem("768")),
        // Streamlined NTRU Prime is post-quantum and no NIST algorithm.
        "SNTRUP761X25519-SHA512" => (("X25519", None), ("NTRU-Prime", Some("sntrup761"))),
        // X-Wing: "a general-purpose post-quantum/traditional hybrid key
        // encapsulation mechanism (PQ/T KEM) built on X25519 and
        // ML-KEM-768" (draft-connolly-cfrg-xwing-kem-11, abstract).
        "X-WING" | "XWING" => (("X25519", None), ml_kem("768")),
        _ => {
            let name = span
                .strip_prefix("ID-")
                .or_else(|| span.strip_prefix("COMPSIG-"))
                .unwrap_or(span);
            composite_parts(name)?
        }
    };
    Some(named_hybrid(parts))
}

/// Whether a classical and a post-quantum part can make one hybrid: a KEM
/// pairs with a key agreement or key transport, a signature with a
/// signature. Generic elliptic-curve, RSA, SM2 and GOST keys serve both.
fn hybrid_roles_match(classical: &AlgorithmClassification, pq: &AlgorithmClassification) -> bool {
    let family = classical.family.as_deref().unwrap_or_default();
    let either = matches!(family, "EC" | "RSA" | "SM2" | "GOST-R-34.10");
    match pq.class {
        AlgorithmClass::PostQuantum(kind) if kind.is_kem() => {
            either
                || matches!(
                    family,
                    "ECDH" | "X25519" | "X448" | "DH" | "MQV" | "ECMQV" | "ECIES" | "ELGAMAL"
                )
        }
        AlgorithmClass::PostQuantum(_) => {
            either
                || matches!(
                    family,
                    "ECDSA" | "EDDSA" | "ED25519" | "ED448" | "DSA" | "BLS"
                )
        }
        _ => false,
    }
}

/// The hybrid two single algorithms make: one classical and one
/// post-quantum part, in either order, whose roles agree.
fn hybrid_of(
    a: AlgorithmClassification,
    b: AlgorithmClassification,
) -> Option<AlgorithmClassification> {
    use AlgorithmClass as C;
    let (classical, pq) = match (a.class, b.class) {
        (C::ClassicalQuantumVulnerable, C::PostQuantum(_)) => (a, b),
        (C::PostQuantum(_), C::ClassicalQuantumVulnerable) => (b, a),
        _ => return None,
    };
    hybrid_roles_match(&classical, &pq).then(|| AlgorithmClassification::hybrid(classical, pq))
}

/// The longest token read as two algorithm names glued together, in bytes.
/// The longest names of one token are 15 long ("BRAINPOOLP512R1"), so two
/// of them are under half of it.
const MAX_GLUED_HYBRID_LEN: usize = 64;

/// A classical and a post-quantum algorithm glued into one token, in either
/// order ("X25519MLKEM768", "MLKEM768X25519", "RSA3072MLDSA65"): the first
/// split where both halves classify and make a hybrid.
fn concatenated_hybrid(token: &str, guarded: bool) -> Option<AlgorithmClassification> {
    // Every split is tried and each try reads both halves, so the work
    // grows with the square of the token's length. The text comes from the
    // SBOM (a component name, a bom-ref): a long token is a blob or a hash,
    // not two algorithm names.
    if token.len() > MAX_GLUED_HYBRID_LEN {
        return None;
    }
    let part = |s: &str| {
        if guarded && is_overgeneric_span(s) {
            return None;
        }
        classify_token_noted(s).map(AlgorithmClassification::of_alias)
    };
    token
        .char_indices()
        .skip(1)
        .find_map(|(at, _)| hybrid_of(part(&token[..at])?, part(&token[at..])?))
}

/// A hybrid named as two mentions side by side at the start of `tokens`,
/// beginning with `first` (`span` tokens long): a classical and a
/// post-quantum algorithm in either order ("X25519 ML-KEM-768",
/// "ML-KEM-768 X25519"), the curve of an unsized ECDH or ECDSA read from
/// the token after it ("ECDH P-384 ML-KEM-1024"). Returns the hybrid and
/// the tokens it spans.
fn adjacent_hybrid(
    first: &AlgorithmClassification,
    span: usize,
    tokens: &[&str],
    guarded: bool,
) -> Option<(AlgorithmClassification, usize)> {
    use AlgorithmClass as C;
    // The single algorithm starting at token `at`, and its length.
    let primitive_at = |at: usize| match full_hit(tokens.get(at..)?, guarded) {
        Some((NameHit::Primitive(cls), len)) if cls.class != C::Hybrid => Some((cls, len)),
        _ => None,
    };
    // The token after the word that joins the two parts, when one is at
    // `at` ("X25519 with ML-KEM-768", "ECDH P-384 plus ML-KEM-1024"), as the
    // glued "X25519withML-KEM-768" joins them. "And" does not: it also
    // lists algorithms that are used apart.
    let past_connector = |at: usize| {
        let joined = matches!(tokens.get(at).copied(), Some("WITH" | "PLUS"));
        at + usize::from(joined)
    };
    // A classical part ending at token `end`, sized by the curve named next.
    let with_curve = |cls: AlgorithmClassification, end: usize| {
        if cls.parameter.is_none()
            && matches!(cls.family.as_deref(), Some("ECDH" | "ECDSA" | "EC"))
            && let Some((curve, len)) = primitive_at(end)
            && curve.family.as_deref() == Some("EC")
            && curve.parameter.is_some()
        {
            let sized = AlgorithmClassification {
                parameter: curve.parameter,
                ..cls
            };
            return (sized, end + len);
        }
        (cls, end)
    };
    match first.class {
        C::ClassicalQuantumVulnerable => {
            let (classical, end) = with_curve(first.clone(), span);
            let end = past_connector(end);
            let (pq, len) = primitive_at(end)?;
            Some((hybrid_of(classical, pq)?, end + len))
        }
        C::PostQuantum(_) => {
            let at = past_connector(span);
            let (classical, len) = primitive_at(at)?;
            let (classical, end) = with_curve(classical, at + len);
            Some((hybrid_of(classical, first.clone())?, end))
        }
        _ => None,
    }
}

/// Extract every recognizable algorithm mention from a free-form name using
/// word-boundary token matching (never bare substrings). Used for cipher-suite
/// names ("`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`") and as the guarded
/// name-based fallback for assets without `algorithmFamily`/OID.
///
/// Tokens are split on any non-alphanumeric character (keeping `+` for
/// "SPHINCS+", but not between two names: "X25519+ML-KEM-768"); spans of up
/// to three adjacent tokens are joined with `-` and matched longest-first,
/// so "ML KEM 1024" and "AES 128" resolve as units. Unrecognized tokens
/// (GCM, CBC, TLS, WITH, …) are simply skipped. A keyed construction joins
/// the primitive right after it ("HMAC-SHA-384", "PBKDF2WithHmacSHA256")
/// or, failing that, right before it ("AES-128-CMAC"); JCA
/// `<digest>with<signature>` names are split at their glued `with`
/// ("SHA256withRSA"). A PQ/T hybrid is one mention
/// ([`AlgorithmClass::Hybrid`]): a registered name ("X25519MLKEM768",
/// "mlkem768x25519-sha256", "id-MLDSA87-ECDSA-P384-SHA512"), the two parts
/// glued together, or a classical and a post-quantum algorithm named side by
/// side ("X25519-ML-KEM-768", "p384_mldsa65").
#[must_use]
pub fn classify_algorithm_names(name: &str) -> Vec<AlgorithmClassification> {
    classify_names_impl(name, false)
}

/// Like [`classify_algorithm_names`], but drops the riskiest bare aliases
/// ("SEED", "EC"/"ECC") that collide with everyday words — "seed-expander"
/// is a DRBG utility, not the SEED block cipher, and "ec2" is not elliptic
/// curve crypto. Used for the name-only fallback and raw bom-ref scans,
/// where no structured identity backs the token; declared `algorithmFamily`
/// strings and cipher-suite names (where bare "SEED" really is the cipher)
/// keep the full alias table.
#[must_use]
pub fn classify_algorithm_names_guarded(name: &str) -> Vec<AlgorithmClassification> {
    classify_names_impl(name, true)
}

/// Whether a matched token span is too generic to trust in unstructured
/// text: the bare SEED / EC / ECC / RABBIT / OPAQUE / PACE / SAE aliases
/// (with or without a trailing size digit run) collide with non-crypto
/// words.
fn is_overgeneric_span(span: &str) -> bool {
    let base = span
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .trim_end_matches('-');
    // A bare "ECP" (no group size) is too generic to read as the IKE group,
    // a bare "HC" as the eSTREAM cipher, and a bare "BIKE" (no level) as
    // the KEM.
    matches!(
        base,
        "SEED" | "EC" | "ECC" | "RABBIT" | "OPAQUE" | "PACE" | "SAE"
    ) || matches!(span, "ECP" | "HC" | "BIKE")
}

fn classify_names_impl(name: &str, guarded: bool) -> Vec<AlgorithmClassification> {
    let upper = name.to_uppercase();
    classify_jca_name(&upper, guarded).unwrap_or_else(|| scan_names(&upper, guarded))
}

/// The mentions in a JCA-style `<digest>with<signature>` name —
/// "SHA256withRSA", "SHA3-256withECDSA", "SHA512/256withRSA/PSS",
/// "NONEwithRSA" — or `None` when `upper` has no `WITH` glued between a
/// recognized name (or NONE) and the next name. Cipher-suite names
/// separate it (`_WITH_`), and in "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
/// it follows a padding scheme, not a digest.
///
/// Such a name is judged by its weaker part: a broken part decides, and so
/// does a classical (quantum-vulnerable) one ("ECDHwithSHA256KDF") unless a
/// post-quantum part is present too. A classical part beside a post-quantum
/// one is the hybrid they make together ("X25519withML-KEM-768"). A
/// post-quantum signature would hide behind its digest, so such names stay
/// unclassified (fail closed), as do pairs that make no single hybrid and a
/// digest beside a signature that is not recognized. A KDF named with its
/// PRF ("PBKDF2WithHmacSHA256") is the construction built on the PRF's
/// hash.
fn classify_jca_name(upper: &str, guarded: bool) -> Option<Vec<AlgorithmClassification>> {
    use AlgorithmClass as C;
    let bytes = upper.as_bytes();
    let at = upper.match_indices("WITH").map(|(at, _)| at).find(|&at| {
        at > 0
            && bytes[at - 1].is_ascii_alphanumeric()
            && bytes.get(at + 4).is_some_and(u8::is_ascii_alphanumeric)
    })?;
    let (left, right) = (&upper[..at], &upper[at + 4..]);
    // The digest ends right at the `with`: the last one to three tokens
    // before it form one recognized name, or say NONE.
    let tokens = name_tokens(left);
    let n = tokens.len();
    let digest_at_with = tokens.last() == Some(&"NONE")
        || (1..=3.min(n)).any(|span| {
            longest_hit(&tokens[n - span..], guarded).is_some_and(|(_, len)| len == span)
        });
    if !digest_at_with {
        return None;
    }
    let digest = scan_names(left, guarded);
    if !digest.is_empty()
        && digest
            .iter()
            .all(|m| m.family.is_none() && m.construction.is_some())
    {
        return Some(scan_names(&format!("{left} {right}"), guarded));
    }
    let mut parts = digest;
    for m in scan_names(right, guarded) {
        push_unique(&mut parts, m);
    }
    let broken = parts.iter().any(|m| m.class == C::Broken);
    let classical = parts
        .iter()
        .any(|m| m.class == C::ClassicalQuantumVulnerable);
    let post_quantum = parts.iter().any(|m| matches!(m.class, C::PostQuantum(_)));
    if broken || (classical && !post_quantum) {
        return Some(parts);
    }
    // Read across the `with`, the two parts must make exactly one hybrid.
    if classical && post_quantum {
        let joined = scan_names(&format!("{left} {right}"), guarded);
        if let [hybrid] = joined.as_slice()
            && hybrid.class == C::Hybrid
        {
            return Some(joined);
        }
    }
    Some(Vec::new())
}

/// One recognized token span: a primitive, or a keyed construction waiting
/// for the primitive it is built on.
enum NameHit {
    Primitive(AlgorithmClassification),
    Construction(&'static str),
}

/// The longest recognized span (up to three tokens) at the start of
/// `tokens`, with its length. A registered hybrid name, up to five tokens
/// long ("ID-MLDSA87-ECDSA-P384-SHA512"), is tried first, and a token that
/// names nothing on its own may still glue a hybrid's two parts together
/// ("X25519MLKEM768").
fn longest_hit(tokens: &[&str], guarded: bool) -> Option<(NameHit, usize)> {
    let first = *tokens.first()?;
    for span in (1..=5.min(tokens.len())).rev() {
        let joined = tokens[..span].join("-");
        if let Some(cls) = registered_hybrid(&joined) {
            return Some((NameHit::Primitive(cls), span));
        }
        // A parameter set of more tokens than the spans below hold
        // ("NTRU-HPS-2048-509").
        if span > 3
            && let Some((family, set)) = other_kem_parameter_set(&joined)
        {
            let cls = AlgorithmClassification::primitive(family, Some(set));
            return Some((NameHit::Primitive(cls), span));
        }
    }
    for span in (1..=3.min(tokens.len())).rev() {
        let joined = tokens[..span].join("-");
        if let Some(construction) = construction_alias(&joined) {
            return Some((NameHit::Construction(construction), span));
        }
        if let Some(hit) = classify_token_noted(&joined) {
            if guarded && is_overgeneric_span(&joined) {
                continue;
            }
            let cls = AlgorithmClassification::of_alias(hit);
            return Some((NameHit::Primitive(cls), span));
        }
    }
    concatenated_hybrid(first, guarded).map(|cls| (NameHit::Primitive(cls), 1))
}

/// [`longest_hit`], read as far as the mention goes:
///
/// - the pre-hash form named with a separate "Hash" ("Hash-ML-DSA-87",
///   "id-hash-ml-dsa-87-with-sha512"), and the digest it is named with;
/// - the parameter set that follows a hash-based signature scheme
///   ("SLH-DSA-SHA2-128s", "LMS_SHA256_M32_H10", "XMSS-SHA2_10_256"). The
///   hash function in it is part of the set, not an algorithm of its own:
///   read apart, "SLH-DSA-SHA2-128s" was judged as an unsized SHA-2.
fn full_hit(tokens: &[&str], guarded: bool) -> Option<(NameHit, usize)> {
    use AlgorithmClass::PostQuantum as Pq;
    let (mut cls, mut span) = match tokens.split_first() {
        Some((&"HASH", rest)) => match longest_hit(rest, guarded) {
            Some((NameHit::Primitive(mut cls), span))
                if cls.variant.is_none()
                    && matches!(cls.class, Pq(PqcKind::MlDsa | PqcKind::SlhDsa)) =>
            {
                cls.variant = Some(AlgorithmVariant::PreHash);
                (cls, span + 1)
            }
            _ => return longest_hit(tokens, guarded),
        },
        _ => match longest_hit(tokens, guarded)? {
            (NameHit::Primitive(cls), span) => (cls, span),
            construction => return Some(construction),
        },
    };
    let rest = &tokens[span..];
    // ECDSA or ECDH with the curve named next is one algorithm over that
    // curve ("ECDSA-P384", "ECDH secp384r1"), as when the curve is in its
    // own field: not an algorithm of no stated curve beside a curve of no
    // stated use. A finite-field Diffie-Hellman with its group named next
    // is likewise one algorithm of that group's size ("FFDHE-ffdhe3072").
    let sized_by = match cls.family.as_deref() {
        Some("ECDSA" | "ECDH") => Some("EC"),
        Some("DH") => Some("DH"),
        _ => None,
    };
    if cls.parameter.is_none()
        && let Some(sized_by) = sized_by
        && let Some((NameHit::Primitive(next), len)) = longest_hit(rest, guarded)
        && next.family.as_deref() == Some(sized_by)
        && next.parameter.is_some()
    {
        cls.parameter = next.parameter;
        span += len;
    }
    let rest = &tokens[span..];
    // An RSA scheme is sized by the key length its name ends with. The
    // digest in between stays a mention of its own.
    if cls.parameter.is_none() && cls.family.as_deref() == Some("RSA") {
        cls.parameter = rsa_key_length_at_end(rest);
    }
    if let Pq(kind) = cls.class {
        let hash_based = matches!(
            kind,
            PqcKind::SlhDsa | PqcKind::Lms | PqcKind::Hss | PqcKind::Xmss | PqcKind::XmssMt
        );
        if hash_based
            && cls.parameter.is_none()
            && let Some((parameter, len)) = parameter_set_after(kind, rest, guarded)
        {
            cls.parameter = Some(parameter);
            span += len;
        }
        // The digest a pre-hash form is named with is part of its name
        // ("HashML-DSA-87-SHA512", "HashSLH-DSA-SHA2-128s-SHA256").
        if cls.variant == Some(AlgorithmVariant::PreHash) {
            span += digest_after(&tokens[span..], guarded);
        }
    }
    Some((NameHit::Primitive(cls), span))
}

/// The key length an RSA scheme's name ends with, when only the scheme's
/// own parameters stand between the scheme and it. CycloneDX names the
/// schemes "RSA-PKCS1-1.5[-{digestAlgorithm}][-{keyLength}]",
/// "RSA-PSS[-{digestAlgorithm}][-{saltLength}][-{keyLength}]" and
/// "RSA-OAEP[-{hashAlgorithm}][-{maskGenAlgorithm}][-{keyLength}]".
///
/// A modulus is 512 bits or more, which keeps a salt length ("-32") and a
/// digest size ("RSA-PSS-SHA3-384") from being read as one; a number
/// right after a hash named without its size is that hash's size
/// ("RSA-SHA-512").
fn rsa_key_length_at_end(rest: &[&str]) -> Option<String> {
    let is_number = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let is_unsized_hash = |t: &str| matches!(t, "SHA" | "SHA2" | "SHA3" | "SHAKE" | "KECCAK");
    let is_digest = |t: &str| {
        classify_token_noted(t).is_some_and(|(family, _, _)| {
            matches!(family, "SHA-1" | "SHA-2" | "SHA-3" | "MD2" | "MD4" | "MD5")
        })
    };
    let (last, between) = rest.split_last()?;
    if !is_number(last) || !(512..=16384).contains(&last.parse::<u32>().ok()?) {
        return None;
    }
    if between.last().is_some_and(|t| is_unsized_hash(t)) {
        return None;
    }
    between
        .iter()
        .all(|t| {
            is_number(t)
                || is_unsized_hash(t)
                || matches!(*t, "V1" | "V15" | "V2" | "MGF1" | "WITH")
                || is_digest(t)
        })
        .then(|| (*last).to_string())
}

/// The length of the hash function named at the start of `tokens`, after
/// an optional "WITH": the tokens of one SHA-2 or SHA-3 mention, or 0.
fn digest_after(tokens: &[&str], guarded: bool) -> usize {
    let with = usize::from(tokens.first() == Some(&"WITH"));
    match longest_hit(&tokens[with..], guarded) {
        Some((NameHit::Primitive(hash), len))
            if matches!(hash.class, AlgorithmClass::Sha2 | AlgorithmClass::Sha3)
                && hash.construction.is_none() =>
        {
            with + len
        }
        _ => 0,
    }
}

/// The parameter set named right after a hash-based signature scheme, and
/// the tokens it spans: its hash function, then its sizes ("SHA2", "128S";
/// "SHA256", "M32", "H10"; "SHA2", "20", "2", "256"). SLH-DSA may give the
/// size alone ("128s"). The set is returned with its tokens joined by `_`.
fn parameter_set_after(kind: PqcKind, tokens: &[&str], guarded: bool) -> Option<(String, usize)> {
    let is_size = |t: &str| {
        let digits = t.bytes().take_while(u8::is_ascii_digit).count();
        match &t.as_bytes()[digits..] {
            [] => digits > 0,
            [b'S' | b'F'] => digits > 0,
            _ => false,
        }
    };
    let is_field = |t: &str| {
        is_size(t)
            || matches!(t, "ROBUST" | "SIMPLE")
            || (t.len() > 1
                && matches!(t.as_bytes()[0], b'M' | b'H' | b'N' | b'W')
                && t[1..].bytes().all(|b| b.is_ascii_digit()))
    };
    let mut len = digest_after(tokens, guarded);
    if len == 0 {
        // Round-3 SPHINCS+ also ran over Haraka, which is no alias.
        let named = tokens.first() == Some(&"HARAKA");
        let sized = kind == PqcKind::SlhDsa && tokens.first().is_some_and(|t| is_size(t));
        if !named && !sized {
            return None;
        }
        len = usize::from(named);
    }
    let fields = tokens[len..]
        .iter()
        .take(4)
        .take_while(|t| is_field(t))
        .count();
    len += fields;
    let start = usize::from(tokens.first() == Some(&"WITH"));
    let set = &tokens[start..len];
    // As the standards spell them: "SHA2-128s" (FIPS 205), "SHA2_10_256"
    // (RFC 8391), "SHA256_M32_H10" (RFC 8554).
    let spelled = if kind == PqcKind::SlhDsa {
        set.iter()
            .map(|t| {
                let digits = t.bytes().take_while(u8::is_ascii_digit).count();
                if digits > 0 {
                    t.to_ascii_lowercase()
                } else {
                    (*t).to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("-")
    } else {
        set.join("_")
    };
    Some((spelled, len))
}

/// The next mention at the start of `tokens`: the longest recognized span,
/// joined with the mentions right after it when together they name a PQ/T
/// hybrid ("X25519-ML-KEM-768", "ECDH_P384_ML_KEM_1024").
fn next_hit(tokens: &[&str], guarded: bool) -> Option<(NameHit, usize)> {
    let (hit, span) = full_hit(tokens, guarded)?;
    if let NameHit::Primitive(first) = &hit
        && let Some((hybrid, len)) = adjacent_hybrid(first, span, tokens, guarded)
    {
        return Some((NameHit::Primitive(hybrid), len));
    }
    Some((hit, span))
}

/// Split a JCA `Mac` name glued to its hash ("HMACSHA256", from
/// "HmacSHA256") into the tokens HMAC and SHA256.
fn split_glued_hmac(token: &str) -> impl Iterator<Item = &str> {
    let (head, tail) = match token.strip_prefix("HMAC") {
        Some(rest) if !rest.is_empty() => (&token[..4], Some(rest)),
        _ => (token, None),
    };
    std::iter::once(head).chain(tail)
}

/// Push `cls` unless it is already listed; returns its index.
fn push_unique(out: &mut Vec<AlgorithmClassification>, cls: AlgorithmClassification) -> usize {
    out.iter().position(|c| *c == cls).unwrap_or_else(|| {
        out.push(cls);
        out.len() - 1
    })
}

/// The tokens of an uppercased name: split on any non-alphanumeric
/// character but `+`, and on a `+` between two names ("X25519+MLKEM768";
/// "SPHINCS+" keeps its trailing one), with glued JCA `Mac` names split too.
/// A `+` standing alone joins two names ("X25519 + ML-KEM-768") and is no
/// token.
fn name_tokens(upper: &str) -> Vec<&str> {
    // The numbers of an object identifier in the name are no sizes:
    // "sha512-rsa@1.2.840.113549.1.1.13" is not a one-bit RSA key.
    let oids = oid_ranges(upper);
    let start = upper.as_ptr() as usize;
    upper
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+'))
        .filter(|t| !t.bytes().all(|b| b == b'+'))
        .filter(|t| {
            let at = t.as_ptr() as usize - start;
            // The ranges are in order: only the last one that starts at or
            // before the token can hold it.
            let after = oids.partition_point(|oid| oid.start <= at);
            !oids[..after].last().is_some_and(|oid| oid.contains(&at))
        })
        .flat_map(split_infix_plus)
        .flat_map(split_glued_hmac)
        .collect()
}

/// The byte ranges of the object identifiers written in `text`: four or
/// more numbers joined by dots ("1.3.101.110", "1.2.840.113549.1.1.13"),
/// not glued to a word. A version ("1.5", "34.10") has fewer.
fn oid_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let starts = bytes[i].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.'));
        if !starts {
            i += 1;
            continue;
        }
        let begin = i;
        let mut arcs = 0;
        loop {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            arcs += 1;
            let more =
                bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit);
            if !more {
                break;
            }
            i += 1;
        }
        if arcs >= 4 {
            ranges.push(begin..i);
        }
    }
    ranges
}

/// Split a token at every `+` that a name follows ("X25519+ML" → "X25519",
/// "ML"), keeping a trailing one ("SPHINCS+").
fn split_infix_plus(token: &str) -> Vec<&str> {
    let bytes = token.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    for (at, &b) in bytes.iter().enumerate() {
        if b == b'+' && at > start && bytes.get(at + 1).is_some_and(u8::is_ascii_alphanumeric) {
            parts.push(&token[start..at]);
            start = at + 1;
        }
    }
    parts.push(&token[start..]);
    parts
}

/// The mentions in an uppercased name, in order (see
/// [`classify_algorithm_names`]).
fn scan_names(upper: &str, guarded: bool) -> Vec<AlgorithmClassification> {
    let tokens = name_tokens(upper);

    let mut out: Vec<AlgorithmClassification> = Vec::new();
    // Constructions waiting for their primitive (outermost first), and the
    // token index where they start.
    let mut pending: Vec<&'static str> = Vec::new();
    let mut pending_at = 0;
    // The last primitive mention: its index in `out`, and the token index
    // just past it.
    let mut last: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < tokens.len() {
        // A pure number can never start an algorithm mention.
        if tokens[i].bytes().all(|b| b.is_ascii_digit()) {
            i += 1;
            continue;
        }
        match next_hit(&tokens[i..], guarded) {
            Some((NameHit::Construction(construction), span)) => {
                if pending.is_empty() {
                    pending_at = i;
                }
                // A construction named twice ("HMAC HMAC-SHA-384") nests
                // nothing.
                if pending.last() != Some(&construction) {
                    pending.push(construction);
                }
                i += span;
            }
            Some((NameHit::Primitive(mut cls), span)) => {
                if pending.last().is_some_and(|c| builds_on(c, &cls)) {
                    cls.construction = Some(pending.join("-"));
                    pending.clear();
                } else {
                    settle_constructions(&mut out, &mut pending, pending_at, last);
                }
                last = Some((push_unique(&mut out, cls), i + span));
                i += span;
            }
            None => {
                // A word that joins a construction to its primitive keeps
                // the construction waiting ("HMAC with SHA-384", "CTR_DRBG
                // using AES-256").
                let joins = !pending.is_empty() && matches!(tokens[i], "WITH" | "USING");
                if !joins {
                    settle_constructions(&mut out, &mut pending, pending_at, last);
                }
                i += 1;
            }
        }
    }
    settle_constructions(&mut out, &mut pending, pending_at, last);
    out
}

/// Settle constructions that no primitive they can be built on followed:
/// they join the primitive right before them when they can be built on it
/// ("AES-128-CMAC", "SHA256-HMAC"), else stand alone, naming no primitive.
fn settle_constructions(
    out: &mut Vec<AlgorithmClassification>,
    pending: &mut Vec<&'static str>,
    pending_at: usize,
    last: Option<(usize, usize)>,
) {
    let Some(&innermost) = pending.last() else {
        return;
    };
    match last {
        Some((index, end))
            if end == pending_at
                && out[index].construction.is_none()
                && builds_on(innermost, &out[index]) =>
        {
            out[index].construction = Some(pending.join("-"));
        }
        _ => {
            push_unique(out, bare_construction(pending));
        }
    }
    pending.clear();
}

/// The most severe classification among `mentions` (first wins on ties),
/// per [`AlgorithmClass::severity_rank`]. Callers that must reduce a
/// multi-algorithm identity ("sha384-rsa-cert-chain") to one verdict use
/// this so the worst algorithm is reported, never whichever token happened
/// to appear first.
#[must_use]
pub fn worst_classification(
    mentions: Vec<AlgorithmClassification>,
) -> Option<AlgorithmClassification> {
    let mut worst: Option<AlgorithmClassification> = None;
    for m in mentions {
        if worst
            .as_ref()
            .is_none_or(|w| m.class.severity_rank() > w.class.severity_rank())
        {
            worst = Some(m);
        }
    }
    worst
}

/// Classify an algorithm OID. Covers the common arcs emitted by real CBOM
/// generators; unknown OIDs return `None` (callers treat as unverifiable,
/// never as compliant).
fn classify_oid(oid: &str) -> Option<(&'static str, Option<String>)> {
    let o = oid.trim();

    // Exact matches first.
    let exact: Option<(&'static str, Option<&'static str>)> = match o {
        "1.3.14.3.2.26" => Some(("SHA-1", None)),
        "1.2.840.113549.2.2" => Some(("MD2", None)),
        "1.2.840.113549.2.4" => Some(("MD4", None)),
        "1.2.840.113549.2.5" => Some(("MD5", None)),
        "1.3.14.3.2.7" => Some(("DES", None)),
        "1.2.840.113549.3.7" => Some(("3DES", None)),
        "1.2.840.113549.3.2" => Some(("RC2", None)),
        "1.2.840.113549.3.4" => Some(("RC4", None)),
        "1.2.840.113549.3.9" => Some(("RC5", None)), // rc5-CBC-PAD, RFC 8018 B.2.4
        "1.2.840.10040.4.1" => Some(("DSA", None)),
        // A signature over a broken digest is judged by that digest, like the
        // JCA names "MD5withRSA" and "SHA1withDSA": md2/md4/md5/sha1With-
        // RSAEncryption (RFC 8017 Appendix C, RFC 2313 §11), id-dsa-with-sha1
        // and ecdsa-with-SHA1 (RFC 3279 §2.2.2, §2.2.3).
        "1.2.840.113549.1.1.2" => Some(("MD2", None)),
        "1.2.840.113549.1.1.3" => Some(("MD4", None)),
        "1.2.840.113549.1.1.4" => Some(("MD5", None)),
        "1.2.840.113549.1.1.5" | "1.2.840.10040.4.3" | "1.2.840.10045.4.1" => Some(("SHA-1", None)),
        // RSASSA-PSS and ECDSA with SHAKE128/256 (RFC 8692 §3).
        "1.3.6.1.5.5.7.6.30" | "1.3.6.1.5.5.7.6.31" => Some(("RSA", None)),
        "1.3.6.1.5.5.7.6.32" | "1.3.6.1.5.5.7.6.33" => Some(("ECDSA", None)),
        // PBES1 with MD2/MD5/SHA-1 and DES/RC2 (RFC 8018 Appendix A.3).
        "1.2.840.113549.1.5.1"
        | "1.2.840.113549.1.5.3"
        | "1.2.840.113549.1.5.4"
        | "1.2.840.113549.1.5.6"
        | "1.2.840.113549.1.5.10"
        | "1.2.840.113549.1.5.11" => Some(("PBES1", None)),
        "1.2.840.113549.1.9.16.3.18" => Some(("CHACHA20", None)), // AEAD, RFC 8103 §3
        "1.3.6.1.4.1.11591.4.11" => Some(("SCRYPT", None)),       // id-scrypt, RFC 7914 §7
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => Some(("DH", None)),
        "1.3.101.110" => Some(("X25519", None)),
        "1.3.101.111" => Some(("X448", None)),
        "1.3.101.112" => Some(("ED25519", None)),
        "1.3.101.113" => Some(("ED448", None)),
        // NIST hash algorithm arc (2.16.840.1.101.3.4.2.*).
        "2.16.840.1.101.3.4.2.1" => Some(("SHA-2", Some("256"))),
        "2.16.840.1.101.3.4.2.2" => Some(("SHA-2", Some("384"))),
        "2.16.840.1.101.3.4.2.3" => Some(("SHA-2", Some("512"))),
        "2.16.840.1.101.3.4.2.4" => Some(("SHA-2", Some("224"))),
        "2.16.840.1.101.3.4.2.5" => Some(("SHA-2", Some("224"))), // SHA-512/224
        "2.16.840.1.101.3.4.2.6" => Some(("SHA-2", Some("256"))), // SHA-512/256
        "2.16.840.1.101.3.4.2.7" => Some(("SHA-3", Some("224"))),
        "2.16.840.1.101.3.4.2.8" => Some(("SHA-3", Some("256"))),
        "2.16.840.1.101.3.4.2.9" => Some(("SHA-3", Some("384"))),
        "2.16.840.1.101.3.4.2.10" => Some(("SHA-3", Some("512"))),
        "2.16.840.1.101.3.4.2.11" | "2.16.840.1.101.3.4.2.12" => Some(("SHA-3", None)), // SHAKE
        // KMAC: id-KmacWithSHAKE128/256 (RFC 8702 §2) and the KMAC KDFs
        // id-kmac128/256 (RFC 9688 §5.2).
        "2.16.840.1.101.3.4.2.19" | "2.16.840.1.101.3.4.2.21" => Some(("KMAC", Some("128"))),
        "2.16.840.1.101.3.4.2.20" | "2.16.840.1.101.3.4.2.22" => Some(("KMAC", Some("256"))),
        // SP 800-208 / RFC 8708 stateful hash-based signatures, and the
        // identifiers RFC 9802 (sections 4.2 and 4.3) gives XMSS and
        // XMSS^MT in X.509: id-alg-xmss-hashsig and id-alg-xmssmt-hashsig.
        "1.2.840.113549.1.9.16.3.17" => Some(("LMS", None)), // id-alg-hss-lms-hashsig
        "0.4.0.127.0.15.1.1.13.0" | "1.3.6.1.5.5.7.6.34" => Some(("XMSS", None)),
        "1.3.6.1.5.5.7.6.35" => Some(("XMSS^MT", None)),
        _ => None,
    };
    if let Some((family, param)) = exact {
        return Some((family, param.map(str::to_string)));
    }

    // RSA arc: 1.2.840.113549.1.1.* (rsaEncryption, *WithRSAEncryption, PSS, OAEP).
    if o.starts_with("1.2.840.113549.1.1.") {
        return Some(("RSA", None));
    }
    // ANSI X9.62 elliptic-curve arc: keys, curves, and ECDSA signatures.
    if o.starts_with("1.2.840.10045.4.") {
        return Some(("ECDSA", None));
    }
    if o.starts_with("1.2.840.10045.") {
        return Some(("EC", None));
    }
    // SECG named curves (secp256k1, secp384r1, ...).
    if o.starts_with("1.3.132.") {
        return Some(("EC", None));
    }
    // NIST AES arc: 2.16.840.1.101.3.4.1.<n> — n encodes the key size.
    if let Some(rest) = o.strip_prefix("2.16.840.1.101.3.4.1.")
        && let Ok(n) = rest.parse::<u32>()
    {
        let bits = match n {
            1..=10 => Some("128"),
            21..=30 => Some("192"),
            41..=50 => Some("256"),
            _ => None,
        };
        return Some(("AES", bits.map(str::to_string)));
    }
    // NIST KEM arc: 2.16.840.1.101.3.4.4.<n> (ML-KEM-512/768/1024).
    if let Some(rest) = o.strip_prefix("2.16.840.1.101.3.4.4.")
        && let Ok(n) = rest.parse::<u32>()
    {
        // The registry has three: an arc beyond them names no ML-KEM
        // parameter set, and so no algorithm that can be judged.
        let param = match n {
            1 => "512",
            2 => "768",
            3 => "1024",
            _ => return None,
        };
        return Some(("ML-KEM", Some(param.to_string())));
    }
    // NIST signature-algorithm arc: 2.16.840.1.101.3.4.3.<n>.
    if let Some(rest) = o.strip_prefix("2.16.840.1.101.3.4.3.")
        && let Ok(n) = rest.parse::<u32>()
    {
        return match n {
            1..=8 => Some(("DSA", None)),    // dsa-with-sha2/sha3
            9..=12 => Some(("ECDSA", None)), // ecdsa-with-sha3
            13..=16 => Some(("RSA", None)),  // rsassa-pkcs1 with sha3
            17 => Some(("ML-DSA", Some("44".to_string()))),
            18 => Some(("ML-DSA", Some("65".to_string()))),
            19 => Some(("ML-DSA", Some("87".to_string()))),
            // Per the NIST CSOR registry only 20–31 are SLH-DSA parameter
            // sets; 32–34 are id-hash-ml-dsa-44/65/87-with-sha512 (pre-hash
            // ML-DSA, FIPS 204) and 35–46 the pre-hash SLH-DSA variants.
            // Both SLH-DSA runs list the twelve sets in the same order
            // (RFC 9909 section 3).
            20..=31 => Some(("SLH-DSA", slh_dsa_set(n - 20))),
            32 => Some(("ML-DSA", Some("44".to_string()))),
            33 => Some(("ML-DSA", Some("65".to_string()))),
            34 => Some(("ML-DSA", Some("87".to_string()))),
            35..=46 => Some(("SLH-DSA", slh_dsa_set(n - 35))),
            _ => None,
        };
    }
    // Chinese SM arcs (GM/T 0006): SM2 EC signature/KEX, SM3 hash, SM4
    // block cipher — SM2 is elliptic-curve crypto broken by Shor's
    // algorithm, exactly like ECDSA.
    if o == "1.2.156.10197.1.301" || o.starts_with("1.2.156.10197.1.301.") {
        return Some(("SM2", None));
    }
    if o == "1.2.156.10197.1.401" || o.starts_with("1.2.156.10197.1.401.") {
        return Some(("SM3", None));
    }
    if o == "1.2.156.10197.1.104" || o.starts_with("1.2.156.10197.1.104.") {
        return Some(("SM4", None));
    }
    // Russian GOST R 34.10 (quantum-vulnerable EC signature): 34.10-94/2001
    // keys and signatures plus the 34.10-2012 key (1.2.643.7.1.1.1.*) and
    // signature (1.2.643.7.1.1.3.*) arcs, and the curve parameter sets:
    // CryptoPro signing (.35.*) and exchange (.36.*) sets (RFC 4357 §10.1,
    // §10.8) and the TC26 sets (RFC 7836 §5.1.1, §5.2.1).
    if matches!(
        o,
        "1.2.643.2.2.19" | "1.2.643.2.2.20" | "1.2.643.2.2.3" | "1.2.643.2.2.4"
    ) || o.starts_with("1.2.643.7.1.1.1.")
        || o.starts_with("1.2.643.7.1.1.3.")
        || o.starts_with("1.2.643.2.2.35.")
        || o.starts_with("1.2.643.2.2.36.")
        || o.starts_with("1.2.643.7.1.2.1.")
    {
        return Some(("GOST-R-34.10", None));
    }
    // GOST R 34.11 hashes (34.11-94 and the 34.11-2012 "Streebog" arc).
    if o == "1.2.643.2.2.9" || o.starts_with("1.2.643.7.1.1.2.") {
        return Some(("GOST-R-34.11", None));
    }
    // Brainpool named-curve arc (RFC 5639): classical EC crypto.
    if o.starts_with("1.3.36.3.3.2.8.1.") {
        return Some(("EC", None));
    }

    None
}

/// Classify an OID that names a keyed construction: HMAC over SHA-1 and
/// SHA-2 (RFC 8018 Appendix B.1.1–B.1.2, RFC 3370 §6.1) and SHA-3 (RFC 9688
/// §4), HKDF over SHA-2 (RFC 8619 §2) and SHA-3 (RFC 9688 §5.1), and
/// AES-GMAC (RFC 9044 §3.1). PBKDF2, PBES2 and PBMAC1 (RFC 8018 Appendix
/// A.2, A.4, A.5) carry their PRF and cipher in the algorithm parameters,
/// which a CBOM does not record, so their OIDs name no primitive.
fn classify_construction_oid(oid: &str) -> Option<AlgorithmClassification> {
    type Primitive = Option<(&'static str, Option<&'static str>)>;
    let (construction, primitive): (&'static str, Primitive) = match oid.trim() {
        "1.2.840.113549.2.7" | "1.3.6.1.5.5.8.1.2" => ("HMAC", Some(("SHA-1", None))),
        // hmacWithSHA512-224 / -256 by their truncated output size.
        "1.2.840.113549.2.8" | "1.2.840.113549.2.12" => ("HMAC", Some(("SHA-2", Some("224")))),
        "1.2.840.113549.2.9" | "1.2.840.113549.2.13" => ("HMAC", Some(("SHA-2", Some("256")))),
        "1.2.840.113549.2.10" => ("HMAC", Some(("SHA-2", Some("384")))),
        "1.2.840.113549.2.11" => ("HMAC", Some(("SHA-2", Some("512")))),
        "2.16.840.1.101.3.4.2.13" => ("HMAC", Some(("SHA-3", Some("224")))),
        "2.16.840.1.101.3.4.2.14" => ("HMAC", Some(("SHA-3", Some("256")))),
        "2.16.840.1.101.3.4.2.15" => ("HMAC", Some(("SHA-3", Some("384")))),
        "2.16.840.1.101.3.4.2.16" => ("HMAC", Some(("SHA-3", Some("512")))),
        "1.2.840.113549.1.9.16.3.28" => ("HKDF", Some(("SHA-2", Some("256")))),
        "1.2.840.113549.1.9.16.3.29" => ("HKDF", Some(("SHA-2", Some("384")))),
        "1.2.840.113549.1.9.16.3.30" => ("HKDF", Some(("SHA-2", Some("512")))),
        "1.2.840.113549.1.9.16.3.32" => ("HKDF", Some(("SHA-3", Some("224")))),
        "1.2.840.113549.1.9.16.3.33" => ("HKDF", Some(("SHA-3", Some("256")))),
        "1.2.840.113549.1.9.16.3.34" => ("HKDF", Some(("SHA-3", Some("384")))),
        "1.2.840.113549.1.9.16.3.35" => ("HKDF", Some(("SHA-3", Some("512")))),
        "2.16.840.1.101.3.4.1.9" => ("GMAC", Some(("AES", Some("128")))),
        "2.16.840.1.101.3.4.1.29" => ("GMAC", Some(("AES", Some("192")))),
        "2.16.840.1.101.3.4.1.49" => ("GMAC", Some(("AES", Some("256")))),
        "1.2.840.113549.1.5.12" => ("PBKDF2", None),
        "1.2.840.113549.1.5.13" => ("PBES2", None),
        "1.2.840.113549.1.5.14" => ("PBMAC1", None),
        _ => return None,
    };
    Some(match primitive {
        Some((family, size)) => AlgorithmClassification {
            construction: Some(construction.to_string()),
            ..AlgorithmClassification::primitive(family, size.map(str::to_string))
        },
        None => bare_construction(&[construction]),
    })
}

/// The classification an OID names: a composite (a hybrid), a keyed
/// construction, else a primitive.
fn oid_classification(oid: &str) -> Option<AlgorithmClassification> {
    composite_oid(oid)
        .or_else(|| x_wing_oid(oid))
        .or_else(|| classify_construction_oid(oid))
        .or_else(|| {
            classify_oid(oid).map(|(family, parameter)| AlgorithmClassification {
                variant: pre_hash_oid(oid).then_some(AlgorithmVariant::PreHash),
                ..AlgorithmClassification::primitive(family, parameter)
            })
        })
}

/// The SLH-DSA parameter set at `index` of the order in which the NIST
/// signature arc lists the twelve (RFC 9909 section 3): SHA2 before SHAKE,
/// by security level, small before fast.
fn slh_dsa_set(index: u32) -> Option<String> {
    const SIZES: [&str; 6] = ["128s", "128f", "192s", "192f", "256s", "256f"];
    let function = match index / 6 {
        0 => "SHA2",
        1 => "SHAKE",
        _ => return None,
    };
    Some(format!("{function}-{}", SIZES[(index % 6) as usize]))
}

/// Whether an OID of the NIST signature arc names a pre-hash form:
/// id-hash-ml-dsa-44/65/87-with-sha512 (32–34) and the twelve
/// id-hash-slh-dsa-* (35–46), per the NIST CSOR registry.
fn pre_hash_oid(oid: &str) -> bool {
    oid.trim()
        .strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|arc| arc.parse::<u32>().ok())
        .is_some_and(|arc| (32..=46).contains(&arc))
}

/// Classify a cryptographic algorithm from whatever identity a CBOM provides.
///
/// Sources are consulted in decreasing order of authority:
///
/// 1. `family` (CycloneDX 1.7 `algorithmFamily`), normalized through the
///    alias table (case, `_`/` `/`/` separators, "SHA1"→"SHA-1",
///    "TDES"→"3DES", "Kyber"→"ML-KEM", …) with trailing sizes extracted
///    ("ML-KEM-768" → ML-KEM + 768). A bare "SHA" family accompanied by a
///    SHA-2 digest size in `parameter_set` reads as SHA-2 of that size
///    (bare "SHA" means SHA-1 only in cipher-suite context).
/// 2. `oid` (CycloneDX 1.6+ `cryptoProperties.oid`) via [`classify_oid`],
///    or [`classify_construction_oid`] for HMAC/HKDF/GMAC/PBKDF2 OIDs, or
///    a composite ML-DSA or ML-KEM OID (an [`AlgorithmClass::Hybrid`]).
/// 3. A declared-but-unrecognized `family` string is token-scanned as a
///    last resort ("DES-CBC", "AES-128-CBC", "RSA/ECB/PKCS1Padding"), and
///    the most severe mention wins — a mode/padding-qualified family must
///    not silently classify as Unknown. A keyed-construction family
///    ("HMAC", "HKDF", "CMAC", "PBKDF2", …) lands here too and takes its
///    primitive from `parameter_set` or `name` ("HMAC" + "SHA-384"); with
///    neither it stays a construction that names no primitive. A hybrid
///    family ("X25519MLKEM768") classifies here as that hybrid.
/// 4. `elliptic_curve` (CycloneDX 1.7 `ellipticCurve`, or the 1.6 `curve`
///    it deprecates): any named curve marks the asset as classical
///    elliptic-curve crypto.
/// 5. `name`: word-boundary token matching via
///    [`classify_algorithm_names_guarded`], used **only** when both
///    `family` and `oid` are absent — bounding false positives to assets
///    that carry no structured identity at all. The most severe mention
///    wins ("sha384-rsa-signature" is RSA, not SHA-384). Callers should
///    only pass names of components that actually have `crypto_properties`.
///
/// The explicit `parameter_set` (CycloneDX `parameterSetIdentifier`) fills the
/// parameter when the identity source did not carry one; failing that, the
/// component name is mined for a size of the same family ("AES" + name
/// "AES-256-GCM" → 256).
///
/// When the fields name different algorithms, the classification is the
/// most severe of their readings, not the most authoritative one: see
/// [`classify_algorithm_identity`], which also returns the contradiction. The CycloneDX `primitive` field is deliberately not
/// used for classification — it cannot distinguish, say, ML-DSA from ECDSA,
/// and callers that need primitive-based decisions (symmetric-vs-asymmetric
/// severity) already have it.
#[must_use]
pub fn classify_algorithm(
    family: Option<&str>,
    name: Option<&str>,
    oid: Option<&str>,
    parameter_set: Option<&str>,
    elliptic_curve: Option<&str>,
) -> AlgorithmClassification {
    classify_algorithm_identity(family, name, oid, parameter_set, elliptic_curve).classification
}

/// The field of a CBOM algorithm asset a reading of its identity comes
/// from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdentitySource {
    /// `algorithmFamily`.
    Family,
    /// `oid`.
    Oid,
    /// `ellipticCurve` (or the `curve` it deprecates).
    Curve,
    /// The component name.
    Name,
}

impl IdentitySource {
    /// The name of the field, as CycloneDX spells it.
    #[must_use]
    pub const fn field(self) -> &'static str {
        match self {
            Self::Family => "algorithmFamily",
            Self::Oid => "oid",
            Self::Curve => "ellipticCurve",
            Self::Name => "name",
        }
    }
}

/// The fields of one algorithm asset naming different algorithms: the
/// family "ML-DSA" on an asset named "RSA-2048", an RSA OID beside the
/// family "ML-KEM", the name "ML-KEM-768" beside the parameter set 1024.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityConflict {
    /// What each field names, in the order of authority
    /// [`classify_algorithm`] gives the fields.
    pub readings: Vec<(IdentitySource, AlgorithmClassification)>,
}

impl IdentityConflict {
    /// The readings as a phrase: "algorithmFamily names ML-DSA-87, name
    /// names RSA-2048".
    #[must_use]
    pub fn describe(&self) -> String {
        self.readings
            .iter()
            .map(|(source, cls)| format!("{} names {}", source.field(), cls.label()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What a CBOM says an algorithm asset is: its classification, and the
/// contradiction between its fields when they name different algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmIdentity {
    /// The classification: of a consistent asset, the reading of its most
    /// authoritative field; of a contradictory one, the most severe reading
    /// ([`AlgorithmClass::severity_rank`]), so that a classical or broken
    /// algorithm cannot hide behind a field that names an approved one.
    pub classification: AlgorithmClassification,
    /// The contradiction, if the fields name different algorithms.
    pub conflict: Option<IdentityConflict>,
}

/// [`classify_algorithm`], with the contradiction between the asset's
/// fields when they name different algorithms.
///
/// Each field that names an algorithm is read on its own: the family (with
/// the parameter set), the OID, the elliptic curve, and the name when the
/// name is nothing but one algorithm ("RSA-2048", "ML-KEM-768",
/// "AES-128-GCM"; a descriptive name such as "key exchange" or "RSA key
/// for the legacy API" is no reading). Two readings agree when they name
/// one family, or one names what the other is an instance of (a curve and
/// ECDSA, X25519 and ECDH, a hybrid and one of its parts), and state no
/// two different sizes.
///
/// A name or OID that names the same family more exactly completes the
/// classification instead of contradicting it: the pre-hash or
/// pre-standard form ("HashML-DSA-87" or "Kyber768" beside a family that
/// CycloneDX has no finer name for), and the multi-tree form of a
/// hash-based signature ("XMSS^MT" beside the family "XMSS").
#[must_use]
pub fn classify_algorithm_identity(
    family: Option<&str>,
    name: Option<&str>,
    oid: Option<&str>,
    parameter_set: Option<&str>,
    elliptic_curve: Option<&str>,
) -> AlgorithmIdentity {
    let (mut primary, source) =
        primary_classification(family, name, oid, parameter_set, elliptic_curve);

    let mut readings: Vec<(IdentitySource, AlgorithmClassification)> = Vec::new();
    if let Some(source) = source {
        readings.push((source, primary.clone()));
    }
    if source != Some(IdentitySource::Oid)
        && let Some(cls) = trimmed(oid).and_then(oid_classification)
    {
        readings.push((IdentitySource::Oid, cls));
    }
    if source != Some(IdentitySource::Curve)
        && let Some(cls) = trimmed(elliptic_curve).and_then(curve_reading)
    {
        readings.push((IdentitySource::Curve, cls));
    }
    if source != Some(IdentitySource::Name)
        && let Some(cls) = name.and_then(sole_algorithm_name)
    {
        readings.push((IdentitySource::Name, cls));
    }

    // A finer name for the same family completes the primary reading.
    for (_, other) in readings.iter().skip(1) {
        if other.family != primary.family
            && !is_multi_tree_of(other, &primary)
            && !is_multi_tree_of(&primary, other)
        {
            continue;
        }
        if primary.variant.is_none() && other.variant.is_some() && other.family == primary.family {
            primary.variant = other.variant;
        }
        if is_multi_tree_of(other, &primary) {
            primary.family.clone_from(&other.family);
            primary.class = other.class;
            if primary.parameter.is_none() {
                primary.parameter.clone_from(&other.parameter);
            }
        }
    }
    refine_multi_tree_by_parameter(&mut primary);
    drop_family_from_parameter(&mut primary);
    if let Some(first) = readings.first_mut() {
        first.1 = primary.clone();
    }

    let contradictory = readings
        .iter()
        .enumerate()
        .any(|(i, (_, a))| readings[i + 1..].iter().any(|(_, b)| !readings_agree(a, b)));
    if !contradictory {
        return AlgorithmIdentity {
            classification: primary,
            conflict: None,
        };
    }
    let classification =
        worst_classification(readings.iter().map(|(_, cls)| cls.clone()).collect())
            .unwrap_or(primary);
    AlgorithmIdentity {
        classification,
        conflict: Some(IdentityConflict { readings }),
    }
}

/// A field's text without the space around it, or `None` when nothing is
/// left.
fn trimmed(text: Option<&str>) -> Option<&str> {
    text.map(str::trim).filter(|t| !t.is_empty())
}

/// Whether `finer` is the multi-tree form of the single-tree scheme
/// `plain` names: HSS of LMS, XMSS^MT of XMSS.
fn is_multi_tree_of(finer: &AlgorithmClassification, plain: &AlgorithmClassification) -> bool {
    use AlgorithmClass::PostQuantum as Pq;
    matches!(
        (finer.class, plain.class),
        (Pq(PqcKind::Hss), Pq(PqcKind::Lms)) | (Pq(PqcKind::XmssMt), Pq(PqcKind::Xmss))
    )
}

/// A single-tree classification whose parameter set names the multi-tree
/// scheme ("XMSSMT-SHA2_20/2_256" under the family XMSS, "HSS…" under LMS)
/// is that scheme: CycloneDX has one family for both.
fn refine_multi_tree_by_parameter(cls: &mut AlgorithmClassification) {
    use AlgorithmClass::PostQuantum as Pq;
    let Some(parameter) = cls.parameter.as_deref() else {
        return;
    };
    let text = normalized_parameter_set(parameter, &[]);
    match cls.class {
        Pq(PqcKind::Xmss) if text.starts_with("XMSSMT") || text.starts_with("XMSS_MT") => {
            cls.family = Some("XMSS^MT".to_string());
            cls.class = Pq(PqcKind::XmssMt);
        }
        Pq(PqcKind::Lms) if text.starts_with("HSS") => {
            cls.family = Some("HSS".to_string());
            cls.class = Pq(PqcKind::Hss);
        }
        _ => {}
    }
}

/// A hash-based signature's parameter set without the scheme's name in
/// front ("XMSS-SHA2_10_256" → "SHA2_10_256", "SLH-DSA-SHA2-128s" →
/// "SHA2-128s"): the family already says it, and the label would say it
/// twice.
fn drop_family_from_parameter(cls: &mut AlgorithmClassification) {
    use AlgorithmClass::PostQuantum as Pq;
    const NAMES: &[&str] = &[
        "SLH-DSA", "SLHDSA", "XMSSMT", "XMSS-MT", "XMSS^MT", "XMSS", "LMS", "HSS",
    ];
    if !matches!(
        cls.class,
        Pq(PqcKind::SlhDsa | PqcKind::Lms | PqcKind::Hss | PqcKind::Xmss | PqcKind::XmssMt)
    ) {
        return;
    }
    let Some(parameter) = cls.parameter.as_deref().map(str::trim) else {
        return;
    };
    let rest = NAMES.iter().find_map(|name| {
        let head = parameter.get(..name.len())?;
        let rest = parameter.get(name.len()..)?;
        (head.eq_ignore_ascii_case(name) && rest.starts_with(['-', '_', '/', ' ']))
            .then(|| rest[1..].trim().to_string())
    });
    if let Some(rest) = rest.filter(|r| !r.is_empty()) {
        cls.parameter = Some(rest);
    }
}

/// What an elliptic-curve field names, when it names a curve: classical
/// elliptic-curve crypto over it ("secg/secp256r1", "nist/P-384",
/// "curve25519"). A value that names no curve is no reading.
fn curve_reading(curve: &str) -> Option<AlgorithmClassification> {
    let last = curve.rsplit('/').next().unwrap_or(curve);
    classify_token_noted(last)
        .map(AlgorithmClassification::of_alias)
        .filter(|cls| cls.class == AlgorithmClass::ClassicalQuantumVulnerable)
}

/// The algorithm a component name names when the name is nothing but that:
/// one mention (a hybrid counts as one) from its first token on, followed
/// at most by sizes and by the names of modes and paddings ("RSA-2048",
/// "AES-128-GCM", "X25519MLKEM768"). A name with any other word is a
/// description, which may mention an algorithm the asset is not.
fn sole_algorithm_name(name: &str) -> Option<AlgorithmClassification> {
    const QUALIFIERS: &[&str] = &[
        "GCM",
        "CBC",
        "CTR",
        "ECB",
        "CCM",
        "CFB",
        "CFB8",
        "CFB128",
        "OFB",
        "XTS",
        "KW",
        "KWP",
        "SIV",
        "OCB",
        "EAX",
        "PSS",
        "OAEP",
        "PKCS1",
        "PKCS5",
        "PKCS7",
        "MGF1",
        "NOPADDING",
    ];
    let upper = name.to_uppercase();
    let tokens = name_tokens(&upper);
    let Some((NameHit::Primitive(cls), span)) = next_hit(&tokens, true) else {
        return None;
    };
    // A keyed construction that names no primitive names no algorithm.
    if cls.family.is_none() && cls.hybrid.is_none() {
        return None;
    }
    tokens[span..]
        .iter()
        .all(|t| t.bytes().all(|b| b.is_ascii_digit()) || QUALIFIERS.contains(t))
        .then_some(cls)
}

/// Whether two readings of one asset can both be right: one family (or a
/// family and what it is an instance of), and no two different sizes.
fn readings_agree(a: &AlgorithmClassification, b: &AlgorithmClassification) -> bool {
    use AlgorithmClass as C;
    if a.class == C::Unknown || b.class == C::Unknown {
        return true;
    }
    // A hybrid agrees with a reading of either of its parts.
    match (a.hybrid_parts(), b.hybrid_parts()) {
        (Some(x), Some(y)) => {
            return readings_agree(&x.classical, &y.classical)
                && readings_agree(&x.post_quantum, &y.post_quantum);
        }
        (Some(parts), None) | (None, Some(parts)) => {
            let single = if a.hybrid.is_some() { b } else { a };
            return readings_agree(&parts.classical, single)
                || readings_agree(&parts.post_quantum, single);
        }
        (None, None) => {}
    }
    // A keyed construction that names no primitive says nothing of it.
    let (Some(fa), Some(fb)) = (a.family.as_deref(), b.family.as_deref()) else {
        return true;
    };
    if !families_agree(fa, fb) && !(a.class == C::Sha3 && b.class == C::Sha3) {
        return false;
    }
    // One family, two sizes: "ML-KEM-768" beside the parameter set 1024.
    match (a.parameter_bits(), b.parameter_bits()) {
        (Some(x), Some(y)) if fa == fb => x == y,
        _ => true,
    }
}

/// Whether two canonical families can name one algorithm: the same family,
/// a bare curve and anything built on curves, X25519 or X448 and ECDH,
/// Ed25519 or Ed448 and EdDSA, and a hash-based signature scheme and its
/// multi-tree form.
fn families_agree(a: &str, b: &str) -> bool {
    const ON_CURVES: &[&str] = &[
        "ECDH",
        "ECDSA",
        "ECIES",
        "ECMQV",
        "EDDSA",
        "ED25519",
        "ED448",
        "X25519",
        "X448",
        "SM2",
        "GOST-R-34.10",
        "BLS",
    ];
    const SAME: &[&[&str]] = &[
        &["ECDH", "X25519", "X448"],
        &["EDDSA", "ED25519", "ED448"],
        &["LMS", "HSS"],
        &["XMSS", "XMSS^MT"],
    ];
    a == b
        || (a == "EC" && ON_CURVES.contains(&b))
        || (b == "EC" && ON_CURVES.contains(&a))
        || SAME
            .iter()
            .any(|group| group.contains(&a) && group.contains(&b))
}

/// The classification of an asset by its most authoritative field, and the
/// field it comes from (see [`classify_algorithm`] for the order).
/// Whether `set`, the parameter set declared on an RSA or DSA asset, is
/// the size of a digest the asset's name names and not the size of its
/// key: "512" on "RSA-PKCS1-1.5-SHA512-2048" or on "SHA512withRSA". More
/// than one generator writes the digest size there (the official CycloneDX
/// example does), and read as the key size it made a 512-bit RSA key of a
/// 2048-bit one. A name that says the key has that size keeps it
/// ("RSA-512").
fn is_size_of_named_digest(cls: &AlgorithmClassification, set: &str, name: Option<&str>) -> bool {
    if !matches!(cls.family.as_deref(), Some("RSA" | "DSA")) {
        return false;
    }
    let Some(name) = name else {
        return false;
    };
    let mentions = classify_algorithm_names(name);
    let sized = |m: &AlgorithmClassification| m.parameter.as_deref() == Some(set);
    mentions.iter().any(|m| {
        matches!(m.class, AlgorithmClass::Sha2 | AlgorithmClass::Sha3)
            && m.construction.is_none()
            && sized(m)
    }) && !mentions.iter().any(|m| m.family == cls.family && sized(m))
}

/// What a name says an asset of the CycloneDX family "GOST" is. The family
/// covers the signature (GOST R 34.10), the hash (GOST R 34.11) and the
/// block ciphers, so the family alone cannot say.
///
/// A name that also signs or agrees keys is not the hash or the cipher it
/// mentions beside that ("GOSTR3411-with-GOSTR3410", "VKO-GOSTR3411-2012-256"):
/// the family then stands for the signature.
fn gost_named(name: &str) -> Option<AlgorithmClassification> {
    let upper = name.to_ascii_uppercase();
    if ["3410", "34.10", "ECGOST", "VKO", "WITH"]
        .iter()
        .any(|mark| upper.contains(mark))
    {
        return None;
    }
    classify_algorithm_names(name).into_iter().find(|m| {
        matches!(
            m.family.as_deref(),
            Some("GOST-R-34.11" | "MAGMA" | "KUZNYECHIK")
        )
    })
}

fn primary_classification(
    family: Option<&str>,
    name: Option<&str>,
    oid: Option<&str>,
    parameter_set: Option<&str>,
    elliptic_curve: Option<&str>,
) -> (AlgorithmClassification, Option<IdentitySource>) {
    // The declared parameter set, as the family `cls` reads it: a set that
    // repeats the family ("ML-KEM-768", "AES-256") is its size, and round-3
    // Dilithium's sets 2, 3 and 5 are ML-DSA-44, -65 and -87.
    let declared_parameter = |cls: &AlgorithmClassification, dilithium: bool| {
        let set = parameter_set.map(str::trim).filter(|p| !p.is_empty())?;
        if let Some((family, Some(size), _)) = classify_token_noted(set)
            && Some(family) == cls.family.as_deref()
        {
            return Some(size);
        }
        Some(if dilithium {
            map_dilithium_param(set)
        } else {
            set.to_string()
        })
    };
    let fill_parameter = |mut cls: AlgorithmClassification, dilithium: bool| {
        // A hybrid's parts carry their own parameters.
        if cls.class == AlgorithmClass::Hybrid {
            return cls;
        }
        // A keyed construction that names no primitive takes the one the
        // parameter set or the component name gives it; the name is
        // unstructured, so it is scanned guarded.
        if cls.family.is_none()
            && let Some(construction) = cls.construction.clone()
        {
            return construction_built_on(&construction, parameter_set, false)
                .or_else(|| construction_built_on(&construction, name, true))
                .unwrap_or(cls);
        }
        if cls.parameter.is_none() {
            cls.parameter = declared_parameter(&cls, dilithium)
                .filter(|set| !is_size_of_named_digest(&cls, set, name));
        }
        // Last resort: mine the component name for a size carried alongside
        // the same family ("AES" + "AES-256-GCM" → 256).
        if cls.parameter.is_none()
            && let Some(n) = name
            && let Some(named) = classify_algorithm_names(n)
                .into_iter()
                .find(|c| c.family == cls.family)
        {
            cls.parameter = named.parameter;
        }
        cls
    };

    // 1. Explicit algorithm family.
    if let Some(f) = family.map(str::trim).filter(|f| !f.is_empty()) {
        // Bare "SHA" means SHA-1 only in TLS cipher-suite names; a declared
        // family "SHA" with a SHA-2 digest size in parameterSetIdentifier
        // is that SHA-2 variant (finding: "SHA" + "384" was reported as the
        // broken, self-contradictory "SHA-1-384").
        if normalize_algo_token(f) == "SHA"
            && let Some(p @ ("224" | "256" | "384" | "512")) = parameter_set.map(str::trim)
        {
            return (
                AlgorithmClassification::primitive("SHA-2", Some(p.to_string())),
                Some(IdentitySource::Family),
            );
        }
        // The family "GOST" is the signature, the hash or the cipher: a
        // name that says which decides (the hash "GOSTR3411" was judged as
        // the quantum-vulnerable signature).
        if normalize_algo_token(f) == "GOST"
            && let Some(cls) = name.and_then(gost_named)
        {
            return (cls, Some(IdentitySource::Family));
        }
        if let Some(hit) = classify_token_noted(f) {
            let dilithium = hit.2 == AliasNote::Round3Dilithium;
            return (
                fill_parameter(AlgorithmClassification::of_alias(hit), dilithium),
                Some(IdentitySource::Family),
            );
        }
    } else if let Some(o) = oid.map(str::trim).filter(|o| !o.is_empty()) {
        // 2. OID (the first reading when no family is declared).
        if let Some(cls) = oid_classification(o) {
            return (fill_parameter(cls, false), Some(IdentitySource::Oid));
        }
    }

    // Family declared but unrecognized: still try the OID.
    if family.is_some()
        && let Some(o) = oid.map(str::trim).filter(|o| !o.is_empty())
        && let Some(cls) = oid_classification(o)
    {
        return (fill_parameter(cls, false), Some(IdentitySource::Oid));
    }

    // 3. Family declared but not a single recognizable token: token-scan
    //    the family string itself, taking the most severe mention, so
    //    compound spellings carrying a mode/chaining/padding qualifier
    //    ("DES-CBC", "AES-128-CBC", "3DES-EDE-CBC", "RSA/ECB/PKCS1Padding")
    //    classify by their base algorithm instead of falling through to
    //    Unknown (which turned required CNSA2/PQC Errors into Warnings).
    //    The declared family is authoritative, so the scan is unguarded.
    if let Some(f) = family.map(str::trim).filter(|f| !f.is_empty())
        && let Some(cls) = worst_classification(classify_algorithm_names(f))
    {
        return (fill_parameter(cls, false), Some(IdentitySource::Family));
    }

    // 4. A named elliptic curve is authoritative that this is EC crypto.
    if let Some(curve) = elliptic_curve.map(str::trim).filter(|c| !c.is_empty()) {
        return (
            AlgorithmClassification::primitive("EC", Some(curve.to_string())),
            Some(IdentitySource::Curve),
        );
    }

    // 5. Guarded name fallback: only when family and OID are both absent,
    //    with over-generic bare tokens (SEED/EC) dropped and the most
    //    severe mention reported.
    if family.is_none()
        && oid.is_none()
        && let Some(n) = name
        && let Some(cls) = worst_classification(classify_algorithm_names_guarded(n))
    {
        return (fill_parameter(cls, false), Some(IdentitySource::Name));
    }

    (
        AlgorithmClassification {
            parameter: parameter_set.map(str::to_string),
            ..AlgorithmClassification::unknown()
        },
        None,
    )
}

/// `construction` built on the primitive `text` names ("SHA-384",
/// "HMAC-SHA-384"), when `text` names one it can be built on.
fn construction_built_on(
    construction: &str,
    text: Option<&str>,
    guarded: bool,
) -> Option<AlgorithmClassification> {
    classify_names_impl(&format!("{construction} {}", text?), guarded)
        .into_iter()
        .find(|m| {
            m.family.is_some()
                && m.construction
                    .as_deref()
                    .is_some_and(|c| c.starts_with(construction))
        })
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_is_quantum_safe() {
        let algo =
            AlgorithmProperties::new(CryptoPrimitive::Kem).with_nist_quantum_security_level(5);
        assert!(algo.is_quantum_safe());

        let classical =
            AlgorithmProperties::new(CryptoPrimitive::Pke).with_nist_quantum_security_level(0);
        assert!(!classical.is_quantum_safe());

        let unknown = AlgorithmProperties::new(CryptoPrimitive::Pke);
        assert!(!unknown.is_quantum_safe());
    }

    #[test]
    fn algorithm_is_hybrid_pqc() {
        let hybrid = AlgorithmProperties::new(CryptoPrimitive::Combiner);
        assert!(hybrid.is_hybrid_pqc());

        let normal = AlgorithmProperties::new(CryptoPrimitive::Kem);
        assert!(!normal.is_hybrid_pqc());
    }

    #[test]
    fn algorithm_is_weak() {
        let md5 = AlgorithmProperties::new(CryptoPrimitive::Hash)
            .with_algorithm_family("MD5".to_string());
        assert!(md5.is_weak());

        let sha1 = AlgorithmProperties::new(CryptoPrimitive::Hash)
            .with_algorithm_family("SHA-1".to_string());
        assert!(sha1.is_weak());

        let des = AlgorithmProperties::new(CryptoPrimitive::BlockCipher)
            .with_algorithm_family("DES".to_string());
        assert!(des.is_weak());

        let rc4 = AlgorithmProperties::new(CryptoPrimitive::StreamCipher)
            .with_algorithm_family("RC4".to_string());
        assert!(rc4.is_weak());

        let aes =
            AlgorithmProperties::new(CryptoPrimitive::Ae).with_algorithm_family("AES".to_string());
        assert!(!aes.is_weak());

        let ml_kem = AlgorithmProperties::new(CryptoPrimitive::Kem)
            .with_algorithm_family("ML-KEM".to_string());
        assert!(!ml_kem.is_weak());
    }

    #[test]
    fn certificate_expiry() {
        let expired = CertificateProperties::new()
            .with_not_valid_after(Timestamp::now() - crate::utils::time::days(1));
        assert!(expired.is_expired());
        assert!(!expired.is_expiring_soon(90));

        let valid = CertificateProperties::new()
            .with_not_valid_after(Timestamp::now() + crate::utils::time::days(365));
        assert!(!valid.is_expired());
        assert!(!valid.is_expiring_soon(90));

        let expiring = CertificateProperties::new()
            .with_not_valid_after(Timestamp::now() + crate::utils::time::days(30));
        assert!(!expiring.is_expired());
        assert!(expiring.is_expiring_soon(90));
    }

    #[test]
    fn certificate_validity_days() {
        let no_expiry = CertificateProperties::new();
        assert!(no_expiry.validity_days().is_none());

        let expired = CertificateProperties::new()
            .with_not_valid_after(Timestamp::now() - crate::utils::time::days(10));
        assert!(expired.validity_days().unwrap() < 0);

        let future = CertificateProperties::new()
            .with_not_valid_after(Timestamp::now() + crate::utils::time::days(100));
        let days = future.validity_days().unwrap();
        assert!((99..=100).contains(&days));
    }

    #[test]
    fn crypto_properties_builder() {
        let props = CryptoProperties::new(CryptoAssetType::Algorithm)
            .with_oid("2.16.840.1.101.3.4.1.46".to_string())
            .with_algorithm_properties(
                AlgorithmProperties::new(CryptoPrimitive::Ae)
                    .with_algorithm_family("AES".to_string())
                    .with_mode(CryptoMode::Gcm)
                    .with_classical_security_level(256)
                    .with_nist_quantum_security_level(1),
            );

        assert_eq!(props.asset_type, CryptoAssetType::Algorithm);
        assert_eq!(props.oid.as_deref(), Some("2.16.840.1.101.3.4.1.46"));
        let algo = props.algorithm_properties.unwrap();
        assert_eq!(algo.primitive, CryptoPrimitive::Ae);
        assert_eq!(algo.algorithm_family.as_deref(), Some("AES"));
        assert_eq!(algo.mode, Some(CryptoMode::Gcm));
        assert_eq!(algo.classical_security_level, Some(256));
        assert!(algo.is_quantum_safe());
        assert!(!algo.is_weak());
    }

    #[test]
    fn display_impls() {
        assert_eq!(CryptoAssetType::Algorithm.to_string(), "algorithm");
        assert_eq!(
            CryptoAssetType::RelatedCryptoMaterial.to_string(),
            "related-crypto-material"
        );
        assert_eq!(CryptoPrimitive::Kem.to_string(), "kem");
        assert_eq!(CryptoPrimitive::Combiner.to_string(), "combiner");
        assert_eq!(CryptoMode::Gcm.to_string(), "gcm");
        assert_eq!(CryptoFunction::Encapsulate.to_string(), "encapsulate");
        assert_eq!(CryptoMaterialType::PublicKey.to_string(), "public-key");
        assert_eq!(CryptoMaterialState::Compromised.to_string(), "compromised");
        assert_eq!(ProtocolType::Tls.to_string(), "tls");
        assert_eq!(CertificationLevel::Fips140_3L1.to_string(), "fips140-3-l1");
        assert_eq!(ExecutionEnvironment::Hardware.to_string(), "hardware");
        assert_eq!(ImplementationPlatform::X86_64.to_string(), "x86_64");
    }

    #[test]
    fn protocol_builder() {
        let proto = ProtocolProperties::new(ProtocolType::Tls)
            .with_version("1.3".to_string())
            .with_cipher_suites(vec![CipherSuite {
                name: Some("TLS_AES_256_GCM_SHA384".to_string()),
                algorithms: vec!["algo/aes-256-gcm".to_string()],
                identifiers: vec!["0x13".to_string(), "0x02".to_string()],
                ..CipherSuite::default()
            }]);

        assert_eq!(proto.protocol_type, ProtocolType::Tls);
        assert_eq!(proto.version.as_deref(), Some("1.3"));
        assert_eq!(proto.cipher_suites.len(), 1);
    }

    /// Every alias names one registered entry and resolves to exactly it;
    /// none shadows a registered name or a codepoint, none repeats once
    /// case and separators are ignored, and none spells Kyber.
    #[test]
    fn tls_aliases_resolve_to_the_entry_they_name() {
        type Lookup = fn(&str) -> Option<TlsRegistryEntry>;
        type RegistryTable<'a> = (
            &'a [(u16, &'a str, TlsAlgorithm)],
            &'a [(&'a str, &'a str)],
            Lookup,
        );
        let tables: [RegistryTable<'_>; 2] = [
            (TLS_SUPPORTED_GROUPS, TLS_GROUP_ALIASES, tls_named_group),
            (
                TLS_SIGNATURE_SCHEMES,
                TLS_SIGNATURE_SCHEME_ALIASES,
                tls_signature_scheme,
            ),
        ];
        for (registry, aliases, lookup) in tables {
            let mut seen = std::collections::BTreeSet::new();
            for &(alias, target) in aliases {
                let registered = registry
                    .iter()
                    .find(|(_, name, _)| *name == target)
                    .unwrap_or_else(|| panic!("alias {alias}: {target} is not registered"));
                assert!(
                    registry
                        .iter()
                        .all(|(_, name, _)| !name.eq_ignore_ascii_case(alias)),
                    "alias {alias} shadows a registered name"
                );
                assert!(
                    tls_codepoint(alias).is_none(),
                    "alias {alias} is a codepoint"
                );
                assert!(
                    !alias.to_ascii_uppercase().contains("KYBER"),
                    "alias {alias} spells Kyber"
                );
                assert!(
                    seen.insert(alias.to_ascii_uppercase().replace(['_', ' '], "-")),
                    "alias {alias} repeats"
                );
                let entry = lookup(alias).unwrap_or_else(|| panic!("alias {alias} resolves"));
                assert_eq!(
                    (entry.codepoint, entry.name),
                    (registered.0, target),
                    "alias {alias}"
                );
                assert_eq!(Some(entry), lookup(target), "alias {alias}");
            }
        }
    }

    // ── classify_algorithm ──────────────────────────────────────────────

    fn cls(
        family: Option<&str>,
        name: Option<&str>,
        oid: Option<&str>,
        param: Option<&str>,
        curve: Option<&str>,
    ) -> AlgorithmClassification {
        classify_algorithm(family, name, oid, param, curve)
    }

    #[test]
    fn classify_family_spelling_variants() {
        // Aliases and separator styles all land on the canonical family.
        for (input, family, class) in [
            ("SHA1", "SHA-1", AlgorithmClass::Broken),
            ("sha-1", "SHA-1", AlgorithmClass::Broken),
            ("TDES", "3DES", AlgorithmClass::Broken),
            ("DES-EDE3", "3DES", AlgorithmClass::Broken),
            ("3DES-EDE", "3DES", AlgorithmClass::Broken),
            ("ARC4", "RC4", AlgorithmClass::Broken),
            ("ARCFOUR", "RC4", AlgorithmClass::Broken),
            (
                "Ed25519",
                "ED25519",
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
            ("ECIES", "ECIES", AlgorithmClass::ClassicalQuantumVulnerable),
            ("ECDHE", "ECDH", AlgorithmClass::ClassicalQuantumVulnerable),
            ("EC", "EC", AlgorithmClass::ClassicalQuantumVulnerable),
            ("ChaCha20", "CHACHA20", AlgorithmClass::Symmetric),
            ("Camellia", "CAMELLIA", AlgorithmClass::Symmetric),
        ] {
            let c = cls(Some(input), None, None, None, None);
            assert_eq!(c.family.as_deref(), Some(family), "family for {input}");
            assert_eq!(c.class, class, "class for {input}");
        }
    }

    #[test]
    fn classify_size_in_family_string() {
        let c = cls(Some("ML-KEM-768"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("ML-KEM"));
        assert_eq!(c.parameter.as_deref(), Some("768"));
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::MlKem));

        let c = cls(Some("AES-128"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("AES"));
        assert_eq!(c.parameter.as_deref(), Some("128"));

        let c = cls(Some("AES128"), None, None, None, None);
        assert_eq!(c.parameter.as_deref(), Some("128"));

        let c = cls(Some("RSA-2048"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("RSA"));
        assert_eq!(c.parameter.as_deref(), Some("2048"));
        assert_eq!(c.class, AlgorithmClass::ClassicalQuantumVulnerable);

        // SHA sizes fold into the SHA-2 family.
        let c = cls(Some("SHA-256"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("SHA-2"));
        assert_eq!(c.parameter.as_deref(), Some("256"));
        assert_eq!(c.class, AlgorithmClass::Sha2);
        assert_eq!(c.label(), "SHA-256");
    }

    #[test]
    fn classify_round3_pqc_names() {
        let c = cls(Some("Kyber"), None, None, Some("768"), None);
        assert_eq!(c.family.as_deref(), Some("ML-KEM"));
        assert_eq!(c.parameter.as_deref(), Some("768"));

        let c = cls(Some("Kyber-1024"), None, None, None, None);
        assert_eq!(c.parameter.as_deref(), Some("1024"));

        // Round-3 Dilithium parameter sets map to the final ML-DSA ones.
        let c = cls(Some("Dilithium-3"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("ML-DSA"));
        assert_eq!(c.parameter.as_deref(), Some("65"));

        let c = cls(Some("SPHINCS+"), None, None, None, None);
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::SlhDsa));

        let c = cls(Some("Falcon"), None, None, None, None);
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::FnDsa));
    }

    #[test]
    fn classify_by_oid() {
        // RSA arc.
        let c = cls(None, None, Some("1.2.840.113549.1.1.1"), Some("2048"), None);
        assert_eq!(c.family.as_deref(), Some("RSA"));
        assert_eq!(c.parameter.as_deref(), Some("2048"));
        assert_eq!(c.class, AlgorithmClass::ClassicalQuantumVulnerable);

        // SHA-1 / MD5.
        assert_eq!(
            cls(None, None, Some("1.3.14.3.2.26"), None, None).class,
            AlgorithmClass::Broken
        );
        assert_eq!(
            cls(None, None, Some("1.2.840.113549.2.5"), None, None).class,
            AlgorithmClass::Broken
        );

        // AES arc encodes the key size: .2 = AES-128-CBC, .46 = AES-256-GCM.
        let c = cls(None, None, Some("2.16.840.1.101.3.4.1.2"), None, None);
        assert_eq!(c.family.as_deref(), Some("AES"));
        assert_eq!(c.parameter.as_deref(), Some("128"));
        let c = cls(None, None, Some("2.16.840.1.101.3.4.1.46"), None, None);
        assert_eq!(c.parameter.as_deref(), Some("256"));

        // SHA-2 arc.
        let c = cls(None, None, Some("2.16.840.1.101.3.4.2.2"), None, None);
        assert_eq!(c.class, AlgorithmClass::Sha2);
        assert_eq!(c.parameter.as_deref(), Some("384"));

        // ML-KEM / ML-DSA / SLH-DSA arcs.
        let c = cls(None, None, Some("2.16.840.1.101.3.4.4.3"), None, None);
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::MlKem));
        assert_eq!(c.parameter.as_deref(), Some("1024"));
        let c = cls(None, None, Some("2.16.840.1.101.3.4.3.19"), None, None);
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::MlDsa));
        assert_eq!(c.parameter.as_deref(), Some("87"));
        let c = cls(None, None, Some("2.16.840.1.101.3.4.3.24"), None, None);
        assert_eq!(c.class, AlgorithmClass::PostQuantum(PqcKind::SlhDsa));

        // Edwards / Montgomery curves.
        assert_eq!(
            cls(None, None, Some("1.3.101.112"), None, None)
                .family
                .as_deref(),
            Some("ED25519")
        );

        // ECDSA signature and EC curve arcs.
        assert_eq!(
            cls(None, None, Some("1.2.840.10045.4.3.2"), None, None).class,
            AlgorithmClass::ClassicalQuantumVulnerable
        );
        assert_eq!(
            cls(None, None, Some("1.2.840.10045.3.1.7"), None, None).class,
            AlgorithmClass::ClassicalQuantumVulnerable
        );
    }

    #[test]
    fn classify_name_fallback_only_without_family_and_oid() {
        // Name fallback fires when family and OID are both absent...
        let c = cls(None, Some("AES-128-CBC"), None, None, None);
        assert_eq!(c.family.as_deref(), Some("AES"));
        assert_eq!(c.parameter.as_deref(), Some("128"));

        let c = cls(None, Some("RSA-2048-PKCS1"), None, None, None);
        assert_eq!(c.family.as_deref(), Some("RSA"));

        // ...but never overrides a present (unrecognized) family or OID.
        let c = cls(
            Some("proprietary-frobnicator"),
            Some("RSA-2048"),
            None,
            None,
            None,
        );
        assert_eq!(c.class, AlgorithmClass::Unknown);
        let c = cls(None, Some("RSA-2048"), Some("9.9.9.9"), None, None);
        assert_eq!(c.class, AlgorithmClass::Unknown);

        // Word-boundary matching: "DESCRIPTOR" must not match DES.
        let c = cls(None, Some("DESCRIPTOR-HANDLER"), None, None, None);
        assert_eq!(c.class, AlgorithmClass::Unknown);
    }

    #[test]
    fn classify_elliptic_curve_field() {
        // The parsed-but-previously-unread ellipticCurve field marks the
        // asset as classical EC crypto even without family/OID/name.
        let c = cls(None, None, None, None, Some("secg/secp256r1"));
        assert_eq!(c.class, AlgorithmClass::ClassicalQuantumVulnerable);
        assert_eq!(c.family.as_deref(), Some("EC"));
        assert_eq!(c.parameter.as_deref(), Some("secg/secp256r1"));
    }

    #[test]
    fn classify_name_enriches_missing_parameter() {
        // Family without a parameter set picks the size up from the name.
        let c = cls(Some("AES"), Some("AES-256-GCM"), None, None, None);
        assert_eq!(c.parameter.as_deref(), Some("256"));
    }

    #[test]
    fn classify_cipher_suite_names() {
        let found = classify_algorithm_names("TLS_RSA_WITH_RC4_128_SHA");
        let families: Vec<_> = found.iter().filter_map(|c| c.family.as_deref()).collect();
        assert!(families.contains(&"RSA"), "{families:?}");
        assert!(families.contains(&"RC4"), "{families:?}");
        assert!(families.contains(&"SHA-1"), "{families:?}");

        // A CNSA 2.0 suite: everything recognized resolves to approved
        // algorithms, and the noise tokens (TLS/GCM) match nothing.
        let found = classify_algorithm_names("TLS_AES_256_GCM_SHA384_ML_KEM_1024");
        assert!(
            found.iter().any(
                |c| c.family.as_deref() == Some("AES") && c.parameter.as_deref() == Some("256")
            )
        );
        assert!(
            found
                .iter()
                .any(|c| c.family.as_deref() == Some("SHA-2")
                    && c.parameter.as_deref() == Some("384"))
        );
        assert!(found.iter().any(
            |c| c.family.as_deref() == Some("ML-KEM") && c.parameter.as_deref() == Some("1024")
        ));
        assert!(!found.iter().any(|c| c.class == AlgorithmClass::Broken));
    }

    /// Compound algorithmFamily strings carrying a mode/chaining/padding
    /// qualifier must classify by their base algorithm (+ key size), not
    /// fall through to Unknown (finding: "DES-CBC" passed CNSA2/PQC).
    #[test]
    fn classify_compound_family_mode_suffixes() {
        for (family, canonical, param, class) in [
            ("DES-CBC", "DES", None, AlgorithmClass::Broken),
            ("3DES-EDE-CBC", "3DES", None, AlgorithmClass::Broken),
            ("AES-128-CBC", "AES", Some("128"), AlgorithmClass::Symmetric),
            ("AES-256-GCM", "AES", Some("256"), AlgorithmClass::Symmetric),
            (
                "RSA/ECB/PKCS1Padding",
                "RSA",
                None,
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
        ] {
            let c = cls(Some(family), None, None, None, None);
            assert_eq!(c.family.as_deref(), Some(canonical), "family for {family}");
            assert_eq!(c.parameter.as_deref(), param, "parameter for {family}");
            assert_eq!(c.class, class, "class for {family}");
        }
        // The scan reports the most severe mention: a compound family
        // mixing a broken cipher with an approved hash is the cipher.
        let c = cls(Some("DES-CBC-HMAC-SHA384"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("DES"));
        assert_eq!(c.class, AlgorithmClass::Broken);
        // Silent case: families with no recognizable token stay Unknown.
        for family in ["Hybrid-KEM", "proprietary-frobnicator"] {
            let c = cls(Some(family), None, None, None, None);
            assert_eq!(c.class, AlgorithmClass::Unknown, "class for {family}");
        }
    }

    /// FIPS 180-4 truncated SHA-2 must classify by the truncated OUTPUT
    /// size — SHA-512/256 is a 256-bit digest, not CNSA-approved SHA-512.
    #[test]
    fn classify_truncated_sha2_variants() {
        for (family, param) in [
            ("SHA-512/256", "256"),
            ("SHA-512/224", "224"),
            ("SHA512/256", "256"),
            ("sha-512/224", "224"),
        ] {
            let c = cls(Some(family), None, None, None, None);
            assert_eq!(c.family.as_deref(), Some("SHA-2"), "family for {family}");
            assert_eq!(c.parameter.as_deref(), Some(param), "param for {family}");
            assert_eq!(c.class, AlgorithmClass::Sha2);
        }
        // Full SHA-512 keeps its 512-bit reading, and the family-string
        // path now agrees with the OID path for the truncated variants.
        let c = cls(Some("SHA-512"), None, None, None, None);
        assert_eq!(c.parameter.as_deref(), Some("512"));
        let by_oid = cls(None, None, Some("2.16.840.1.101.3.4.2.6"), None, None);
        assert_eq!(by_oid.parameter.as_deref(), Some("256"));
    }

    /// The name fallback must report the most severe mention, not the
    /// first: "sha384-rsa-signature" is quantum-vulnerable RSA, not
    /// CNSA-approved SHA-384 (finding: token order hid RSA).
    #[test]
    fn classify_name_fallback_picks_most_severe() {
        let hash_first = cls(None, Some("sha384-rsa-signature"), None, None, None);
        let rsa_first = cls(None, Some("rsa-sha384-signature"), None, None, None);
        for c in [&hash_first, &rsa_first] {
            assert_eq!(c.family.as_deref(), Some("RSA"), "{c:?}");
            assert_eq!(c.class, AlgorithmClass::ClassicalQuantumVulnerable);
        }
        // Broken outranks quantum-vulnerable.
        let c = cls(None, Some("rsa-md5-legacy-signer"), None, None, None);
        assert_eq!(c.family.as_deref(), Some("MD5"));
        assert_eq!(c.class, AlgorithmClass::Broken);
        // Silent case: single-mention names are unaffected.
        let c = cls(None, Some("sha384-digest"), None, None, None);
        assert_eq!(c.class, AlgorithmClass::Sha2);
    }

    /// A declared family "SHA" with a SHA-2 digest size in the parameter
    /// set is SHA-2 of that size, not broken "SHA-1-384" (finding). Bare
    /// "SHA" without a disambiguating parameter keeps the SHA-1 reading
    /// (TLS cipher-suite convention).
    #[test]
    fn classify_bare_sha_with_parameter_set() {
        for param in ["224", "256", "384", "512"] {
            let c = cls(Some("SHA"), None, None, Some(param), None);
            assert_eq!(c.family.as_deref(), Some("SHA-2"), "family for SHA/{param}");
            assert_eq!(c.parameter.as_deref(), Some(param));
            assert_eq!(c.class, AlgorithmClass::Sha2);
        }
        let c = cls(Some("SHA"), None, None, None, None);
        assert_eq!(c.family.as_deref(), Some("SHA-1"));
        assert_eq!(c.class, AlgorithmClass::Broken);
        let c = cls(Some("SHA"), None, None, Some("160"), None);
        assert_eq!(c.family.as_deref(), Some("SHA-1"));
        assert_eq!(c.class, AlgorithmClass::Broken);
    }

    /// National quantum-vulnerable algorithms (SM2, GOST R 34.10,
    /// brainpool curves) must classify as such instead of Unknown, and
    /// SM4/GOST hashes get their proper classes (finding: SM2/GOST CBOMs
    /// passed NIST PQC with only a warning).
    #[test]
    fn classify_national_algorithms() {
        // By family/name alias.
        for (family, canonical) in [
            ("SM2", "SM2"),
            ("sm9", "SM9"),
            ("GOST", "GOST-R-34.10"),
            ("GOST R 34.10", "GOST-R-34.10"),
            ("GOST-R-34.10-2012", "GOST-R-34.10"),
            ("brainpoolP256r1", "EC"),
        ] {
            let c = cls(Some(family), None, None, None, None);
            assert_eq!(c.family.as_deref(), Some(canonical), "family for {family}");
            assert_eq!(
                c.class,
                AlgorithmClass::ClassicalQuantumVulnerable,
                "class for {family}"
            );
        }
        // By OID.
        for (oid, canonical, class) in [
            (
                "1.2.156.10197.1.301",
                "SM2",
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
            (
                "1.2.643.2.2.19",
                "GOST-R-34.10",
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
            (
                "1.2.643.7.1.1.1.1",
                "GOST-R-34.10",
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
            (
                "1.3.36.3.3.2.8.1.1.7",
                "EC",
                AlgorithmClass::ClassicalQuantumVulnerable,
            ),
            ("1.2.156.10197.1.104", "SM4", AlgorithmClass::Symmetric),
            (
                "1.2.643.7.1.1.2.2",
                "GOST-R-34.11",
                AlgorithmClass::OtherHash,
            ),
        ] {
            let c = cls(None, None, Some(oid), None, None);
            assert_eq!(c.family.as_deref(), Some(canonical), "family for {oid}");
            assert_eq!(c.class, class, "class for {oid}");
        }
        // Symmetric / hash aliases.
        assert_eq!(
            cls(Some("SM4"), None, None, None, None).class,
            AlgorithmClass::Symmetric
        );
        assert_eq!(
            cls(Some("Kuznyechik"), None, None, None, None).class,
            AlgorithmClass::Symmetric
        );
        assert_eq!(
            cls(Some("Streebog"), None, None, None, None).class,
            AlgorithmClass::OtherHash
        );
    }

    /// NIST CSOR sigAlgs 32–34 are pre-hash ML-DSA (HashML-DSA-44/65/87
    /// with SHA-512), not SLH-DSA (finding: wrong family + FIPS citation).
    #[test]
    fn classify_hash_ml_dsa_oids() {
        for (oid, param) in [
            ("2.16.840.1.101.3.4.3.32", "44"),
            ("2.16.840.1.101.3.4.3.33", "65"),
            ("2.16.840.1.101.3.4.3.34", "87"),
        ] {
            let c = cls(None, None, Some(oid), None, None);
            assert_eq!(
                c.class,
                AlgorithmClass::PostQuantum(PqcKind::MlDsa),
                "class for {oid}"
            );
            assert_eq!(c.parameter.as_deref(), Some(param), "param for {oid}");
        }
        // The SLH-DSA parameter-set range (20–31) and the pre-hash SLH-DSA
        // range (35–46) still classify as SLH-DSA.
        for oid in [
            "2.16.840.1.101.3.4.3.20",
            "2.16.840.1.101.3.4.3.31",
            "2.16.840.1.101.3.4.3.35",
        ] {
            assert_eq!(
                cls(None, None, Some(oid), None, None).class,
                AlgorithmClass::PostQuantum(PqcKind::SlhDsa),
                "class for {oid}"
            );
        }
    }

    /// The guarded name scan drops over-generic bare tokens (SEED, EC/ECC)
    /// that collide with everyday words, while the declared-family path and
    /// cipher-suite scan keep them (finding: 'seed-expander' was flagged as
    /// the SEED block cipher).
    #[test]
    fn guarded_name_scan_drops_overgeneric_tokens() {
        for name in ["seed-expander", "ec2-instance-agent", "ecc-memory-check"] {
            assert!(
                classify_algorithm_names_guarded(name).is_empty(),
                "guarded scan must ignore {name}"
            );
            assert_eq!(
                cls(None, Some(name), None, None, None).class,
                AlgorithmClass::Unknown,
                "name fallback must not classify {name}"
            );
        }
        // Distinctive tokens still classify through the guarded scan.
        assert_eq!(
            cls(None, Some("brainpoolP256r1-signer"), None, None, None).class,
            AlgorithmClass::ClassicalQuantumVulnerable
        );
        // The unguarded scan (cipher-suite names) keeps bare SEED, and the
        // declared family stays authoritative.
        assert!(
            classify_algorithm_names("TLS_RSA_WITH_SEED_CBC_SHA")
                .iter()
                .any(|c| c.family.as_deref() == Some("SEED"))
        );
        assert_eq!(
            cls(Some("SEED"), None, None, None, None).class,
            AlgorithmClass::Symmetric
        );
    }

    /// A hybrid records its classical curve under the canonical name, keeps
    /// what has none, and ranks between a classical algorithm named
    /// outside it and a hash named with it; a `+` splits names but not
    /// "SPHINCS+".
    #[test]
    fn hybrid_parts_and_rank() {
        let ml_kem = AlgorithmClassification::primitive("ML-KEM", Some("1024".to_string()));
        for (curve, canonical) in [
            ("secp384r1", "P-384"),
            ("secg/secp384r1", "P-384"),
            ("nistp384", "P-384"),
            ("brainpoolP384r1", "brainpoolP384r1"),
            ("3072", "3072"),
        ] {
            let classical = AlgorithmClassification::primitive("ECDH", Some(curve.to_string()));
            let hybrid = AlgorithmClassification::hybrid(classical, ml_kem.clone());
            let parts = hybrid.hybrid_parts().expect("hybrid parts");
            assert_eq!(parts.classical.parameter.as_deref(), Some(canonical));
            assert_eq!(hybrid.class, AlgorithmClass::Hybrid);
            assert_eq!(hybrid.family, None);
        }
        assert!(
            AlgorithmClass::ClassicalQuantumVulnerable.severity_rank()
                > AlgorithmClass::Hybrid.severity_rank()
        );
        assert!(AlgorithmClass::Hybrid.severity_rank() > AlgorithmClass::Sha2.severity_rank());
        assert_eq!(split_infix_plus("X25519+MLKEM768"), ["X25519", "MLKEM768"]);
        assert_eq!(split_infix_plus("SPHINCS+"), ["SPHINCS+"]);
        assert_eq!(
            classify_algorithm_names("SPHINCS+-SHAKE-256s")
                .first()
                .map(|c| c.class),
            Some(AlgorithmClass::PostQuantum(PqcKind::SlhDsa))
        );
    }

    /// The label of what the five identity fields classify as, and whether
    /// they contradict each other.
    fn identity(
        family: Option<&str>,
        name: Option<&str>,
        oid: Option<&str>,
        parameter: Option<&str>,
    ) -> (String, bool) {
        let id = classify_algorithm_identity(family, name, oid, parameter, None);
        (id.classification.label(), id.conflict.is_some())
    }

    /// A round-3 name is read as the family that replaced it and marked as
    /// the submission, by family, by name and with CRYSTALS in front. The
    /// Dilithium levels 2, 3 and 5 are ML-DSA-44, -65 and -87.
    #[test]
    fn round_3_names_are_marked_as_the_submission() {
        for (family, name, parameter, label, submission) in [
            (
                Some("Kyber"),
                None,
                Some("768"),
                "ML-KEM-768",
                "CRYSTALS-Kyber",
            ),
            (
                None,
                Some("Kyber1024"),
                None,
                "ML-KEM-1024",
                "CRYSTALS-Kyber",
            ),
            (
                None,
                Some("CRYSTALS-Kyber-512"),
                None,
                "ML-KEM-512",
                "CRYSTALS-Kyber",
            ),
            (
                Some("Dilithium"),
                None,
                Some("5"),
                "ML-DSA-87",
                "CRYSTALS-Dilithium",
            ),
            (
                None,
                Some("Dilithium3"),
                None,
                "ML-DSA-65",
                "CRYSTALS-Dilithium",
            ),
            (
                None,
                Some("Dilithium2"),
                None,
                "ML-DSA-44",
                "CRYSTALS-Dilithium",
            ),
            (None, Some("Falcon-512"), None, "FN-DSA-512", "Falcon"),
        ] {
            let cls = classify_algorithm(family, name, None, parameter, None);
            let at = format!("{family:?} {name:?} {parameter:?}");
            assert_eq!(cls.label(), label, "{at}");
            assert_eq!(cls.variant, Some(AlgorithmVariant::PreStandard), "{at}");
            assert_eq!(cls.pre_standard_name(), Some(submission), "{at}");
            // Its parameter sets are its submission's, not the standard's.
            assert_eq!(
                cls.parameter_set_status(),
                ParameterSetStatus::Unchecked,
                "{at}"
            );
        }
        let sphincs =
            classify_algorithm(None, Some("SPHINCS+-SHA256-128s-robust"), None, None, None);
        assert_eq!(sphincs.class, AlgorithmClass::PostQuantum(PqcKind::SlhDsa));
        assert_eq!(sphincs.pre_standard_name(), Some("SPHINCS+"));
        // The standardized names carry no mark.
        for name in ["ML-KEM-768", "ML-DSA-87", "SLH-DSA-SHA2-128s", "FN-DSA-512"] {
            let cls = classify_algorithm(None, Some(name), None, None, None);
            assert_eq!(cls.variant, None, "{name}");
            assert_eq!(cls.pre_standard_name(), None, "{name}");
        }
    }

    /// HashML-DSA is ML-DSA in its pre-hash form, by name in each spelling
    /// and by its OIDs; it was read as the classical DSA ("DSA-87").
    #[test]
    fn pre_hash_signatures_are_their_scheme_not_dsa() {
        for name in [
            "HashML-DSA-87",
            "Hash-ML-DSA-87",
            "HashML-DSA-87-with-SHA512",
            "id-hash-ml-dsa-87-with-sha512",
        ] {
            let cls = classify_algorithm(None, Some(name), None, None, None);
            assert_eq!(
                cls.class,
                AlgorithmClass::PostQuantum(PqcKind::MlDsa),
                "{name}"
            );
            assert_eq!(cls.parameter.as_deref(), Some("87"), "{name}");
            assert_eq!(cls.variant, Some(AlgorithmVariant::PreHash), "{name}");
            assert_eq!(cls.label(), "HashML-DSA-87", "{name}");
        }
        let family = classify_algorithm(Some("HashML-DSA"), None, None, Some("87"), None);
        assert_eq!(family.label(), "HashML-DSA-87");
        // FIPS 204: sigAlgs 17-19 are pure ML-DSA, 32-34 HashML-DSA.
        let pure = classify_algorithm(None, None, Some("2.16.840.1.101.3.4.3.19"), None, None);
        assert_eq!((pure.label().as_str(), pure.variant), ("ML-DSA-87", None));
        let hashed = classify_algorithm(None, None, Some("2.16.840.1.101.3.4.3.34"), None, None);
        assert_eq!(hashed.label(), "HashML-DSA-87");
        assert_eq!(hashed.variant, Some(AlgorithmVariant::PreHash));
        let slh = classify_algorithm(None, Some("HashSLH-DSA-SHA2-128s"), None, None, None);
        assert_eq!(slh.class, AlgorithmClass::PostQuantum(PqcKind::SlhDsa));
        assert_eq!(slh.variant, Some(AlgorithmVariant::PreHash));
    }

    /// The multi-tree forms are told from the single-tree ones: by family,
    /// by name, and by a parameter set under the family CycloneDX has
    /// ("XMSS", "LMS"). HSS/LMS, RFC 8554's name for the scheme and the name
    /// of its only OID, stays LMS: it also holds a single-level LMS.
    #[test]
    fn multi_tree_hash_based_signatures_are_told_apart() {
        use PqcKind::{Hss, Lms, Xmss, XmssMt};
        for (family, name, oid, parameter, kind) in [
            (Some("XMSS"), None, None, Some("XMSS-SHA2_10_256"), Xmss),
            (
                Some("XMSS"),
                None,
                None,
                Some("XMSSMT-SHA2_20/2_256"),
                XmssMt,
            ),
            (Some("XMSS^MT"), None, None, None, XmssMt),
            (None, Some("XMSSMT-SHAKE_20/2_256"), None, None, XmssMt),
            (Some("XMSS"), Some("XMSS^MT"), None, None, XmssMt),
            (Some("LMS"), None, None, Some("LMS_SHA256_M24_H10"), Lms),
            (Some("LMS"), None, None, Some("HSS-LMS_SHA256_M32_H10"), Hss),
            (Some("HSS"), None, None, None, Hss),
            (None, Some("HSS"), None, None, Hss),
            (None, Some("HSS/LMS"), None, None, Lms),
            (None, None, Some("1.2.840.113549.1.9.16.3.17"), None, Lms),
        ] {
            let id = classify_algorithm_identity(family, name, oid, parameter, None);
            let at = format!("{family:?} {name:?} {oid:?} {parameter:?}");
            assert_eq!(
                id.classification.class,
                AlgorithmClass::PostQuantum(kind),
                "{at}"
            );
            assert!(id.conflict.is_none(), "{at}: {:?}", id.conflict);
        }
    }

    /// A parameter set is checked against the closed list of its standard.
    #[test]
    fn parameter_sets_are_checked_against_their_standard() {
        let status = |family: &str, parameter: &str| {
            classify_algorithm(Some(family), None, None, Some(parameter), None)
                .parameter_set_status()
        };
        for (family, parameter) in [
            ("ML-KEM", "512"),
            ("ML-KEM", "768"),
            ("ML-KEM", "1024"),
            ("ML-KEM", "ML-KEM-1024"),
            ("ML-DSA", "44"),
            ("ML-DSA", "65"),
            ("ML-DSA", "87"),
            ("SLH-DSA", "SHA2-128s"),
            ("SLH-DSA", "SHAKE-256f"),
            ("SLH-DSA", "SLH-DSA-SHA2-192f"),
            ("XMSS", "XMSS-SHA2_10_256"),
            ("XMSS", "XMSS-SHAKE256_20_192"),
            ("XMSS", "XMSSMT-SHA2_20/2_256"),
            ("LMS", "LMS_SHA256_M32_H10"),
            ("LMS", "LMS_SHA256_M24_H10"),
            ("LMS", "LMS_SHAKE_M24_H15"),
        ] {
            assert_eq!(
                status(family, parameter),
                ParameterSetStatus::Defined,
                "{family} {parameter}"
            );
        }
        for (family, parameter) in [
            ("ML-KEM", "2048"),
            ("ML-KEM", "256"),
            ("ML-DSA", "99"),
            ("ML-DSA", "5"),
            ("SLH-DSA", "bogus-999"),
            ("SLH-DSA", "SHA2-512s"),
            // RFC 8391 names them; SP 800-208 does not approve them.
            ("XMSS", "XMSS-SHA2_10_512"),
            ("XMSS", "XMSS-SHAKE_10_256"),
        ] {
            assert!(
                matches!(
                    status(family, parameter),
                    ParameterSetStatus::NotDefined { .. }
                ),
                "{family} {parameter}: {:?}",
                status(family, parameter)
            );
        }
        // Nothing stated, or a family without a closed list: not checked.
        for cls in [
            classify_algorithm(Some("ML-KEM"), None, None, None, None),
            classify_algorithm(Some("LMS"), None, None, None, None),
            classify_algorithm(Some("AES"), None, None, Some("512"), None),
            classify_algorithm(Some("FN-DSA"), None, None, Some("512"), None),
        ] {
            assert_eq!(
                cls.parameter_set_status(),
                ParameterSetStatus::Unchecked,
                "{cls:?}"
            );
        }
        // An ML-KEM arc FIPS 203 does not assign names nothing.
        let unassigned = classify_algorithm(None, None, Some("2.16.840.1.101.3.4.4.9"), None, None);
        assert_eq!(unassigned.class, AlgorithmClass::Unknown);
    }

    /// Fields that name different algorithms are a contradiction, and the
    /// asset is classified as the most severe of them, so a classical
    /// algorithm cannot hide behind a field that names an approved one.
    #[test]
    fn fields_that_name_different_algorithms_contradict() {
        // (family, name, oid, parameter) → the classification
        for (family, name, oid, parameter, label) in [
            (
                Some("ML-DSA"),
                Some("RSA-2048"),
                None,
                Some("87"),
                "RSA-2048",
            ),
            (
                Some("ML-KEM"),
                Some("Totally-Not-RSA"),
                Some("1.2.840.113549.1.1.1"),
                Some("1024"),
                "RSA",
            ),
            (
                Some("ML-KEM"),
                Some("ML-KEM-768"),
                None,
                Some("1024"),
                "ML-KEM-1024",
            ),
            (
                Some("AES"),
                Some("AES-256-GCM"),
                None,
                Some("128"),
                "AES-128",
            ),
            (Some("SHA-2"), Some("MD5"), None, Some("384"), "MD5"),
        ] {
            let id = classify_algorithm_identity(family, name, oid, parameter, None);
            let at = format!("{family:?} {name:?} {oid:?} {parameter:?}");
            let conflict = id.conflict.unwrap_or_else(|| panic!("{at}: no conflict"));
            assert!(conflict.readings.len() >= 2, "{at}");
            assert_eq!(id.classification.label(), label, "{at}");
            assert!(
                conflict.describe().contains("algorithmFamily names "),
                "{at}"
            );
        }
        let conflict =
            classify_algorithm_identity(Some("ML-DSA"), Some("RSA-2048"), None, Some("87"), None)
                .conflict
                .expect("conflict");
        assert_eq!(
            conflict.describe(),
            "algorithmFamily names ML-DSA-87, name names RSA-2048"
        );
    }

    /// Fields that describe one algorithm agree: a name that repeats or
    /// narrows the family, a curve beside ECDSA, an OID of the family, and
    /// any name that is more than an algorithm name.
    #[test]
    fn fields_that_describe_one_algorithm_agree() {
        for (family, name, oid, parameter) in [
            (
                Some("ML-DSA"),
                Some("ML-DSA-87"),
                Some("2.16.840.1.101.3.4.3.19"),
                Some("87"),
            ),
            (Some("ML-DSA"), Some("ml-dsa-87-signing"), None, Some("87")),
            (
                Some("ML-DSA"),
                Some("Firmware signing, replaces RSA-2048"),
                None,
                Some("87"),
            ),
            (
                Some("ML-DSA"),
                Some("RSA key for the legacy API"),
                None,
                Some("87"),
            ),
            (
                Some("AES"),
                Some("AES-256-GCM"),
                Some("2.16.840.1.101.3.4.1.46"),
                Some("256"),
            ),
            (Some("AES"), Some("AES"), None, Some("256")),
            (Some("SHA-2"), Some("SHA-384"), None, Some("384")),
            (Some("RSA"), Some("RSA-PSS"), None, Some("3072")),
            (Some("ML-KEM"), Some("Kyber768"), None, Some("768")),
            (Some("ML-DSA"), Some("HashML-DSA-87"), None, Some("87")),
            (Some("ECDH"), Some("X25519"), None, None),
            (Some("EdDSA"), Some("Ed25519"), None, None),
            (None, Some("key exchange"), None, None),
        ] {
            let at = format!("{family:?} {name:?} {oid:?} {parameter:?}");
            assert!(!identity(family, name, oid, parameter).1, "{at}");
        }
        // A curve beside the scheme that uses it.
        let ecdsa = classify_algorithm_identity(
            Some("ECDSA"),
            Some("ECDSA-P384"),
            None,
            None,
            Some("secp384r1"),
        );
        assert!(ecdsa.conflict.is_none(), "{:?}", ecdsa.conflict);
        // A finer name completes the family it agrees with.
        assert_eq!(
            identity(Some("ML-KEM"), Some("Kyber768"), None, Some("768")).0,
            "ML-KEM-768"
        );
        let kyber = classify_algorithm(Some("ML-KEM"), Some("Kyber768"), None, Some("768"), None);
        assert_eq!(kyber.variant, Some(AlgorithmVariant::PreStandard));
        let hashed = classify_algorithm(
            Some("ML-DSA"),
            Some("HashML-DSA-87"),
            None,
            Some("87"),
            None,
        );
        assert_eq!(hashed.label(), "HashML-DSA-87");
    }

    /// The two parts of a hybrid may be joined by a plus sign with spaces
    /// around it, or by "with" or "plus"; "and" lists algorithms used
    /// apart, so it joins nothing.
    #[test]
    fn spaced_hybrid_names_are_hybrids() {
        for (name, label) in [
            ("X25519+ML-KEM-768", "X25519 + ML-KEM-768"),
            ("X25519 + ML-KEM-768", "X25519 + ML-KEM-768"),
            ("X25519 with ML-KEM-768", "X25519 + ML-KEM-768"),
            ("X25519 plus ML-KEM-768", "X25519 + ML-KEM-768"),
            ("ECDH P-384 + ML-KEM-1024", "ECDH-P-384 + ML-KEM-1024"),
            ("ECDSA P-384 + ML-DSA-87", "ECDSA-P-384 + ML-DSA-87"),
        ] {
            let cls = classify_algorithm(None, Some(name), None, None, None);
            assert_eq!(cls.class, AlgorithmClass::Hybrid, "{name}");
            assert_eq!(cls.label(), label, "{name}");
        }
        let apart = classify_algorithm(None, Some("X25519 and ML-KEM-768"), None, None, None);
        assert_eq!(apart.class, AlgorithmClass::ClassicalQuantumVulnerable);
    }

    /// A hash-based signature keeps the parameter set its name carries: the
    /// name "SLH-DSA-SHA2-128s" was read as an unsized SHA-2.
    #[test]
    fn hash_based_signature_names_keep_their_parameter_set() {
        for (name, label) in [
            ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"),
            ("SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f"),
            ("XMSS-SHA2_10_256", "XMSS-SHA2_10_256"),
            ("LMS_SHA256_M32_H10", "LMS-SHA256_M32_H10"),
        ] {
            let cls = classify_algorithm(None, Some(name), None, None, None);
            assert!(
                matches!(cls.class, AlgorithmClass::PostQuantum(_)),
                "{name}: {cls:?}"
            );
            assert_eq!(cls.label(), label, "{name}");
            assert_eq!(
                cls.parameter_set_status(),
                ParameterSetStatus::Defined,
                "{name}"
            );
        }
    }

    #[test]
    fn related_material_builder() {
        let key = RelatedCryptoMaterialProperties::new(CryptoMaterialType::PublicKey)
            .with_id("test-id".to_string())
            .with_state(CryptoMaterialState::Active)
            .with_size(2048)
            .with_algorithm_ref("algo/rsa-2048".to_string())
            .with_secured_by(SecuredBy {
                mechanism: "HSM".to_string(),
                algorithm_ref: Some("algo/aes-256".to_string()),
            });

        assert_eq!(key.material_type, CryptoMaterialType::PublicKey);
        assert_eq!(key.state, Some(CryptoMaterialState::Active));
        assert_eq!(key.size, Some(2048));
        assert!(key.secured_by.is_some());
    }
}
