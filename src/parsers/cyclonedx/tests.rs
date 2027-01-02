//! Unit tests of the `CycloneDX` parser, most of them end to end: a document in,
//! the normalized model out.

use super::component::map_cdx_external_ref_type;
use super::declarations::cdx_supports_cdxa;
use super::wire::CdxComponent;
use super::wire_xml::xml_spec_version;
use super::*;
use crate::model::{
    CertificationLevel, CipherSuite, CompletenessDeclaration, Component, ComponentType,
    CreatorType, CryptoFunction, CryptoPadding, DependencyType, ExternalRefType, HashAlgorithm,
    Ikev2TransformKind, NormalizedSbom, RemediationType, Severity, VexState, VulnerabilitySource,
};

/// Every component of a document is held as one of these before the
/// model is built, so its size times the component count is memory the
/// reader needs up front. Few components have a crypto block or a model
/// card: those are behind a pointer, and a component without them does
/// not pay for them. (With both inline the struct was 2,192 bytes.)
#[test]
fn a_wire_component_does_not_hold_the_rare_blocks_inline() {
    let size = std::mem::size_of::<CdxComponent>();
    assert!(
        size <= 800,
        "a wire component is {size} bytes: a large field was added inline"
    );
}

fn parse(xml: &str) -> NormalizedSbom {
    CycloneDxParser::new()
        .parse_str(xml)
        .expect("XML should parse")
}

/// CDXA was introduced in 1.6: the gate must reject every earlier or
/// unparseable specVersion and accept 1.6+.
/// CycloneDX 1.6+ component `<authors>` and `<manufacturer>` in XML.
#[test]
fn xml_component_authors_and_manufacturer() {
    let sbom = parse(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>lib</name>
      <manufacturer><name>Maker GmbH</name></manufacturer>
      <authors><author><name>Jane Dev</name></author><author><name>Joe Dev</name></author></authors>
    </component>
  </components>
</bom>"#,
    );
    let lib = component(&sbom, "lib");
    assert_eq!(lib.author.as_deref(), Some("Jane Dev; Joe Dev"));
    assert_eq!(
        lib.manufacturer.as_ref().map(|m| m.name.as_str()),
        Some("Maker GmbH")
    );
}

/// An empty `<hash>` element parses to an empty digest, as an empty JSON
/// `content` does, so the hash checks can say it does not count instead
/// of the document failing to parse.
#[test]
fn xml_empty_hash_content_parses_as_an_empty_digest() {
    let sbom = parse(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library">
      <name>lib</name>
      <hashes>
        <hash alg="SHA-256"></hash>
        <hash alg="SHA-512"/>
      </hashes>
    </component>
  </components>
</bom>"#,
    );
    let lib = component(&sbom, "lib");
    let digests: Vec<(&HashAlgorithm, &str)> = lib
        .hashes
        .iter()
        .map(|h| (&h.algorithm, h.value.as_str()))
        .collect();
    assert_eq!(
        digests,
        vec![(&HashAlgorithm::Sha256, ""), (&HashAlgorithm::Sha512, "")]
    );
}

/// XML repeats `<encr>`/`<ke>`/… directly under `ikev2TransformTypes`;
/// each is the 1.6 bom-ref text or a 1.7 element with child fields.
#[test]
fn xml_ikev2_transforms_both_forms() {
    let sbom = parse(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="p">
      <name>ipsec</name>
      <cryptoProperties><assetType>protocol</assetType>
        <protocolProperties><type>ikev2</type>
          <ikev2TransformTypes>
            <encr><name>ENCR_AES_CBC</name><keyLength>128</keyLength></encr>
            <encr>legacy-encr-ref</encr>
            <ke><group>37</group></ke>
            <esn>true</esn>
            <auth><name>Digital Signature</name><algorithm>sig</algorithm></auth>
          </ikev2TransformTypes>
        </protocolProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let ike = component(&sbom, "ipsec")
        .crypto_properties
        .as_ref()
        .and_then(|cp| cp.protocol_properties.as_ref())
        .and_then(|p| p.ikev2_transform_types.clone())
        .expect("IKEv2 transform types");
    assert_eq!(ike.encr, ["ENCR_AES_CBC", "legacy-encr-ref"]);
    assert_eq!(ike.ke, ["ML-KEM-1024"]);
    assert_eq!(ike.auth, ["sig"]);
    assert_eq!(ike.transforms[0].key_length, Some(128));
    assert_eq!(ike.transforms[2].group, Some(37));
}

/// RFC 9370 additional key exchanges have no CycloneDX 1.7 field; they
/// are read from `addke1`…`addke7`, shaped like `ke`, in JSON and XML
/// alike, into the typed transforms only — never into the KE list.
#[test]
fn ikev2_additional_key_exchanges_json_and_xml() {
    let json = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                {"type":"cryptographic-asset","name":"ipsec","cryptoProperties":{
                    "assetType":"protocol","protocolProperties":{"type":"ikev2",
                    "ikev2TransformTypes":{"ke":[{"group":20}],
                        "addke1":[{"group":37},{"group":0}],"addke3":["kem-ref"]}}}}]}"#,
    );
    let xml = parse(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="p">
      <name>ipsec</name>
      <cryptoProperties><assetType>protocol</assetType>
        <protocolProperties><type>ikev2</type>
          <ikev2TransformTypes>
            <ke><group>20</group></ke>
            <addke1><group>37</group></addke1>
            <addke1><group>0</group></addke1>
            <addke3>kem-ref</addke3>
          </ikev2TransformTypes>
        </protocolProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    for sbom in [&json, &xml] {
        let ike = component(sbom, "ipsec")
            .crypto_properties
            .as_ref()
            .and_then(|cp| cp.protocol_properties.as_ref())
            .and_then(|p| p.ikev2_transform_types.clone())
            .expect("IKEv2 transform types");
        let transforms: Vec<_> = ike
            .transforms
            .iter()
            .map(|t| (t.kind, t.group, t.algorithm_ref.as_deref()))
            .collect();
        assert_eq!(
            transforms,
            [
                (Ikev2TransformKind::Ke, Some(20), None),
                (Ikev2TransformKind::Addke1, Some(37), None),
                (Ikev2TransformKind::Addke1, Some(0), None),
                (Ikev2TransformKind::Addke3, None, Some("kem-ref")),
            ]
        );
        assert_eq!(ike.ke, ["ECDH-secp384r1"]);
    }
}

/// In XML, `relatedCryptographicAssets` wraps repeated
/// `<relatedCryptographicAsset>` elements (bom-1.7.xsd), and the 1.6
/// `<curve>` is read as in JSON. An empty wrapper parses to nothing.
#[test]
fn xml_related_crypto_assets_and_curve() {
    let sbom = parse(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="alg">
      <name>ka</name>
      <cryptoProperties><assetType>algorithm</assetType>
        <algorithmProperties><primitive>key-agree</primitive><curve>secp256r1</curve></algorithmProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="c1">
      <name>cert</name>
      <cryptoProperties><assetType>certificate</assetType>
        <certificateProperties><relatedCryptographicAssets>
          <relatedCryptographicAsset><type>algorithm</type><ref>alg</ref></relatedCryptographicAsset>
          <relatedCryptographicAsset><type>publicKey</type><ref>pk</ref></relatedCryptographicAsset>
        </relatedCryptographicAssets></certificateProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="c2">
      <name>empty</name>
      <cryptoProperties><assetType>certificate</assetType>
        <certificateProperties><relatedCryptographicAssets/></certificateProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let cp = |name: &str| component(&sbom, name).crypto_properties.clone().unwrap();
    assert_eq!(
        cp("ka")
            .algorithm_properties
            .unwrap()
            .elliptic_curve
            .as_deref(),
        Some("secp256r1")
    );
    let cert = cp("cert").certificate_properties.unwrap();
    assert_eq!(cert.signature_algorithm_ref.as_deref(), Some("alg"));
    assert_eq!(cert.subject_public_key_ref.as_deref(), Some("pk"));
    assert!(
        cp("empty")
            .certificate_properties
            .unwrap()
            .related_crypto_assets
            .is_empty()
    );
}

/// XML `algorithmProperties` read like JSON: `<certificationLevel>`
/// repeats directly, and `<cryptoFunctions>` wraps `<cryptoFunction>`
/// elements (which used to fail the whole document).
#[test]
fn xml_algorithm_properties_read_like_json() {
    let xml = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="aes">
      <name>AES-256-GCM</name>
      <cryptoProperties>
        <assetType>algorithm</assetType>
        <algorithmProperties>
          <primitive>ae</primitive>
          <algorithmFamily>AES</algorithmFamily>
          <parameterSetIdentifier>256</parameterSetIdentifier>
          <executionEnvironment>software-encrypted-ram</executionEnvironment>
          <implementationPlatform>x86_64</implementationPlatform>
          <certificationLevel>fips140-3-l1</certificationLevel>
          <certificationLevel>cc-eal4</certificationLevel>
          <mode>gcm</mode>
          <cryptoFunctions>
            <cryptoFunction>keygen</cryptoFunction>
            <cryptoFunction>encrypt</cryptoFunction>
            <cryptoFunction>decrypt</cryptoFunction>
            <cryptoFunction>tag</cryptoFunction>
          </cryptoFunctions>
          <classicalSecurityLevel>256</classicalSecurityLevel>
          <nistQuantumSecurityLevel>1</nistQuantumSecurityLevel>
        </algorithmProperties>
        <oid>2.16.840.1.101.3.4.1.46</oid>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="rsa">
      <name>RSA-3072</name>
      <cryptoProperties>
        <assetType>algorithm</assetType>
        <algorithmProperties>
          <primitive>pke</primitive>
          <algorithmFamily>RSA</algorithmFamily>
          <parameterSetIdentifier>3072</parameterSetIdentifier>
          <padding>oaep</padding>
          <cryptoFunctions><cryptoFunction>encrypt</cryptoFunction></cryptoFunctions>
        </algorithmProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="ecdh">
      <name>ECDH-P256</name>
      <cryptoProperties>
        <assetType>algorithm</assetType>
        <algorithmProperties>
          <primitive>key-agree</primitive>
          <curve>secp256r1</curve>
          <ellipticCurve>secg/secp256r1</ellipticCurve>
        </algorithmProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let json = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
                {"type":"cryptographic-asset","bom-ref":"aes","name":"AES-256-GCM",
                 "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{
                    "primitive":"ae","algorithmFamily":"AES","parameterSetIdentifier":"256",
                    "executionEnvironment":"software-encrypted-ram",
                    "implementationPlatform":"x86_64",
                    "certificationLevel":["fips140-3-l1","cc-eal4"],"mode":"gcm",
                    "cryptoFunctions":["keygen","encrypt","decrypt","tag"],
                    "classicalSecurityLevel":256,"nistQuantumSecurityLevel":1},
                    "oid":"2.16.840.1.101.3.4.1.46"}},
                {"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA-3072",
                 "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{
                    "primitive":"pke","algorithmFamily":"RSA","parameterSetIdentifier":"3072",
                    "padding":"oaep","cryptoFunctions":["encrypt"]}}},
                {"type":"cryptographic-asset","bom-ref":"ecdh","name":"ECDH-P256",
                 "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{
                    "primitive":"key-agree","curve":"secp256r1",
                    "ellipticCurve":"secg/secp256r1"}}}]}"#,
    );
    for name in ["AES-256-GCM", "RSA-3072", "ECDH-P256"] {
        assert_eq!(
            component(&xml, name).crypto_properties,
            component(&json, name).crypto_properties,
            "{name}"
        );
    }
    let algo = |name: &str| {
        component(&xml, name)
            .crypto_properties
            .clone()
            .and_then(|cp| cp.algorithm_properties)
            .expect("algorithm properties")
    };
    let aes = algo("AES-256-GCM");
    assert_eq!(
        aes.crypto_functions,
        [
            CryptoFunction::Keygen,
            CryptoFunction::Encrypt,
            CryptoFunction::Decrypt,
            CryptoFunction::Tag
        ]
    );
    assert_eq!(
        aes.certification_level,
        [CertificationLevel::Fips140_3L1, CertificationLevel::CcEal4]
    );
    assert_eq!(aes.nist_quantum_security_level, Some(1));
    assert_eq!(algo("RSA-3072").padding, Some(CryptoPadding::Oaep));
    assert_eq!(
        algo("ECDH-P256").elliptic_curve.as_deref(),
        Some("secg/secp256r1")
    );
}

/// XML `protocolProperties` read like JSON: `<cipherSuites>` wraps
/// `<cipherSuite>` elements whose algorithm references, identifiers and
/// 1.7 TLS groups and signature schemes are wrapped too, and the
/// `cryptoRefArray` references repeat as `<cryptoRef>`, merged with the
/// 1.7 related assets. Suites used to come out as one empty suite and
/// the references were dropped.
#[test]
fn xml_protocol_properties_read_like_json() {
    let xml = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="tls">
      <name>TLS 1.3</name>
      <cryptoProperties>
        <assetType>protocol</assetType>
        <protocolProperties>
          <type>tls</type>
          <version>1.3</version>
          <cipherSuites>
            <cipherSuite>
              <name>TLS_AES_256_GCM_SHA384</name>
              <algorithms><algorithm>aes</algorithm><algorithm>sha384</algorithm></algorithms>
              <identifiers><identifier>0x13</identifier><identifier>0x02</identifier></identifiers>
              <tlsGroups><group>MLKEM1024</group><group>0x11EC</group></tlsGroups>
              <tlsSignatureSchemes><signatureScheme>mldsa87</signatureScheme></tlsSignatureSchemes>
            </cipherSuite>
            <cipherSuite>
              <name>TLS_CHACHA20_POLY1305_SHA256</name>
              <algorithms><algorithm>chacha</algorithm></algorithms>
            </cipherSuite>
          </cipherSuites>
          <cryptoRef>cert</cryptoRef>
          <cryptoRef>key</cryptoRef>
          <relatedCryptographicAssets>
            <relatedCryptographicAsset><type>publicKey</type><ref>key</ref></relatedCryptographicAsset>
            <relatedCryptographicAsset><type>algorithm</type><ref>aes</ref></relatedCryptographicAsset>
          </relatedCryptographicAssets>
        </protocolProperties>
        <oid>1.3.18.0.2.32.104</oid>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let json = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
                {"type":"cryptographic-asset","bom-ref":"tls","name":"TLS 1.3",
                 "cryptoProperties":{"assetType":"protocol","protocolProperties":{
                    "type":"tls","version":"1.3","cipherSuites":[
                        {"name":"TLS_AES_256_GCM_SHA384","algorithms":["aes","sha384"],
                         "identifiers":["0x13","0x02"],"tlsGroups":["MLKEM1024","0x11EC"],
                         "tlsSignatureSchemes":["mldsa87"]},
                        {"name":"TLS_CHACHA20_POLY1305_SHA256","algorithms":["chacha"]}],
                    "cryptoRefArray":["cert","key"],
                    "relatedCryptographicAssets":[{"type":"publicKey","ref":"key"},
                        {"type":"algorithm","ref":"aes"}]},
                    "oid":"1.3.18.0.2.32.104"}}]}"#,
    );
    assert_eq!(
        component(&xml, "TLS 1.3").crypto_properties,
        component(&json, "TLS 1.3").crypto_properties
    );
    let proto = component(&xml, "TLS 1.3")
        .crypto_properties
        .clone()
        .and_then(|cp| cp.protocol_properties)
        .expect("protocol properties");
    assert_eq!(
        proto.cipher_suites,
        [
            CipherSuite {
                name: Some("TLS_AES_256_GCM_SHA384".to_string()),
                algorithms: vec!["aes".to_string(), "sha384".to_string()],
                identifiers: vec!["0x13".to_string(), "0x02".to_string()],
                tls_groups: vec!["MLKEM1024".to_string(), "0x11EC".to_string()],
                tls_signature_schemes: vec!["mldsa87".to_string()],
            },
            CipherSuite {
                name: Some("TLS_CHACHA20_POLY1305_SHA256".to_string()),
                algorithms: vec!["chacha".to_string()],
                ..CipherSuite::default()
            },
        ]
    );
    assert_eq!(proto.crypto_ref_array, ["cert", "key", "aes"]);
}

/// Unexpected content in the XML crypto lists is ignored instead of
/// failing the document: empty wrappers, text where the items belong,
/// and unknown child elements.
#[test]
fn xml_crypto_lists_tolerate_unexpected_content() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="cryptographic-asset">
      <name>empty</name>
      <cryptoProperties><assetType>algorithm</assetType>
        <algorithmProperties><cryptoFunctions/></algorithmProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset">
      <name>text</name>
      <cryptoProperties><assetType>algorithm</assetType>
        <algorithmProperties><cryptoFunctions>sign verify</cryptoFunctions></algorithmProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset">
      <name>unknown-child</name>
      <cryptoProperties><assetType>algorithm</assetType>
        <algorithmProperties><cryptoFunctions>
          <note>vendor note</note><cryptoFunction>sign</cryptoFunction>
        </cryptoFunctions></algorithmProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset">
      <name>proto</name>
      <cryptoProperties><assetType>protocol</assetType>
        <protocolProperties><type>tls</type>
          <cipherSuites>
            stray text
            <cipherSuite/>
            <cipherSuite>
              <name>S</name><algorithms/><identifiers>0x13</identifiers><extra>1</extra>
              <tlsGroups>x25519</tlsGroups><tlsSignatureSchemes/>
            </cipherSuite>
            <cipherSuite>
              <tlsGroups><note>vendor note</note><group>x25519</group></tlsGroups>
            </cipherSuite>
          </cipherSuites>
        </protocolProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let functions = |name: &str| {
        component(&sbom, name)
            .crypto_properties
            .clone()
            .and_then(|cp| cp.algorithm_properties)
            .map(|a| a.crypto_functions)
            .expect("algorithm properties")
    };
    assert!(functions("empty").is_empty());
    assert!(functions("text").is_empty());
    assert_eq!(functions("unknown-child"), [CryptoFunction::Sign]);
    let suites = component(&sbom, "proto")
        .crypto_properties
        .clone()
        .and_then(|cp| cp.protocol_properties)
        .map(|p| p.cipher_suites)
        .expect("protocol properties");
    assert_eq!(
        suites,
        [
            CipherSuite::default(),
            CipherSuite {
                name: Some("S".to_string()),
                ..CipherSuite::default()
            },
            CipherSuite {
                tls_groups: vec!["x25519".to_string()],
                ..CipherSuite::default()
            },
        ]
    );
}

/// Every 1.7 crypto element of an XSD-valid document parses, whether or
/// not the model reads it.
#[test]
fn xml_17_crypto_elements_parse_whether_read_or_not() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="cryptographic-asset" bom-ref="cert">
      <name>cert</name>
      <cryptoProperties>
        <assetType>certificate</assetType>
        <certificateProperties>
          <serialNumber>01:02</serialNumber>
          <subjectName>CN=a</subjectName>
          <certificateFormat>X.509</certificateFormat>
          <certificateFileExtension>pem</certificateFileExtension>
          <fingerprint alg="SHA-256">a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2</fingerprint>
          <certificateState><state>active</state><reason>issued</reason></certificateState>
          <creationDate>2026-01-01T00:00:00Z</creationDate>
          <certificateExtensions>
            <certificateExtension>
              <commonExtensionName>keyUsage</commonExtensionName>
              <commonExtensionValue>digitalSignature</commonExtensionValue>
            </certificateExtension>
            <certificateExtension><customExtensionName>x</customExtensionName></certificateExtension>
          </certificateExtensions>
        </certificateProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="key">
      <name>key</name>
      <cryptoProperties>
        <assetType>related-crypto-material</assetType>
        <relatedCryptoMaterialProperties>
          <type>public-key</type>
          <value>MIIB</value>
          <size>256</size>
          <fingerprint alg="SHA-256">d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5</fingerprint>
        </relatedCryptoMaterialProperties>
      </cryptoProperties>
    </component>
    <component type="cryptographic-asset" bom-ref="tls">
      <name>tls</name>
      <cryptoProperties>
        <assetType>protocol</assetType>
        <protocolProperties>
          <type>tls</type>
          <cipherSuites>
            <cipherSuite>
              <name>TLS_AES_256_GCM_SHA384</name>
              <identifiers><identifier>0x13</identifier><identifier>0x02</identifier></identifiers>
              <tlsGroups><group>x25519mlkem768</group></tlsGroups>
              <tlsSignatureSchemes><signatureScheme>mldsa87</signatureScheme></tlsSignatureSchemes>
            </cipherSuite>
          </cipherSuites>
          <cryptoRef>cert</cryptoRef>
        </protocolProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>"#,
    );
    let cp = |name: &str| {
        component(&sbom, name)
            .crypto_properties
            .clone()
            .expect("crypto properties")
    };
    assert_eq!(
        cp("cert")
            .certificate_properties
            .and_then(|c| c.certificate_extension)
            .as_deref(),
        Some("pem")
    );
    assert_eq!(
        cp("key")
            .related_crypto_material_properties
            .and_then(|m| m.size),
        Some(256)
    );
    let proto = cp("tls").protocol_properties.expect("protocol properties");
    assert_eq!(proto.cipher_suites[0].identifiers, ["0x13", "0x02"]);
    assert_eq!(proto.cipher_suites[0].tls_groups, ["x25519mlkem768"]);
    assert_eq!(proto.cipher_suites[0].tls_signature_schemes, ["mldsa87"]);
    assert_eq!(proto.crypto_ref_array, ["cert"]);
}

/// The 1.7 `isExternal` attribute is an XML Schema boolean: `true` or `1`
/// is true; absent, `false`, or malformed it is the default false, and a
/// malformed value does not fail the document.
#[test]
fn xml_is_external_reads_schema_booleans() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="library" isExternal="true">
      <name>a</name><versionRange>vers:npm/&gt;=1.0.0|&lt;2.0.0</versionRange>
    </component>
    <component type="library" isExternal="1"><name>b</name></component>
    <component type="library" isExternal="false"><name>c</name></component>
    <component type="library"><name>d</name></component>
    <component type="library" isExternal="True"><name>e</name></component>
  </components>
</bom>"#,
    );
    let external: Vec<bool> = ["a", "b", "c", "d", "e"]
        .into_iter()
        .map(|name| component(&sbom, name).is_external)
        .collect();
    assert_eq!(external, [true, true, false, false, false]);
    assert_eq!(
        component(&sbom, "a").version_range.as_deref(),
        Some("vers:npm/>=1.0.0|<2.0.0")
    );
}

#[test]
fn cdxa_version_gate() {
    assert!(!cdx_supports_cdxa("1.4"));
    assert!(!cdx_supports_cdxa("1.5"));
    assert!(cdx_supports_cdxa("1.6"));
    assert!(cdx_supports_cdxa("1.7"));
    assert!(cdx_supports_cdxa("2.0"));
    assert!(!cdx_supports_cdxa(""));
    assert!(!cdx_supports_cdxa("not-a-version"));
}

fn component<'a>(sbom: &'a NormalizedSbom, name: &str) -> &'a Component {
    sbom.components
        .values()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("component {name} not found"))
}

/// A hostile leading rating (severity "none") must not freeze severity and
/// suppress a later CVSS-10 rating — highest severity across ratings wins.
#[test]
fn severity_takes_max_across_ratings_not_first() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c"}],
                    "ratings":[{"severity":"none"},{"method":"CVSSv3","score":10.0,"severity":"critical"}]}]}"#,
    );
    let comp = component(&sbom, "libc");
    assert_eq!(comp.vulnerabilities.len(), 1);
    assert_eq!(comp.vulnerabilities[0].severity, Some(Severity::Critical));
}

/// An unknown/misspelled VEX justification must yield None, never fabricate
/// ComponentNotPresent (the strongest "it isn't even here" claim).
#[test]
fn unknown_vex_justification_is_none_not_component_not_present() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c"}],
                    "analysis":{"state":"not_affected","justification":"totally_made_up"}}]}"#,
    );
    let comp = component(&sbom, "libc");
    let vex = comp.vulnerabilities[0].vex_status.as_ref().unwrap();
    assert_eq!(vex.justification, None);
}

/// A trailing fabricated `not_affected` must not erase an earlier real
/// `affected` at the component-level VEX slot.
#[test]
fn component_vex_keeps_highest_risk_not_last_wins() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}],
                "vulnerabilities":[
                    {"id":"CVE-REAL","affects":[{"ref":"c"}],"analysis":{"state":"affected"}},
                    {"id":"CVE-FAKE","affects":[{"ref":"c"}],"analysis":{"state":"not_affected"}}]}"#,
    );
    let comp = component(&sbom, "libc");
    assert_eq!(
        comp.vex_status.as_ref().map(|v| &v.status),
        Some(&VexState::Affected),
        "a fabricated not_affected must not override a real affected"
    );
}

/// `exploitable` must map to Affected, not collapse to UnderInvestigation.
#[test]
fn exploitable_state_maps_to_affected() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c"}],"analysis":{"state":"exploitable"}}]}"#,
    );
    let comp = component(&sbom, "libc");
    assert_eq!(
        comp.vulnerabilities[0]
            .vex_status
            .as_ref()
            .map(|v| &v.status),
        Some(&VexState::Affected)
    );
}

/// A huge vulnerability description must be capped, and repeated affects
/// targets deduped — bounding the memory-amplification fan-out.
#[test]
fn huge_description_is_capped_and_affects_deduped() {
    let big = "A".repeat(2 * 1024 * 1024); // 2 MiB
    let json = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}}],
                "vulnerabilities":[{{"id":"CVE-1","description":"{big}",
                    "affects":[{{"ref":"c"}},{{"ref":"c"}},{{"ref":"c"}}]}}]}}"#
    );
    let sbom = parse_json(&json);
    let comp = component(&sbom, "libc");
    assert_eq!(
        comp.vulnerabilities.len(),
        1,
        "duplicate affects must dedup"
    );
    let desc = comp.vulnerabilities[0].description.as_ref().unwrap();
    assert!(
        desc.len() <= super::super::MAX_VULN_DESCRIPTION_BYTES + 32,
        "description must be capped, got {} bytes",
        desc.len()
    );
}

/// affects[].versions per-entry status must gate the attachment itself:
/// a component whose exact version is listed "unaffected" gets no vuln,
/// while one whose version is listed "affected" still does.
#[test]
fn unaffected_version_status_skips_vuln_attachment() {
    let vulns = r#""vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c","versions":[
            {"version":"1.2.3","status":"affected"},
            {"version":"2.0.0","status":"unaffected"}]}]}]"#;
    let json = |version: &str| {
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5",
                    "components":[{{"type":"library","bom-ref":"c","name":"libc","version":"{version}","purl":"pkg:npm/libc@{version}"}}],
                    {vulns}}}"#
        )
    };

    let affected = parse_json(&json("1.2.3"));
    assert_eq!(
        component(&affected, "libc").vulnerabilities.len(),
        1,
        "version listed as affected must receive the vuln"
    );

    let unaffected = parse_json(&json("2.0.0"));
    assert_eq!(
        component(&unaffected, "libc").vulnerabilities.len(),
        0,
        "version explicitly listed as unaffected must not receive the vuln"
    );

    // Unlisted version: conservative — attach.
    let unlisted = parse_json(&json("3.0.0"));
    assert_eq!(component(&unlisted, "libc").vulnerabilities.len(), 1);
}

/// Range entries and versionless components never trigger the
/// "unaffected" skip — no vers-range parsing, false positives are safer.
#[test]
fn unaffected_skip_ignores_ranges_and_versionless_components() {
    let ranged = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"2.0.0","purl":"pkg:npm/libc@2.0.0"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c","versions":[
                    {"range":"vers:npm/>=2.0.0","status":"unaffected"}]}]}]}"#,
    );
    assert_eq!(
        component(&ranged, "libc").vulnerabilities.len(),
        1,
        "unaffected range entries must not skip (no range parsing)"
    );

    let versionless = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c","versions":[
                    {"version":"2.0.0","status":"unaffected"}]}]}]}"#,
    );
    assert_eq!(
        component(&versionless, "libc").vulnerabilities.len(),
        1,
        "a component without a concrete version always attaches"
    );
}

/// Non-CVSS rating methods (OWASP/SSVC) must not be mislabeled as CVSS.
#[test]
fn non_cvss_rating_method_produces_no_cvss_score() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","bom-ref":"c","name":"libc","version":"1.0","purl":"pkg:npm/libc@1.0"}],
                "vulnerabilities":[{"id":"CVE-1","affects":[{"ref":"c"}],
                    "ratings":[{"method":"OWASP","score":5.0}]}]}"#,
    );
    let comp = component(&sbom, "libc");
    assert!(
        comp.vulnerabilities[0].cvss.is_empty(),
        "an OWASP rating must not become a CVSS score"
    );
}

#[test]
fn test_xml_component_attributes_parse() {
    let sbom = parse(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="pkg:npm/lodash@4.17.21">
      <name>lodash</name>
      <version>4.17.21</version>
      <purl>pkg:npm/lodash@4.17.21</purl>
    </component>
  </components>
</bom>"#,
    );

    assert_eq!(sbom.component_count(), 1);
    let comp = component(&sbom, "lodash");
    assert_eq!(comp.component_type, ComponentType::Library);
    assert_eq!(comp.version.as_deref(), Some("4.17.21"));
    assert_eq!(
        comp.identifiers.purl.as_deref(),
        Some("pkg:npm/lodash@4.17.21")
    );
    assert_eq!(comp.identifiers.format_id, "pkg:npm/lodash@4.17.21");
}

#[test]
fn test_xml_license_choice() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library">
      <name>lib-a</name>
      <licenses>
        <license><id>MIT</id></license>
        <license><name>Custom License</name></license>
        <expression>Apache-2.0 OR MIT</expression>
      </licenses>
    </component>
  </components>
</bom>"#,
    );

    let declared: Vec<&str> = component(&sbom, "lib-a")
        .licenses
        .declared
        .iter()
        .map(|l| l.expression.as_str())
        .collect();
    assert_eq!(declared, vec!["MIT", "Custom License", "Apache-2.0 OR MIT"]);
}

#[test]
fn test_xml_sha256_hash_parses() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library">
      <name>lib-a</name>
      <hashes>
        <hash alg="SHA-256">d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592</hash>
      </hashes>
    </component>
  </components>
</bom>"#,
    );

    let comp = component(&sbom, "lib-a");
    assert_eq!(comp.hashes.len(), 1);
    assert_eq!(comp.hashes[0].algorithm, HashAlgorithm::Sha256);
    assert_eq!(
        comp.hashes[0].value,
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    );
}

#[test]
fn test_xml_nested_dependencies_produce_edges() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="application" bom-ref="app">
      <name>app</name>
    </component>
    <component type="library" bom-ref="lib-a">
      <name>lib-a</name>
    </component>
    <component type="library" bom-ref="lib-b">
      <name>lib-b</name>
    </component>
  </components>
  <dependencies>
    <dependency ref="app">
      <dependency ref="lib-a"/>
      <dependency ref="lib-b"/>
    </dependency>
    <dependency ref="lib-a">
      <dependency ref="lib-b"/>
    </dependency>
  </dependencies>
</bom>"#,
    );

    assert_eq!(sbom.edges.len(), 3);
    let app_id = &component(&sbom, "app").canonical_id;
    let lib_b_id = &component(&sbom, "lib-b").canonical_id;
    assert!(
        sbom.edges
            .iter()
            .any(|e| &e.from == app_id && &e.to == lib_b_id)
    );
}

#[test]
fn test_xml_metadata_component_becomes_primary() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata>
    <timestamp>2024-01-15T10:00:00Z</timestamp>
    <component type="application" bom-ref="acme-app">
      <name>acme-app</name>
      <version>1.0.0</version>
    </component>
  </metadata>
  <components>
    <component type="library">
      <name>lib-a</name>
    </component>
  </components>
</bom>"#,
    );

    assert_eq!(sbom.component_count(), 2);
    let primary_id = sbom
        .primary_component_id
        .as_ref()
        .expect("primary component should be set");
    assert_eq!(
        sbom.components.get(primary_id).map(|c| c.name.as_str()),
        Some("acme-app")
    );
}

/// Review finding V10: XML metadata reaches the document fields JSON
/// fills. Authors become Person creators, `manufacturer` an Organization
/// creator (winning over the deprecated `manufacture`), the first
/// lifecycle names the phase, the first composition's aggregate sets the
/// completeness declaration, and the TLP is read.
#[test]
fn xml_metadata_maps_to_the_json_document_fields() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <metadata>
    <lifecycles>
      <lifecycle><name>staging</name><description>Pre-release soak</description></lifecycle>
      <lifecycle><phase>operations</phase></lifecycle>
    </lifecycles>
    <tools><tool><vendor>Example</vendor><name>legacy-gen</name><version>1.0</version></tool></tools>
    <authors>
      <author><name>Jane Doe</name><email>jane@example.com</email></author>
      <author><email>ops@example.com</email></author>
    </authors>
    <manufacturer>
      <name>Maker Corp</name>
      <url>https://maker.example</url>
      <contact><name>SBOM desk</name></contact>
      <contact><email>sbom@maker.example</email></contact>
    </manufacturer>
    <manufacture><name>Legacy Corp</name></manufacture>
    <distributionConstraints><tlp>AMBER</tlp></distributionConstraints>
  </metadata>
  <compositions>
    <composition><aggregate>incomplete_first_party_only</aggregate></composition>
    <composition><aggregate>complete</aggregate></composition>
  </compositions>
</bom>"#,
    );
    let doc = &sbom.document;
    let creators: Vec<(&CreatorType, &str, Option<&str>)> = doc
        .creators
        .iter()
        .map(|c| (&c.creator_type, c.name.as_str(), c.email.as_deref()))
        .collect();
    assert_eq!(
        creators,
        [
            (&CreatorType::Tool, "legacy-gen 1.0", None),
            (&CreatorType::Person, "Jane Doe", Some("jane@example.com")),
            (
                &CreatorType::Person,
                "ops@example.com",
                Some("ops@example.com")
            ),
            (
                &CreatorType::Organization,
                "Maker Corp",
                Some("sbom@maker.example")
            ),
        ]
    );
    assert_eq!(doc.lifecycle_phase.as_deref(), Some("staging"));
    assert_eq!(
        doc.completeness_declaration,
        CompletenessDeclaration::IncompleteFirstPartyOnly
    );
    assert_eq!(doc.distribution_classification.as_deref(), Some("AMBER"));
}

/// The 1.5+ `<tools>` form lists components, then services, like the
/// JSON object form; tool detail beyond name and version is ignored, and
/// an empty `<tools/>` names no tool.
#[test]
fn xml_tools_components_and_services_become_tool_creators() {
    let tools = |metadata: &str| -> Vec<String> {
        parse(&format!(
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata>{metadata}</metadata>
</bom>"#
        ))
        .document
        .creators
        .into_iter()
        .filter(|c| c.creator_type == CreatorType::Tool)
        .map(|c| c.name)
        .collect()
    };
    assert_eq!(
        tools(
            r#"<tools>
      <components>
        <component type="application" bom-ref="gen">
          <group>org.example</group>
          <name>gen</name>
          <version>2.0</version>
          <hashes><hash alg="SHA-256">aa</hash></hashes>
        </component>
        <component type="library"><name>plugin</name></component>
      </components>
      <services>
        <service><name>enricher</name><version>2026.09</version></service>
      </services>
    </tools>"#
        ),
        ["gen 2.0", "plugin", "enricher 2026.09"]
    );
    assert!(tools("<tools/>").is_empty());
}

/// An enveloped XML-DSig signature maps to the document signature the
/// way JSF does in JSON: the declared SignatureMethod algorithm and
/// whether a SignatureValue is present. Nothing is verified. Prefixed
/// and default-namespace spellings both count, the first of several
/// signatures stands for the document, and an unsigned BOM has none.
#[test]
fn xml_enveloped_signature_reads_method_and_value_presence() {
    let signature = |xml: &str| {
        parse(&format!(
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" version="1">
  <components><component type="library"><name>lib</name></component></components>
  {xml}
</bom>"#
        ))
        .document
        .signature
        .map(|s| (s.algorithm, s.has_value))
    };
    let rsa = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    let signed = Some((rsa.to_string(), true));
    assert_eq!(
        signature(&format!(
            r#"<ds:Signature>
    <ds:SignedInfo><ds:SignatureMethod Algorithm="{rsa}"/></ds:SignedInfo>
    <ds:SignatureValue Id="sv">
      QUJD
      REVG
    </ds:SignatureValue>
    <ds:KeyInfo><ds:KeyName>release</ds:KeyName></ds:KeyInfo>
  </ds:Signature>"#
        )),
        signed
    );
    assert_eq!(
        signature(&format!(
            r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo><SignatureMethod Algorithm="{rsa}"/></SignedInfo>
    <SignatureValue>QUJD</SignatureValue>
  </Signature>"#
        )),
        signed
    );
    assert_eq!(
        signature("<ds:Signature><ds:SignedInfo/><ds:SignatureValue/></ds:Signature>"),
        Some(("unknown".to_string(), false))
    );
    assert_eq!(
        signature(&format!(
            r#"<ds:Signature><ds:SignatureValue>QUJD</ds:SignatureValue></ds:Signature>
  <ds:Signature><ds:SignedInfo><ds:SignatureMethod Algorithm="{rsa}"/></ds:SignedInfo></ds:Signature>"#
        )),
        Some(("unknown".to_string(), true))
    );
    assert_eq!(signature(""), None);
}

/// A JSON document can carry one signature, several signers or a chain of
/// signatures. It is signed when one of them has a value, and the first
/// that has one names the algorithm.
#[test]
fn json_signature_is_read_in_each_of_its_forms() {
    let signature = |jsf: &str| {
        CycloneDxParser::new()
            .parse_str(&format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"signature":{jsf}}}"#
            ))
            .expect("the document parses")
            .document
            .signature
            .map(|s| (s.algorithm, s.has_value))
    };
    let read = |algorithm: &str, signed: bool| Some((algorithm.to_string(), signed));
    let signed = r#"{"algorithm":"ES256","value":"abc"}"#;
    let without = r#"{"algorithm":"RS512"}"#;
    for (jsf, expected) in [
        (signed.to_string(), read("ES256", true)),
        (format!(r#"{{"signers":[{signed}]}}"#), read("ES256", true)),
        (format!(r#"{{"chain":[{signed}]}}"#), read("ES256", true)),
        (
            format!(r#"{{"signers":[{without},{signed}]}}"#),
            read("ES256", true),
        ),
        (r#"{"value":"abc"}"#.to_string(), read("unknown", true)),
        // Nothing is signed.
        (without.to_string(), read("RS512", false)),
        (
            r#"{"algorithm":"ES256","value":""}"#.to_string(),
            read("ES256", false),
        ),
        (
            format!(r#"{{"signers":[{without}]}}"#),
            read("unknown", false),
        ),
        (r#"{"signers":[]}"#.to_string(), read("unknown", false)),
        ("{}".to_string(), read("unknown", false)),
        ("null".to_string(), None),
    ] {
        assert_eq!(signature(&jsf), expected, "{jsf}");
    }
}

/// Composition assemblies feed no check, so only the aggregate is read
/// from XML: an `<assembly>` without its `ref` cannot fail a document.
#[test]
fn xml_composition_reads_only_the_aggregate() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <compositions>
    <composition>
      <aggregate>complete</aggregate>
      <assemblies><assembly ref="lib"/><assembly/></assemblies>
    </composition>
  </compositions>
</bom>"#,
    );
    assert_eq!(
        sbom.document.completeness_declaration,
        CompletenessDeclaration::Complete
    );
}

/// 1.7 `<citations>` read as in JSON: pointers and expressions unwrap,
/// and the document keeps the same citations and citation count.
#[test]
fn xml_citations_match_the_json_citations() {
    let xml = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <citations>
    <citation bom-ref="c1">
      <pointers><pointer>/components</pointer><pointer>/metadata/component</pointer></pointers>
      <timestamp>2026-04-01T14:00:00Z</timestamp>
      <attributedTo>app</attributedTo>
      <note>Inventory by scanner</note>
    </citation>
    <citation>
      <expressions><expression>/bom/components/component[1]</expression></expressions>
      <timestamp>2026-04-01T15:00:00Z</timestamp>
      <process>workflow</process>
    </citation>
  </citations>
</bom>"#,
    );
    let json = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"citations":[
                {"bom-ref":"c1","pointers":["/components","/metadata/component"],
                 "timestamp":"2026-04-01T14:00:00Z","attributedTo":"app",
                 "note":"Inventory by scanner"},
                {"expressions":["/bom/components/component[1]"],
                 "timestamp":"2026-04-01T15:00:00Z","process":"workflow"}]}"#,
    );
    assert_eq!(xml.document.citations_count, 2);
    assert_eq!(xml.document.citations_count, json.document.citations_count);
    assert!(xml.extensions.cyclonedx.is_some());
    assert_eq!(xml.extensions.cyclonedx, json.extensions.cyclonedx);
}

#[test]
fn test_xml_spec_version_from_xmlns() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="3">
  <components>
    <component type="library">
      <name>lib-a</name>
      <swhid>swh:1:rel:22ece559cc7cc2364edc5e5593d63ae8bd229f9f</swhid>
    </component>
  </components>
</bom>"#,
    );

    assert_eq!(sbom.document.spec_version, "1.6");
    assert!(
        component(&sbom, "lib-a")
            .identifiers
            .swhid
            .iter()
            .any(|s| s.to_string().contains("swh:1:rel:"))
    );
}

/// The XML `<modelCard>` must build the model metadata its JSON twin
/// builds. Regression: the XML converter hardcoded `model_card: None`,
/// so an XML AI-BOM lost its architecture, training datasets, use cases,
/// limitations, metrics and training energy, and the EU AI Act and
/// BSI-AI profiles reported gaps the JSON encoding of the same model
/// fills (found by the rule-matrix format axis).
#[test]
fn xml_model_card_reads_like_json() {
    let json = parse_json(
        r#"{
              "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "components": [{
                "type": "machine-learning-model", "bom-ref": "m1", "name": "m1",
                "modelCard": {
                  "modelParameters": {
                    "approach": { "type": "supervised" },
                    "task": "text-classification",
                    "architectureFamily": "transformer",
                    "modelArchitecture": "BERT-base",
                    "datasets": [{ "ref": "ds-1" }, { "name": "inline-corpus" }]
                  },
                  "quantitativeAnalysis": {
                    "performanceMetrics": [
                      { "type": "accuracy", "value": "0.97", "slice": "overall" }
                    ]
                  },
                  "considerations": {
                    "useCases": ["triage", "moderation"],
                    "technicalLimitations": ["English only", "short texts"],
                    "ethicalConsiderations": [
                      { "name": "bias risk", "mitigationStrategy": "human review" }
                    ],
                    "fairnessAssessments": [
                      { "groupAtRisk": "minors", "mitigationStrategy": "age gating" }
                    ],
                    "environmentalConsiderations": {
                      "energyConsumptions": [{
                        "activity": "training",
                        "energyProviders": [{ "organization": { "name": "Grid" }, "energySource": "wind", "energyProvided": { "value": 1.5, "unit": "MWh" } }],
                        "activityEnergyCost": { "value": 1.5, "unit": "MWh" }
                      }]
                    }
                  }
                }
              }]
            }"#,
    );
    let xml = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="machine-learning-model" bom-ref="m1">
      <name>m1</name>
      <modelCard>
        <modelParameters>
          <approach><type>supervised</type></approach>
          <task>text-classification</task>
          <architectureFamily>transformer</architectureFamily>
          <modelArchitecture>BERT-base</modelArchitecture>
          <datasets>
            <ref>ds-1</ref>
            <dataset><type>dataset</type><name>inline-corpus</name></dataset>
          </datasets>
        </modelParameters>
        <quantitativeAnalysis>
          <performanceMetrics>
            <performanceMetric>
              <type>accuracy</type><value>0.97</value><slice>overall</slice>
            </performanceMetric>
          </performanceMetrics>
        </quantitativeAnalysis>
        <considerations>
          <useCases><useCase>triage</useCase><useCase>moderation</useCase></useCases>
          <technicalLimitations>
            <technicalLimitation>English only</technicalLimitation>
            <technicalLimitation>short texts</technicalLimitation>
          </technicalLimitations>
          <ethicalConsiderations>
            <ethicalConsideration>
              <name>bias risk</name><mitigationStrategy>human review</mitigationStrategy>
            </ethicalConsideration>
          </ethicalConsiderations>
          <environmentalConsiderations>
            <energyConsumptions>
              <energyConsumption>
                <activity>training</activity>
                <energyProviders>
                  <organization><name>Grid</name></organization>
                  <energySource>wind</energySource>
                  <energyProvided><value>1.5</value><unit>MWh</unit></energyProvided>
                </energyProviders>
                <activityEnergyCost><value>1.5</value><unit>MWh</unit></activityEnergyCost>
              </energyConsumption>
            </energyConsumptions>
          </environmentalConsiderations>
          <fairnessAssessments>
            <fairnessAssessment>
              <groupAtRisk>minors</groupAtRisk><mitigationStrategy>age gating</mitigationStrategy>
            </fairnessAssessment>
          </fairnessAssessments>
        </considerations>
      </modelCard>
    </component>
  </components>
</bom>"#,
    );
    let from_json = component(&json, "m1").ml_model.clone();
    let from_xml = component(&xml, "m1").ml_model.clone();
    let ml = from_xml
        .as_ref()
        .expect("the XML model card builds ml_model");
    assert_eq!(ml.architecture_family.as_deref(), Some("transformer"));
    assert_eq!(ml.architecture_name.as_deref(), Some("BERT-base"));
    assert_eq!(ml.training_datasets.len(), 2);
    assert_eq!(ml.use_cases, vec!["triage", "moderation"]);
    assert_eq!(ml.limitations.as_deref(), Some("English only; short texts"));
    assert_eq!(ml.energy_kwh_training, Some(1500.0));
    assert_eq!(
        from_xml, from_json,
        "the XML model card must build the JSON twin's model metadata"
    );
}

/// XML `<data>` componentData must populate `Component::dataset` exactly
/// like the JSON `component.data` path, so the AI compliance dataset gates
/// (`dataset.is_some()`) see XML AI-BOMs. Regression: the XML converter
/// previously hardcoded `data_components: Vec::new()`, silently dropping
/// spec-valid `<data>` evidence and the entire BSI-AI Datasets cluster.
#[test]
fn test_xml_component_data_populates_dataset() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="data" bom-ref="dataset-1">
      <name>training-corpus</name>
      <version>1.0.0</version>
      <data>
        <type>dataset</type>
        <sensitiveData>pii</sensitiveData>
        <sensitiveData>phi</sensitiveData>
        <governance>
          <custodians>
            <custodian>
              <organization>
                <name>ML Ops</name>
              </organization>
            </custodian>
          </custodians>
          <stewards>
            <steward>
              <contact>
                <email>steward@example.com</email>
              </contact>
            </steward>
          </stewards>
          <owners>
            <owner>
              <organization>
                <name>Data Platform Team</name>
              </organization>
            </owner>
            <owner>
              <contact>
                <name>Jane Doe</name>
                <email>jane@example.com</email>
              </contact>
            </owner>
          </owners>
        </governance>
      </data>
    </component>
    <component type="data" bom-ref="config-1">
      <name>app-config</name>
      <version>1.0.0</version>
    </component>
  </components>
</bom>"#,
    );

    let dataset = component(&sbom, "training-corpus")
        .dataset
        .as_ref()
        .expect("XML <data> element must populate Component::dataset");
    assert_eq!(dataset.dataset_type.as_deref(), Some("dataset"));
    assert_eq!(
        dataset.sensitivity_classifications,
        vec!["pii".to_string(), "phi".to_string()]
    );
    // Owners, custodians and stewards all contribute governance names,
    // matching the JSON conversion.
    assert_eq!(
        dataset.governance_owners,
        vec![
            "Data Platform Team".to_string(),
            "Jane Doe".to_string(),
            "ML Ops".to_string(),
            "steward@example.com".to_string(),
        ]
    );

    // A bare `type: data` component without a <data> element stays out of
    // the AI dataset scope, exactly like the JSON de-scoping.
    assert!(
        component(&sbom, "app-config").dataset.is_none(),
        "no <data> evidence must mean no DatasetInfo"
    );
}

#[test]
fn test_xml_spec_version_helper_fallbacks() {
    assert_eq!(
        xml_spec_version(Some("http://cyclonedx.org/schema/bom/1.5"), Some("1")),
        "1.5"
    );
    assert_eq!(xml_spec_version(None, Some("1.4")), "1.4");
    assert_eq!(xml_spec_version(None, Some("1")), "1.4");
    assert_eq!(
        xml_spec_version(Some("http://example.com/other"), None),
        "1.4"
    );
}

#[test]
fn test_xml_vulnerability_attaches_to_component() {
    let sbom = parse(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1">
      <name>log4j-core</name>
      <version>2.14.1</version>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2021-44228</id>
      <source>
        <name>NVD</name>
        <url>https://nvd.nist.gov/vuln/detail/CVE-2021-44228</url>
      </source>
      <ratings>
        <rating>
          <score>10.0</score>
          <severity>critical</severity>
          <method>CVSSv31</method>
          <vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</vector>
        </rating>
      </ratings>
      <affects>
        <target>
          <ref>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</ref>
          <versions>
            <version>
              <version>2.14.1</version>
              <status>affected</status>
            </version>
          </versions>
        </target>
      </affects>
    </vulnerability>
  </vulnerabilities>
</bom>"#,
    );

    let comp = component(&sbom, "log4j-core");
    assert_eq!(comp.vulnerabilities.len(), 1);
    let vuln = &comp.vulnerabilities[0];
    assert_eq!(vuln.id, "CVE-2021-44228");
    assert_eq!(vuln.severity, Some(Severity::Critical));
    assert_eq!(vuln.affected_versions, vec!["2.14.1".to_string()]);
    assert_eq!(sbom.vulnerability_counts().critical, 1);
}

/// Vulnerabilities are attached after component conversion, so the
/// content hashes must be recomputed afterwards — otherwise the same
/// document with and without its vulnerability section produces
/// identical component (and SBOM) hashes, making vulnerability-only
/// changes invisible to the diff gate and the incremental cache.
#[test]
fn test_vulnerabilities_are_reflected_in_content_hashes() {
    let without_vuln = r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1">
      <name>log4j-core</name>
      <version>2.14.1</version>
    </component>
  </components>
</bom>"#;
    let with_vuln = r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library" bom-ref="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1">
      <name>log4j-core</name>
      <version>2.14.1</version>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2021-44228</id>
      <affects>
        <target>
          <ref>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</ref>
        </target>
      </affects>
    </vulnerability>
  </vulnerabilities>
</bom>"#;

    let clean = parse(without_vuln);
    let vulnerable = parse(with_vuln);

    assert_ne!(
        component(&clean, "log4j-core").content_hash,
        component(&vulnerable, "log4j-core").content_hash,
        "component content hash must reflect attached vulnerabilities"
    );
    assert_ne!(
        clean.content_hash, vulnerable.content_hash,
        "SBOM content hash must reflect attached vulnerabilities"
    );
}

fn parse_json(json: &str) -> NormalizedSbom {
    CycloneDxParser::new()
        .parse_str(json)
        .expect("JSON should parse")
}

fn parsed_curve(algorithm_properties: &str) -> Option<String> {
    let sbom = parse_json(&format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.7",
                "components":[{{"type":"cryptographic-asset","name":"ka",
                    "cryptoProperties":{{"assetType":"algorithm",
                        "algorithmProperties":{algorithm_properties}}}}}]}}"#
    ));
    component(&sbom, "ka")
        .crypto_properties
        .as_ref()
        .and_then(|cp| cp.algorithm_properties.as_ref())
        .and_then(|a| a.elliptic_curve.clone())
}

/// The 1.6 `curve` and the 1.7 `ellipticCurve` that deprecates it both
/// populate `elliptic_curve`; when both are present the document still
/// parses (no duplicate-field error) and the 1.7 value wins, unless it
/// is blank (issue #374).
#[test]
fn elliptic_curve_reads_16_curve_with_17_precedence() {
    assert_eq!(
        parsed_curve(r#"{"primitive":"key-agree","curve":"secp256r1"}"#).as_deref(),
        Some("secp256r1")
    );
    assert_eq!(
        parsed_curve(r#"{"primitive":"key-agree","ellipticCurve":"secg/secp256r1"}"#).as_deref(),
        Some("secg/secp256r1")
    );
    assert_eq!(
        parsed_curve(
            r#"{"primitive":"key-agree","curve":"secp256r1","ellipticCurve":"secg/secp384r1"}"#
        )
        .as_deref(),
        Some("secg/secp384r1")
    );
    assert_eq!(
        parsed_curve(r#"{"primitive":"key-agree","curve":"secp256r1","ellipticCurve":"  "}"#)
            .as_deref(),
        Some("secp256r1")
    );
    assert_eq!(
        parsed_curve(r#"{"primitive":"key-agree","curve":""}"#),
        None
    );
}

/// 1.6 string refs and 1.7 objects may be mixed; malformed numbers and
/// empty objects are dropped instead of failing the document.
#[test]
fn ikev2_transforms_tolerate_mixed_and_malformed_entries() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                {"type":"cryptographic-asset","name":"ipsec","cryptoProperties":{
                    "assetType":"protocol","protocolProperties":{"type":"ikev2",
                    "ikev2TransformTypes":{
                        "encr":["ref-a",{"name":"ENCR_AES_GCM_16","keyLength":-5},{}],
                        "ke":[{"group":"19"},{"group":4294967296}]}}}}]}"#,
    );
    let ike = component(&sbom, "ipsec")
        .crypto_properties
        .as_ref()
        .and_then(|cp| cp.protocol_properties.as_ref())
        .and_then(|p| p.ikev2_transform_types.clone())
        .expect("IKEv2 transform types");
    assert_eq!(ike.encr, ["ref-a", "ENCR_AES_GCM_16"]);
    assert_eq!(ike.transforms[1].key_length, None);
    assert_eq!(ike.ke, ["ECDH-secp256r1"], "out-of-range group dropped");
}

/// A document mid-migration carries both the deprecated 1.6 ref fields
/// and the 1.7 `relatedCryptographicAssets`: protocol refs are the
/// deduplicated union, explicit 1.6 single refs are kept, 1.7 file
/// extension wins, and entries without a usable ref are dropped.
#[test]
fn related_crypto_assets_merge_with_deprecated_fields() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                {"type":"cryptographic-asset","name":"proto","cryptoProperties":{
                    "assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3",
                    "cryptoRefArray":["a","b"],
                    "relatedCryptographicAssets":[{"type":"algorithm","ref":"b"},
                        {"type":"algorithm","ref":"c"},{"type":"algorithm","ref":" "},
                        {"type":"algorithm"}]}}},
                {"type":"cryptographic-asset","name":"cert","cryptoProperties":{
                    "assetType":"certificate","certificateProperties":{
                    "signatureAlgorithmRef":"legacy-sig","certificateExtension":"crt",
                    "certificateFileExtension":"pem",
                    "relatedCryptographicAssets":[{"type":"Algorithm","ref":"new-sig"},
                        {"type":"publicKey","ref":"pk"}]}}}]}"#,
    );
    let cp = |name: &str| component(&sbom, name).crypto_properties.clone().unwrap();

    let proto = cp("proto").protocol_properties.unwrap();
    assert_eq!(proto.crypto_ref_array, ["a", "b", "c"]);
    assert_eq!(
        proto.related_crypto_assets.len(),
        2,
        "ref-less entries dropped"
    );

    let cert = cp("cert").certificate_properties.unwrap();
    assert_eq!(cert.signature_algorithm_ref.as_deref(), Some("legacy-sig"));
    assert_eq!(cert.signature_algorithm_refs(), ["legacy-sig", "new-sig"]);
    assert_eq!(cert.subject_public_key_ref.as_deref(), Some("pk"));
    assert_eq!(cert.certificate_extension.as_deref(), Some("pem"));
}

/// Real-world emitters (and the repo's own demo fixtures) reference
/// components by purl in `dependencies[].ref`/`dependsOn` when components
/// declare no bom-ref. Those edges must resolve, not silently vanish.
#[test]
fn dependencies_resolve_by_purl_when_no_bom_ref() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[
                    {"type":"library","name":"express","version":"4.18.2","purl":"pkg:npm/express@4.18.2"},
                    {"type":"library","name":"body-parser","version":"1.20.1","purl":"pkg:npm/body-parser@1.20.1"}],
                "dependencies":[{"ref":"pkg:npm/express@4.18.2","dependsOn":["pkg:npm/body-parser@1.20.1"]}]}"#,
    );
    let from = component(&sbom, "express").canonical_id.clone();
    let to = component(&sbom, "body-parser").canonical_id.clone();
    assert!(
        sbom.edges.iter().any(|e| e.from == from && e.to == to),
        "purl-shaped dependency refs must resolve to components: {:?}",
        sbom.edges
    );
}

/// `vulnerabilities[].affects[].ref` given as a purl must attach to the
/// matching component — a dropped critical CVE is a silent lie.
#[test]
fn vulnerability_affects_resolve_by_purl() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","name":"axios","version":"1.4.0","purl":"pkg:npm/axios@1.4.0"}],
                "vulnerabilities":[{"id":"CVE-2023-45857","affects":[{"ref":"pkg:npm/axios@1.4.0"}],
                    "ratings":[{"method":"CVSSv31","score":9.8,"severity":"critical"}]}]}"#,
    );
    let comp = component(&sbom, "axios");
    assert_eq!(comp.vulnerabilities.len(), 1);
    assert_eq!(comp.vulnerabilities[0].id, "CVE-2023-45857");
}

/// The name of a component without a bom-ref must never shadow a genuine
/// bom-ref either, wherever the two stand in the document: a CVE of `libssl`
/// was reported on `openssl`, and a dependency on it became one on `openssl`
/// with the scope of `openssl`.
#[test]
fn bom_ref_wins_over_colliding_name() {
    const REAL: &str =
        r#"{"type":"library","bom-ref":"openssl","name":"libssl","version":"3.0.0"}"#;
    const NAMED: &str =
        r#"{"type":"library","name":"openssl","version":"9.9.9","scope":"optional"}"#;
    const APP: &str = r#"{"type":"application","bom-ref":"app","name":"app","version":"1"}"#;
    let document = |primary: &str, components: &str, services: &str| {
        parse_json(&format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6",
                "metadata":{{"component":{primary}}},
                "components":[{components}],"services":[{services}],
                "dependencies":[{{"ref":"app","dependsOn":["openssl"]}}],
                "vulnerabilities":[{{"id":"CVE-2099-0001","affects":[{{"ref":"openssl"}}]}}]}}"#
        ))
    };
    let both = format!("{REAL},{NAMED}");
    let reversed = format!("{NAMED},{REAL}");
    let with_app = format!("{APP},{REAL}");
    for (place, sbom) in [
        ("after it", document(APP, &both, "")),
        ("before it", document(APP, &reversed, "")),
        ("the primary component", document(NAMED, &with_app, "")),
        ("a service", document(APP, REAL, r#"{"name":"openssl"}"#)),
    ] {
        let affected: Vec<&str> = sbom
            .components
            .values()
            .filter(|c| !c.vulnerabilities.is_empty())
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(affected, ["libssl"], "the namesake is {place}");
        let (app, libssl) = (component(&sbom, "app"), component(&sbom, "libssl"));
        let edge = sbom
            .edges
            .iter()
            .find(|e| e.from == app.canonical_id && e.to == libssl.canonical_id)
            .unwrap_or_else(|| panic!("the namesake is {place}: {:?}", sbom.edges));
        assert_eq!(edge.relationship, DependencyType::DependsOn, "{place}");
        assert!(edge.scope.is_none(), "{place}");
        // Nor does a lookup by format id find the namesake.
        assert_eq!(libssl.identifiers.format_id, "openssl", "{place}");
        assert_eq!(component(&sbom, "openssl").identifiers.format_id, "");
        let index = sbom.build_index();
        assert_eq!(
            index.resolve_bom_ref("openssl"),
            Some(&libssl.canonical_id),
            "{place}"
        );
    }
}

/// Without a bom-ref of that name, the name still finds the component, and
/// the scope marks the edge whether the reference is a name or a purl.
#[test]
fn names_and_purls_resolve_without_a_bom_ref() {
    for reference in ["left", "pkg:npm/left@1.0"] {
        let sbom = parse_json(&format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[
                    {{"type":"library","name":"left","version":"1.0","purl":"pkg:npm/left@1.0","scope":"optional"}},
                    {{"type":"application","bom-ref":"app","name":"app","version":"1"}}],
                "dependencies":[{{"ref":"app","dependsOn":["{reference}"]}}]}}"#
        ));
        let left = component(&sbom, "left").canonical_id.clone();
        let edge = sbom.edges.iter().find(|e| e.to == left).expect(reference);
        assert_eq!(edge.relationship, DependencyType::OptionalDependsOn);
        assert_eq!(
            edge.scope,
            Some(crate::model::DependencyScope::Optional),
            "{reference}"
        );
    }
}

/// A purl fallback key must never shadow a genuine bom-ref: when one
/// component's bom-ref equals another component's purl, the bom-ref wins.
#[test]
fn bom_ref_wins_over_colliding_purl() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[
                    {"type":"library","bom-ref":"pkg:npm/shared@1.0","name":"left","version":"1.0","purl":"pkg:npm/left@1.0"},
                    {"type":"library","name":"impostor","version":"9.9","purl":"pkg:npm/shared@1.0"},
                    {"type":"library","bom-ref":"t","name":"target","version":"1.0"}],
                "dependencies":[{"ref":"pkg:npm/shared@1.0","dependsOn":["t"]}]}"#,
    );
    let left = component(&sbom, "left").canonical_id.clone();
    let impostor = component(&sbom, "impostor").canonical_id.clone();
    let target = component(&sbom, "target").canonical_id.clone();
    assert!(
        sbom.edges.iter().any(|e| e.from == left && e.to == target),
        "edge must anchor at the bom-ref owner"
    );
    assert!(
        !sbom.edges.iter().any(|e| e.from == impostor),
        "purl fallback must not shadow a real bom-ref"
    );
}

#[test]
fn test_json_ml_model_card_typed_fields() {
    // Uses the SPEC field names: considerations.fairnessAssessments (objects),
    // ethicalConsiderations (objects), useCases, and
    // modelCard.quantitativeAnalysis.performanceMetrics.
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "version": 1,
              "components": [{
                "bom-ref": "m1",
                "type": "machine-learning-model",
                "name": "m1",
                "modelCard": {
                  "quantitativeAnalysis": {
                    "performanceMetrics": [
                      { "type": "accuracy", "value": "0.97", "slice": "overall" },
                      { "type": "F1", "value": 0.95 }
                    ]
                  },
                  "considerations": {
                    "useCases": ["triage", "moderation"],
                    "ethicalConsiderations": [
                      { "name": "bias risk", "mitigationStrategy": "human review" }
                    ],
                    "fairnessAssessments": [
                      { "groupAtRisk": "minors", "mitigationStrategy": "age gating" }
                    ]
                  }
                }
              }]
            }"#,
    );

    let ml = component(&sbom, "m1")
        .ml_model
        .as_ref()
        .expect("ml_model missing");
    assert_eq!(ml.performance_metrics.len(), 2);
    assert_eq!(
        ml.performance_metrics[0].metric_type.as_deref(),
        Some("accuracy")
    );
    assert_eq!(ml.performance_metrics[0].value.as_deref(), Some("0.97"));
    assert_eq!(ml.performance_metrics[0].slice.as_deref(), Some("overall"));
    // Numeric `value` is normalized to its string form.
    assert_eq!(ml.performance_metrics[1].value.as_deref(), Some("0.95"));
    assert_eq!(ml.use_cases, vec!["triage", "moderation"]);
    assert_eq!(ml.ethical_considerations.len(), 1);
    assert_eq!(
        ml.ethical_considerations[0].mitigation_strategy.as_deref(),
        Some("human review")
    );
    assert_eq!(ml.fairness.len(), 1);
    assert_eq!(ml.fairness[0].group_at_risk.as_deref(), Some("minors"));
}

#[test]
fn test_json_ml_fairness_non_spec_string_alias() {
    // The non-spec `fairnessConsiderations` string-array variant is accepted
    // via serde alias and coerced into the structured form.
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "version": 1,
              "components": [{
                "bom-ref": "m1",
                "type": "machine-learning-model",
                "name": "m1",
                "modelCard": {
                  "considerations": {
                    "fairnessConsiderations": ["assessed for demographic parity"]
                  }
                }
              }]
            }"#,
    );

    let ml = component(&sbom, "m1")
        .ml_model
        .as_ref()
        .expect("ml_model missing");
    assert_eq!(ml.fairness.len(), 1);
    assert_eq!(
        ml.fairness[0].group_at_risk.as_deref(),
        Some("assessed for demographic parity")
    );
}

/// metadata.supplier, the organization that supplied the described
/// component, is kept on the document in both encodings (it was not
/// parsed at all before v0.4.0). A URL-only supplier is named by its URL.
#[test]
fn metadata_supplier_is_kept_in_json_and_xml() {
    let json = parse_json(
        r#"{
              "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "metadata": {
                "supplier": {
                  "name": "Acme Distribution",
                  "url": ["https://acme.example"],
                  "contact": [{"name": "Desk", "email": "desk@acme.example"}]
                }
              },
              "components": []
            }"#,
    );
    let supplier = json.document.supplier.expect("metadata.supplier is kept");
    assert_eq!(supplier.name, "Acme Distribution");
    assert_eq!(supplier.urls, vec!["https://acme.example".to_string()]);
    assert_eq!(
        supplier.contacts[0].email.as_deref(),
        Some("desk@acme.example")
    );

    let xml = CycloneDxParser::new()
        .parse_str(
            r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <metadata>
    <supplier>
      <url>https://acme.example</url>
      <contact><email>desk@acme.example</email></contact>
    </supplier>
  </metadata>
  <components/>
</bom>"#,
        )
        .expect("XML should parse");
    let supplier = xml.document.supplier.expect("metadata.supplier is kept");
    assert_eq!(supplier.name, "https://acme.example");
    assert_eq!(
        supplier.contacts[0].email.as_deref(),
        Some("desk@acme.example")
    );
}

/// The primary's URL-shaped advisories reference becomes the disclosure
/// URL, as in the SPDX parsers; a support reference never does (a
/// helpdesk is no vulnerability-disclosure policy), nor does a locator
/// that is no URL.
#[test]
fn only_a_url_shaped_advisory_becomes_the_disclosure_url() {
    let parse = |refs: &str| {
        parse_json(&format!(
            r#"{{
                  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": {{"component": {{"type": "application", "name": "app",
                    "externalReferences": [{refs}]}}}},
                  "components": []
                }}"#
        ))
    };
    let support = r#"{"type": "support", "url": "https://acme.example/support"}"#;
    let bare = r#"{"type": "advisories", "url": "acme-advisories"}"#;
    let advisories = r#"{"type": "advisories", "url": "https://acme.example/advisories"}"#;
    assert_eq!(parse(support).document.vulnerability_disclosure_url, None);
    assert_eq!(parse(bare).document.vulnerability_disclosure_url, None);
    assert_eq!(
        parse(&format!("{support}, {bare}, {advisories}"))
            .document
            .vulnerability_disclosure_url
            .as_deref(),
        Some("https://acme.example/advisories")
    );
}

/// BSI TR-03183-2 v2.1.0 Table 8 maps the required "Creator of the SBOM"
/// to CycloneDX metadata.manufacturer — it must become an Organization
/// creator with its contact email (previously it was silently dropped
/// and manufacturer-only SBOMs false-failed the §5.2.1 gate).
#[test]
fn metadata_manufacturer_maps_to_organization_creator() {
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "version": 1,
              "metadata": {
                "manufacturer": {
                  "name": "Demo Corp",
                  "url": ["https://demo.example"],
                  "contact": [{"name": "SBOM desk", "email": "sbom@demo.example"}]
                }
              },
              "components": []
            }"#,
    );
    let org = sbom
        .document
        .creators
        .iter()
        .find(|c| c.creator_type == CreatorType::Organization)
        .expect("manufacturer must map to an Organization creator");
    assert_eq!(org.name, "Demo Corp");
    assert_eq!(org.email.as_deref(), Some("sbom@demo.example"));
}

/// When the manufacturer has no contact email, the first URL is folded
/// into the creator name so the BSI §5.2.1 email-or-URL fallback stays
/// discernible ("://" heuristic).
#[test]
fn metadata_manufacturer_url_fallback_folds_into_name() {
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "version": 1,
              "metadata": {
                "manufacturer": {"name": "Demo Corp", "url": ["https://demo.example"]}
              },
              "components": []
            }"#,
    );
    let org = sbom
        .document
        .creators
        .iter()
        .find(|c| c.creator_type == CreatorType::Organization)
        .expect("manufacturer must map to an Organization creator");
    assert_eq!(org.name, "Demo Corp (https://demo.example)");
    assert_eq!(org.email, None);
}

/// The deprecated pre-1.6 `metadata.manufacture` spelling is accepted as
/// a fallback.
#[test]
fn deprecated_metadata_manufacture_spelling_accepted() {
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "version": 1,
              "metadata": {
                "manufacture": {
                  "name": "Legacy Corp",
                  "contact": [{"email": "sbom@legacy.example"}]
                }
              },
              "components": []
            }"#,
    );
    let org = sbom
        .document
        .creators
        .iter()
        .find(|c| c.creator_type == CreatorType::Organization)
        .expect("deprecated manufacture must map to an Organization creator");
    assert_eq!(org.name, "Legacy Corp");
    assert_eq!(org.email.as_deref(), Some("sbom@legacy.example"));
}

/// Silent side: a tools-only metadata block yields Tool creators only —
/// no Organization creator is fabricated.
#[test]
fn no_manufacturer_yields_no_organization_creator() {
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "version": 1,
              "metadata": {"tools": [{"name": "sbom-gen", "version": "1.0"}]},
              "components": []
            }"#,
    );
    assert!(
        sbom.document
            .creators
            .iter()
            .all(|c| c.creator_type == CreatorType::Tool),
        "tools-only metadata must produce only Tool creators, got {:?}",
        sbom.document.creators
    );
}

// ── Spec-valid optional fields must not hard-fail the document ──
// organizationalEntity / vulnerability / vulnerabilitySource have NO
// required properties, and property requires only `name` (verified
// against bom-1.4..1.7 schemas). Each previously aborted the parse.

/// A supplier with only a URL is schema-valid; the URL becomes the
/// organization name rather than the document failing.
#[test]
fn supplier_without_name_parses() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0",
                    "supplier":{"url":["https://example.com"]}}]}"#,
    );
    let comp = component(&sbom, "lib");
    assert_eq!(
        comp.supplier.as_ref().map(|s| s.name.as_str()),
        Some("https://example.com"),
        "URL-only supplier must fall back to the URL as name"
    );
}

/// Properties are fully optional in bom-1.4/1.5 (no required list) and
/// value-less in 1.6+: neither shape may fail the document. Value-less
/// entries keep their name; name-less entries are skipped.
#[test]
fn property_without_value_parses() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0",
                    "properties":[{"name":"internal:reviewed"},{"value":"orphan"}]}]}"#,
    );
    let comp = component(&sbom, "lib");
    assert!(
        comp.extensions
            .properties
            .iter()
            .any(|p| p.name == "internal:reviewed"),
        "value-less property must be kept by name"
    );
    assert_eq!(
        comp.extensions.properties.len(),
        1,
        "name-less property is unaddressable and skipped"
    );
}

/// A vulnerability without `id` is schema-valid: the first reference id
/// (with ITS source) is used, else an index-disambiguated UNKNOWN-{n}
/// (a shared literal would merge distinct anonymous vulnerabilities in
/// id-keyed consumers) — never a parse failure.
#[test]
fn vulnerability_without_id_parses() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0"}],
                "vulnerabilities":[
                    {"references":[{"id":"GHSA-xxxx-yyyy-zzzz","source":{"name":"GHSA"}}],
                     "affects":[{"ref":"c"}]},
                    {"description":"anonymous one","affects":[{"ref":"c"}]},
                    {"description":"anonymous two","affects":[{"ref":"c"}]}
                ]}"#,
    );
    let comp = component(&sbom, "lib");
    let ids: Vec<&str> = comp.vulnerabilities.iter().map(|v| v.id.as_str()).collect();
    assert!(
        ids.contains(&"GHSA-xxxx-yyyy-zzzz"),
        "reference id fallback, got {ids:?}"
    );
    let ghsa = comp
        .vulnerabilities
        .iter()
        .find(|v| v.id == "GHSA-xxxx-yyyy-zzzz")
        .expect("ghsa vuln");
    assert!(
        matches!(ghsa.source, VulnerabilitySource::Ghsa),
        "id borrowed from a reference must carry that reference's source"
    );
    assert!(
        ids.contains(&"UNKNOWN-1") && ids.contains(&"UNKNOWN-2"),
        "anonymous vulns must get distinct ids, got {ids:?}"
    );
}

/// Hostile deeply-nested XML must produce an error, not a stack-overflow
/// process abort: the recursive component/service XML models are only
/// reachable behind an iterative depth pre-scan.
#[test]
fn xml_nesting_depth_is_bounded() {
    let mut doc = String::from(r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components>"#);
    for _ in 0..(MAX_XML_DEPTH + 100) {
        doc.push_str(r#"<component type="library"><name>x</name><components>"#);
    }
    let result = CycloneDxParser::new().parse_str(&doc);
    assert!(
        result.is_err(),
        "deeply nested XML must error before recursive deserialization"
    );
}

/// A vulnerability source given only as a URL is schema-valid and keeps
/// the URL rather than failing or fabricating a name.
#[test]
fn vulnerability_source_url_only_parses() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0"}],
                "vulnerabilities":[{"id":"CVE-2024-1234",
                    "source":{"url":"https://osv.dev/CVE-2024-1234"},
                    "affects":[{"ref":"c"}]}]}"#,
    );
    let comp = component(&sbom, "lib");
    assert_eq!(comp.vulnerabilities.len(), 1);
}

/// Nested component assemblies are real inventory: all levels parse,
/// hierarchy becomes Contains edges, and dependencies/vulnerabilities
/// that reference nested bom-refs resolve instead of silently vanishing.
#[test]
fn nested_components_parse_with_edges_and_vulns() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "metadata":{"component":{"type":"application","bom-ref":"app","name":"app","version":"1.0",
                    "components":[{"type":"library","bom-ref":"inner-meta","name":"inner-meta","version":"1.0"}]}},
                "components":[
                    {"type":"container","bom-ref":"outer","name":"outer","version":"1.0",
                     "components":[
                        {"type":"library","bom-ref":"mid","name":"mid","version":"1.0",
                         "components":[{"type":"library","bom-ref":"leaf","name":"leaf","version":"1.0"}]}]}],
                "dependencies":[{"ref":"app","dependsOn":["leaf"]}],
                "vulnerabilities":[{"id":"CVE-2024-9999","affects":[{"ref":"mid"}]}]}"#,
    );
    for name in ["app", "inner-meta", "outer", "mid", "leaf"] {
        component(&sbom, name);
    }
    assert_eq!(sbom.component_count(), 5, "all nesting levels must parse");
    let vuln_carrier = component(&sbom, "mid");
    assert_eq!(
        vuln_carrier.vulnerabilities.len(),
        1,
        "vulnerability targeting a nested bom-ref must attach"
    );
    let leaf_id = component(&sbom, "leaf").canonical_id.clone();
    let app_id = component(&sbom, "app").canonical_id.clone();
    assert!(
        sbom.edges
            .iter()
            .any(|e| e.from == app_id && e.to == leaf_id),
        "dependency to a nested bom-ref must resolve"
    );
    let outer_id = component(&sbom, "outer").canonical_id.clone();
    let mid_id = component(&sbom, "mid").canonical_id.clone();
    assert!(
        sbom.edges.iter().any(|e| e.from == outer_id
            && e.to == mid_id
            && matches!(e.relationship, DependencyType::Contains)),
        "assembly hierarchy must become Contains edges"
    );
}

/// Top-level services (SaaSBOM) join the inventory with their bom-refs
/// resolvable from dependencies; nested services parse too.
#[test]
fn services_parse_as_components() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"application","bom-ref":"app","name":"app","version":"1.0"}],
                "services":[
                    {"bom-ref":"svc-api","name":"api-gateway","version":"2.1",
                     "provider":{"name":"Acme SaaS"},
                     "licenses":[{"expression":"Apache-2.0"}],
                     "endpoints":["https://api.example.com/v1"],
                     "services":[{"bom-ref":"svc-auth","name":"auth"}]}],
                "dependencies":[{"ref":"app","dependsOn":["svc-api"]}]}"#,
    );
    assert_eq!(sbom.component_count(), 3, "app + 2 services");
    let svc = component(&sbom, "api-gateway");
    assert_eq!(svc.component_type, ComponentType::Service);
    assert_eq!(
        svc.supplier.as_ref().map(|s| s.name.as_str()),
        Some("Acme SaaS")
    );
    assert!(
        svc.licenses
            .declared
            .iter()
            .any(|l| l.expression == "Apache-2.0"),
        "declared service licenses must be kept"
    );
    component(&sbom, "auth");
    let app_id = component(&sbom, "app").canonical_id.clone();
    let svc_id = svc.canonical_id.clone();
    assert!(
        sbom.edges
            .iter()
            .any(|e| e.from == app_id && e.to == svc_id),
        "dependency on a service bom-ref must resolve"
    );
}

/// affects[].versions status must be respected: only "affected" (or
/// absent — the spec default) entries are reported; "unaffected" and
/// "unknown" are not, and range entries are kept rather than dropped.
#[test]
fn affects_versions_status_respected() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0"}],
                "vulnerabilities":[{"id":"CVE-2024-1111","affects":[{"ref":"c","versions":[
                    {"version":"1.0.0","status":"affected"},
                    {"version":"2.0.0","status":"unaffected"},
                    {"version":"3.0.0","status":"unknown"},
                    {"range":"vers:npm/>=4.0.0|<4.2.0"},
                    {"version":"5.0.0"}
                ]}]}]}"#,
    );
    let comp = component(&sbom, "lib");
    assert_eq!(
        comp.vulnerabilities[0].affected_versions,
        vec![
            "1.0.0".to_string(),
            "vers:npm/>=4.0.0|<4.2.0".to_string(),
            "5.0.0".to_string()
        ],
        "unaffected/unknown excluded; explicit+default affected and ranges kept"
    );
}

/// XML twins of the hard-fail fixes: name-less supplier, value-less
/// property, id-less vulnerability, nested assemblies, and services all
/// parse from XML too.
#[test]
fn xml_optional_fields_and_nesting_parse() {
    let sbom = parse(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="container" bom-ref="outer">
      <name>outer</name>
      <version>1.0</version>
      <supplier><url>https://example.com</url></supplier>
      <properties><property name="internal:reviewed"/></properties>
      <components>
        <component type="library" bom-ref="inner">
          <name>inner</name>
          <version>1.0</version>
        </component>
      </components>
    </component>
  </components>
  <services>
    <service bom-ref="svc">
      <name>api</name>
      <endpoints><endpoint>https://api.example.com</endpoint></endpoints>
    </service>
  </services>
  <vulnerabilities>
    <vulnerability>
      <references><reference><id>GHSA-aaaa-bbbb-cccc</id></reference></references>
      <affects><target><ref>inner</ref></target></affects>
    </vulnerability>
  </vulnerabilities>
</bom>"#,
    );
    assert_eq!(sbom.component_count(), 3, "outer + inner + service");
    let outer = component(&sbom, "outer");
    assert_eq!(
        outer.supplier.as_ref().map(|s| s.name.as_str()),
        Some("https://example.com")
    );
    let inner = component(&sbom, "inner");
    assert_eq!(
        inner.vulnerabilities.first().map(|v| v.id.as_str()),
        Some("GHSA-aaaa-bbbb-cccc"),
        "id-less vulnerability must fall back to its reference id"
    );
    component(&sbom, "api");
}

/// The `externalReference.type` enum of bom-1.7.schema.json, which
/// contains every value of 1.4, 1.5 and 1.6.
const CDX_EXTERNAL_REF_TYPES: &[&str] = &[
    "vcs",
    "issue-tracker",
    "website",
    "advisories",
    "bom",
    "mailing-list",
    "social",
    "chat",
    "documentation",
    "support",
    "source-distribution",
    "distribution",
    "distribution-intake",
    "license",
    "build-meta",
    "build-system",
    "release-notes",
    "security-contact",
    "model-card",
    "log",
    "configuration",
    "evidence",
    "formulation",
    "attestation",
    "threat-model",
    "adversary-model",
    "risk-assessment",
    "vulnerability-assertion",
    "exploitability-statement",
    "pentest-report",
    "static-analysis-report",
    "dynamic-analysis-report",
    "runtime-analysis-report",
    "component-analysis-report",
    "maturity-report",
    "certification-report",
    "codified-infrastructure",
    "quality-metrics",
    "poam",
    "electronic-signature",
    "digital-signature",
    "rfc-9116",
    "patent",
    "patent-family",
    "patent-assertion",
    "citation",
    "other",
];

/// The CycloneDX values the model has no variant for.
const CDX_TYPES_WITHOUT_VARIANT: &[&str] = &[
    "source-distribution",
    "poam",
    "electronic-signature",
    "digital-signature",
    "rfc-9116",
    "other",
];

/// Every CycloneDX external-reference type maps to the variant that
/// displays as it, so the CycloneDX writer emits the same value back;
/// the six values without a variant stay `Other`, verbatim.
#[test]
fn every_cyclonedx_external_ref_type_round_trips() {
    assert_eq!(CDX_EXTERNAL_REF_TYPES.len(), 47, "bom-1.7 has 47 types");
    for value in CDX_EXTERNAL_REF_TYPES {
        let mapped = map_cdx_external_ref_type(value);
        assert_eq!(mapped.to_string(), *value, "{value} must display as itself");
        assert_eq!(
            matches!(mapped, ExternalRefType::Other(_)),
            CDX_TYPES_WITHOUT_VARIANT.contains(value),
            "{value}: mapped to {mapped:?}"
        );
    }
    // The evidence kinds the CRA, EUCC and SSDF checks read.
    for (value, expected) in [
        ("attestation", ExternalRefType::Attestation),
        ("certification-report", ExternalRefType::Certification),
        ("risk-assessment", ExternalRefType::RiskAssessment),
        (
            "vulnerability-assertion",
            ExternalRefType::VulnerabilityAssertion,
        ),
        (
            "exploitability-statement",
            ExternalRefType::ExploitabilityStatement,
        ),
        ("build-system", ExternalRefType::BuildSystem),
    ] {
        assert_eq!(map_cdx_external_ref_type(value), expected);
    }
}

/// `externalReferences[].hashes` are kept, from JSON and XML, on
/// components and services alike (they were dropped until v0.4.0).
#[test]
fn external_reference_hashes_are_kept() {
    let digest = "9a3f2c1b8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170f6e5d4c";
    let json = format!(
        r#"{{
              "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
              "components": [{{"type": "application", "bom-ref": "app", "name": "app",
                "externalReferences": [{{"type": "attestation",
                  "url": "https://example.com/eu-doc.pdf",
                  "hashes": [{{"alg": "SHA-256", "content": "{digest}"}},
                             {{"alg": "SHA-512", "content": "{digest}{digest}"}}]}},
                  {{"type": "vcs", "url": "https://example.com/app.git"}}]}}],
              "services": [{{"bom-ref": "svc", "name": "api",
                "externalReferences": [{{"type": "certification-report",
                  "url": "https://example.com/cert.pdf",
                  "hashes": [{{"alg": "SHA-256", "content": "{digest}"}}]}}]}}]
            }}"#
    );
    let xml = format!(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="application" bom-ref="app">
      <name>app</name>
      <externalReferences>
        <reference type="attestation">
          <url>https://example.com/eu-doc.pdf</url>
          <hashes><hash alg="SHA-256">{digest}</hash><hash alg="SHA-512">{digest}{digest}</hash></hashes>
        </reference>
        <reference type="vcs"><url>https://example.com/app.git</url></reference>
      </externalReferences>
    </component>
  </components>
  <services>
    <service bom-ref="svc">
      <name>api</name>
      <externalReferences>
        <reference type="certification-report">
          <url>https://example.com/cert.pdf</url>
          <hashes><hash alg="SHA-256">{digest}</hash></hashes>
        </reference>
      </externalReferences>
    </service>
  </services>
</bom>"#
    );
    let from_json = CycloneDxParser::new()
        .parse_str(&json)
        .expect("JSON should parse");
    let from_xml = parse(&xml);
    let digest512 = format!("{digest}{digest}");
    for (label, sbom) in [("JSON", &from_json), ("XML", &from_xml)] {
        let refs = &component(sbom, "app").external_refs;
        assert_eq!(refs[0].ref_type, ExternalRefType::Attestation, "{label}");
        assert_eq!(
            refs[0]
                .hashes
                .iter()
                .map(|h| (h.algorithm.clone(), h.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (HashAlgorithm::Sha256, digest),
                (HashAlgorithm::Sha512, digest512.as_str()),
            ],
            "{label}: attestation hashes"
        );
        assert!(refs[1].hashes.is_empty(), "{label}: a hash-less reference");
        let service_refs = &component(sbom, "api").external_refs;
        assert_eq!(service_refs[0].ref_type, ExternalRefType::Certification);
        assert_eq!(service_refs[0].hashes.len(), 1, "{label}: service hashes");
    }
}

/// The remediation record follows the vulnerability's remediation text
/// (`recommendation`, else `workaround`) and its declared
/// `analysis.response`, in JSON and XML alike. No CycloneDX field is a
/// fixed version, so none is ever set.
#[test]
fn remediation_follows_text_and_declared_response() {
    // (id, recommendation, workaround, responses, expected type and description)
    type Case = (
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
        &'static [&'static str],
        Option<(RemediationType, Option<&'static str>)>,
    );
    let cases: &[Case] = &[
        (
            "CVE-1",
            Some("Upgrade to 2.0"),
            None,
            &[],
            Some((RemediationType::Upgrade, Some("Upgrade to 2.0"))),
        ),
        (
            "CVE-2",
            None,
            Some("Disable the parser"),
            &[],
            Some((RemediationType::Workaround, Some("Disable the parser"))),
        ),
        (
            "CVE-3",
            Some("Apply the vendor mitigation"),
            Some("Disable the parser"),
            &["workaround_available"],
            Some((
                RemediationType::Workaround,
                Some("Apply the vendor mitigation"),
            )),
        ),
        (
            "CVE-4",
            None,
            None,
            &["update"],
            Some((RemediationType::Upgrade, None)),
        ),
        (
            "CVE-5",
            None,
            Some("  "),
            &["workaround_available"],
            Some((RemediationType::Workaround, None)),
        ),
        ("CVE-6", None, None, &["will_not_fix", "can_not_fix"], None),
        ("CVE-7", None, None, &["rollback"], None),
        ("CVE-8", None, None, &[], None),
    ];
    let json_vulns: Vec<serde_json::Value> = cases
        .iter()
        .map(|(id, recommendation, workaround, responses, _)| {
            let mut v = serde_json::json!({ "id": id, "affects": [{ "ref": "lib" }] });
            if let Some(text) = recommendation {
                v["recommendation"] = serde_json::json!(text);
            }
            if let Some(text) = workaround {
                v["workaround"] = serde_json::json!(text);
            }
            if !responses.is_empty() {
                v["analysis"] =
                    serde_json::json!({ "state": "exploitable", "response": responses });
            }
            v
        })
        .collect();
    let json = serde_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [{ "type": "library", "bom-ref": "lib", "name": "lib", "version": "1.0" }],
        "vulnerabilities": json_vulns,
    })
    .to_string();
    let xml_vulns: String = cases
        .iter()
        .map(|(id, recommendation, workaround, responses, _)| {
            let recommendation = recommendation
                .map(|t| format!("<recommendation>{t}</recommendation>"))
                .unwrap_or_default();
            let workaround = workaround
                .map(|t| format!("<workaround>{t}</workaround>"))
                .unwrap_or_default();
            let analysis = if responses.is_empty() {
                String::new()
            } else {
                let responses: String = responses
                    .iter()
                    .map(|r| format!("<response>{r}</response>"))
                    .collect();
                format!("<analysis><state>exploitable</state><responses>{responses}</responses></analysis>")
            };
            format!(
                "<vulnerability><id>{id}</id>{recommendation}{workaround}{analysis}\
                     <affects><target><ref>lib</ref></target></affects></vulnerability>"
            )
        })
        .collect();
    let xml = format!(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components><component type="library" bom-ref="lib"><name>lib</name><version>1.0</version></component></components>
  <vulnerabilities>{xml_vulns}</vulnerabilities>
</bom>"#
    );
    let from_json = CycloneDxParser::new()
        .parse_str(&json)
        .expect("JSON should parse");
    let from_xml = parse(&xml);
    for (label, sbom) in [("JSON", &from_json), ("XML", &from_xml)] {
        let lib = component(sbom, "lib");
        for (id, _, _, _, expected) in cases {
            let vuln = lib
                .vulnerabilities
                .iter()
                .find(|v| v.id == *id)
                .unwrap_or_else(|| panic!("{label}: {id} attached"));
            let got = vuln.remediation.as_ref().map(|r| {
                assert_eq!(r.fixed_version, None, "{label} {id}: no fixed version");
                (r.remediation_type.clone(), r.description.as_deref())
            });
            assert_eq!(got, *expected, "{label} {id}");
        }
    }
}

/// JSON and XML read every external-reference type the same way.
#[test]
fn external_ref_types_read_alike_from_json_and_xml() {
    let json_refs: Vec<serde_json::Value> = CDX_EXTERNAL_REF_TYPES
        .iter()
        .map(|t| serde_json::json!({ "type": t, "url": format!("https://example.com/{t}") }))
        .collect();
    let json = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "lib",
            "name": "lib",
            "externalReferences": json_refs,
        }],
    })
    .to_string();
    let xml_refs: String = CDX_EXTERNAL_REF_TYPES
        .iter()
        .map(|t| format!(r#"<reference type="{t}"><url>https://example.com/{t}</url></reference>"#))
        .collect();
    let xml = format!(
        r#"<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
  <components>
    <component type="library" bom-ref="lib">
      <name>lib</name>
      <externalReferences>{xml_refs}</externalReferences>
    </component>
  </components>
</bom>"#
    );
    let from_json = CycloneDxParser::new()
        .parse_str(&json)
        .expect("JSON should parse");
    let from_xml = parse(&xml);
    let types = |sbom: &NormalizedSbom| -> Vec<ExternalRefType> {
        component(sbom, "lib")
            .external_refs
            .iter()
            .map(|r| r.ref_type.clone())
            .collect()
    };
    assert_eq!(types(&from_json), types(&from_xml));
    assert_eq!(
        types(&from_json),
        CDX_EXTERNAL_REF_TYPES
            .iter()
            .map(|t| map_cdx_external_ref_type(t))
            .collect::<Vec<_>>()
    );
}

/// CycloneDX `references` are the same vulnerability's ids in other
/// databases. They are kept as aliases so that KEV, EPSS and VEX can
/// match on any of them, and the record's own id is never repeated.
#[test]
fn vulnerability_references_become_aliases() {
    let sbom = parse_json(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6",
                "components":[{"type":"library","bom-ref":"c","name":"lib","version":"1.0"}],
                "vulnerabilities":[
                    {"id":"GHSA-jf85-cpcp-j695","source":{"name":"GHSA"},
                     "references":[
                        {"id":"CVE-2019-10744","source":{"name":"NVD"}},
                        {"id":"ghsa-jf85-cpcp-j695","source":{"name":"GHSA"}},
                        {"source":{"name":"NVD"}},
                        {"id":"CVE-2019-10744","source":{"name":"OSV"}}],
                     "affects":[{"ref":"c"}]},
                    {"references":[
                        {"id":"GHSA-p6mc-m468-83gw","source":{"name":"GHSA"}},
                        {"id":"CVE-2020-8203","source":{"name":"NVD"}}],
                     "affects":[{"ref":"c"}]}
                ]}"#,
    );
    let comp = component(&sbom, "lib");
    let first = comp
        .vulnerabilities
        .iter()
        .find(|v| v.id == "GHSA-jf85-cpcp-j695")
        .expect("first vulnerability");
    assert_eq!(first.aliases, ["CVE-2019-10744"]);

    // With no id, the first reference names the record and the rest
    // become its aliases.
    let second = comp
        .vulnerabilities
        .iter()
        .find(|v| v.id == "GHSA-p6mc-m468-83gw")
        .expect("second vulnerability");
    assert_eq!(second.aliases, ["CVE-2020-8203"]);
}

#[test]
fn cdx_model_card_extref_multi_data_classification_and_energy_units() {
    let sbom = parse_json(
        r#"{
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "components": [
                {
                  "type": "machine-learning-model",
                  "bom-ref": "m-ext",
                  "name": "ext-only-model",
                  "externalReferences": [
                    {"type": "model-card", "url": "https://example.test/cards/ext-only"}
                  ]
                },
                {
                  "type": "library",
                  "bom-ref": "lib-suspect",
                  "name": "untyped-suspect",
                  "externalReferences": [
                    {"type": "model-card", "url": "https://example.test/cards/suspect"}
                  ]
                },
                {
                  "type": "machine-learning-model",
                  "bom-ref": "m-energy",
                  "name": "energy-model",
                  "modelCard": {
                    "considerations": {
                      "environmentalConsiderations": {
                        "energyConsumptions": [
                          {"activity": "training", "activityEnergyCost": {"value": 500, "unit": "wh"}},
                          {"activity": "training", "activityEnergyCost": {"value": 999, "unit": "bogus-unit"}}
                        ]
                      }
                    }
                  }
                },
                {
                  "type": "data",
                  "bom-ref": "ds-multi",
                  "name": "multi-data",
                  "data": [
                    {"type": "dataset", "classification": "confidential", "sensitiveData": ["pii"]},
                    {"type": "dataset", "sensitiveData": ["financial"], "governance": {"owners": [{"organization": {"name": "Data Team"}}]}}
                  ]
                }
              ]
            }"#,
    );

    let ext = component(&sbom, "ext-only-model");
    assert_eq!(
        ext.ml_model
            .as_ref()
            .and_then(|m| m.model_card_url.as_deref()),
        Some("https://example.test/cards/ext-only"),
        "typed ML model with external model-card ref must populate model_card_url"
    );

    let suspect = component(&sbom, "untyped-suspect");
    assert!(
        suspect.ml_model.is_none(),
        "library with model-card ref must stay ml_model=None so untyped-ML detection still fires"
    );

    let energy = component(&sbom, "energy-model")
        .ml_model
        .as_ref()
        .and_then(|m| m.energy_kwh_training)
        .expect("lowercase wh converted to kWh");
    assert!(
        (energy - 0.5).abs() < 1e-6,
        "500 wh should be 0.5 kWh and unknown unit ignored, got {energy}"
    );

    let ds = component(&sbom, "multi-data")
        .dataset
        .as_ref()
        .expect("merged dataset");
    assert_eq!(ds.confidentiality_level.as_deref(), Some("confidential"));
    assert_eq!(ds.sensitivity_classifications, vec!["pii", "financial"]);
    assert_eq!(ds.governance_owners, vec!["Data Team"]);
}
