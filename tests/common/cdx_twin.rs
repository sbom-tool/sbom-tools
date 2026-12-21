//! One CycloneDX document written twice, as JSON and as XML, from a string
//! of bytes: the two must load to the same SBOM.
//!
//! The JSON and the XML reader are two sets of structs over one model. A
//! field read by one and not by the other is a document that means two
//! things depending on how it was saved. The fuzz target
//! `fuzz_cyclonedx_json_vs_xml` draws the bytes from the fuzzer;
//! `tests/reports_formats/cdx_json_xml_twin_tests.rs` draws them from a fixed sequence, so
//! the comparison also runs where no fuzzer does.
//!
//! This file is included by both with `#[path]`, so it uses nothing but
//! `serde_json` and the library.

use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::parse_sbom_str;
use serde_json::{Value, json};

/// Choices drawn from the input; zeros once it runs out, so every input
/// gives a document.
pub struct Choices<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Choices<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn byte(&mut self) -> u8 {
        let byte = self.data.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        byte
    }

    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        usize::from(self.byte()) % n.max(1)
    }

    /// True about one time in `n`.
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, pool: &[T]) -> T {
        pool[self.below(pool.len())]
    }

    fn maybe<T: Copy>(&mut self, pool: &[T]) -> Option<T> {
        if self.one_in(2) {
            Some(self.pick(pool))
        } else {
            None
        }
    }
}

/// Text that both encodings must carry unchanged: markup characters,
/// quotes, non-ASCII, inner spaces.
const TEXTS: &[&str] = &[
    "alpha",
    "beta-lib",
    "A & B <c>",
    "say \"hi\" 'there'",
    "naïve café ✓",
    "two  spaces",
    "1.0.0",
    "]]>",
    "a>b",
];
const VERSIONS: &[&str] = &["1.0.0", "2.3.4-rc.1", "0.1", "2024.01"];
const KINDS: &[&str] = &[
    "library",
    "application",
    "framework",
    "container",
    "operating-system",
    "firmware",
    "file",
];
const SCOPES: &[&str] = &["required", "optional", "excluded"];
const LICENSE_IDS: &[&str] = &["MIT", "Apache-2.0", "BSD-3-Clause", "GPL-3.0-only"];
const EXPRESSIONS: &[&str] = &[
    "MIT OR Apache-2.0",
    "GPL-3.0-only WITH Classpath-exception-2.0",
];
const ACKNOWLEDGEMENTS: &[&str] = &["declared", "concluded"];
const ALGORITHMS: &[&str] = &["SHA-256", "SHA-1", "SHA-512", "MD5"];
const REFERENCE_TYPES: &[&str] = &["website", "vcs", "issue-tracker", "distribution", "other"];
const SEVERITIES: &[&str] = &[
    "critical", "high", "medium", "low", "info", "none", "unknown",
];
const SOURCES: &[&str] = &["NVD", "GHSA", "OSV", "Acme PSIRT"];
const DATES: &[&str] = &[
    "2026-01-10T00:00:00Z",
    "2025-06-30T12:30:00+02:00",
    "2024-02-29T23:59:59.123Z",
];
const AGGREGATES: &[&str] = &[
    "complete",
    "incomplete",
    "incomplete_first_party_only",
    "incomplete_third_party_only",
    "unknown",
    "not_specified",
];
const SPEC_VERSIONS: &[&str] = &["1.4", "1.5", "1.6", "1.7"];

enum License {
    Id(&'static str, Option<&'static str>),
    Name(&'static str, Option<&'static str>),
    Expression(&'static str, Option<&'static str>),
}

struct Organization {
    name: &'static str,
    urls: Vec<String>,
    contact: Option<(&'static str, String)>,
}

struct Component {
    bom_ref: String,
    kind: &'static str,
    name: &'static str,
    version: Option<&'static str>,
    group: Option<&'static str>,
    description: Option<&'static str>,
    scope: Option<&'static str>,
    copyright: Option<&'static str>,
    purl: Option<String>,
    cpe: Option<String>,
    licenses: Vec<License>,
    hashes: Vec<(&'static str, String)>,
    references: Vec<(&'static str, String)>,
    properties: Vec<(&'static str, &'static str)>,
    supplier: Option<Organization>,
    children: Vec<Component>,
}

struct Vulnerability {
    id: String,
    source: Option<&'static str>,
    severity: Option<&'static str>,
    description: Option<&'static str>,
    published: Option<&'static str>,
    updated: Option<&'static str>,
    affects: Vec<String>,
}

/// A document, to be written either way.
pub struct Document {
    spec_version: &'static str,
    primary: Option<Component>,
    components: Vec<Component>,
    dependencies: Vec<(String, Vec<String>)>,
    vulnerabilities: Vec<Vulnerability>,
    aggregates: Vec<&'static str>,
}

fn organization(c: &mut Choices<'_>) -> Organization {
    Organization {
        name: c.pick(TEXTS),
        urls: (0..c.below(3))
            .map(|_| format!("https://example.com/org/{}", c.below(4)))
            .collect(),
        contact: c
            .one_in(3)
            .then(|| (c.pick(TEXTS), format!("team{}@example.com", c.below(3)))),
    }
}

fn component(c: &mut Choices<'_>, refs: &mut Vec<String>, depth: usize) -> Component {
    let bom_ref = format!("ref-{}", refs.len());
    refs.push(bom_ref.clone());
    let name = c.pick(TEXTS);
    let slug = refs.len();
    let licenses = (0..c.below(3))
        .map(|_| {
            let acknowledgement = c.maybe(ACKNOWLEDGEMENTS);
            match c.below(3) {
                0 => License::Id(c.pick(LICENSE_IDS), acknowledgement),
                1 => License::Name(c.pick(TEXTS), acknowledgement),
                _ => License::Expression(c.pick(EXPRESSIONS), acknowledgement),
            }
        })
        .collect();
    let mut made = Component {
        bom_ref,
        kind: c.pick(KINDS),
        name,
        version: c.maybe(VERSIONS),
        group: c.maybe(TEXTS),
        description: c.maybe(TEXTS),
        scope: c.maybe(SCOPES),
        copyright: c.maybe(TEXTS),
        purl: c
            .one_in(2)
            .then(|| format!("pkg:npm/pkg{slug}@{}", c.pick(VERSIONS))),
        cpe: c.one_in(3).then(|| {
            format!(
                "cpe:2.3:a:vendor{}:pkg{slug}:1.0.0:*:*:*:*:*:*:*",
                c.below(3)
            )
        }),
        licenses,
        hashes: (0..c.below(3))
            .map(|_| (c.pick(ALGORITHMS), format!("{:040x}", c.below(5))))
            .collect(),
        references: (0..c.below(3))
            .map(|_| {
                (
                    c.pick(REFERENCE_TYPES),
                    format!("https://example.com/{slug}/{}", c.below(4)),
                )
            })
            .collect(),
        properties: (0..c.below(3))
            .map(|_| (c.pick(TEXTS), c.pick(TEXTS)))
            .collect(),
        supplier: c.one_in(2).then(|| organization(c)),
        children: Vec::new(),
    };
    if depth < 2 {
        for _ in 0..c.below(3).saturating_sub(1) {
            made.children.push(component(c, refs, depth + 1));
        }
    }
    made
}

/// The document `data` spells.
pub fn document(data: &[u8]) -> Document {
    let c = &mut Choices::new(data);
    let mut refs = Vec::new();
    let spec_version = c.pick(SPEC_VERSIONS);
    let primary = c.one_in(2).then(|| component(c, &mut refs, 2));
    let components: Vec<Component> = (0..1 + c.below(5))
        .map(|_| component(c, &mut refs, 0))
        .collect();
    let dependencies = (0..c.below(4))
        .map(|_| {
            let from = refs[c.below(refs.len())].clone();
            let to = (0..c.below(3))
                .map(|_| refs[c.below(refs.len())].clone())
                .collect();
            (from, to)
        })
        .collect();
    let vulnerabilities = (0..c.below(4))
        .map(|i| Vulnerability {
            id: format!("CVE-2026-{}", 1000 + i),
            source: c.maybe(SOURCES),
            severity: c.maybe(SEVERITIES),
            description: c.maybe(TEXTS),
            published: c.maybe(DATES),
            updated: c.maybe(DATES),
            affects: (0..1 + c.below(2))
                .map(|_| refs[c.below(refs.len())].clone())
                .collect(),
        })
        .collect();
    let aggregates = (0..c.below(3)).map(|_| c.pick(AGGREGATES)).collect();
    Document {
        spec_version,
        primary,
        components,
        dependencies,
        vulnerabilities,
        aggregates,
    }
}

// ───────────────────────────── JSON ─────────────────────────────

fn organization_json(organization: &Organization) -> Value {
    let mut object = json!({ "name": organization.name });
    if !organization.urls.is_empty() {
        object["url"] = json!(organization.urls);
    }
    if let Some((name, email)) = &organization.contact {
        object["contact"] = json!([{ "name": name, "email": email }]);
    }
    object
}

fn component_json(component: &Component) -> Value {
    let mut object = json!({
        "type": component.kind,
        "bom-ref": component.bom_ref,
        "name": component.name,
    });
    let mut set = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            object[key] = value;
        }
    };
    set("version", component.version.map(Value::from));
    set("group", component.group.map(Value::from));
    set("description", component.description.map(Value::from));
    set("scope", component.scope.map(Value::from));
    set("copyright", component.copyright.map(Value::from));
    set("purl", component.purl.clone().map(Value::from));
    set("cpe", component.cpe.clone().map(Value::from));
    set(
        "supplier",
        component.supplier.as_ref().map(organization_json),
    );
    if !component.licenses.is_empty() {
        let licenses: Vec<Value> = component
            .licenses
            .iter()
            .map(|license| {
                let with = |mut object: Value, acknowledgement: &Option<&str>| {
                    if let Some(acknowledgement) = acknowledgement {
                        object["acknowledgement"] = json!(acknowledgement);
                    }
                    object
                };
                match license {
                    License::Id(id, ack) => json!({ "license": with(json!({ "id": id }), ack) }),
                    License::Name(name, ack) => {
                        json!({ "license": with(json!({ "name": name }), ack) })
                    }
                    License::Expression(expression, ack) => {
                        with(json!({ "expression": expression }), ack)
                    }
                }
            })
            .collect();
        set("licenses", Some(Value::from(licenses)));
    }
    if !component.hashes.is_empty() {
        let hashes: Vec<Value> = component
            .hashes
            .iter()
            .map(|(alg, content)| json!({ "alg": alg, "content": content }))
            .collect();
        set("hashes", Some(Value::from(hashes)));
    }
    if !component.references.is_empty() {
        let references: Vec<Value> = component
            .references
            .iter()
            .map(|(kind, url)| json!({ "type": kind, "url": url }))
            .collect();
        set("externalReferences", Some(Value::from(references)));
    }
    if !component.properties.is_empty() {
        let properties: Vec<Value> = component
            .properties
            .iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        set("properties", Some(Value::from(properties)));
    }
    if !component.children.is_empty() {
        let children: Vec<Value> = component.children.iter().map(component_json).collect();
        set("components", Some(Value::from(children)));
    }
    object
}

/// The document as CycloneDX JSON.
pub fn to_json(document: &Document) -> String {
    let mut object = json!({
        "bomFormat": "CycloneDX",
        "specVersion": document.spec_version,
        "version": 1,
        "metadata": { "timestamp": "2026-01-01T00:00:00Z" },
        "components": document.components.iter().map(component_json).collect::<Vec<_>>(),
    });
    if let Some(primary) = &document.primary {
        object["metadata"]["component"] = component_json(primary);
    }
    if !document.dependencies.is_empty() {
        object["dependencies"] = document
            .dependencies
            .iter()
            .map(|(from, to)| json!({ "ref": from, "dependsOn": to }))
            .collect();
    }
    if !document.vulnerabilities.is_empty() {
        object["vulnerabilities"] = document
            .vulnerabilities
            .iter()
            .map(|v| {
                let mut object = json!({
                    "id": v.id,
                    "affects": v.affects.iter().map(|r| json!({ "ref": r })).collect::<Vec<_>>(),
                });
                if let Some(source) = v.source {
                    object["source"] = json!({ "name": source });
                }
                if let Some(severity) = v.severity {
                    object["ratings"] = json!([{ "severity": severity }]);
                }
                if let Some(description) = v.description {
                    object["description"] = json!(description);
                }
                if let Some(published) = v.published {
                    object["published"] = json!(published);
                }
                if let Some(updated) = v.updated {
                    object["updated"] = json!(updated);
                }
                object
            })
            .collect();
    }
    if !document.aggregates.is_empty() {
        object["compositions"] = document
            .aggregates
            .iter()
            .map(|aggregate| json!({ "aggregate": aggregate }))
            .collect();
    }
    object.to_string()
}

// ───────────────────────────── XML ─────────────────────────────

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn element(out: &mut String, name: &str, text: &str) {
    out.push_str(&format!("<{name}>{}</{name}>", escape(text)));
}

fn organization_xml(out: &mut String, tag: &str, organization: &Organization) {
    out.push_str(&format!("<{tag}>"));
    element(out, "name", organization.name);
    for url in &organization.urls {
        element(out, "url", url);
    }
    if let Some((name, email)) = &organization.contact {
        out.push_str("<contact>");
        element(out, "name", name);
        element(out, "email", email);
        out.push_str("</contact>");
    }
    out.push_str(&format!("</{tag}>"));
}

fn component_xml(out: &mut String, component: &Component) {
    out.push_str(&format!(
        r#"<component type="{}" bom-ref="{}">"#,
        component.kind,
        escape(&component.bom_ref)
    ));
    if let Some(supplier) = &component.supplier {
        organization_xml(out, "supplier", supplier);
    }
    if let Some(group) = component.group {
        element(out, "group", group);
    }
    element(out, "name", component.name);
    if let Some(version) = component.version {
        element(out, "version", version);
    }
    if let Some(description) = component.description {
        element(out, "description", description);
    }
    if let Some(scope) = component.scope {
        element(out, "scope", scope);
    }
    if !component.hashes.is_empty() {
        out.push_str("<hashes>");
        for (alg, content) in &component.hashes {
            out.push_str(&format!(r#"<hash alg="{alg}">{content}</hash>"#));
        }
        out.push_str("</hashes>");
    }
    if !component.licenses.is_empty() {
        out.push_str("<licenses>");
        for license in &component.licenses {
            let attribute = |acknowledgement: &Option<&str>| {
                acknowledgement.map_or_else(String::new, |a| format!(r#" acknowledgement="{a}""#))
            };
            match license {
                License::Id(id, ack) => {
                    out.push_str(&format!("<license{}>", attribute(ack)));
                    element(out, "id", id);
                    out.push_str("</license>");
                }
                License::Name(name, ack) => {
                    out.push_str(&format!("<license{}>", attribute(ack)));
                    element(out, "name", name);
                    out.push_str("</license>");
                }
                License::Expression(expression, ack) => out.push_str(&format!(
                    "<expression{}>{}</expression>",
                    attribute(ack),
                    escape(expression)
                )),
            }
        }
        out.push_str("</licenses>");
    }
    if let Some(copyright) = component.copyright {
        element(out, "copyright", copyright);
    }
    if let Some(cpe) = &component.cpe {
        element(out, "cpe", cpe);
    }
    if let Some(purl) = &component.purl {
        element(out, "purl", purl);
    }
    if !component.references.is_empty() {
        out.push_str("<externalReferences>");
        for (kind, url) in &component.references {
            out.push_str(&format!(r#"<reference type="{kind}">"#));
            element(out, "url", url);
            out.push_str("</reference>");
        }
        out.push_str("</externalReferences>");
    }
    if !component.properties.is_empty() {
        out.push_str("<properties>");
        for (name, value) in &component.properties {
            out.push_str(&format!(
                r#"<property name="{}">{}</property>"#,
                escape(name),
                escape(value)
            ));
        }
        out.push_str("</properties>");
    }
    if !component.children.is_empty() {
        out.push_str("<components>");
        for child in &component.children {
            component_xml(out, child);
        }
        out.push_str("</components>");
    }
    out.push_str("</component>");
}

/// The document as CycloneDX XML.
pub fn to_xml(document: &Document) -> String {
    let mut out = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><bom xmlns="http://cyclonedx.org/schema/bom/{}" version="1">"#,
        document.spec_version
    );
    out.push_str("<metadata><timestamp>2026-01-01T00:00:00Z</timestamp>");
    if let Some(primary) = &document.primary {
        component_xml(&mut out, primary);
    }
    out.push_str("</metadata><components>");
    for component in &document.components {
        component_xml(&mut out, component);
    }
    out.push_str("</components>");
    if !document.dependencies.is_empty() {
        out.push_str("<dependencies>");
        for (from, to) in &document.dependencies {
            out.push_str(&format!(r#"<dependency ref="{}">"#, escape(from)));
            for target in to {
                out.push_str(&format!(r#"<dependency ref="{}"/>"#, escape(target)));
            }
            out.push_str("</dependency>");
        }
        out.push_str("</dependencies>");
    }
    if !document.aggregates.is_empty() {
        out.push_str("<compositions>");
        for aggregate in &document.aggregates {
            out.push_str("<composition>");
            element(&mut out, "aggregate", aggregate);
            out.push_str("</composition>");
        }
        out.push_str("</compositions>");
    }
    if !document.vulnerabilities.is_empty() {
        out.push_str("<vulnerabilities>");
        for v in &document.vulnerabilities {
            out.push_str("<vulnerability>");
            element(&mut out, "id", &v.id);
            if let Some(source) = v.source {
                out.push_str("<source>");
                element(&mut out, "name", source);
                out.push_str("</source>");
            }
            if let Some(severity) = v.severity {
                out.push_str("<ratings><rating>");
                element(&mut out, "severity", severity);
                out.push_str("</rating></ratings>");
            }
            if let Some(description) = v.description {
                element(&mut out, "description", description);
            }
            if let Some(published) = v.published {
                element(&mut out, "published", published);
            }
            if let Some(updated) = v.updated {
                element(&mut out, "updated", updated);
            }
            out.push_str("<affects>");
            for target in &v.affects {
                out.push_str("<target>");
                element(&mut out, "ref", target);
                out.push_str("</target>");
            }
            out.push_str("</affects></vulnerability>");
        }
        out.push_str("</vulnerabilities>");
    }
    out.push_str("</bom>");
    out
}

// ─────────────────────────── comparison ───────────────────────────

/// The loaded SBOM as JSON, without what records how the document was
/// saved rather than what it says.
fn model(sbom: &NormalizedSbom) -> Value {
    let json = sbom_tools::serialization::normalized_sbom_json(sbom).expect("the model serialises");
    let mut value: Value = serde_json::from_str(&json).expect("JSON");
    strip_encoding(&mut value);
    value
}

/// Remove the keys that hold the source text of an element (`source_json`,
/// `raw`): they differ between any two encodings by design.
fn strip_encoding(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("source_json");
            object.remove("raw");
            for inner in object.values_mut() {
                strip_encoding(inner);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip_encoding),
        _ => {}
    }
}

/// Where two JSON values first differ, as a path and the two values.
fn first_difference(path: &str, a: &Value, b: &Value) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
            keys.sort();
            keys.dedup();
            keys.into_iter().find_map(|key| {
                let (left, right) = (x.get(key), y.get(key));
                match (left, right) {
                    (Some(left), Some(right)) => {
                        first_difference(&format!("{path}.{key}"), left, right)
                    }
                    _ => Some(format!(
                        "{path}.{key}: JSON {} | XML {}",
                        left.map_or_else(|| "absent".to_string(), Value::to_string),
                        right.map_or_else(|| "absent".to_string(), Value::to_string)
                    )),
                }
            })
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            x.iter().zip(y).enumerate().find_map(|(i, (left, right))| {
                first_difference(&format!("{path}[{i}]"), left, right)
            })
        }
        _ if a == b => None,
        _ => Some(format!("{path}: JSON {a} | XML {b}")),
    }
}

/// Load the document from both encodings and compare. `Err` says where the
/// two differ, or that one loads and the other does not.
pub fn compare(document: &Document) -> Result<(), String> {
    compare_texts(&to_json(document), &to_xml(document))
}

/// [`compare`] for the two texts of a document.
pub fn compare_texts(json: &str, xml: &str) -> Result<(), String> {
    match (parse_sbom_str(json), parse_sbom_str(xml)) {
        (Ok(from_json), Ok(from_xml)) => {
            first_difference("sbom", &model(&from_json), &model(&from_xml)).map_or(Ok(()), |d| {
                Err(format!("{d}\n--- JSON\n{json}\n--- XML\n{xml}"))
            })
        }
        (Err(_), Err(_)) => Ok(()),
        (Ok(_), Err(e)) => Err(format!("JSON loads, XML does not: {e}\n--- XML\n{xml}")),
        (Err(e), Ok(_)) => Err(format!("XML loads, JSON does not: {e}\n--- JSON\n{json}")),
    }
}
