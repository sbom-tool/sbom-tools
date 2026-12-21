//! The evidence layer: what a compliance run knows about the SBOM, derived
//! once and read by every level of the run.
//!
//! Each standard used to derive the facts it judges with predicates of its
//! own (whether a component is judged as a package, whether its version or
//! producer is known, which of its hashes count), and two standards could
//! then disagree about one field. Here a fact is defined once. An
//! [`SbomEvidence`] holds the facts of one SBOM at one evaluation instant:
//! [`ComplianceRunConfig::check_levels`](super::ComplianceRunConfig::check_levels)
//! builds one per run and every level borrows it, and
//! [`ComplianceChecker::check`](super::ComplianceChecker::check) builds its
//! own.
//!
//! The evidence depends on the SBOM and the evaluation instant only. What a
//! level adds (the CRA sidecar, the product class, the PQC inputs, the rule
//! settings, whether the package rules judge components whose scope is
//! excluded) stays on the checker, and the
//! [`ComplianceContext`](super::context::ComplianceContext) combines the
//! two. So the levels of one run can share one evidence value.
//!
//! Nothing is derived up front: [`SbomEvidence::new`] only stores its
//! inputs. A fact that tests a field or two (the package scope, the
//! identifier kinds, the name test) is computed on access, through a
//! [`ComponentView`]. A fact that classifies text or scans a list is a lazy
//! group: computed the first time a check reads it, once per evidence, in
//! inventory order. The crypto classification is kept per component
//! instead, computed the first time a check reads that component's (the
//! crypto levels classify only some components; see `crypto.rs`). A run
//! pays only for the facts its levels read.
//!
//! Facts are what a verdict is decided on: states, flags, positions and
//! counts, and the SBOM's own values, borrowed as read. A check writes a
//! finding's message and `observed` value from those values, as it did
//! when it read the SBOM itself.
//!
//! Every checker reads the evidence, and nothing else about the SBOM. Where
//! a fact rests on a predicate in [`super::shared`] that other code still
//! calls (the quality metrics and scorer, the `cra-docs` dossier), the fact
//! calls that predicate, so the two cannot drift. The agreement tests
//! (`tests.rs`) compare the facts with the predicates they replaced on every
//! SBOM fixture.
//!
//! A checker reaches the SBOM itself only through
//! [`SbomEvidence::raw_sbom`], each use marked `// escape hatch:` with the
//! reason; no checker needs one today (`tests/evidence_layer_lint.rs` finds
//! the checker files and enforces it).

mod ai;
mod attestations;
mod component;
pub(crate) use component::has_plausible_nist_hash;
mod crypto;
mod document;
mod graph;
mod manufacturer;
mod references;
mod scope;
mod vulns;

#[cfg(test)]
mod tests;

use std::sync::OnceLock;

use jiff::Timestamp;

use super::shared::{ValueState, known_component_name, value_state};
use crate::model::{
    AttestationDeclarations, AttestationRuleFamily, CanonicalId, Component, ComponentType,
    DependencyScope, DuplicateComponent, EolStatus, ExternalRefType, NormalizedSbom,
    SupportedRequirement,
};

pub(crate) use ai::AiFacts;
pub(crate) use component::{
    AuthoredHashFacts, AuthoredHashes, DistributionHashes, HashFacts, Hashes, IdKinds, Licenses,
    Placeholders, Producer,
};
use crypto::CryptoFacts;
pub(crate) use document::DocumentFacts;
pub(crate) use graph::GraphFacts;
pub(crate) use manufacturer::ManufacturerFacts;
pub(crate) use vulns::VulnFact;

/// What a field says about a required element, with the value when it is a
/// real one. The states are those of [`ValueState`]: a real value, an
/// explicit sentinel such as `NOASSERTION` (the author states the value is
/// unknown), or nothing usable (absent, empty, or a placeholder such as
/// `TBD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Known<T> {
    /// A real value.
    Value(T),
    /// An explicit sentinel: the author states the value is unknown.
    DeclaredUnknown,
    /// Absent, empty, or a placeholder.
    Missing,
}

impl<T> Known<T> {
    /// The value, when it is a real one.
    pub(crate) fn known(self) -> Option<T> {
        match self {
            Self::Value(value) => Some(value),
            Self::DeclaredUnknown | Self::Missing => None,
        }
    }
}

/// A text field as the SBOM wrote it, and what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Text<'a> {
    /// The value as read, untrimmed: a finding's `observed` value and its
    /// message quote this.
    pub(crate) raw: Option<&'a str>,
    /// What the value says; a real value is held trimmed, as
    /// [`super::shared::known_value`] returns it.
    pub(crate) value: Known<&'a str>,
}

impl<'a> Text<'a> {
    /// `raw` classified as [`value_state`] classifies it.
    pub(crate) fn of(raw: Option<&'a str>) -> Self {
        Self::with_state(raw, value_state(raw))
    }

    /// `raw` with the state already classified (a cached column).
    fn with_state(raw: Option<&'a str>, state: ValueState) -> Self {
        let value = match state {
            ValueState::Known => Known::Value(raw.unwrap_or_default().trim()),
            ValueState::DeclaredUnknown => Known::DeclaredUnknown,
            ValueState::Missing => Known::Missing,
        };
        Self { raw, value }
    }

    /// Whether the field holds a real value.
    pub(crate) fn is_known(&self) -> bool {
        self.value.known().is_some()
    }
}

/// A component's position in the inventory (`NormalizedSbom::components`,
/// an `IndexMap`): every per-component fact is kept in that order, so a
/// walk over the evidence visits the components in the order a walk over
/// the SBOM does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ComponentIx(usize);

/// The facts of one SBOM at one evaluation instant, derived once and shared
/// by every level of a run (see the module docs).
pub(crate) struct SbomEvidence<'a> {
    sbom: &'a NormalizedSbom,
    as_of: Timestamp,
    document: OnceLock<DocumentFacts<'a>>,
    versions: OnceLock<Box<[ValueState]>>,
    producers: OnceLock<Box<[ValueState]>>,
    licenses: OnceLock<Box<[ValueState]>>,
    hashes: OnceLock<Box<[HashFacts]>>,
    /// The number of components the package rules judge, by whether the
    /// run judges components whose scope is excluded (`[false, true]`).
    package_counts: [OnceLock<usize>; 2],
    graph: OnceLock<GraphFacts<'a>>,
    cycle_count: OnceLock<usize>,
    dependency_edges: OnceLock<bool>,
    lifecycle_property: OnceLock<bool>,
    manufacturer: OnceLock<ManufacturerFacts<'a>>,
    vulnerabilities: OnceLock<Box<[VulnFact<'a>]>>,
    duplicates: OnceLock<Box<[&'a DuplicateComponent]>>,
    vulnerability_assertion: OnceLock<bool>,
    direct_dependencies: OnceLock<Box<[bool]>>,
    firmware_dependencies: OnceLock<Box<[bool]>>,
    non_spdx_licenses: OnceLock<Box<[Option<&'a str>]>>,
    authored_hashes: OnceLock<Box<[AuthoredHashFacts]>>,
    distribution_hashes: OnceLock<Box<[Box<[&'a crate::model::Hash]>]>>,
    bom_reference: OnceLock<bool>,
    version_ranges: OnceLock<Box<[ValueState]>>,
    groups: OnceLock<Box<[ValueState]>>,
    vulnerability_hook_reference: OnceLock<bool>,
    copyrights: OnceLock<Box<[ValueState]>>,
    concluded_licenses: OnceLock<Box<[ValueState]>>,
    supported_requirements: OnceLock<Box<[attestations::Supported<'a>]>>,
    vcs_reference: OnceLock<bool>,
    build_reference: OnceLock<bool>,
    any_vulnerability: OnceLock<bool>,
    vulnerability_reference_on_any_component: OnceLock<bool>,
    crypto: OnceLock<CryptoFacts<'a>>,
    ai: OnceLock<AiFacts>,
    dataset_containers: OnceLock<Box<[bool]>>,
}

/// One evidence value is read by the levels of a run in parallel.
const _: fn() = || {
    const fn assert_sync<T: Sync>() {}
    assert_sync::<SbomEvidence<'static>>();
};

impl<'a> SbomEvidence<'a> {
    /// The evidence of `sbom` judged at `as_of`. Derives nothing yet: each
    /// fact is derived the first time a check reads it.
    pub(crate) const fn new(sbom: &'a NormalizedSbom, as_of: Timestamp) -> Self {
        Self {
            sbom,
            as_of,
            document: OnceLock::new(),
            versions: OnceLock::new(),
            producers: OnceLock::new(),
            licenses: OnceLock::new(),
            hashes: OnceLock::new(),
            package_counts: [OnceLock::new(), OnceLock::new()],
            graph: OnceLock::new(),
            cycle_count: OnceLock::new(),
            dependency_edges: OnceLock::new(),
            lifecycle_property: OnceLock::new(),
            manufacturer: OnceLock::new(),
            vulnerabilities: OnceLock::new(),
            duplicates: OnceLock::new(),
            vulnerability_assertion: OnceLock::new(),
            direct_dependencies: OnceLock::new(),
            firmware_dependencies: OnceLock::new(),
            non_spdx_licenses: OnceLock::new(),
            authored_hashes: OnceLock::new(),
            distribution_hashes: OnceLock::new(),
            bom_reference: OnceLock::new(),
            version_ranges: OnceLock::new(),
            groups: OnceLock::new(),
            vulnerability_hook_reference: OnceLock::new(),
            copyrights: OnceLock::new(),
            concluded_licenses: OnceLock::new(),
            supported_requirements: OnceLock::new(),
            vcs_reference: OnceLock::new(),
            build_reference: OnceLock::new(),
            any_vulnerability: OnceLock::new(),
            vulnerability_reference_on_any_component: OnceLock::new(),
            crypto: OnceLock::new(),
            ai: OnceLock::new(),
            dataset_containers: OnceLock::new(),
        }
    }

    /// The evaluation instant the facts are judged at.
    pub(crate) const fn as_of(&self) -> Timestamp {
        self.as_of
    }

    /// Escape hatch: the SBOM itself. A check that reads the evidence calls
    /// this only where no fact gives what it needs, with a
    /// `// escape hatch: <why>` comment (see the module docs).
    pub(crate) const fn raw_sbom(&self) -> &'a NormalizedSbom {
        self.sbom
    }

    /// The document-level facts.
    pub(crate) fn document(&self) -> &DocumentFacts<'a> {
        self.document
            .get_or_init(|| DocumentFacts::collect(self.sbom))
    }

    /// How many components the SBOM lists.
    pub(crate) fn component_count(&self) -> usize {
        self.sbom.components.len()
    }

    /// Every component, in inventory order.
    pub(crate) fn components(&self) -> impl ExactSizeIterator<Item = ComponentView<'_, 'a>> + '_ {
        self.sbom
            .components
            .values()
            .enumerate()
            .map(move |(ix, component)| ComponentView {
                ev: self,
                ix: ComponentIx(ix),
                component,
            })
    }

    /// The component at `ix`.
    pub(crate) fn component(&self, ix: ComponentIx) -> ComponentView<'_, 'a> {
        let (_, component) = self
            .sbom
            .components
            .get_index(ix.0)
            .expect("a component index comes from this evidence's inventory");
        ComponentView {
            ev: self,
            ix,
            component,
        }
    }

    /// The document's primary component, when its id names a component.
    pub(crate) fn primary(&self) -> Option<ComponentView<'_, 'a>> {
        self.document().primary.map(|ix| self.component(ix))
    }

    /// The number of components the package rules judge: package-scoped
    /// ones, without those left out for their excluded scope unless
    /// `include_excluded_scope`.
    pub(crate) fn package_count(&self, include_excluded_scope: bool) -> usize {
        *self.package_counts[usize::from(include_excluded_scope)].get_or_init(|| {
            self.components()
                .filter(|c| c.package_scoped() && (include_excluded_scope || !c.excluded_scope()))
                .count()
        })
    }

    /// Whether the document declares any dependency relationship (see
    /// [`crate::model::DependencyType::is_dependency`]). A relationship of
    /// another kind, such as a package's distribution artifact or an
    /// untyped one, is no dependency graph.
    pub(crate) fn has_dependency_edges(&self) -> bool {
        *self.dependency_edges.get_or_init(|| {
            self.sbom
                .edges
                .iter()
                .any(|e| e.relationship.is_dependency())
        })
    }

    /// The dependency-graph facts.
    pub(crate) fn graph(&self) -> &GraphFacts<'a> {
        self.graph.get_or_init(|| GraphFacts::collect(self.sbom))
    }

    /// The number of cycles in the dependency graph (see
    /// [`crate::quality::cycles::dependency_cycle_count`]).
    pub(crate) fn cycle_count(&self) -> usize {
        *self
            .cycle_count
            .get_or_init(|| crate::quality::cycles::dependency_cycle_count(self.sbom))
    }

    /// Whether any component carries a lifecycle, end-of-life or
    /// end-of-support property with a real value (see
    /// [`component::has_lifecycle_property`]).
    pub(crate) fn has_lifecycle_property(&self) -> bool {
        *self.lifecycle_property.get_or_init(|| {
            self.sbom
                .components
                .values()
                .any(component::has_lifecycle_property)
        })
    }

    /// The facts about the product's manufacturer.
    pub(crate) fn manufacturer(&self) -> &ManufacturerFacts<'a> {
        self.manufacturer
            .get_or_init(|| ManufacturerFacts::collect(self.sbom))
    }

    /// Every vulnerability of every component, in inventory order.
    pub(crate) fn vulnerabilities(&self) -> &[VulnFact<'a>] {
        self.vulnerabilities
            .get_or_init(|| vulns::collect(self.sbom))
    }

    /// The components the document lists more than once, in inventory order
    /// (see `NormalizedSbom::duplicate_components`).
    pub(crate) fn duplicates(&self) -> &[&'a DuplicateComponent] {
        self.duplicates.get_or_init(|| {
            self.sbom
                .components
                .keys()
                .filter_map(|id| self.sbom.duplicate_components.get(id))
                .collect()
        })
    }

    /// Whether any component links an external SBOM document: an external
    /// reference of the BOM type.
    pub(crate) fn has_bom_reference(&self) -> bool {
        *self.bom_reference.get_or_init(|| {
            self.sbom.components.values().any(|c| {
                c.external_refs
                    .iter()
                    .any(|r| matches!(r.ref_type, ExternalRefType::Bom))
            })
        })
    }

    fn versions(&self) -> &[ValueState] {
        self.versions.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| value_state(c.version.as_deref()))
                .collect()
        })
    }

    fn producers(&self) -> &[ValueState] {
        self.producers.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(component::producer_state)
                .collect()
        })
    }

    fn licenses(&self) -> &[ValueState] {
        self.licenses.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(component::license_state)
                .collect()
        })
    }

    fn hashes(&self) -> &[HashFacts] {
        self.hashes.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| HashFacts::of(&c.hashes))
                .collect()
        })
    }

    /// Whether any component references a vulnerability assertion or an
    /// exploitability statement (a VEX or VDR document, say).
    pub(crate) fn has_vulnerability_assertion(&self) -> bool {
        *self.vulnerability_assertion.get_or_init(|| {
            self.sbom.components.values().any(|c| {
                c.external_refs.iter().any(|r| {
                    matches!(
                        r.ref_type,
                        ExternalRefType::VulnerabilityAssertion
                            | ExternalRefType::ExploitabilityStatement
                    )
                })
            })
        })
    }

    fn direct_dependencies(&self) -> &[bool] {
        self.direct_dependencies.get_or_init(|| {
            let direct = self.sbom.direct_dependency_ids();
            self.sbom
                .components
                .values()
                .map(|c| direct.contains(&c.canonical_id))
                .collect()
        })
    }

    fn firmware_dependencies(&self) -> &[bool] {
        self.firmware_dependencies
            .get_or_init(|| graph::firmware_dependencies(self.sbom))
    }

    fn non_spdx_licenses(&self) -> &[Option<&'a str>] {
        self.non_spdx_licenses.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(component::first_non_spdx_license)
                .collect()
        })
    }

    fn authored_hashes(&self) -> &[AuthoredHashFacts] {
        self.authored_hashes.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| AuthoredHashFacts::of(&c.hashes))
                .collect()
        })
    }

    fn distribution_hashes(&self) -> &[Box<[&'a crate::model::Hash]>] {
        self.distribution_hashes
            .get_or_init(|| component::distribution_hashes(self.sbom))
    }

    fn version_ranges(&self) -> &[ValueState] {
        self.version_ranges.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| value_state(c.version_range.as_deref()))
                .collect()
        })
    }

    fn groups(&self) -> &[ValueState] {
        self.groups.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| value_state(c.group.as_deref()))
                .collect()
        })
    }

    /// Whether any component, of any type, carries an external reference a
    /// vulnerability-management process can start from (see
    /// [`component::has_vulnerability_hook_reference`]). Unlike the CRA and
    /// EO 14028 contacts, a dependency's reference counts too.
    pub(crate) fn vulnerability_hook_reference(&self) -> bool {
        *self.vulnerability_hook_reference.get_or_init(|| {
            self.sbom
                .components
                .values()
                .any(component::has_vulnerability_hook_reference)
        })
    }

    fn copyrights(&self) -> &[ValueState] {
        self.copyrights.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| value_state(c.copyright.as_deref()))
                .collect()
        })
    }

    fn concluded_licenses(&self) -> &[ValueState] {
        self.concluded_licenses.get_or_init(|| {
            self.sbom
                .components
                .values()
                .map(|c| value_state(concluded_license(c)))
                .collect()
        })
    }

    /// The requirements of `family` the document's CDXA attestations fully
    /// support at the evaluation instant (see
    /// `AttestationDeclarations::evidence_for_family`), in that function's
    /// order. The attestations are judged once per evidence; each read
    /// picks the family's.
    ///
    /// Fail closed end to end (see
    /// `AttestationDeclarations::supported_requirements`): dangling
    /// refLinks, partial conformance (score < 1), counter claims or
    /// evidence, and evidence expired or created after the instant all drop
    /// the entry. A requirement whose (standard, identifier) pair maps to no
    /// family is never returned, so it cannot influence a verdict. The
    /// signatures are presence records only, never verified, so no consumer
    /// reports an evidence level above `EvidenceLevel::SignaturePresent`.
    ///
    /// The consumers keep their own satisfaction paths as `SelfDeclared`
    /// fallbacks, so a document that carries only presence bits judges as
    /// before: the SSDF practices (`ssdf.rs`), the EO 14028 automation and
    /// provenance evidence (`eo14028.rs`), the CRA conformity summary and
    /// Annex IV check (`cra.rs`), and SBOM-EUCC-CERTREF (`eucc.rs`).
    pub(crate) fn supported_requirements(
        &self,
        family: AttestationRuleFamily,
    ) -> impl Iterator<Item = &SupportedRequirement<'a>> + '_ {
        self.supported_requirements
            .get_or_init(|| attestations::collect(self.sbom, self.as_of))
            .iter()
            .filter(move |s| s.family == Some(family))
            .map(|s| &s.requirement)
    }

    /// Whether any component, a dependency included, references a
    /// version-control repository.
    pub(crate) fn has_vcs_reference(&self) -> bool {
        *self
            .vcs_reference
            .get_or_init(|| references::any_vcs(self.sbom))
    }

    /// Whether any component, a dependency included, references build
    /// metadata or its build system.
    pub(crate) fn has_build_reference(&self) -> bool {
        *self
            .build_reference
            .get_or_init(|| references::any_build(self.sbom))
    }

    /// Whether any component lists a vulnerability: whether
    /// [`Self::vulnerabilities`] holds any, without collecting them.
    pub(crate) fn has_vulnerabilities(&self) -> bool {
        *self.any_vulnerability.get_or_init(|| vulns::any(self.sbom))
    }

    /// Whether any component, a dependency included, carries an advisories
    /// or security-contact reference that reaches someone, or a
    /// vulnerability-assertion reference. A support reference does not
    /// count. The checks that look for the manufacturer's contact read only
    /// the product's own references instead (see [`Self::manufacturer`]).
    pub(crate) fn has_vulnerability_reference_on_any_component(&self) -> bool {
        *self
            .vulnerability_reference_on_any_component
            .get_or_init(|| references::any_vulnerability_reference(self.sbom))
    }

    /// The crypto facts (see [`CryptoFacts`]).
    fn crypto(&self) -> &CryptoFacts<'a> {
        self.crypto.get_or_init(|| CryptoFacts::collect(self.sbom))
    }

    /// The AI-BOM scope: the components the AI profiles judge.
    pub(crate) fn ai(&self) -> &AiFacts {
        self.ai.get_or_init(|| AiFacts::collect(self.sbom))
    }

    /// The components at `positions`, in that order.
    pub(crate) fn components_at<'s>(
        &'s self,
        positions: &'s [ComponentIx],
    ) -> impl ExactSizeIterator<Item = ComponentView<'s, 'a>> + 's {
        positions.iter().map(move |&ix| self.component(ix))
    }

    fn dataset_containers(&self) -> &[bool] {
        self.dataset_containers
            .get_or_init(|| ai::dataset_containers(self.sbom))
    }

    /// The CDXA attestation declarations the document carries (CycloneDX
    /// 1.6+ `declarations` and `definitions.standards`), if any, as read:
    /// the checks name the attestation that came closest when none supports
    /// a rule (see [`Self::supported_requirements`]).
    ///
    /// Structural evidence only: a signature in them is a presence record
    /// (algorithm, signatory identity), never verified, so no consumer
    /// reports an evidence level above `EvidenceLevel::SignaturePresent`.
    pub(crate) fn attestation_declarations(&self) -> Option<&'a AttestationDeclarations> {
        self.sbom.declarations()
    }
}

/// The expression of `component`'s concluded licence, as read.
fn concluded_license(component: &Component) -> Option<&str> {
    component
        .licenses
        .concluded
        .as_ref()
        .map(|l| l.expression.as_str())
}

/// One component's facts. The cheap ones are computed on access; the rest
/// are read from the evidence's lazy columns.
#[derive(Clone, Copy)]
pub(crate) struct ComponentView<'e, 'a> {
    ev: &'e SbomEvidence<'a>,
    ix: ComponentIx,
    component: &'a Component,
}

impl<'e, 'a> ComponentView<'e, 'a> {
    /// The component's name, as read.
    pub(crate) fn name(&self) -> &'a str {
        &self.component.name
    }

    /// The component's canonical id, the join key of a finding.
    pub(crate) fn canonical_id(&self) -> &'a CanonicalId {
        &self.component.canonical_id
    }

    /// The component's format id: its bom-ref, SPDXID or spdxId.
    pub(crate) fn format_id(&self) -> &'a str {
        &self.component.identifiers.format_id
    }

    /// The component's type.
    pub(crate) fn component_type(&self) -> &'a ComponentType {
        &self.component.component_type
    }

    /// Whether the component is of a package-scoped type (see
    /// [`ComponentType::is_package_scoped`]): not a file, a cryptographic
    /// asset or a service.
    pub(crate) fn package_scoped(&self) -> bool {
        self.component.component_type.is_package_scoped()
    }

    /// Whether the component's scope is excluded and it is not the
    /// document's primary component: a run that does not judge components
    /// whose scope is excluded leaves it out of the package rules (the
    /// product itself is never left out).
    pub(crate) fn excluded_scope(&self) -> bool {
        self.component.scope == Some(DependencyScope::Excluded)
            && self.ev.sbom.primary_component_id.as_ref() != Some(&self.component.canonical_id)
    }

    /// Whether the component's name is real (see
    /// [`super::shared::known_component_name`]).
    pub(crate) fn name_known(&self) -> bool {
        known_component_name(self.component)
    }

    /// The identifier kinds the component declares.
    pub(crate) fn ids(&self) -> IdKinds {
        IdKinds::of(&self.component.identifiers)
    }

    /// The component's version.
    pub(crate) fn version(&self) -> Text<'a> {
        Text::with_state(
            self.component.version.as_deref(),
            self.ev.versions()[self.ix.0],
        )
    }

    /// What the component names as its producer.
    pub(crate) fn producer(&self) -> Producer<'a> {
        Producer::new(self.component, self.ev.producers()[self.ix.0])
    }

    /// The component's licences.
    pub(crate) fn licenses(&self) -> Licenses<'a> {
        Licenses::new(&self.component.licenses, self.ev.licenses()[self.ix.0])
    }

    /// The component's hashes.
    pub(crate) fn hashes(&self) -> Hashes<'a> {
        Hashes::new(&self.component.hashes, self.ev.hashes()[self.ix.0])
    }

    /// Whether the component appears in a dependency relationship.
    pub(crate) fn touched(&self) -> bool {
        self.ev.graph().touched[self.ix.0]
    }

    /// Whether the component appears in a non-training dependency relationship
    /// (excluding `trained-on` dataset links).
    pub(crate) fn touched_non_training(&self) -> bool {
        self.ev.graph().touched_non_training[self.ix.0]
    }

    /// Whether the component positively declares it has no dependencies.
    pub(crate) fn declares_no_dependencies(&self) -> bool {
        self.ev.graph().declares_no_dependencies[self.ix.0]
    }

    /// Whether the component gives a version at all, whatever it says. The
    /// CRA hardware checks ask this, the other version checks what the
    /// version says ([`Self::version`]): a `NOASSERTION` version satisfies
    /// the first and not the second.
    pub(crate) fn version_present(&self) -> bool {
        self.component.version.is_some()
    }

    /// The component's end-of-life status, when enrichment gave one.
    pub(crate) fn eol_status(&self) -> Option<EolStatus> {
        self.component.eol.as_ref().map(|eol| eol.status)
    }

    /// Whether the component lists a licence at all, declared or concluded,
    /// whatever it says (see [`Self::licenses`] for what it says).
    pub(crate) fn license_present(&self) -> bool {
        !self.component.licenses.declared.is_empty() || self.component.licenses.concluded.is_some()
    }

    /// Whether the component is a direct dependency of the product: one
    /// hop from the primary component, or from a root of the graph when
    /// the document names no primary (see
    /// `NormalizedSbom::direct_dependency_ids`).
    pub(crate) fn direct_dependency(&self) -> bool {
        self.ev.direct_dependencies()[self.ix.0]
    }

    /// Whether a dependency relationship leads from the component to a
    /// firmware component.
    pub(crate) fn depends_on_firmware(&self) -> bool {
        self.ev.firmware_dependencies()[self.ix.0]
    }

    /// Whether the component carries vulnerability information.
    pub(crate) fn has_vulnerabilities(&self) -> bool {
        !self.component.vulnerabilities.is_empty()
    }

    /// The first of the component's licences that is a real expression but
    /// not a valid SPDX identifier or expression, as read (see
    /// [`component::first_non_spdx_license`]).
    pub(crate) fn first_non_spdx_license(&self) -> Option<&'a str> {
        self.ev.non_spdx_licenses()[self.ix.0]
    }

    /// The hashes the document itself carries for the component, without
    /// those enrichment added.
    pub(crate) fn authored_hashes(&self) -> AuthoredHashes<'a> {
        AuthoredHashes::new(&self.component.hashes, self.ev.authored_hashes()[self.ix.0])
    }

    /// The hashes the document carries for the component's distribution:
    /// on its distribution references (CycloneDX `externalReferences[]` of
    /// type `distribution`) and on the elements a distribution-artifact
    /// relationship links it to (SPDX 3 `hasDistributionArtifact`). That
    /// is where BSI TR-03183-2 v2.1.0 §8.2 puts the hash value of the
    /// deployable component.
    pub(crate) fn distribution_hashes(&self) -> DistributionHashes<'e, 'a> {
        DistributionHashes::new(&self.ev.distribution_hashes()[self.ix.0])
    }

    /// Whether the component is the document's primary component: its id
    /// is the one the document names as its primary.
    pub(crate) fn is_primary(&self) -> bool {
        self.ev.document().primary == Some(self.ix)
    }

    /// Whether the component is provided by the environment the product
    /// runs in, not shipped with it (the parsers' `is_external`).
    pub(crate) fn is_external(&self) -> bool {
        self.component.is_external
    }

    /// The range of versions the component may resolve to, as an external
    /// component can declare in place of a version.
    pub(crate) fn version_range(&self) -> Text<'a> {
        Text::with_state(
            self.component.version_range.as_deref(),
            self.ev.version_ranges()[self.ix.0],
        )
    }

    /// The component's group or namespace (a Maven group id, an npm scope).
    pub(crate) fn group(&self) -> Text<'a> {
        Text::with_state(self.component.group.as_deref(), self.ev.groups()[self.ix.0])
    }

    /// Whether the component's package ecosystem is known (the model reads
    /// it from the PURL type).
    pub(crate) fn ecosystem_declared(&self) -> bool {
        self.component.ecosystem.is_some()
    }
    /// Whether the component names a supplier: a supplier whose name is not
    /// blank, as read. Unlike [`Self::producer`], a manufacturer or author
    /// does not count, and a placeholder or sentinel name does.
    pub(crate) fn supplier_declared(&self) -> bool {
        self.component
            .supplier
            .as_ref()
            .is_some_and(|s| !s.name.trim().is_empty())
    }

    /// The component's copyright notice.
    pub(crate) fn copyright(&self) -> Text<'a> {
        Text::with_state(
            self.component.copyright.as_deref(),
            self.ev.copyrights()[self.ix.0],
        )
    }

    /// The component's concluded licence (SPDX `PackageLicenseConcluded`).
    pub(crate) fn concluded_license(&self) -> Text<'a> {
        Text::with_state(
            concluded_license(self.component),
            self.ev.concluded_licenses()[self.ix.0],
        )
    }

    /// The fields of the component that hold an ambiguous placeholder.
    /// Computed on access, not kept: one check reads it, once per
    /// component (FSCT §2.3.1).
    pub(crate) fn placeholders(&self) -> Placeholders<'a> {
        Placeholders::of(self.component)
    }

    /// Whether the component links an SBOM of its own (a BOM-type external
    /// reference).
    pub(crate) fn bom_reference(&self) -> bool {
        component::has_bom_reference(self.component)
    }

    /// Whether a dependency relationship starts at the component.
    pub(crate) fn has_outgoing(&self) -> bool {
        self.ev.graph().has_outgoing[self.ix.0]
    }
}
