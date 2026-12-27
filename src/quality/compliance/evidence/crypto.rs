//! Cryptographic facts, which CNSA 2.0 and NIST PQC read: the component a
//! crypto reference names, what algorithm a component names, and what it
//! declares beside that identity. A crypto reference is a bom-ref (a
//! certificate's signature algorithm, a cipher suite's algorithms, an IKEv2
//! transform's algorithm, a protocol's crypto references), and it names the
//! component whose format id it is.
//!
//! A level classifies only some components: the algorithm assets, and the
//! components the references it judges name. So each component's
//! classification is derived the first time a check reads it, and kept:
//! the two crypto levels of a run classify each component once between
//! them. The verdicts, which need the deadline calendar, stay in the
//! checker (`crypto.rs`), which also defines the classification.

use std::collections::HashMap;
use std::sync::OnceLock;

use super::super::crypto::{Declared, classical_bits_of, crypto_component_identity};
use super::{ComponentIx, ComponentView, SbomEvidence};
use crate::model::{
    AlgorithmClassification, AlgorithmIdentity, ComponentType, CryptoProperties, DependencyType,
    IdentityConflict, NormalizedSbom,
};

/// The crypto facts of an SBOM.
pub(crate) struct CryptoFacts<'a> {
    /// Each bom-ref to the component whose format id it is. Where several
    /// components share one, the one the inventory lists last wins, as in
    /// `NormalizedSbomIndex`; an empty format id names nothing.
    bom_refs: HashMap<&'a str, ComponentIx>,
    /// Per component: the algorithm it names, and the contradiction between
    /// the fields that name it, derived on first read.
    algorithms: Box<[OnceLock<AlgorithmIdentity>]>,
    /// Per component: what it declares beside that algorithm, derived on
    /// first read.
    declared: Box<[OnceLock<Declared>]>,
    /// Per cryptographic asset: the components that implement it, which is
    /// what CycloneDX `dependencies[].provides` states, in the order of the
    /// relationships, each once. Empty for every other component.
    implemented_by: Box<[Vec<ComponentIx>]>,
    /// Per cryptographic asset: every component whose CycloneDX dependency
    /// entry lists it under `dependsOn`, of any type, each once.
    dependents: Box<[Vec<ComponentIx>]>,
    /// Per cryptographic asset: the components that use it (CycloneDX
    /// `dependencies[].dependsOn`), in the order of the relationships, each
    /// once. Not another cryptographic asset, whose own findings name what
    /// it uses, and not the document's primary component, which uses every
    /// asset of its own CBOM.
    used_by: Box<[Vec<ComponentIx>]>,
    /// Per cryptographic asset: the cryptographic assets it uses (CycloneDX
    /// `dependencies[].dependsOn` between two of them), in the order of the
    /// relationships, each once. This is how cdxgen says which algorithms a
    /// protocol runs. Empty for every other component.
    uses: Box<[Vec<ComponentIx>]>,
}

impl<'a> CryptoFacts<'a> {
    pub(super) fn collect(sbom: &'a NormalizedSbom) -> Self {
        let mut bom_refs = HashMap::with_capacity(sbom.components.len());
        // All components: a crypto reference may name a component of any
        // type, as the SBOM's own index resolves it.
        for (ix, component) in sbom.components.values().enumerate() {
            let format_id = component.identifiers.format_id.as_str();
            if !format_id.is_empty() {
                bom_refs.insert(format_id, ComponentIx(ix));
            }
        }
        let count = sbom.components.len();
        let primary = sbom
            .primary_component_id
            .as_ref()
            .and_then(|id| sbom.components.get_index_of(id));
        let mut implemented_by = vec![Vec::new(); count];
        let mut used_by = vec![Vec::new(); count];
        let mut dependents = vec![Vec::new(); count];
        let mut uses = vec![Vec::new(); count];
        for edge in &sbom.edges {
            let Some((to, _, asset)) = sbom.components.get_full(&edge.to) else {
                continue;
            };
            if asset.component_type != ComponentType::Cryptographic {
                continue;
            }
            let Some((from, _, source)) = sbom.components.get_full(&edge.from) else {
                continue;
            };
            if from == to {
                continue;
            }
            if edge.relationship != DependencyType::Provides
                && !dependents[to].contains(&ComponentIx(from))
            {
                dependents[to].push(ComponentIx(from));
            }
            let (list, other) = match edge.relationship {
                DependencyType::Provides => (&mut implemented_by[to], from),
                DependencyType::DependsOn | DependencyType::OptionalDependsOn
                    if source.component_type == ComponentType::Cryptographic =>
                {
                    (&mut uses[from], to)
                }
                DependencyType::DependsOn | DependencyType::OptionalDependsOn
                    if Some(from) != primary =>
                {
                    (&mut used_by[to], from)
                }
                _ => continue,
            };
            if !list.contains(&ComponentIx(other)) {
                list.push(ComponentIx(other));
            }
        }
        Self {
            bom_refs,
            algorithms: (0..count).map(|_| OnceLock::new()).collect(),
            declared: (0..count).map(|_| OnceLock::new()).collect(),
            implemented_by: implemented_by.into_boxed_slice(),
            used_by: used_by.into_boxed_slice(),
            dependents: dependents.into_boxed_slice(),
            uses: uses.into_boxed_slice(),
        }
    }
}

impl<'a> SbomEvidence<'a> {
    /// The component a crypto reference names: the one whose format id
    /// `bom_ref` is (see [`CryptoFacts`]), or `None`.
    pub(crate) fn resolve_bom_ref(&self, bom_ref: &str) -> Option<ComponentView<'_, 'a>> {
        self.crypto()
            .bom_refs
            .get(bom_ref)
            .map(|&ix| self.component(ix))
    }
}

impl<'e, 'a> ComponentView<'e, 'a> {
    /// The component's crypto properties, as read: what the CNSA 2.0 and
    /// NIST PQC checks judge of a cryptographic asset.
    pub(crate) fn crypto_properties(&self) -> Option<&'a CryptoProperties> {
        self.component.crypto_properties.as_deref()
    }

    /// The algorithm the component names: its algorithm properties, OID and
    /// name, classified as the crypto checks classify a crypto asset or the
    /// target of a crypto reference (see `crypto::crypto_component_identity`).
    pub(crate) fn algorithm(&self) -> &'e AlgorithmClassification {
        &self.algorithm_identity().classification
    }

    /// The contradiction between the fields that name the component's
    /// algorithm, when they name different ones: the family "ML-DSA" on an
    /// asset named "RSA-2048". [`Self::algorithm`] is then the most severe
    /// of the readings.
    pub(crate) fn algorithm_conflict(&self) -> Option<&'e IdentityConflict> {
        self.algorithm_identity().conflict.as_ref()
    }

    fn algorithm_identity(&self) -> &'e AlgorithmIdentity {
        self.ev.crypto().algorithms[self.ix.0]
            .get_or_init(|| crypto_component_identity(self.component))
    }

    /// What the component declares beside its algorithm's identity: its
    /// primitive, classical security level and elliptic curve, and a
    /// 112-bit digest its identity names (see `crypto::Declared`).
    pub(crate) fn algorithm_declared(&self) -> &'e Declared {
        self.ev.crypto().declared[self.ix.0].get_or_init(|| Declared::of(self.component))
    }

    /// The component's declared classical security level, in bits.
    pub(crate) fn classical_bits(&self) -> Option<u32> {
        classical_bits_of(self.component)
    }

    /// Every component that depends on this cryptographic asset, the
    /// primary component and other cryptographic assets included.
    pub(crate) fn dependents(&self) -> impl ExactSizeIterator<Item = Self> + use<'e, 'a> {
        let ev = self.ev;
        ev.crypto().dependents[self.ix.0]
            .iter()
            .map(move |&ix| ev.component(ix))
    }

    /// The components that implement this cryptographic asset: the ones
    /// whose CycloneDX dependency entry lists it under `provides`.
    pub(crate) fn implemented_by(&self) -> impl ExactSizeIterator<Item = Self> + use<'e, 'a> {
        let ev = self.ev;
        ev.crypto().implemented_by[self.ix.0]
            .iter()
            .map(move |&ix| ev.component(ix))
    }

    /// The cryptographic assets this cryptographic asset uses: the ones its
    /// CycloneDX dependency entry lists under `dependsOn`.
    pub(crate) fn uses(&self) -> impl ExactSizeIterator<Item = Self> + use<'e, 'a> {
        let ev = self.ev;
        ev.crypto().uses[self.ix.0]
            .iter()
            .map(move |&ix| ev.component(ix))
    }

    /// Whether `bom_ref` names this component.
    pub(crate) fn is_named_by(&self, bom_ref: &str) -> bool {
        self.ev.crypto().bom_refs.get(bom_ref) == Some(&self.ix)
    }

    /// The components that use this cryptographic asset: the ones whose
    /// CycloneDX dependency entry lists it under `dependsOn`, other than
    /// cryptographic assets and the document's primary component.
    pub(crate) fn used_by(&self) -> impl ExactSizeIterator<Item = Self> + use<'e, 'a> {
        let ev = self.ev;
        ev.crypto().used_by[self.ix.0]
            .iter()
            .map(move |&ix| ev.component(ix))
    }
}
