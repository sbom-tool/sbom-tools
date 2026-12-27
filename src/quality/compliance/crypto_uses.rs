//! What an SBOM uses, as the NIST PQC check reads it, for the readers outside
//! a compliance run: `diff` and the CBOM quality counts.

use std::collections::HashSet;

use super::crypto::{AlgorithmStanding, hybrid_part_assets, protocol_sources};
use super::evidence::SbomEvidence;
use crate::model::{CanonicalId, ComponentType, CryptoAssetType, NormalizedSbom};

/// The algorithm assets of an SBOM that are only a part of a hybrid
/// (`SBOM-PQC-014`).
pub(crate) fn hybrid_parts_of(sbom: &NormalizedSbom) -> HashSet<CanonicalId> {
    hybrid_part_assets(&SbomEvidence::new(sbom, jiff::Timestamp::UNIX_EPOCH))
}

/// What the crypto assets of an SBOM say it uses, each with the name of the
/// asset that says so: the algorithm assets, and the algorithms its protocols
/// name. An asset that is only a part of a hybrid is not a use of its own.
pub(crate) fn algorithm_uses(sbom: &NormalizedSbom) -> Vec<(AlgorithmStanding, &str)> {
    let ev = SbomEvidence::new(sbom, jiff::Timestamp::UNIX_EPOCH);
    let parts = hybrid_part_assets(&ev);
    let mut uses = Vec::new();
    for comp in ev.components() {
        if *comp.component_type() != ComponentType::Cryptographic {
            continue;
        }
        let Some(cp) = comp.crypto_properties() else {
            continue;
        };
        match cp.asset_type {
            CryptoAssetType::Algorithm if !parts.contains(comp.canonical_id()) => {
                let algo = cp.algorithm_properties.as_ref();
                let standing = AlgorithmStanding::of(
                    comp.algorithm(),
                    algo.and_then(|a| a.nist_quantum_security_level),
                    algo.map(|a| &a.primitive),
                );
                uses.extend(standing.map(|s| (s, comp.name())));
            }
            CryptoAssetType::Protocol => {
                let Some(proto) = &cp.protocol_properties else {
                    continue;
                };
                for source in protocol_sources(&comp, proto, &ev, &mut Vec::new()) {
                    for (cls, declared) in &source.algorithms {
                        let standing =
                            AlgorithmStanding::of(cls, None, declared.primitive.as_ref());
                        uses.extend(standing.map(|s| (s, comp.name())));
                    }
                }
            }
            _ => {}
        }
    }
    uses
}
