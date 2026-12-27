//! What the protocols of an SBOM name, as the NIST PQC check reads it, for
//! `diff`.

use super::crypto::{AlgorithmStanding, protocol_sources};
use super::evidence::SbomEvidence;
use crate::model::{ComponentType, NormalizedSbom};

/// The algorithms the protocol assets of an SBOM name, each with the name of
/// the protocol.
pub(crate) fn protocol_uses(sbom: &NormalizedSbom) -> Vec<(AlgorithmStanding, &str)> {
    let ev = SbomEvidence::new(sbom, jiff::Timestamp::UNIX_EPOCH);
    let mut uses = Vec::new();
    for comp in ev.components() {
        if *comp.component_type() != ComponentType::Cryptographic {
            continue;
        }
        let Some(proto) = comp
            .crypto_properties()
            .and_then(|cp| cp.protocol_properties.as_ref())
        else {
            continue;
        };
        for source in protocol_sources(&comp, proto, &ev, &mut Vec::new()) {
            for (cls, declared) in &source.algorithms {
                let standing = AlgorithmStanding::of(cls, None, declared.primitive.as_ref());
                uses.extend(standing.map(|s| (s, comp.name())));
            }
        }
    }
    uses
}
