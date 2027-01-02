//! Quality metrics for SBOM assessment.
//!
//! Provides detailed metrics for different aspects of SBOM quality.
//!
//! One module per domain: `software` (completeness, hashes, identifiers,
//! licenses, vulnerabilities), `dependencies` (the graph and its
//! complexity), `provenance` (provenance and auditability), `lifecycle` and
//! `crypto`. Each measures the SBOM and rates its own measurements from 0 to
//! 100; what a rating is worth in a profile, and what it caps or recommends,
//! is the scorer's (`quality/scorer.rs`). `ai_readiness` only says which
//! checks a model passes: their weights are the scorer's too.
//!
//! The domains do not read each other. They read the model, the dependency
//! cycles (`quality/cycles.rs`) and the classifications `quality/compliance`
//! shares, so a metric and a check judge an element alike, and never the
//! scorer.

mod ai_readiness;
mod crypto;
mod dependencies;
mod lifecycle;
mod provenance;
mod software;

pub use ai_readiness::{AiCheck, AiReadinessMetrics};
pub(super) use ai_readiness::{ai_readiness_components, ai_readiness_results};
pub use crypto::CryptographyMetrics;
pub use dependencies::{ComplexityFactors, ComplexityLevel, DependencyMetrics};
pub use lifecycle::LifecycleMetrics;
pub use provenance::{AuditabilityMetrics, ProvenanceMetrics};
pub use software::{
    CompletenessMetrics, HashQualityMetrics, IdentifierMetrics, LicenseMetrics,
    VulnerabilityMetrics,
};
pub(super) use software::{CompletenessWeights, hashable_components};
