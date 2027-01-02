//! Semantic diff engine for SBOMs.
//!
//! This module implements a graph-based semantic diff algorithm inspired by
//! difftastic, adapted for SBOM comparison.
//!
//! # Architecture
//!
//! The diff system is built on traits for extensibility:
//!
//! - [`ChangeComputer`](traits::ChangeComputer): Trait for computing specific types of changes
//! - Individual change computers in the [`changes`] module
//!
//! # Performance Features
//!
//! - **Incremental Diffing**: Cache results and recompute only changed sections
//! - **Batch Candidate Generation**: Use LSH + cross-ecosystem for large SBOMs
//!
//! # Example
//!
//! ```ignore
//! use sbom_tools::diff::{DiffEngine, changes::ComponentChangeComputer};
//!
//! let engine = DiffEngine::new();
//! let result = engine.diff(&old_sbom, &new_sbom);
//!
//! // For repeated diffs, use the incremental engine:
//! use sbom_tools::diff::IncrementalDiffEngine;
//! let incremental = IncrementalDiffEngine::new(engine);
//! let result = incremental.diff(&old, &new)?;
//! if result.was_cached() {
//!     println!("Cache hit!");
//! }
//! ```

pub mod changes;
mod cost;
mod crypto;
mod engine;
mod engine_config;
mod engine_matching;
mod engine_rules;
pub mod graph;
pub mod incremental;
pub mod lookalikes;
pub mod multi;
mod multi_engine;
mod result;
pub mod traits;

pub use cost::CostModel;
pub use engine::{DiffEngine, LargeSbomConfig};
pub use graph::{GraphDiffConfig, diff_dependency_graph};
pub use incremental::{
    CacheHitType, CacheStats, ChangedSections, DiffCache, DiffCacheConfig, DiffCacheKey,
    IncrementalDiffEngine, IncrementalDiffResult, SectionHashes,
};
pub use lookalikes::{Lookalike, find_lookalikes};
pub use multi::{
    ComparisonResult, ComplianceScoreEntry, ComplianceSnapshot, ComponentEvolution,
    DependencySnapshot, DivergenceType, DivergentComponent, EvolutionSummary,
    InconsistentComponent, IncrementalChange, LicenseChange as TimelineLicenseChange,
    LicenseChangeType, MatrixResult, MultiDiffResult, MultiDiffSummary, SbomCluster,
    SbomClustering, SbomInfo, SecurityImpact, TimelinePair, TimelineResult, VariableComponent,
    VersionAtPoint, VersionChangeType, VersionSpread, VulnerabilityMatrix, VulnerabilitySnapshot,
};
pub use multi_engine::MultiDiffEngine;
// Only consumer is the TUI Summary tab; gate so `--no-default-features`
// builds don't carry an unused re-export.
#[cfg(feature = "tui")]
pub(crate) use multi_engine::classify_version_strings;
// TUI multi-dashboard drill-down matches pairwise change entries (whose ids
// keep the version) against logical variable-component ids.
pub use crypto::crypto_regressions;
#[cfg(feature = "tui")]
pub(crate) use multi_engine::strip_purl_version;
pub use result::{
    CategoryDelta, ChangeSet, ChangeType, ComponentChange, ComponentLicenseChange,
    ConfidenceInterval, CryptoRegression, CryptoRegressionKind, DependencyChange,
    DependencyChangeType, DependencyGraphChange, DiffResult, DiffSummary, FieldChange,
    GraphChangeImpact, GraphChangeSummary, GraphChangesByImpact, LicenseChange, LicenseChanges,
    LicenseConflict, MatchInfo, MatchMetrics, MatchScoreComponent, MetadataChange,
    MetadataChangeKind, MlRegression, QualityDelta, SlaPolicy, SlaStatus, VexCoverageSummary,
    VexStatusChange, VulnerabilityChanges, VulnerabilityDetail,
};
// Outside this module only the TUI and the `diff` command need it.
#[cfg(any(feature = "tui", feature = "cli-headless"))]
pub(crate) use result::ml_metric_pair;
pub use result::{find_ml_regressions, ml_metric_higher_is_better};
pub use traits::{
    ChangeComputer, ComponentChangeSet, ComponentMatches, DependencyChangeSet, LicenseChangeSet,
    VulnerabilityChangeSet,
};
