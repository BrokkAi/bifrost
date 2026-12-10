//! Data-flow contract types: budgets, direction planning, path quality,
//! inputs, results, summary keys, and witnesses.

pub mod backward_snapshot;
pub mod budget;
pub mod call_model;
pub mod direction;
pub mod ide_result;
pub mod input;
pub mod planned_result;
pub mod problem;
pub mod quality;
pub mod result;
pub mod reusable_summary;
pub mod summary_key;
pub mod summary_result;
pub mod witness;

use brokk_bifrost_analysis::analyzer::semantic::{
    EvidenceCompleteness, ProgramPointHandle, ProofStatus, ReturnTransferKind, SemanticLocator,
};

pub use problem::FactId;

/// The contiguous run of `values` whose key compares equal, found in a slice
/// sorted by that key.
pub fn sorted_equal_range_by<T, K: Ord>(
    values: &[T],
    key: &K,
    mut compare: impl FnMut(&T, &K) -> std::cmp::Ordering,
) -> std::ops::Range<usize> {
    let start = values.partition_point(|value| compare(value, key).is_lt());
    let end = start + values[start..].partition_point(|value| compare(value, key).is_eq());
    start..end
}

pub fn is_procedure_exit_kind(point: &ProgramPointHandle, kind: ReturnTransferKind) -> bool {
    let semantics = point.procedure().semantics();
    match kind {
        ReturnTransferKind::Normal => point.id() == semantics.normal_exit_point(),
        ReturnTransferKind::Exceptional => point.id() == semantics.exceptional_exit_point(),
    }
}

pub fn fact_by_id<Fact>(facts: &[Fact], id: FactId) -> Option<&Fact> {
    facts.get(id.index())
}

pub fn retained_evidence_bytes(
    proof: Option<&ProofStatus>,
    completeness: Option<&EvidenceCompleteness>,
) -> usize {
    proof
        .map_or(0, ProofStatus::retained_heap_bytes)
        .saturating_add(completeness.map_or(0, EvidenceCompleteness::retained_heap_bytes))
}

/// Heap bytes retained by one semantic locator's path and declaration names.
pub fn semantic_locator_heap_bytes(locator: &SemanticLocator) -> usize {
    locator.retained_heap_bytes()
}
