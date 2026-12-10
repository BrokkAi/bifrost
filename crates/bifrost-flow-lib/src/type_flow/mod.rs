//! Reusable type-flow helpers shared by the flow engines.

pub mod correlations;

pub use correlations::{
    CorrelationError, analyze_correlations_with_observations, guard_condition_bindings,
};

/// True when the event before `event_index` is the assignment copy that
/// produced `target` from `source`.
#[doc(hidden)]
pub fn is_assignment_transfer_marker(
    point: &brokk_bifrost_analysis::analyzer::semantic::ProgramPoint,
    event_index: usize,
    source: brokk_bifrost_analysis::analyzer::semantic::ValueId,
    target: brokk_bifrost_analysis::analyzer::semantic::ValueId,
) -> bool {
    event_index > 0
        && matches!(
            &point.events[event_index - 1].effect,
            brokk_bifrost_analysis::analyzer::semantic::SemanticEffect::Assignment {
                target: previous_target,
                value: previous_value,
            } if *previous_target == target && *previous_value == source
        )
}
