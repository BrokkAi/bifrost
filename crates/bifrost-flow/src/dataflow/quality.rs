//! Re-export of `brokk_bifrost_flow_api::dataflow::quality`.

pub use brokk_bifrost_flow_api::dataflow::quality::*;

/// Effective quality for value transfer over one callback edge. The raw edge
/// remains available to clients and aggregate dispatch coverage.
pub(crate) fn edge_transfer_quality<Fact>(
    edge: &super::DataflowEdge<'_, Fact>,
) -> super::PathQuality {
    use crate::analyzer::semantic::IcfgEdgeKind;

    if edge.closed_call_eligible()
        && !edge.caller_conversion_may_run_user_code()
        && matches!(
            edge.kind(),
            IcfgEdgeKind::CallToNormalContinuation | IcfgEdgeKind::CallToExceptionalContinuation
        )
    {
        super::PathQuality::PROVEN_COMPLETE
    } else {
        super::PathQuality::PROVEN_COMPLETE.through_evidence(edge.proof(), edge.completeness())
    }
}
