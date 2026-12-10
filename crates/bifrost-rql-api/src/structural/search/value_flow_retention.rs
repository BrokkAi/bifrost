use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
use brokk_bifrost_flow_api::value_flow::retention::{
    ValueFlowRetentionBudget, ValueFlowRetentionScope, ValueFlowRetentionScopeError,
};
use std::sync::Arc;
pub const MAX_RETAINED_VALUE_FLOW_PLAN_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_RETAINED_VALUE_FLOW_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
pub fn default_value_flow_retention_budget() -> ValueFlowRetentionBudget {
    ValueFlowRetentionBudget::new(
        MAX_RETAINED_VALUE_FLOW_PLAN_BYTES,
        MAX_RETAINED_VALUE_FLOW_ARTIFACT_BYTES,
    )
}
pub fn bind_default_value_flow_retention_scope(
    request: &Arc<OuterRequest>,
) -> Result<Arc<ValueFlowRetentionScope>, ValueFlowRetentionScopeError> {
    ValueFlowRetentionScope::bind(request, &default_value_flow_retention_budget())
}
