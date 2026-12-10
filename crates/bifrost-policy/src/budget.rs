//! Backend-only replay cap assembly and budget telemetry.

use super::registry::PolicyRegistryLimits;
use brokk_bifrost_flow_api::dataflow::budget::SolverBudgetDimension;
pub use brokk_bifrost_policy_api::{
    MAX_SUBJECT_VERDICTS, PolicyBatchBudget, PolicyBatchBudgetBuilder, PolicyBudget,
    PolicyBudgetBuilder, PolicyBudgetError, PolicyBudgetField,
};
#[cfg(test)]
pub(crate) use brokk_bifrost_policy_api::{
    SCALED_FINDINGS_PER_FILE, SCALED_SCAN_HEADROOM, SCALED_SEMANTIC_SOURCE_BYTES_PER_SOURCE_BYTE,
};
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryExecutionLimits, CodeQuerySemanticLimits, CodeQuerySemanticRowLimits,
    CodeQueryTaintLimits, CodeQueryTypestateLimits, CodeQueryValueFlowLimits,
};
use std::collections::BTreeMap;

// Destructure every field, including explicitly handled nested limits, so
// adding a new cap cannot silently omit it from persisted replay evidence.
macro_rules! grant_caps {
    ($out:ident, $prefix:literal, $value:expr, $type:ident {
        $($field:ident),+ $(,)?
    } $(; $($nested:ident),+)? ) => {
        let $type { $($field,)+ $($($nested: _,)+)? } = $value;
        $($out.insert(concat!($prefix, stringify!($field)).to_string(), $field as u64);)+
    };
}

pub use brokk_bifrost_policy_api::PolicySourceCensus;

/// Scale original caller limits once, then apply the batch retention clamp.
/// Replay uses the recorded snapshot's census, never the requesting head's.
pub(crate) fn effective_grant(
    caller: PolicyBatchBudget,
    census: PolicySourceCensus,
) -> PolicyBatchBudget {
    caller.with_scaled_per_policy(
        caller
            .per_policy()
            .scaled_for_workspace(census.bytes, census.files),
    )
}

pub(crate) trait PolicyBatchBudgetReplayCaps {
    fn replay_caps(self, registry: PolicyRegistryLimits) -> BTreeMap<String, u64>;
}

impl PolicyBatchBudgetReplayCaps for PolicyBatchBudget {
    fn replay_caps(self, registry: PolicyRegistryLimits) -> BTreeMap<String, u64> {
        let mut caps = self.budget_replay_caps();
        // Execution canonicalizes the raw semantic row table here.
        let query = self.per_policy().query_limits();
        grant_caps!(caps, "query.", query, CodeQueryExecutionLimits {
            max_scanned_files,
            max_scanned_source_bytes,
            max_fact_nodes,
            max_call_answers,
            max_call_scanned_files,
            max_call_scanned_source_bytes,
            max_pipeline_rows,
            max_pipeline_bytes,
        }; max_rendered_output_bytes, semantic, typestate, value_flow, taint, receiver_budget);
        caps.insert(
            "receiver.context_depth".into(),
            query.receiver_budget.context_depth as u64,
        );
        caps.insert(
            "receiver.max_targets".into(),
            query.receiver_budget.max_targets as u64,
        );
        caps.insert(
            "receiver.hierarchy_order_work".into(),
            query.receiver_budget.max_hierarchy_order_work as u64,
        );
        caps.insert(
            "receiver.hierarchy_order_steps".into(),
            query.receiver_budget.max_hierarchy_order_steps as u64,
        );
        caps.insert(
            "receiver.summary_expansions".into(),
            query.receiver_budget.max_summary_expansions as u64,
        );
        caps.insert(
            "receiver.resolution_rounds".into(),
            query.receiver_budget.max_resolution_rounds as u64,
        );
        grant_caps!(caps, "semantic.", query.semantic, CodeQuerySemanticLimits {
            max_materialized_files,
            max_source_bytes,
            max_retained_bytes,
        }; max_rows_per_dimension, rows_per_dimension);
        let rows = query
            .semantic
            .rows_per_dimension
            .expect("PolicyBudget::query_limits canonicalizes row limits");
        // SourceBytes and OwnedTextBytes are unused row-table sentinels;
        // the real semantic byte caps were recorded above.
        for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
            caps.insert(
                format!("semantic.rows.{}", dimension.label()),
                rows.get(dimension) as u64,
            );
        }
        for dimension in SolverBudgetDimension::ALL {
            caps.insert(
                format!("typestate.solver.{}", dimension.label()),
                query.typestate.solver_work.get(dimension) as u64,
            );
            caps.insert(
                format!("value_flow.solver.{}", dimension.label()),
                query.value_flow.solver_work.get(dimension) as u64,
            );
        }
        grant_caps!(caps, "typestate.", query.typestate, CodeQueryTypestateLimits {
            max_reached_rows,
            max_candidates,
            max_witness_steps,
            max_witness_expansions,
            max_total_witness_expansions,
            max_witness_bytes,
        }; solver_work);
        grant_caps!(caps, "value_flow.", query.value_flow, CodeQueryValueFlowLimits {
            max_retained_relations,
            max_retained_bytes,
            max_endpoints,
            max_witnesses,
            max_witness_steps,
            max_witness_expansions,
            max_witness_bytes,
            max_total_witness_steps,
            max_total_witness_expansions,
            max_total_witness_bytes,
        }; solver_work);
        grant_caps!(
            caps,
            "taint.",
            query.taint,
            CodeQueryTaintLimits {
                max_findings,
                max_projected_bytes,
                max_origins_per_finding,
                max_witnesses_per_finding,
                max_steps_per_witness,
                max_witness_bytes,
            }
        );
        caps.extend(
            registry
                .replay_caps()
                .map(|(name, value)| (name.to_string(), value)),
        );
        caps
    }
}

pub use brokk_bifrost_policy_api::{PolicyBatchBudgetRefusals, PolicyBudgetTelemetry};
