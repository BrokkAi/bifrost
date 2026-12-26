//! Diagnostic-neutral direct and indirect value-flow analysis.

use crate::analyzer::Language;

mod backward_client;
mod client;
mod discovery;
mod liveness;
mod model;
pub mod plan;
mod planned;
mod pointer;
mod provider;
mod result;
mod retention;
pub use retention::{
    ValueFlowRetentionBudget, ValueFlowRetentionScope, ValueFlowRetentionScopeError,
};
mod source_derivation;

/// Languages whose production semantic adapters have source-backed parity
/// across the direct solver, JSON CodeQuery, and RQL public routes.
pub const DIRECT_VALUE_FLOW_READY_LANGUAGES: [Language; 12] = [
    Language::Java,
    Language::Go,
    Language::Cpp,
    Language::JavaScript,
    Language::TypeScript,
    Language::Python,
    Language::Rust,
    Language::Php,
    Language::Scala,
    Language::CSharp,
    Language::Ruby,
    Language::Kotlin,
];

pub use backward_client::{
    BackwardValueFlowFact, BackwardValueFlowMeeting, BackwardValueFlowPhase,
    BackwardValueFlowResult, BackwardValueFlowSinkOutcome, BackwardValueFlowSolveError,
    solve_value_flow_backward_with_snapshot,
};
pub use client::{
    ValueFlowFact, ValueFlowProblem, ValueFlowSnapshotResult, ValueFlowSolveError,
    ValueFlowUncertainty, solve_value_flow_on_snapshot, solve_value_flow_summaries_on_snapshot,
    solve_value_flow_with_summaries, solve_value_flow_with_witnesses,
};
pub(crate) use client::{
    invalidates_source as rule_invalidates_source, kills_target as rule_kills_target,
};
pub(crate) use client::{
    solve_live_value_flow, solve_value_flow_entry_with_reusable_summaries,
    solve_value_flow_with_reusable_summaries,
};
pub use discovery::{
    BindingCoverage, CallSiteCoverage, ClosureCutDecider, ClosureLimits, ContextualClosureLimits,
    ContextualDiscoveredClosure, ContextualDispatchCoverage, DiscoveredClosure, DispatchStatus,
    DurableCallSiteKey, DurableProcedureKey, HydratedProcedureSurface, SkipReason,
    discover_closure, discover_closure_with, discover_closure_with_cuts,
    discover_contextual_closure,
};
pub(crate) use liveness::{
    FilteredOutput, PlanLiveness, ValueLiveness, plan_reads_at, record_read,
};
pub(crate) use model::semantic_locator_heap_bytes;
pub use model::{
    ValueFlowCarrier, ValueFlowCarrierId, ValueFlowCarrierKey, ValueFlowEventKey,
    ValueFlowEventKind, ValueFlowModelError, ValueFlowObservationPhase, ValueFlowPortKey,
    ValueFlowScopedRootKind, ValueFlowSelectorKey, ValueFlowSinkId, ValueFlowSinkSpec,
    ValueFlowSourceId, ValueFlowSourceListId, ValueFlowSourceLists, ValueFlowSourceSpec,
    ValueFlowSources,
};
pub use plan::{
    AuthoredArmClosure, CallerContentLocation, CallerContentLocations, SummaryCallActual,
    SummaryCallBinding, ValueFlowCompositionExclusion, ValueFlowCuratedCallModel,
    ValueFlowEdgeKillSpec, ValueFlowIncompleteCause, ValueFlowInput, ValueFlowLocalRuleSpec,
    ValueFlowPlan, ValueFlowPlanError, ValueFlowPlanLimits, ValueFlowReturnedCallable,
    ValueFlowSummaryLocationBinding, actual_argument_index_for_formal, authored_call_closures,
    caller_content_locations, caller_storage_locations, closes_as_resolved_constructor,
    projected_summary_carrier,
};
pub(crate) use plan::{ValueFlowCarrierSummaryIdentity, ValueFlowSourceBehaviorIdentity};
pub use planned::{
    ValueFlowCanonicalMeeting, ValueFlowDirectionPlan, ValueFlowDirectionPlanError,
    ValueFlowPlannedEvidence, ValueFlowPlannedResult, ValueFlowPlannedSolveError,
    ValueFlowSnapshotObservationBindings, plan_value_flow_direction,
    plan_value_flow_direction_with_requirements, solve_value_flow_planned,
    solve_value_flow_planned_backward, solve_value_flow_planned_forward,
};
pub use pointer::{
    PointerBounds, PointerInvalidationWitness, PointerProvenanceAccess,
    PointerProvenanceAdditionalFacts, PointerProvenanceOrigin, PointerProvenancePlan,
    PointerProvenanceResult, PointerScopeEndWitness, solve_pointer_provenance_on_snapshot,
    solve_pointer_provenance_with_barrier,
};
pub(crate) use provider::{DispatchReadCollector, ProcedureDispatchRead};
pub use provider::{
    ValueFlowCache, ValueFlowCacheStatsSnapshot, ValueFlowProvider, WorkspaceValueFlowProvider,
};
pub use result::{
    ValueFlowDiscoveryStatus, ValueFlowMayStatus, ValueFlowMeeting, ValueFlowSinkOutcome,
    ValueFlowSummaryResult,
};
pub use source_derivation::{
    NormalResultTransferPartition, SourceDependencyIdentity, SourceDerivationError,
    SourceDerivationFile, SourceDerivationFrontier, SourceDerivationInput, SourceDerivationLimits,
    SourceDerivationResult, SourceDerivationWork, SourceEntrypointRange, SourceEntrypointStatus,
    SourceReadCoverage, TransferEvidence, TransferPartitionSource, TransferPartitionStatus,
    derive_source_normal_result,
};

pub(crate) use plan::LocalRuleView;

mod selected_entry;
pub use discovery::{
    SelectedSourceEntryIdentity, SelectedSourceEntryView, SelectedSourceEntryViews,
    SourceRootPartition, partition_source_roots,
};

#[doc(hidden)]
pub use selected_entry::{SelectedSourceEntryAdmission, SelectedSourceEntryRetentionError};
