//! Workspace-level execution of a structural query (`query_code`): scope by
//! path globs and languages, derive the planner's positive anchors and query
//! requirements, run the matcher over deterministic candidates until `limit+1`
//! global matches prove truncation (facts come from the per-analyzer cache,
//! extraction happens on miss from in-memory source), then render the first
//! `limit` matches with captures, enclosing symbols, and capability
//! diagnostics.

// Pipeline keys hash immutable semantic identity; lazy dominance is derived
// state and is excluded from equality and hashing.
#![allow(clippy::mutable_key_type)]

mod kind_excluded_name;

use super::derived_cache::{
    DerivedLayerAcquisition, DerivedLayerBuildMetrics, DerivedLayerHandle, DerivedLayerLifecycle,
    DerivedLayerRequest, DirectImportTopology, DirectImportTopologyLimits,
    RequestLocalDirectImportGraph, build_direct_import_topology,
};
use super::execution::plan::{
    LogicalQueryOperator, LogicalQueryPlan, PhysicalQueryNodeId, PhysicalQueryOperator,
    PhysicalQueryPlan, PythonReceiverDemand,
};
use super::execution::profile::CodeQueryProfileBackend;
use super::execution::profile::{
    CodeQueryProfile, QueryAccessPathProfile, QueryAccessPathTermProfile, QueryCacheProfile,
    QueryExecutionProfile, QueryOperatorDisposition, QueryOperatorProfile,
    QueryOperatorTermination, QueryOperatorWorkProfile, QueryRetainedValueCensus,
    QueryRetainedValueKind,
};
use super::execution::scheduler::BoundedReadyScheduler;
use super::facts::{FileFacts, Span};
use super::index::{
    QueryStructuralIndexSession, STRUCTURAL_INDEX_REPRESENTATION_VERSION, SnapshotStructuralIndex,
    StructuralCandidateSet, StructuralIndexAcquisition, StructuralIndexBuildMetrics,
    StructuralIndexLifecycle,
};
use super::index_query::SourceAnchorGroup;
use super::kinds::{NormalizedKind, Role};
use super::matcher::FactMatch;
use super::planner::QueryPlan;
use super::provider::{
    StructuralFactProvider, StructuralFactsCacheOutcome, StructuralFactsLimitedOutcome,
    StructuralSourceLimitedOutcome,
};
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::reference_candidates::{
    ReferenceCandidateRanges, reference_candidate_ranges, reference_candidate_ranges_cancellable,
};
use crate::analyzer::semantic::WorkspaceRelativePath;
#[cfg(test)]
use crate::analyzer::usages::CallArgument;
#[cfg(test)]
use crate::analyzer::usages::UsageHit;
use crate::analyzer::usages::call_relations::CallerInventoryCoverage;
use crate::analyzer::usages::get_definition::{
    CallSyntaxKind, DefinitionLookupOutcome, DefinitionLookupRequest, DefinitionLookupStatus,
    parse_tree_for_language, resolve_definition_batch_with_source,
    resolve_definition_batch_with_source_and_cancellation,
};
use crate::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome, ReceiverIdentityProof, ReceiverValue,
};
use crate::analyzer::usages::receiver_query::{
    ReceiverMemberTarget, ReceiverQueryAnalysis, ReceiverQueryError, ReceiverQueryInput,
    ReceiverQueryOperation, ReceiverQueryReport, ReceiverQueryService,
};
use crate::analyzer::usages::{
    CallBindingCache, CallBindingStatus, CallRelationBudgetRefusal, CallRelationDiagnostic,
    CallRelationDiagnosticCode, CallRelationLimits, CallRelationResult, CallRelationScanLimit,
    CallRelationService, CallSite, ExplicitCandidateProvider, FuzzyResult, ReferenceHit,
    ReferenceKind, UsageFinder, UsageHitKind, UsageProof, UsageProofAuthority,
    bind_call_site_arguments,
};
use crate::analyzer::{
    CodeUnit, IAnalyzer, Language, PersistedImportAdjacency, PersistedImportDirection, ProjectFile,
    Range, SubsetCoverage, WorkspaceAnalyzer,
};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};
use crate::path_utils::{compare_rel_path_strings, rel_path_string};
use crate::query::JsxElementIdentity;
use crate::query::partition::except_key_names_its_file;
use crate::structural::analysis_context::{
    ProtocolRef, ProtocolRegistrationSet, QueryAnalysisContext, QueryAnalysisContextError,
    QueryAnalysisValidationLimits, TaintResultRef, TaintResultRegistrationSet, ValueFlowPlanRef,
    ValueFlowPlanRegistrationSet,
};
use crate::structural::capabilities::QueryFeature;
use crate::text_utils::{compute_line_starts, line_column_for_offset};
use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::session_subset;
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
#[cfg(test)]
use brokk_bifrost_analysis::native_resolution_test_support::SelectedReferenceInverseIndex;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::native_resolution_test_support::{
    FactReferenceEdgeCatalog, FactResolutionSource, SelectedFactResolutionSnapshot,
    SelectedReferenceInverseIndexBuildOutcome, build_selected_reference_inverse_index,
};
use brokk_bifrost_analysis::site_context::UnrenderedReason;
use brokk_bifrost_core::analyzer::query_token::QueryToken;

use brokk_bifrost_core::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use brokk_bifrost_core::analyzer::structural::materialization::SourceExportLocalDefinition;
use brokk_bifrost_core::analyzer::usages::model::ReferenceFacets;
use brokk_bifrost_core::util::elapsed_ns;
use brokk_bifrost_rql::schema::{reference_kind_label, usage_proof_label};
use brokk_bifrost_rql::{
    CallArgumentSelector, CallIdentity, CallInputSelector, CallSiteTraversalFilter,
    CallTraversalFilter, CodeQuery, CodeQueryExecutionMode, CodeQueryPlan, CodeQueryPlanSource,
    CodeQueryResultDetail, CodeQuerySeed, CrossDomainRelation, FieldWriteValueTraversal,
    HierarchyTraversal, PathFilter, Pattern, QueryError, QueryRowProjectionColumn, QueryStep,
    ReferenceTraversalFilter, ResolvedCallFilter, ResolvedCallIdentityKind, ResolvedCallProof,
    SetOperator,
};
use brokk_bifrost_rql_api::engine::handle::BackendBox;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

// Test hook: observe what one workspace request installed before it runs the
// query. The closure runs inside the entry point, while its scope is current.
#[cfg(test)]
thread_local! {
    pub(crate) static WORKSPACE_REQUEST_CANCELLATION_PROBE:
        std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

// Tests hold the remaining shared budget only while a specific optional proof
// allocation is attempted, so that the actual admission path sees pressure.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerProofPressureSite {
    Capture,
    SelectorCopy,
}

#[cfg(test)]
struct OwnerProofPressure {
    site: OwnerProofPressureSite,
    budget: Arc<ExecutionMemoryBudget>,
    hits: std::rc::Rc<std::cell::Cell<usize>>,
}

#[cfg(test)]
thread_local! {
    static OWNER_PROOF_PRESSURE: std::cell::RefCell<Option<OwnerProofPressure>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn owner_proof_pressure(site: OwnerProofPressureSite) -> Option<MemoryReservation> {
    OWNER_PROOF_PRESSURE.with(|slot| {
        let slot = slot.borrow();
        let pressure = slot.as_ref()?;
        if pressure.site != site {
            return None;
        }
        pressure.hits.set(pressure.hits.get() + 1);
        let available = pressure.budget.local_capacity_bytes() - pressure.budget.local_live_bytes();
        Some(
            pressure
                .budget
                .try_reserve(available)
                .expect("test pressure fits"),
        )
    })
}

#[cfg(test)]
struct OwnerOutputPressure {
    budget: Arc<ExecutionMemoryBudget>,
    recoverable: bool,
    metadata: bool,
    observed: std::rc::Rc<std::cell::Cell<Option<(usize, usize)>>>,
}

#[cfg(test)]
thread_local! {
    static OWNER_OUTPUT_PRESSURE: std::cell::RefCell<Option<OwnerOutputPressure>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn owner_output_pressure(bytes: usize, metadata: bool) -> Option<MemoryReservation> {
    OWNER_OUTPUT_PRESSURE.with(|slot| {
        let slot = slot.borrow();
        let pressure = slot.as_ref()?;
        let owners = GapCapture::identical_body_owner_reserved_bytes();
        if pressure.metadata != metadata
            || owners == 0
            || bytes == 0
            || pressure.observed.get().is_some()
        {
            return None;
        }
        let available = pressure.budget.available_optional_bytes();
        let remaining = if pressure.recoverable { bytes - 1 } else { 0 };
        assert!(
            remaining < available,
            "test needs unpressured output headroom"
        );
        pressure.observed.set(Some((bytes, owners)));
        Some(pressure.budget.try_reserve(available - remaining).unwrap())
    })
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum OwnerPipelinePressureSite {
    Preflight,
    Row,
}

#[cfg(test)]
struct OwnerPipelinePressure {
    budget: Arc<ExecutionMemoryBudget>,
    site: OwnerPipelinePressureSite,
    recoverable: bool,
    observed: std::rc::Rc<std::cell::Cell<Option<(usize, usize)>>>,
    competing_reservation: Option<MemoryReservation>,
}

#[cfg(test)]
fn owner_pipeline_competing_reservation() {
    OWNER_PIPELINE_PRESSURE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(pressure) = slot.as_mut() else {
            return;
        };
        if pressure.recoverable || pressure.observed.get().is_none() {
            return;
        }
        let available = pressure.budget.available_optional_bytes();
        pressure.competing_reservation = Some(pressure.budget.try_reserve(available).unwrap());
    });
}

#[cfg(test)]
thread_local! {
    static OWNER_PIPELINE_PRESSURE: std::cell::RefCell<Option<OwnerPipelinePressure>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn owner_pipeline_pressure(
    bytes: usize,
    site: OwnerPipelinePressureSite,
    seed_cache: &mut SeedMemo,
) -> Option<MemoryReservation> {
    OWNER_PIPELINE_PRESSURE.with(|slot| {
        let slot = slot.borrow();
        let pressure = slot.as_ref()?;
        let owners = GapCapture::identical_body_owner_reserved_bytes();
        if pressure.site != site || owners == 0 || bytes == 0 || pressure.observed.get().is_some() {
            return None;
        }
        // Apply pressure after the ordinary seed-memo eviction the admission
        // helper would try first, so the retry must reclaim the owner ledger.
        *seed_cache = SeedMemo::default();
        let available = pressure.budget.available_optional_bytes();
        let remaining = if pressure.recoverable { bytes - 1 } else { 0 };
        assert!(
            remaining < available,
            "test needs unpressured pipeline headroom"
        );
        pressure.observed.set(Some((bytes, owners)));
        Some(pressure.budget.try_reserve(available - remaining).unwrap())
    })
}

mod applicability;
mod assignment_relations;
mod body_relations;
mod bounded_reachability;
mod branch_relations;
mod call_binding;
mod owned_calls;
pub use owned_calls::{CallAnchorInventory, OwnedCallAnchors, conditional_selector_is_site_local};
mod bounded_file_lru;
mod call_shape;
mod callable_signature;
mod configuration;
mod configuration_absence;
mod configuration_join;
mod cpp_class_facts;
mod cpp_expressions;
mod cpp_format;
mod dependency_evidence;
mod directives;
mod documentation_tags;
mod python_special_method_signature;
mod statement_facts;
mod traversal_memo;
pub use control_relations::ControlReachesDemand;
use dependency_evidence::{DependencyEvidenceValue, execute_dependency_evidence_seed};
mod control_relations;
mod cpp_range_relations;
mod cpp_language_rules {
    include!(concat!("cpp", "_rules.rs"));
}
mod consumed_coverage;
mod cross_domain;
mod join;
mod keyed_matcher;
mod pipeline_row_walk;
use pipeline_row_walk::{PipelineRowWalk, PipelineWalkEvent};
mod csharp_language_rules {
    include!(concat!("csharp", "_rules.rs"));
}
mod java_language_rules {
    include!(concat!("java", "_rules.rs"));
}
mod js_language_rules {
    include!(concat!("js", "_rules.rs"));
}
pub(crate) mod call_reachability;
mod callable_metrics;
mod decorator_binding;
mod dependency_configuration;
mod dispatch;
mod edges;
mod effects;
mod environment;
mod execution;
mod expansions;
mod reached_sinks;
#[allow(unused_imports)] // Compatibility paths for the relocated partition contracts.
pub(crate) use execution::{seed_is_value_local, step_is_value_local};
pub use expansions::{
    CallPathCoverage, CallPathEdge, CallPathEvidence, CallPathGap, CallPathLocation,
    CallPathSource, StaticCallPath, StaticCallProof,
};
#[allow(unused_imports)] // Compatibility path for the relocated partition contract.
pub(crate) use units::plan_steps_preserve_file;
mod failure_handler_state;
mod field_access;
mod field_metadata;
mod field_write;
mod first_seen_index;
mod flow_state;
mod guarded_paths;
mod guards;
mod imports;
mod initializer_relations;
mod jsx;
mod language_rules;
mod literal_occurrences;
mod local_value;
mod locks;
mod loop_relations;
mod materialization;
mod member_family;
mod occurrences;
mod pending_cleanup_flow;
mod php_local_value;
mod python_attribute_shadow;
mod python_call_relations;
mod python_class_hierarchy;
mod python_commented_out_code;
mod python_format_issues;
mod python_method_receiver;
mod python_mutable_default;
mod python_rule_facts;
mod python_url_construction;
mod python_variables;
mod rust_language_rules;
mod rust_marker_impls;
mod rust_pointer_safety;
mod self_recursion;
mod statement_reachability;
mod where_pattern_matched_no_files;
use edges::{EdgeKey, EdgeTraversalCache, EdgeValue};
#[cfg(any(test, feature = "test-support"))]
pub use edges::{SelectedEdgesOfTelemetry, SelectedEdgesOfTelemetrySnapshot};
mod paths;
mod pipeline;
mod presentation;
mod procedure_return_profile;
mod provenance;
mod python_comparisons;
mod python_import_cycles;
mod python_imports;
mod python_unsafe_import_cycles;
mod receiver;
mod relation_capabilities;
mod relations;
mod render;
mod scalar_projection;
pub use brokk_bifrost_rql_api::structural::search::detailed_result::DetailedSelectorResult;
pub use results::{
    SelectorCallBindingFacts, SelectorQueryResult, SelectorResultItem, SelectorResultValue,
};
mod resolved_value;
mod scalar_conditions;
use super::occurrence_rows::OccurrenceDerivationOptions;
use crate::analyzer::{AnalyzerQueryScope, QueryScope};
use applicability::{CallableApplicabilityValue, OverloadSelectionValue};
use branch_relations::{BranchRelationTraversalCache, BranchRelationValue};
use call_binding::CallBindingValue;
use callable_metrics::CallableMetricsValue;
use callable_signature::{CallableSignatureValue, SignatureParameterValue};
use configuration::{
    ConfigurationFactKey, ConfigurationFactValue, ConfigurationFactsTraversalCache,
    execute_configuration_facts_seed,
};
use control_relations::{ControlRelationKey, ControlRelationTraversalCache, ControlRelationValue};
use cpp_expressions::CppExpressionValue;
use cross_domain::{
    CrossDomainKey, CrossDomainValue, execute_correlate_configuration_key, execute_require_both,
};
use decorator_binding::DecoratedParameterValue;
use dependency_configuration::execute_dependency_configuration;
use directives::DirectiveValue;
use dispatch::{DispatchSiteValue, DispatchTargetValue};
use effects::{
    AssignmentRelationValue, CallEffectValue, CallResultContractValue, CallResultObligationValue,
    DetachedTaskTransferValue, EffectTraversalCache, NilnessOperationValue, ProcedureEffectValue,
    ResultContractFailureUseValue, ResultContractUseValue, SwitchCoverageValue,
};
use environment::{
    BindingKey, BindingValue, CandidateHopKey, CandidateHopValue, CandidateKey, CandidateValue,
    EnvironmentTraversalCache, ScopeKey, ScopeValue,
};
use failure_handler_state::{FailureHandlerStateCache, FailureHandlerStateValue};
use flow_state::{
    BindingInitializerCallValue, FlowRelationKey, FlowRelationValue, FlowStateTraversalCache,
    StateEventKey, StateEventValue,
};
use guarded_paths::GuardedPathValue;
use guards::{GuardKey, GuardValue};
use literal_occurrences::LiteralOccurrenceValue;
use located_row::{ContractCaseValue, LocatedRow, ValueTransferValue};
use locks::LockHeldValue;
use loop_relations::LoopRelationValue;
use member_family::{MemberFamilyEdgeValue, MemberFamilyValue};
use occurrences::{OccurrenceKey, OccurrenceTraversalCache, OccurrenceValue};
use paths::{
    PATH_QUERY_AXES, PathKey, PathTraversalCache, PathValue, RESOLVED_PATH_QUERY_AXES, SegmentKey,
    SegmentValue, public_path, public_segment,
};
use pending_cleanup_flow::PendingCleanupFlowValue;
use python_class_hierarchy::PythonHierarchyFactValue;
use python_rule_facts::PythonRuleFactValue;
use rewrite_paths::{RewritePathKey, RewritePathTraversalCache, RewritePathValue};
use rust_marker_impls::RustMarkerImplValue;
use rust_pointer_safety::RustPointerFindingValue;
use statement_reachability::StatementReachabilityValue;
use topology_rows::{
    FileTargetOwnershipValue, TopologyEdgeKey, TopologyEdgeValue, TopologyEntityKey,
    TopologyEntityValue, TopologyTraversalCache,
};
#[cfg(test)]
mod admission_acceptance;
mod build_configuration_rows;
mod results;
mod rewrite_paths;
mod row_relations;
#[cfg(test)]
mod seed_memo_lifetime_tests;
mod seeds;
mod static_capability_admission;
pub(crate) use static_capability_admission::static_capability_diagnostics_absent;
mod located_row;
mod semantic;
mod taint;
#[cfg(test)]
mod tests;
mod topology_rows;
mod type_flow;
mod typestate;
mod units;
mod value_flow;
#[cfg(any(test, feature = "test-support"))]
pub use value_flow::selected_value_flow_engine_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use value_flow::with_fresh_icfg_value_flow_results_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use value_flow::with_icfg_value_flow_engine_for_test;
mod witness_projection;
mod xml_relations;

#[cfg(test)]
pub(crate) mod test_support {
    use super::{CodeQueryDiagnostic, CodeQueryDiagnosticImpact};

    pub(crate) fn assert_incomplete_diagnostics(
        diagnostics: &[CodeQueryDiagnostic],
        expected_count: usize,
    ) {
        assert_eq!(diagnostics.len(), expected_count, "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete),
            "{diagnostics:?}"
        );
    }
}

/// Whether a native row owns a semantic artifact that must remain registered.
/// Every native value must state its ownership, including nested code values.
///
/// Legacy provenance traces can also clone handle-owning values even when the
/// row's own value is handle-free. The row pins while either its value or any
/// trace step retains a semantic artifact. Semantic traces already use public
/// snapshots, so they never pin. See `pipeline_trace_value`.
struct SemanticArtifactProbe<'a> {
    walk: Option<PipelineRowWalk<'a, 'static>>,
}

impl<'a> SemanticArtifactProbe<'a> {
    fn new() -> Self {
        Self { walk: None }
    }

    fn value(&mut self, value: &'a PipelineValue) -> bool {
        let mut value = value;
        loop {
            match value {
                PipelineValue::Pair(pair) => return self.pair(pair),
                PipelineValue::CrossDomain(wrapper) => match wrapper.as_ref() {
                    CrossDomainValue::Correlated { pair, .. } => return self.pair(pair),
                    wrapper => match wrapper.code() {
                        Some(code) => value = code,
                        None => return false,
                    },
                },
                _ => return pipeline_value_leaf_retains_semantic_artifact(value),
            }
        }
    }

    fn trace_value(&mut self, value: &'a PipelineTraceValue) -> bool {
        match value {
            PipelineTraceValue::CrossDomain(wrapper) => match wrapper.as_ref() {
                CrossDomainValue::Correlated { pair, .. } => self.pair(pair),
                wrapper => wrapper.code().is_some_and(|code| self.value(code)),
            },
            _ => pipeline_trace_value_retains_semantic_artifact(value),
        }
    }

    fn pair(&mut self, pair: &'a BudgetedArc<PipelinePair>) -> bool {
        let walk = self.walk.get_or_insert_with(PipelineRowWalk::new);
        walk.push_pair(pair);
        walk.any(pipeline_walk_retains_semantic_artifact)
    }

    fn row(&mut self, row: &'a PipelineRow) -> bool {
        self.value(&row.value)
            || row.traces.iter().any(|trace| {
                let mut next = trace.steps.as_deref();
                while let Some(node) = next {
                    if self.trace_value(&node.step.value) {
                        return true;
                    }
                    next = node.parent.as_deref();
                }
                false
            })
    }
}

fn pipeline_rows_retain_semantic_artifact<'a>(rows: impl Iterator<Item = &'a PipelineRow>) -> bool {
    let mut probe = SemanticArtifactProbe::new();
    rows.into_iter().any(|row| probe.row(row))
}

#[cfg(test)]
fn pipeline_row_retains_semantic_artifact(row: &PipelineRow) -> bool {
    pipeline_rows_retain_semantic_artifact(std::iter::once(row))
}

#[cfg(test)]
fn pipeline_value_retains_semantic_artifact(value: &PipelineValue) -> bool {
    SemanticArtifactProbe::new().value(value)
}

fn pipeline_walk_retains_semantic_artifact(event: PipelineWalkEvent<'_>) -> bool {
    match event {
        PipelineWalkEvent::Value(value) => pipeline_value_leaf_retains_semantic_artifact(value),
        PipelineWalkEvent::TraceValue(value) => {
            pipeline_trace_value_retains_semantic_artifact(value)
        }
        PipelineWalkEvent::Pair(_) => false,
    }
}

fn pipeline_value_leaf_retains_semantic_artifact(value: &PipelineValue) -> bool {
    match value {
        PipelineValue::Semantic(value) => match value {
            SemanticPipelineValue::Procedure(_)
            | SemanticPipelineValue::ProgramPoint(_)
            | SemanticPipelineValue::ControlEdge(_)
            | SemanticPipelineValue::CallResult(_) => true,
            SemanticPipelineValue::FlowEndpoint(value) => value.retains_semantic_artifact(),
            SemanticPipelineValue::TypestateFinding(value) => value.retains_semantic_artifact(),
            SemanticPipelineValue::ProcedureReference(_)
            | SemanticPipelineValue::ProgramPointReference(_)
            | SemanticPipelineValue::ControlEdgeReference(_)
            | SemanticPipelineValue::TypestateWitness(_)
            | SemanticPipelineValue::FlowWitness(_)
            | SemanticPipelineValue::AbsentMemberWitness(_)
            | SemanticPipelineValue::TaintFinding(_)
            | SemanticPipelineValue::RustMarkerImpl(_)
            | SemanticPipelineValue::RustPointerFinding(_) => false,
        },
        PipelineValue::StateEvent(_) | PipelineValue::FlowRelation(_) | PipelineValue::Guard(_) => {
            true
        }
        PipelineValue::RuntimeKeyedReadValue(value) => value.endpoint.is_some(),
        PipelineValue::ReceiverAnalysis(value)
        | PipelineValue::MemberTargetAnalysis(value)
        | PipelineValue::ReceiverOutcome(value) => value.retains_semantic_artifact(),
        PipelineValue::ReceiverEvidence(value) => value.receiver.retains_semantic_artifact(),
        PipelineValue::FieldWriteValue(value) => value.analysis.retains_semantic_artifact(),
        PipelineValue::CrossDomain(_) | PipelineValue::Pair(_) => false,
        PipelineValue::LockHeld(_)
        | PipelineValue::StructuralMatch(_)
        | PipelineValue::Declaration(_)
        | PipelineValue::File(_)
        | PipelineValue::ReferenceSite(_)
        | PipelineValue::CallSite(_)
        | PipelineValue::ExpressionSite(_)
        | PipelineValue::JsxAttributeValue(_)
        | PipelineValue::PointsToCandidate(_)
        | PipelineValue::CallShape(_)
        | PipelineValue::CallArgumentGroup(_)
        | PipelineValue::CallArgument(_)
        | PipelineValue::CallBinding(_)
        | PipelineValue::CallEffect(_)
        | PipelineValue::CallResultContract(_)
        | PipelineValue::CallResultObligation(_)
        | PipelineValue::ResultSubjectUse(_)
        | PipelineValue::ResultContractUse(_)
        | PipelineValue::ResultContractFailureUse(_)
        | PipelineValue::NilnessOperation(_)
        | PipelineValue::SwitchCoverage(_)
        | PipelineValue::AssignmentRelation(_)
        | PipelineValue::ClassSetRow(_)
        | PipelineValue::AbsentMemberFinding(_)
        | PipelineValue::DetachedTaskTransfer(_)
        | PipelineValue::ProcedureEffect(_)
        | PipelineValue::CallableSignature(_)
        | PipelineValue::LiteralOccurrence(_)
        | PipelineValue::CallableMetrics(_)
        | PipelineValue::SignatureParameter(_)
        | PipelineValue::DecoratedParameter(_)
        | PipelineValue::CallableApplicability(_)
        | PipelineValue::OverloadSelection(_)
        | PipelineValue::MemberSelection(_)
        | PipelineValue::DispatchOutcome(_)
        | PipelineValue::DispatchTarget(_)
        | PipelineValue::MemberFamily(_)
        | PipelineValue::MemberFamilyEdge(_)
        | PipelineValue::PythonHierarchyFact(_)
        | PipelineValue::Occurrence(_)
        | PipelineValue::LexicalScope(_)
        | PipelineValue::Binding(_)
        | PipelineValue::ResolutionCandidate(_)
        | PipelineValue::CandidateHop(_)
        | PipelineValue::GenerationSite(_)
        | PipelineValue::Export(_)
        | PipelineValue::DeclarationState(_)
        | PipelineValue::ReferenceEdge(_)
        | PipelineValue::BindingInitializerCall(_)
        | PipelineValue::FieldWrite(_)
        | PipelineValue::FieldRead(_)
        | PipelineValue::ControlRelation(_)
        | PipelineValue::BranchRelation(_)
        | PipelineValue::ContractCase(_)
        | PipelineValue::ValueTransfer(_)
        | PipelineValue::GuardedPath(_)
        | PipelineValue::LoopRelation(_)
        | PipelineValue::Directive(_)
        | PipelineValue::CppExpression(_)
        | PipelineValue::FailureHandlerState(_)
        | PipelineValue::StatementReachability(_)
        | PipelineValue::PendingCleanupFlow(_)
        | PipelineValue::PythonRuleFact(_)
        | PipelineValue::SourceSet(_)
        | PipelineValue::BuildTarget(_)
        | PipelineValue::FileTargetOwnership(_)
        | PipelineValue::TopologyEdge(_)
        | PipelineValue::BuildConfiguration(_)
        | PipelineValue::RewritePath(_)
        | PipelineValue::QualifiedPath(_)
        | PipelineValue::PathSegment(_)
        | PipelineValue::ConfigurationFact(_)
        | PipelineValue::DependencyEvidence(_) => false,
    }
}

fn pipeline_trace_value_retains_semantic_artifact(value: &PipelineTraceValue) -> bool {
    match value {
        PipelineTraceValue::Semantic(_)
        | PipelineTraceValue::PreparedSemantic(_)
        | PipelineTraceValue::LockHeld(_) => false,
        PipelineTraceValue::StateEvent(_)
        | PipelineTraceValue::FlowRelation(_)
        | PipelineTraceValue::Guard(_) => true,
        PipelineTraceValue::RuntimeKeyedReadValue(value) => value.endpoint.is_some(),
        PipelineTraceValue::ReceiverAnalysis(value)
        | PipelineTraceValue::MemberTargetAnalysis(value)
        | PipelineTraceValue::ReceiverOutcome(value) => value.retains_semantic_artifact(),
        PipelineTraceValue::ReceiverEvidence(value) => value.receiver.retains_semantic_artifact(),
        PipelineTraceValue::FieldWriteValue(value) => value.analysis.retains_semantic_artifact(),
        PipelineTraceValue::CrossDomain(_) => false,
        PipelineTraceValue::StructuralMatch(_)
        | PipelineTraceValue::Declaration(_)
        | PipelineTraceValue::File(_)
        | PipelineTraceValue::ReferenceSite(_)
        | PipelineTraceValue::CallSite(_)
        | PipelineTraceValue::ExpressionSite(_)
        | PipelineTraceValue::JsxAttributeValue(_)
        | PipelineTraceValue::PointsToCandidate(_)
        | PipelineTraceValue::CallShape(_)
        | PipelineTraceValue::CallArgumentGroup(_)
        | PipelineTraceValue::CallArgument(_)
        | PipelineTraceValue::CallBinding(_)
        | PipelineTraceValue::CallEffect(_)
        | PipelineTraceValue::CallResultContract(_)
        | PipelineTraceValue::CallResultObligation(_)
        | PipelineTraceValue::ResultSubjectUse(_)
        | PipelineTraceValue::ResultContractUse(_)
        | PipelineTraceValue::ResultContractFailureUse(_)
        | PipelineTraceValue::NilnessOperation(_)
        | PipelineTraceValue::SwitchCoverage(_)
        | PipelineTraceValue::AssignmentRelation(_)
        | PipelineTraceValue::ClassSetRow(_)
        | PipelineTraceValue::AbsentMemberFinding(_)
        | PipelineTraceValue::DetachedTaskTransfer(_)
        | PipelineTraceValue::ProcedureEffect(_)
        | PipelineTraceValue::CallableSignature(_)
        | PipelineTraceValue::LiteralOccurrence(_)
        | PipelineTraceValue::CallableMetrics(_)
        | PipelineTraceValue::SignatureParameter(_)
        | PipelineTraceValue::DecoratedParameter(_)
        | PipelineTraceValue::CallableApplicability(_)
        | PipelineTraceValue::OverloadSelection(_)
        | PipelineTraceValue::MemberSelection(_)
        | PipelineTraceValue::DispatchOutcome(_)
        | PipelineTraceValue::DispatchTarget(_)
        | PipelineTraceValue::MemberFamily(_)
        | PipelineTraceValue::MemberFamilyEdge(_)
        | PipelineTraceValue::PythonHierarchyFact(_)
        | PipelineTraceValue::Occurrence(_)
        | PipelineTraceValue::LexicalScope(_)
        | PipelineTraceValue::Binding(_)
        | PipelineTraceValue::ResolutionCandidate(_)
        | PipelineTraceValue::CandidateHop(_)
        | PipelineTraceValue::GenerationSite(_)
        | PipelineTraceValue::Export(_)
        | PipelineTraceValue::DeclarationState(_)
        | PipelineTraceValue::ReferenceEdge(_)
        | PipelineTraceValue::BindingInitializerCall(_)
        | PipelineTraceValue::FieldWrite(_)
        | PipelineTraceValue::FieldRead(_)
        | PipelineTraceValue::ControlRelation(_)
        | PipelineTraceValue::BranchRelation(_)
        | PipelineTraceValue::ContractCase(_)
        | PipelineTraceValue::ValueTransfer(_)
        | PipelineTraceValue::GuardedPath(_)
        | PipelineTraceValue::LoopRelation(_)
        | PipelineTraceValue::Directive(_)
        | PipelineTraceValue::CppExpression(_)
        | PipelineTraceValue::FailureHandlerState(_)
        | PipelineTraceValue::StatementReachability(_)
        | PipelineTraceValue::PendingCleanupFlow(_)
        | PipelineTraceValue::PythonRuleFact(_)
        | PipelineTraceValue::SourceSet(_)
        | PipelineTraceValue::BuildTarget(_)
        | PipelineTraceValue::FileTargetOwnership(_)
        | PipelineTraceValue::TopologyEdge(_)
        | PipelineTraceValue::BuildConfiguration(_)
        | PipelineTraceValue::RewritePath(_)
        | PipelineTraceValue::QualifiedPath(_)
        | PipelineTraceValue::PathSegment(_)
        | PipelineTraceValue::ConfigurationFact(_)
        | PipelineTraceValue::DependencyEvidence(_) => false,
    }
}

impl QueryExecutionState<'_> {
    fn evict_seed_cache(&mut self) {
        self.seed_cache = SeedMemo::default();
    }

    fn set_pinned_row_artifacts(&mut self, count: usize) {
        self.pinned_row_artifacts = count;
        if let Some(semantic) = self.semantic.as_mut() {
            semantic.set_pinned_downstream_row_holders(count);
        }
    }

    /// Count `rows` as a holder while a later operand runs, when they retain
    /// a semantic artifact handle.
    fn pin_rows_if_retaining(&mut self, rows: &[PipelineRow]) {
        if pipeline_rows_retain_semantic_artifact(rows.iter()) {
            self.set_pinned_row_artifacts(self.pinned_row_artifacts.saturating_add(1));
        }
    }

    /// Drop the request's semantic artifacts and every memo keyed by their
    /// handles once no live row or sibling operand borrows one.
    fn release_unreferenced_semantic_artifacts(&mut self) {
        self.set_pinned_row_artifacts(self.pinned_row_artifacts);
        if self.pinned_row_artifacts != 0 {
            return;
        }
        if let Some(semantic) = self.semantic.as_mut() {
            semantic.release_unreferenced_artifacts();
        }
        self.environment_cache.binding_uses_indexes = Default::default();
        self.flow_state_cache.release_file_window();
        self.control_relation_cache.release_file_window();
        self.branch_relation_cache.release_file_window();
        self.failure_handler_state_cache.release_file_window();
        self.call_cache
            .effects
            .read_mut(&memo_attribution(self.analyzer), |effects| {
                effects.release_file_window()
            });
    }

    /// Dual write while the ambient channel still decides: mark the active
    /// captures, join the same dependence into their explicit verdicts, and
    /// join it into the execution's own verdict. A capture that does not
    /// consume the query result, such as a memo fill inside the query or a
    /// caller's closure around it, receives the dependence only through the
    /// captures it is active in.
    #[track_caller]
    fn mark_execution_dependent(&mut self) {
        self.analyzer.mark_execution_dependent();
        self.analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
        self.reuse.join_in(EXECUTION_DEPENDENT);
    }

    /// The verdicts of the query-owned caches whose methods mark execution
    /// dependences, which this execution's verdict joins when it closes. The
    /// effect cache is a capture-scoped memo; only the query boundary reads it.
    fn cache_reuse(&self) -> ReuseVerdict {
        [
            self.call_cache.reuse,
            self.flow_state_cache.reuse,
            self.path_cache.reuse,
            self.configuration_cache.reuse,
            self.topology_cache.reuse,
            self.branch_relation_cache.reuse,
            self.failure_handler_state_cache.reuse,
        ]
        .into_iter()
        .fold(ReuseVerdict::Content, ReuseVerdict::join)
    }

    fn diagnostic(
        analyzer: &dyn IAnalyzer,
        mut diagnostic: CodeQueryDiagnostic,
        cause: Option<DerivationExecutionCause>,
    ) -> CodeQueryDiagnostic {
        if let Some(cause) = cause {
            GapCapture::report_unknown();
            diagnostic.incompleteness = Incompleteness::Operational(cause);
        }
        if diagnostic.incompleteness != Incompleteness::Content {
            diagnostic.origin_paths = DiagnosticOriginPaths::Global;
        }
        if diagnostic.incompleteness == Incompleteness::ConfiguredCap {
            analyzer.join_reuse_verdict(
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::ConfiguredCap,
                ),
            );
        }
        let cause = diagnostic.incompleteness.execution_cause();
        assert!(
            !diagnostic.code.is_execution_state() || cause.is_some(),
            "transient diagnostic must carry its execution cause"
        );
        if cause.is_some() {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause={} execution_cause={cause:?}",
                    file!(),
                    line!(),
                    diagnostic.code.as_str()
                )
            });
            // The returned diagnostic carries this dependence: the query
            // joins the verdict of every execution-state diagnostic it returns.
            // The captures active here, which need not consume the query
            // result, join it explicitly as well as through the ambient mark.
            analyzer.mark_execution_dependent();
            analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
        }
        diagnostic
    }
}

/// Propagate the final normalized diagnostic verdict to the active read
/// capture. Primary operational diagnostics were already marked by
/// `QueryExecutionState::diagnostic`; native witness and merged producer
/// causes can make the normalized verdict stricter without such a mark.
fn propagate_normalized_diagnostic_reuse(
    analyzer: &dyn IAnalyzer,
    diagnostics: &[CodeQueryDiagnostic],
    already_marked: bool,
) -> ReuseVerdict {
    let reuse = diagnostics
        .iter()
        .fold(ReuseVerdict::Content, |reuse, diagnostic| {
            reuse.join(diagnostic.reuse_verdict())
        });
    if !already_marked && reuse == EXECUTION_DEPENDENT {
        analyzer.mark_execution_dependent();
        analyzer.join_reuse_verdict(reuse);
    }
    reuse
}

/// Join refusal evidence before any presentation bound. Persisted products
/// keep full UTF-8 sites; their private native-path spelling is never a report
/// location. Query-only shape keys are unioned and never serialized.
fn merge_refused_sites(diagnostics: Vec<CodeQueryDiagnostic>) -> Vec<CodeQueryDiagnostic> {
    struct Group {
        output_index: usize,
        incompleteness: Incompleteness,
        sites: Vec<CodeQueryRelatedSource>,
        reason: String,
        base: String,
    }
    let mut merged: Vec<CodeQueryDiagnostic> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    let mut witness_budget_denial = None;
    // Cause provenance is a finite inventory. Keep it separate from the
    // hashed presentation identity, as normalize_query_diagnostics does.
    let mut by_identity: HashMap<_, Vec<usize>> = HashMap::default();
    for mut diagnostic in diagnostics {
        let reason = diagnostic
            .message
            .split_once("\ncall-binding refusal:")
            .map(|(base, reason)| (base.to_owned(), format!("call-binding refusal:{reason}")));
        let refusal = matches!(
            diagnostic.code,
            CodeQueryDiagnosticCode::SemanticAnalysisPartial
                | CodeQueryDiagnosticCode::CallBindingDispatchPartial
        ) && (reason.is_some()
            || diagnostic
                .related
                .iter()
                .any(|site| site.label.starts_with("call-binding refusal:")));
        if !refusal {
            merged.push(diagnostic);
            continue;
        }
        let (base, reason) = reason.unwrap_or_else(|| {
            (
                diagnostic.message.as_str().to_owned(),
                diagnostic.related[0].label.clone(),
            )
        });
        let mut sites = std::mem::take(&mut diagnostic.related);
        if let Some(source) = diagnostic.source.take() {
            sites.push(CodeQueryRelatedSource {
                source,
                label: reason.clone(),
            });
        }
        let candidates = by_identity
            .entry((
                diagnostic.code,
                diagnostic.impact,
                diagnostic.language,
                diagnostic.branch.clone(),
                base.clone(),
            ))
            .or_default();
        if let Some(index) = candidates
            .iter()
            .copied()
            .find(|&index| groups[index].incompleteness == diagnostic.incompleteness)
        {
            let group = &mut groups[index];
            group.sites.append(&mut sites);
            if reason < group.reason {
                group.reason = reason;
            }
            let prior = &mut merged[group.output_index];
            // Insert only the incoming keys. BTreeSet::append can rebuild the
            // entire accumulated tree for each small incoming diagnostic.
            if let brokk_bifrost_rql_api::structural::results::UndecidedCallSiteMerge::BudgetDenied(exceeded) = prior
                .undecided_call_sites
                .merge_owned(std::mem::take(&mut diagnostic.undecided_call_sites))
            {
                witness_budget_denial.get_or_insert(exceeded);
            }
            for site_id in diagnostic.refusal_sites {
                prior.refusal_sites.insert(site_id);
            }
            prior.has_non_utf8_refusal |= diagnostic.has_non_utf8_refusal;
            prior.origin_paths.merge(&diagnostic.origin_paths);
        } else {
            candidates.push(groups.len());
            groups.push(Group {
                output_index: merged.len(),
                incompleteness: diagnostic.incompleteness,
                sites,
                reason,
                base,
            });
            merged.push(diagnostic);
        }
    }
    // Each group owns all its evidence now. Sort once and retain one private
    // path/offset identity per site, regardless of incoming branch or unit.
    for mut group in groups {
        group.sites.sort_by(|a, b| {
            (
                &a.source.path,
                a.source.start_byte,
                a.source.end_byte,
                &a.label,
            )
                .cmp(&(
                    &b.source.path,
                    b.source.start_byte,
                    b.source.end_byte,
                    &b.label,
                ))
        });
        group.sites.dedup_by(|a, b| {
            a.source.path == b.source.path && a.source.start_byte == b.source.start_byte
        });
        let diagnostic = &mut merged[group.output_index];
        diagnostic.source = group.sites.first().map(|site| site.source.clone());
        let reason = group
            .sites
            .first()
            .map_or(group.reason, |site| site.label.clone());
        diagnostic.related = group.sites.into_iter().skip(1).collect();
        diagnostic.message = brokk_bifrost_core::bounded_prose!("{}\n{reason}", group.base);
    }
    if let Some(exceeded) = witness_budget_denial {
        push_witness_memory_budget_diagnostic(&mut merged, exceeded, "call_binding_witness_merge");
    }
    merged
}

/// Keep each diagnostic's finite cause inventory in a stable order.
/// A content duplicate cannot erase an operational or configured-cap cause.
fn selector_diagnostic_identity(
    diagnostic: &CodeQueryDiagnostic,
) -> Option<(Option<&ProjectFile>, Option<usize>)> {
    (diagnostic.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected).then(|| {
        (
            diagnostic.undecided_call_sites.native_file(),
            diagnostic.step_index,
        )
    })
}

fn normalize_query_diagnostics(diagnostics: Vec<CodeQueryDiagnostic>) -> Vec<CodeQueryDiagnostic> {
    use std::hash::{BuildHasher, Hash, Hasher};
    // Buckets keep only hashes and indices. Exact borrowed identity comparison
    // resolves collisions without cloning semantic strings or read evidence.
    let mut indices = HashMap::<u64, Vec<usize>>::default();
    let mut groups: Vec<(CodeQueryDiagnostic, Vec<Incompleteness>)> = Vec::new();
    let mut witness_budget_denial = None;
    for mut diagnostic in merge_refused_sites(diagnostics) {
        let mut incoming_causes = Vec::new();
        for cause in diagnostic.incompleteness_inventory() {
            if !incoming_causes.contains(&cause) {
                incoming_causes.push(cause);
            }
        }
        // Rendered call prose depends on the carrier being merged. Use typed
        // call identity instead, retaining all other public identity fields.
        let message = diagnostic.call_relation_facts.is_some().then(|| {
            std::mem::replace(
                &mut diagnostic.message,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(""),
            )
        });
        let mut hasher = indices.hasher().build_hasher();
        diagnostic.hash(&mut hasher);
        selector_diagnostic_identity(&diagnostic).hash(&mut hasher);
        diagnostic
            .call_relation_facts
            .as_deref()
            .map(|evidence| evidence.identity())
            .hash(&mut hasher);
        let bucket = indices.entry(hasher.finish()).or_default();
        // A mixed-file carrier has no single native origin; do not collapse it
        // with a global loss diagnostic or another mixed carrier.
        let mixed_selector = diagnostic.code
            == CodeQueryDiagnosticCode::CallBindingSelectorRejected
            && !diagnostic.undecided_call_sites.sites().is_empty()
            && diagnostic.undecided_call_sites.native_file().is_none();
        let existing = bucket.iter().copied().find(|&index| {
            let representative = &mut groups[index].0;
            let saved = representative.call_relation_facts.is_some().then(|| {
                std::mem::replace(
                    &mut representative.message,
                    brokk_bifrost_core::bounded_output::BoundedProse::fixed(""),
                )
            });
            let matches = !mixed_selector
                && diagnostic == *representative
                && selector_diagnostic_identity(&diagnostic)
                    == selector_diagnostic_identity(representative)
                && diagnostic
                    .call_relation_facts
                    .as_deref()
                    .map(|evidence| evidence.identity())
                    == representative
                        .call_relation_facts
                        .as_deref()
                        .map(|evidence| evidence.identity());
            if let Some(saved) = saved {
                representative.message = saved;
            }
            matches
        });
        if let Some(message) = message {
            diagnostic.message = message;
        }
        if let Some(index) = existing {
            let (representative, causes) = &mut groups[index];
            representative.origin_paths.merge(&diagnostic.origin_paths);
            if let brokk_bifrost_rql_api::structural::results::UndecidedCallSiteMerge::BudgetDenied(exceeded) = representative
                .undecided_call_sites
                .merge_owned(std::mem::take(&mut diagnostic.undecided_call_sites))
            {
                witness_budget_denial.get_or_insert(exceeded);
            }
            for cause in incoming_causes {
                if !causes.contains(&cause) {
                    causes.push(cause);
                }
            }
            if let Some(incoming) = diagnostic.call_relation_facts {
                match &mut representative.call_relation_facts {
                    Some(existing) => existing.incomplete_reads.extend(incoming.incomplete_reads),
                    slot @ None => *slot = Some(incoming),
                }
            }
        } else {
            bucket.push(groups.len());
            groups.push((diagnostic, incoming_causes));
        }
    }
    // Release grouping buckets before expanding distinct causes.
    drop(indices);
    let mut normalized: Vec<_> = groups
        .into_iter()
        .flat_map(|(mut diagnostic, mut causes)| {
            if let Some(evidence) = &mut diagnostic.call_relation_facts {
                evidence.normalize_reads();
                diagnostic.message = evidence.message();
            }
            if !diagnostic.undecided_call_sites.lost_sites
                && causes.iter().any(|cause| *cause != Incompleteness::Content)
            {
                causes.retain(|cause| *cause != Incompleteness::Content);
            }
            causes.sort_by_key(|cause| match cause {
                Incompleteness::Content => (0, None),
                Incompleteness::ConfiguredCap => (1, None),
                Incompleteness::Operational(cause) => (2, Some(*cause)),
            });
            let Some(last) = causes.pop() else {
                return Vec::new();
            };
            let mut answers = Vec::with_capacity(causes.len() + 1);
            for cause in causes {
                let mut answer = diagnostic.clone();
                answer.incompleteness = cause;
                answers.push(answer);
            }
            diagnostic.incompleteness = last;
            answers.push(diagnostic);
            answers
        })
        .collect();
    if let Some(exceeded) = witness_budget_denial {
        push_witness_memory_budget_diagnostic(
            &mut normalized,
            exceeded,
            "call_binding_witness_merge",
        );
    }
    normalized
}

/// A registration producer owns the typed error; presentation codes do not
/// recover cancellation/budget causes from a generic provider fallback.
fn context_error_incompleteness(error: &QueryAnalysisContextError) -> Incompleteness {
    let mut error = error;
    while let QueryAnalysisContextError::ValueFlowRegistrationInvalid { detail }
    | QueryAnalysisContextError::TaintRegistrationInvalid { detail } = error
    {
        error = detail;
    }
    let cause = match error {
        QueryAnalysisContextError::Cancelled => DerivationExecutionCause::Cancelled,
        QueryAnalysisContextError::ValidationBudgetExceeded { .. } => {
            DerivationExecutionCause::Budget
        }
        _ => DerivationExecutionCause::Provider,
    };
    Incompleteness::Operational(cause)
}

fn push_deduplicated_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    code: CodeQueryDiagnosticCode,
    incompleteness: Incompleteness,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
) {
    merge_query_diagnostic(
        diagnostics,
        incomplete_diagnostic(code, incompleteness, "workspace", message, Vec::new()),
    );
}

fn merge_query_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    diagnostic: CodeQueryDiagnostic,
) {
    if let Some(existing) = diagnostics.iter_mut().find(|existing| {
        existing.code == diagnostic.code
            && existing
                .message
                .split_once("\ncall-binding refusal:")
                .map_or(existing.message.as_str(), |(base, _)| base)
                == diagnostic.message.as_str()
            && existing.incompleteness == diagnostic.incompleteness
    }) {
        existing.origin_paths.merge(&diagnostic.origin_paths);
    } else {
        diagnostics.push(diagnostic);
    }
}

fn replay_solver_diagnostics(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    evidence: &[CodeQueryDiagnostic],
) {
    for diagnostic in evidence {
        if !diagnostics.iter().any(|current| {
            current == diagnostic && current.incompleteness == diagnostic.incompleteness
        }) {
            diagnostics.push(diagnostic.clone());
        }
    }
}

/// Fold typed analyzer read gaps into the query's public diagnostic contract.
/// Keep this match exhaustive so a new read reason cannot silently disappear.
pub(crate) fn fold_query_read_incompleteness_backend(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    reasons: impl IntoIterator<Item = brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
) {
    use brokk_bifrost_analysis::analyzer::{ProofStopScope, QueryReadIncomplete};
    for reason in reasons {
        let incompleteness = match reason.execution_cause() {
            None => Incompleteness::Content,
            Some(cause) => Incompleteness::Operational(cause),
        };
        let (code, message) = match reason.base_cause() {
            QueryReadIncomplete::Attributed(_) => {
                unreachable!("base cause has no provenance layer")
            }
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(reason),
                scope: ProofStopScope::PerSiteResolutionLimit,
            } => (
                // One site's resolution used its own allowance. Only the
                // declaration that owns the site is incomplete; a consumer
                // that scans many declarations keeps going (#16074).
                CodeQueryDiagnosticCode::ResolutionBudgetExhausted,
                format!("native resolution reached its per-site work limit ({reason})"),
            ),
            QueryReadIncomplete::ProofStopped { stop, .. } => (
                match stop.cause() {
                    Some(DerivationExecutionCause::Cancelled) => CodeQueryDiagnosticCode::Cancelled,
                    Some(DerivationExecutionCause::Budget) => {
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    }
                    Some(
                        DerivationExecutionCause::Provider | DerivationExecutionCause::Snapshot,
                    )
                    | None => CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                },
                stop.reason().to_string(),
            ),
            QueryReadIncomplete::InternalInvariant(detail) => (
                CodeQueryDiagnosticCode::SemanticProviderFailed,
                format!("internal invariant: {detail}"),
            ),
            QueryReadIncomplete::ProviderNotPrepared => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                "external provider is not prepared".to_owned(),
            ),
            QueryReadIncomplete::SemanticModelsPending => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                "semantic models selected but not published".to_owned(),
            ),
            QueryReadIncomplete::BudgetRefusal => (
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                "execution budget refused; results are partial".to_owned(),
            ),
            QueryReadIncomplete::Cancelled => (
                CodeQueryDiagnosticCode::Cancelled,
                "query cancelled; already-produced results are partial".to_owned(),
            ),
            QueryReadIncomplete::StoreFailure(error) => (
                CodeQueryDiagnosticCode::SemanticProviderFailed,
                error.to_string(),
            ),
            QueryReadIncomplete::SemanticEvidenceUnavailable(cause) => match cause {
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::PackActivationFailed(cause) => (
                    CodeQueryDiagnosticCode::SemanticPackActivationFailed,
                    format!(
                        "semantic-pack activation failed, so this answer can be missing rows or read unknown wherever it needed a semantic model, including models unrelated to the failure: {cause}"
                    ),
                ),
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::Detail(detail) | brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::CppParseIncomplete(detail) => (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    detail.to_string(),
                ),
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::NativeReason(_) => (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial, cause.as_str().to_owned(),
                ),
                brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceUnavailableCause::GoPackageInventoryIncomplete => (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    cause.as_str().to_owned(),
                ),
            },
            QueryReadIncomplete::StructureUnavailable(file) => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                format!("structure unavailable: {file:?}"),
            ),
            QueryReadIncomplete::ArtifactUnavailable(detail) => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                detail.to_string(),
            ),
            QueryReadIncomplete::SemanticEvidenceGap(detail) => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                detail.to_string(),
            ),
            QueryReadIncomplete::RouteEvidenceGap(gap) => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                gap.render(),
            ),
            QueryReadIncomplete::GapOrigin(origin) => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                format!("stored resolution gap: {origin:?}"),
            ),
        };
        let mut diagnostic = incomplete_diagnostic(
            code,
            incompleteness,
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("{message}"),
            ),
            Vec::new(),
        );
        // A structural dependency gap affects the family of the lookup that
        // consumed it, including when the unavailable file belongs to another
        // family. Never infer the reader from that dependency's path (#16040).
        // Unattributed gaps retain whole-workspace coverage. The withheld-row
        // path stays unset: the affected rows belong to the consuming lookup,
        // not to the unavailable dependency, and nothing proves they are
        // confined to one file.
        if let QueryReadIncomplete::StructureUnavailable(_) = reason.base_cause()
            && let Some(reader) = reason.lookup_provenance()
            && let Some(family) = DiagnosticLanguageFamily::of_language(
                crate::analyzer::common::language_for_file(&reader.file),
            )
        {
            diagnostic.set_origin_paths(DiagnosticOriginPaths::LanguageFamily(family));
        }
        merge_query_diagnostic(diagnostics, diagnostic);
    }
}

/// The truncation diagnostic a merged product names when the root result
/// limit cut its rows.
pub(crate) fn push_result_limit_diagnostic_backend(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    limit: usize,
) {
    push_truncation_diagnostic(diagnostics, &CodeQueryExecutionBudget::default(), limit);
}

/// A profiled execution must have observed at least one active operator.
pub(crate) fn assert_query_profile_invariants_backend(profile: &BackendBox) {
    let profile = profile
        .downcast_ref::<QueryExecutionProfile>()
        .expect("execution profiles are created by this executor");
    assert!(
        profile.peak_concurrency >= 1,
        "an executed CodeQuery profile must observe at least one active operator"
    );
    assert!(
        !profile.operators.is_empty(),
        "an executed CodeQuery profile must contain operator observations"
    );
}

/// The executor entry points the `RqlEngine` seam delegates to.
pub(crate) mod backend_entry_points {
    pub use super::units::reachability_operands::{
        call_reachability_operands_insert_source, call_reachability_source_decode,
        call_reachability_source_encode, execute_call_reachability_source_backend,
    };
    pub use super::units::{
        continue_empty_operand_zero_backend, continue_intersect_prefix_backend,
        continue_selector_empty_operand_zero_backend, continue_selector_intersect_prefix_backend,
        execute_intersect_prefix_backend,
    };

    pub use super::units::{
        intersect_prefix_decode_product, intersect_prefix_decode_rows,
        intersect_prefix_encode_product, intersect_prefix_encode_rows,
        intersect_prefix_operand_row_counts, intersect_prefix_reached_limit,
        intersect_prefix_reserve_decoded_rows,
    };

    pub use super::witness_projection::{
        project_output_report_backend, project_taint_finding_report_backend,
    };

    pub(crate) use super::bounded_reachability::probe_bounded_reachability_candidates_in_files_backend;
    pub(crate) use super::type_flow::TypeFlowRootMemoState;
    pub(crate) use super::units::{
        estimated_unit_row_bytes_backend, execute_code_query_selector_unit_backend,
        execute_code_query_unit_backend, execute_code_query_unit_only_in_scope_backend,
        merge_unit_rows_in_scope_backend, ordinary_plan_step_output_caps,
        plan_has_unanalyzed_embedding_leaves_backend, plan_option_iii_snapshot_diagnostics_backend,
        plan_refused_source_gaps_backend, plan_unanalyzed_embedding_gaps_backend,
        push_skipped_unit_diagnostic_backend, push_unit_budget_diagnostic_backend,
        unit_step_output_caps,
    };
    pub(crate) use super::{
        RowFamilySessionState, assert_query_profile_invariants_backend,
        execute_code_query_detailed_eager_index_in_scope_backend,
        execute_code_query_detailed_eager_index_with_row_family_session_in_scope_backend,
        execute_code_query_detailed_eager_index_workspace_in_scope_backend,
        execute_code_query_selector_rows_backend,
        execute_code_query_selector_rows_with_row_family_session_backend,
        fold_query_read_incompleteness_backend, push_memory_budget_diagnostic_backend,
        push_result_limit_diagnostic_backend,
    };
}

fn same_range(left: &Range, right: &Range) -> bool {
    left.start_byte == right.start_byte && left.end_byte == right.end_byte
}

pub use brokk_bifrost_rql_api::structural::search::difference_scope_requires_whole;
pub use brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources;
#[cfg(test)]
pub(crate) use units::plan_option_iii_snapshot_diagnostics;
pub(crate) use units::plan_unanalyzed_embedding_diagnostics;

#[derive(Clone)]
struct SharedRowFamilyStores {
    occurrence: Option<Arc<Mutex<occurrences::OccurrenceTraversalStore>>>,
    environment: Option<Arc<Mutex<environment::EnvironmentTraversalStore>>>,
    selected_ast_ids: Option<Arc<std::collections::HashSet<String>>>,
    semantic_model_input: SemanticModelInput,
}

/// The backend state behind the contract crate's `CodeQueryRowFamilySession`
/// handle: complete occurrence and lexical-environment products shared by a
/// caller's explicitly bounded batch of structural queries.
///
/// Reuse is fail-closed: it requires an exact workspace content identity,
/// semantic-model snapshot, and matching occurrence derivation options.
/// Incomplete and cancelled products remain query-local, as do diagnostic
/// suppression, budgets and completion.
pub(crate) struct RowFamilySessionState {
    content: Option<WorkspaceContentIdentity>,
    semantic_model_input: Option<SemanticModelInput>,
    occurrence_options: Option<OccurrenceDerivationOptions>,
    occurrence: Arc<Mutex<occurrences::OccurrenceTraversalStore>>,
    environment: Arc<Mutex<environment::EnvironmentTraversalStore>>,
    selected_ast_ids: Option<Arc<std::collections::HashSet<String>>>,
}

impl Default for RowFamilySessionState {
    fn default() -> Self {
        Self {
            content: None,
            semantic_model_input: None,
            occurrence_options: None,
            occurrence: Arc::new(Mutex::new(occurrences::OccurrenceTraversalStore::default())),
            environment: Arc::new(Mutex::new(environment::EnvironmentTraversalStore::default())),
            selected_ast_ids: None,
        }
    }
}

impl RowFamilySessionState {
    pub(crate) fn for_ast_ids(ast_ids: Vec<String>) -> Self {
        Self {
            selected_ast_ids: Some(Arc::new(ast_ids.into_iter().collect())),
            ..Self::default()
        }
    }

    fn clear_products(&mut self) {
        self.occurrence = Arc::new(Mutex::new(occurrences::OccurrenceTraversalStore::default()));
        self.environment = Arc::new(Mutex::new(environment::EnvironmentTraversalStore::default()));
        self.occurrence_options = None;
    }

    fn stores(
        &mut self,
        analyzer: &dyn IAnalyzer,
        occurrence_options: OccurrenceDerivationOptions,
    ) -> SharedRowFamilyStores {
        let semantic_model_input = SemanticModelInput::capture(analyzer);
        let active_semantic_model_snapshot = semantic_model_input.snapshot();
        let same_semantic_snapshot = match (
            self.semantic_model_input
                .as_ref()
                .and_then(|read| read.snapshot()),
            active_semantic_model_snapshot,
        ) {
            (None, None) => true,
            (Some(previous), Some(current)) => Arc::ptr_eq(previous, current),
            _ => false,
        };
        if !same_semantic_snapshot {
            self.clear_products();
            self.semantic_model_input = Some(semantic_model_input.clone());
        }
        let Some(content) = analyzer.workspace_content_identity() else {
            self.content = None;
            self.clear_products();
            return SharedRowFamilyStores {
                occurrence: None,
                environment: None,
                selected_ast_ids: self.selected_ast_ids.clone(),
                semantic_model_input,
            };
        };
        if self.content != Some(content) {
            self.clear_products();
            self.content = Some(content);
        }
        if self.occurrence_options != Some(occurrence_options) {
            self.occurrence =
                Arc::new(Mutex::new(occurrences::OccurrenceTraversalStore::default()));
            self.occurrence_options = Some(occurrence_options);
        }
        SharedRowFamilyStores {
            occurrence: Some(Arc::clone(&self.occurrence)),
            environment: Some(Arc::clone(&self.environment)),
            selected_ast_ids: self.selected_ast_ids.clone(),
            semantic_model_input,
        }
    }
}

fn row_family_state(session: &mut CodeQueryRowFamilySession) -> &mut RowFamilySessionState {
    session
        .backend_mut()
        .downcast_mut::<RowFamilySessionState>()
        .expect("row family sessions are created by this executor")
}

// `apply_pipeline_step` below (this engine's own per-step dispatch) reaches
// into `expansions` for its three graph-traversal entry points.
#[cfg(any(test, feature = "test-support"))]
pub use effects::{
    cancelled_modeled_call_coverages_for_test, with_effect_dispatch_count_for_test,
    with_effect_dispatch_provider_failure_for_test, with_effect_model_census_count_for_test,
    with_effect_model_census_open_for_test, with_effect_unknown_dispatch_for_test,
};

use brokk_bifrost_rql_api::structural::results::{
    GapCapture, GapEvidence, GapReceipt, GapSite, GapSiteAccumulator, GapSiteCapture,
    GapSiteLocation, GapSiteMemoKey,
};
pub use brokk_bifrost_rql_api::structural::search::bounded_reachability::BoundedReachabilityProbeOutcome;
#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_rql_api::structural::search::test_hooks::CallBindingCandidateProbe;
pub use brokk_bifrost_rql_api::structural::search::{
    MergedLimit,
    call_binding_receipts::CallBindingReadReceipts,
    call_reachability_operands::{CallReachabilityOperands, CallReachabilitySinkProduct},
    estimated_unit_row_bytes, execute_code_query_detailed_eager_index_in_scope,
    execute_code_query_detailed_eager_index_with_row_family_session_in_scope,
    execute_code_query_detailed_eager_index_workspace_in_scope, execute_code_query_selector_rows,
    execute_code_query_selector_rows_with_row_family_session, execute_code_query_selector_unit,
    execute_code_query_unit, execute_code_query_unit_only_in_scope, fold_query_read_incompleteness,
    merge_unit_rows, merge_unit_rows_in_scope, plan_refused_source_gaps,
    probe_bounded_reachability_candidates_in_files, push_memory_budget_diagnostic,
    push_skipped_unit_diagnostic, push_unit_budget_diagnostic,
    refusal_gaps::RefusedSourceGaps,
    row_family_session::CodeQueryRowFamilySession,
    scope::CodeQueryExecutionScope,
    unit_limits::{
        plan_seed_files, remaining_unit_limits, seed_file_order, structural_seed_file_order,
    },
    unit_results::{
        MergedUnitRows, SelectorUnitExecution, UnitExecutionResult, unit_plan_node_count,
    },
    unit_rows::{
        UnitRow, UnitRowCapture, UnitRowDependencyMitigation, UnitRowEvidence, UnitRowField,
        UnitRowIdentities, UnitRowIdentityCandidate, UnitRowItem, UnitRowItemProvenance,
        UnitRowItemProvenanceStep, UnitRowItemRef, UnitRowItemRefValue, UnitRowItemTerminal,
        UnitRowKey, UnitRowProvenance, UnitRowProvenanceRef, UnitRowProvenanceStep,
        UnitRowReferenceFacets, UnitRowScalar, UnitRowUnknownField,
    },
};
use execution::*;
use expansions::{
    CallDepthProbeInput, call_declaration_expansions, inbound_reference_expansions,
    probe_call_depth_bound, scan_outbound_reference_hits,
};
use imports::*;
use pipeline::*;
#[cfg(any(test, feature = "test-support"))]
pub use reached_sinks::{
    CallReachabilityDemandProbe, call_reachability_global_reference_active,
    with_global_call_reachability_reference,
};
use receiver::*;
use relations::*;
use render::*;
use results::DetailedBackendExt;
#[cfg(test)]
pub(crate) use results::DetailedProfileExt;
use row_relations::*;
pub use seeds::workspace_template_listing;
use seeds::*;
use semantic::{
    SemanticCallResultValue, SemanticControlEdgeValue, SemanticProcedureValue,
    SemanticProgramPointValue, SemanticQueryContext,
};
use taint::SemanticTaintFindingValue;
use type_flow::{AbsentMemberFindingValue, AbsentMemberWitnessValue, ClassSetRowValue};
use typestate::{SemanticTypestateFindingValue, SemanticTypestateWitnessValue};
use units::ScopeBackendExt;
use units::reachability_operands::PreparedReachabilitySourceExt;
pub use units::{
    CallReachabilitySourceProduct, CompleteEmptyFromOperandZero, CorruptIntersectProduct,
    IntersectContinuationResult, IntersectPrefixProduct, continue_empty_operand_zero,
    continue_intersect_prefix, continue_selector_empty_operand_zero,
    continue_selector_intersect_prefix, execute_call_reachability_sink,
    execute_call_reachability_source, execute_code_query_semantic_unit_in_scope,
    execute_intersect_prefix,
};
use units::{join_depth_bound_status, unit_row_key};
pub(crate) use value_flow::public_witness_step;
use value_flow::{SemanticFlowEndpointValue, SemanticFlowWitnessValue};
pub(crate) use witness_projection::project_taint_finding_report_bounded;
pub use witness_projection::{
    project_output_report, project_production_taint_findings, project_taint_finding_report,
};

// Internal wiring: hoist the handful of `expansions`-child items the moved
// test module (tests.rs) still reaches via a bare `super::name` path, exactly
// as it did when this was one flat file. This is private (not part of the
// external crate/pub surface below) and only referenced under `#[cfg(test)]`.
#[cfg(test)]
use expansions::{
    OutboundSkipReason, OutboundSkippedSite, append_outbound_lookup_diagnostics,
    group_outbound_lookup_candidates, reference_hits_for_target,
};

// Re-export the exact previous public/pub(crate) surface of `search.rs` so
// that `crate::structural::search::X` keeps resolving for every
// existing consumer path unchanged.
use super::lexical_environment::BindingOfOutcome;
use super::occurrence_rows::{OccurrenceRow, OccurrenceTarget};
use super::occurrences::{OccurrenceClass, OccurrenceRole};
use crate::analyzer::semantic::{
    ContentIdentity, LengthDelimitedDigest, SemanticArtifactLeaseSnapshot, SemanticBudget,
    SemanticBudgetScopeSnapshot, SemanticExecutionBudget, SemanticExecutionBudgetSnapshot,
};
use crate::analyzer::usages::get_definition::TraceCandidateRef;
use brokk_bifrost_rql::{
    BindingFilter, CandidateFilter, ControlRelationFilter, EdgeFilter, EnclosingPattern,
    FlowRelationFilter, OccurrenceFilter, OccurrenceSeed, RewritePathFilter, ScopeFilter,
    StateEventFilter,
};
pub use brokk_bifrost_rql_api::structural::search::root_memo::TypeFlowRootMemo;
pub use results::ALL_DETAILED_CODE_QUERY_DOMAINS;
pub use results::CodeQueryAbsentMemberFinding;
pub use results::CodeQueryAbsentMemberWitness;
pub use results::CodeQueryAbsentMemberWitnessStatus;
pub use results::CodeQueryAmbiguitySite;
pub use results::CodeQueryAssignmentRelation;
pub use results::CodeQueryBinding;
pub use results::CodeQueryBudgetedWork;
pub use results::CodeQueryCallArgument;
pub use results::CodeQueryCallArgumentGroup;
pub use results::CodeQueryCallBinding;
pub use results::CodeQueryCallEffect;
pub use results::CodeQueryCallResult;
pub use results::CodeQueryCallResultContract;
pub use results::CodeQueryCallResultObligation;
pub use results::CodeQueryCallShape;
pub use results::CodeQueryCallShapeArgument;
pub use results::CodeQueryCallSite;
pub use results::CodeQueryCallableApplicability;
pub use results::CodeQueryCallableMetrics;
pub use results::CodeQueryCallableSignature;
pub use results::CodeQueryCandidateHop;
pub use results::CodeQueryCandidateRef;
pub use results::CodeQueryCapture;
pub use results::CodeQueryClassSetRow;
pub use results::CodeQueryCompletion;
pub use results::CodeQueryControlEdge;
pub use results::CodeQueryCppExpression;
pub use results::CodeQueryDeclaration;
pub use results::CodeQueryDeclarationState;
pub use results::CodeQueryDecoratedParameter;
pub use results::CodeQueryDetachedTaskTransfer;
pub use results::CodeQueryDiagnostic;
pub use results::CodeQueryDiagnosticCode;
pub use results::CodeQueryDiagnosticImpact;
pub use results::CodeQueryDispatchOutcome;
pub use results::CodeQueryDispatchTarget;
pub use results::CodeQueryEffectWork;
pub use results::CodeQueryEnclosingClosure;
pub use results::CodeQueryEnumDomain;
pub use results::CodeQueryExecutionLimits;
pub use results::CodeQueryExecutionWork;
pub use results::CodeQueryExhaustedBudget;
pub use results::CodeQueryExhaustedCharge;
pub use results::CodeQueryExhaustedRoot;
pub use results::CodeQueryExport;
pub use results::CodeQueryExportBinding;
pub use results::CodeQueryExportLocalDefinition;
pub use results::CodeQueryExpressionSite;
pub use results::CodeQueryFieldRead;
pub use results::CodeQueryFieldWrite;
pub use results::CodeQueryFieldWriteValue;
pub use results::CodeQueryFile;
pub use results::CodeQueryFlowCarrierSymbol;
pub use results::CodeQueryFlowCertainty;
pub use results::CodeQueryFlowDeclarationSegment;
pub use results::CodeQueryFlowEndpoint;
pub use results::CodeQueryFlowEvent;
pub use results::CodeQueryFlowFactSymbol;
pub use results::CodeQueryFlowPortSymbol;
pub use results::CodeQueryFlowReachability;
pub use results::CodeQueryFlowSelectorSymbol;
pub use results::CodeQueryFlowStatus;
pub use results::CodeQueryFlowSymbolSite;
pub use results::CodeQueryFlowWitness;
pub use results::CodeQueryFlowWitnessStep;
pub use results::CodeQueryFlowWitnessStepKind;
pub use results::CodeQueryGenerationSite;
pub use results::CodeQueryIdentityScope;
pub use results::CodeQueryImportBinder;
pub use results::CodeQueryJsxAttributeValue;
pub use results::CodeQueryLexicalScope;
pub use results::CodeQueryLiteralOccurrence;
pub use results::CodeQueryLoopReason;
pub use results::CodeQueryLoopRelation;
pub use results::CodeQueryMatch;
pub use results::CodeQueryMemberFamily;
pub use results::CodeQueryMemberFamilyEdge;
pub use results::CodeQueryMemberSelection;
pub use results::CodeQueryMemberTarget;
pub use results::CodeQueryMemberTargetAnalysis;
pub use results::CodeQueryNilnessOperation;
pub use results::CodeQueryOccurrence;
pub use results::CodeQueryOccurrenceTarget;
pub use results::CodeQueryOverloadSelection;
pub use results::CodeQueryPathSegment;
pub use results::CodeQueryPendingCleanupFlow;
pub use results::CodeQueryPointsToCandidate;
pub use results::CodeQueryProcedure;
pub use results::CodeQueryProcedureEffect;
pub use results::CodeQueryProgramPoint;
pub use results::CodeQueryProgramPointBoundary;
pub use results::CodeQueryProgramPointRef;
pub use results::CodeQueryProvenance;
pub use results::CodeQueryProvenanceStep;
pub use results::CodeQueryPythonHierarchyEndpoint;
pub use results::CodeQueryPythonHierarchyFact;
pub use results::CodeQueryPythonImportLeaf;
pub use results::CodeQueryPythonImportSite;
pub use results::CodeQueryPythonRuleFact;
pub use results::CodeQueryQualifiedPath;
pub use results::CodeQueryRange;
pub use results::CodeQueryReceiverAnalysis;
pub use results::CodeQueryReceiverEvidence;
pub use results::CodeQueryReceiverOutcome;
pub use results::CodeQueryReceiverValue;
pub use results::CodeQueryReferenceEdge;
pub use results::CodeQueryReferenceFacets;
pub use results::CodeQueryReferenceSite;
pub use results::CodeQueryResolutionCandidate;
pub use results::CodeQueryResponse;
pub use results::CodeQueryResult;
pub use results::CodeQueryResultContractFailureUse;
pub use results::CodeQueryResultContractUse;
pub use results::CodeQueryResultItem;
pub use results::CodeQueryResultRef;
pub use results::CodeQueryResultSubjectAssignment;
pub use results::CodeQueryResultSubjectOutcome;
pub use results::CodeQueryResultSubjectUse;
pub use results::CodeQueryResultValue;
pub use results::CodeQueryRowCoverage;
pub use results::CodeQueryRowCoverageExtent;
pub use results::CodeQueryRowField;
pub use results::CodeQueryRowFieldError;
pub use results::CodeQueryRowFieldUnknownReason;
pub use results::CodeQueryRowRef;
pub use results::CodeQueryRowScalarRef;
pub use results::CodeQueryRowScalarType;
pub use results::CodeQueryRustPointerFinding;
pub use results::CodeQuerySemanticCompleteness;
pub use results::CodeQuerySemanticEvidence;
pub use results::CodeQuerySemanticLimits;
pub use results::CodeQuerySemanticProof;
pub use results::CodeQuerySemanticReceipt;
pub use results::CodeQuerySemanticRowLimits;
pub use results::CodeQuerySemanticWork;
pub use results::CodeQuerySignatureParameter;
pub use results::CodeQuerySourceSite;
pub use results::CodeQueryStableOwnerCandidate;
pub use results::CodeQueryStableOwnerDerivation;
pub use results::CodeQueryStatementReachability;
pub use results::CodeQueryStepNoRowsReason;
pub use results::CodeQuerySwitchCoverage;
pub use results::CodeQueryTaintFinding;
pub use results::CodeQueryTaintFindingKey;
pub use results::CodeQueryTaintLimits;
pub use results::CodeQueryTaintOrigin;
pub use results::CodeQueryTaintProjectionLimits;
pub use results::CodeQueryTaintWitness;
pub use results::CodeQueryTypeFlowWork;
pub use results::CodeQueryTypestateCertainty;
pub use results::CodeQueryTypestateFinding;
pub use results::CodeQueryTypestateFindingKind;
pub use results::CodeQueryTypestateLimits;
pub use results::CodeQueryTypestateSubject;
pub use results::CodeQueryTypestateUncertainty;
pub use results::CodeQueryTypestateWitness;
pub use results::CodeQueryTypestateWitnessStep;
pub use results::CodeQueryTypestateWitnessStepKind;
pub use results::CodeQueryTypestateWork;
pub use results::CodeQueryValueFlowLimits;
pub use results::CodeQueryValueFlowWork;
pub use results::CodeQueryWriteLivenessOpenReason;
pub use results::DepthBoundStatus;
pub use results::DetailedCodeQueryDecoratedParameterEvidence;
pub use results::DetailedCodeQueryDomain;
pub use results::DetailedCodeQueryEvidence;
pub use results::DetailedCodeQueryExportLocalDefinition;
pub use results::DetailedCodeQueryIdentityCandidate;
pub use results::DetailedCodeQueryKey;
pub use results::DetailedCodeQueryProvenanceEvidence;
pub use results::DetailedCodeQueryProvenanceIdentities;
pub use results::DetailedCodeQueryProvenanceRefEvidence;
pub(crate) use results::DetailedCodeQueryProvenanceStepEvidence;
pub use results::DetailedCodeQueryResult;
pub use results::SUPPRESSED_ROW_SET_CAPABILITY;
pub use results::SelectedPatternSourceEvidence;
pub(crate) use results::UnionExecutionStrategy;
pub use results::VALUE_FLOW_CAPABILITY;
pub use results::code_query_completion;
#[cfg(feature = "query-result-fixtures")]
pub use results::code_query_result_fixtures_json;
pub use results::code_query_result_json_schema;
pub use results::{
    CodeQueryContractCase, CodeQueryGuardedPath, ContractCaseKind, ContractCaseKindFilter,
    ContractConstructor, ContractConstructorIdentity, ContractConstructorVariant,
    ContractDependency, ContractDependencyRole, ContractErrorConversion, ContractErrorOrigin,
    ContractErrorOriginKind, ContractOperand, ContractOperandFlow, ContractOperandLeaf,
    ContractOperandOpenReason, ContractOperandProjection, ContractOutcome, ContractPlace,
    ContractPort, ContractStateWrite, ContractWriteOccurrence, GuardedPathAlternatives,
    GuardedPathArm, GuardedPathAsyncMode, GuardedPathBinding, GuardedPathCallFrame,
    GuardedPathCollapsedBranch, GuardedPathContinuation, GuardedPathContinuationKind,
    GuardedPathDirection, GuardedPathEvent, GuardedPathEventFilter, GuardedPathEventKind,
    GuardedPathFeasibility, GuardedPathGuard, GuardedPathGuardKind, GuardedPathHeldProofBasis,
    GuardedPathHeldStatus, GuardedPathHeldValue, GuardedPathLoopSummary, GuardedPathMayPriorEvent,
    GuardedPathOpenFrontier, GuardedPathOpenKind, GuardedPathPriorEvent, GuardedPathPriorOrdering,
    GuardedPathProcedureRef, GuardedPathRaiseCertainty, GuardedPathReachingDef, GuardedPathSiteRef,
};
pub use results::{CodeQueryFlowRelation, CodeQueryStateEvent, CodeQueryStateEventRef};
pub use results::{CodeQueryRelatedSource, CodeQuerySourceSpan};
pub use results::{CodeQueryRewritePath, CodeQueryRewriteStep};
pub use results::{CodeQueryRustMarkerImpl, CodeQueryRustMarkerUse};
pub use results::{
    CodeQueryValueTransfer, ValueTransferDirection, ValueTransferEndpoint,
    ValueTransferEndpointKind, ValueTransferPort, ValueTransferProof, ValueTransferSelectedPort,
    ValueTransferSelectedPortKind, ValueTransferStep, ValueTransferTag,
};
pub use results::{
    DetailedQueryResult, DiagnosticHandle, DiagnosticRef, PresentationDiagnostic, QueryDiagnostics,
    QueryResult, QueryResultItem, QueryResultValue,
};
pub use results::{
    DiagnosticExecutionCause, DiagnosticLanguageFamily, DiagnosticOriginPaths, Incompleteness,
};
use results::{EXECUTION_DEPENDENT, MAX_SCANNED_FILES, incomplete_diagnostic};
pub use results::{MAX_DIAGNOSTIC_LIST_MESSAGE_BYTES, render_exhausted_roots};
pub use results::{UsesOmissionEvidence, UsesOmissionSite};
pub use results::{render_guarded_conditions, render_guarded_path_details};
pub use type_flow::CodeQueryRootAllotment;

/// Longest match/capture snippet reported inline; full content is always
/// reachable via the returned line range.
const SNIPPET_MAX_CHARS: usize = 160;
const MAX_PROVENANCE_TRACES: usize = 16;
const BROAD_QUERY_SCANNED_FILE_HINT_THRESHOLD: usize = 100;
const CODE_QUERY_SCHEDULER_WORKERS: usize = 2;
const MIN_AUTO_STRUCTURAL_INDEX_FILES: usize = 8;
const BENCHMARK_ACCESS_MODE_ENV: &str = "BIFROST_QUERY_CODE_ACCESS_MODE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StructuralAccessMode {
    Auto,
    /// Auto's viability rules without its first-build deferral. For callers
    /// that will run a whole batch of queries against one snapshot (policy
    /// packs), reuse is guaranteed, so waiting for a second request before
    /// building the snapshot index only converts the first batch into a
    /// full-workspace scan.
    EagerAuto,
    ScanOnly,
    IndexedRequired,
    #[cfg(test)]
    DerivedAutoForTest,
}

impl StructuralAccessMode {
    const fn uses_auto_index_admission(self) -> bool {
        match self {
            Self::Auto | Self::EagerAuto => true,
            #[cfg(test)]
            Self::DerivedAutoForTest => true,
            Self::ScanOnly | Self::IndexedRequired => false,
        }
    }

    /// Whether the first viable request for a snapshot scans and merely
    /// records reuse interest instead of building the index.
    const fn defers_first_snapshot_build(self) -> bool {
        match self {
            Self::Auto => true,
            #[cfg(test)]
            Self::DerivedAutoForTest => true,
            Self::EagerAuto | Self::ScanOnly | Self::IndexedRequired => false,
        }
    }

    const fn permits_snapshot_import_topology(self) -> bool {
        match self {
            Self::IndexedRequired => true,
            #[cfg(test)]
            Self::DerivedAutoForTest => true,
            Self::Auto | Self::EagerAuto | Self::ScanOnly => false,
        }
    }

    const fn permits_persisted_import_graph(self) -> bool {
        match self {
            Self::Auto | Self::EagerAuto | Self::IndexedRequired => true,
            #[cfg(test)]
            Self::DerivedAutoForTest => true,
            Self::ScanOnly => false,
        }
    }

    const fn uses_snapshot_import_auto_admission(self) -> bool {
        match self {
            #[cfg(test)]
            Self::DerivedAutoForTest => true,
            Self::Auto | Self::EagerAuto | Self::ScanOnly | Self::IndexedRequired => false,
        }
    }
}

/// A match found before rendering, held until the rendering pass (which
/// truncates at `limit` and does enclosing-symbol lookups).
type PendingMatch = (Language, ProjectFile, Arc<FileFacts>, FactMatch);

#[derive(Debug, Clone)]
struct SeedMatch {
    language: Language,
    /// Actual provider observed during this execution. Rehydrated prefixes
    /// reconstruct `language` from their file and must not certify it.
    native_producer: Option<Language>,
    file: ProjectFile,
    facts: Arc<FileFacts>,
    fact_match: FactMatch,
    python_import: Option<CodeQueryPythonImportSite>,
    memory: SeedMatchMemory,
}

/// A seed and its shared capture slice belong to the execution's policy
/// budget for as long as a row, trace, or seed memo still holds them.
#[derive(Debug, Default)]
struct SeedMatchMemory {
    owned: MemoryReservation,
    captures: Option<Arc<MemoryReservation>>,
}

impl Clone for SeedMatchMemory {
    fn clone(&self) -> Self {
        // The caller reserves the new seed allocation before retaining it.
        // FactMatch::clone shares the existing capture slice.
        Self {
            owned: MemoryReservation::empty(),
            captures: self.captures.clone(),
        }
    }
}

impl SeedMatch {
    fn take_charge(&mut self, reservation: &mut MemoryReservation) {
        if self.memory.captures.is_none() {
            let mut captures = MemoryReservation::empty();
            reservation.transfer_to(
                memory_accounting::seed_captures_bytes(&self.fact_match),
                &mut captures,
            );
            self.memory.captures = Some(Arc::new(captures));
        }
        reservation.transfer_to(
            memory_accounting::seed_owned_bytes(&self.file, self.python_import.as_ref()),
            &mut self.memory.owned,
        );
    }

    fn charge(
        &mut self,
        reservation: &mut MemoryReservation,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), MemoryBudgetExceeded> {
        let bytes = memory_accounting::seed_owned_bytes(&self.file, self.python_import.as_ref())
            + if self.memory.captures.is_none() {
                memory_accounting::seed_captures_bytes(&self.fact_match)
            } else {
                0
            };
        let before = reservation.bytes();
        reserve_query_bytes(seed_cache, reservation, bytes)?;
        if reservation.bytes() != before {
            self.take_charge(reservation);
        }
        Ok(())
    }

    fn make_mut_charged<'a>(
        seed: &'a mut Arc<Self>,
        reservation: &mut MemoryReservation,
        seed_cache: &mut SeedMemo,
    ) -> Result<&'a mut Self, MemoryBudgetExceeded> {
        if Arc::get_mut(seed).is_none() {
            let mut copy = (**seed).clone();
            copy.charge(reservation, seed_cache)?;
            *seed = Arc::new(copy);
        }
        Ok(Arc::get_mut(seed).expect("seed copy is uniquely owned"))
    }
}

#[derive(Debug, Clone)]
struct DeclarationValue {
    unit: CodeUnit,
    range: Range,
    // `CodeUnitType` deliberately coarsens every callable to `Function`.
    // An exact structural projection retains the normalized leaf kind so the
    // public declaration does not erase method/constructor distinctions
    // already proved by the seed facts.
    //
    // The leaf kind is presentation evidence about the declaration, never part
    // of its identity: one declaration reached by a member list and by an
    // enclosing-declaration selection must key, intersect and deduplicate as
    // one row even though only the structural projection proved a leaf kind.
    // `merge_structural_kind` folds the evidence together when an intersection
    // combines two spellings of one row; unions and renders keep the first
    // writer's value.
    structural_kind: Option<NormalizedKind>,
}

/// A declaration row is identified by the declaration it names -- the
/// `CodeUnit` and the exact range that code unit covers -- and by nothing
/// else. See the `structural_kind` field for why the optional leaf kind cannot
/// participate.
impl PartialEq for DeclarationValue {
    fn eq(&self, other: &Self) -> bool {
        self.unit == other.unit && self.range == other.range
    }
}

impl Eq for DeclarationValue {}

impl std::hash::Hash for DeclarationValue {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.unit.hash(state);
        self.range.hash(state);
    }
}

impl DeclarationValue {
    fn new(unit: CodeUnit, range: Range) -> Self {
        Self {
            unit,
            range,
            structural_kind: None,
        }
    }

    fn with_structural_kind(mut self, kind: NormalizedKind) -> Self {
        debug_assert!(kind.satisfies(NormalizedKind::Declaration));
        self.structural_kind = Some(kind);
        self
    }

    /// Fold the exact structural leaf kind another projection of this same
    /// declaration proved into this value. Identity matched before the merge,
    /// so the only thing two spellings of one row can disagree about is this
    /// presentation metadata; keep whichever spelling carries it.
    fn merge_structural_kind(&mut self, other: Self) {
        debug_assert_eq!(self, &other, "declaration evidence merges by identity");
        if self.structural_kind.is_none() {
            self.structural_kind = other.structural_kind;
        }
    }

    /// The label the rendered declaration's visible `kind` field carries: the
    /// exact structural leaf kind when an exact projection proved one, and the
    /// analyzer's coarser unit kind otherwise.
    fn kind_label(&self) -> &'static str {
        self.structural_kind
            .map(NormalizedKind::label)
            .unwrap_or_else(|| self.unit.kind().display_lowercase())
    }

    fn declaration_id(&self) -> String {
        self.unit.declaration_id().to_string()
    }

    fn site_id(&self) -> String {
        self.unit
            .declaration_site_id(self.range.start_byte, self.range.end_byte)
            .to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReferenceSiteValue {
    file: ProjectFile,
    range: Range,
    target: DeclarationValue,
    enclosing: Option<DeclarationValue>,
    usage_kind: UsageHitKind,
    proof: UsageProof,
    reference_facets: ReferenceFacets,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CallSiteIdentityFacts {
    /// The receiver shape selected from the call AST. This is deliberately a
    /// syntax fact: an explicit receiver is not assumed to be `this`.
    receiver_kind: &'static str,
    /// Resolver-owned lexical identities for written actuals, in source
    /// argument order. `None` means the actual is not a lexical binding or its
    /// binding could not be resolved.
    argument_identities: Vec<Option<String>>,
    /// Stable identities of the enclosing caller's formal parameters aligned
    /// with the written actuals. A policy can compare the first two fields to
    /// prove that an actual is the caller's own parameter rather than merely a
    /// same-spelled or differently typed value.
    caller_parameter_identities: Vec<Option<String>>,
}

impl Default for CallSiteIdentityFacts {
    fn default() -> Self {
        Self {
            receiver_kind: "unknown",
            argument_identities: Vec::new(),
            caller_parameter_identities: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CallSiteTargetEvidence {
    static_proof: Option<StaticCallProof>,
    target_id: Option<String>,
    target_fq_name: Option<String>,
    boundary_kind: Option<&'static str>,
    proof: &'static str,
    completeness: &'static str,
    coverage: &'static str,
    reason: Option<String>,
}

#[derive(PartialEq, Eq, Hash)]
struct CallSiteArmIdentityKey<'a> {
    target_id: Option<&'a str>,
    target_fq_name: Option<&'a str>,
    boundary_kind: Option<&'static str>,
    proof: &'static str,
    completeness: &'static str,
    coverage: &'static str,
    reason: Option<&'a str>,
}

impl CallSiteTargetEvidence {
    fn arm_identity_key(&self) -> CallSiteArmIdentityKey<'_> {
        CallSiteArmIdentityKey {
            target_id: self.target_id.as_deref(),
            target_fq_name: self.target_fq_name.as_deref(),
            boundary_kind: self.boundary_kind,
            proof: self.proof,
            completeness: self.completeness,
            coverage: self.coverage,
            reason: self.reason.as_deref(),
        }
    }

    fn is_unsettled(&self) -> bool {
        self.coverage != crate::analyzer::semantic::CandidateCoverage::Exhaustive.label()
            || self.proof != dispatch::DispatchProof::Proven.label()
            || self.completeness != dispatch::DispatchCompleteness::Complete.label()
    }

    pub(super) fn merged_is_unsettled(left: Option<&Self>, right: Option<&Self>) -> bool {
        match (left, right) {
            (Some(l), Some(r)) => {
                merge_coverage_label(l.coverage, r.coverage)
                    != crate::analyzer::semantic::CandidateCoverage::Exhaustive.label()
                    || merge_proof_label(l.proof, r.proof)
                        != dispatch::DispatchProof::Proven.label()
                    || merge_completeness_label(l.completeness, r.completeness)
                        != dispatch::DispatchCompleteness::Complete.label()
            }
            (Some(one), None) | (None, Some(one)) => one.is_unsettled(),
            (None, None) => false,
        }
    }

    fn merge_evidence(&mut self, other: Self) {
        self.static_proof = merge_optional_ordered(
            self.static_proof,
            other.static_proof,
            static_call_proof_rank,
        );
        merge_optional_string(&mut self.target_id, other.target_id);
        merge_optional_string(&mut self.target_fq_name, other.target_fq_name);
        merge_optional_str(&mut self.boundary_kind, other.boundary_kind);
        self.proof = merge_proof_label(self.proof, other.proof);
        self.completeness = merge_completeness_label(self.completeness, other.completeness);
        self.coverage = merge_coverage_label(self.coverage, other.coverage);
        merge_optional_string(&mut self.reason, other.reason);
    }
}

/// The innermost closure (lambda) a call site is written in, when it sits in
/// a closure nested in the declaration rather than in the declaration's own
/// body. `callback` records that the closure is written as an argument of a
/// call, which may invoke it: the static relation cannot prove that it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClosureProvenance {
    range: Range,
    callback: bool,
}

/// Identity of the caller's indexed blob and configured parse variant.
/// This is not the decoded-source identity carried by FileFacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallerRevision {
    Missing,
    Known(ContentIdentity),
    Conflict,
}

impl CallerRevision {
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Known(left), Self::Known(right)) if left == right => Self::Known(left),
            (Self::Missing, Self::Missing) => Self::Missing,
            _ => Self::Conflict,
        }
    }
}

#[derive(Debug, Clone)]
struct CallSiteValue(
    CallSite,
    CallBindingStatus,
    String,
    Option<String>,
    Option<String>,
    CallSiteIdentityFacts,
    Option<CallSiteTargetEvidence>,
    Option<ClosureProvenance>,
    CallerRevision,
    bool, // The entire dispatch answer contained exactly one arm.
    // Retain the producer's cause when an unknown verdict withholds a row.
    Option<(results::SelfRecursionBoundVerdict, Incompleteness)>,
);

impl PartialEq for CallSiteValue {
    fn eq(&self, other: &Self) -> bool {
        self.0.file == other.0.file
            && self.0.range == other.0.range
            && self.0.caller == other.0.caller
            && self.0.callee == other.0.callee
            && self
                .unmaterialized_target_evidence()
                .map(CallSiteTargetEvidence::arm_identity_key)
                == other
                    .unmaterialized_target_evidence()
                    .map(CallSiteTargetEvidence::arm_identity_key)
    }
}

impl Eq for CallSiteValue {}

impl std::hash::Hash for CallSiteValue {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.file.hash(state);
        self.0.range.hash(state);
        self.0.caller.hash(state);
        self.0.callee.hash(state);
        self.unmaterialized_target_evidence()
            .map(CallSiteTargetEvidence::arm_identity_key)
            .hash(state);
    }
}

fn range_order_key(range: Range) -> (usize, usize, usize, usize) {
    (
        range.start_byte,
        range.end_byte,
        range.start_line,
        range.end_line,
    )
}

fn call_syntax_kind_rank(kind: CallSyntaxKind) -> u8 {
    match kind {
        CallSyntaxKind::Constructor => 0,
        CallSyntaxKind::Method => 1,
        CallSyntaxKind::Function => 2,
        CallSyntaxKind::Super => 3,
    }
}

fn static_call_proof_rank(proof: StaticCallProof) -> u8 {
    match proof {
        StaticCallProof::DirectDeclaration => 0,
        StaticCallProof::NonvirtualReceiver => 1,
        StaticCallProof::ExactExternalProcedure => 2,
    }
}

fn merge_optional_ordered<T: Copy, K: Ord>(
    left: Option<T>,
    right: Option<T>,
    key: impl Fn(T) -> K,
) -> Option<T> {
    match (left, right) {
        (Some(a), Some(b)) => Some(if key(a) <= key(b) { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn merge_optional_string(slot: &mut Option<String>, other: Option<String>) {
    match (&*slot, other) {
        (Some(existing), Some(candidate)) => {
            if candidate < *existing {
                *slot = Some(candidate);
            }
        }
        (None, Some(candidate)) => *slot = Some(candidate),
        (_, None) => {}
    }
}

fn merge_optional_str(slot: &mut Option<&'static str>, other: Option<&'static str>) {
    match (*slot, other) {
        (Some(existing), Some(candidate)) => {
            if candidate < existing {
                *slot = Some(candidate);
            }
        }
        (None, Some(candidate)) => *slot = Some(candidate),
        (_, None) => {}
    }
}

pub(super) fn merge_proof_label(left: &'static str, right: &'static str) -> &'static str {
    if left == "proven" || right == "proven" {
        "proven"
    } else if left <= right {
        left
    } else {
        right
    }
}

pub(super) fn merge_completeness_label(left: &'static str, right: &'static str) -> &'static str {
    match (left == "complete", right == "complete") {
        (false, true) => left,
        (true, false) => right,
        _ => left.min(right),
    }
}

pub(super) fn merge_coverage_label(left: &'static str, right: &'static str) -> &'static str {
    match (left == "exhaustive", right == "exhaustive") {
        (false, true) => left,
        (true, false) => right,
        _ => left.min(right),
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CallArgumentOrderKey<'a> {
    range: (usize, usize, usize, usize),
    name: Option<&'a str>,
    position: Option<usize>,
    written_position: Option<usize>,
    formal_index: Option<usize>,
    formal_name: Option<&'a str>,
    variadic: bool,
    spread: bool,
}

fn call_argument_order_key(
    argument: &crate::analyzer::usages::call_relations::CallArgument,
) -> CallArgumentOrderKey<'_> {
    CallArgumentOrderKey {
        range: range_order_key(argument.range),
        name: argument.name.as_deref(),
        position: argument.position,
        written_position: argument.written_position,
        formal_index: argument.formal_index,
        formal_name: argument.formal_name.as_deref(),
        variadic: argument.variadic,
        spread: argument.spread,
    }
}

fn call_binding_layout_cmp(left: &CallSite, right: &CallSite) -> std::cmp::Ordering {
    left.receiver
        .map(range_order_key)
        .cmp(&right.receiver.map(range_order_key))
        .then_with(|| {
            left.arguments
                .iter()
                .map(call_argument_order_key)
                .cmp(right.arguments.iter().map(call_argument_order_key))
        })
}

impl CallSiteValue {
    fn new(
        site: CallSite,
        binding: CallBindingStatus,
        semantic_identity: Option<(String, String)>,
        identity_facts: CallSiteIdentityFacts,
    ) -> Self {
        let (identity_id, program_point_id, site_id) = semantic_identity.map_or_else(
            || {
                let mut digest =
                    LengthDelimitedDigest::new(b"bifrost.code_query.source_call_site.v1");
                digest.push(rel_path_string(&site.file).as_bytes());
                digest.push(&site.range.start_byte.to_le_bytes());
                digest.push(&site.range.end_byte.to_le_bytes());
                (digest.finish().to_string(), None, None)
            },
            |(site_id, program_point_id)| (site_id.clone(), Some(program_point_id), Some(site_id)),
        );
        Self(
            site,
            binding,
            identity_id,
            program_point_id,
            site_id,
            identity_facts,
            None,
            None,
            CallerRevision::Missing,
            false,
            None,
        )
    }

    /// Target evidence that identifies an unmaterialized (external or unresolved)
    /// dispatch arm whose placeholder `callee` is the caller's file scope.
    /// Materialized workspace callees are already uniquely identified by `callee`,
    /// so their target evidence is producer metadata merged across directions.
    fn unmaterialized_target_evidence(&self) -> Option<&CallSiteTargetEvidence> {
        self.6
            .as_ref()
            .filter(|target| target.boundary_kind.is_some() || target.reason.is_some())
    }

    /// Display the target of an unmaterialized arm without exposing its
    /// placeholder file-scope callee as a resolved name.
    fn callee_display_name(&self) -> String {
        match self.unmaterialized_target_evidence() {
            Some(target) => target
                .target_fq_name
                .clone()
                .unwrap_or_else(|| "<unresolved>".to_string()),
            None => self.0.callee.fq_name(),
        }
    }

    pub(super) fn has_unsettled_target_evidence(&self) -> bool {
        self.6
            .as_ref()
            .is_some_and(CallSiteTargetEvidence::is_unsettled)
    }

    pub(super) fn should_adopt_binding(&self, other: &Self) -> bool {
        match (self.1, other.1) {
            (CallBindingStatus::Unavailable, CallBindingStatus::Complete) => true,
            (CallBindingStatus::Complete, CallBindingStatus::Unavailable) => false,
            _ => call_binding_layout_cmp(&other.0, &self.0).is_lt(),
        }
    }

    pub(super) fn should_adopt_semantic(&self, other: &Self) -> bool {
        let self_has_semantic = self.4.is_some() || self.3.is_some();
        let other_has_semantic = other.4.is_some() || other.3.is_some();
        match (self_has_semantic, other_has_semantic) {
            (false, true) => true,
            (true, false) => false,
            _ => (&other.4, &other.3, &other.2) < (&self.4, &self.3, &self.2),
        }
    }

    pub(super) fn should_adopt_facts(&self, other: &Self) -> bool {
        let facts_rank = |facts: &CallSiteIdentityFacts| {
            (
                facts.receiver_kind != "unknown",
                !facts.argument_identities.is_empty(),
                !facts.caller_parameter_identities.is_empty(),
            )
        };
        match facts_rank(&other.5).cmp(&facts_rank(&self.5)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                (
                    other.5.receiver_kind,
                    &other.5.argument_identities,
                    &other.5.caller_parameter_identities,
                ) < (
                    self.5.receiver_kind,
                    &self.5.argument_identities,
                    &self.5.caller_parameter_identities,
                )
            }
        }
    }

    /// Commutatively join producer-specific evidence across two `CallSiteValue`s
    /// sharing one canonical site identity (for example `call-sites-from` and
    /// `call-sites-to`). Binding status, receiver, and bound arguments move
    /// atomically so `Complete` is never paired with unbound actuals.
    fn merge_evidence(&mut self, other: Self) {
        debug_assert_eq!(self, &other, "call-site evidence merges by identity");
        let adopt_binding = self.should_adopt_binding(&other);
        let adopt_semantic = self.should_adopt_semantic(&other);
        let adopt_facts = self.should_adopt_facts(&other);
        let preserved_verdict = (self.10 == other.10
            && self.6 == other.6
            && self.7 == other.7
            && self.8 == other.8
            && self.9 == other.9
            && self.0.proof == other.0.proof)
            .then_some(self.10)
            .flatten();
        let CallSiteValue(
            other_site,
            other_binding,
            other_identity_id,
            other_program_point_id,
            other_site_id,
            other_facts,
            other_target,
            other_closure,
            other_revision,
            other_unique_dispatch,
            _,
        ) = other;
        self.8 = self.8.merge(other_revision);
        self.9 &= other_unique_dispatch;
        self.10 = preserved_verdict;

        // Atomic binding adoption: Complete beats Unavailable; break ties commutatively.
        if adopt_binding {
            self.1 = other_binding;
            self.0.receiver = other_site.receiver;
            self.0.arguments = other_site.arguments;
        }

        // Proof: Proven beats Unproven.
        if other_site.proof == UsageProof::Proven {
            self.0.proof = UsageProof::Proven;
        }
        // Callee range and call kind: commutative tie-break.
        if range_order_key(other_site.callee_range) < range_order_key(self.0.callee_range) {
            self.0.callee_range = other_site.callee_range;
        }
        if call_syntax_kind_rank(other_site.kind) < call_syntax_kind_rank(self.0.kind) {
            self.0.kind = other_site.kind;
        }

        // Semantic identity triple (.2, .3, .4): present beats absent; commutative tie-break.
        if adopt_semantic {
            self.2 = other_identity_id;
            self.3 = other_program_point_id;
            self.4 = other_site_id;
        }

        // Identity facts (.5): prefer populated over default; commutative tie-break.
        if adopt_facts {
            self.5 = other_facts;
        }

        // Target evidence (.6): Some beats None; join fields commutatively when both Some.
        match (&mut self.6, other_target) {
            (Some(existing), Some(candidate)) => existing.merge_evidence(candidate),
            (slot @ None, Some(candidate)) => *slot = Some(candidate),
            (_, None) => {}
        }

        // If the merged dispatch target is unsettled (unproven, partial, or
        // non-exhaustive), strip formal parameter names so a downstream
        // call-input by parameter name never turns an ambiguous candidate into
        // a false named-parameter match (matching pipeline.rs).
        if self.has_unsettled_target_evidence() {
            for argument in &mut self.0.arguments {
                argument.formal_name = None;
            }
        }

        // Closure provenance (.7): Some beats None; commutative tie-break when both Some.
        self.7 = merge_optional_ordered(self.7, other_closure, |closure| {
            (range_order_key(closure.range), closure.callback)
        });
    }
}

#[derive(Debug, Clone)]
enum ExpressionInput {
    Receiver,
    Parameter {
        /// The callee formal the expression binds to.
        index: usize,
        name: Option<String>,
        /// The written actual: its written position (`None` without a written
        /// argument list) and optional keyword.
        actual_written_position: Option<usize>,
        actual_name: Option<String>,
    },
}

impl PartialEq for ExpressionInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Receiver, Self::Receiver) => true,
            (
                Self::Parameter {
                    index: left_index,
                    actual_written_position: left_pos,
                    actual_name: left_actual,
                    ..
                },
                Self::Parameter {
                    index: right_index,
                    actual_written_position: right_pos,
                    actual_name: right_actual,
                    ..
                },
            ) => left_index == right_index && left_pos == right_pos && left_actual == right_actual,
            _ => false,
        }
    }
}

impl Eq for ExpressionInput {}

impl std::hash::Hash for ExpressionInput {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        if let Self::Parameter {
            index,
            actual_written_position,
            actual_name,
            ..
        } = self
        {
            index.hash(state);
            actual_written_position.hash(state);
            actual_name.hash(state);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExpressionSiteValue {
    call_site: CallSiteValue,
    range: Range,
    input: ExpressionInput,
}

impl ExpressionSiteValue {
    /// Commutatively join embedded call-site evidence and optional formal-name
    /// evidence across two `ExpressionSiteValue`s naming the same written input
    /// (#15124). Unsettled dispatch or either side withholding `name` keeps
    /// `name` absent so candidate formal names never leak across directions.
    fn merge_evidence(&mut self, other: Self) {
        debug_assert_eq!(self, &other, "expression-site evidence merges by identity");
        self.call_site.merge_evidence(other.call_site);
        if let (
            ExpressionInput::Parameter {
                name: left_name, ..
            },
            ExpressionInput::Parameter {
                name: right_name, ..
            },
        ) = (&mut self.input, other.input)
        {
            if self.call_site.has_unsettled_target_evidence() {
                *left_name = None;
            } else {
                match (left_name, right_name) {
                    (slot @ Some(_), None) => *slot = None,
                    (Some(existing), Some(candidate)) if candidate < *existing => {
                        *existing = candidate;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum JsxValueCoverage {
    Complete,
    Incomplete,
}

impl JsxValueCoverage {
    const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone)]
struct JsxAttributeValue {
    seed: Arc<SeedMatch>,
    value_node: u32,
    attribute_node: u32,
    element_identity: JsxElementIdentity,
    element_name: Option<String>,
    attribute_name: Option<String>,
    property_name: Option<String>,
    coverage: JsxValueCoverage,
    reason: Option<&'static str>,
    component: Option<CodeUnit>,
    attribute_target: Option<CodeUnit>,
}

impl JsxAttributeValue {
    fn ast_id(&self) -> String {
        crate::analyzer::structural::occurrence_rows::ast_id(
            self.seed.facts.source_identity(),
            self.value_node,
        )
    }

    fn id(&self) -> String {
        format!(
            "jsx_attribute_value:{}:{}",
            self.ast_id(),
            self.attribute_node
        )
    }
}

/// A source member's `member_form` and `trivial_property`, each unknown when
/// the declaration could not be classified.
type MemberForm = (Option<&'static str>, Option<bool>);

#[derive(Debug, Clone)]
struct ReceiverAnalysisValue {
    report: ReceiverQueryReport,
    capture: Option<String>,
    site_id: String,
    site_ast_id: Option<String>,
    /// The classification of each workspace member target, made by the
    /// member-targets step under the query budget; rendering only reads it.
    member_forms: Vec<(CodeUnit, MemberForm)>,
}

impl ReceiverAnalysisValue {
    fn retains_semantic_artifact(&self) -> bool {
        self.report
            .points_to
            .as_ref()
            .is_some_and(|result| !result.observations().is_empty())
    }

    fn member_form(&self, target: &ReceiverMemberTarget) -> MemberForm {
        let ReceiverMemberTarget::Workspace { member, .. } = target else {
            return (None, None);
        };
        self.member_forms
            .iter()
            .find(|(unit, _)| unit == member)
            .map_or((None, None), |(_, form)| *form)
    }
}

#[derive(Debug, Clone)]
struct ReceiverEvidenceValue {
    receiver: ReceiverAnalysisValue,
    id: String,
    parent_evidence_id: Option<String>,
    ordinal: usize,
    chain_hop: usize,
    value: ReceiverValue,
    factory: Option<CodeUnit>,
}

#[derive(Debug, Clone)]
struct PointsToCandidateValue {
    file: ProjectFile,
    language: Language,
    range: Range,
    id: String,
    site_id: String,
    program_point_id: Option<String>,
    candidate_index: usize,
    object_id: Option<String>,
    object_cardinality: Option<&'static str>,
    proof: &'static str,
    completeness: &'static str,
    coverage: &'static str,
}

/// Exact right-hand operand of one proven static member assignment.
#[derive(Debug, Clone)]
struct FieldWriteValue {
    seed: Arc<SeedMatch>,
    analysis: ReceiverAnalysisValue,
    target: ReceiverMemberTarget,
    assignment_node: u32,
    left_node: u32,
    receiver_node: u32,
    member_node: u32,
    rhs_node: u32,
}

impl FieldWriteValue {
    fn ast_id(&self, node: u32) -> String {
        crate::analyzer::structural::occurrence_rows::ast_id(
            self.seed.facts.source_identity(),
            node,
        )
    }

    fn assignment_ast_id(&self) -> String {
        self.ast_id(self.assignment_node)
    }

    fn rhs_ast_id(&self) -> String {
        self.ast_id(self.rhs_node)
    }

    fn id(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"bifrost.field_write_value.v1");
        hasher.update(self.assignment_ast_id().as_bytes());
        hasher.update(self.rhs_ast_id().as_bytes());
        hasher.update(
            self.target
                .receiver_identity_id()
                .expect("field-write targets retain an exact receiver identity")
                .as_bytes(),
        );
        hasher.update(self.target.member_identity_id().as_bytes());
        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
    }
}

/// One derived call-shape report shared by its outcome, group, and argument
/// pipeline rows. Group and argument values index into the shared report
/// instead of cloning row data per pipeline expansion.
#[derive(Debug, Clone)]
struct CallShapeValue {
    report: Arc<crate::analyzer::usages::call_shape::CallShapeReport>,
    /// The source-backed structural seed that owns this call shape, when the
    /// shape came through the ordinary query pipeline. Match-only relations
    /// can project a proven semantic filter back to this source row.
    seed: Option<Arc<SeedMatch>>,
    /// The normalized facts that produced `report`, retained so relations can
    /// inspect selected literal/type facts without reparsing source text.
    facts: Option<Arc<FileFacts>>,
    /// Exact external identity from the language resolver, independent of
    /// call-binding or semantic-model coverage.
    resolved_external_callee: Option<String>,
    fixed_array_invocation: Option<crate::analyzer::semantic::call_binding::FixedArrayInvocation>,
}

impl CallShapeValue {
    /// The exact source snapshot that produced the report, when retained.
    fn source(&self) -> Option<&str> {
        self.facts.as_deref().map(FileFacts::source)
    }
}

#[derive(Debug, Clone)]
struct CallArgumentGroupValue {
    shape: CallShapeValue,
    group_index: usize,
}

#[derive(Debug, Clone)]
struct CallArgumentValue {
    shape: CallShapeValue,
    argument_index: usize,
}

#[derive(Default)]
struct IndexedDeclarations {
    by_file: CaptureScopedMemo<HashMap<ProjectFile, BTreeSet<CodeUnit>>>,
    by_unit: CaptureScopedMemo<HashMap<CodeUnit, Option<DeclarationValue>>>,
    owner_by_member: CaptureScopedMemo<HashMap<CodeUnit, CodeUnit>>,
}

impl IndexedDeclarations {
    fn get(&mut self, analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<DeclarationValue> {
        let Self {
            by_file, by_unit, ..
        } = self;
        let attribution = memo_attribution(analyzer);
        by_file.read_mut(&attribution, |by_file| {
            by_unit.read_mut(&attribution, |by_unit| {
                if let Some(value) = by_unit.get(unit) {
                    return value.clone();
                }

                let value = if unit.is_synthetic() || unit.is_file_scope() {
                    None
                } else {
                    let declarations = by_file
                        .entry(unit.source().clone())
                        .or_insert_with(|| analyzer.declarations(unit.source()));
                    declarations.contains(unit).then(|| {
                        analyzer
                            .ranges_of(unit)
                            .into_iter()
                            .min_by_key(primary_range_key)
                            .map(|range| DeclarationValue::new(unit.clone(), range))
                    })?
                };
                by_unit.insert(unit.clone(), value.clone());
                value
            })
        })
    }

    fn record_owner(&mut self, analyzer: &dyn IAnalyzer, member: &CodeUnit, owner: &CodeUnit) {
        self.owner_by_member
            .read_mut(&memo_attribution(analyzer), |owners| {
                owners
                    .entry(member.clone())
                    .or_insert_with(|| owner.clone());
            });
    }

    fn owner_of(
        &mut self,
        analyzer: &dyn IAnalyzer,
        member: &CodeUnit,
        work: &mut usize,
        max_work: usize,
    ) -> (Option<DeclarationValue>, bool) {
        if let Some(owner) = self
            .owner_by_member
            .read(&memo_attribution(analyzer), |owners| {
                owners.get(member).cloned()
            })
        {
            if *work >= max_work {
                return (None, true);
            }
            *work += 1;
            return (self.get(analyzer, &owner), false);
        }

        let (owner, exhausted) = self
            .by_file
            .read_mut(&memo_attribution(analyzer), |by_file| {
                let declarations = by_file
                    .entry(member.source().clone())
                    .or_insert_with(|| analyzer.declarations(member.source()));
                let mut found = None;
                'owners: for candidate in declarations.iter() {
                    if *work >= max_work {
                        return (None, true);
                    }
                    *work += 1;
                    if !is_type_declaration(analyzer, candidate) {
                        continue;
                    }
                    for child in analyzer.direct_children(candidate) {
                        if *work >= max_work {
                            return (None, true);
                        }
                        *work += 1;
                        if &child == member {
                            found = Some(candidate.clone());
                            break 'owners;
                        }
                    }
                }
                (found, false)
            });
        if exhausted {
            return (None, true);
        }

        if let Some(owner) = owner {
            self.record_owner(analyzer, member, &owner);
            return (self.get(analyzer, &owner), false);
        }
        (None, false)
    }
}

/// The languages of the files one execution's seeds scan, under each seed
/// family's own selection rule (#14695): the structural seed scans each
/// provider's owned files, so an adopted include fragment counts under the
/// language that adopted it; the other families select analyzed files by
/// extension.
#[derive(Debug, Clone, Default)]
pub(super) struct ScannedLanguages {
    owned: HashSet<Language>,
    by_extension: HashSet<Language>,
}

impl ScannedLanguages {
    /// `owner` answers adoption when `files` is an explicit scope that may
    /// name files the analyzer never adopted; a file no extension claims
    /// counts under its adopting language only if the analyzer owns it, as
    /// structural seed selection admits it (`provider_scope_files`).
    pub(super) fn of(files: &[ProjectFile], owner: Option<&dyn IAnalyzer>) -> Self {
        Self {
            owned: files
                .iter()
                .filter(|file| {
                    owner.is_none_or(|owner| {
                        crate::analyzer::common::language_for_file(file) != Language::None
                            || owner.owns_source_file(file)
                    })
                })
                .map(crate::analyzer::languages::analyzed_file_language)
                .collect(),
            by_extension: files
                .iter()
                .map(crate::analyzer::common::language_for_file)
                .collect(),
        }
    }

    /// Whether a seed of `language` scans some file, for a structural seed or
    /// for another family.
    pub(super) fn contains(&self, language: Language, structural: bool) -> bool {
        if structural {
            self.owned.contains(&language)
        } else {
            self.by_extension.contains(&language)
        }
    }
}

fn record_render_source_read(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    blob: Option<git2::Oid>,
) -> bool {
    match blob {
        Some(blob) => {
            let Some(variant) = analyzer.selected_parse_variant(file) else {
                return false;
            };
            analyzer.record_read(crate::analyzer::ReadKey::file(
                // Keyed by the owning analyzer, as the changed facts hold the
                // blob of an adopted include fragment (#14695).
                crate::analyzer::languages::analyzed_file_language(file),
                rel_path_string(file),
                blob,
                variant,
            ));
        }
        None => analyzer.record_unattributed_read(),
    }
    true
}

fn primary_range_key(range: &Range) -> (usize, usize, usize, usize) {
    (
        range.start_line,
        range.start_byte,
        range.end_line,
        range.end_byte,
    )
}

struct PipelineExpansion {
    call_path_evidence: Option<CallPathEvidence>,
    value: PipelineValue,
    trace: Vec<(PipelineTraceValue, Option<PipelineVia>)>,
    budgeted: bool,
}

#[derive(Debug, Clone)]
struct ResultSubjectUseValue {
    row: CodeQueryResultSubjectUse,
    assignment_conversions: Vec<crate::analyzer::JavaLocalAssignmentEvidence>,
    file: ProjectFile,
}

#[derive(Debug, Clone)]
enum PipelineValue {
    Pair(BudgetedArc<PipelinePair>),
    StructuralMatch(Arc<SeedMatch>),
    Declaration(DeclarationValue),
    Semantic(SemanticPipelineValue),
    File(ProjectFile),
    ReferenceSite(Box<ReferenceSiteValue>),
    CallSite(Box<CallSiteValue>),
    ExpressionSite(Box<ExpressionSiteValue>),
    JsxAttributeValue(Box<JsxAttributeValue>),
    ReceiverAnalysis(Box<ReceiverAnalysisValue>),
    MemberTargetAnalysis(Box<ReceiverAnalysisValue>),
    ReceiverOutcome(Box<ReceiverAnalysisValue>),
    ReceiverEvidence(Box<ReceiverEvidenceValue>),
    PointsToCandidate(Box<PointsToCandidateValue>),
    FieldWriteValue(Box<FieldWriteValue>),
    RuntimeKeyedReadValue(Box<RuntimeKeyedReadValue>),
    CallShape(CallShapeValue),
    CallArgumentGroup(CallArgumentGroupValue),
    CallArgument(CallArgumentValue),
    CallBinding(Box<CallBindingValue>),
    CallEffect(Box<CallEffectValue>),
    CallResultContract(Box<CallResultContractValue>),
    CallResultObligation(Box<CallResultObligationValue>),
    ResultSubjectUse(Box<ResultSubjectUseValue>),
    ResultContractUse(Box<ResultContractUseValue>),
    ResultContractFailureUse(Box<ResultContractFailureUseValue>),
    NilnessOperation(Box<NilnessOperationValue>),
    SwitchCoverage(Box<SwitchCoverageValue>),
    AssignmentRelation(Box<AssignmentRelationValue>),
    ClassSetRow(Box<ClassSetRowValue>),
    AbsentMemberFinding(Box<AbsentMemberFindingValue>),
    DetachedTaskTransfer(Box<DetachedTaskTransferValue>),
    ProcedureEffect(Box<ProcedureEffectValue>),
    CallableSignature(Box<CallableSignatureValue>),
    LiteralOccurrence(Box<LiteralOccurrenceValue>),
    CallableMetrics(Box<CallableMetricsValue>),
    SignatureParameter(Box<SignatureParameterValue>),
    DecoratedParameter(Box<DecoratedParameterValue>),
    CallableApplicability(Box<CallableApplicabilityValue>),
    OverloadSelection(Box<OverloadSelectionValue>),
    MemberSelection(MemberSelectionValue),
    DispatchOutcome(Box<DispatchSiteValue>),
    DispatchTarget(Box<DispatchTargetValue>),
    MemberFamily(Box<MemberFamilyValue>),
    MemberFamilyEdge(Box<MemberFamilyEdgeValue>),
    PythonHierarchyFact(Box<PythonHierarchyFactValue>),
    Occurrence(OccurrenceValue),
    LexicalScope(ScopeValue),
    Binding(BindingValue),
    ResolutionCandidate(Box<CandidateValue>),
    CandidateHop(Box<CandidateHopValue>),
    GenerationSite(materialization::GenerationSiteValue),
    Export(materialization::ExportValue),
    DeclarationState(materialization::DeclarationStateValue),
    ReferenceEdge(Box<EdgeValue>),
    StateEvent(Box<StateEventValue>),
    BindingInitializerCall(Box<BindingInitializerCallValue>),
    FieldWrite(Box<field_access::FieldAccessValue<CodeQueryFieldWrite>>),
    FieldRead(Box<field_access::FieldAccessValue<CodeQueryFieldRead>>),
    FlowRelation(Box<FlowRelationValue>),
    ControlRelation(BudgetedArc<ControlRelationValue>),
    BranchRelation(Box<BranchRelationValue>),
    #[allow(dead_code, reason = "Slice 1 execution is a stub")]
    GuardedPath(Box<GuardedPathValue>),
    ContractCase(Box<ContractCaseValue>),
    ValueTransfer(Box<ValueTransferValue>),
    LoopRelation(Box<LoopRelationValue>),
    Directive(BudgetedArc<DirectiveValue>),
    CppExpression(Box<CppExpressionValue>),
    FailureHandlerState(Box<FailureHandlerStateValue>),
    StatementReachability(Box<StatementReachabilityValue>),
    PendingCleanupFlow(Box<PendingCleanupFlowValue>),
    PythonRuleFact(Box<PythonRuleFactValue>),
    Guard(Box<GuardValue>),
    LockHeld(Box<LockHeldValue>),
    SourceSet(Box<TopologyEntityValue>),
    BuildTarget(Box<TopologyEntityValue>),
    FileTargetOwnership(Box<FileTargetOwnershipValue>),
    TopologyEdge(Box<TopologyEdgeValue>),
    BuildConfiguration(Box<build_configuration_rows::BuildConfigurationValue>),
    RewritePath(Box<RewritePathValue>),
    QualifiedPath(PathValue),
    PathSegment(SegmentValue),
    ConfigurationFact(ConfigurationFactValue),
    CrossDomain(Box<CrossDomainValue>),
    DependencyEvidence(DependencyEvidenceValue),
}

/// One member-selection summary computed from the production resolver's own
/// candidate trace for one reference occurrence. `completeness` is `None`
/// exactly when the traced file recorded no candidate trace for the row.
#[derive(Debug, Clone)]
struct MemberSelectionValue {
    occurrence: Arc<OccurrenceRow>,
    selected: usize,
    candidates: usize,
    completeness: Option<crate::analyzer::usages::get_definition::trace::TraceCompleteness>,
}

/// One runtime keyed-read endpoint or terminal typed limitation row.
#[derive(Debug, Clone)]
struct RuntimeKeyedReadValue {
    file: ProjectFile,
    range: Range,
    endpoint: Option<crate::analyzer::semantic::RuntimeKeyedReadEndpoint>,
    limitations: Vec<crate::analyzer::semantic::RuntimeReadLimitation>,
    conclusive_exclusion: bool,
    ordinal: usize,
}

impl RuntimeKeyedReadValue {
    fn id(&self) -> String {
        let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.runtime_keyed_read.v1");
        digest.push(rel_path_string(&self.file).as_bytes());
        digest.push(&self.range.start_byte.to_le_bytes());
        digest.push(&self.range.end_byte.to_le_bytes());
        digest.push(&self.ordinal.to_le_bytes());
        if let Some(endpoint) = &self.endpoint {
            digest.push(endpoint.runtime.as_bytes());
            digest.push(endpoint.global.as_bytes());
            digest.push(endpoint.container.as_bytes());
            digest.push(endpoint.exposure_id.as_bytes());
            digest.push(endpoint.behavior_id.as_bytes());
            digest.push(endpoint.refinement_identity.to_string().as_bytes());
        }
        digest.finish().to_string()
    }

    fn key_kind(&self) -> &'static str {
        match self.endpoint.as_ref().map(|endpoint| &endpoint.key) {
            Some(crate::analyzer::semantic::RuntimeAccessKey::Property(_)) => "property",
            Some(crate::analyzer::semantic::RuntimeAccessKey::Index(_)) => "index",
            None => "unknown",
        }
    }

    fn source_origin(&self) -> &'static str {
        match self
            .endpoint
            .as_ref()
            .map(|endpoint| endpoint.source_origin)
        {
            Some(crate::analyzer::semantic::RuntimeReadSourceOrigin::PristineRuntimeInput) => {
                "pristine_runtime_input"
            }
            Some(crate::analyzer::semantic::RuntimeReadSourceOrigin::Mutated) => "mutated",
            Some(crate::analyzer::semantic::RuntimeReadSourceOrigin::Indeterminate) | None => {
                "indeterminate"
            }
        }
    }

    fn outcome(&self) -> &'static str {
        if self.endpoint.is_some() {
            "endpoint"
        } else if self.conclusive_exclusion {
            "conclusive_exclusion"
        } else {
            "incomplete"
        }
    }
}

impl MemberSelectionValue {
    fn stable_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"bifrost.member_selection.v1");
        hasher.update(self.occurrence.ast_id().as_bytes());
        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
    }
}

#[derive(Debug, Clone)]
enum SemanticPipelineValue {
    Procedure(Box<SemanticProcedureValue>),
    ProcedureReference(Box<semantic::SemanticProcedureReferenceValue>),
    ProgramPoint(Box<SemanticProgramPointValue>),
    ProgramPointReference(Box<semantic::SemanticProgramPointReferenceValue>),
    ControlEdge(Box<SemanticControlEdgeValue>),
    ControlEdgeReference(Box<semantic::SemanticControlEdgeReferenceValue>),
    CallResult(Box<SemanticCallResultValue>),
    TypestateFinding(Box<SemanticTypestateFindingValue>),
    TypestateWitness(Box<SemanticTypestateWitnessValue>),
    FlowEndpoint(Box<SemanticFlowEndpointValue>),
    FlowWitness(Box<SemanticFlowWitnessValue>),
    AbsentMemberWitness(Box<AbsentMemberWitnessValue>),
    TaintFinding(Box<SemanticTaintFindingValue>),
    RustMarkerImpl(Box<RustMarkerImplValue>),
    RustPointerFinding(Box<RustPointerFindingValue>),
}

struct DetailedSemanticProjection<'a> {
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: &'a ProjectFile,
    byte_span: std::ops::Range<usize>,
    display_range: CodeQueryRange,
    language: &'static str,
    stable_id: String,
}

/// Where a seed row sits, for counting candidate sites.
///
/// This is deliberately coarser than [`PipelineKey`]: a binding row carries
/// whether it is shadowed and where it was reached from, and an occurrence row
/// carries its role, so one site can emit several rows with distinct keys. Every
/// variant but `Fact` names the file, so the sites of two seed files are
/// disjoint and the counts of per-file units add up to the whole execution's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SeedSite {
    /// A syntax node of a file: structural matches, occurrences, paths.
    Node(ProjectFile, u32),
    /// A numbered row of one family in a file: scopes, bindings, generation
    /// sites and exports.
    Indexed(ProjectFile, SeedFamily, usize),
    /// A row whose family has no file-local position. Such a seed is whole-plan
    /// only, so it is never split across units. Boxed because a pipeline key is
    /// large and a census holds one site per candidate.
    Fact(Box<PipelineKey>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SeedFamily {
    Scope,
    Binding,
    GenerationSite,
    Export,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
// Rows whose identity is a content-derived id (call shapes and the rows
// derived from them, receiver, dispatch, overload and literal rows) carry
// the file they were materialized from: byte-identical files share those
// ids, and their rows must not merge (#15052).
enum PipelineKey {
    Pair(Box<[PipelineKey; 2]>),
    StructuralMatch(ProjectFile, u32, Option<Range>),
    Declaration(DeclarationValue),
    Semantic(SemanticPipelineKey),
    File(ProjectFile),
    ReferenceSite(ReferenceSiteValue),
    CallSite(CallSiteValue),
    ExpressionSite(ExpressionSiteValue),
    JsxAttributeValue(String),
    ReceiverAnalysis(ReceiverQueryOperation, ProjectFile, Range),
    MemberTargetAnalysis(ReceiverQueryOperation, ProjectFile, Range),
    ReceiverOutcome(ProjectFile, String),
    ReceiverEvidence(ProjectFile, String),
    PointsToCandidate(ProjectFile, String),
    FieldWriteValue(ProjectFile, String),
    RuntimeKeyedReadValue(String),
    CallShape(ProjectFile, String),
    CallArgumentGroup(ProjectFile, String),
    CallArgument(ProjectFile, String),
    CallBinding(ProjectFile, String),
    CallEffect(ProjectFile, String),
    CallResultContract(ProjectFile, String),
    CallResultObligation(ProjectFile, String),
    ResultSubjectUse(String),
    ResultContractUse(String),
    ResultContractFailureUse(String),
    NilnessOperation(String),
    SwitchCoverage(String),
    AssignmentRelation(String),
    ClassSetRow(String),
    AbsentMemberFinding(String),
    DetachedTaskTransfer(String),
    ProcedureEffect(String),
    CallableSignature(String),
    LiteralOccurrence(ProjectFile, String),
    CallableMetrics(String),
    SignatureParameter(String),
    DecoratedParameter(String),
    CallableApplicability(ProjectFile, String),
    OverloadSelection(ProjectFile, String),
    MemberSelection(ProjectFile, String),
    DispatchOutcome(ProjectFile, String),
    DispatchTarget(ProjectFile, String, String),
    MemberFamily(String),
    MemberFamilyEdge(String),
    PythonHierarchyFact(String),
    Occurrence(OccurrenceKey),
    LexicalScope(ScopeKey),
    Binding(BindingKey),
    ResolutionCandidate(CandidateKey),
    CandidateHop(CandidateHopKey),
    GenerationSite(materialization::GenerationSiteKey),
    Export(materialization::ExportKey),
    DeclarationState(materialization::DeclarationStateKey),
    ReferenceEdge(EdgeKey),
    StateEvent(StateEventKey),
    BindingInitializerCall(String),
    FieldWrite(String),
    FieldRead(String),
    FlowRelation(FlowRelationKey),
    ControlRelation(ControlRelationKey),
    BranchRelation(ProjectFile, String),
    GuardedPath(String),
    ContractCase(String),
    ValueTransfer(String),
    LoopRelation(String),
    Directive(String),
    CppExpression(String),
    FailureHandlerState(ProjectFile, String),
    StatementReachability(String),
    PendingCleanupFlow(String),
    PythonRuleFact(ProjectFile, String),
    Guard(GuardKey),
    LockHeld(String),
    SourceSet(TopologyEntityKey),
    BuildTarget(TopologyEntityKey),
    FileTargetOwnership(String, String),
    TopologyEdge(TopologyEdgeKey),
    BuildConfiguration(String),
    RewritePath(RewritePathKey),
    QualifiedPath(PathKey),
    PathSegment(SegmentKey),
    ConfigurationFact(ConfigurationFactKey),
    CrossDomain(Box<CrossDomainKey>),
    DependencyEvidence(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SemanticPipelineKey {
    ProgramPointReference(String),
    ControlEdgeReference(String),
    ProcedureReference(Box<crate::analyzer::semantic::SemanticProcedureReference>),
    Procedure(crate::analyzer::semantic::ProcedureHandle),
    ProgramPoint(crate::analyzer::semantic::ProgramPointHandle),
    ControlEdge(crate::analyzer::semantic::ControlEdgeHandle),
    CallResult(String),
    TypestateFinding(String),
    TypestateWitness(String),
    FlowEndpoint(String),
    FlowWitness(String),
    AbsentMemberWitness(String),
    TaintFinding(String),
    RustMarkerImpl(String),
    RustPointerFinding(String),
}

impl PipelineValue {
    /// Absent-member rows with the same identity can carry different root
    /// evidence. A union or deduplicating render keeps the first row, so merge
    /// the evidence here to keep whole and sliced queries consistent.
    fn merge_evidence(
        &mut self,
        other: Self,
        reservation: &mut MemoryReservation,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), MemoryBudgetExceeded> {
        match (self, other) {
            (Self::Pair(value), Self::Pair(other)) => {
                *value = merge_pair_evidence(value, &other, false, reservation, seed_cache)?;
            }
            (
                Self::Semantic(SemanticPipelineValue::FlowEndpoint(value)),
                Self::Semantic(SemanticPipelineValue::FlowEndpoint(other)),
            ) => {
                value.merge_evidence(*other);
            }
            (Self::AbsentMemberFinding(value), Self::AbsentMemberFinding(other)) => {
                value.merge_evidence(*other);
            }
            (Self::CallSite(value), Self::CallSite(other)) => {
                value.merge_evidence(*other);
            }
            (Self::ExpressionSite(value), Self::ExpressionSite(other)) => {
                value.merge_evidence(*other);
            }
            (Self::CallBinding(value), Self::CallBinding(other)) => {
                value.site.possible_runtime_target |= other.site.possible_runtime_target;
            }
            // One branch that selects the match structurally makes it a fact,
            // whichever branch came first.
            (Self::StructuralMatch(value), Self::StructuralMatch(other)) => {
                let fact_match =
                    &mut SeedMatch::make_mut_charged(value, reservation, seed_cache)?.fact_match;
                if other.fact_match.heuristic.is_none() {
                    fact_match.heuristic = None;
                }
                fact_match
                    .selected_pattern_source
                    .merge(&other.fact_match.selected_pattern_source);
            }
            _ => {}
        }
        Ok(())
    }

    /// Merge one contribution into an intersection survivor. Intersections and
    /// differences are never sliced, so a declaration survivor may adopt the
    /// exact structural leaf kind the other spelling proved, including for
    /// declarations embedded in a reference site, without diverging from a
    /// per-seed-file merge; every other value family then
    /// falls back to the ordinary set merge.
    fn merge_intersect_evidence(
        &mut self,
        other: Self,
        reservation: &mut MemoryReservation,
        seed_cache: &mut SeedMemo,
    ) -> Result<(), MemoryBudgetExceeded> {
        let other = match (&mut *self, other) {
            (Self::Pair(value), Self::Pair(other)) => {
                *value = merge_pair_evidence(value, &other, true, reservation, seed_cache)?;
                return Ok(());
            }
            (
                Self::Semantic(SemanticPipelineValue::FlowEndpoint(value)),
                Self::Semantic(SemanticPipelineValue::FlowEndpoint(other)),
            ) => {
                // Both branches established the same existential pair. Their
                // paths are alternatives, not a conjunctive witness.
                value.merge_evidence(*other);
                return Ok(());
            }
            (Self::Declaration(value), Self::Declaration(other)) => {
                value.merge_structural_kind(other);
                return Ok(());
            }
            // Every branch must hold, so a heuristic branch leaves the
            // survivor a guess.
            (Self::StructuralMatch(value), Self::StructuralMatch(other)) => {
                let fact_match =
                    &mut SeedMatch::make_mut_charged(value, reservation, seed_cache)?.fact_match;
                if fact_match.heuristic.is_none() && other.fact_match.heuristic.is_some() {
                    fact_match.heuristic = other.fact_match.heuristic;
                }
                fact_match
                    .selected_pattern_source
                    .merge(&other.fact_match.selected_pattern_source);
                return Ok(());
            }
            (Self::ReferenceSite(value), Self::ReferenceSite(other)) => {
                debug_assert_eq!(value, &other, "reference evidence merges by identity");
                value.target.merge_structural_kind(other.target);
                match (&mut value.enclosing, other.enclosing) {
                    (Some(value), Some(other)) => value.merge_structural_kind(other),
                    (None, None) => {}
                    _ => unreachable!("equal reference sites have equal enclosing presence"),
                }
                return Ok(());
            }
            (_, other) => other,
        };
        self.merge_evidence(other, reservation, seed_cache)
    }

    /// The site a seed emitted this row at. Only seed leaves call this.
    fn seed_site(&self) -> SeedSite {
        match self {
            Self::StructuralMatch(seed) => SeedSite::Node(seed.file.clone(), seed.fact_match.node),
            Self::Occurrence(value) => {
                let key = value.key();
                SeedSite::Node(key.file, key.node)
            }
            Self::QualifiedPath(value) => {
                let key = value.key();
                SeedSite::Node(key.file, key.terminal_node)
            }
            Self::LexicalScope(value) => {
                let key = value.key();
                SeedSite::Indexed(
                    key.file,
                    SeedFamily::Scope,
                    usize::try_from(key.index).expect("a scope index fits in usize"),
                )
            }
            Self::Binding(value) => {
                let key = value.key();
                SeedSite::Indexed(key.file, SeedFamily::Binding, key.index)
            }
            Self::GenerationSite(value) => {
                let key = value.key();
                SeedSite::Indexed(key.file, SeedFamily::GenerationSite, key.index)
            }
            Self::Export(value) => {
                let key = value.key();
                SeedSite::Indexed(key.file, SeedFamily::Export, key.index)
            }
            other => SeedSite::Fact(Box::new(other.key())),
        }
    }

    /// The file a content-keyed row was materialized from: the file half of
    /// its pipeline key (see `PipelineKey`).
    fn content_keyed_file(&self) -> &ProjectFile {
        terminal_source_file(self).expect("a content-keyed row records the file it came from")
    }

    fn key(&self) -> PipelineKey {
        match self {
            Self::Pair(pair) => {
                PipelineKey::Pair(Box::new([pair.left.value.key(), pair.right.value.key()]))
            }
            Self::StructuralMatch(seed) => {
                let native = seed.facts.node(seed.fact_match.node).range;
                let effective = seed.fact_match.effective_range(&seed.facts);
                PipelineKey::StructuralMatch(
                    seed.file.clone(),
                    seed.fact_match.node,
                    (effective != native).then_some(effective),
                )
            }
            Self::Declaration(declaration) => PipelineKey::Declaration(declaration.clone()),
            Self::Semantic(value) => PipelineKey::Semantic(value.key()),
            Self::File(file) => PipelineKey::File(file.clone()),
            Self::ReferenceSite(site) => PipelineKey::ReferenceSite(site.as_ref().clone()),
            Self::CallSite(site) => PipelineKey::CallSite(site.as_ref().clone()),
            Self::ExpressionSite(site) => PipelineKey::ExpressionSite(site.as_ref().clone()),
            Self::JsxAttributeValue(value) => PipelineKey::JsxAttributeValue(value.id()),
            Self::ReceiverAnalysis(value) => PipelineKey::ReceiverAnalysis(
                value.report.operation,
                value.report.site.file.clone(),
                value.report.site.range,
            ),
            Self::MemberTargetAnalysis(value) => PipelineKey::MemberTargetAnalysis(
                value.report.operation,
                value.report.site.file.clone(),
                value.report.site.range,
            ),
            Self::ReceiverOutcome(value) => PipelineKey::ReceiverOutcome(
                self.content_keyed_file().clone(),
                value.site_id.clone(),
            ),
            Self::ReceiverEvidence(value) => {
                PipelineKey::ReceiverEvidence(self.content_keyed_file().clone(), value.id.clone())
            }
            Self::PointsToCandidate(value) => {
                PipelineKey::PointsToCandidate(self.content_keyed_file().clone(), value.id.clone())
            }
            Self::FieldWriteValue(value) => {
                PipelineKey::FieldWriteValue(self.content_keyed_file().clone(), value.id())
            }
            Self::RuntimeKeyedReadValue(value) => PipelineKey::RuntimeKeyedReadValue(value.id()),
            Self::CallShape(value) => PipelineKey::CallShape(
                self.content_keyed_file().clone(),
                value.report.outcome.site_id.clone(),
            ),
            Self::CallArgumentGroup(value) => PipelineKey::CallArgumentGroup(
                self.content_keyed_file().clone(),
                value.shape.report.groups[value.group_index].id.clone(),
            ),
            Self::CallArgument(value) => PipelineKey::CallArgument(
                self.content_keyed_file().clone(),
                value.shape.report.arguments[value.argument_index]
                    .id
                    .clone(),
            ),
            Self::CallBinding(value) => {
                PipelineKey::CallBinding(self.content_keyed_file().clone(), value.row().id.clone())
            }
            Self::CallEffect(value) => {
                PipelineKey::CallEffect(self.content_keyed_file().clone(), value.row().id.clone())
            }
            Self::CallResultContract(value) => {
                PipelineKey::CallResultContract(self.content_keyed_file().clone(), value.id.clone())
            }
            Self::CallResultObligation(value) => PipelineKey::CallResultObligation(
                self.content_keyed_file().clone(),
                value.id.clone(),
            ),
            Self::ResultSubjectUse(value) => PipelineKey::ResultSubjectUse(value.row.id.clone()),
            Self::ResultContractUse(value) => PipelineKey::ResultContractUse(value.id.clone()),
            Self::ResultContractFailureUse(value) => {
                PipelineKey::ResultContractFailureUse(value.id.clone())
            }
            Self::NilnessOperation(value) => PipelineKey::NilnessOperation(value.id.clone()),
            Self::SwitchCoverage(value) => PipelineKey::SwitchCoverage(value.id.clone()),
            Self::AssignmentRelation(value) => PipelineKey::AssignmentRelation(value.id.clone()),
            Self::ClassSetRow(value) => PipelineKey::ClassSetRow(value.id.clone()),
            Self::AbsentMemberFinding(value) => PipelineKey::AbsentMemberFinding(value.id.clone()),
            Self::DetachedTaskTransfer(value) => {
                PipelineKey::DetachedTaskTransfer(value.id.clone())
            }
            Self::ProcedureEffect(value) => PipelineKey::ProcedureEffect(value.row().id.clone()),
            Self::CallableSignature(value) => {
                PipelineKey::CallableSignature(value.report.signature.id.clone())
            }
            Self::LiteralOccurrence(value) => PipelineKey::LiteralOccurrence(
                self.content_keyed_file().clone(),
                value.row.id.clone(),
            ),
            Self::CallableMetrics(value) => {
                PipelineKey::CallableMetrics(value.declaration.site_id())
            }
            Self::SignatureParameter(value) => {
                PipelineKey::SignatureParameter(value.row().id.clone())
            }
            Self::DecoratedParameter(value) => {
                PipelineKey::DecoratedParameter(value.id().to_string())
            }
            Self::CallableApplicability(value) => PipelineKey::CallableApplicability(
                self.content_keyed_file().clone(),
                value.row().id.clone(),
            ),
            Self::OverloadSelection(value) => PipelineKey::OverloadSelection(
                self.content_keyed_file().clone(),
                value.row().id.clone(),
            ),
            Self::MemberSelection(value) => PipelineKey::MemberSelection(
                self.content_keyed_file().clone(),
                value.occurrence.ast_id(),
            ),
            Self::DispatchOutcome(value) => PipelineKey::DispatchOutcome(
                self.content_keyed_file().clone(),
                value.site_id.clone(),
            ),
            Self::DispatchTarget(value) => PipelineKey::DispatchTarget(
                self.content_keyed_file().clone(),
                value.id(),
                value.root_id.clone(),
            ),
            Self::MemberFamily(value) => PipelineKey::MemberFamily(value.id()),
            Self::MemberFamilyEdge(value) => PipelineKey::MemberFamilyEdge(value.id()),
            Self::PythonHierarchyFact(value) => PipelineKey::PythonHierarchyFact(value.id()),
            Self::Occurrence(value) => PipelineKey::Occurrence(value.key()),
            Self::LexicalScope(value) => PipelineKey::LexicalScope(value.key()),
            Self::GenerationSite(value) => PipelineKey::GenerationSite(value.key()),
            Self::Export(value) => PipelineKey::Export(value.key()),
            Self::DeclarationState(value) => PipelineKey::DeclarationState(value.key()),
            Self::Binding(value) => PipelineKey::Binding(value.key()),
            Self::ResolutionCandidate(value) => PipelineKey::ResolutionCandidate(value.key()),
            Self::CandidateHop(value) => PipelineKey::CandidateHop(value.key()),
            Self::ReferenceEdge(value) => PipelineKey::ReferenceEdge(value.key()),
            Self::StateEvent(value) => PipelineKey::StateEvent(value.key()),
            Self::BindingInitializerCall(value) => {
                PipelineKey::BindingInitializerCall(value.row.id.clone())
            }
            Self::FieldWrite(value) => PipelineKey::FieldWrite(value.row.id.clone()),
            Self::FieldRead(value) => PipelineKey::FieldRead(value.row.id.clone()),
            Self::FlowRelation(value) => PipelineKey::FlowRelation(value.key()),
            Self::ControlRelation(value) => PipelineKey::ControlRelation(value.key()),
            Self::BranchRelation(value) => {
                PipelineKey::BranchRelation(value.file.clone(), value.key())
            }
            Self::GuardedPath(value) => PipelineKey::GuardedPath(value.row.path_id.clone()),
            Self::ContractCase(value) => PipelineKey::ContractCase(value.row.case_id.clone()),
            Self::ValueTransfer(value) => PipelineKey::ValueTransfer(value.row.transfer_id.clone()),
            Self::LoopRelation(value) => PipelineKey::LoopRelation(value.row.id.clone()),
            Self::Directive(value) => PipelineKey::Directive(value.row.id.clone()),
            Self::CppExpression(value) => PipelineKey::CppExpression(value.row.id.clone()),
            Self::FailureHandlerState(value) => {
                PipelineKey::FailureHandlerState(value.file.clone(), value.key())
            }
            Self::StatementReachability(value) => {
                PipelineKey::StatementReachability(value.row.id.clone())
            }
            Self::PendingCleanupFlow(value) => {
                PipelineKey::PendingCleanupFlow(value.row.id.clone())
            }
            Self::PythonRuleFact(value) => {
                PipelineKey::PythonRuleFact(value.file.clone(), value.row.id.clone())
            }
            Self::Guard(value) => PipelineKey::Guard(value.key()),
            Self::LockHeld(value) => PipelineKey::LockHeld(value.row.id.clone()),
            Self::SourceSet(value) => PipelineKey::SourceSet(value.key()),
            Self::BuildTarget(value) => PipelineKey::BuildTarget(value.key()),
            Self::FileTargetOwnership(value) => PipelineKey::FileTargetOwnership(
                value.row.path.clone(),
                value.row.target_id.clone(),
            ),
            Self::TopologyEdge(value) => PipelineKey::TopologyEdge(value.key()),
            Self::BuildConfiguration(value) => PipelineKey::BuildConfiguration(value.key()),
            Self::RewritePath(value) => PipelineKey::RewritePath(value.key()),
            Self::QualifiedPath(value) => PipelineKey::QualifiedPath(value.key()),
            Self::PathSegment(value) => PipelineKey::PathSegment(value.key()),
            Self::DependencyEvidence(value) => PipelineKey::DependencyEvidence(value.row.id()),
            Self::ConfigurationFact(value) => PipelineKey::ConfigurationFact(value.key()),
            Self::CrossDomain(value) => PipelineKey::CrossDomain(Box::new(value.key())),
        }
    }

    fn set_difference_key(&self) -> PipelineKey {
        match self {
            Self::Binding(value) => PipelineKey::Binding(value.set_difference_key()),
            _ => self.key(),
        }
    }
}

impl SemanticPipelineValue {
    fn key(&self) -> SemanticPipelineKey {
        match self {
            Self::Procedure(procedure) => SemanticPipelineKey::Procedure(procedure.handle.clone()),
            Self::ProcedureReference(value) => SemanticPipelineKey::ProcedureReference(Box::new(
                crate::analyzer::semantic::SemanticProcedureReference {
                    key: value.key.clone(),
                    locator: value.locator.clone(),
                },
            )),
            Self::ProgramPoint(point) => SemanticPipelineKey::ProgramPoint(point.handle.clone()),
            Self::ProgramPointReference(value) => {
                SemanticPipelineKey::ProgramPointReference(value.public.id.clone())
            }
            Self::ControlEdge(edge) => SemanticPipelineKey::ControlEdge(edge.handle.clone()),
            Self::ControlEdgeReference(value) => {
                SemanticPipelineKey::ControlEdgeReference(value.public.id.clone())
            }
            Self::CallResult(result) => SemanticPipelineKey::CallResult(result.id()),
            Self::TypestateFinding(finding) => {
                SemanticPipelineKey::TypestateFinding(finding.key().to_string())
            }
            Self::TypestateWitness(witness) => {
                SemanticPipelineKey::TypestateWitness(witness.key().to_string())
            }
            Self::FlowEndpoint(endpoint) => {
                SemanticPipelineKey::FlowEndpoint(endpoint.key().to_string())
            }
            Self::FlowWitness(witness) => {
                SemanticPipelineKey::FlowWitness(witness.key().to_string())
            }
            Self::AbsentMemberWitness(witness) => {
                SemanticPipelineKey::AbsentMemberWitness(witness.key().to_string())
            }
            Self::TaintFinding(finding) => {
                SemanticPipelineKey::TaintFinding(finding.key().to_string())
            }
            Self::RustMarkerImpl(finding) => {
                SemanticPipelineKey::RustMarkerImpl(finding.row.id.clone())
            }
            Self::RustPointerFinding(finding) => {
                SemanticPipelineKey::RustPointerFinding(finding.row.id.clone())
            }
        }
    }

    fn file(&self) -> &ProjectFile {
        match self {
            Self::Procedure(value) => value.file(),
            Self::ProcedureReference(value) => &value.file,
            Self::ProgramPoint(value) => value.file(),
            Self::ProgramPointReference(value) => &value.procedure.file,
            Self::ControlEdge(value) => value.file(),
            Self::ControlEdgeReference(value) => &value.procedure.file,
            Self::CallResult(value) => value.file(),
            Self::TypestateFinding(value) => value.file(),
            Self::TypestateWitness(value) => value.file(),
            Self::FlowEndpoint(value) => value.file(),
            Self::FlowWitness(value) => value.file(),
            Self::AbsentMemberWitness(value) => value.file(),
            Self::TaintFinding(value) => value.file(),
            Self::RustMarkerImpl(value) => &value.file,
            Self::RustPointerFinding(value) => &value.file,
        }
    }

    fn public_result(self) -> CodeQueryResultValue {
        match self {
            Self::ProcedureReference(value) => CodeQueryResultValue::Procedure {
                value: value.public,
            },
            Self::Procedure(value) => CodeQueryResultValue::Procedure {
                value: value.public(),
            },
            Self::ProgramPointReference(value) => CodeQueryResultValue::ProgramPoint {
                value: value.public,
            },
            Self::ProgramPoint(value) => CodeQueryResultValue::ProgramPoint {
                value: value.public(),
            },
            Self::ControlEdgeReference(value) => CodeQueryResultValue::ControlEdge {
                value: Box::new(value.public),
            },
            Self::ControlEdge(value) => CodeQueryResultValue::ControlEdge {
                value: Box::new(value.public()),
            },
            Self::CallResult(value) => CodeQueryResultValue::CallResult {
                value: Box::new(value.public()),
            },
            Self::TypestateFinding(value) => CodeQueryResultValue::TypestateFinding {
                value: Box::new(value.public),
            },
            Self::TypestateWitness(value) => CodeQueryResultValue::TypestateWitness {
                value: Box::new(value.public),
            },
            Self::FlowEndpoint(value) => CodeQueryResultValue::FlowEndpoint {
                value: Box::new(value.public),
            },
            Self::FlowWitness(value) => CodeQueryResultValue::FlowWitness {
                value: Box::new(value.public),
            },
            Self::AbsentMemberWitness(value) => CodeQueryResultValue::AbsentMemberWitness {
                value: Box::new(value.public),
            },
            Self::TaintFinding(value) => CodeQueryResultValue::TaintFinding {
                value: Box::new(value.public),
            },
            Self::RustMarkerImpl(value) => CodeQueryResultValue::RustMarkerImpl {
                value: Box::new(value.row.clone()),
            },
            Self::RustPointerFinding(value) => CodeQueryResultValue::RustPointerFinding {
                value: Box::new(value.row.clone()),
            },
        }
    }

    fn public_ref(&self) -> CodeQueryResultRef {
        match self {
            Self::Procedure(value) => value.public_ref(),
            Self::ProcedureReference(value) => value.public_ref(),
            Self::ProgramPointReference(value) => CodeQueryResultRef::ProgramPoint {
                id: value.public.id.clone(),
                path: value.public.path.clone(),
                range: value.public.range,
                procedure_id: value.public.procedure_id.clone(),
                boundary: value.public.boundary,
            },
            Self::ProgramPoint(value) => value.public_ref(),
            Self::ControlEdgeReference(value) => CodeQueryResultRef::ControlEdge {
                id: value.public.id.clone(),
                path: value.public.path.clone(),
                range: value.public.range,
                edge_kind: value.public.edge_kind,
                procedure_id: value.public.procedure_id.clone(),
                source_id: value.public.source.id.clone(),
                target_id: value.public.target.id.clone(),
            },
            Self::ControlEdge(value) => value.public_ref(),
            Self::CallResult(value) => value.public_ref(),
            Self::TypestateFinding(value) => value.public_ref(),
            Self::TypestateWitness(value) => value.public_ref(),
            Self::FlowEndpoint(value) => value.public_ref(),
            Self::FlowWitness(value) => value.public_ref(),
            Self::AbsentMemberWitness(value) => value.public_ref(),
            Self::TaintFinding(value) => value.public_ref(),
            Self::RustMarkerImpl(value) => CodeQueryResultRef::RustMarkerImpl {
                id: value.row.id.clone(),
                path: value.row.path.clone(),
                range: value.row.range,
                relation: value.row.trait_kind,
            },
            Self::RustPointerFinding(value) => CodeQueryResultRef::RustPointerFinding {
                id: value.row.id.clone(),
                path: value.row.path.clone(),
                range: value.row.range,
                relation: value.row.relation,
            },
        }
    }

    fn detailed_projection(&self) -> DetailedSemanticProjection<'_> {
        match self {
            Self::ProcedureReference(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::Procedure,
                key: DetailedCodeQueryKey::Procedure {
                    id: value.public.id.clone(),
                },
                file: &value.file,
                byte_span: value.byte_span.clone(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::Procedure(value) => {
                let public = value.public();
                DetailedSemanticProjection {
                    domain: DetailedCodeQueryDomain::Procedure,
                    key: DetailedCodeQueryKey::Procedure {
                        id: public.id.clone(),
                    },
                    file: value.file(),
                    byte_span: value.byte_span(),
                    display_range: public.range,
                    language: public.language,
                    stable_id: public.id,
                }
            }
            Self::ProgramPointReference(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::ProgramPoint,
                key: DetailedCodeQueryKey::ProgramPoint {
                    id: value.public.id.clone(),
                    procedure_id: value.public.procedure_id.clone(),
                },
                file: &value.procedure.file,
                byte_span: value.byte_span.clone(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::ProgramPoint(value) => {
                let public = value.public();
                DetailedSemanticProjection {
                    domain: DetailedCodeQueryDomain::ProgramPoint,
                    key: DetailedCodeQueryKey::ProgramPoint {
                        id: public.id.clone(),
                        procedure_id: public.procedure_id,
                    },
                    file: value.file(),
                    byte_span: value.byte_span(),
                    display_range: public.range,
                    language: public.language,
                    stable_id: public.id,
                }
            }
            Self::ControlEdgeReference(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::ControlEdge,
                key: DetailedCodeQueryKey::ControlEdge {
                    id: value.public.id.clone(),
                    procedure_id: value.public.procedure_id.clone(),
                },
                file: &value.procedure.file,
                byte_span: value.byte_span.clone(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::ControlEdge(value) => {
                let public = value.public();
                DetailedSemanticProjection {
                    domain: DetailedCodeQueryDomain::ControlEdge,
                    key: DetailedCodeQueryKey::ControlEdge {
                        id: public.id.clone(),
                        procedure_id: public.procedure_id,
                    },
                    file: value.file(),
                    byte_span: value.byte_span(),
                    display_range: public.range,
                    language: public.language,
                    stable_id: public.id,
                }
            }
            Self::CallResult(value) => {
                let public = value.public();
                DetailedSemanticProjection {
                    domain: DetailedCodeQueryDomain::CallResult,
                    key: DetailedCodeQueryKey::CallResult {
                        id: public.id.clone(),
                        site_id: public.site_id,
                    },
                    file: value.file(),
                    byte_span: value.byte_span(),
                    display_range: public.range,
                    language: public.language,
                    stable_id: public.id,
                }
            }
            Self::TypestateFinding(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::TypestateFinding,
                key: DetailedCodeQueryKey::TypestateFinding {
                    id: value.public.id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::TypestateWitness(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::TypestateWitness,
                key: DetailedCodeQueryKey::TypestateWitness {
                    id: value.public.id.clone(),
                    finding_id: value.public.finding_id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::FlowEndpoint(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::FlowEndpoint,
                key: DetailedCodeQueryKey::FlowEndpoint {
                    id: value.public.id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::FlowWitness(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::FlowWitness,
                key: DetailedCodeQueryKey::FlowWitness {
                    id: value.public.id.clone(),
                    endpoint_id: value.public.endpoint_id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::AbsentMemberWitness(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::AbsentMemberWitness,
                key: DetailedCodeQueryKey::AbsentMemberWitness {
                    id: value.public.id.clone(),
                    finding_id: value.public.finding_id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::TaintFinding(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::TaintFinding,
                key: DetailedCodeQueryKey::TaintFinding {
                    id: value.public.id.clone(),
                },
                file: value.file(),
                byte_span: value.byte_span(),
                display_range: value.public.range,
                language: value.public.language,
                stable_id: value.public.id.clone(),
            },
            Self::RustMarkerImpl(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::RustMarkerImpl,
                key: DetailedCodeQueryKey::RustMarkerImpl {
                    id: value.row.id.clone(),
                },
                file: &value.file,
                byte_span: value.byte_span.clone(),
                display_range: value.row.range,
                language: value.row.language,
                stable_id: value.row.id.clone(),
            },
            Self::RustPointerFinding(value) => DetailedSemanticProjection {
                domain: DetailedCodeQueryDomain::RustPointerFinding,
                key: DetailedCodeQueryKey::RustPointerFinding {
                    id: value.row.id.clone(),
                },
                file: &value.file,
                byte_span: value.byte_span.clone(),
                display_range: value.row.range,
                language: value.row.language,
                stable_id: value.row.id.clone(),
            },
        }
    }
}

use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, ExecutionMemoryPeak, MemoryBudgetExceeded, MemoryReservation,
};
mod memory_accounting;
use memory_accounting::BudgetedArc;

#[derive(Debug, Clone)]
struct PipelineTrace {
    // Temporary ordering inside a grouped file-window step; cleared on return.
    window_order: Option<(usize, usize, usize)>,
    branch: Vec<usize>,
    seed: Arc<SeedMatch>,
    steps: Option<BudgetedArc<PipelineTraceStepNode>>,
    pub(super) tracked_bytes: usize,
}

impl PipelineTrace {
    fn thin_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.branch.capacity() * std::mem::size_of::<usize>()
    }

    fn steps_len(&self) -> usize {
        self.steps.as_ref().map_or(0, |tail| tail.len)
    }

    fn collect_steps(&self) -> Vec<&PipelineTraceStep> {
        let mut steps = Vec::with_capacity(self.steps_len());
        let mut next = self.steps.as_deref();
        while let Some(node) = next {
            steps.push(node.step.as_ref());
            next = node.parent.as_deref();
        }
        steps.reverse();
        steps
    }

    #[cfg(test)]
    fn last_step(&self) -> Option<&PipelineTraceStep> {
        self.steps.as_ref().map(|tail| tail.step.as_ref())
    }

    fn push_step(
        &mut self,
        budget: &Arc<ExecutionMemoryBudget>,
        seed_cache: &mut SeedMemo,
        step: BudgetedArc<PipelineTraceStep>,
    ) -> Result<(), MemoryBudgetExceeded> {
        self.steps = Some(BudgetedArc::try_new(
            budget,
            seed_cache,
            PipelineTraceStepNode {
                len: self.steps_len() + 1,
                parent: self.steps.clone(),
                step,
            },
            0,
        )?);
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct PipelineTraceStepNode {
    parent: Option<BudgetedArc<PipelineTraceStepNode>>,
    step: BudgetedArc<PipelineTraceStep>,
    len: usize,
}

impl Drop for PipelineTraceStepNode {
    fn drop(&mut self) {
        let mut parent = self.parent.take();
        while let Some(node) = parent {
            let Ok(mut node) = node.try_unwrap() else {
                break;
            };
            parent = node.parent.take();
        }
    }
}

#[derive(Debug, Clone)]
struct PipelineTraceStep {
    op: Box<QueryStep>,
    value: PipelineTraceValue,
    via: Option<PipelineVia>,
}

#[derive(Debug, Clone)]
struct SemanticTraceSnapshot {
    public: CodeQueryResultRef,
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: ProjectFile,
    byte_span: std::ops::Range<usize>,
    display_range: CodeQueryRange,
    language: &'static str,
    stable_id: String,
}

impl SemanticTraceSnapshot {
    fn of(value: &SemanticPipelineValue) -> Self {
        let projection = value.detailed_projection();
        Self {
            public: value.public_ref(),
            domain: projection.domain,
            key: projection.key,
            file: projection.file.clone(),
            byte_span: projection.byte_span,
            display_range: projection.display_range,
            language: projection.language,
            stable_id: projection.stable_id,
        }
    }
    fn file(&self) -> &ProjectFile {
        &self.file
    }
    fn public_ref(&self) -> CodeQueryResultRef {
        self.public.clone()
    }
    fn detailed_projection(&self) -> DetailedSemanticProjection<'_> {
        DetailedSemanticProjection {
            domain: self.domain,
            key: self.key.clone(),
            file: &self.file,
            byte_span: self.byte_span.clone(),
            display_range: self.display_range,
            language: self.language,
            stable_id: self.stable_id.clone(),
        }
    }
}

#[derive(Debug, Clone)]
enum PipelineTraceValue {
    StructuralMatch(Arc<SeedMatch>),
    Declaration(DeclarationValue),
    Semantic(BudgetedArc<SemanticTraceSnapshot>),
    // Built by expansion producers without a budget handle. The retention
    // boundary converts it before linking the step into any pipeline trace.
    PreparedSemantic(Box<SemanticTraceSnapshot>),
    File(ProjectFile),
    ReferenceSite(Box<ReferenceSiteValue>),
    CallSite(Box<CallSiteValue>),
    ExpressionSite(Box<ExpressionSiteValue>),
    JsxAttributeValue(Box<JsxAttributeValue>),
    ReceiverAnalysis(Box<ReceiverAnalysisValue>),
    MemberTargetAnalysis(Box<ReceiverAnalysisValue>),
    ReceiverOutcome(Box<ReceiverAnalysisValue>),
    ReceiverEvidence(Box<ReceiverEvidenceValue>),
    PointsToCandidate(Box<PointsToCandidateValue>),
    FieldWriteValue(Box<FieldWriteValue>),
    RuntimeKeyedReadValue(Box<RuntimeKeyedReadValue>),
    CallShape(CallShapeValue),
    CallArgumentGroup(CallArgumentGroupValue),
    CallArgument(CallArgumentValue),
    CallBinding(Box<CallBindingValue>),
    CallEffect(Box<CallEffectValue>),
    CallResultContract(Box<CallResultContractValue>),
    CallResultObligation(Box<CallResultObligationValue>),
    ResultSubjectUse(Box<ResultSubjectUseValue>),
    ResultContractUse(Box<ResultContractUseValue>),
    ResultContractFailureUse(Box<ResultContractFailureUseValue>),
    NilnessOperation(Box<NilnessOperationValue>),
    SwitchCoverage(Box<SwitchCoverageValue>),
    AssignmentRelation(Box<AssignmentRelationValue>),
    ClassSetRow(Box<ClassSetRowValue>),
    AbsentMemberFinding(Box<AbsentMemberFindingValue>),
    DetachedTaskTransfer(Box<DetachedTaskTransferValue>),
    ProcedureEffect(Box<ProcedureEffectValue>),
    CallableSignature(Box<CallableSignatureValue>),
    LiteralOccurrence(Box<LiteralOccurrenceValue>),
    CallableMetrics(Box<CallableMetricsValue>),
    SignatureParameter(Box<SignatureParameterValue>),
    DecoratedParameter(Box<DecoratedParameterValue>),
    CallableApplicability(Box<CallableApplicabilityValue>),
    OverloadSelection(Box<OverloadSelectionValue>),
    MemberSelection(MemberSelectionValue),
    DispatchOutcome(Box<DispatchSiteValue>),
    DispatchTarget(Box<DispatchTargetValue>),
    MemberFamily(Box<MemberFamilyValue>),
    MemberFamilyEdge(Box<MemberFamilyEdgeValue>),
    PythonHierarchyFact(Box<PythonHierarchyFactValue>),
    Occurrence(OccurrenceValue),
    LexicalScope(ScopeValue),
    Binding(BindingValue),
    ResolutionCandidate(Box<CandidateValue>),
    CandidateHop(Box<CandidateHopValue>),
    GenerationSite(materialization::GenerationSiteValue),
    Export(materialization::ExportValue),
    DeclarationState(materialization::DeclarationStateValue),
    ReferenceEdge(Box<EdgeValue>),
    StateEvent(Box<StateEventValue>),
    BindingInitializerCall(Box<BindingInitializerCallValue>),
    FieldWrite(Box<field_access::FieldAccessValue<CodeQueryFieldWrite>>),
    FieldRead(Box<field_access::FieldAccessValue<CodeQueryFieldRead>>),
    FlowRelation(Box<FlowRelationValue>),
    ControlRelation(BudgetedArc<ControlRelationValue>),
    BranchRelation(Box<BranchRelationValue>),
    GuardedPath(Box<GuardedPathValue>),
    ContractCase(Box<ContractCaseValue>),
    ValueTransfer(Box<ValueTransferValue>),
    LoopRelation(Box<LoopRelationValue>),
    Directive(BudgetedArc<DirectiveValue>),
    CppExpression(Box<CppExpressionValue>),
    FailureHandlerState(Box<FailureHandlerStateValue>),
    StatementReachability(Box<StatementReachabilityValue>),
    PendingCleanupFlow(Box<PendingCleanupFlowValue>),
    PythonRuleFact(Box<PythonRuleFactValue>),
    Guard(Box<GuardValue>),
    LockHeld(Box<LockHeldValue>),
    SourceSet(Box<TopologyEntityValue>),
    BuildTarget(Box<TopologyEntityValue>),
    FileTargetOwnership(Box<FileTargetOwnershipValue>),
    TopologyEdge(Box<TopologyEdgeValue>),
    BuildConfiguration(Box<build_configuration_rows::BuildConfigurationValue>),
    RewritePath(Box<RewritePathValue>),
    QualifiedPath(PathValue),
    PathSegment(SegmentValue),
    ConfigurationFact(ConfigurationFactValue),
    CrossDomain(Box<CrossDomainValue>),
    DependencyEvidence(DependencyEvidenceValue),
}

#[derive(Debug, Clone)]
enum PipelineVia {
    ReferenceSite(Box<ReferenceSiteValue>),
    CallSite(Box<CallSiteValue>),
}

#[derive(Default)]
struct ReferenceTraversalCache {
    inbound: CaptureScopedMemo<HashMap<CodeUnit, CachedReferenceScan>>,
    outbound: CaptureScopedMemo<HashMap<ProjectFile, CachedReferenceScan>>,
    reporting: ReferenceReportingState,
}

#[derive(Default)]
struct ReferenceReportingState {
    inbound: HashSet<CodeUnit>,
    outbound: HashSet<ProjectFile>,
}

#[derive(Default)]
struct CachedReferenceScan {
    hits: Vec<ReferenceHit>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    // Share the sample on replay; it has the same lifetime and lack of grant
    // accounting as this scan's cached hits and diagnostics.
    gap_sites: Arc<GapSiteAccumulator<CodeQueryDiagnosticCode>>,
    exhausted: bool,
}

impl CachedReferenceScan {
    fn complete(&self) -> bool {
        !self.exhausted
            && !self
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
    }

    fn replay_diagnostics(&self, key: GapSiteMemoKey, diagnostics: &mut Vec<CodeQueryDiagnostic>) {
        GapCapture::record_memo_gap_sites(key, Arc::clone(&self.gap_sites));
        for diagnostic in self.diagnostics.iter().cloned() {
            if diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted {
                render::merge_budget_diagnostic(diagnostics, diagnostic);
            } else {
                diagnostics.push(diagnostic);
            }
        }
    }
}

#[derive(Default)]
struct CallTraversalCache {
    reporting: CallReportingState,
    refusal_subject_limit: Option<usize>,
    isolated_call_binding_receipts: Option<units::CallBindingReadReceipts>,
    call_binding_receipts: Option<units::CallBindingReadReceipts>,
    owned_call_anchors: Option<Arc<OwnedCallAnchors>>,
    #[cfg(any(test, feature = "test-support"))]
    binding_candidate_probe: Option<CallBindingCandidateProbe>,
    source_call_inventory:
        CaptureScopedMemo<HashMap<ProjectFile, Arc<relations::SourceCallInventory>>>,
    incoming_file: Option<ProjectFile>,
    // Reverse-in-file plans allow only filter/project after CallSitesTo
    // (CodeQueryPlan::is_reverse_in_file), so file-local answers cannot
    // reach a caller expansion in this execution-local memo.
    incoming: CaptureScopedMemo<HashMap<CodeUnit, CallRelationResult>>,
    outgoing: CaptureScopedMemo<HashMap<CodeUnit, CallRelationResult>>,
    /// Converted at fill time so hits retain the original grant and charge.
    incoming_scan_refusals: HashMap<CodeUnit, Vec<CodeQueryDiagnostic>>,
    outgoing_scan_refusals: HashMap<CodeUnit, Vec<CodeQueryDiagnostic>>,
    bindings: CaptureScopedMemo<CallBindingCache>,
    effects: CaptureScopedMemo<EffectTraversalCache>,
    /// Advisory frontier diagnostics are isolated; scans use the shared query budget.
    depth_probe: Option<Box<CallDepthProbeCache>>,
    /// The execution dependences marked through this cache; the query joins
    /// it into its reuse verdict.
    reuse: ReuseVerdict,
}

#[derive(Default)]
struct CallReportingState {
    reported_incoming: HashSet<CodeUnit>,
    reported_outgoing: HashSet<CodeUnit>,
    /// One suppressed-shape gap per file and site AST ID (#1949).
    reported_suppressed_shapes: HashSet<(ProjectFile, String)>,
}

#[derive(Default)]
struct CallDepthProbeCache {
    relations: CaptureScopedMemo<HashMap<(CodeUnit, bool), Arc<CachedDepthProbeRelation>>>,
}

#[derive(Clone, Default)]
struct CachedDepthProbeRelation {
    result: CallRelationResult,
    diagnostics: Vec<CodeQueryDiagnostic>,
    read_gaps: Vec<brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
}

impl CallTraversalCache {
    fn with_active_semantic_models(
        active_models: Option<Arc<crate::analyzer::semantic_model::ResolvedActiveSemanticModels>>,
        shared_call_target_outcomes: Option<
            crate::analyzer::usages::call_relations::CallTargetOutcomeCache,
        >,
    ) -> Self {
        Self {
            bindings: CaptureScopedMemo::new(
                CallBindingCache::default()
                    .with_shared_call_target_outcomes(shared_call_target_outcomes),
            ),
            effects: CaptureScopedMemo::new(EffectTraversalCache::with_active_semantic_models(
                active_models,
            )),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
struct PipelineRow {
    call_path_evidence: Option<CallPathEvidence>,
    value: PipelineValue,
    traces: Vec<PipelineTrace>,
    provenance_truncated: bool,
    /// The visible-to-source field mapping established by terminal row
    /// projection steps. Empty means the row publishes its native schema.
    row_projection: Vec<QueryRowProjectionColumn>,
    pub(super) tracked_bytes: usize,
}

/// Native sides of a pair, including their traces and projection metadata.
#[derive(Debug, Clone)]
struct PipelinePair {
    left: PipelineRow,
    right: PipelineRow,
}

impl PipelinePair {
    fn heap_bytes(&self) -> usize {
        // Each side's direct row allocations belong to this pair. Nested pairs
        // and trace nodes hold their own shared reservations; the row walker
        // rebinds them once in postorder when a cached result changes budgets.
        self.left
            .tracked_bytes
            .saturating_sub(std::mem::size_of::<PipelineRow>())
            .saturating_add(
                self.right
                    .tracked_bytes
                    .saturating_sub(std::mem::size_of::<PipelineRow>()),
            )
    }
}

/// A newly cloned row owns its reservation until it is installed in a pair.
struct MergedPairRow {
    row: PipelineRow,
    reservation: MemoryReservation,
}

fn reserve_pair_work(
    parent: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
    bytes: usize,
) -> Result<MemoryReservation, MemoryBudgetExceeded> {
    let before = parent.bytes();
    reserve_query_bytes(seed_cache, parent, bytes)?;
    let mut owned = MemoryReservation::empty();
    parent.transfer_to(parent.bytes().saturating_sub(before), &mut owned);
    Ok(owned)
}

fn fit_pair_row_reservation(
    row: &mut PipelineRow,
    reservation: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    refresh_pipeline_row_bytes(row);
    if reservation.bytes() > row.tracked_bytes {
        reservation.release(reservation.bytes() - row.tracked_bytes);
    } else {
        reserve_query_bytes(
            seed_cache,
            reservation,
            row.tracked_bytes - reservation.bytes(),
        )?;
    }
    Ok(())
}

fn merge_pair_leaf(
    left: &PipelineRow,
    right: &PipelineRow,
    intersect: bool,
    parent: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<MergedPairRow, MemoryBudgetExceeded> {
    let mut reservation = reserve_pair_work(
        parent,
        seed_cache,
        left.tracked_bytes.saturating_add(right.tracked_bytes),
    )?;
    let mut row = left.clone();
    let incoming = right.clone();
    if intersect {
        row.value
            .merge_intersect_evidence(incoming.value, &mut reservation, seed_cache)?;
        if let Some(evidence) = incoming.call_path_evidence {
            match &mut row.call_path_evidence {
                Some(existing) => existing.merge(evidence),
                slot @ None => *slot = Some(evidence),
            }
        }
        render::merge_pipeline_provenance(&mut row, incoming.traces, incoming.provenance_truncated);
        fit_pair_row_reservation(&mut row, &mut reservation, seed_cache)?;
    } else {
        let key = row.value.key();
        let mut index_reservation = reserve_pair_work(
            parent,
            seed_cache,
            memory_accounting::pipeline_key_bytes(&key),
        )?;
        let mut indexes = HashMap::default();
        indexes.insert(key, 0);
        let incoming_reserved = reservation
            .bytes()
            .saturating_sub(left.tracked_bytes)
            .min(right.tracked_bytes);
        let mut rows = vec![row];
        render::merge_pipeline_row_with_reserved_bytes(
            &mut rows,
            &mut indexes,
            incoming,
            &mut reservation,
            &mut index_reservation,
            incoming_reserved,
            seed_cache,
        )?;
        row = rows.pop().expect("the merged native row remains present");
    }
    Ok(MergedPairRow { row, reservation })
}

fn allocate_merged_pair(
    mut left: MergedPairRow,
    mut right: MergedPairRow,
    seed_cache: &mut SeedMemo,
) -> Result<BudgetedArc<PipelinePair>, MemoryBudgetExceeded> {
    let pair = PipelinePair {
        left: left.row,
        right: right.row,
    };
    let mut reservation = MemoryReservation::empty();
    left.reservation.take_into(&mut reservation);
    right.reservation.take_into(&mut reservation);
    // Side row headers are embedded in PipelinePair's allocation, not heap.
    reservation.release(2 * std::mem::size_of::<PipelineRow>());
    reserve_query_bytes(
        seed_cache,
        &mut reservation,
        BudgetedArc::<PipelinePair>::allocation_bytes(0),
    )?;
    Ok(BudgetedArc::from_reservation(pair, reservation))
}

// Apply a prefix to a row's own traces, reserving before growing branches.
fn prefix_row_traces(
    row: &mut PipelineRow,
    prefix: &[usize],
    reservation: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<(), MemoryBudgetExceeded> {
    let bytes = row
        .traces
        .iter()
        .map(|trace| {
            (trace.branch.len() + prefix.len()).saturating_sub(trace.branch.capacity())
                * std::mem::size_of::<usize>()
        })
        .sum::<usize>();
    reserve_query_bytes(seed_cache, reservation, bytes)?;
    for trace in &mut row.traces {
        trace.branch.reserve_exact(prefix.len());
        trace.branch.splice(0..0, prefix.iter().copied());
        trace.tracked_bytes = trace.thin_bytes();
    }
    row.tracked_bytes += bytes;
    Ok(())
}

/// Prefix or merge a pair's side-owned provenance and native evidence in
/// postorder. No shared pair is mutated; each replacement owns one reservation.
fn rebuild_pair_provenance(
    left: &PipelinePair,
    other: Option<&PipelinePair>,
    prefix: &[usize],
    intersect: bool,
    parent: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<BudgetedArc<PipelinePair>, MemoryBudgetExceeded> {
    enum Work<'a> {
        Visit(&'a PipelineRow, Option<&'a PipelineRow>),
        Finish(&'a PipelineRow, Option<&'a PipelineRow>),
    }
    let mut work = vec![
        Work::Visit(&left.right, other.map(|p| &p.right)),
        Work::Visit(&left.left, other.map(|p| &p.left)),
    ];
    let mut built: Vec<MergedPairRow> = Vec::new();
    while let Some(task) = work.pop() {
        match task {
            Work::Visit(a, b) => {
                if let PipelineValue::Pair(a_pair) = &a.value {
                    let b_pair = b.map(|row| match &row.value {
                        PipelineValue::Pair(pair) => pair.as_ref(),
                        _ => unreachable!("equal pair keys have equal shapes"),
                    });
                    work.push(Work::Finish(a, b));
                    work.push(Work::Visit(&a_pair.right, b_pair.map(|p| &p.right)));
                    work.push(Work::Visit(&a_pair.left, b_pair.map(|p| &p.left)));
                } else if let Some(b) = b {
                    built.push(merge_pair_leaf(a, b, intersect, parent, seed_cache)?);
                } else {
                    let mut reservation = reserve_pair_work(parent, seed_cache, a.tracked_bytes)?;
                    let mut row = a.clone();
                    prefix_row_traces(&mut row, prefix, &mut reservation, seed_cache)?;
                    fit_pair_row_reservation(&mut row, &mut reservation, seed_cache)?;
                    built.push(MergedPairRow { row, reservation });
                }
            }
            Work::Finish(a, b) => {
                let right = built.pop().expect("right pair side was built");
                let left = built.pop().expect("left pair side was built");
                let pair = allocate_merged_pair(left, right, seed_cache)?;
                let mut reservation = reserve_pair_work(
                    parent,
                    seed_cache,
                    a.tracked_bytes
                        .saturating_add(b.map_or(0, |row| row.tracked_bytes)),
                )?;
                let mut row = a.clone();
                row.value = PipelineValue::Pair(pair);
                if let Some(b) = b {
                    if let Some(evidence) = b.call_path_evidence.clone() {
                        match &mut row.call_path_evidence {
                            Some(existing) => existing.merge(evidence),
                            slot @ None => *slot = Some(evidence),
                        }
                    }
                    render::merge_pipeline_provenance(
                        &mut row,
                        b.traces.clone(),
                        b.provenance_truncated,
                    );
                } else {
                    prefix_row_traces(&mut row, prefix, &mut reservation, seed_cache)?;
                }
                fit_pair_row_reservation(&mut row, &mut reservation, seed_cache)?;
                built.push(MergedPairRow { row, reservation });
            }
        }
    }
    let right = built.pop().expect("right root side was built");
    let left = built.pop().expect("left root side was built");
    allocate_merged_pair(left, right, seed_cache)
}

fn merge_pair_evidence(
    left: &PipelinePair,
    right: &PipelinePair,
    intersect: bool,
    parent: &mut MemoryReservation,
    seed_cache: &mut SeedMemo,
) -> Result<BudgetedArc<PipelinePair>, MemoryBudgetExceeded> {
    rebuild_pair_provenance(left, Some(right), &[], intersect, parent, seed_cache)
}

/// Observe the native primary before projection discards the provider. For a
/// structural row the value is authoritative even when seed-only traces were
/// intentionally elided; for a derived row the retained trace names its
/// actual seed. A trace from another file cannot certify this primary.
fn observe_native_primary_candidates(
    analyzer: &dyn IAnalyzer,
    scope: &CodeQueryExecutionScope<'_>,
    rows: &[PipelineRow],
    cancellation: Option<&CancellationToken>,
) -> bool {
    use brokk_bifrost_rql_api::structural::search::scope::NativeProducerProvenance;

    let Some(observer) = scope.native_producer_observer() else {
        return true;
    };
    let active = analyzer.active_query_cancellation();
    let combined = cancellation
        .zip(active.as_ref())
        .map(|(a, b)| a.combined_with(b));
    let cancellation = combined.as_ref().or(cancellation).or(active.as_ref());
    for row in rows {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            observer.interrupted();
            return false;
        }
        let Some(file) = terminal_source_file(&row.value) else {
            continue;
        };
        let seed = match &row.value {
            PipelineValue::StructuralMatch(seed) => Some(seed.as_ref()),
            PipelineValue::CallShape(shape) => shape.seed.as_deref(),
            PipelineValue::CallArgument(argument) => argument.shape.seed.as_deref(),
            PipelineValue::CallBinding(binding) => binding.site.shape.seed.as_deref(),
            _ => None,
        }
        .or_else(|| row.traces.first().map(|trace| trace.seed.as_ref()));
        let producer = match seed.filter(|seed| seed.file == *file) {
            Some(seed) => match seed.native_producer {
                Some(language) => NativeProducerProvenance::Observed(language),
                None => NativeProducerProvenance::Replayed,
            },
            None => NativeProducerProvenance::Unavailable,
        };
        if !observer.observe(analyzer, file, producer, cancellation) {
            return false;
        }
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        observer.interrupted();
        return false;
    }
    true
}

struct CachedSourceCoordinates {
    blob: git2::Oid,
    source: String,
    line_starts: Vec<usize>,
}

type CachedFileDeclarations = Arc<Vec<(CodeUnit, Vec<Range>)>>;
/// Work to certify source-owner uniqueness shares the query's provenance lane.
struct ProcedureOwnerWork {
    used: usize,
    limit: usize,
    refused: Option<usize>,
    cancelled: bool,
    cancellation: Option<CancellationToken>,
}

impl Default for ProcedureOwnerWork {
    fn default() -> Self {
        Self::new(
            0,
            CodeQueryExecutionLimits::default().max_pipeline_rows,
            None,
        )
    }
}

impl ProcedureOwnerWork {
    fn new(used: usize, limit: usize, cancellation: Option<CancellationToken>) -> Self {
        Self {
            used,
            limit,
            refused: None,
            cancelled: false,
            cancellation,
        }
    }

    fn charge(&mut self, amount: usize) -> bool {
        if self
            .cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.cancelled = true;
        }
        if self.cancelled || self.refused.is_some() {
            return false;
        }
        let attempted = self.used.saturating_add(amount);
        if attempted > self.limit {
            self.refused = Some(attempted);
            return false;
        }
        self.used = attempted;
        true
    }
}

type CachedProcedureSourceOwners = (
    Arc<FileFacts>,
    HashMap<(usize, usize), CodeQueryStableOwnerCandidate>,
);

/// What the render cache holds for one file's source. Every variant but
/// `Retained` reads as "no source" to the coordinate and snapshot lookups; only
/// site rendering tells them apart.
enum RetainedSource {
    Retained(CachedSourceCoordinates),
    /// The response's source render budget refused to load the file.
    BudgetRefused,
    /// Two different source snapshots of the file were held.
    Conflicting,
    /// The analyzer has no source to give for the file.
    Unavailable,
}

impl RetainedSource {
    fn coordinates(&self) -> Option<&CachedSourceCoordinates> {
        match self {
            Self::Retained(coordinates) => Some(coordinates),
            Self::BudgetRefused | Self::Conflicting | Self::Unavailable => None,
        }
    }

    fn loaded(source: Option<String>) -> Self {
        match source {
            Some(source) => Self::Retained(CachedSourceCoordinates {
                blob: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                    .expect("hash retained source"),
                line_starts: compute_line_starts(&source),
                source,
            }),
            None => Self::Unavailable,
        }
    }
}

#[cfg(test)]
thread_local! {
    static SCALAR_SOURCE_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
struct PipelineRenderCache {
    presentation: Option<presentation::PresentationWindow>,
    rendered_capture_bytes: usize,
    capture_truncated_rows: usize,
    sources: HashMap<ProjectFile, RetainedSource>,
    procedure_owners: HashMap<ProjectFile, CachedProcedureSourceOwners>,
    procedure_owner_work: ProcedureOwnerWork,
    procedure_owner_target_facts: HashMap<ProjectFile, Arc<FileFacts>>,
    procedure_owner_unavailable: HashSet<ProjectFile>,
    conflicting_sources: HashSet<ProjectFile>,
    declaration_ranges: HashMap<DeclarationValue, (Option<CodeQueryRange>, Option<git2::Oid>)>,
    /// Keyed by `(file, start_byte, end_byte, preferred name)` so same-line
    /// siblings never alias.
    enclosing_units: HashMap<(ProjectFile, usize, usize, Option<String>), Option<CodeUnit>>,
    file_declarations: traversal_memo::TraversalMemo<ProjectFile, CachedFileDeclarations>,
    source_loads_sealed: bool,
}

impl PipelineRenderCache {
    /// Why `file` has no rendered source: the typed cache entry, or the sealed
    /// probe (which leaves no entry).
    fn unrendered_reason(&self, file: &ProjectFile) -> UnrenderedReason {
        match self.sources.get(file) {
            None => {
                debug_assert!(
                    self.source_probe_is_sealed(file),
                    "an unsealed pass loads or caches the source of {}",
                    rel_path_string(file)
                );
                UnrenderedReason::RenderBudget
            }
            Some(RetainedSource::BudgetRefused) => UnrenderedReason::RenderBudget,
            Some(RetainedSource::Conflicting) => UnrenderedReason::ConflictingSources,
            // A retained source still renders nothing when its read cannot be
            // attributed to the file's parse variant (source_coordinates ->
            // record_render_source_read), for example after a store error.
            Some(RetainedSource::Unavailable | RetainedSource::Retained(_)) => {
                UnrenderedReason::SourceUnavailable
            }
        }
    }

    /// Whether a source probe of `file` is refused because the pass sealed
    /// source loads before the file's source was retained.
    fn source_probe_is_sealed(&self, file: &ProjectFile) -> bool {
        self.source_loads_sealed && !self.sources.contains_key(file)
    }

    fn report_capture_truncation(&self, diagnostics: &mut Vec<CodeQueryDiagnostic>) {
        if self.capture_truncated_rows > 0 {
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::RenderedCapturesTruncated,
                Incompleteness::Operational(DiagnosticExecutionCause::Budget),
                "workspace",
                brokk_bifrost_core::bounded_prose!(
                    "captures truncated in {} rows by the {} byte response budget",
                    self.capture_truncated_rows,
                    super::matcher::MAX_RENDERED_CAPTURE_BYTES_PER_RESPONSE
                ),
                Vec::new(),
            ));
        }
    }

    fn retain_source_snapshot(&mut self, file: &ProjectFile, source: &str) -> bool {
        if self.conflicting_sources.contains(file) {
            return false;
        }
        if let Some(existing) = self.sources.get(file) {
            match existing {
                RetainedSource::Retained(coordinates) if coordinates.source == source => {
                    return true;
                }
                RetainedSource::Retained(_) => {
                    // Conflicting snapshots cannot support exact evidence or
                    // rendering. Retain the negative cache entry so a later
                    // renderer cannot silently hydrate a third source version.
                    self.sources
                        .insert(file.clone(), RetainedSource::Conflicting);
                    self.conflicting_sources.insert(file.clone());
                    return false;
                }
                RetainedSource::BudgetRefused
                | RetainedSource::Conflicting
                | RetainedSource::Unavailable => {
                    // A held fact snapshot has already been charged by seed
                    // execution and may safely replace an earlier negative
                    // hydration entry.
                    self.sources.remove(file);
                }
            }
        }
        self.sources.insert(
            file.clone(),
            RetainedSource::Retained(CachedSourceCoordinates {
                blob: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                    .expect("hash retained source"),
                line_starts: compute_line_starts(source),
                source: source.to_string(),
            }),
        );
        true
    }

    fn coordinates_for<F>(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        load: F,
    ) -> Option<&CachedSourceCoordinates>
    where
        F: FnOnce() -> Option<String>,
    {
        if self.source_loads_sealed && !self.sources.contains_key(file) {
            // Sealed means "load no new source for this row", not "this file
            // has no source". Recording the refusal as a negative entry made
            // the budgeted retention of that same file later in the render
            // pass a no-op -- `retain_budgeted_source_snapshot` returns early
            // for any file the cache already holds an entry for -- so every
            // row of a file some earlier row's nested rendering happened to
            // probe rendered the fallback coordinates (column 1) instead of
            // its own. The refusal is about this probe, so it stays local to
            // it.
            // No source was consulted. This probe has no source input to
            // certify, and must not become a cached failed load.
            return None;
        }
        self.sources.entry(file.clone()).or_insert_with(|| {
            #[cfg(test)]
            SCALAR_SOURCE_LOADS.with(|count| count.set(count.get() + 1));
            RetainedSource::loaded(load())
        });
        self.source_coordinates(analyzer, file)
    }

    fn retain_loaded_source(&mut self, file: &ProjectFile, entry: RetainedSource) {
        self.sources.entry(file.clone()).or_insert(entry);
    }

    fn seal_source_loads(&mut self) {
        self.source_loads_sealed = true;
    }

    /// Every answer names the bytes actually retained, on hits and misses.
    fn source_coordinates(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Option<&CachedSourceCoordinates> {
        let coordinates = self.sources.get(file).and_then(RetainedSource::coordinates);
        if !record_render_source_read(
            analyzer,
            file,
            coordinates.map(|coordinates| coordinates.blob),
        ) {
            return None;
        }
        coordinates
    }

    fn source_snapshot(&self, analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Option<&str> {
        self.source_coordinates(analyzer, file)
            .map(|coordinates| coordinates.source.as_str())
    }

    fn range_for_declaration(
        &mut self,
        analyzer: &dyn IAnalyzer,
        declaration: &DeclarationValue,
    ) -> Option<CodeQueryRange> {
        let file = declaration.unit.source();
        if let Some((range, blob)) = self.declaration_ranges.get(declaration) {
            if !record_render_source_read(analyzer, file, *blob) {
                return None;
            }
            return *range;
        }
        let coordinates = self.coordinates_for(analyzer, file, || analyzer.indexed_source(file));
        let range = coordinates.map(|coordinates| {
            range_for_offsets(
                &coordinates.source,
                &coordinates.line_starts,
                declaration.range.start_byte,
                declaration.range.end_byte,
            )
        });
        let blob = coordinates.map(|coordinates| coordinates.blob);
        // A sealed probe did not load this file. Leave that result local so
        // later budgeted retention can supply its actual coordinates.
        if self.sources.contains_key(file) {
            self.declaration_ranges
                .insert(declaration.clone(), (range, blob));
        }
        range
    }

    fn enclosing_unit_for_name(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
        preferred_name: Option<&str>,
    ) -> Option<CodeUnit> {
        assert!(
            start_byte <= end_byte,
            "enclosing byte span end ({end_byte}) precedes start ({start_byte})"
        );
        if !record_render_source_read(analyzer, file, analyzer.indexed_blob_oid(file)) {
            return None;
        }
        let cache_key = (
            file.clone(),
            start_byte,
            end_byte,
            preferred_name.map(str::to_owned),
        );
        // An enclosing-unit hit consumes the declaration list's receipt too.
        let (declarations, _) = traversal_memo::derive(
            &self.file_declarations,
            analyzer,
            file.clone(),
            || {
                let blob = analyzer.indexed_blob_oid(file);
                record_render_source_read(analyzer, file, blob);
                Ok::<_, std::convert::Infallible>(Arc::new(
                    analyzer
                        .declarations(file)
                        .into_iter()
                        .map(|unit| {
                            let ranges = analyzer.ranges(&unit);
                            (unit, ranges)
                        })
                        .collect(),
                ))
            },
            |_| true,
        )
        .expect("declaration projection is infallible");
        if let Some(enclosing) = self.enclosing_units.get(&cache_key) {
            return enclosing.clone();
        }
        let enclosing =
            brokk_bifrost_core::analyzer::code_unit_index::narrowest_enclosing_by_bytes_preferring(
                declarations
                    .iter()
                    .map(|(code_unit, ranges)| (code_unit, ranges.iter().copied())),
                start_byte,
                end_byte,
                |code_unit: &&CodeUnit| {
                    preferred_name.is_some_and(|name| code_unit.identifier() == name)
                },
            )
            .cloned();
        self.enclosing_units.insert(cache_key, enclosing.clone());
        enclosing
    }
}

/// Run `query` across every language provider the analyzer exposes.
pub fn execute(analyzer: &dyn IAnalyzer, query: &CodeQuery) -> CodeQueryResult {
    execute_with_limits(analyzer, query, CodeQueryExecutionLimits::default())
}

/// Run `query` with access to the generation-bound semantic-oracle facade.
/// Receiver traversal uses this entrypoint in product code; the analyzer-only
/// entrypoint remains available for callers that do not own a workspace.
pub fn execute_workspace(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
) -> CodeQueryResult {
    execute_workspace_with_limits(
        workspace,
        flow_state,
        query,
        CodeQueryExecutionLimits::default(),
    )
}

/// Honor the query's root execution mode through the public Rust surface.
/// Ordinary callers that always want rows may continue to use [`execute`].
pub fn execute_request(analyzer: &dyn IAnalyzer, query: &CodeQuery) -> CodeQueryResponse {
    execute_request_with_limits(analyzer, query, CodeQueryExecutionLimits::default())
}

/// The reading-capture scope for an operation whose own deadline is known.
///
/// A read below a query cannot take a token through `IAnalyzer`, so the
/// request boundary carries it (#14874): a cached admission made for one
/// cancellable operation must answer that operation's cancellation, and nested
/// scopes find the token through `current_query_cancellation`. `None` keeps the
/// tokenless scope a caller with no deadline needs.
fn capturing_read_scope<'a>(
    analyzer: &'a dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> AnalyzerQueryScope<'a> {
    match cancellation {
        Some(cancellation) => AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(
            analyzer,
            cancellation,
        ),
        None => AnalyzerQueryScope::capturing_read_incompleteness(analyzer),
    }
}

/// The ordinary query scope for an operation whose own deadline is known.
/// `None` keeps the tokenless scope, which inherits any enclosing deadline.
fn cancellation_query_scope<'a>(
    analyzer: &'a dyn IAnalyzer,
    cancellation: Option<&CancellationToken>,
) -> AnalyzerQueryScope<'a> {
    match cancellation {
        Some(cancellation) => AnalyzerQueryScope::with_cancellation(analyzer, cancellation),
        None => AnalyzerQueryScope::new(analyzer),
    }
}

pub fn execute_request_with_limits(
    analyzer: &dyn IAnalyzer,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResponse {
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
    execute_request_internal(
        analyzer, &scope, None, None, query, limits, None, None, None,
    )
}

/// Honor the query's root execution mode with access to generation-bound
/// semantic oracles for receiver traversal.
pub fn execute_workspace_request(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
) -> CodeQueryResponse {
    execute_workspace_request_with_limits(
        workspace,
        flow_state,
        query,
        CodeQueryExecutionLimits::default(),
    )
}

pub fn execute_workspace_request_with_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResponse {
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        None,
        None,
        None,
    )
}

/// [`execute_workspace_request_with_limits`] with the host's build-phase
/// cancellation token for semantic IR preparation.
pub fn execute_workspace_request_with_limits_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        semantic_ir_build_cancellation,
        None,
        None,
    )
}

/// Execute against an immutable host registration snapshot.
///
/// The generation must be the same value captured in each registration. A
/// query-local capability context is created only for results/profile modes;
/// explain remains planning-only.
pub fn execute_workspace_request_with_registrations(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
) -> CodeQueryResponse {
    execute_workspace_request_with_registration_limits(
        workspace,
        flow_state,
        workspace_generation,
        registrations,
        query,
        CodeQueryExecutionLimits::default(),
    )
}

pub fn execute_workspace_request_with_registration_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResponse {
    execute_workspace_request_with_registrations_and_limits(
        workspace,
        flow_state,
        workspace_generation,
        registrations,
        query,
        limits,
        None,
    )
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CodeQueryExecutionBudget {
    // Query-wide physical relation scans; excluded from content admission.
    call_scanned_files: usize,
    call_scanned_source_bytes: usize,
    // Incoming-only operational work, reset at each expansion; never admission.
    callers_scanned_files: usize,
    callers_scanned_source_bytes: usize,
    call_examined_references: usize,
    call_declarations: usize,
    call_sites: usize,
    call_terminals: usize,
    refused_lane: Option<(usize, usize, usize, usize)>,
    scanned_files: usize,
    scanned_source_bytes: usize,
    fact_nodes: usize,
    examined_references: usize,
    pipeline_rows: usize,
    provenance_steps: usize,
    retained_evidence_bytes: usize,
    import_files_resolved: usize,
    import_edges_resolved: usize,
}

impl CodeQueryExecutionBudget {
    fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            call_scanned_files: self
                .call_scanned_files
                .saturating_sub(earlier.call_scanned_files),
            call_scanned_source_bytes: self
                .call_scanned_source_bytes
                .saturating_sub(earlier.call_scanned_source_bytes),
            callers_scanned_files: self
                .callers_scanned_files
                .saturating_sub(earlier.callers_scanned_files),
            callers_scanned_source_bytes: self
                .callers_scanned_source_bytes
                .saturating_sub(earlier.callers_scanned_source_bytes),
            call_examined_references: self
                .call_examined_references
                .saturating_sub(earlier.call_examined_references),
            call_declarations: self
                .call_declarations
                .saturating_sub(earlier.call_declarations),
            call_sites: self.call_sites.saturating_sub(earlier.call_sites),
            call_terminals: self.call_terminals.saturating_sub(earlier.call_terminals),
            refused_lane: self.refused_lane,
            scanned_files: self.scanned_files.saturating_sub(earlier.scanned_files),
            scanned_source_bytes: self
                .scanned_source_bytes
                .saturating_sub(earlier.scanned_source_bytes),
            fact_nodes: self.fact_nodes.saturating_sub(earlier.fact_nodes),
            examined_references: self
                .examined_references
                .saturating_sub(earlier.examined_references),
            pipeline_rows: self.pipeline_rows.saturating_sub(earlier.pipeline_rows),
            provenance_steps: self
                .provenance_steps
                .saturating_sub(earlier.provenance_steps),
            retained_evidence_bytes: self
                .retained_evidence_bytes
                .saturating_sub(earlier.retained_evidence_bytes),
            import_files_resolved: self
                .import_files_resolved
                .saturating_sub(earlier.import_files_resolved),
            import_edges_resolved: self
                .import_edges_resolved
                .saturating_sub(earlier.import_edges_resolved),
        }
    }

    fn saturating_add(self, other: Self) -> Self {
        Self {
            call_scanned_files: self
                .call_scanned_files
                .saturating_add(other.call_scanned_files),
            call_scanned_source_bytes: self
                .call_scanned_source_bytes
                .saturating_add(other.call_scanned_source_bytes),
            callers_scanned_files: self
                .callers_scanned_files
                .saturating_add(other.callers_scanned_files),
            callers_scanned_source_bytes: self
                .callers_scanned_source_bytes
                .saturating_add(other.callers_scanned_source_bytes),
            call_examined_references: self
                .call_examined_references
                .saturating_add(other.call_examined_references),
            call_declarations: self
                .call_declarations
                .saturating_add(other.call_declarations),
            call_sites: self.call_sites.saturating_add(other.call_sites),
            call_terminals: self.call_terminals.saturating_add(other.call_terminals),
            refused_lane: self.refused_lane.or(other.refused_lane),
            scanned_files: self.scanned_files.saturating_add(other.scanned_files),
            scanned_source_bytes: self
                .scanned_source_bytes
                .saturating_add(other.scanned_source_bytes),
            fact_nodes: self.fact_nodes.saturating_add(other.fact_nodes),
            examined_references: self
                .examined_references
                .saturating_add(other.examined_references),
            pipeline_rows: self.pipeline_rows.saturating_add(other.pipeline_rows),
            provenance_steps: self.provenance_steps.saturating_add(other.provenance_steps),
            retained_evidence_bytes: self
                .retained_evidence_bytes
                .saturating_add(other.retained_evidence_bytes),
            import_files_resolved: self
                .import_files_resolved
                .saturating_add(other.import_files_resolved),
            import_edges_resolved: self
                .import_edges_resolved
                .saturating_add(other.import_edges_resolved),
        }
    }

    fn fair_lanes(self) -> [usize; 6] {
        [
            self.scanned_files,
            self.scanned_source_bytes,
            self.fact_nodes.saturating_add(self.examined_references),
            self.pipeline_rows.max(self.provenance_steps),
            self.retained_evidence_bytes,
            self.call_declarations
                .saturating_add(self.call_sites)
                .saturating_add(self.call_terminals),
        ]
    }
}

#[derive(Debug)]
struct FairSeedBudgetState {
    usage: Vec<CodeQueryExecutionBudget>,
    finished: Vec<bool>,
    failed: bool,
    ledger: SeedScanLedger,
}

/// Per-file charges already admitted against one query execution's budget.
///
/// Compatible union branches (same language and file scope, different match
/// predicates) revisit the same files; the source bytes are read and the
/// normalized facts extracted once, with every later visit served from the
/// provider memory cache. This ledger lets those later visits skip the
/// already-admitted per-file charges so one execution meters each file's
/// extraction once, while files a branch alone visits still pay full price.
/// Sequential execution keeps one ledger on `QueryExecutionState`; parallel
/// union branches share the one inside `FairSeedBudgetState`, where
/// check-admit-mark is atomic under the coordinator mutex.
#[derive(Debug, Default, Clone)]
struct SeedScanLedger {
    /// The file's `scanned_files` / `scanned_source_bytes` charge was
    /// admitted (either access mode).
    scanned: HashMap<(Language, ProjectFile), ScannedFile>,
    /// The file's complete fact-node count was admitted by a Scan-access
    /// seed. Indexed access never marks this: its candidate charges are
    /// branch-specific and stay per-branch.
    fully_charged: HashSet<(Language, ProjectFile)>,
}

#[derive(Debug, Clone, Copy)]
struct ScannedFile {
    /// Parallel-union admissions are visible to site reads only: existing seed
    /// admission must keep its prior accounting behavior.
    seed_visible: bool,
    source_bound: usize,
}

#[derive(Debug)]
struct FairSeedBudgetCoordinator {
    base: CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    branch_count: usize,
    cancellation: Option<CancellationToken>,
    state: Mutex<FairSeedBudgetState>,
    changed: Condvar,
    wait_ns: AtomicU64,
    waiters: AtomicUsize,
}

#[derive(Debug, Clone)]
struct FairSeedBudgetLease {
    coordinator: Arc<FairSeedBudgetCoordinator>,
    branch: usize,
}

enum FairSeedBudgetAdmission {
    Admitted,
    Rejected(CodeQueryExecutionBudget),
    Cancelled,
}

/// Which per-file charge a shared admission covers in the [`SeedScanLedger`].
#[derive(Clone, Copy)]
enum SeedChargeLane {
    /// `scanned_files` / `scanned_source_bytes` for one file.
    Scanned,
    /// The complete fact-node count of one Scan-access file.
    FullFacts,
}

impl SeedChargeLane {
    fn contains(self, ledger: &SeedScanLedger, key: &(Language, ProjectFile)) -> bool {
        match self {
            Self::Scanned => ledger.scanned.contains_key(key),
            Self::FullFacts => ledger.fully_charged.contains(key),
        }
    }

    fn insert(
        self,
        ledger: &mut SeedScanLedger,
        key: (Language, ProjectFile),
        source_bytes: usize,
    ) {
        match self {
            Self::Scanned => {
                ledger.scanned.insert(
                    key,
                    ScannedFile {
                        seed_visible: true,
                        source_bound: source_bytes.saturating_mul(4),
                    },
                );
            }
            Self::FullFacts => {
                ledger.fully_charged.insert(key);
            }
        }
    }
}

enum FairSeedBudgetSharedAdmission {
    /// An earlier seed scan in this execution already admitted this file's
    /// charge; the caller must not raise its local budget.
    AlreadyCharged,
    Admitted,
    Rejected(CodeQueryExecutionBudget),
    Cancelled,
}

fn accumulated_seed_budget(
    base: CodeQueryExecutionBudget,
    usage: &[CodeQueryExecutionBudget],
) -> CodeQueryExecutionBudget {
    usage
        .iter()
        .copied()
        .fold(base, CodeQueryExecutionBudget::saturating_add)
}

impl FairSeedBudgetCoordinator {
    fn new(
        base: CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
        branch_count: usize,
        cancellation: Option<&CancellationToken>,
    ) -> Arc<Self> {
        debug_assert!(branch_count >= 2);
        Arc::new(Self {
            base,
            limits,
            branch_count,
            cancellation: cancellation.cloned(),
            state: Mutex::new(FairSeedBudgetState {
                usage: vec![CodeQueryExecutionBudget::default(); branch_count],
                finished: vec![false; branch_count],
                failed: false,
                ledger: SeedScanLedger::default(),
            }),
            changed: Condvar::new(),
            wait_ns: AtomicU64::new(0),
            waiters: AtomicUsize::new(0),
        })
    }

    fn lease(self: &Arc<Self>, branch: usize) -> FairSeedBudgetLease {
        debug_assert!(branch < self.branch_count);
        FairSeedBudgetLease {
            coordinator: Arc::clone(self),
            branch,
        }
    }

    fn maximum_pipeline_rows(&self) -> usize {
        self.limits.max_pipeline_rows
    }

    fn limits_lanes(&self) -> [usize; 6] {
        [
            self.limits.max_scanned_files,
            self.limits.max_scanned_source_bytes,
            self.limits.max_fact_nodes,
            self.limits.max_pipeline_rows,
            self.limits.semantic.max_retained_bytes.min(8 * 1024 * 1024),
            self.limits.max_call_answers,
        ]
    }

    fn branch_allowance(&self, state: &FairSeedBudgetState, branch: usize) -> [usize; 6] {
        let base = self.base.fair_lanes();
        let limits = self.limits_lanes();
        let mut used = base;
        for earlier in 0..branch {
            let remaining = self.branch_count.saturating_sub(earlier).max(1);
            let earlier_allowance: [usize; 6] = std::array::from_fn(|lane| {
                limits[lane].saturating_sub(used[lane]).div_ceil(remaining)
            });
            let actual = state.usage[earlier].fair_lanes();
            for lane in 0..used.len() {
                used[lane] = used[lane].saturating_add(if state.finished[earlier] {
                    actual[lane]
                } else {
                    earlier_allowance[lane]
                });
            }
        }
        let remaining = self.branch_count.saturating_sub(branch).max(1);
        std::array::from_fn(|lane| limits[lane].saturating_sub(used[lane]).div_ceil(remaining))
    }

    fn global_projected(
        &self,
        state: &FairSeedBudgetState,
        branch: usize,
        local_delta: CodeQueryExecutionBudget,
    ) -> CodeQueryExecutionBudget {
        accumulated_seed_budget(self.base, &state.usage[..branch]).saturating_add(local_delta)
    }

    fn committed_budget(&self) -> CodeQueryExecutionBudget {
        let state = self.state.lock().expect("fair seed budget lock poisoned");
        accumulated_seed_budget(self.base, &state.usage)
    }

    fn wait_ns(&self) -> u64 {
        self.wait_ns.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn waiting_branches(&self) -> usize {
        self.waiters.load(Ordering::Acquire)
    }

    fn fail(&self) {
        let mut state = self.state.lock().expect("fair seed budget lock poisoned");
        state.failed = true;
        self.changed.notify_all();
    }
}

impl FairSeedBudgetLease {
    fn budget_before_branch(&self) -> CodeQueryExecutionBudget {
        let state = self
            .coordinator
            .state
            .lock()
            .expect("fair seed budget lock poisoned");
        accumulated_seed_budget(self.coordinator.base, &state.usage[..self.branch])
    }

    fn admit(&self, projected_local: CodeQueryExecutionBudget) -> FairSeedBudgetAdmission {
        let local_delta = projected_local.saturating_sub(self.coordinator.base);
        let requested = local_delta.fair_lanes();
        let mut state = self
            .coordinator
            .state
            .lock()
            .expect("fair seed budget lock poisoned");
        loop {
            if state.failed {
                // A cancelled admission cancels the branch's execution, which
                // the query returns as its verdict.
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                return FairSeedBudgetAdmission::Cancelled;
            }
            if self
                .coordinator
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                return FairSeedBudgetAdmission::Cancelled;
            }
            let allowance = self.coordinator.branch_allowance(&state, self.branch);
            if requested
                .iter()
                .zip(allowance)
                .all(|(requested, allowance)| *requested <= allowance)
            {
                state.usage[self.branch] = local_delta;
                return FairSeedBudgetAdmission::Admitted;
            }
            if state.finished[..self.branch]
                .iter()
                .all(|finished| *finished)
            {
                for (&used, limit) in requested.iter().zip(allowance) {
                    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                        used, limit,
                    )
                    .try_allow(0)
                    .ok();
                }
                let mut projected =
                    self.coordinator
                        .global_projected(&state, self.branch, local_delta);
                projected.refused_lane = requested
                    .iter()
                    .zip(allowance)
                    .enumerate()
                    .find(|(_, (used, limit))| **used > *limit)
                    .map(|(lane, (used, limit))| {
                        (
                            lane,
                            state.usage[self.branch].fair_lanes()[lane],
                            *used,
                            limit,
                        )
                    });
                return FairSeedBudgetAdmission::Rejected(projected);
            }
            let wait_started = Instant::now();
            self.coordinator.waiters.fetch_add(1, Ordering::AcqRel);
            let (next_state, _) = self
                .coordinator
                .changed
                .wait_timeout(state, Duration::from_millis(2))
                .expect("fair seed budget lock poisoned while waiting");
            self.coordinator.waiters.fetch_sub(1, Ordering::AcqRel);
            self.coordinator
                .wait_ns
                .fetch_add(elapsed_ns(wait_started), Ordering::Relaxed);
            state = next_state;
        }
    }

    /// [`Self::admit`] for a per-file charge shared across branches: checks
    /// the coordinator ledger, admits, and marks atomically under the
    /// coordinator mutex so concurrent branches cannot both charge one file.
    fn admit_shared(
        &self,
        lane: SeedChargeLane,
        key: &(Language, ProjectFile),
        projected_local: CodeQueryExecutionBudget,
        source_bytes: usize,
    ) -> FairSeedBudgetSharedAdmission {
        let local_delta = projected_local.saturating_sub(self.coordinator.base);
        let requested = local_delta.fair_lanes();
        let mut state = self
            .coordinator
            .state
            .lock()
            .expect("fair seed budget lock poisoned");
        loop {
            // Re-check on every wake: another branch may have charged this
            // file while this one waited for allowance.
            if lane.contains(&state.ledger, key) {
                return FairSeedBudgetSharedAdmission::AlreadyCharged;
            }
            if state.failed {
                // As in `admit`: the cancelled execution carries the verdict.
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                return FairSeedBudgetSharedAdmission::Cancelled;
            }
            if self
                .coordinator
                .cancellation
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                return FairSeedBudgetSharedAdmission::Cancelled;
            }
            let allowance = self.coordinator.branch_allowance(&state, self.branch);
            if requested
                .iter()
                .zip(allowance)
                .all(|(requested, allowance)| *requested <= allowance)
            {
                state.usage[self.branch] = local_delta;
                lane.insert(&mut state.ledger, key.clone(), source_bytes);
                return FairSeedBudgetSharedAdmission::Admitted;
            }
            if state.finished[..self.branch]
                .iter()
                .all(|finished| *finished)
            {
                for (&used, limit) in requested.iter().zip(allowance) {
                    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                        used, limit,
                    )
                    .try_allow(0)
                    .ok();
                }
                let mut projected =
                    self.coordinator
                        .global_projected(&state, self.branch, local_delta);
                projected.refused_lane = requested
                    .iter()
                    .zip(allowance)
                    .enumerate()
                    .find(|(_, (used, limit))| **used > *limit)
                    .map(|(lane, (used, limit))| {
                        (
                            lane,
                            state.usage[self.branch].fair_lanes()[lane],
                            *used,
                            limit,
                        )
                    });
                return FairSeedBudgetSharedAdmission::Rejected(projected);
            }
            let wait_started = Instant::now();
            self.coordinator.waiters.fetch_add(1, Ordering::AcqRel);
            let (next_state, _) = self
                .coordinator
                .changed
                .wait_timeout(state, Duration::from_millis(2))
                .expect("fair seed budget lock poisoned while waiting");
            self.coordinator.waiters.fetch_sub(1, Ordering::AcqRel);
            self.coordinator
                .wait_ns
                .fetch_add(elapsed_ns(wait_started), Ordering::Relaxed);
            state = next_state;
        }
    }

    fn finish(&self, local_budget: CodeQueryExecutionBudget) {
        let mut state = self
            .coordinator
            .state
            .lock()
            .expect("fair seed budget lock poisoned");
        state.usage[self.branch] = local_budget.saturating_sub(self.coordinator.base);
        state.finished[self.branch] = true;
        self.coordinator.changed.notify_all();
    }
}

#[cfg(test)]
thread_local! {
    static TEST_DISABLE_SEED_MEMO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn seed_memo_allowed() -> bool {
    #[cfg(test)]
    {
        TEST_DISABLE_SEED_MEMO.with(|disabled| !disabled.get())
    }
    #[cfg(not(test))]
    {
        true
    }
}

struct CachedSeedExecution {
    rows: Vec<PipelineRow>,
    _reservation: MemoryReservation,
    diagnostics: Vec<CodeQueryDiagnostic>,
    gap_receipt: GapReceipt,
    gap_evidence: GapEvidence,
    // The bounded sample shares the cached diagnostics' lifetime and lack of
    // grant accounting; it must not change seed memo admission.
    gap_sites: Arc<GapSiteAccumulator<CodeQueryDiagnosticCode>>,
    seed_identity: SeedGapIdentity,
    truncated: bool,
    /// Whether the cached rows exhaust the seed relation, independently of
    /// whether an enclosing limit can still return a semantically complete
    /// response from a terminal-cap probe.
    complete: Option<bool>,
}

/// One query's optional analyzed-file listing. The first consumer captures the
/// listing's read receipt; later consumers replay it into their own ledgers.
#[derive(Default)]
struct QueryFileInventory {
    captured: std::cell::OnceCell<(
        Vec<ProjectFile>,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        ReuseVerdict,
    )>,
}

impl QueryFileInventory {
    fn files(
        &self,
        analyzer: &dyn IAnalyzer,
        list: impl FnOnce() -> Vec<ProjectFile>,
    ) -> &[ProjectFile] {
        let mut filled = false;
        let (files, receipt, _) = self.captured.get_or_init(|| {
            filled = true;
            let ((files, reuse), receipt) =
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                    analyzer,
                    || {
                        let mut reuse = ReuseVerdict::Content;
                        let scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
                        let stopped_before = analyzer
                            .active_query_cancellation()
                            .is_some_and(|token| token.is_cancelled());
                        let files = list();
                        if stopped_before
                            || analyzer
                                .active_query_cancellation()
                                .is_some_and(|token| token.is_cancelled())
                            || scope.store_error().is_some()
                            || scope.read_completion().is_err()
                        {
                            // The listing's own capture joins the verdict, so
                            // its receipt carries it to every replay.
                            analyzer.mark_execution_dependent();
                            analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
                            reuse = EXECUTION_DEPENDENT;
                        }
                        (files, reuse)
                    },
                );
            (files, receipt, reuse)
        });
        if !filled {
            receipt.replay(analyzer);
        }
        files
    }

    /// The listing's verdict, `Content` while nothing has listed it.
    fn reuse(&self) -> ReuseVerdict {
        self.captured
            .get()
            .map_or(ReuseVerdict::Content, |(_, receipt, reuse)| {
                reuse.join(receipt.reuse_verdict())
            })
    }
}

struct QueryExecutionState<'a> {
    /// A nested workspace plan must not erase an outer seed-slice boundary.
    initially_seed_sliced: bool,
    /// Enabled only while evaluating an operand of a keyed join.
    collect_consumed_coverage: bool,
    sink_demand: Option<reached_sinks::SinkDemandExecution>,
    analyzer: &'a dyn IAnalyzer,
    workspace: Option<&'a WorkspaceAnalyzer>,
    cancellation: Option<&'a CancellationToken>,
    /// Which files the seed scanners enumerate. Narrowed only by a unit
    /// execution; every derived-value expansion still sees the workspace.
    scope: CodeQueryExecutionScope<'a>,
    refused_differences: Option<
        &'a HashMap<
            Vec<usize>,
            brokk_bifrost_rql_api::structural::search::refusal_gaps::RefusedDifferenceRows,
        >,
    >,
    /// Path from the outer query to the root of a separately lowered sink plan.
    authored_plan_prefix: Vec<usize>,
    capability_obligations: Option<&'a relation_capabilities::CapabilityObligations>,
    /// Set when a difference node had to clear rows globally (e.g. a row with
    /// nonportable path identity), so the query root also fails closed.
    refused_difference_global_clear: bool,
    /// Languages in this run's seed-file inventory, independent of provider
    /// registration and of any branch's language or path filters.
    scanned_languages: ScannedLanguages,
    /// Rows each plan operator emitted, indexed by its physical plan node.
    /// `max_step_outputs` is enforced per step and has no other counter.
    step_outputs: Vec<u64>,
    /// The distinct sites the plan's anchor seeds emitted, for
    /// `CodeQueryBudgetedWork::candidate_sites`. Parallel union branches own
    /// forks of this set and the parent merges them back.
    candidate_sites: HashSet<SeedSite>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    budget: CodeQueryExecutionBudget,
    memory_budget: Arc<ExecutionMemoryBudget>,
    memory_peak: Arc<ExecutionMemoryPeak>,
    depth_bound_status: Option<DepthBoundStatus>,
    depth_answers: Vec<units::BoundedCallAnswer>,
    // Only a fresh outer execution of a single-invocation plan may disable this.
    seed_memo_enabled: bool,
    seed_cache: SeedMemo,
    /// Per-file charges already admitted in this execution; parallel union
    /// branches use the coordinator's ledger through their lease instead.
    seed_scan_ledger: SeedScanLedger,
    indexed_declarations: IndexedDeclarations,
    reference_cache: ReferenceTraversalCache,
    call_cache: CallTraversalCache,
    call_binding_identity_request: call_binding::CallBindingIdentityRequest,
    occurrence_cache: OccurrenceTraversalCache,
    environment_cache: EnvironmentTraversalCache,
    materialization_cache: materialization::MaterializationTraversalCache,
    edge_cache: EdgeTraversalCache,
    flow_state_cache: FlowStateTraversalCache<'a>,
    control_relation_cache: ControlRelationTraversalCache,
    branch_relation_cache: BranchRelationTraversalCache,
    cpp_expression_cache: HashMap<
        ProjectFile,
        Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>,
    >,
    cpp_class_fact_cache:
        HashMap<ProjectFile, Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>>,
    cpp_class_declaration_cache: HashMap<
        ProjectFile,
        Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>,
    >,
    rust_marker_impls_cache: rust_marker_impls::RustMarkerImplsCache,
    /// Query-local callable metrics expansion results; never retained by the workspace.
    callable_metrics_cache: HashMap<
        ProjectFile,
        Option<
            Vec<(
                CodeUnit,
                brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
            )>,
        >,
    >,
    failure_handler_state_cache: FailureHandlerStateCache,
    topology_cache: TopologyTraversalCache,
    rewrite_path_cache: RewritePathTraversalCache,
    path_cache: PathTraversalCache,
    configuration_cache: ConfigurationFactsTraversalCache,
    // Parallel seed branches retain separate domains and account for their own
    // work. A shared blocking initializer could cycle through fair budget waits.
    comparison_chain_operators: HashMap<ProjectFile, Arc<seeds::ComparisonChainOperators>>,
    receiver_facts: HashMap<ProjectFile, Arc<FileFacts>>,
    /// Reused for the full lifetime of this CodeQuery, including later
    /// receiver steps that resolve additional selected native sites.
    receiver_service: Option<ReceiverQueryService<'a>>,
    semantic: Option<SemanticQueryContext<'a>>,
    /// Completed rows held by an enclosing frame or by a finished sibling
    /// operand while this frame runs. Each holder whose rows retain a semantic
    /// artifact handle keeps the request from releasing its artifacts.
    pinned_row_artifacts: usize,
    semantic_factory: Box<dyn Fn() -> Option<SemanticQueryContext<'a>> + Send + Sync + 'a>,
    call_shape_work: CodeQuerySemanticWork,
    import_graph: Option<RequestLocalDirectImportGraph>,
    import_graph_content: Option<WorkspaceContentIdentity>,
    /// The target content identity and its last persisted import-graph refusal.
    /// The receipt records the number of stale files needed against a specific
    /// stored graph. A later step skips planning while both identities match and
    /// its allowance remains below that need.
    import_refresh_refusal: Option<(
        WorkspaceContentIdentity,
        brokk_bifrost_analysis::analyzer::PersistedImportGraphRefusal,
    )>,
    direct_import_layer: Option<DerivedLayerHandle>,
    direct_import_layer_content: Option<WorkspaceContentIdentity>,
    deferred_derived_builds: HashSet<DerivedLayerRequest>,
    cache_profile: Option<QueryCacheProfile>,
    profile: Option<QueryExecutionProfile>,
    retained_value_census: Option<QueryRetainedValueCensus>,
    structural_index_session: QueryStructuralIndexSession,
    structural_recovered_inventories: Arc<Mutex<seeds::RecoveredInventories>>,
    access_mode: StructuralAccessMode,
    access_failure: Option<String>,
    parallel_seed_budget: Option<FairSeedBudgetLease>,
    /// Write sites the Java field rules read beyond each seed file.
    java_write_sites: java_language_rules::JavaWriteSites,
    scheduler_workers: usize,
    /// The execution dependences this execution marked, joined as each is
    /// marked. The result returns it as its reuse verdict.
    reuse: ReuseVerdict,
}

/// Emission history belongs to the execution consuming the diagnostics.
#[derive(Default)]
struct QueryReportingState {
    occurrence: occurrences::OccurrenceReportingState,
    environment: environment::EnvironmentReportingState,
    materialization: materialization::MaterializationReportingState,
    edge: edges::EdgeReportingState,
    control_relation: control_relations::ControlRelationReportingState,
    branch_relation: branch_relations::BranchRelationReportingState,
    failure_handler: failure_handler_state::FailureHandlerReportingState,
    topology: topology_rows::TopologyReportingState,
    rewrite_path: rewrite_paths::RewritePathReportingState,
    reference: ReferenceReportingState,
    call: CallReportingState,
    effect: effects::EffectReportingState,
    semantic: semantic::SemanticReportingState,
}

struct ReportingScopeGuard<'scope, 'query> {
    state: &'scope mut QueryExecutionState<'query>,
    saved: QueryReportingState,
}

impl<'query> std::ops::Deref for ReportingScopeGuard<'_, 'query> {
    type Target = QueryExecutionState<'query>;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

impl std::ops::DerefMut for ReportingScopeGuard<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.state
    }
}

impl Drop for ReportingScopeGuard<'_, '_> {
    fn drop(&mut self) {
        self.state
            .replace_reporting_state(std::mem::take(&mut self.saved));
    }
}

impl<'query> QueryExecutionState<'query> {
    fn enter_isolated_reporting_scope(&mut self) -> ReportingScopeGuard<'_, 'query> {
        let saved = self.replace_reporting_state(QueryReportingState::default());
        ReportingScopeGuard { state: self, saved }
    }

    fn replace_reporting_state(&mut self, reporting: QueryReportingState) -> QueryReportingState {
        QueryReportingState {
            occurrence: std::mem::replace(
                &mut self.occurrence_cache.reporting,
                reporting.occurrence,
            ),
            environment: std::mem::replace(
                &mut self.environment_cache.reporting,
                reporting.environment,
            ),
            materialization: std::mem::replace(
                &mut self.materialization_cache.reporting,
                reporting.materialization,
            ),
            edge: std::mem::replace(&mut self.edge_cache.reporting, reporting.edge),
            control_relation: std::mem::replace(
                &mut self.control_relation_cache.reporting,
                reporting.control_relation,
            ),
            branch_relation: std::mem::replace(
                &mut self.branch_relation_cache.reporting,
                reporting.branch_relation,
            ),
            failure_handler: std::mem::replace(
                &mut self.failure_handler_state_cache.reporting,
                reporting.failure_handler,
            ),
            topology: std::mem::replace(&mut self.topology_cache.reporting, reporting.topology),
            rewrite_path: std::mem::replace(
                &mut self.rewrite_path_cache.reporting,
                reporting.rewrite_path,
            ),
            reference: std::mem::replace(&mut self.reference_cache.reporting, reporting.reference),
            call: std::mem::replace(&mut self.call_cache.reporting, reporting.call),
            effect: self
                .call_cache
                .effects
                .read_mut(&memo_attribution(self.analyzer), |cache| {
                    std::mem::replace(&mut cache.reporting, reporting.effect)
                }),
            semantic: self
                .semantic
                .as_mut()
                .map_or_else(Default::default, |context| {
                    std::mem::replace(&mut context.reporting, reporting.semantic)
                }),
        }
    }
}

#[derive(Clone, Copy)]
enum DirectImportAccess<'a> {
    RequestLocal(&'a RequestLocalDirectImportGraph),
    Snapshot(&'a DirectImportTopology),
    Persisted(&'a PersistedImportAdjacency),
}

enum ImportSourceRead {
    Complete(Vec<ProjectFile>),
    Unsupported,
    Incomplete(Vec<ProjectFile>),
}

impl DirectImportAccess<'_> {
    fn gaps_for(
        &self,
        seeds: &[ProjectFile],
        direction: PersistedImportDirection,
        remaining_budget: Option<usize>,
    ) -> (
        Vec<(
            String,
            brokk_bifrost_core::analyzer::capabilities::ImportSourceGapKind,
        )>,
        usize,
        bool,
    ) {
        use brokk_bifrost_core::analyzer::capabilities::ImportSourceGap;
        if seeds.is_empty() {
            return (Vec::new(), 0, false);
        }
        let paths = seeds
            .iter()
            .map(brokk_bifrost_core::path_utils::rel_path_string)
            .collect::<std::collections::HashSet<_>>();
        let mut selected = std::collections::BTreeSet::new();
        let mut inspected = 0_usize;
        let mut exceeded = false;
        let mut visit = |source: &str, gaps: &[ImportSourceGap]| {
            if let Some(limit) = remaining_budget {
                inspected = inspected.saturating_add(1);
                if inspected > limit {
                    exceeded = true;
                    return false;
                }
            }
            for gap in gaps {
                let relevant = match direction {
                    PersistedImportDirection::Reverse => {
                        gap.candidates.as_ref().is_none_or(|candidates| {
                            candidates.iter().any(|candidate| paths.contains(candidate))
                        })
                    }
                    PersistedImportDirection::Forward => paths.contains(source),
                };
                if relevant {
                    selected.insert((source.to_owned(), gap.kind));
                    if selected.len() > 16 {
                        selected.pop_last();
                    }
                }
            }
            true
        };
        match self {
            Self::RequestLocal(graph) => {
                if direction == PersistedImportDirection::Forward {
                    let mut seen = std::collections::HashSet::new();
                    for file in seeds {
                        if seen.insert(file)
                            && let Some(gaps) = graph.source_gaps_for(file)
                            && !visit(&brokk_bifrost_core::path_utils::rel_path_string(file), gaps)
                        {
                            break;
                        }
                    }
                } else {
                    for (file, gaps) in graph.source_gaps() {
                        if !visit(&brokk_bifrost_core::path_utils::rel_path_string(file), gaps) {
                            break;
                        }
                    }
                }
            }
            Self::Snapshot(graph) => {
                if direction == PersistedImportDirection::Forward {
                    let mut seen = std::collections::HashSet::new();
                    for file in seeds {
                        if seen.insert(file)
                            && let Some(gaps) = graph.source_gaps_for(file)
                            && !visit(&brokk_bifrost_core::path_utils::rel_path_string(file), gaps)
                        {
                            break;
                        }
                    }
                } else {
                    for (file, gaps) in graph.source_gaps() {
                        if !visit(&brokk_bifrost_core::path_utils::rel_path_string(file), gaps) {
                            break;
                        }
                    }
                }
            }
            Self::Persisted(graph) => {
                for (source, gaps) in &graph.gaps {
                    if !visit(source, gaps) {
                        break;
                    }
                }
            }
        }
        (selected.into_iter().collect(), inspected, exceeded)
    }

    fn imports_of(&self, file: &ProjectFile) -> ImportSourceRead {
        match self {
            Self::RequestLocal(graph) => {
                if !graph.supports_source(file) {
                    ImportSourceRead::Unsupported
                } else if graph.forward_relation_complete(std::slice::from_ref(file)) {
                    ImportSourceRead::Complete(graph.imports_of(file))
                } else {
                    ImportSourceRead::Incomplete(graph.imports_of(file))
                }
            }
            Self::Snapshot(topology) => topology
                .imports_of(file)
                .map_or(ImportSourceRead::Unsupported, ImportSourceRead::Complete),
            Self::Persisted(adjacency) => adjacency
                .by_file
                .get(file)
                .cloned()
                .map_or(ImportSourceRead::Unsupported, ImportSourceRead::Complete),
        }
    }

    fn importers_of(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        match self {
            Self::RequestLocal(graph) => graph.importers_of(file),
            Self::Snapshot(topology) => topology.known_importers_of(file),
            Self::Persisted(adjacency) => adjacency.by_file.get(file).cloned().unwrap_or_default(),
        }
    }

    fn unsupported_languages(&self) -> Vec<Language> {
        match self {
            Self::RequestLocal(graph) => graph.unsupported_languages(),
            Self::Snapshot(topology) => topology.unsupported_languages(),
            Self::Persisted(_) => Vec::new(),
        }
    }
}

type SeedGapIdentity = String;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GapSiteProducerKey {
    Seed(SeedGapIdentity),
    Memo(GapSiteMemoKey),
}

/// Keep a seed's sample with its selected attempt until plan arms combine.
/// Identical seed inputs are one logical producer even when the memo replays it.
#[derive(Debug, Clone, Default)]
struct GapSiteContributions {
    direct: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    seeds: HashMap<GapSiteProducerKey, Arc<GapSiteAccumulator<CodeQueryDiagnosticCode>>>,
}

impl GapSiteContributions {
    fn add_seed(
        &mut self,
        identity: SeedGapIdentity,
        sample: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    ) {
        self.add_producer(GapSiteProducerKey::Seed(identity), Arc::new(sample));
    }

    fn add_memo(
        &mut self,
        key: GapSiteMemoKey,
        sample: Arc<GapSiteAccumulator<CodeQueryDiagnosticCode>>,
    ) {
        self.add_producer(GapSiteProducerKey::Memo(key), sample);
    }

    fn add_producer(
        &mut self,
        identity: GapSiteProducerKey,
        sample: Arc<GapSiteAccumulator<CodeQueryDiagnosticCode>>,
    ) {
        if sample.is_empty() {
            return;
        }
        if let Some(existing) = self.seeds.get_mut(&identity) {
            // Fair-share limits may expose different portions of one producer.
            // Count it once: choose the greatest total, then the smallest
            // canonical item list, independently of branch or retry order.
            let replace = sample.total_observations() > existing.total_observations()
                || (sample.total_observations() == existing.total_observations()
                    && sample.canonical_cmp(existing).is_lt());
            if replace {
                *existing = sample;
            }
        } else {
            self.seeds.insert(identity, sample);
        }
    }

    fn merge(&mut self, other: Self) {
        self.direct.merge(other.direct);
        for (identity, sample) in other.seeds {
            self.add_producer(identity, sample);
        }
    }

    fn into_sample(mut self) -> GapSiteAccumulator<CodeQueryDiagnosticCode> {
        for (_, sample) in self.seeds {
            self.direct.merge(Arc::unwrap_or_clone(sample));
        }
        self.direct
    }
}

#[derive(Debug)]
struct PlanExecution {
    rows: Vec<PipelineRow>,
    stop: PlanStop,
    withholding: DifferenceWithholding,
    reservation: MemoryReservation,
    // Each branch owns its gap evidence so a scheduler worker or a retried
    // attempt cannot contribute to another branch's result implicitly.
    gap_receipt: GapReceipt,
    gap_evidence: GapEvidence,
    consumed_coverage: consumed_coverage::ConsumedCoverage,
    gap_sites: GapSiteContributions,
    seed_identity: Option<SeedGapIdentity>,
    except_file_local: bool,
}

/// Candidates removed for lack of exclusion proof. Their absence cannot
/// authorize a later union arm to supply a different representative.
#[derive(Debug, Default)]
struct DifferenceWithholding {
    withheld_union_keys: HashMap<PipelineKey, Option<environment::BindingKey>>,
    has_unmapped_withheld_rows: bool,
}

impl DifferenceWithholding {
    fn is_empty(&self) -> bool {
        self.withheld_union_keys.is_empty() && !self.has_unmapped_withheld_rows
    }

    fn lose_key_mapping(&mut self) {
        self.has_unmapped_withheld_rows |= !self.withheld_union_keys.is_empty();
        self.withheld_union_keys.clear();
    }

    fn record(&mut self, value: &PipelineValue) {
        let difference_key = match value {
            PipelineValue::Binding(binding) => Some(binding.set_difference_key()),
            _ => None,
        };
        self.withheld_union_keys.insert(value.key(), difference_key);
    }

    fn retain_rows(
        &mut self,
        rows: &mut Vec<PipelineRow>,
        mut keep: impl FnMut(&PipelineRow) -> bool,
    ) -> usize {
        let before = rows.len();
        rows.retain(|row| {
            let keep = keep(row);
            if !keep {
                self.record(&row.value);
            }
            keep
        });
        before - rows.len()
    }
}

/// How one plan node's execution ended. Every stop other than `Ran` leaves
/// the rows truncated, so a halted or cancelled execution that claims its
/// rows are whole cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanStop {
    /// The node produced every row its caps allowed.
    Ran,
    /// A configured terminal result cap bounded otherwise complete rows.
    ConfiguredCap,
    /// A budget or unclassified stop bounded the rows.
    Truncated,
    /// An intermediate authored pipeline step exhausted its budget, so the
    /// remaining steps in that same suffix must not run.
    HaltedPipeline,
    /// Cancellation stopped the node. It outranks a halted pipeline: the
    /// suffix is skipped either way, and the query reports cancellation.
    Cancelled,
}

fn refresh_pipeline_row_bytes(row: &mut PipelineRow) {
    for trace in &mut row.traces {
        trace.tracked_bytes = trace.thin_bytes();
    }
    row.tracked_bytes = memory_accounting::compute_pipeline_row_tracked_bytes(
        &row.value,
        &row.traces,
        &row.row_projection,
        row.call_path_evidence.as_ref(),
    );
}

impl PlanExecution {
    fn new(rows: Vec<PipelineRow>, truncated: bool, reservation: MemoryReservation) -> Self {
        let stop = if truncated {
            PlanStop::Truncated
        } else {
            PlanStop::Ran
        };
        debug_assert!(rows.is_empty() || reservation.bytes() > 0);
        Self {
            rows,
            stop,
            reservation,
            withholding: DifferenceWithholding::default(),
            gap_receipt: if truncated {
                GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown)
            } else {
                GapReceipt::NoGap
            },
            gap_evidence: GapEvidence::default(),
            consumed_coverage: Default::default(),
            gap_sites: GapSiteContributions::default(),
            seed_identity: None,
            except_file_local: false,
        }
    }

    fn truncated() -> Self {
        Self {
            rows: Vec::new(),
            stop: PlanStop::Truncated,
            reservation: MemoryReservation::empty(),
            withholding: DifferenceWithholding::default(),
            gap_receipt: GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
            gap_evidence: GapEvidence::default(),
            consumed_coverage: Default::default(),
            gap_sites: GapSiteContributions::default(),
            seed_identity: None,
            except_file_local: false,
        }
    }

    fn halted_pipeline() -> Self {
        Self {
            rows: Vec::new(),
            stop: PlanStop::HaltedPipeline,
            reservation: MemoryReservation::empty(),
            withholding: DifferenceWithholding::default(),
            gap_receipt: GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
            gap_evidence: GapEvidence::default(),
            consumed_coverage: Default::default(),
            gap_sites: GapSiteContributions::default(),
            seed_identity: None,
            except_file_local: false,
        }
    }

    fn cancelled() -> Self {
        Self {
            rows: Vec::new(),
            stop: PlanStop::Cancelled,
            reservation: MemoryReservation::empty(),
            withholding: DifferenceWithholding::default(),
            gap_receipt: GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
            gap_evidence: GapEvidence::default(),
            consumed_coverage: Default::default(),
            gap_sites: GapSiteContributions::default(),
            seed_identity: None,
            except_file_local: false,
        }
    }

    fn clone_rows(
        &mut self,
        rows: &[PipelineRow],
        budget: &Arc<ExecutionMemoryBudget>,
        seed_cache: &mut SeedMemo,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        stage: &'static str,
    ) -> bool {
        self.reservation = MemoryReservation::new(budget.clone());
        for row in rows {
            if let Err(exceeded) =
                reserve_query_bytes(seed_cache, &mut self.reservation, row.tracked_bytes)
            {
                self.mark_truncated();
                push_memory_budget_diagnostic(diagnostics, exceeded, stage);
                return false;
            }
            self.rows.push(row.clone());
        }
        true
    }

    fn prefix_trace_branches(
        &mut self,
        prefix: &[usize],
        seed_cache: &mut SeedMemo,
    ) -> Result<(), MemoryBudgetExceeded> {
        for (index, row) in self.rows.iter_mut().enumerate() {
            let result = (|| {
                if let PipelineValue::Pair(pair) = &row.value {
                    let replacement = rebuild_pair_provenance(
                        pair,
                        None,
                        prefix,
                        false,
                        &mut self.reservation,
                        seed_cache,
                    )?;
                    row.value = PipelineValue::Pair(replacement);
                }
                prefix_row_traces(row, prefix, &mut self.reservation, seed_cache)
            })();
            if let Err(exceeded) = result {
                self.truncate_rows(index);
                self.mark_truncated();
                return Err(exceeded);
            }
        }
        Ok(())
    }

    fn release_discarded_rows(&mut self) {
        let live: usize = self.rows.iter().map(|row| row.tracked_bytes).sum();
        self.reservation
            .release(self.reservation.bytes().saturating_sub(live));
    }

    fn truncate_rows(&mut self, cap: usize) {
        if self.rows.len() > cap {
            let discarded = self.rows[cap..].iter().map(|row| row.tracked_bytes).sum();
            self.rows.truncate(cap);
            self.reservation.release(discarded);
        }
    }

    fn is_truncated(&self) -> bool {
        self.stop != PlanStop::Ran
    }

    fn is_cancelled(&self) -> bool {
        self.stop == PlanStop::Cancelled
    }

    /// Record a cap or budget stop. A halted or cancelled execution is
    /// already truncated and keeps its stronger stop.
    fn mark_truncated(&mut self) {
        self.gap_receipt = std::mem::replace(&mut self.gap_receipt, GapReceipt::NoGap).union(
            GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        );
        if matches!(self.stop, PlanStop::Ran | PlanStop::ConfiguredCap) {
            self.stop = PlanStop::Truncated;
        }
    }

    fn mark_configured_cap(&mut self) {
        self.gap_receipt = std::mem::replace(&mut self.gap_receipt, GapReceipt::NoGap).union(
            GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        );
        if self.stop == PlanStop::Ran {
            self.stop = PlanStop::ConfiguredCap;
        }
    }

    fn mark_cancelled(&mut self) {
        self.gap_receipt = std::mem::replace(&mut self.gap_receipt, GapReceipt::NoGap).union(
            GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        );
        self.stop = PlanStop::Cancelled;
    }
}

type SeedMemo = CaptureScopedMemo<HashMap<String, CachedSeedExecution>>;

fn retry_after_seed_eviction<T>(
    seed_cache: &mut SeedMemo,
    mut reserve: impl FnMut() -> Result<T, MemoryBudgetExceeded>,
) -> Result<T, MemoryBudgetExceeded> {
    let mut result = reserve();
    if result.is_err() && seed_cache.account(HashMap::len) != 0 {
        *seed_cache = SeedMemo::default();
        result = reserve();
    }
    if result.is_err() && GapCapture::release_identical_body_owners_for_execution().is_some() {
        #[cfg(test)]
        owner_pipeline_competing_reservation();
        result = reserve();
    }
    result
}

// Bound interactive output independently from the execution working set.
#[cfg(test)]
const MAX_RENDERED_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

// Count the same JSON item serialization used by the public result without
// retaining a second copy of the rendered row.
fn rendered_row_bytes<T: serde::Serialize>(cap: Option<usize>, row: &T, retained: usize) -> usize {
    if cap.is_none() {
        return retained;
    }
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter as &mut dyn std::io::Write, row)
        .expect("query rows serialize to JSON");
    retained.max(counter.0)
}

fn reserve_rendered_output_bytes(
    cap: Option<usize>,
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
    bytes: usize,
) -> Result<(), MemoryBudgetExceeded> {
    if let Some(cap) = cap
        && bytes > cap.saturating_sub(reservation.bytes())
    {
        return Err(MemoryBudgetExceeded {
            scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput,
            attempted_bytes: bytes,
            live_bytes: reservation.bytes(),
            capacity_bytes: cap,
        });
    }
    reserve_query_bytes(seed_cache, reservation, bytes)
}

// A retained result takes priority over the optional owner refinement. The
// separate rendered-output cap cannot be helped by releasing this reservation.
fn reserve_finalized_output_bytes(
    cap: Option<usize>,
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
    bytes: usize,
    receipt: Option<&mut GapReceipt>,
    reuse: &mut ReuseVerdict,
    analyzer: &dyn IAnalyzer,
) -> Result<(), MemoryBudgetExceeded> {
    #[cfg(test)]
    let _pressure = owner_output_pressure(bytes, false);
    reserve_with_owner_retry(
        cap,
        seed_cache,
        reservation,
        bytes,
        receipt,
        reuse,
        analyzer,
    )
}

/// Admit every additional aliased site payload before projection clones it.
#[allow(clippy::too_many_arguments)]
fn reserve_site_alias_copies(
    row: &PipelineRow,
    site: Option<&scalar_projection::PreparedSiteValue>,
    cap: Option<usize>,
    seed_cache: &mut SeedMemo,
    output: &mut MemoryReservation,
    reuse: &mut ReuseVerdict,
    analyzer: &dyn IAnalyzer,
) -> Result<usize, MemoryBudgetExceeded> {
    let aliases = if row.row_projection.is_empty() {
        1
    } else {
        row.row_projection
            .iter()
            .filter(|column| column.source == "site.value")
            .count()
    };
    let payload_bytes = site.map_or(0, scalar_projection::PreparedSiteValue::heap_bytes);
    let bytes = payload_bytes.saturating_mul(aliases.saturating_sub(1));
    let all_payload_bytes = payload_bytes.saturating_mul(aliases);
    if let Some(cap) = cap
        && all_payload_bytes > cap.saturating_sub(output.bytes())
    {
        return Err(MemoryBudgetExceeded {
            scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput,
            attempted_bytes: all_payload_bytes,
            live_bytes: output.bytes(),
            capacity_bytes: cap,
        });
    }
    reserve_finalized_output_bytes(cap, seed_cache, output, bytes, None, reuse, analyzer)?;
    Ok(bytes)
}

/// Transfer a prepared site's live allocation into the output reservation,
/// while applying the output cap to the whole row before the transfer.
#[allow(clippy::too_many_arguments)]
fn reserve_unit_output_with_site(
    cap: Option<usize>,
    seed_cache: &mut SeedMemo,
    output: &mut MemoryReservation,
    bytes: usize,
    site_bytes: usize,
    sites: &mut Option<scalar_projection::PreparedUnitSites>,
    reuse: &mut ReuseVerdict,
    analyzer: &dyn IAnalyzer,
) -> Result<(), MemoryBudgetExceeded> {
    if site_bytes == 0 {
        return reserve_finalized_output_bytes(
            cap, seed_cache, output, bytes, None, reuse, analyzer,
        );
    }
    #[cfg(test)]
    let _pressure = owner_output_pressure(bytes, false);
    if let Some(cap) = cap
        && bytes > cap.saturating_sub(output.bytes())
    {
        return Err(MemoryBudgetExceeded {
            scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput,
            attempted_bytes: bytes,
            live_bytes: output.bytes(),
            capacity_bytes: cap,
        });
    }
    assert!(site_bytes <= bytes);
    sites
        .as_mut()
        .expect("site allocation has a batch")
        .transfer(site_bytes, output);
    let result = reserve_with_owner_retry(
        cap,
        seed_cache,
        output,
        bytes - site_bytes,
        None,
        reuse,
        analyzer,
    );
    if result.is_err() {
        output.release(site_bytes);
    }
    result
}

fn reserve_with_owner_retry(
    cap: Option<usize>,
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
    bytes: usize,
    receipt: Option<&mut GapReceipt>,
    reuse: &mut ReuseVerdict,
    analyzer: &dyn IAnalyzer,
) -> Result<(), MemoryBudgetExceeded> {
    match reserve_rendered_output_bytes(cap, seed_cache, reservation, bytes) {
        Err(exceeded)
            if exceeded.scope
                != brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput =>
        {
            let Some(refusal) = GapCapture::release_identical_body_owners_for_output() else {
                return Err(exceeded);
            };
            if let Some(receipt) = receipt {
                receipt.discard_branch_owners();
            }
            reuse.join_in(refusal);
            analyzer.replay_reuse_verdict(refusal);
            reserve_rendered_output_bytes(cap, seed_cache, reservation, bytes)
        }
        result => result,
    }
}

fn reserve_query_bytes(
    seed_cache: &mut SeedMemo,
    reservation: &mut MemoryReservation,
    bytes: usize,
) -> Result<(), MemoryBudgetExceeded> {
    retry_after_seed_eviction(seed_cache, || reservation.reserve(bytes))
}

/// Bytes a caller reserves before [`stable_sort_with_reserved_scratch`].
/// Fewer than two items are already sorted and need no scratch.
fn stable_sort_scratch_bytes(len: usize) -> usize {
    if len < 2 {
        return 0;
    }
    len.saturating_mul(std::mem::size_of::<usize>())
}

/// Stably sort `items` using only scratch the caller has already admitted.
///
/// The standard stable sort allocates a merge buffer of unspecified size that
/// no request budget sees. Here the only row-scaled allocation is one index
/// per item, sized by [`stable_sort_scratch_bytes`]. `sort_unstable_by` does
/// not allocate, and breaking ties by original index reproduces the stable
/// order exactly. The order is then applied in place by following cycles.
/// `compare` must not allocate in proportion to the item count.
fn stable_sort_with_reserved_scratch<T>(
    items: &mut [T],
    scratch: &MemoryReservation,
    mut compare: impl FnMut(&T, &T) -> std::cmp::Ordering,
) {
    let order = reserved_stable_order(items.len(), scratch, |left, right| {
        compare(&items[left], &items[right])
    });
    apply_order_in_place(items, order);
}

/// The stable order of `len` items under `compare` over item indexes, using
/// only the one-index-per-item scratch admitted by the caller.
fn reserved_stable_order(
    len: usize,
    scratch: &MemoryReservation,
    mut compare: impl FnMut(usize, usize) -> std::cmp::Ordering,
) -> Vec<usize> {
    assert!(
        scratch.bytes() >= stable_sort_scratch_bytes(len),
        "sort scratch must be reserved before it is allocated"
    );
    if len < 2 {
        return Vec::new();
    }
    let mut order = (0..len).collect::<Vec<usize>>();
    debug_assert_eq!(
        order.capacity(),
        len,
        "scratch is exactly one index per item"
    );
    order.sort_unstable_by(|&left, &right| compare(left, right).then(left.cmp(&right)));
    order
}

/// Move each item to its slot in `order`, where `order[i]` names the item
/// that belongs at `i`. An empty order leaves fewer than two items as they
/// are. Walking each cycle keeps the displaced original of `start` at
/// `current` until its slot is found.
fn apply_order_in_place<T>(items: &mut [T], mut order: Vec<usize>) {
    assert!((order.is_empty() && items.len() < 2) || order.len() == items.len());
    for start in 0..order.len() {
        let mut current = start;
        while order[current] != start {
            let next = order[current];
            items.swap(current, next);
            order[current] = current;
            current = next;
        }
        order[current] = current;
    }
}

fn is_pipeline_byte_refusal(diagnostic: &CodeQueryDiagnostic) -> bool {
    matches!(
        diagnostic.code,
        CodeQueryDiagnosticCode::PipelineBudgetExhausted
            | CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
    ) && diagnostic
        .exhausted_roots
        .iter()
        .any(|root| root.lane == "query/pipeline_bytes")
}

pub(super) fn push_witness_memory_budget_diagnostic(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    exceeded: MemoryBudgetExceeded,
    stage: &'static str,
) {
    let code = match exceeded.scope {
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput => {
            CodeQueryDiagnosticCode::PipelineBudgetExhausted
        }
        _ => CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted,
    };
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.code == code
            && diagnostic
                .exhausted_roots
                .iter()
                .any(|root| root.lane == "query/call_binding_witness_bytes")
    }) {
        return;
    }
    let mut diagnostic = incomplete_diagnostic(
        code,
        Incompleteness::Operational(DerivationExecutionCause::Budget),
        "workspace",
        brokk_bifrost_core::bounded_prose!("{exceeded}"),
        Vec::new(),
    );
    diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
        path: ".".to_string(),
        procedure: None,
        lane: "query/call_binding_witness_bytes".to_string(),
        stage: Some(stage.to_string()),
        budget: None,
        charge: None,
        feedback_iteration: None,
    });
    diagnostics.push(diagnostic);
}

#[doc(hidden)]
pub(crate) fn push_memory_budget_diagnostic_backend(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    exceeded: MemoryBudgetExceeded,
    stage: &'static str,
) {
    let code = match exceeded.scope {
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::RenderedOutput => {
            CodeQueryDiagnosticCode::PipelineBudgetExhausted
        }
        _ => CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted,
    };
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == code && is_pipeline_byte_refusal(diagnostic))
    {
        return;
    }
    let mut diagnostic = incomplete_diagnostic(
        code,
        Incompleteness::Operational(DerivationExecutionCause::Budget),
        "workspace",
        brokk_bifrost_core::bounded_prose!("{exceeded}"),
        Vec::new(),
    );
    diagnostic.exhausted_roots.push(CodeQueryExhaustedRoot {
        path: ".".to_string(),
        procedure: None,
        lane: "query/pipeline_bytes".to_string(),
        stage: Some(stage.to_string()),
        budget: None,
        charge: None,
        feedback_iteration: None,
    });
    diagnostics.push(diagnostic);
}

struct ParallelSeedBranchResult {
    execution: PlanExecution,
    candidate_sites: HashSet<SeedSite>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    cache_profile: Option<QueryCacheProfile>,
    operators: Vec<QueryOperatorProfile>,
    access_path: QueryAccessPathProfile,
    access_failure: Option<String>,
    reuse: ReuseVerdict,
}

struct ParallelUnionExecution {
    execution: PlanExecution,
    input_rows: usize,
    rows_visited: usize,
    rows_discarded: Option<usize>,
    temporary_capacity_bytes_lower_bound: u64,
    operator_truncated: bool,
    dependency_wait_ns: u64,
    scheduling_overhead_ns: u64,
    merge_ns: u64,
}

#[doc(hidden)]
pub fn execute_with_limits(
    analyzer: &dyn IAnalyzer,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResult {
    execute_with_semantic_overlay(analyzer, query, limits, |_| {
        execute_code_query_detailed(analyzer, query, limits, None)
    })
}

#[doc(hidden)]
pub fn execute_workspace_with_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> CodeQueryResult {
    execute_with_semantic_overlay(workspace.analyzer(), query, limits, |scope| {
        let token = scope.token();
        execute_internal_with_analysis(
            workspace.analyzer(),
            token,
            None,
            Some(workspace),
            Some(SemanticFlowResources::from_workspace_state(flow_state)),
            None,
            0,
            query,
            limits,
            None,
            None,
            None,
            false,
        )
    })
}

fn execute_with_semantic_overlay(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    mut execute: impl FnMut(&AnalyzerQueryScope) -> DetailedCodeQueryResult,
) -> CodeQueryResult {
    let token = CancellationToken::new();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        None,
        || execute_with_semantic_overlay_once(analyzer, query, limits, &mut execute),
        || analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &token, &token),
        |outcome, _| (rust_placement_unready_result(analyzer, outcome), false),
    )
}

fn execute_with_semantic_overlay_once(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    execute: &mut impl FnMut(&AnalyzerQueryScope) -> DetailedCodeQueryResult,
) -> CodeQueryResult {
    let activation = SemanticModelInput::capture(analyzer);
    let _semantic_model_scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, activation);
    let mut detailed = execute(&_semantic_model_scope);
    augment_public_result_with_semantic_overlay(
        analyzer,
        query,
        &mut detailed.result,
        limits,
        output_admission_mut(&mut detailed.output_admission),
    );
    detailed.result
}

/// Atomic result of the comparable selected-Java `edges_of` execution path.
///
/// Cancellation and generation drift deliberately carry no query result: the
/// selected inverse index and the rendered rows are one generation-bound
/// operation, so neither condition may expose a prefix.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub enum SelectedEdgesOfExecutionOutcome {
    Executed(CodeQueryResult),
    Cancelled,
    Stale,
}

/// Execute one explicitly Java-only query with `edges_of` acquisition backed
/// by the canonical selected-Java inverse index.
///
/// Parsing, planning, filtering, edge values, rendering, limits, and result
/// assembly are the ordinary RQL pipeline. Only the request-local inverse
/// provider injected into [`EdgeTraversalCache`] differs. A set composition
/// may feed a shared `edges_of` suffix, but `edges_of` inside a set branch is
/// rejected because the ordinary sequential-union retry does not transactionally
/// publish branch-local diagnostic deduplication state.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_with_selected_edges_of<S>(
    workspace: &WorkspaceAnalyzer,
    _flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    selected: &SelectedFactResolutionSnapshot<'_, S>,
    catalog: &FactReferenceEdgeCatalog<'_>,
    maximum_batch_size: usize,
    cancellation: &CancellationToken,
    telemetry: &SelectedEdgesOfTelemetry,
) -> Result<SelectedEdgesOfExecutionOutcome, String>
where
    S: FactResolutionSource,
{
    if let Some(outcome) = selected_edges_of_entry_gate(query, cancellation)? {
        return Ok(outcome);
    }

    let analyzer = workspace.analyzer();
    let activation = SemanticModelInput::capture(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, activation);
    let token = scope.token();
    let expected_generation = catalog.generation();
    telemetry.record_build_attempt();
    let build_result = build_selected_reference_inverse_index(
        analyzer,
        selected,
        catalog,
        maximum_batch_size,
        cancellation,
    );
    if cancellation.is_cancelled() {
        telemetry.record_cancelled_build();
        return Ok(SelectedEdgesOfExecutionOutcome::Cancelled);
    }
    if analyzer.project().analysis_generation() != expected_generation {
        telemetry.record_stale_build();
        return Ok(SelectedEdgesOfExecutionOutcome::Stale);
    }
    let build_outcome = match build_result {
        Ok(outcome) => outcome,
        Err(error) => {
            telemetry.record_failed_build();
            return Err(error.to_string());
        }
    };
    let index = match build_outcome {
        SelectedReferenceInverseIndexBuildOutcome::Complete(index) => {
            telemetry.record_complete_build(&index);
            index
        }
        SelectedReferenceInverseIndexBuildOutcome::Incomplete(index) => {
            telemetry.record_incomplete_build(&index);
            index
        }
        SelectedReferenceInverseIndexBuildOutcome::Cancelled => {
            telemetry.record_cancelled_build();
            return Ok(SelectedEdgesOfExecutionOutcome::Cancelled);
        }
        SelectedReferenceInverseIndexBuildOutcome::Stale => {
            telemetry.record_stale_build();
            return Ok(SelectedEdgesOfExecutionOutcome::Stale);
        }
    };
    let generation = index.generation();
    debug_assert_eq!(generation, expected_generation);
    if cancellation.is_cancelled() {
        return Ok(SelectedEdgesOfExecutionOutcome::Cancelled);
    }
    if analyzer.project().analysis_generation() != generation {
        return Ok(SelectedEdgesOfExecutionOutcome::Stale);
    }

    let edge_cache = EdgeTraversalCache::with_selected_inverse(index, telemetry.clone());
    let mut result = execute_internal_with_analysis_strategy_and_edge_cache(
        analyzer,
        token,
        Some(workspace),
        None,
        0,
        query,
        CodeQueryExecutionLimits::default(),
        Some(cancellation),
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        benchmark_structural_access_mode(),
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        edge_cache,
    )
    .result;
    augment_public_result_with_semantic_overlay(
        analyzer,
        query,
        &mut result,
        CodeQueryExecutionLimits::default(),
        None,
    );

    Ok(selected_edges_of_publication_gate(
        analyzer,
        generation,
        cancellation,
        result,
    ))
}

#[cfg(any(test, feature = "test-support"))]
fn selected_edges_of_entry_gate(
    query: &CodeQuery,
    cancellation: &CancellationToken,
) -> Result<Option<SelectedEdgesOfExecutionOutcome>, String> {
    if cancellation.is_cancelled() {
        return Ok(Some(SelectedEdgesOfExecutionOutcome::Cancelled));
    }
    if !query_plan_has_explicit_java_only_seeds(&query.plan) {
        return Err(
            "selected-Java edges_of execution requires every query seed to name only the Java language explicitly"
                .to_string(),
        );
    }
    if query_plan_has_retryable_branch_local_edges_of(&query.plan) {
        return Err(
            "selected-Java edges_of execution requires set branches to feed a shared edges_of suffix; edges_of inside a set branch is unsupported"
                .to_string(),
        );
    }
    Ok(None)
}

#[cfg(any(test, feature = "test-support"))]
fn selected_edges_of_publication_gate(
    analyzer: &dyn IAnalyzer,
    generation: u64,
    cancellation: &CancellationToken,
    result: CodeQueryResult,
) -> SelectedEdgesOfExecutionOutcome {
    if cancellation.is_cancelled() || matches!(result.completion(), CodeQueryCompletion::Cancelled)
    {
        return SelectedEdgesOfExecutionOutcome::Cancelled;
    }
    if analyzer.project().analysis_generation() != generation {
        return SelectedEdgesOfExecutionOutcome::Stale;
    }
    SelectedEdgesOfExecutionOutcome::Executed(result)
}

#[cfg(any(test, feature = "test-support"))]
fn query_plan_has_explicit_java_only_seeds(plan: &CodeQueryPlan) -> bool {
    fn explicit_java_only(languages: &[Language]) -> bool {
        !languages.is_empty() && languages.iter().all(|language| *language == Language::Java)
    }

    match &plan.source {
        CodeQueryPlanSource::Seed(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::Occurrences(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::Scopes(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::Bindings(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::Paths(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::GenerationSites(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::Exports(seed) => explicit_java_only(&seed.languages),
        CodeQueryPlanSource::DependencyEvidence(_)
        | CodeQueryPlanSource::ConfigurationFacts(_)
        | CodeQueryPlanSource::CallReachability(_)
        | CodeQueryPlanSource::Correlate(_)
        | CodeQueryPlanSource::RequireBoth(_)
        | CodeQueryPlanSource::Join(_) => false,
        CodeQueryPlanSource::Set { branches, .. } => {
            !branches.is_empty() && branches.iter().all(query_plan_has_explicit_java_only_seeds)
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn query_plan_has_retryable_branch_local_edges_of(plan: &CodeQueryPlan) -> bool {
    fn subtree_has_edges_of(plan: &CodeQueryPlan) -> bool {
        plan.steps
            .iter()
            .any(|step| matches!(step, QueryStep::EdgesOf(_)))
            || match &plan.source {
                CodeQueryPlanSource::Set { branches, .. } => {
                    branches.iter().any(subtree_has_edges_of)
                }
                CodeQueryPlanSource::Seed(_)
                | CodeQueryPlanSource::Occurrences(_)
                | CodeQueryPlanSource::Scopes(_)
                | CodeQueryPlanSource::Bindings(_)
                | CodeQueryPlanSource::Paths(_)
                | CodeQueryPlanSource::GenerationSites(_)
                | CodeQueryPlanSource::Exports(_)
                | CodeQueryPlanSource::DependencyEvidence(_)
                | CodeQueryPlanSource::ConfigurationFacts(_)
                | CodeQueryPlanSource::CallReachability(_)
                | CodeQueryPlanSource::Correlate(_)
                | CodeQueryPlanSource::RequireBoth(_)
                | CodeQueryPlanSource::Join(_) => false,
            }
    }

    match &plan.source {
        CodeQueryPlanSource::Set { branches, .. } => branches.iter().any(subtree_has_edges_of),
        CodeQueryPlanSource::Seed(_)
        | CodeQueryPlanSource::Occurrences(_)
        | CodeQueryPlanSource::Scopes(_)
        | CodeQueryPlanSource::Bindings(_)
        | CodeQueryPlanSource::Paths(_)
        | CodeQueryPlanSource::GenerationSites(_)
        | CodeQueryPlanSource::Exports(_)
        | CodeQueryPlanSource::DependencyEvidence(_)
        | CodeQueryPlanSource::ConfigurationFacts(_)
        | CodeQueryPlanSource::CallReachability(_)
        | CodeQueryPlanSource::Correlate(_)
        | CodeQueryPlanSource::RequireBoth(_)
        | CodeQueryPlanSource::Join(_) => false,
    }
}

#[cfg(test)]
fn execute_workspace_with_selected_inverse_index_for_test(
    workspace: &WorkspaceAnalyzer,
    query: &CodeQuery,
    index: SelectedReferenceInverseIndex,
    telemetry: &SelectedEdgesOfTelemetry,
) -> CodeQueryResult {
    let analyzer = workspace.analyzer();
    let activation = SemanticModelInput::capture(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, activation);
    let token = scope.token();
    let edge_cache = EdgeTraversalCache::with_selected_inverse(index, telemetry.clone());
    let mut result = execute_internal_with_analysis_strategy_and_edge_cache(
        analyzer,
        token,
        Some(workspace),
        None,
        0,
        query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        benchmark_structural_access_mode(),
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        edge_cache,
    )
    .result;
    augment_public_result_with_semantic_overlay(
        analyzer,
        query,
        &mut result,
        CodeQueryExecutionLimits::default(),
        None,
    );
    result
}

/// Execute a mode-aware query with explicit limits and cooperative cancellation.
///
/// Unlike protocol surfaces that translate cancellation into their own error
/// response, a profiled Rust request returns its cancellation observations and
/// cancellation-safe partial result to the caller.
pub fn execute_request_with_cancellation(
    analyzer: &dyn IAnalyzer,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: &CancellationToken,
) -> CodeQueryResponse {
    let scope = capturing_read_scope(analyzer, Some(cancellation));
    execute_request_internal(
        analyzer,
        &scope,
        None,
        None,
        query,
        limits,
        None,
        Some(cancellation),
        None,
    )
}

/// Execute a mode-aware workspace query with explicit limits and cooperative
/// cancellation. Explain mode remains planning-only and does not inspect the
/// workspace.
pub fn execute_workspace_request_with_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: &CancellationToken,
) -> CodeQueryResponse {
    let scope = capturing_read_scope(workspace.analyzer(), Some(cancellation));
    #[cfg(test)]
    WORKSPACE_REQUEST_CANCELLATION_PROBE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        None,
        Some(cancellation),
        None,
    )
}

/// [`execute_workspace_request_with_cancellation`] with the host's build-phase
/// cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_cancellation_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: &CancellationToken,
) -> CodeQueryResponse {
    let scope = capturing_read_scope(workspace.analyzer(), Some(cancellation));
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        semantic_ir_build_cancellation,
        Some(cancellation),
        None,
    )
}

/// Execute with caller-owned reusable flow state and typestate registrations.
pub fn execute_workspace_request_with_registrations_and_limits(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let taint_registrations = TaintResultRegistrationSet::default();
    let scope = capturing_read_scope(workspace.analyzer(), cancellation);
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        None,
        cancellation,
        Some((
            workspace_generation,
            registrations,
            None,
            &taint_registrations,
        )),
    )
}

/// [`execute_workspace_request_with_registrations_and_limits`] with the host's
/// build-phase cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_registrations_and_limits_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let taint_registrations = TaintResultRegistrationSet::default();
    let scope = capturing_read_scope(workspace.analyzer(), cancellation);
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        semantic_ir_build_cancellation,
        cancellation,
        Some((
            workspace_generation,
            registrations,
            None,
            &taint_registrations,
        )),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_analysis_registrations(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    value_flow_registrations: &ValueFlowPlanRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let taint_registrations = TaintResultRegistrationSet::default();
    execute_workspace_request_with_all_analysis_registrations(
        workspace,
        flow_state,
        workspace_generation,
        registrations,
        value_flow_registrations,
        &taint_registrations,
        query,
        limits,
        cancellation,
    )
}

/// [`execute_workspace_request_with_analysis_registrations`] with the host's
/// build-phase cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_analysis_registrations_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    value_flow_registrations: &ValueFlowPlanRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let taint_registrations = TaintResultRegistrationSet::default();
    execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
        workspace,
        flow_state,
        workspace_generation,
        registrations,
        value_flow_registrations,
        &taint_registrations,
        query,
        limits,
        semantic_ir_build_cancellation,
        cancellation,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_all_analysis_registrations(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    value_flow_registrations: &ValueFlowPlanRegistrationSet,
    taint_registrations: &TaintResultRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let scope = capturing_read_scope(workspace.analyzer(), cancellation);
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        None,
        cancellation,
        Some((
            workspace_generation,
            registrations,
            Some(value_flow_registrations),
            taint_registrations,
        )),
    )
}

/// [`execute_workspace_request_with_all_analysis_registrations`] with the
/// host's build-phase cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn execute_workspace_request_with_all_analysis_registrations_and_build_cancellation(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    workspace_generation: u64,
    registrations: &ProtocolRegistrationSet,
    value_flow_registrations: &ValueFlowPlanRegistrationSet,
    taint_registrations: &TaintResultRegistrationSet,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
) -> CodeQueryResponse {
    let scope = capturing_read_scope(workspace.analyzer(), cancellation);
    execute_request_internal(
        workspace.analyzer(),
        &scope,
        Some(workspace),
        Some(flow_state),
        query,
        limits,
        semantic_ir_build_cancellation,
        cancellation,
        Some((
            workspace_generation,
            registrations,
            Some(value_flow_registrations),
            taint_registrations,
        )),
    )
}

fn unexecuted_depth_result(
    mut result: CodeQueryResult,
    query: &CodeQuery,
    scope: &CodeQueryExecutionScope<'_>,
) -> CodeQueryResult {
    result.depth_bound_status = (scope.computes_depth_bound_status()
        && query_plan_has_bounded_call_step(&query.plan))
    .then_some(DepthBoundStatus::Unknown);
    result
}

#[allow(clippy::too_many_arguments)]
fn execute_request_internal(
    analyzer: &dyn IAnalyzer,
    _scope: &AnalyzerQueryScope<'_>,
    workspace: Option<&WorkspaceAnalyzer>,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
    registrations: Option<(
        u64,
        &ProtocolRegistrationSet,
        Option<&ValueFlowPlanRegistrationSet>,
        &TaintResultRegistrationSet,
    )>,
) -> CodeQueryResponse {
    let build = semantic_ir_build_cancellation.cloned().unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            let attempt_scope = capturing_read_scope(analyzer, cancellation);
            execute_request_internal_once(
                analyzer,
                &attempt_scope,
                workspace,
                flow_state,
                query,
                limits,
                semantic_ir_build_cancellation,
                cancellation,
                registrations,
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, _| {
            (
                CodeQueryResponse::Results(rust_placement_unready_result(analyzer, outcome)),
                false,
            )
        },
    )
}

fn rust_placement_unready_result(
    analyzer: &dyn IAnalyzer,
    outcome: crate::analyzer::i_analyzer::RustPlacementRetryUnready<
        crate::analyzer::store::StoreError,
    >,
) -> CodeQueryResult {
    use crate::analyzer::ResolutionEnsureOutcome;
    use crate::analyzer::i_analyzer::RustPlacementRetryUnready;
    let outcome = match outcome {
        RustPlacementRetryUnready::Ensure(outcome) => outcome,
        RustPlacementRetryUnready::InvalidatedAfterEnsure => {
            if crate::analyzer::i_analyzer::current_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            {
                return cancelled_query_result(session_subset(analyzer));
            }
            return semantic_ir_unready_result(
                session_subset(analyzer),
                CodeQueryDiagnosticCode::SemanticProviderFailed,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "Rust declaration placement became unavailable during a concurrent publication",
                ),
            );
        }
    };
    match outcome {
        Ok(ResolutionEnsureOutcome::Cancelled) => cancelled_query_result(session_subset(analyzer)),
        Ok(ResolutionEnsureOutcome::StillPreparing { .. }) => semantic_ir_unready_result(
            session_subset(analyzer),
            CodeQueryDiagnosticCode::SemanticProviderFailed,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "resolution is still being prepared",
            ),
        ),
        Ok(ResolutionEnsureOutcome::NotPrepared { .. }) => semantic_ir_unready_result(
            session_subset(analyzer),
            CodeQueryDiagnosticCode::SemanticProviderFailed,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "resolution is not prepared for this snapshot",
            ),
        ),
        Ok(ResolutionEnsureOutcome::Ready(_)) => unreachable!("ready retries before refusal"),
        Err(error) => semantic_ir_unready_result(
            session_subset(analyzer),
            CodeQueryDiagnosticCode::SemanticProviderFailed,
            brokk_bifrost_core::bounded_prose!("resolution preparation failed: {error}"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_request_internal_once(
    analyzer: &dyn IAnalyzer,
    scope: &AnalyzerQueryScope<'_>,
    workspace: Option<&WorkspaceAnalyzer>,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
    registrations: Option<(
        u64,
        &ProtocolRegistrationSet,
        Option<&ValueFlowPlanRegistrationSet>,
        &TaintResultRegistrationSet,
    )>,
) -> CodeQueryResponse {
    let authored_query = query;
    if let Err(error) = authored_query.validate_steps() {
        return CodeQueryResponse::Results(unexecuted_depth_result(
            invalid_plan_result(session_subset(analyzer), error),
            authored_query,
            &CodeQueryExecutionScope::whole_workspace(),
        ));
    }
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    debug_assert!(
        query.validate_steps().is_ok(),
        "intrinsic language scopes must preserve query validity"
    );
    #[cfg(test)]
    let authorities_before =
        brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer)
            .is_recording_authorities();
    let resident_refusals =
        brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope::current()
            .unwrap_or_default();
    let _resident_refusals = resident_refusals.install();
    #[cfg(test)]
    assert_eq!(
        brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer)
            .is_recording_authorities(),
        authorities_before,
        "resident provenance must not enable authority recording"
    );
    let token = scope.token();
    let activation = SemanticModelInput::capture(analyzer);
    let _semantic_model_scope = AnalyzerQueryScope::with_semantic_model_input(analyzer, activation);
    if query_plan_requires_typestate(&query.plan) && !limits.typestate.is_valid() {
        return CodeQueryResponse::Results(unexecuted_depth_result(
            invalid_plan_result(
                session_subset(analyzer),
                "typestate execution limits must be positive and no greater than their hard maxima",
            ),
            query,
            &CodeQueryExecutionScope::whole_workspace(),
        ));
    }
    if query_plan_requires_value_flow(&query.plan) && !limits.value_flow.is_valid() {
        return CodeQueryResponse::Results(unexecuted_depth_result(
            invalid_plan_result(
                session_subset(analyzer),
                "value-flow execution limits must be positive and no greater than their hard maxima",
            ),
            query,
            &CodeQueryExecutionScope::whole_workspace(),
        ));
    }
    if query_plan_requires_taint(&query.plan) && !limits.taint.is_valid() {
        return CodeQueryResponse::Results(unexecuted_depth_result(
            invalid_plan_result(
                session_subset(analyzer),
                "taint projection limits must be positive and no greater than their hard maxima",
            ),
            query,
            &CodeQueryExecutionScope::whole_workspace(),
        ));
    }
    if let Some((_, _, Some(value_flow_registrations), _)) = registrations
        && let Some(request) = brokk_bifrost_analysis::analyzer::current_outer_request()
        && let Err(error) = value_flow_registrations.bind_retention_scope(&request)
    {
        return CodeQueryResponse::Results(unexecuted_depth_result(
            query_analysis_context_error_result(session_subset(analyzer),
                crate::structural::analysis_context::QueryAnalysisContextError::ValueFlowRetentionUnavailable { detail: error.to_string().into_boxed_str() }),
            query, &CodeQueryExecutionScope::whole_workspace(),
        ));
    }
    let analysis_context = if query.execution_mode == CodeQueryExecutionMode::Explain {
        None
    } else if let (
        Some(workspace),
        Some((workspace_generation, registrations, value_flow_registrations, taint_registrations)),
    ) = (workspace, registrations)
    {
        let requested = requested_protocol_refs(&query.plan);
        let requested_value_flows = requested_value_flow_refs(&query.plan);
        let requested_taint_results = requested_taint_result_refs(&query.plan);
        let summaries = flow_state
            .expect("workspace query execution requires host-owned flow state")
            .typestate_summaries(workspace);
        let value_flow_retention = brokk_bifrost_analysis::analyzer::current_outer_request()
            .and_then(|request| {
                brokk_bifrost_flow_api::value_flow::retention::ValueFlowRetentionScope::current(
                    &request,
                )
            });
        match QueryAnalysisContext::import_registrations_and_summaries(
            workspace,
            workspace_generation,
            registrations,
            &requested,
            value_flow_registrations,
            &requested_value_flows,
            value_flow_retention,
            taint_registrations,
            &requested_taint_results,
            QueryAnalysisValidationLimits::new(
                limits.semantic.max_materialized_files,
                limits.semantic.max_source_bytes,
            ),
            cancellation,
            summaries,
        ) {
            Ok(context) => Some(context),
            Err(error) => {
                return CodeQueryResponse::Results(unexecuted_depth_result(
                    query_analysis_context_error_result(session_subset(analyzer), error),
                    query,
                    &CodeQueryExecutionScope::whole_workspace(),
                ));
            }
        }
    } else {
        None
    };
    let semantic_flow_resources = flow_state.map(SemanticFlowResources::from_workspace_state);
    let workspace_generation = registrations.map_or(0, |(generation, _, _, _)| generation);
    match query.execution_mode {
        CodeQueryExecutionMode::Results => {
            let mut detailed = execute_internal_with_analysis(
                analyzer,
                token,
                Some(scope),
                workspace,
                semantic_flow_resources.clone(),
                analysis_context.as_ref(),
                workspace_generation,
                query,
                limits,
                semantic_ir_build_cancellation,
                cancellation,
                None,
                false,
            );
            augment_public_result_with_semantic_overlay(
                analyzer,
                query,
                &mut detailed.result,
                limits,
                output_admission_mut(&mut detailed.output_admission),
            );
            CodeQueryResponse::Results(detailed.result)
        }
        CodeQueryExecutionMode::Explain => match select_physical_plan(
            query,
            UnionExecutionStrategy::Auto,
            CODE_QUERY_SCHEDULER_WORKERS,
            0,
        ) {
            Ok(physical_plan) => {
                // The measured production Auto policy is sequential. Explain
                // performs only lowering and physical selection: it does not
                // construct an analyzer query scope or touch workspace data.
                CodeQueryResponse::Explain(
                    physical_plan.public_explain(authored_query, CODE_QUERY_SCHEDULER_WORKERS),
                )
            }
            Err(error) => CodeQueryResponse::Results(unexecuted_depth_result(
                invalid_plan_result(session_subset(analyzer), error),
                query,
                &CodeQueryExecutionScope::whole_workspace(),
            )),
        },
        CodeQueryExecutionMode::Profile => {
            let mut detailed = execute_internal_with_analysis(
                analyzer,
                token,
                Some(scope),
                workspace,
                semantic_flow_resources,
                analysis_context.as_ref(),
                workspace_generation,
                query,
                limits,
                semantic_ir_build_cancellation,
                cancellation,
                None,
                true,
            );
            augment_public_result_with_semantic_overlay(
                analyzer,
                query,
                &mut detailed.result,
                limits,
                output_admission_mut(&mut detailed.output_admission),
            );
            let DetailedCodeQueryResult {
                result, profile, ..
            } = detailed;
            match profile {
                Some(profile) => {
                    CodeQueryResponse::Profile(Box::new(CodeQueryProfile::from_internal(
                        authored_query,
                        result,
                        profile
                            .into_inner::<QueryExecutionProfile>()
                            .expect("execution profiles are created by this executor"),
                    )))
                }
                // Programmatically constructed invalid plans retain the
                // existing typed diagnostic instead of panicking while a
                // decoded request always reaches the profiled branch above.
                None => CodeQueryResponse::Results(result),
            }
        }
    }
}

pub fn execute_code_query_detailed(
    analyzer: &dyn IAnalyzer,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> DetailedCodeQueryResult {
    execute_internal(analyzer, None, query, limits, cancellation, None, false)
}

/// `execute_code_query_detailed` for callers that will run a batch of queries
/// against the same snapshot: builds the snapshot structural index on first
/// use instead of deferring it to a later request.
pub fn execute_code_query_detailed_eager_index(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index_in_scope(
        analyzer,
        flow_state,
        query,
        limits,
        cancellation,
        CodeQueryExecutionScope::whole_workspace(),
    )
}

/// Eager structural execution over an explicit query execution scope.
///
/// `CodeQueryExecutionScope::whole_workspace()` preserves the behavior of the
/// historical whole-workspace entry point. A narrowed scope restricts seed
/// enumeration while retaining the scope's full workspace file set for
/// dependency and provider lookups.
pub(crate) fn execute_code_query_detailed_eager_index_in_scope_backend(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let build = execution_scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_code_query_detailed_eager_index_in_scope_once(
                analyzer,
                flow_state.clone(),
                query,
                limits,
                cancellation,
                execution_scope.clone(),
            )
        },
        || analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait),
        |outcome, _| {
            (
                finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &execution_scope,
                ),
                false,
            )
        },
    )
}

fn execute_code_query_detailed_eager_index_in_scope_once(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let scope = cancellation_query_scope(analyzer, cancellation);
    let token = scope.token();
    let access_mode = eager_structural_access_mode();
    execute_internal_with_analysis_strategy(
        analyzer,
        token,
        None,
        None,
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        execution_scope,
        None,
        None,
    )
}

/// Eager structural execution with shared row-family products over an exact
/// seed-file scope.
#[doc(hidden)]
pub(crate) fn execute_code_query_detailed_eager_index_with_row_family_session_in_scope_backend(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    row_family_session: &mut CodeQueryRowFamilySession,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let build = execution_scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    let session = std::cell::RefCell::new(row_family_session);
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_code_query_detailed_eager_index_with_row_family_session_once(
                analyzer,
                flow_state.clone(),
                query,
                limits,
                cancellation,
                &mut session.borrow_mut(),
                execution_scope.clone(),
            )
        },
        || {
            row_family_state(&mut session.borrow_mut()).clear_products();
            analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
        },
        |outcome, _| {
            (
                finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &execution_scope,
                ),
                false,
            )
        },
    )
}

fn execute_code_query_detailed_eager_index_with_row_family_session_once(
    analyzer: &dyn IAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    row_family_session: &mut CodeQueryRowFamilySession,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let scope = cancellation_query_scope(analyzer, cancellation);
    let token = scope.token();
    let access_mode = eager_structural_access_mode();
    let stores = row_family_state(row_family_session)
        .stores(analyzer, OccurrenceDerivationOptions::IDENTITY_ONLY);
    execute_internal_with_analysis_strategy_and_row_family_session(
        analyzer,
        token,
        None,
        None,
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        Some(stores),
        None,
        None,
        execution_scope,
        None,
        None,
        EdgeTraversalCache::default(),
    )
}

/// `execute_code_query_detailed_eager_index` with the generation-bound
/// workspace semantic services attached.
///
/// A relational assertion binding that expands into a semantic row family
/// (the #1477 dispatch rows) needs the workspace oracles; without them the
/// step reports `SemanticWorkspaceRequired` and the plan is invalid.
pub fn execute_code_query_detailed_eager_index_workspace(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,

    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index_workspace_in_scope(
        workspace,
        flow_state,
        query,
        limits,
        cancellation,
        CodeQueryExecutionScope::whole_workspace(),
    )
}

/// Execute call reachability from an exact materialized procedure identity.
/// Returns `None` if the origin cannot be certified as a structural callable.
#[doc(hidden)]
pub fn execute_exact_call_reachability_workspace(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    file: &ProjectFile,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Option<DetailedCodeQueryResult> {
    if !matches!(query.plan.source, CodeQueryPlanSource::CallReachability(_))
        || !query.plan.steps.is_empty()
    {
        return None;
    }
    let execution_scope = CodeQueryExecutionScope::whole_workspace();
    let build = execution_scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        workspace.analyzer(),
        cancellation,
        || {
            let scope = cancellation_query_scope(workspace.analyzer(), cancellation);
            let certification_scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(
                    workspace.analyzer(),
                );
            let root = match call_reachability::certify_exact_root(
                workspace.analyzer(),
                file,
                procedure,
                limits,
                cancellation,
                &certification_scope,
            ) {
                call_reachability::ExactRootCertification::Certified(root) => root,
                call_reachability::ExactRootCertification::Unsupported => return None,
                call_reachability::ExactRootCertification::Cancelled => {
                    return Some(finish_unexecuted_query(
                        PresentQueryRows,
                        cancelled_query_result(session_subset(workspace.analyzer())),
                        query,
                        &execution_scope,
                    ));
                }
                call_reachability::ExactRootCertification::BudgetExceeded { budget } => {
                    let mut diagnostics = Vec::new();
                    push_spent_budget_diagnostic(&mut diagnostics, &budget, limits, 2);
                    let result = CodeQueryResult {
                        results: Vec::new(),
                        truncated: true,
                        depth_bound_status: None,
                        session_subset: session_subset(workspace.analyzer()),
                        diagnostics: normalize_query_diagnostics(diagnostics).into(),
                    };
                    let mut detailed =
                        finish_unexecuted_query(PresentQueryRows, result, query, &execution_scope);
                    // dual-write: reuse; the budget diagnostic marked the ambient channel.
                    detailed.reuse = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
                    return Some(detailed);
                }
                call_reachability::ExactRootCertification::Unavailable { cause, detail } => {
                    let result = CodeQueryResult {
                        results: Vec::new(),
                        truncated: false,
                        depth_bound_status: None,
                        session_subset: session_subset(workspace.analyzer()),
                        diagnostics: normalize_query_diagnostics(vec![incomplete_diagnostic(
                            CodeQueryDiagnosticCode::SemanticProviderFailed,
                            Incompleteness::Operational(cause),
                            crate::analyzer::common::language_for_file(file).config_label(),
                            brokk_bifrost_core::bounded_output::BoundedProse::fixed(detail),
                            Vec::new(),
                        )])
                        .into(),
                    };
                    return Some(finish_unexecuted_query(
                        PresentQueryRows,
                        result,
                        query,
                        &execution_scope,
                    ));
                }
            };
            drop(certification_scope);
            Some(execute_query_rows_with_exact_root_finalizer(
                workspace.analyzer(),
                scope.token(),
                None,
                Some(workspace),
                Some(flow_state.clone().into()),
                None,
                0,
                query,
                limits,
                cancellation,
                None,
                false,
                UnionExecutionStrategy::Auto,
                CODE_QUERY_SCHEDULER_WORKERS,
                eager_structural_access_mode(),
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                None,
                None,
                None,
                execution_scope.clone(),
                None,
                None,
                EdgeTraversalCache::default(),
                OwnerProofEligibility::QueryResult,
                Some(&root),
                PresentQueryRows,
            ))
        },
        || workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait),
        |outcome, _| {
            (
                Some(finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(workspace.analyzer(), outcome),
                    query,
                    &execution_scope,
                )),
                false,
            )
        },
    )
}

/// Eager workspace-backed structural execution over an explicit query
/// execution scope.
pub(crate) fn execute_code_query_detailed_eager_index_workspace_in_scope_backend(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let build = execution_scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        workspace.analyzer(),
        cancellation,
        || {
            execute_code_query_detailed_eager_index_workspace_in_scope_once(
                workspace,
                flow_state.clone(),
                query,
                limits,
                cancellation,
                execution_scope.clone(),
            )
        },
        || workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait),
        |outcome, _| {
            (
                finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(workspace.analyzer(), outcome),
                    query,
                    &execution_scope,
                ),
                false,
            )
        },
    )
}

fn execute_code_query_detailed_eager_index_workspace_in_scope_once(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    let scope = cancellation_query_scope(workspace.analyzer(), cancellation);
    let token = scope.token();
    let access_mode = eager_structural_access_mode();
    execute_internal_with_analysis_strategy(
        workspace.analyzer(),
        token,
        None,
        Some(workspace),
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        execution_scope,
        None,
        None,
    )
}

/// Workspace-backed detailed execution for a coordinator that continues
/// semantic analysis after consuming the query rows.
///
/// The ordinary detailed entry point intentionally releases windowed
/// artifacts. This opt-in form snapshots the parent semantic and execution
/// ledgers, then runs independently bounded children in the same logical
/// scope. The semantic child's exact additive limits come from the
/// coordinator's parent ledger; `limits.semantic.max_retained_bytes` remains
/// the separate physical cap over the deduplicated union of parent leases,
/// active source windows, and successful result-contract dependencies. A
/// nested query can therefore charge only repeat lookup work for an artifact
/// or file the parent already paid, and returns a one-shot charge plus the
/// exact complete allocations behind policy-relevant rows. The coordinator
/// must import performed work before atomically promoting or dropping those
/// allocations.
///
/// `execution_scope` narrows the seed enumeration exactly as it does for
/// [`execute_code_query_unit`]: a policy compiling one selector per seed file
/// passes that file, and every whole-workspace caller passes
/// [`CodeQueryExecutionScope::whole_workspace`] and executes byte for byte as
/// it always has.
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_detailed_eager_index_workspace_with_semantic_receipt(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core(
        workspace,
        flow_state,
        query,
        limits,
        root_allotment,
        cancellation,
        parent_semantic,
        parent_execution,
        artifact_leases,
        execution_scope,
        None,
        PresentQueryRows,
    )
}

/// Eager workspace query execution that also reuses complete occurrence and
/// lexical-environment row families across one explicitly bounded selector
/// compilation.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_and_row_family_session(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
    row_family_session: &mut CodeQueryRowFamilySession,
) -> DetailedCodeQueryResult {
    execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core(
        workspace,
        flow_state,
        query,
        limits,
        root_allotment,
        cancellation,
        parent_semantic,
        parent_execution,
        artifact_leases,
        execution_scope,
        Some(row_family_session),
        PresentQueryRows,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_code_query_selector_rows_backend(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> DetailedSelectorResult {
    execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core(
        workspace,
        flow_state,
        query,
        limits,
        root_allotment,
        cancellation,
        parent_semantic,
        parent_execution,
        artifact_leases,
        execution_scope,
        None,
        ProjectSelectorRows,
    )
    .detailed
}

/// Eager workspace query execution that also reuses complete occurrence and
/// lexical-environment row families across one explicitly bounded selector
/// compilation.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_code_query_selector_rows_with_row_family_session_backend(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
    row_family_session: &mut CodeQueryRowFamilySession,
) -> DetailedSelectorResult {
    execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core(
        workspace,
        flow_state,
        query,
        limits,
        root_allotment,
        cancellation,
        parent_semantic,
        parent_execution,
        artifact_leases,
        execution_scope,
        Some(row_family_session),
        ProjectSelectorRows,
    )
    .detailed
}

#[allow(clippy::too_many_arguments)]
fn execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core<
    F: QueryRowsFinalizer + Clone,
>(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
    row_family_session: Option<&mut CodeQueryRowFamilySession>,
    finalizer: F,
) -> F::Output {
    let build = execution_scope
        .semantic_ir_build_cancellation()
        .cloned()
        .unwrap_or_default();
    let wait = cancellation.cloned().unwrap_or_default();
    let session = std::cell::RefCell::new(row_family_session);
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        workspace.analyzer(),
        cancellation,
        || {
            let mut session = session.borrow_mut();
            execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core_once(
                workspace,
                flow_state.clone(),
                query,
                limits,
                root_allotment,
                cancellation,
                parent_semantic,
                parent_execution,
                artifact_leases.clone(),
                execution_scope.clone(),
                session.as_deref_mut(),
                finalizer.clone(),
            )
        },
        || {
            if let Some(session) = session.borrow_mut().as_deref_mut() {
                row_family_state(session).clear_products();
            }
            workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
        },
        |outcome, _| {
            (
                finish_unexecuted_query(
                    finalizer.clone(),
                    rust_placement_unready_result(workspace.analyzer(), outcome),
                    query,
                    &execution_scope,
                ),
                false,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_core_once<
    F: QueryRowsFinalizer,
>(
    workspace: &WorkspaceAnalyzer,
    flow_state: impl Into<SemanticFlowResources> + Clone,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    root_allotment: CodeQueryRootAllotment,
    cancellation: Option<&CancellationToken>,
    parent_semantic: &SemanticBudget,
    parent_execution: &SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
    execution_scope: CodeQueryExecutionScope<'_>,
    row_family_session: Option<&mut CodeQueryRowFamilySession>,
    finalizer: F,
) -> F::Output {
    let parent_scope = parent_semantic.scope_snapshot();
    let (execution_before, execution_child) =
        parent_execution.fork_with_materialized_file_limit(limits.semantic.max_materialized_files);
    let scope = cancellation_query_scope(workspace.analyzer(), cancellation);
    let token = scope.token();
    let access_mode = eager_structural_access_mode();
    let row_family_stores = row_family_session.map(|session| {
        row_family_state(session).stores(
            workspace.analyzer(),
            OccurrenceDerivationOptions::IDENTITY_ONLY,
        )
    });
    execute_query_rows_with_finalizer(
        workspace.analyzer(),
        token,
        None,
        Some(workspace),
        Some(flow_state.into()),
        None,
        0,
        query,
        limits,
        cancellation,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        row_family_stores,
        Some(SemanticQueryContinuation {
            parent_scope,
            child_semantic_limits: parent_semantic.remaining(),
            root_allotment,
            execution_before,
            execution_child,
            artifact_leases,
        }),
        None,
        execution_scope,
        None,
        None,
        EdgeTraversalCache::default(),
        OwnerProofEligibility::QueryResult,
        finalizer,
    )
}

struct SemanticQueryContinuation {
    parent_scope: SemanticBudgetScopeSnapshot,
    child_semantic_limits: crate::analyzer::semantic::SemanticWork,
    root_allotment: type_flow::CodeQueryRootAllotment,
    execution_before: SemanticExecutionBudgetSnapshot,
    execution_child: SemanticExecutionBudget,
    artifact_leases: SemanticArtifactLeaseSnapshot,
}

/// Internal opt-in profile entry point used by the M2 measurement harness.
/// Public query surfaces remain unchanged until the explicit M5 rollout.
#[cfg(test)]
pub(crate) fn execute_code_query_profiled(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
) -> DetailedCodeQueryResult {
    execute_internal(analyzer, None, query, limits, None, None, true)
}

/// M4 benchmark/test entry point. A forced strategy still passes through the
/// same semantic eligibility gate as production; unsafe shapes stay serial.
#[cfg(test)]
pub(crate) fn execute_code_query_with_union_strategy(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    strategy: UnionExecutionStrategy,
    capture_profile: bool,
) -> DetailedCodeQueryResult {
    let build = CancellationToken::new();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        None,
        || {
            let scope = AnalyzerQueryScope::new(analyzer);
            let token = scope.token();
            execute_internal_with_analysis_strategy(
                analyzer,
                token,
                None,
                None,
                None,
                None,
                0,
                query,
                limits,
                None,
                None,
                capture_profile,
                strategy,
                CODE_QUERY_SCHEDULER_WORKERS,
                StructuralAccessMode::Auto,
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                None,
                None,
                CodeQueryExecutionScope::whole_workspace(),
                None,
                None,
            )
        },
        || analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &build),
        |outcome, _| {
            (
                finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &CodeQueryExecutionScope::whole_workspace(),
                ),
                false,
            )
        },
    )
}

#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub fn role_name_index_applicable(query: &CodeQuery) -> bool {
    use brokk_bifrost_analysis::analyzer::structural::index_query::StructuralPostingTerm;
    query.seed().is_some_and(|seed| {
        QueryPlan::for_query(seed)
            .structural_access()
            .terms()
            .iter()
            .any(|term| matches!(term, StructuralPostingTerm::RoleName { .. }))
    })
}

/// Checks that RoleName postings retain every scan match and produce the same result.
#[doc(hidden)]
#[cfg(any(test, feature = "test-support"))]
pub fn check_role_name_index_contains_scan(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
) -> Result<(), String> {
    use brokk_bifrost_analysis::analyzer::structural::index_query::StructuralPostingTerm;
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryOutcome;

    let seed = query
        .seed()
        .ok_or_else(|| format!("query has no structural seed: {query:?}"))?;
    let plan = QueryPlan::for_query(seed);
    if !plan
        .structural_access()
        .terms()
        .iter()
        .any(|term| matches!(term, StructuralPostingTerm::RoleName { .. }))
    {
        return Err(format!("query has no RoleName posting: {query:?}"));
    }
    let scan = execute_code_query_with_access_mode(
        analyzer,
        query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .map_err(|error| format!("scan access failed for {query:?}: {error}"))?;
    let indexed = execute_code_query_with_access_mode(
        analyzer,
        query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::IndexedRequired,
        true,
    )
    .map_err(|error| format!("indexed access failed for {query:?}: {error}"))?;
    let scan_result = serde_json::to_value(&scan.result).map_err(|error| error.to_string())?;
    let indexed_result =
        serde_json::to_value(&indexed.result).map_err(|error| error.to_string())?;
    let mut missing = Vec::new();
    for provider in analyzer.structural_fact_providers() {
        let cache = provider
            .snapshot_structural_index_cache()
            .ok_or_else(|| format!("snapshot cache unavailable for {query:?}"))?;
        let StructuralIndexAcquisition::Ready { index, .. } = cache
            .inner()
            .acquire(provider, &CancellationToken::default())
        else {
            return Err(format!("index unavailable for {query:?}"));
        };
        let selection = index
            .select(
                plan.structural_access(),
                None,
                plan.has_source_anchors(),
                true,
                &CancellationToken::default(),
            )
            .map_err(|error| format!("candidate selection failed for {query:?}: {error:?}"))?
            .ok_or_else(|| format!("posting selection unavailable for {query:?}"))?;
        let recovered = match provider.structural_recovered_inventory(Some(&index), brokk_bifrost_analysis::analyzer::structural::provider::StructuralRecoveredInventoryLimits { max_source_bytes: CodeQueryExecutionLimits::default().max_scanned_source_bytes, max_fact_nodes: CodeQueryExecutionLimits::default().max_fact_nodes }, &CancellationToken::default())
        {
            StructuralRecoveredInventoryOutcome::Complete(inventory) => inventory,
            _ => {
                return Err(format!(
                    "structural recovered inventory unavailable for {query:?}"
                ));
            }
        };
        let candidates: std::collections::HashSet<_> = selection
            .files()
            .chain(recovered.paths.iter())
            .chain(index.files_with_unread_item_regions())
            .cloned()
            .collect();
        for file in provider.structural_files() {
            let facts = provider.structural_facts(&file).ok_or_else(|| {
                format!("full-scan facts unavailable for {file:?}, query {query:?}")
            })?;
            if !super::matcher::match_query(seed, &facts, 1).is_empty()
                && !candidates.contains(&file)
            {
                missing.push(file);
            }
        }
    }
    if !missing.is_empty() || indexed_result != scan_result {
        return Err(format!(
            "RoleName index mismatch for query {query:?}; missing files: {missing:?}; scan result: {scan_result:?}; indexed result: {indexed_result:?}"
        ));
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn execute_code_query_with_access_mode(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    mode: StructuralAccessMode,
    capture_profile: bool,
) -> Result<DetailedCodeQueryResult, String> {
    let build = CancellationToken::new();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        None,
        || {
            let mut failure = None;
            let scope = AnalyzerQueryScope::new(analyzer);
            let token = scope.token();
            let detailed = execute_internal_with_analysis_strategy(
                analyzer,
                token,
                None,
                None,
                None,
                None,
                0,
                query,
                limits,
                None,
                None,
                capture_profile,
                UnionExecutionStrategy::Sequential,
                CODE_QUERY_SCHEDULER_WORKERS,
                mode,
                OccurrenceDerivationOptions::IDENTITY_ONLY,
                None,
                Some(&mut failure),
                CodeQueryExecutionScope::whole_workspace(),
                None,
                None,
            );
            match failure {
                Some(failure) => Err(failure),
                None => Ok(detailed),
            }
        },
        || analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &build),
        |outcome, _| {
            (
                Ok(finish_unexecuted_query(
                    PresentQueryRows,
                    rust_placement_unready_result(analyzer, outcome),
                    query,
                    &CodeQueryExecutionScope::whole_workspace(),
                )),
                false,
            )
        },
    )
}

#[cfg(test)]
pub(crate) fn execute_with_cancellation(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: &CancellationToken,
) -> CodeQueryResult {
    execute_code_query_detailed(analyzer, query, limits, Some(cancellation)).result
}

#[cfg(test)]
fn execute_with_receiver_budget_for_test(
    analyzer: &dyn IAnalyzer,
    query: &CodeQuery,
    receiver_budget: ReceiverAnalysisBudget,
) -> CodeQueryResult {
    execute_internal(
        analyzer,
        None,
        query,
        CodeQueryExecutionLimits::default(),
        None,
        Some(receiver_budget),
        false,
    )
    .result
}

fn execute_internal(
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
) -> DetailedCodeQueryResult {
    let build = CancellationToken::new();
    let wait = cancellation.cloned().unwrap_or_default();
    crate::analyzer::i_analyzer::run_with_rust_placement_retry(
        analyzer,
        cancellation,
        || {
            execute_internal_once(
                analyzer,
                workspace,
                query,
                limits,
                cancellation,
                receiver_budget_override,
                capture_profile,
            )
        },
        || match workspace {
            Some(workspace) => {
                workspace.ensure_resolution_for_languages(&[Language::Rust], &build, &wait)
            }
            None => {
                analyzer.ensure_resolution_for_languages_for_tool(&[Language::Rust], &build, &wait)
            }
        },
        |outcome, _| {
            (
                detailed_result_without_evidence(
                    rust_placement_unready_result(analyzer, outcome),
                    CodeQueryExecutionBudget::default(),
                ),
                false,
            )
        },
    )
}

fn execute_internal_once(
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
) -> DetailedCodeQueryResult {
    let scope = cancellation_query_scope(analyzer, cancellation);
    let token = scope.token();
    execute_internal_with_analysis(
        analyzer,
        token,
        None,
        workspace,
        None,
        None,
        0,
        query,
        limits,
        None,
        cancellation,
        receiver_budget_override,
        capture_profile,
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
fn execute_internal_with_analysis(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: Option<&AnalyzerQueryScope<'_>>,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic_flow_resources: Option<SemanticFlowResources>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    semantic_ir_build_cancellation: Option<&CancellationToken>,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
) -> DetailedCodeQueryResult {
    // The build token rides on the execution scope through every nested
    // execution, so a unit slice repeats the same durable ensure token.
    let scope = match semantic_ir_build_cancellation {
        Some(cancellation) => CodeQueryExecutionScope::whole_workspace()
            .with_semantic_ir_build_cancellation(cancellation.clone()),
        None => CodeQueryExecutionScope::whole_workspace(),
    };
    execute_internal_with_analysis_strategy(
        analyzer,
        token,
        read_scope,
        workspace,
        semantic_flow_resources,
        analysis_context,
        workspace_generation,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        benchmark_structural_access_mode(),
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        scope,
        None,
        None,
    )
}

fn benchmark_structural_access_mode() -> StructuralAccessMode {
    match std::env::var(BENCHMARK_ACCESS_MODE_ENV).as_deref() {
        Ok("scan_only") => StructuralAccessMode::ScanOnly,
        _ => StructuralAccessMode::Auto,
    }
}

fn eager_structural_access_mode() -> StructuralAccessMode {
    match benchmark_structural_access_mode() {
        StructuralAccessMode::ScanOnly => StructuralAccessMode::ScanOnly,
        _ => StructuralAccessMode::EagerAuto,
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn execute_internal_with_strategy(
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    access_failure_out: Option<&mut Option<String>>,
) -> DetailedCodeQueryResult {
    let scope = cancellation_query_scope(analyzer, cancellation);
    let token = scope.token();
    execute_internal_with_analysis_strategy_and_edge_cache(
        analyzer,
        token,
        workspace,
        None,
        0,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        union_strategy,
        scheduler_workers,
        access_mode,
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        access_failure_out,
        EdgeTraversalCache::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_internal_with_analysis_strategy(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: Option<&AnalyzerQueryScope<'_>>,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic_flow_resources: Option<SemanticFlowResources>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    occurrence_options: OccurrenceDerivationOptions,
    semantic_continuation: Option<SemanticQueryContinuation>,
    access_failure_out: Option<&mut Option<String>>,
    scope: CodeQueryExecutionScope<'_>,
    row_keys_out: Option<&mut Vec<UnitRowKey>>,
    native_rows_out: Option<&mut PlanExecution>,
) -> DetailedCodeQueryResult {
    execute_internal_with_analysis_strategy_and_row_family_session(
        analyzer,
        token,
        read_scope,
        workspace,
        semantic_flow_resources,
        analysis_context,
        workspace_generation,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        union_strategy,
        scheduler_workers,
        access_mode,
        occurrence_options,
        None,
        semantic_continuation,
        access_failure_out,
        scope,
        row_keys_out,
        native_rows_out,
        EdgeTraversalCache::default(),
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
fn execute_internal_with_analysis_strategy_and_edge_cache(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    workspace: Option<&WorkspaceAnalyzer>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    occurrence_options: OccurrenceDerivationOptions,
    semantic_continuation: Option<SemanticQueryContinuation>,
    access_failure_out: Option<&mut Option<String>>,
    edge_cache: EdgeTraversalCache,
) -> DetailedCodeQueryResult {
    execute_internal_with_analysis_strategy_and_row_family_session(
        analyzer,
        token,
        None,
        workspace,
        None,
        analysis_context,
        workspace_generation,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        union_strategy,
        scheduler_workers,
        access_mode,
        occurrence_options,
        None,
        semantic_continuation,
        access_failure_out,
        CodeQueryExecutionScope::whole_workspace(),
        None,
        None,
        edge_cache,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_internal_with_analysis_strategy_and_row_family_session(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: Option<&AnalyzerQueryScope<'_>>,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic_flow_resources: Option<SemanticFlowResources>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    occurrence_options: OccurrenceDerivationOptions,
    row_family_stores: Option<SharedRowFamilyStores>,
    semantic_continuation: Option<SemanticQueryContinuation>,
    access_failure_out: Option<&mut Option<String>>,
    scope: CodeQueryExecutionScope<'_>,
    row_keys_out: Option<&mut Vec<UnitRowKey>>,
    native_rows_out: Option<&mut PlanExecution>,
    edge_cache: EdgeTraversalCache,
) -> DetailedCodeQueryResult {
    execute_query_rows_with_finalizer(
        analyzer,
        token,
        read_scope,
        workspace,
        semantic_flow_resources,
        analysis_context,
        workspace_generation,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        union_strategy,
        scheduler_workers,
        access_mode,
        occurrence_options,
        row_family_stores,
        semantic_continuation,
        access_failure_out,
        scope,
        row_keys_out,
        native_rows_out,
        edge_cache,
        OwnerProofEligibility::QueryResult,
        PresentQueryRows,
    )
}

#[cfg(test)]
thread_local! {
    static TEST_ENSURE_LANGUAGES: std::cell::RefCell<Vec<Vec<Language>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The languages whose persisted semantic IR this plan can read.
///
/// Start from the plan's own language selection intersected with the
/// workspace's analyzed languages, then narrow only where the IR read is
/// exactly bounded: `call_shape` reaches IR only for Rust candidate macros and
/// Go nested-argument shapes, and only the Rust seed rule module reads IR.
fn semantic_ir_ensure_languages(
    workspace: &WorkspaceAnalyzer,
    plan: &CodeQueryPlan,
    read_scope: pipeline::SemanticIrReadScope,
) -> Vec<Language> {
    use pipeline::SemanticIrReadScope;
    let workspace_languages = workspace.analyzer().languages();
    let narrow: &[Language] = match read_scope {
        SemanticIrReadScope::EveryPlanLanguage => &[],
        SemanticIrReadScope::RustAndGo => &[Language::Rust, Language::Go],
        SemanticIrReadScope::RustOnly => &[Language::Rust],
    };
    let mut languages = crate::query::plan_code_languages(plan)
        .into_iter()
        .filter(|language| workspace_languages.contains(language))
        .filter(|language| narrow.is_empty() || narrow.contains(language))
        .collect::<Vec<_>>();
    languages.sort_unstable();
    languages.dedup();
    languages
}

/// Resolution can cross language boundaries within JVM and JS/TS realms.
fn resolution_ensure_languages(analyzer: &dyn IAnalyzer, plan: &CodeQueryPlan) -> Vec<Language> {
    let mut selected = crate::query::plan_code_languages(plan);
    if selected.is_empty() {
        selected.extend(analyzer.languages());
    }
    expand_resolution_ensure_languages(analyzer, selected)
}

fn expand_resolution_ensure_languages(
    analyzer: &dyn IAnalyzer,
    mut selected: Vec<Language>,
) -> Vec<Language> {
    let workspace_languages = analyzer.languages();
    if selected.iter().any(|language| {
        matches!(
            language,
            Language::Java | Language::Kotlin | Language::Scala
        )
    }) {
        selected.extend([Language::Java, Language::Kotlin, Language::Scala]);
    }
    if selected
        .iter()
        .any(|language| matches!(language, Language::JavaScript | Language::TypeScript))
    {
        selected.extend([Language::JavaScript, Language::TypeScript]);
    }
    selected.retain(|language| workspace_languages.contains(language));
    selected.sort_unstable();
    selected.dedup();
    selected
}

/// Only a query whose receipt is consumed directly may spend budget on this
/// narrower proof. Synthetic operands are folded into a different row domain.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerProofEligibility {
    QueryResult,
    SyntheticOperand,
}

fn scoped_plan_refused_source_gaps(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
    scope: &CodeQueryExecutionScope<'_>,
    cancellation: Option<&CancellationToken>,
) -> RefusedSourceGaps {
    // Units leave workspace refusal inventory to the coordinator. A scope
    // document names the subset its selected-domain execution must report.
    let scoped = scope.scoped_refused_sources();
    if (scope.seed_files().is_none() && scope.workspace_files().is_none()) || scoped.is_some() {
        let admitted = scoped.map(|paths| paths.iter().map(String::as_str).collect::<HashSet<_>>());
        plan_refused_source_gaps(
            analyzer,
            plan,
            |path| admitted.as_ref().is_none_or(|paths| paths.contains(path)),
            cancellation,
        )
    } else {
        RefusedSourceGaps::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_query_rows_with_finalizer<F: QueryRowsFinalizer>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: Option<&AnalyzerQueryScope<'_>>,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic_flow_resources: Option<SemanticFlowResources>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    occurrence_options: OccurrenceDerivationOptions,
    row_family_stores: Option<SharedRowFamilyStores>,
    semantic_continuation: Option<SemanticQueryContinuation>,
    access_failure_out: Option<&mut Option<String>>,
    scope: CodeQueryExecutionScope<'_>,
    row_keys_out: Option<&mut Vec<UnitRowKey>>,
    native_rows_out: Option<&mut PlanExecution>,
    edge_cache: EdgeTraversalCache,
    owner_proof_eligibility: OwnerProofEligibility,
    finalizer: F,
) -> F::Output {
    execute_query_rows_with_exact_root_finalizer(
        analyzer,
        token,
        read_scope,
        workspace,
        semantic_flow_resources,
        analysis_context,
        workspace_generation,
        query,
        limits,
        cancellation,
        receiver_budget_override,
        capture_profile,
        union_strategy,
        scheduler_workers,
        access_mode,
        occurrence_options,
        row_family_stores,
        semantic_continuation,
        access_failure_out,
        scope,
        row_keys_out,
        native_rows_out,
        edge_cache,
        owner_proof_eligibility,
        None,
        finalizer,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_query_rows_with_exact_root_finalizer<F: QueryRowsFinalizer>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: Option<&AnalyzerQueryScope<'_>>,
    workspace: Option<&WorkspaceAnalyzer>,
    semantic_flow_resources: Option<SemanticFlowResources>,
    analysis_context: Option<&QueryAnalysisContext>,
    workspace_generation: u64,
    query: &CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    receiver_budget_override: Option<ReceiverAnalysisBudget>,
    capture_profile: bool,
    union_strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    access_mode: StructuralAccessMode,
    occurrence_options: OccurrenceDerivationOptions,
    row_family_stores: Option<SharedRowFamilyStores>,
    semantic_continuation: Option<SemanticQueryContinuation>,
    access_failure_out: Option<&mut Option<String>>,
    scope: CodeQueryExecutionScope<'_>,
    row_keys_out: Option<&mut Vec<UnitRowKey>>,
    native_rows_out: Option<&mut PlanExecution>,
    edge_cache: EdgeTraversalCache,
    owner_proof_eligibility: OwnerProofEligibility,
    exact_call_root: Option<&call_reachability::ExactCallPathRoot>,
    finalizer: F,
) -> F::Output {
    let effective_query = query.with_intrinsic_language_scopes();
    let query = effective_query.as_ref();
    // These seed-rooted pipelines run synchronously on this worker. Other
    // plans stay Unknown until their producer events have the same coverage.
    // The executor also forgets attribution at nonlocal operators.
    let local_capture = query.seed().is_some()
        && query.plan.steps.iter().all(|step| {
            matches!(
                step,
                QueryStep::Filter(_)
                    | QueryStep::ProcedureOf
                    | QueryStep::StatementReachability
                    | QueryStep::AssignmentRelations(_)
            )
        });
    // This row-domain proof is deliberately narrower than file partitioning.
    // Only a direct identical-bodies expansion, optionally filtered to its
    // proven verdict, has an audited owner-preserving row domain.
    let owner_capture = owner_proof_eligibility == OwnerProofEligibility::QueryResult
        && query
            .seed()
            .is_some_and(|seed| seed.root.kinds.as_slice() == [NormalizedKind::If])
        && matches!(
            query.plan.steps.first(),
            Some(QueryStep::BranchRelations(filter))
                if filter.relations.as_slice()
                    == [brokk_bifrost_rql::BranchRelationKind::IdenticalBodies]
        )
        && match &query.plan.steps[1..] {
            [] => true,
            [QueryStep::Filter(predicates)] => matches!(predicates.as_slice(), [predicate]
                if predicate.field == "verdict"
                    && predicate.op == brokk_bifrost_rql::QueryRowPredicateOp::Eq
                    && matches!(&predicate.operand,
                        brokk_bifrost_rql::QueryRowPredicateOperand::Literal(
                            brokk_bifrost_rql::QueryRowLiteral::ConstrainedEnum(value)
                                | brokk_bifrost_rql::QueryRowLiteral::String(value)
                        ) if value == "proven")),
            _ => false,
        };
    let gap_capture = if owner_capture {
        GapCapture::enter_with_owner_limit(local_capture, query.limit)
    } else {
        GapCapture::enter_isolated(local_capture)
    };
    let incoming_file = scope.reverse_entered_file().cloned();
    assert!(
        incoming_file.is_none()
            || query
                .plan
                .is_reverse_in_file(CallRelationService::supports_incoming_in_file),
        "only a reverse-in-file plan is answered for an entered file"
    );
    // The run's typo table rides on the flow resources so that every policy
    // execution path reaches it; a scope that names its own table keeps it.
    let resource_typos = semantic_flow_resources
        .as_ref()
        .and_then(|resources| resources.identifier_typos().cloned());
    let scope = match (scope.identifier_typos(), resource_typos.as_deref()) {
        (None, Some(typos)) => scope.with_identifier_typos(typos),
        _ => scope,
    };
    let value_flow_cache = semantic_flow_resources
        .as_ref()
        .map(|resources| resources.value_flow_cache());
    let type_flow_summaries = semantic_flow_resources
        .as_ref()
        .map(|resources| resources.type_flow_summaries());
    let owned_read_scope = read_scope
        .is_none()
        .then(|| AnalyzerQueryScope::capturing_read_incompleteness(analyzer));
    let read_scope =
        read_scope.unwrap_or_else(|| owned_read_scope.as_ref().expect("capture scope exists"));
    let semantic_model_input = match row_family_stores.as_ref() {
        Some(stores) => stores.semantic_model_input.clone(),
        None => SemanticModelInput::capture(analyzer),
    };
    let active_semantic_model_snapshot = semantic_model_input.snapshot().cloned();
    // Keep every resolver read in this query on the same semantic-model
    // publication. Passing `None` deliberately freezes the absence so a pack
    // activated midway through the query cannot change later row families.
    let _query_scope = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
        analyzer,
        semantic_model_input.clone(),
    );
    let request_started = capture_profile.then(Instant::now);
    let planning_started = capture_profile.then(Instant::now);
    if !capture_profile && cancellation.is_some_and(CancellationToken::is_cancelled) {
        return finish_unexecuted_query(
            finalizer,
            cancelled_query_result(session_subset(analyzer)),
            query,
            &scope,
        );
    }
    let physical_plan = match select_physical_plan(
        query,
        union_strategy,
        scheduler_workers,
        scope.inherited_suffix_steps(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            return finish_unexecuted_query(
                finalizer,
                invalid_plan_result(session_subset(analyzer), error),
                query,
                &scope,
            );
        }
    };
    // Three decisions stay deliberately separate. The ensure predicate
    // (`semantic_ir_read_scope`) is the sound superset: every query that can
    // read persisted IR prepares it first. The semantic-context predicates
    // keep their pre-A2 shape, so only the steps that actually need a context
    // pay for one; a `correlate`-wrapped `call_sites_to` still ensures its IR
    // without materializing a semantic context.
    let uses_rust_language_rule =
        workspace.is_some() && query_plan_uses_rust_language_rule(&query.plan);
    let semantic_ir_read_scope =
        query_plan_semantic_ir_read_scope(&query.plan, uses_rust_language_rule);
    let requires_semantic = query_plan_requires_semantic(&query.plan) || uses_rust_language_rule;
    let call_binding_identity_request = query_plan_requires_call_binding_identity(&query.plan);
    let optional_call_site_identity =
        workspace.is_some() && query_plan_has_call_site_rows(&query.plan);
    if requires_semantic && semantic_continuation.is_none() && !limits.semantic.all_positive() {
        return finish_unexecuted_query(
            finalizer,
            invalid_plan_result(
                session_subset(analyzer),
                "semantic execution limits must all be positive for a semantic query",
            ),
            query,
            &scope,
        );
    }
    if query_plan_requires_typestate(&query.plan) && !limits.typestate.is_valid() {
        return finish_unexecuted_query(
            finalizer,
            invalid_plan_result(
                session_subset(analyzer),
                "typestate execution limits must be positive and no greater than their hard maxima",
            ),
            query,
            &scope,
        );
    }
    if query_plan_requires_value_flow(&query.plan) && !limits.value_flow.is_valid() {
        return finish_unexecuted_query(
            finalizer,
            invalid_plan_result(
                session_subset(analyzer),
                "value-flow execution limits must be positive and no greater than their hard maxima",
            ),
            query,
            &scope,
        );
    }
    // Build-phase semantic IR preparation. It runs after physical-plan
    // validation and limit checks, and before the semantic context (created
    // below) or any IR read. The build token is the host's durable token, never
    // the request deadline: the flight keeps committing after the request
    // returns `StillPreparing`, so a slow file is not cancelled and retried on
    // every request. Declaration naming can require resolution even for a
    // purely structural plan, depending on the selected language providers.
    {
        let build_cancellation = scope
            .semantic_ir_build_cancellation()
            .cloned()
            .unwrap_or_default();
        let wait_cancellation = cancellation.cloned().unwrap_or_default();
        let ensure_languages =
            if semantic_ir_read_scope.is_some() || query_plan_requires_resolution(&query.plan) {
                resolution_ensure_languages(analyzer, &query.plan)
            } else {
                Vec::new()
            };
        let preparation = if ensure_languages.is_empty() {
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(Default::default()))
        } else if let Some(workspace) = workspace {
            workspace.ensure_resolution_for_languages(
                &ensure_languages,
                &build_cancellation,
                &wait_cancellation,
            )
        } else {
            analyzer.ensure_resolution_for_languages_for_tool(
                &ensure_languages,
                &build_cancellation,
                &wait_cancellation,
            )
        };
        match preparation {
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::StillPreparing {
                ..
            }) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "resolution is still being prepared",
                        ),
                    ),
                    query,
                    &scope,
                );
            }
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared {
                ..
            }) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "resolution is not prepared for this snapshot",
                        ),
                    ),
                    query,
                    &scope,
                );
            }
            Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled) => {
                return finish_unexecuted_query(
                    finalizer,
                    cancelled_query_result(session_subset(analyzer)),
                    query,
                    &scope,
                );
            }
            Err(error) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                        brokk_bifrost_core::bounded_prose!(
                            "resolution preparation failed: {error}"
                        ),
                    ),
                    query,
                    &scope,
                );
            }
        }
    }
    if let (Some(workspace), Some(read_scope)) = (workspace, semantic_ir_read_scope) {
        let build_cancellation = scope
            .semantic_ir_build_cancellation()
            .cloned()
            .unwrap_or_default();
        let wait_cancellation = cancellation.cloned().unwrap_or_default();
        let ensure_languages = semantic_ir_ensure_languages(workspace, &query.plan, read_scope);
        #[cfg(test)]
        TEST_ENSURE_LANGUAGES.with(|record| record.borrow_mut().push(ensure_languages.clone()));
        match workspace.ensure_semantic_ir_for_languages(
            &ensure_languages,
            &build_cancellation,
            &wait_cancellation,
        ) {
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)) => {}
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::StillPreparing {
                ..
            }) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticIrStillPreparing,
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "semantic IR is still being prepared",
                        ),
                    ),
                    query,
                    &scope,
                );
            }
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::NotPrepared {
                ..
            }) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticIrNotPrepared,
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "semantic IR is not prepared for this snapshot",
                        ),
                    ),
                    query,
                    &scope,
                );
            }
            Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Cancelled) => {
                return finish_unexecuted_query(
                    finalizer,
                    cancelled_query_result(session_subset(analyzer)),
                    query,
                    &scope,
                );
            }
            Err(error) => {
                return finish_unexecuted_query(
                    finalizer,
                    semantic_ir_unready_result(
                        session_subset(analyzer),
                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                        brokk_bifrost_core::bounded_prose!(
                            "semantic IR preparation failed: {error}"
                        ),
                    ),
                    query,
                    &scope,
                );
            }
        }
    }
    let planning_ns = planning_started.map(elapsed_ns).unwrap_or(0);
    let active_models = active_semantic_model_snapshot
        .as_ref()
        .map(|snapshot| Arc::clone(snapshot.active_models()));
    #[cfg(any(test, feature = "test-support"))]
    let binding_candidate_probe = scope.binding_candidate_probe();
    let owned_call_anchors = scope.owned_call_anchors().cloned();
    let call_binding_receipts = scope.call_binding_receipts();
    let isolated_call_binding_receipts = scope.isolated_call_binding_receipts();
    let shared_call_target_outcomes = scope
        .shared_call_target_outcomes()
        .filter(|cache| cache.matches_current(analyzer, active_models.as_deref()))
        .cloned();
    let (occurrence_cache, environment_cache) = row_family_stores.map_or_else(
        || {
            (
                OccurrenceTraversalCache::with_options(occurrence_options),
                EnvironmentTraversalCache::default(),
            )
        },
        |stores| {
            let select_joined_scopes = stores.selected_ast_ids.is_some();
            let occurrence = match (stores.occurrence, stores.selected_ast_ids) {
                (Some(shared), selected_ast_ids) => OccurrenceTraversalCache::with_shared_store(
                    occurrence_options,
                    shared,
                    selected_ast_ids,
                ),
                (None, Some(selected_ast_ids)) => OccurrenceTraversalCache::with_selected_ast_ids(
                    occurrence_options,
                    selected_ast_ids,
                ),
                (None, None) => OccurrenceTraversalCache::with_options(occurrence_options),
            };
            let environment = stores
                .environment
                .map_or_else(EnvironmentTraversalCache::default, |shared| {
                    EnvironmentTraversalCache::with_shared_store(shared, select_joined_scopes)
                });
            (occurrence, environment)
        },
    );
    let environment_cache = environment_cache
        .with_cancellation(cancellation)
        .with_build_cancellation(scope.semantic_ir_build_cancellation());
    let mut diagnostics = Vec::new();
    let preflight_files = QueryFileInventory::default();
    let get_preflight_files = || {
        preflight_files.files(analyzer, || {
            scope
                .workspace_files()
                .map_or_else(|| analyzer.analyzed_files(), |files| files.to_vec())
        })
    };
    let capability_obligations =
        relation_capabilities::needs_file_inventory(&query.plan).then(|| {
            let mut selected_languages = crate::query::plan_code_languages(&query.plan);
            selected_languages.sort_unstable();
            selected_languages.dedup();
            let selected_files = if selected_languages.len() == Language::ANALYZABLE.len() {
                get_preflight_files().to_vec()
            } else if let Some(files) = scope.workspace_files() {
                files
                    .iter()
                    .filter(|file| {
                        selected_languages
                            .contains(&crate::analyzer::common::language_for_file(file))
                    })
                    .cloned()
                    .collect()
            } else {
                let mut files = selected_languages
                    .into_iter()
                    .flat_map(|language| analyzer.analyzed_files_for_language(language))
                    .collect::<Vec<_>>();
                files.sort();
                files.dedup();
                files
            };
            relation_capabilities::preflight(&query.plan, &selected_files, analyzer, workspace)
        });
    let scanned_languages = if physical_plan.needs_scanned_languages() {
        match scope.seed_files() {
            Some(seed_files) => ScannedLanguages::of(seed_files, Some(analyzer)),
            None => ScannedLanguages::of(get_preflight_files(), None),
        }
    } else {
        ScannedLanguages::default()
    };
    let root_memo = semantic_flow_resources
        .as_ref()
        .and_then(|resources| resources.root_memo().cloned());
    let guard_bindings = semantic_flow_resources
        .as_ref()
        .and_then(|resources| resources.guard_bindings().cloned());
    let factory_models = semantic_model_input.clone();
    let barrier_out_at_sinks = scope.barrier_out_at_sinks;
    let memory_budget = scope
        .execution_memory_budget()
        .cloned()
        .unwrap_or_else(|| ExecutionMemoryBudget::new(limits.max_pipeline_bytes, None));
    if owner_capture {
        GapCapture::set_identical_body_budget(memory_budget.clone());
    }
    let semantic_memory_budget = memory_budget.clone();
    let semantic_factory = Box::new(move || {
        workspace
            .map(|workspace| match semantic_continuation.as_ref() {
                Some(continuation) => SemanticQueryContext::new_with_parent_scope(
                    workspace,
                    cancellation,
                    limits.semantic,
                    limits.typestate,
                    limits.value_flow,
                    limits.taint,
                    workspace_generation,
                    analysis_context,
                    factory_models.clone(),
                    value_flow_cache.clone(),
                    type_flow_summaries.clone(),
                    &continuation.parent_scope,
                    continuation.child_semantic_limits,
                    continuation.root_allotment,
                    continuation.execution_before.clone(),
                    continuation.execution_child.clone(),
                    continuation.artifact_leases.clone(),
                    semantic_memory_budget.clone(),
                ),
                None => SemanticQueryContext::new_with_analysis(
                    workspace,
                    cancellation,
                    limits.semantic,
                    limits.typestate,
                    limits.value_flow,
                    limits.taint,
                    workspace_generation,
                    analysis_context,
                    factory_models.clone(),
                    value_flow_cache.clone(),
                    type_flow_summaries.clone(),
                    CodeQueryRootAllotment::from_execution_limits(&limits),
                    semantic_memory_budget.clone(),
                ),
            })
            .map(|mut semantic| {
                semantic.barrier_out_at_sinks = barrier_out_at_sinks;
                semantic.set_value_flow_witness_demand(pipeline::query_plan_requests_witnesses(
                    &query.plan,
                ));
                semantic.set_root_memo(root_memo.clone());
                semantic.set_guard_bindings(guard_bindings.clone());
                semantic
            })
    });
    let refusal_gaps = scoped_plan_refused_source_gaps(analyzer, &query.plan, &scope, cancellation);
    let refused_differences = Some(&refusal_gaps.difference_nodes);
    // Built in its own frame and boxed: a debug build would otherwise keep the
    // struct literal's temporaries, and the state itself, in this frame for
    // the whole of `execute_plan` (#11691).
    let build_state = || {
        let memory_budget = memory_budget.clone();
        let memory_peak = Arc::new(memory_budget.begin_scope_peak());
        Box::new(QueryExecutionState {
            initially_seed_sliced: scope.seed_files().is_some(),
            collect_consumed_coverage: false,
            sink_demand: None,
            analyzer,
            workspace,
            cancellation,
            scope: scope.clone(),
            refused_differences,
            authored_plan_prefix: Vec::new(),
            capability_obligations: capability_obligations.as_ref(),
            refused_difference_global_clear: false,
            scanned_languages,
            step_outputs: vec![0; physical_plan.node_count()],
            candidate_sites: HashSet::default(),
            receiver_budget_override,
            budget: CodeQueryExecutionBudget {
                fact_nodes: exact_call_root.map_or(0, |root| root.certification_fact_nodes),
                ..CodeQueryExecutionBudget::default()
            },
            memory_budget,
            memory_peak,
            depth_bound_status: (scope.computes_depth_bound_status()
                && query_plan_has_bounded_call_step(&query.plan))
            .then_some(DepthBoundStatus::NotReached),
            depth_answers: Vec::new(),
            seed_memo_enabled: !physical_plan.invokes_seed_once() && seed_memo_allowed(),
            seed_cache: CaptureScopedMemo::default(),
            seed_scan_ledger: finalizer.seed_scan_ledger().cloned().unwrap_or_default(),
            indexed_declarations: IndexedDeclarations::default(),
            reference_cache: ReferenceTraversalCache::default(),
            occurrence_cache,
            environment_cache,
            configuration_cache: ConfigurationFactsTraversalCache::default(),
            materialization_cache: materialization::MaterializationTraversalCache::default(),
            edge_cache,
            flow_state_cache: FlowStateTraversalCache::new(semantic_model_input.clone()),
            control_relation_cache: ControlRelationTraversalCache::default(),
            branch_relation_cache: BranchRelationTraversalCache::default(),
            cpp_expression_cache: HashMap::default(),
            cpp_class_fact_cache: HashMap::default(),
            cpp_class_declaration_cache: HashMap::default(),
            rust_marker_impls_cache: rust_marker_impls::RustMarkerImplsCache::default(),
            callable_metrics_cache: HashMap::default(),
            failure_handler_state_cache: FailureHandlerStateCache::default(),
            topology_cache: TopologyTraversalCache::default(),
            rewrite_path_cache: RewritePathTraversalCache::default(),
            path_cache: PathTraversalCache::default(),
            call_cache: {
                let cache = CallTraversalCache::with_active_semantic_models(
                    active_models.clone(),
                    shared_call_target_outcomes,
                );
                let cache = CallTraversalCache {
                    owned_call_anchors,
                    call_binding_receipts,
                    isolated_call_binding_receipts,
                    ..cache
                };
                #[cfg(any(test, feature = "test-support"))]
                let cache = CallTraversalCache {
                    binding_candidate_probe,
                    ..cache
                };
                CallTraversalCache {
                    incoming_file,
                    ..cache
                }
            },
            call_binding_identity_request,
            comparison_chain_operators: HashMap::default(),
            receiver_facts: HashMap::default(),
            receiver_service: None,
            semantic: (requires_semantic || optional_call_site_identity)
                .then(&semantic_factory)
                .flatten(),
            pinned_row_artifacts: usize::from(
                scope.intersect_operands_retain_artifacts()
                    || scope
                        .reachability_operands
                        .as_ref()
                        .is_some_and(|operands| {
                            pipeline_rows_retain_semantic_artifact(
                                operands
                                    .sources()
                                    .values()
                                    .flat_map(|source| &source.plan_execution().rows),
                            )
                        }),
            ),
            semantic_factory,
            call_shape_work: CodeQuerySemanticWork::default(),
            import_graph: None,
            import_graph_content: None,
            import_refresh_refusal: None,
            direct_import_layer: None,
            direct_import_layer_content: None,
            deferred_derived_builds: HashSet::default(),
            cache_profile: capture_profile.then(QueryCacheProfile::default),
            profile: capture_profile.then(|| {
                QueryExecutionProfile::new(&physical_plan, planning_ns, scheduler_workers)
            }),
            retained_value_census: capture_profile.then(QueryRetainedValueCensus::default),
            structural_index_session: QueryStructuralIndexSession::default(),
            structural_recovered_inventories: Arc::new(Mutex::new(HashMap::default())),
            access_mode,
            access_failure: None,
            parallel_seed_budget: None,
            java_write_sites: Default::default(),
            scheduler_workers,
            reuse: ReuseVerdict::Content,
        })
    };
    let mut state = build_state();
    let python_gate_file = python_absent_member_file(&query.plan, || {
        state
            .scope
            .seed_files()
            .unwrap_or_else(|| preflight_files.files(analyzer, || analyzer.analyzed_files()))
    });
    if let (Some(file), Some(semantic)) = (python_gate_file.as_ref(), state.semantic.as_mut()) {
        semantic.require_python_absent_member_declaration_surface(file);
    }
    let mut profile_branch = state.profile.as_ref().map(|_| Vec::new());
    let execution_started = capture_profile.then(Instant::now);
    let mut execution = if let Some(root) = exact_call_root {
        let CodeQueryPlanSource::CallReachability(reachability) = &query.plan.source else {
            unreachable!("exact root requires call reachability")
        };
        call_reachability::execute_exact_root(
            token,
            root,
            &reachability.sinks,
            reachability.depth,
            &mut state,
            limits,
            &mut diagnostics,
        )
    } else {
        execute_plan(
            &physical_plan,
            token,
            physical_plan.root(),
            &mut state,
            limits,
            None,
            &mut diagnostics,
            &mut profile_branch,
        )
    };
    let owner_reuse = gap_capture.identical_body_owner_reuse();
    if !owner_reuse.is_content() {
        state.reuse.join_in(owner_reuse);
    }
    let refusal_evidence = if matches!(refusal_gaps.gap_receipt, GapReceipt::NoGap)
        && refusal_gaps.diagnostics.iter().all(|diagnostic| {
            !matches!(
                diagnostic.impact,
                CodeQueryDiagnosticImpact::Incomplete | CodeQueryDiagnosticImpact::Invalid
            )
        }) {
        GapEvidence::default()
    } else {
        GapEvidence::from_replayed(&refusal_gaps.gap_receipt, &refusal_gaps.diagnostics)
    };
    if !matches!(refusal_gaps.gap_receipt, GapReceipt::NoGap) {
        GapCapture::forget_identical_body_owners();
    }
    // A certified owner gap at an exact result limit can displace a row.
    // The merged path sees the certificate in its receipt and reports this
    // as a configured cap; the whole path must make the same decision before
    // it discards its still-live owner ledger.
    let owner_gap_at_limit = execution.rows.len() == query.limit
        && GapCapture::has_identical_body_owner_gaps(&diagnostics);
    if execution.rows.len() >= query.limit {
        GapCapture::forget_identical_body_owners();
    }
    execution.gap_receipt = execution
        .gap_receipt
        .union(refusal_gaps.gap_receipt.clone());
    let file_gap_at_limit = execution
        .gap_receipt
        .widen_at_result_limit(execution.rows.len(), query.limit);
    if file_gap_at_limit || (owner_gap_at_limit && !execution.is_truncated()) {
        execution.mark_configured_cap();
        push_truncation_diagnostic(&mut diagnostics, &state.budget, query.limit);
    }
    execution.gap_evidence = execution.gap_evidence.union(refusal_evidence);
    let evidence = if matches!(
        execution.gap_receipt,
        GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown)
    ) {
        execution.gap_evidence.clone().unknown_preserving_dispatch()
    } else {
        execution.gap_evidence.clone()
    };
    let mut gap_sites = execution.gap_sites.clone();
    for (key, sample) in gap_capture.memo_gap_sites() {
        gap_sites.add_memo(key, sample);
    }
    // Preserve the producer keys only for synthetic union leaves. The ordinary
    // finalizer still receives the same flattened display sample as before.
    let gap_site_contributions = finalizer.capture_gap_contributions().then(|| {
        let mut captured = gap_sites.clone();
        captured.direct.merge(gap_capture.gap_sites());
        captured
    });
    GapCapture::absorb_gap_sites(gap_sites.into_sample());
    if owner_capture {
        gap_capture.absorb_audited_query(evidence);
    } else {
        gap_capture.absorb(evidence);
    }
    // The finalizer consumes the rows and cannot replay seeds. Release the memo
    // and its reservations before any presentation or native-output work.
    state.evict_seed_cache();
    if scope.publish_residual_capabilities
        && let Some(obligations) = &capability_obligations
    {
        obligations.publish_residual(&mut diagnostics);
    }
    if refusal_gaps.cancelled {
        execution.mark_cancelled();
    }
    if refusal_gaps.withholds_all_difference_rows
        || refusal_gaps.cancelled
        || state.refused_difference_global_clear
    {
        execution.rows.clear();
    }
    if !execution.is_cancelled() {
        diagnostics.extend(refusal_gaps.diagnostics);
    }
    // Rendering runs in its own frame, for the same reason: its locals are dead
    // before the plan runs again, but a debug build keeps them under it.
    let render = || {
        // The root `Limit` operator (query.limit, e.g. a policy's
        // `budget.max_findings()` override) is the only node in the plan that is
        // ever handed a terminal row cap: it names its own truncation via
        // `push_truncation_diagnostic` whenever it cuts its child's rows down to
        // `count`. Nothing else in the plan is guaranteed to explain a cap it did
        // not itself enforce -- issue #2779 is exactly that gap, discovered as a
        // policy selector that truncated with `truncated=true` and zero
        // diagnostics, which downstream collapsed to a bare, unexplained
        // `PartialDiscovery`. This is a defense-in-depth backstop, not the
        // primary reporting path: see `needs_root_terminal_cap_diagnostic`.
        if needs_root_terminal_cap_diagnostic(
            execution.is_truncated(),
            execution.is_cancelled(),
            execution.rows.len(),
            query.limit,
            &diagnostics,
        ) {
            push_truncation_diagnostic(&mut diagnostics, &state.budget, query.limit);
        }
        if !state
            .structural_index_session
            .selections_are_current(|content| state.analyzer.workspace_content_matches(content))
        {
            execution.rows.clear();
            execution.mark_truncated();
            state.access_failure.get_or_insert_with(|| {
                "workspace content changed before result rendering".to_string()
            });
            diagnostics.push(QueryExecutionState::diagnostic(analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("workspace content changed after structural posting selection; retry the query for a coherent snapshot"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
        }
        if let (Some(profile), Some(started)) = (&mut state.profile, execution_started) {
            profile.execution_ns = elapsed_ns(started);
        }
        let semantic_work = state
            .semantic
            .as_ref()
            .map_or_else(CodeQuerySemanticWork::default, SemanticQueryContext::work)
            .saturating_add(state.call_shape_work);
        let configured_cap = execution.stop == PlanStop::ConfiguredCap;
        if configured_cap {
            state.analyzer.join_reuse_verdict(
                brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::ConfiguredCap,
                ),
            );
            state.reuse.join_in(ReuseVerdict::ExecutionDependent(
                ExecutionCause::ConfiguredCap,
            ));
        }
        let cache_reuse = state.cache_reuse().join(
            state
                .call_cache
                .effects
                .read(&memo_attribution(state.analyzer), |effects| effects.reuse),
        );
        state.reuse.join_in(cache_reuse);
        // Observe sticky query-local execution state before dropping its ledgers.
        if execution.is_cancelled()
            || (execution.is_truncated() && !configured_cap)
            || state.access_failure.is_some()
            || semantic_work.budget_exhausted
            || state
                .call_cache
                .effects
                .read(&memo_attribution(state.analyzer), |effects| {
                    effects.truncated
                })
        {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=query_boundary cancelled={} truncated={} provider={} semantic={} effect_coverage={}",
                    file!(),
                    line!(),
                    execution.is_cancelled(),
                    execution.is_truncated(),
                    state.access_failure.is_some(),
                    semantic_work.budget_exhausted,
                    state
                        .call_cache
                        .effects
                        .read(&memo_attribution(state.analyzer), |effects| effects
                            .truncated)
                )
            });
            state.mark_execution_dependent();
        }
        let owner = workspace
            .map(|workspace| workspace.retention_budget().clone())
            .or_else(|| {
                analyzer
                    .owned_lookup_memo()
                    .map(|registry| registry.owner().clone())
            });
        // Plan execution is finished, and its reuse verdict is recorded above.
        // Release query-local binding handles before rendering so request
        // pressure can evict their optional shared call-target entries. Other
        // live holders keep their charges until they are dropped.
        state.call_cache.bindings = CaptureScopedMemo::new(CallBindingCache::default());
        finalizer.finish(
            ExecutedQueryRows {
                state,
                execution,
                diagnostics,
                semantic_work,
                configured_cap,
                owner,
                gap_site_contributions,
            },
            QueryFinalizationContext {
                analyzer,
                query,
                limits,
                cancellation,
                capture_profile,
                request_started,
                read_scope,
                preflight_reuse: preflight_files.reuse(),
                access_failure_out,
                row_keys_out,
                native_rows_out,
            },
        )
    };
    render()
}

/// The executed native rows, consumed by exactly one semantic or presentation
/// finalizer while the query's source and model-publication scopes remain live.
struct ExecutedQueryRows<'a> {
    state: Box<QueryExecutionState<'a>>,
    execution: PlanExecution,
    diagnostics: Vec<CodeQueryDiagnostic>,
    semantic_work: CodeQuerySemanticWork,
    configured_cap: bool,
    owner: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
    gap_site_contributions: Option<GapSiteContributions>,
}

struct QueryFinalizationContext<'a, 'source> {
    analyzer: &'a dyn IAnalyzer,
    query: &'a CodeQuery,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&'a CancellationToken>,
    capture_profile: bool,
    request_started: Option<Instant>,
    read_scope: &'a AnalyzerQueryScope<'source>,
    preflight_reuse: ReuseVerdict,
    access_failure_out: Option<&'a mut Option<String>>,
    row_keys_out: Option<&'a mut Vec<UnitRowKey>>,
    native_rows_out: Option<&'a mut PlanExecution>,
}

trait QueryRowsFinalizer {
    type Output;

    // Flattened seed-union units carry admitted scan charges between leaves.
    fn seed_scan_ledger(&self) -> Option<&SeedScanLedger> {
        None
    }

    fn capture_gap_contributions(&self) -> bool {
        false
    }

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output;
    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output;
}

// #14068: keep large unexecuted result temporaries out of the executor's
// frame while the plan and its nested semantic operations use the stack.
fn finish_unexecuted_query<F: QueryRowsFinalizer>(
    finalizer: F,
    result: CodeQueryResult,
    query: &CodeQuery,
    scope: &CodeQueryExecutionScope<'_>,
) -> F::Output {
    // A requested traversal that never started cannot certify an empty frontier.
    // Preserve typed absence for consumers that did not request it.
    let result = unexecuted_depth_result(result, query, scope);
    finalizer.unexecuted(detailed_result_without_evidence(
        result,
        CodeQueryExecutionBudget::default(),
    ))
}

#[derive(Clone, Copy)]
struct PresentQueryRows;

impl QueryRowsFinalizer for PresentQueryRows {
    type Output = DetailedCodeQueryResult;

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output {
        detailed
    }

    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output {
        present_query_rows(rows, context)
    }
}

#[derive(Clone, Copy)]
struct ProjectSelectorRows;

impl QueryRowsFinalizer for ProjectSelectorRows {
    type Output = SelectorUnitExecution;

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output {
        let DetailedQueryResult {
            result,
            gap_receipt,
            gap_sites,
            terminal_event_certificate,
            dispatch_event_certificate,
            work,
            budgeted_work,
            candidate_site_set,
            evidence,
            profile,
            semantic_receipt,
            depth_answers,
            reuse,
            output_admission,
        } = detailed;
        assert!(result.results.is_empty(), "an unexecuted query has no rows");
        let result = QueryResult {
            results: Vec::new(),
            truncated: result.truncated,
            depth_bound_status: result.depth_bound_status,
            session_subset: result.session_subset,
            diagnostics: result.diagnostics,
        };
        selector_execution(
            DetailedSelectorResult {
                result,
                gap_receipt,
                gap_sites,
                terminal_event_certificate,
                dispatch_event_certificate,
                work,
                budgeted_work,
                candidate_site_set,
                evidence,
                profile,
                semantic_receipt,
                depth_answers,
                reuse,
                output_admission,
            },
            Vec::new(),
        )
    }

    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output {
        project_selector_rows(rows, context, CodeQueryResultDetail::Full, None)
    }
}

/// Generic query units preserve requested output metadata for every row family.
/// Policy selectors retain complete semantic projections independently.
struct ProjectQueryUnitRows<'a> {
    seed_scan_ledger: Option<&'a mut SeedScanLedger>,
    gap_contributions: Option<&'a mut GapSiteContributions>,
}

impl QueryRowsFinalizer for ProjectQueryUnitRows<'_> {
    type Output = SelectorUnitExecution;

    fn seed_scan_ledger(&self) -> Option<&SeedScanLedger> {
        self.seed_scan_ledger.as_deref()
    }

    fn capture_gap_contributions(&self) -> bool {
        self.gap_contributions.is_some()
    }

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output {
        if let Some(contributions) = self.gap_contributions {
            contributions
                .direct
                .merge(without_qualifying_gap_sites(detailed.gap_sites.clone()));
        }
        ProjectSelectorRows.unexecuted(detailed)
    }

    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output {
        let mut rows = rows;
        if let Some(contributions) = self.gap_contributions
            && let Some(mut leaf) = rows.gap_site_contributions.take()
        {
            leaf.direct = without_qualifying_gap_sites(leaf.direct);
            for sample in leaf.seeds.values_mut() {
                if sample.group_observations(&CodeQueryDiagnosticCode::QualifyingTypeUnresolved) > 0
                {
                    *sample = Arc::new(without_qualifying_gap_sites((**sample).clone()));
                }
            }
            contributions.merge(leaf);
        }
        let detail = context.query.result_detail;
        project_selector_rows(rows, context, detail, self.seed_scan_ledger)
    }
}

struct ProjectUnitOnlyRows;

impl QueryRowsFinalizer for ProjectUnitOnlyRows {
    type Output = UnitExecutionResult;

    fn unexecuted(self, detailed: DetailedCodeQueryResult) -> Self::Output {
        let DetailedQueryResult {
            result,
            work,
            budgeted_work,
            depth_answers,
            reuse,
            ..
        } = detailed;
        assert!(result.results.is_empty(), "an unexecuted query has no rows");
        UnitExecutionResult {
            except_left_complete_empty: None,
            rows: Vec::new(),
            work,
            budgeted_work,
            gap_receipt: GapCapture::current(
                &result.completion(),
                result.truncated,
                result.diagnostics.semantic(),
            ),
            gap_sites: GapCapture::current_gap_sites(),
            completion: result.completion(),
            depth_bound_status: result.depth_bound_status,
            depth_answers,
            diagnostics: result.diagnostics.semantic().to_vec(),
            truncated: result.truncated,
            reuse,
            memory_reservation: None,
        }
        .checked_gap_receipt()
    }

    fn finish(
        self,
        rows: ExecutedQueryRows<'_>,
        context: QueryFinalizationContext<'_, '_>,
    ) -> Self::Output {
        project_unit_only_rows(rows, context)
    }
}

fn selector_execution(
    detailed: DetailedSelectorResult,
    rows: Vec<UnitRow>,
) -> SelectorUnitExecution {
    let unit = UnitExecutionResult {
        except_left_complete_empty: None,
        rows,
        work: detailed.work,
        budgeted_work: detailed.budgeted_work.clone(),
        gap_receipt: detailed.gap_receipt.clone(),
        gap_sites: without_qualifying_gap_sites(detailed.gap_sites.clone()),
        completion: detailed.result.completion(),
        depth_bound_status: detailed.result.depth_bound_status,
        depth_answers: detailed.depth_answers.clone(),
        diagnostics: detailed.result.diagnostics.semantic().to_vec(),
        truncated: detailed.result.truncated,
        reuse: detailed.reuse,
        memory_reservation: None,
    }
    .checked_gap_receipt();
    SelectorUnitExecution { unit, detailed }
}

struct SelectedRowProduct {
    item: SelectorResultItem,
    unit: UnitRow,
}

fn project_unit_only_rows(
    rows: ExecutedQueryRows<'_>,
    mut context: QueryFinalizationContext<'_, '_>,
) -> UnitExecutionResult {
    let analyzer = context.analyzer;
    let limits = context.limits;
    let cancellation = context.cancellation;
    let detail = CodeQueryResultDetail::Full;
    let ExecutedQueryRows {
        mut state,
        mut execution,
        mut diagnostics,
        semantic_work,
        configured_cap,
        owner,
        gap_site_contributions: _,
    } = rows;
    let query = context.query;
    let capture_profile = context.capture_profile;
    let native_rows_out = context.native_rows_out.take();
    let scope = state.scope.clone();
    let execution_work_profile =
        capture_profile.then(|| execution_work_snapshot(state.budget, semantic_work));
    let rendering_started = capture_profile.then(Instant::now);
    let mut cancelled = execution.is_cancelled();
    let mut truncated = execution.is_truncated();
    let mut rendering_truncated = false;
    if let Some(native_rows) = native_rows_out
        && !native_rows.clone_rows(
            &execution.rows,
            &state.memory_budget,
            &mut state.seed_cache,
            &mut diagnostics,
            "reachability_operand",
        )
    {
        execution.truncate_rows(native_rows.rows.len());
        truncated = true;
        state.mark_execution_dependent();
    }
    if !scope.branch_path().is_empty() {
        let branch_path = scope.branch_path();
        for diagnostic in &mut diagnostics {
            diagnostic.branch.splice(0..0, branch_path.iter().copied());
        }
        if let Err(exceeded) = execution.prefix_trace_branches(branch_path, &mut state.seed_cache) {
            truncated = true;
            state.mark_execution_dependent();
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "set_branch_provenance");
        }
    } else if query.seed().is_some() && query.plan.steps.is_empty() {
        for row in &mut execution.rows {
            row.traces.clear();
            row.provenance_truncated = false;
        }
    }
    let observation_interrupted =
        !observe_native_primary_candidates(analyzer, &scope, &execution.rows, cancellation);
    if scope.branch_path().is_empty()
        && let Some(seed) = query.seed()
    {
        let plan = QueryPlan::for_query(seed);
        if should_report_broad_query(&plan, seed, &state.budget, truncated) {
            push_broad_query_diagnostic(&mut diagnostics, &state.budget);
        }
    }
    let mut render_cache = PipelineRenderCache {
        procedure_owner_work: ProcedureOwnerWork::new(
            state.budget.provenance_steps,
            limits.max_pipeline_rows,
            cancellation.cloned(),
        ),
        ..PipelineRenderCache::default()
    };
    if observation_interrupted || cancellation.is_some_and(CancellationToken::is_cancelled) {
        cancelled = true;
        push_cancelled_diagnostic(&mut diagnostics);
    }
    let mut prepared_sites = match scalar_projection::prepare_unit_sites(
        &execution.rows,
        &mut state,
        limits,
        &mut diagnostics,
    ) {
        Ok(sites) => sites,
        Err(scalar_projection::SiteReadError::Cancelled) => {
            cancelled = true;
            truncated = true;
            push_cancelled_diagnostic(&mut diagnostics);
            execution.rows.clear();
            None
        }
        Err(scalar_projection::SiteReadError::Halted) => {
            truncated = true;
            rendering_truncated = true;
            // dual-write: state
            state.mark_execution_dependent();
            execution.rows.clear();
            None
        }
        Err(scalar_projection::SiteReadError::Memory(exceeded)) => {
            truncated = true;
            rendering_truncated = true;
            let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
            state.reuse.join_in(refusal);
            analyzer.join_reuse_verdict(refusal);
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_site_projection");
            execution.rows.clear();
            None
        }
    };
    let mut output_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut execution_reservation = execution.reservation;
    let mut unit_rows = Vec::new();
    let mut complete_endpoints = Vec::new();
    let mut observe_noop = |_: &ProjectFile, _: &str| {};
    for (result_index, row) in execution.rows.into_iter().enumerate() {
        if observation_interrupted || cancellation.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            truncated = true;
            push_cancelled_diagnostic(&mut diagnostics);
            break;
        }
        if retain_budgeted_pipeline_sources(
            analyzer,
            &row,
            &mut render_cache,
            &mut state.budget,
            limits,
            &mut diagnostics,
            &mut observe_noop,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        if retain_procedure_owner_facts(
            analyzer,
            &row,
            &mut render_cache,
            &mut state.receiver_facts,
            &mut state.budget,
            limits,
            cancellation,
            &mut diagnostics,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        render_cache.seal_source_loads();
        let terminal_source_file = terminal_source_file(&row.value);
        let retained_source =
            terminal_source_file.and_then(|file| render_cache.source_snapshot(analyzer, file));
        let binding_range = pipeline_export_binding_range(analyzer, &row.value, &render_cache);
        let mut row_evidence = detailed_evidence_for_pipeline_value(
            result_index,
            &row.value,
            retained_source,
            binding_range,
        );
        if matches!(
            row_evidence.selected_pattern_source,
            SelectedPatternSourceEvidence::Conflict
        ) {
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "rust",
                brokk_bifrost_core::bounded_prose!(
                    "selected source-entry proofs conflict for {} at {:?}",
                    rel_path_string(&row_evidence.file),
                    row_evidence.byte_span
                ),
                Vec::new(),
            ));
        }
        row_evidence.call_path_evidence = row.call_path_evidence.clone();
        row_evidence.provenance = detailed_provenance_for_row(analyzer, &row, &mut render_cache);
        let provenance = row
            .traces
            .iter()
            .map(|trace| render_provenance(analyzer, trace, detail, &mut render_cache))
            .collect::<Vec<_>>();
        let (site_value, site_bytes) = prepared_sites
            .as_mut()
            .map_or((None, 0), |sites| sites.take(result_index));
        let alias_bytes = match reserve_site_alias_copies(
            &row,
            site_value.as_ref(),
            limits.max_rendered_output_bytes,
            &mut state.seed_cache,
            &mut output_reservation,
            &mut state.reuse,
            analyzer,
        ) {
            Ok(bytes) => bytes,
            Err(exceeded) => {
                execution_reservation.release_all();
                truncated = true;
                rendering_truncated = true;
                push_memory_budget_diagnostic(&mut diagnostics, exceeded, "result_rendering");
                // dual-write: state
                state.mark_execution_dependent();
                break;
            }
        };
        let (item, live) = scalar_projection::project_selector_row(
            analyzer,
            &row,
            detail,
            &mut render_cache,
            &CodeQueryCompletion::Complete,
            provenance,
            site_value,
        );
        let unit = UnitRow {
            item,
            evidence: UnitRowEvidence::project(&row_evidence),
            key: unit_row_key(&row.value.key()),
        };
        drop(row_evidence);
        let row_tracked_bytes = row.tracked_bytes;
        drop(row);
        execution_reservation.release(row_tracked_bytes);
        let out_bytes = rendered_row_bytes(
            limits.max_rendered_output_bytes,
            &unit,
            memory_accounting::unit_row_bytes(&unit),
        );
        if let Err(exceeded) = reserve_unit_output_with_site(
            limits.max_rendered_output_bytes,
            &mut state.seed_cache,
            &mut output_reservation,
            out_bytes.saturating_sub(alias_bytes),
            site_bytes,
            &mut prepared_sites,
            &mut state.reuse,
            analyzer,
        ) {
            output_reservation.release(alias_bytes);
            execution_reservation.release_all();
            truncated = true;
            rendering_truncated = true;
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "result_rendering");
            state.mark_execution_dependent();
            break;
        }
        if matches!(live.value, SelectorResultValue::FlowEndpoint { ref value }
            if value.status == CodeQueryFlowStatus::Complete)
        {
            complete_endpoints.push((unit_rows.len(), live.row_projection));
        }
        unit_rows.push(unit);
    }
    drop(prepared_sites);
    execution_reservation.release_all();
    let mut seed_cache = std::mem::take(&mut state.seed_cache);
    let memory_peak = state.memory_peak.clone();
    let prepared = PreparedQueryRows {
        state,
        diagnostics,
        gap_receipt: execution.gap_receipt,
        native: Vec::new(),
        evidence: Vec::new(),
        execution_reservation: MemoryReservation::empty(),
        evidence_reservation: MemoryReservation::empty(),
        render_cache,
        _owner: owner,
        configured_cap,
        cancelled,
        truncated,
        rendering_truncated,
        execution_work_profile,
        rendering_started,
    };
    let mut detailed =
        finalize_consumed_rows_inner(prepared, context, unit_rows, Vec::new(), false);
    if let Some((status, reason)) = results::flow_completion_cap(&detailed.result.completion()) {
        for (index, projection) in complete_endpoints {
            if index >= detailed.result.results.len() {
                break;
            }
            let unit = &mut detailed.result.results[index];
            let before = rendered_row_bytes(
                limits.max_rendered_output_bytes,
                unit,
                memory_accounting::unit_row_bytes(unit),
            );
            unit.item
                .cap_complete_flow_endpoint(&projection, status, reason);
            let extra = rendered_row_bytes(
                limits.max_rendered_output_bytes,
                unit,
                memory_accounting::unit_row_bytes(unit),
            )
            .saturating_sub(before);
            if let Err(exceeded) = reserve_finalized_output_bytes(
                limits.max_rendered_output_bytes,
                &mut seed_cache,
                &mut output_reservation,
                extra,
                Some(&mut detailed.gap_receipt),
                &mut detailed.reuse,
                analyzer,
            ) {
                let discarded = before
                    + detailed.result.results[index + 1..]
                        .iter()
                        .map(|unit| {
                            rendered_row_bytes(
                                limits.max_rendered_output_bytes,
                                unit,
                                memory_accounting::unit_row_bytes(unit),
                            )
                        })
                        .sum::<usize>();
                detailed.result.results.truncate(index);
                output_reservation.release(discarded);
                detailed.result.truncated = true;
                detailed.terminal_event_certificate = None;
                detailed.dispatch_event_certificate = None;
                detailed.gap_receipt =
                    GapReceipt::Gap(brokk_bifrost_rql_api::GapAttribution::Unknown);
                push_memory_budget_diagnostic(
                    detailed.result.diagnostics.semantic_mut(),
                    exceeded,
                    "result_rendering",
                );
                let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
                detailed.reuse.join_in(refusal);
                analyzer.join_reuse_verdict(refusal);
                break;
            }
        }
    }
    let completion = detailed.result.completion();
    if detailed.result.results.is_empty() {
        output_reservation.release_all();
    }
    if detailed.gap_receipt.affected_branch_owners().is_some() {
        GapCapture::transfer_identical_body_reservation(&mut output_reservation);
    }
    if memory_peak.replay_unproven() {
        let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused);
        detailed.reuse.join_in(refusal);
        analyzer.refuse_read_reuse();
        analyzer.join_reuse_verdict(refusal);
    }
    detailed.budgeted_work.peak_tracked_bytes = memory_peak.additional_bytes();
    UnitExecutionResult {
        except_left_complete_empty: None,
        rows: detailed.result.results,
        work: detailed.work,
        budgeted_work: detailed.budgeted_work,
        gap_receipt: detailed.gap_receipt,
        gap_sites: without_qualifying_gap_sites(detailed.gap_sites),
        completion,
        depth_bound_status: detailed.result.depth_bound_status,
        depth_answers: detailed.depth_answers,
        diagnostics: detailed.result.diagnostics.semantic().to_vec(),
        truncated: detailed.result.truncated,
        reuse: detailed.reuse,
        memory_reservation: Some(Arc::new(output_reservation)),
    }
    .checked_gap_receipt()
}

/// The selector and unit projections consume semantic facts, never wire sites.
fn project_selector_rows(
    rows: ExecutedQueryRows<'_>,
    mut context: QueryFinalizationContext<'_, '_>,
    detail: CodeQueryResultDetail,
    seed_scan_ledger: Option<&mut SeedScanLedger>,
) -> SelectorUnitExecution {
    let analyzer = context.analyzer;
    let limits = context.limits;
    let cancellation = context.cancellation;
    let ExecutedQueryRows {
        mut state,
        mut execution,
        mut diagnostics,
        semantic_work,
        configured_cap,
        owner,
        gap_site_contributions: _,
    } = rows;
    let query = context.query;
    let capture_profile = context.capture_profile;
    let native_rows_out = context.native_rows_out.take();
    let scope = state.scope.clone();
    let execution_work_profile =
        capture_profile.then(|| execution_work_snapshot(state.budget, semantic_work));
    let rendering_started = capture_profile.then(Instant::now);
    let mut cancelled = execution.is_cancelled();
    let mut truncated = execution.is_truncated();
    let mut rendering_truncated = false;
    if let Some(native_rows) = native_rows_out
        && !native_rows.clone_rows(
            &execution.rows,
            &state.memory_budget,
            &mut state.seed_cache,
            &mut diagnostics,
            "reachability_operand",
        )
    {
        execution.truncate_rows(native_rows.rows.len());
        truncated = true;
        state.mark_execution_dependent();
    }
    if !scope.branch_path().is_empty() {
        let branch_path = scope.branch_path();
        for diagnostic in &mut diagnostics {
            diagnostic.branch.splice(0..0, branch_path.iter().copied());
        }
        if let Err(exceeded) = execution.prefix_trace_branches(branch_path, &mut state.seed_cache) {
            truncated = true;
            state.mark_execution_dependent();
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "set_branch_provenance");
        }
    } else if query.seed().is_some() && query.plan.steps.is_empty() {
        for row in &mut execution.rows {
            row.traces.clear();
            row.provenance_truncated = false;
        }
    }
    let observation_interrupted =
        !observe_native_primary_candidates(analyzer, &scope, &execution.rows, cancellation);
    if scope.branch_path().is_empty()
        && let Some(seed) = query.seed()
    {
        let plan = QueryPlan::for_query(seed);
        if should_report_broad_query(&plan, seed, &state.budget, truncated) {
            push_broad_query_diagnostic(&mut diagnostics, &state.budget);
        }
    }
    let mut render_cache = PipelineRenderCache {
        procedure_owner_work: ProcedureOwnerWork::new(
            state.budget.provenance_steps,
            limits.max_pipeline_rows,
            cancellation.cloned(),
        ),
        ..PipelineRenderCache::default()
    };
    if observation_interrupted || cancellation.is_some_and(CancellationToken::is_cancelled) {
        cancelled = true;
        push_cancelled_diagnostic(&mut diagnostics);
    }
    let mut prepared_sites = match scalar_projection::prepare_unit_sites(
        &execution.rows,
        &mut state,
        limits,
        &mut diagnostics,
    ) {
        Ok(sites) => sites,
        Err(scalar_projection::SiteReadError::Cancelled) => {
            cancelled = true;
            truncated = true;
            push_cancelled_diagnostic(&mut diagnostics);
            execution.rows.clear();
            None
        }
        Err(scalar_projection::SiteReadError::Halted) => {
            truncated = true;
            rendering_truncated = true;
            // dual-write: state
            state.mark_execution_dependent();
            execution.rows.clear();
            None
        }
        Err(scalar_projection::SiteReadError::Memory(exceeded)) => {
            truncated = true;
            rendering_truncated = true;
            let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
            state.reuse.join_in(refusal);
            analyzer.join_reuse_verdict(refusal);
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "unit_site_projection");
            execution.rows.clear();
            None
        }
    };
    let mut output_reservation = MemoryReservation::new(state.memory_budget.clone());
    let mut execution_reservation = execution.reservation;
    let mut selected = Vec::new();
    let mut evidence = Vec::new();
    let mut observe_noop = |_: &ProjectFile, _: &str| {};
    for (result_index, row) in execution.rows.into_iter().enumerate() {
        if observation_interrupted || cancellation.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            truncated = true;
            push_cancelled_diagnostic(&mut diagnostics);
            break;
        }
        if retain_budgeted_pipeline_sources(
            analyzer,
            &row,
            &mut render_cache,
            &mut state.budget,
            limits,
            &mut diagnostics,
            &mut observe_noop,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        if retain_procedure_owner_facts(
            analyzer,
            &row,
            &mut render_cache,
            &mut state.receiver_facts,
            &mut state.budget,
            limits,
            cancellation,
            &mut diagnostics,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        render_cache.seal_source_loads();
        let terminal_source_file = terminal_source_file(&row.value);
        let retained_source =
            terminal_source_file.and_then(|file| render_cache.source_snapshot(analyzer, file));
        let binding_range = pipeline_export_binding_range(analyzer, &row.value, &render_cache);
        let mut row_evidence = detailed_evidence_for_pipeline_value(
            result_index,
            &row.value,
            retained_source,
            binding_range,
        );
        if matches!(
            row_evidence.selected_pattern_source,
            SelectedPatternSourceEvidence::Conflict
        ) {
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "rust",
                brokk_bifrost_core::bounded_prose!(
                    "selected source-entry proofs conflict for {} at {:?}",
                    rel_path_string(&row_evidence.file),
                    row_evidence.byte_span
                ),
                Vec::new(),
            ));
        }
        row_evidence.call_path_evidence = row.call_path_evidence.clone();
        row_evidence.provenance = detailed_provenance_for_row(analyzer, &row, &mut render_cache);
        let provenance = row
            .traces
            .iter()
            .map(|trace| render_provenance(analyzer, trace, detail, &mut render_cache))
            .collect::<Vec<_>>();
        let (site_value, site_bytes) = prepared_sites
            .as_mut()
            .map_or((None, 0), |sites| sites.take(result_index));
        let alias_bytes = match reserve_site_alias_copies(
            &row,
            site_value.as_ref(),
            limits.max_rendered_output_bytes,
            &mut state.seed_cache,
            &mut output_reservation,
            &mut state.reuse,
            analyzer,
        ) {
            Ok(bytes) => bytes,
            Err(exceeded) => {
                execution_reservation.release_all();
                truncated = true;
                rendering_truncated = true;
                push_memory_budget_diagnostic(&mut diagnostics, exceeded, "result_rendering");
                // dual-write: state
                state.mark_execution_dependent();
                break;
            }
        };
        let (item, live) = scalar_projection::project_selector_row(
            analyzer,
            &row,
            detail,
            &mut render_cache,
            &CodeQueryCompletion::Complete,
            provenance,
            site_value,
        );
        let product = SelectedRowProduct {
            item: live,
            unit: UnitRow {
                item,
                evidence: UnitRowEvidence::project(&row_evidence),
                key: unit_row_key(&row.value.key()),
            },
        };
        let row_tracked_bytes = row.tracked_bytes;
        drop(row);
        execution_reservation.release(row_tracked_bytes);
        let out_bytes = rendered_row_bytes(
            limits.max_rendered_output_bytes,
            &product.item,
            memory_accounting::selector_item_bytes(&product.item),
        )
        .saturating_add(rendered_row_bytes(
            limits.max_rendered_output_bytes,
            &product.unit,
            memory_accounting::unit_row_bytes(&product.unit),
        ))
        .saturating_add(memory_accounting::detailed_evidence_bytes(&row_evidence));
        if let Err(exceeded) = reserve_unit_output_with_site(
            limits.max_rendered_output_bytes,
            &mut state.seed_cache,
            &mut output_reservation,
            out_bytes.saturating_sub(alias_bytes),
            site_bytes,
            &mut prepared_sites,
            &mut state.reuse,
            analyzer,
        ) {
            output_reservation.release(alias_bytes);
            execution_reservation.release_all();
            truncated = true;
            rendering_truncated = true;
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "result_rendering");
            state.mark_execution_dependent();
            break;
        }
        selected.push(product);
        evidence.push(row_evidence);
    }
    drop(prepared_sites);
    execution_reservation.release_all();
    // Site projection may consult and extend the leaf's admissions; return
    // that same ledger to the next narrowed union leaf after projection.
    if let Some(ledger) = seed_scan_ledger {
        *ledger = std::mem::take(&mut state.seed_scan_ledger);
    }
    let prepared = PreparedQueryRows {
        state,
        diagnostics,
        gap_receipt: execution.gap_receipt,
        native: Vec::new(),
        evidence: Vec::new(),
        execution_reservation: MemoryReservation::empty(),
        evidence_reservation: MemoryReservation::empty(),
        render_cache,
        _owner: owner,
        configured_cap,
        cancelled,
        truncated,
        rendering_truncated,
        execution_work_profile,
        rendering_started,
    };
    let mut detailed = finalize_consumed_rows(prepared, context, selected, evidence);
    if detailed.gap_receipt.affected_branch_owners().is_some() {
        // selector_execution clones the receipt into its unit. Both retained
        // products must own their own charge.
        let bytes = detailed.gap_receipt.estimated_branch_owner_bytes();
        #[cfg(test)]
        let _pressure = owner_proof_pressure(OwnerProofPressureSite::SelectorCopy);
        if output_reservation.reserve(bytes).is_err() {
            let refusal = brokk_bifrost_core::analyzer::carried_context::record_budget_refusal();
            detailed.reuse.join_in(refusal);
            analyzer.join_reuse_verdict(refusal);
            detailed.gap_receipt.discard_branch_owners();
        } else {
            let mut owner_reservation = MemoryReservation::empty();
            GapCapture::transfer_identical_body_reservation(&mut owner_reservation);
            detailed.output_admission = Some(BackendBox::new(OutputAdmission {
                reservation: owner_reservation,
                rendering_truncated: false,
            }));
        }
    }
    let completion = detailed.result.completion();
    let DetailedQueryResult {
        result,
        gap_receipt,
        gap_sites,
        terminal_event_certificate,
        dispatch_event_certificate,
        work,
        budgeted_work,
        candidate_site_set,
        evidence,
        profile,
        semantic_receipt,
        depth_answers,
        reuse,
        output_admission,
    } = detailed;
    let QueryResult {
        results: selected,
        truncated,
        depth_bound_status,
        session_subset,
        diagnostics,
    } = result;
    let mut results = Vec::with_capacity(selected.len());
    let mut unit_rows = Vec::with_capacity(selected.len());
    for SelectedRowProduct { item, mut unit } in selected {
        let QueryResultItem {
            value,
            provenance,
            provenance_truncated,
            row_projection,
        } = item;
        let item = match value {
            SelectorResultValue::FlowEndpoint { mut value } => {
                let before = value.status;
                results::cap_flow_status_for_completion(&mut value, &completion);
                let wire = CodeQueryResultItem {
                    value: CodeQueryResultValue::FlowEndpoint { value },
                    provenance,
                    provenance_truncated,
                    row_projection,
                };
                if let CodeQueryResultValue::FlowEndpoint { value } = &wire.value
                    && value.status != before
                {
                    // Pure projection of an already owned endpoint; no provider read.
                    unit.item = UnitRowItem::project(&wire);
                }
                SelectorResultItem {
                    value: wire
                        .value
                        .try_into_selector_value()
                        .expect("site rows project directly from native facts"),
                    provenance: wire.provenance,
                    provenance_truncated: wire.provenance_truncated,
                    row_projection: wire.row_projection,
                }
            }
            value => SelectorResultItem {
                value,
                provenance,
                provenance_truncated,
                row_projection,
            },
        };
        results.push(item);
        unit_rows.push(unit);
    }
    let mut executed = selector_execution(
        DetailedSelectorResult {
            result: SelectorQueryResult {
                results,
                truncated,
                depth_bound_status,
                session_subset,
                diagnostics,
            },
            gap_receipt,
            gap_sites,
            terminal_event_certificate,
            dispatch_event_certificate,
            work,
            budgeted_work,
            candidate_site_set,
            evidence,
            profile,
            semantic_receipt,
            depth_answers,
            reuse,
            output_admission,
        },
        unit_rows,
    );
    executed.unit.memory_reservation = Some(Arc::new(output_reservation));
    executed
}

#[derive(Debug)]
struct OutputAdmission {
    reservation: MemoryReservation,
    rendering_truncated: bool,
}

fn output_admission_mut(admission: &mut Option<BackendBox>) -> Option<&mut OutputAdmission> {
    admission.as_mut().map(|handle| {
        handle
            .downcast_mut::<OutputAdmission>()
            .expect("the executor stores only OutputAdmission in a detailed result")
    })
}

struct PreparedQueryRows<'a> {
    state: Box<QueryExecutionState<'a>>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    gap_receipt: GapReceipt,
    native: Vec<PipelineRow>,
    evidence: Vec<DetailedCodeQueryEvidence>,
    execution_reservation: MemoryReservation,
    evidence_reservation: MemoryReservation,
    render_cache: PipelineRenderCache,
    // Keep the existing analyzer owner alive through consumed finalization.
    _owner: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
    configured_cap: bool,
    cancelled: bool,
    truncated: bool,
    rendering_truncated: bool,
    execution_work_profile: Option<QueryOperatorWorkProfile>,
    rendering_started: Option<Instant>,
}

/// Presentation owns only output admission. The closed refusal flag is attached
/// after semantic finalization; it cannot enter execution or its receipt.
fn present_query_rows(
    mut rows: ExecutedQueryRows<'_>,
    mut context: QueryFinalizationContext<'_, '_>,
) -> DetailedCodeQueryResult {
    let analyzer = context.analyzer;
    let query = context.query;
    let cancellation = context.cancellation;
    // Presentation consumes `context`; keep the execution frame the
    // advisories must judge.
    let limits = context.limits;
    let scope = rows.state.scope.clone();
    if rows.execution.rows.len() > context.query.limit {
        let dropped_bytes = rows.execution.rows[context.query.limit..]
            .iter()
            .fold(0_usize, |acc, r| acc.saturating_add(r.tracked_bytes));
        rows.execution.rows.truncate(context.query.limit);
        rows.execution.reservation.release(dropped_bytes);
        rows.execution.mark_configured_cap();
        rows.configured_cap = true;
    }
    let (mut prepared, presentation) =
        prepare_native_rows_with(rows, &mut context, presentation::PreparePresentationSources);
    let mut results = Vec::new();
    let mut evidence = Vec::new();
    let mut refusal = None;
    let mut output_reservation = MemoryReservation::new(prepared.state.memory_budget.clone());
    match presentation {
        Ok(window) => {
            prepared.render_cache.presentation = Some(window);
            for (row, mut row_evidence) in std::mem::take(&mut prepared.native)
                .into_iter()
                .zip(std::mem::take(&mut prepared.evidence))
            {
                if context
                    .cancellation
                    .is_some_and(CancellationToken::is_cancelled)
                {
                    break;
                }
                let row_tracked_bytes = row.tracked_bytes;
                let key = unit_row_key(&row.value.key());
                match render_pipeline_item(
                    analyzer,
                    row,
                    context.query.result_detail,
                    &mut prepared.render_cache,
                ) {
                    Ok(item) => {
                        prepared.execution_reservation.release(row_tracked_bytes);
                        let evidence_bytes =
                            memory_accounting::detailed_evidence_bytes(&row_evidence);
                        prepared.evidence_reservation.release(evidence_bytes);
                        let out_bytes = rendered_row_bytes(
                            context.limits.max_rendered_output_bytes,
                            &item,
                            memory_accounting::result_item_bytes(&item),
                        )
                        .saturating_add(evidence_bytes);
                        if let Err(exceeded) = reserve_finalized_output_bytes(
                            context.limits.max_rendered_output_bytes,
                            &mut prepared.state.seed_cache,
                            &mut output_reservation,
                            out_bytes,
                            None,
                            &mut prepared.state.reuse,
                            analyzer,
                        ) {
                            prepared.execution_reservation.release_all();
                            prepared.evidence_reservation.release_all();
                            prepared.truncated = true;
                            prepared.rendering_truncated = true;
                            push_memory_budget_diagnostic(
                                &mut prepared.diagnostics,
                                exceeded,
                                "result_rendering",
                            );
                            prepared.state.mark_execution_dependent();
                            break;
                        }
                        row_evidence.result_index = results.len();
                        results.push(item);
                        evidence.push(row_evidence);
                        if let Some(keys) = context.row_keys_out.as_deref_mut() {
                            keys.push(key);
                        }
                    }
                    Err(reason) => {
                        prepared.execution_reservation.release(row_tracked_bytes);
                        refusal = Some(presentation::presentation_diagnostic(reason));
                        break;
                    }
                }
            }
            prepared.execution_reservation.release_all();
            if refusal.is_none()
                && prepared
                    .render_cache
                    .presentation
                    .as_ref()
                    .is_some_and(|window| window.source_refused)
            {
                refusal = Some(PresentationDiagnostic::SourceTextRefused);
            }
        }
        Err(presentation::PreparationError::Admission(reason)) => {
            refusal = Some(presentation::presentation_diagnostic(reason))
        }
        Err(presentation::PreparationError::Snapshot(file)) => {
            refuse_prepared_source(
                &mut prepared,
                analyzer,
                &file,
                DerivationExecutionCause::Snapshot,
                brokk_bifrost_core::bounded_prose!(
                    "selected site facts for {} differ from the pinned source snapshot; retry the query",
                    rel_path_string(&file)
                ),
            );
            if let Some(keys) = context.row_keys_out.as_deref_mut() {
                keys.clear();
            }
        }
        Err(presentation::PreparationError::SourceBudget(file)) => {
            assert!(
                prepared.diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                        && diagnostic.exhausted_roots.iter().any(|root| {
                            root.stage.as_deref() == Some("source_hydration")
                                && matches!(
                                    root.lane.as_str(),
                                    "query/scanned_files" | "query/scanned_source_bytes"
                                )
                        })
                }),
                "unavailable site facts for {file} require the actual source-hydration budget diagnostic: {:?}",
                prepared.diagnostics,
            );
            assert!(prepared.truncated && prepared.rendering_truncated);
            // No source was admitted and no facts were held. Withhold this
            // unpublished batch, keeping the original budget witness/cause.
            if let Some(keys) = context.row_keys_out.as_deref_mut() {
                keys.clear();
            }
        }
        Err(presentation::PreparationError::Cancelled) => {
            prepared.cancelled = true;
            push_cancelled_diagnostic(&mut prepared.diagnostics);
        }
        Err(presentation::PreparationError::ProviderBudget {
            file,
            minimum_fact_nodes,
        }) => {
            refuse_prepared_source(
                &mut prepared,
                analyzer,
                &file,
                DerivationExecutionCause::Budget,
                brokk_bifrost_core::bounded_prose!(
                    "selected site facts provider refused at least {minimum_fact_nodes} fact nodes for {}",
                    rel_path_string(&file)
                ),
            );
        }
    }
    let rendering_truncated = prepared.rendering_truncated
        || prepared.cancelled
        || refusal.is_some()
        || context
            .cancellation
            .is_some_and(CancellationToken::is_cancelled);
    let output_capped = context.limits.max_rendered_output_bytes.is_some();
    let mut detailed = finalize_consumed_rows(prepared, context, results, evidence);
    let mut output_reservation = if output_capped {
        output_reservation
    } else {
        drop(output_reservation);
        MemoryReservation::empty()
    };
    if let Some(refusal) = refusal {
        detailed.result.diagnostics.set_presentation(refusal);
        detailed.terminal_event_certificate = None;
        detailed.dispatch_event_certificate = None;
        detailed.result.truncated = true;
        detailed.gap_receipt = GapReceipt::Gap(brokk_bifrost_rql_api::GapAttribution::Unknown);
        detailed
            .reuse
            .join_in(DiagnosticRef::Presentation(refusal).reuse_verdict());
    }
    if detailed.gap_receipt.affected_branch_owners().is_some() {
        GapCapture::transfer_identical_body_reservation(&mut output_reservation);
    }
    detailed.output_admission = Some(BackendBox::new(OutputAdmission {
        reservation: output_reservation,
        rendering_truncated,
    }));
    detailed.result.cap_flow_status_by_run();
    kind_excluded_name::append_advisories(
        analyzer,
        query,
        &scope,
        limits,
        cancellation,
        &mut detailed.result,
    );
    where_pattern_matched_no_files::append_advisories(
        analyzer,
        query,
        &scope,
        cancellation,
        &mut detailed.result,
    );
    detailed.assert_invariants();
    detailed
}

fn refuse_prepared_source(
    prepared: &mut PreparedQueryRows<'_>,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cause: DerivationExecutionCause,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
) {
    let diagnostic = incomplete_diagnostic(
        CodeQueryDiagnosticCode::SemanticResultsOmitted,
        Incompleteness::Operational(cause),
        "workspace",
        message,
        Vec::new(),
    );
    // Preparation withholds the entire unpublished batch, including rows in
    // other files. Leave its omission scope at the whole-query default.
    let diagnostic = QueryExecutionState::diagnostic(analyzer, diagnostic, Some(cause));
    let reuse = diagnostic.reuse_verdict();
    prepared.state.reuse.join_in(reuse);
    if let Some(semantic) = &mut prepared.state.semantic {
        semantic.join_reuse(reuse);
    }
    prepared.state.access_failure.get_or_insert_with(|| {
        format!(
            "selected site source unavailable for {}",
            rel_path_string(file)
        )
    });
    prepared.diagnostics.push(diagnostic);
    prepared.truncated = true;
}

struct NativeRowMetadata {
    evidence: Vec<DetailedCodeQueryEvidence>,
    evidence_reservation: MemoryReservation,
    render_cache: PipelineRenderCache,
    cancelled: bool,
    truncated: bool,
    rendering_truncated: bool,
}

/// The consumer receives only source bytes already loaded by ordinary
/// preparation. Selector preparation creates no presentation allocations.
trait NativeSourcePreparation {
    type Output;

    fn prepare(
        self,
        analyzer: &dyn IAnalyzer,
        rows: &[PipelineRow],
        owner: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
        cancellation: Option<&CancellationToken>,
        prepare: impl FnOnce(&mut dyn FnMut(&ProjectFile, &str)) -> NativeRowMetadata,
    ) -> (NativeRowMetadata, Self::Output);
}

#[cfg(test)]
struct PrepareSelectorSources;

#[cfg(test)]
impl NativeSourcePreparation for PrepareSelectorSources {
    type Output = ();

    fn prepare(
        self,
        _analyzer: &dyn IAnalyzer,
        _rows: &[PipelineRow],
        _owner: Option<brokk_bifrost_core::retention_budget::RetentionBudget>,
        _cancellation: Option<&CancellationToken>,
        prepare: impl FnOnce(&mut dyn FnMut(&ProjectFile, &str)) -> NativeRowMetadata,
    ) -> (NativeRowMetadata, Self::Output) {
        (prepare(&mut |_, _| {}), ())
    }
}

#[cfg(test)]
fn prepare_native_rows<'a>(
    rows: ExecutedQueryRows<'a>,
    context: &mut QueryFinalizationContext<'_, '_>,
) -> PreparedQueryRows<'a> {
    prepare_native_rows_with(rows, context, PrepareSelectorSources).0
}

fn prepare_native_rows_with<'a, S: NativeSourcePreparation>(
    rows: ExecutedQueryRows<'a>,
    context: &mut QueryFinalizationContext<'_, '_>,
    source_preparation: S,
) -> (PreparedQueryRows<'a>, S::Output) {
    let ExecutedQueryRows {
        mut state,
        mut execution,
        mut diagnostics,
        semantic_work,
        configured_cap,
        owner,
        gap_site_contributions: _,
    } = rows;
    let analyzer = context.analyzer;
    let query = context.query;
    let capture_profile = context.capture_profile;
    let native_rows_out = context.native_rows_out.take();
    let scope = state.scope.clone();
    let execution_work_profile =
        capture_profile.then(|| execution_work_snapshot(state.budget, semantic_work));
    let rendering_started = capture_profile.then(Instant::now);
    let mut truncated = execution.is_truncated();
    // A narrowed union leaf keeps the executor's actual traces and carries
    // the authored path through every projection. The ordinary root query
    // retains its historical plain-structural response shape, which omits
    // seed-only traces.
    if let Some(native_rows) = native_rows_out
        && !native_rows.clone_rows(
            &execution.rows,
            &state.memory_budget,
            &mut state.seed_cache,
            &mut diagnostics,
            "reachability_operand",
        )
    {
        execution.truncate_rows(native_rows.rows.len());
        truncated = true;
        state.mark_execution_dependent();
    }
    if !scope.branch_path().is_empty() {
        let branch_path = scope.branch_path();
        // Execution, including prepared operands, reports paths relative
        // to this leaf. Prefix before rendering; its later diagnostics
        // start empty and receive the same path at the final check.
        for diagnostic in &mut diagnostics {
            diagnostic.branch.splice(0..0, branch_path.iter().copied());
        }
        if let Err(exceeded) = execution.prefix_trace_branches(branch_path, &mut state.seed_cache) {
            truncated = true;
            state.mark_execution_dependent();
            push_memory_budget_diagnostic(&mut diagnostics, exceeded, "set_branch_provenance");
        }
    } else if query.seed().is_some() && query.plan.steps.is_empty() {
        for row in &mut execution.rows {
            row.traces.clear();
            row.provenance_truncated = false;
        }
    }
    let observation_interrupted =
        !observe_native_primary_candidates(analyzer, &scope, &execution.rows, context.cancellation);
    if observation_interrupted {
        execution.rows.clear();
        execution.reservation.release_all();
        push_cancelled_diagnostic(&mut diagnostics);
    }
    if scope.branch_path().is_empty()
        && let Some(seed) = query.seed()
    {
        let plan = QueryPlan::for_query(seed);
        if should_report_broad_query(&plan, seed, &state.budget, truncated) {
            push_broad_query_diagnostic(&mut diagnostics, &state.budget);
        }
    }
    let (metadata, output) = source_preparation.prepare(
        analyzer,
        &execution.rows,
        owner.clone(),
        context.cancellation,
        |observe_source| {
            prepare_native_metadata(
                &mut state,
                &execution,
                &mut diagnostics,
                context,
                observe_source,
            )
        },
    );
    let NativeRowMetadata {
        evidence,
        evidence_reservation,
        render_cache,
        mut cancelled,
        truncated,
        rendering_truncated,
    } = metadata;
    cancelled |= observation_interrupted;
    // Cancellation can stop preparation before the executor's final row.
    // The consumer's borrowed source window is finished before this move.
    if evidence.len() < execution.rows.len() {
        let dropped_bytes = execution.rows[evidence.len()..]
            .iter()
            .fold(0_usize, |acc, r| acc.saturating_add(r.tracked_bytes));
        execution.rows.truncate(evidence.len());
        execution.reservation.release(dropped_bytes);
    }
    (
        PreparedQueryRows {
            state,
            diagnostics,
            gap_receipt: execution.gap_receipt,
            native: execution.rows,
            evidence,
            execution_reservation: execution.reservation,
            evidence_reservation,
            render_cache,
            _owner: owner,
            configured_cap,
            cancelled,
            truncated,
            rendering_truncated,
            execution_work_profile,
            rendering_started,
        },
        output,
    )
}

fn prepare_native_metadata(
    state: &mut QueryExecutionState<'_>,
    execution: &PlanExecution,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    context: &QueryFinalizationContext<'_, '_>,
    observe_source: &mut dyn FnMut(&ProjectFile, &str),
) -> NativeRowMetadata {
    let analyzer = context.analyzer;
    let limits = context.limits;
    let cancellation = context.cancellation;
    let mut cancelled = execution.is_cancelled();
    let mut truncated = execution.is_truncated();
    let mut rendering_truncated = false;
    let mut render_cache = PipelineRenderCache {
        procedure_owner_work: ProcedureOwnerWork::new(
            state.budget.provenance_steps,
            limits.max_pipeline_rows,
            cancellation.cloned(),
        ),
        ..PipelineRenderCache::default()
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        cancelled = true;
        push_cancelled_diagnostic(diagnostics);
    }
    let mut evidence = Vec::with_capacity(execution.rows.len());
    let mut evidence_reservation = MemoryReservation::new(state.memory_budget.clone());
    for (result_index, row) in execution.rows.iter().enumerate() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            truncated = true;
            push_cancelled_diagnostic(diagnostics);
            break;
        }
        if retain_budgeted_pipeline_sources(
            analyzer,
            row,
            &mut render_cache,
            &mut state.budget,
            limits,
            diagnostics,
            observe_source,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        if retain_procedure_owner_facts(
            analyzer,
            row,
            &mut render_cache,
            &mut state.receiver_facts,
            &mut state.budget,
            limits,
            cancellation,
            diagnostics,
        ) {
            truncated = true;
            rendering_truncated = true;
        }
        render_cache.seal_source_loads();
        let terminal_source_file = terminal_source_file(&row.value);
        let retained_source =
            terminal_source_file.and_then(|file| render_cache.source_snapshot(analyzer, file));
        let binding_range = pipeline_export_binding_range(analyzer, &row.value, &render_cache);
        let mut row_evidence = detailed_evidence_for_pipeline_value(
            result_index,
            &row.value,
            retained_source,
            binding_range,
        );
        if matches!(
            row_evidence.selected_pattern_source,
            SelectedPatternSourceEvidence::Conflict
        ) {
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                "rust",
                brokk_bifrost_core::bounded_prose!(
                    "selected source-entry proofs conflict for {} at {:?}",
                    rel_path_string(&row_evidence.file),
                    row_evidence.byte_span
                ),
                Vec::new(),
            ));
        }
        row_evidence.call_path_evidence = row.call_path_evidence.clone();
        row_evidence.provenance = detailed_provenance_for_row(analyzer, row, &mut render_cache);
        let evidence_bytes = memory_accounting::detailed_evidence_bytes(&row_evidence);
        #[cfg(test)]
        let _pressure = owner_output_pressure(evidence_bytes, true);
        if let Err(exceeded) = reserve_with_owner_retry(
            None,
            &mut state.seed_cache,
            &mut evidence_reservation,
            evidence_bytes,
            None,
            &mut state.reuse,
            analyzer,
        ) {
            truncated = true;
            rendering_truncated = true;
            push_memory_budget_diagnostic(diagnostics, exceeded, "result_metadata");
            state.mark_execution_dependent();
            break;
        }
        evidence.push(row_evidence);
    }
    NativeRowMetadata {
        evidence,
        evidence_reservation,
        render_cache,
        cancelled,
        truncated,
        rendering_truncated,
    }
}

/// Finalize once after either consumer has made every provider and provenance
/// read. New site-output refusal is not part of these semantic inputs.
// Qualifying-type sites have an existing exact byte-span carrier, and union
// can discharge them after individual unit assembly. Project only survivors.
fn append_qualifying_gap_sites(
    sites: &mut GapSiteAccumulator<CodeQueryDiagnosticCode>,
    diagnostics: &[CodeQueryDiagnostic],
) {
    let mut seen = std::collections::BTreeSet::new();
    for diagnostic in diagnostics.iter().filter(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::QualifyingTypeUnresolved
            && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
    }) {
        let Some(source) = &diagnostic.source else {
            continue;
        };
        if !seen.insert((source.path.as_str(), source.start_byte, source.end_byte)) {
            continue;
        }
        let range = source.range;
        let end_line = if source.end_byte > source.start_byte && range.end_column == 1 {
            range.end_line.saturating_sub(1).max(range.start_line)
        } else {
            range.end_line
        };
        let location = u32::try_from(range.start_line)
            .ok()
            .zip(u32::try_from(end_line).ok())
            .and_then(|lines| GapSiteLocation::new(None, Some(lines)));
        let site = WorkspaceRelativePath::new(&source.path)
            .ok()
            .and_then(|path| {
                GapSite::site(path, location, "Qualifying type could not be resolved")
            });
        sites.record(CodeQueryDiagnosticCode::QualifyingTypeUnresolved, site);
    }
}

fn without_qualifying_gap_sites(
    sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
) -> GapSiteAccumulator<CodeQueryDiagnosticCode> {
    sites.map_groups(|code| {
        (*code != CodeQueryDiagnosticCode::QualifyingTypeUnresolved).then_some(*code)
    })
}

fn finalize_consumed_rows<I>(
    prepared: PreparedQueryRows<'_>,
    context: QueryFinalizationContext<'_, '_>,
    results: Vec<I>,
    evidence: Vec<DetailedCodeQueryEvidence>,
) -> DetailedQueryResult<I> {
    finalize_consumed_rows_inner(prepared, context, results, evidence, true)
}

fn finalize_consumed_rows_inner<I>(
    prepared: PreparedQueryRows<'_>,
    context: QueryFinalizationContext<'_, '_>,
    mut results: Vec<I>,
    mut evidence: Vec<DetailedCodeQueryEvidence>,
    check_evidence_len: bool,
) -> DetailedQueryResult<I> {
    let PreparedQueryRows {
        mut state,
        mut diagnostics,
        gap_receipt,
        render_cache,
        configured_cap,
        mut cancelled,
        mut truncated,
        rendering_truncated,
        execution_work_profile,
        rendering_started,
        ..
    } = prepared;
    let QueryFinalizationContext {
        analyzer,
        query,
        limits,
        cancellation,
        request_started,
        read_scope,
        preflight_reuse,
        access_failure_out,
        row_keys_out,
        ..
    } = context;
    let scope = state.scope.clone();
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        cancelled = true;
        push_cancelled_diagnostic(&mut diagnostics);
    }
    state.budget.provenance_steps = render_cache.procedure_owner_work.used;
    if let Some(attempted) = render_cache.procedure_owner_work.refused {
        if !diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.code,
                CodeQueryDiagnosticCode::PipelineBudgetExhausted
                    | CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            )
        }) {
            let mut projected = state.budget;
            projected.provenance_steps = attempted;
            push_budget_diagnostic(
                &mut diagnostics,
                &projected,
                limits,
                Some(&state.budget),
                "procedure_source_owner",
            );
        }
        truncated = true;
    }
    if render_cache.procedure_owner_work.cancelled {
        cancelled = true;
        push_cancelled_diagnostic(&mut diagnostics);
    }
    render_cache.report_capture_truncation(&mut diagnostics);
    let structural_index_stale = !state
        .structural_index_session
        .selections_are_current(|content| state.analyzer.workspace_content_matches(content));
    if structural_index_stale {
        results.clear();
        evidence.clear();
        if let Some(keys) = row_keys_out {
            keys.clear();
        }
        truncated = true;
        state
            .access_failure
            .get_or_insert_with(|| "workspace content changed during result rendering".to_string());
        if !diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
                && diagnostic.message.contains("structural posting")
        }) {
            diagnostics.push(QueryExecutionState::diagnostic(analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("source generation changed during structural posting replay; retry the query for a coherent snapshot"),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
        }
    }
    if !cancelled && !structural_index_stale {
        state.structural_index_session.publish_auto_observations();
    }
    if !scope.branch_path().is_empty() {
        let branch_path = scope.branch_path();
        for diagnostic in &mut diagnostics {
            if diagnostic.branch.is_empty() {
                diagnostic.branch.extend_from_slice(branch_path);
            } else {
                assert!(
                    diagnostic.branch.starts_with(branch_path),
                    "a union leaf diagnostic must carry its full branch path"
                );
            }
        }
    }
    // Rendering can itself exhaust provenance/output limits or observe a
    // stale source after the plan has finished.
    if cancelled
        || (truncated && !configured_cap)
        || rendering_truncated
        || state.access_failure.is_some()
    {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=render_boundary cancelled={} truncated={} provider={}",
                file!(),
                line!(),
                cancelled,
                truncated,
                state.access_failure.is_some()
            )
        });
        state.mark_execution_dependent();
    }
    let semantic_work = state
        .semantic
        .as_ref()
        .map_or_else(CodeQuerySemanticWork::default, SemanticQueryContext::work)
        .saturating_add(state.call_shape_work);
    let total_work = execution_work_snapshot(state.budget, semantic_work);
    let work = public_execution_work(total_work);
    let candidate_site_set = std::mem::take(&mut state.candidate_sites);
    if state.memory_peak.replay_unproven() {
        let refusal = ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused);
        state.reuse.join_in(refusal);
        analyzer.refuse_read_reuse();
        analyzer.join_reuse_verdict(refusal);
    }
    let budgeted_work = budgeted_execution_work(
        state.budget,
        Some(std::mem::take(&mut state.step_outputs)),
        Some(candidate_site_set.len()),
        state.memory_peak.additional_bytes(),
    );
    if let Some(profile) = &mut state.profile {
        let execution_work = execution_work_profile.unwrap_or_default();
        profile.rendering_ns = rendering_started.map(elapsed_ns).unwrap_or(0);
        profile.total_elapsed_ns = request_started.map(elapsed_ns).unwrap_or(0);
        profile.execution_work = execution_work;
        profile.rendering_work = total_work.saturating_sub(execution_work);
        profile.work = total_work;
        profile.cache = state.cache_profile.unwrap_or_default();
    }
    let profile = state.profile;
    if let Some(out) = access_failure_out {
        *out = state.access_failure.take();
    }
    fold_query_read_incompleteness(&mut diagnostics, read_scope.captured_read_incompleteness());
    let stopped = truncated || cancelled || configured_cap || rendering_truncated;
    let terminal_event_certificate = GapCapture::terminal_event_certificate(&diagnostics, stopped);
    // These direct selector shapes preserve the binding event's meaning;
    // sets, projections and other transformations need their own proof.
    let dispatch_plan = matches!(&query.plan.source, CodeQueryPlanSource::Seed(_))
        && matches!(
            query.plan.steps.as_slice(),
            [
                QueryStep::CallShape,
                QueryStep::CallBindings,
                QueryStep::ResolvedCall(_)
            ] | [
                QueryStep::CallShape,
                QueryStep::CallBindings,
                QueryStep::ResolvedCall(_),
                QueryStep::CallArgument(_)
            ] | [
                QueryStep::CallShape,
                QueryStep::CallBindings,
                QueryStep::CallArgument(CallArgumentSelector::FormalAnnotationType(_))
            ]
        );
    let dispatch_event_certificate = dispatch_plan
        .then(|| GapCapture::dispatch_event_certificate(&diagnostics, stopped, false))
        .flatten();
    // The existing diagnostic adapter already marks primary operational
    // causes. Remember that before normalization merges or expands them.
    let diagnostic_execution_marked = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.incompleteness.execution_cause().is_some());
    let diagnostics = normalize_query_diagnostics(
        diagnostics
            .into_iter()
            .map(|diagnostic| QueryExecutionState::diagnostic(analyzer, diagnostic, None))
            .collect(),
    );
    let terminal_event_certificate = terminal_event_certificate.and_then(|_| {
        GapCapture::terminal_event_certificate(
            &diagnostics,
            truncated || cancelled || configured_cap || rendering_truncated,
        )
    });
    let dispatch_event_certificate = dispatch_event_certificate
        .and_then(|_| GapCapture::dispatch_event_certificate(&diagnostics, stopped, true));
    let diagnostic_reuse =
        propagate_normalized_diagnostic_reuse(analyzer, &diagnostics, diagnostic_execution_marked);
    let semantic = state.semantic.take();
    let owner_reuse = GapCapture::current_identical_body_owner_reuse();
    if !owner_reuse.is_content() {
        analyzer.replay_reuse_verdict(owner_reuse);
    }
    let mut reuse = semantic
        .as_ref()
        .map_or(state.reuse, |semantic| state.reuse.join(semantic.reuse()))
        .join(preflight_reuse)
        .join(owner_reuse);
    reuse.join_in(diagnostic_reuse);
    let semantic_receipt = semantic.and_then(SemanticQueryContext::into_receipt);
    let mut result = QueryResult {
        results,
        truncated: truncated || cancelled,
        depth_bound_status: state.depth_bound_status,
        session_subset: session_subset(analyzer),
        diagnostics: diagnostics.into(),
    };
    if result.depth_bound_status == Some(DepthBoundStatus::NotReached)
        && !matches!(
            result.completion(),
            CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
        )
    {
        // An early stop cannot certify a negative depth frontier. The real
        // query incompleteness remains the policy run's primary cause.
        result.depth_bound_status = Some(DepthBoundStatus::Unknown);
    }
    let receipt = gap_receipt.union(GapCapture::current(
        &result.completion(),
        result.truncated,
        result.diagnostics.semantic(),
    ));
    let receipt = if reuse.is_content() {
        GapCapture::refine_identical_body_owners(
            receipt,
            &result.completion(),
            result.truncated,
            result.diagnostics.semantic(),
        )
    } else {
        receipt
    };
    let mut gap_sites = GapCapture::current_gap_sites();
    append_qualifying_gap_sites(&mut gap_sites, result.diagnostics.semantic());
    let detailed = DetailedQueryResult {
        terminal_event_certificate,
        dispatch_event_certificate,
        gap_receipt: receipt,
        gap_sites,
        result,
        work,
        budgeted_work,
        candidate_site_set: results::candidate_site_handle(candidate_site_set),
        evidence,
        output_admission: None,
        profile: profile.map(BackendBox::new),
        semantic_receipt,
        depth_answers: state.depth_answers,
        reuse,
    };
    if check_evidence_len {
        assert_eq!(detailed.result.results.len(), detailed.evidence.len());
    }
    detailed
}

/// Whether the root terminal-cap backstop (issue #2779) must push its own
/// truncation diagnostic for one `execute_plan` result.
///
/// The outermost `Limit` operator is the only node ever handed a terminal row
/// cap, and it already names its own truncation via
/// `push_truncation_diagnostic` whenever it enforces `query.limit`. This
/// check only fires when nothing already explains the truncation:
///
/// - `truncated` must be set (nothing to explain otherwise).
/// - `cancelled` must be clear: a cancellation names itself with its own
///   `Cancelled` diagnostic and can leave any row count, so it must never be
///   relabeled as a cap truncation.
/// - `query_limit` must be positive: a zero limit makes `row_count == 0` a
///   trivial match for "no results" rather than evidence of a cut.
/// - `row_count` must equal `query_limit` exactly: that is the fingerprint a
///   correctly-truncating `Limit` leaves behind (it truncates its child's
///   rows down to exactly `count`). A row count below the limit means some
///   other, unrelated mechanism (a budget lane, a stale-content retry, ...)
///   stopped the query short, and that mechanism must name itself instead.
/// - No diagnostic already carries `Incomplete` impact: if one does, it
///   already explains the truncation (whether or not it is literally
///   `ResultLimitReached`), and adding this one would double- or
///   mis-attribute the cause.
fn needs_root_terminal_cap_diagnostic(
    truncated: bool,
    cancelled: bool,
    row_count: usize,
    query_limit: usize,
    diagnostics: &[CodeQueryDiagnostic],
) -> bool {
    truncated
        && !cancelled
        && query_limit > 0
        && row_count == query_limit
        && !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
}

fn select_physical_plan(
    query: &CodeQuery,
    strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
    inherited_suffix_steps: usize,
) -> Result<PhysicalQueryPlan, QueryError> {
    let logical_plan = LogicalQueryPlan::lower(query)?;
    let parallel_union = select_parallel_union(&logical_plan, strategy, scheduler_workers);
    Ok(PhysicalQueryPlan::select_with_parallel_union(
        logical_plan,
        parallel_union,
        inherited_suffix_steps,
    ))
}

fn select_parallel_union(
    logical_plan: &LogicalQueryPlan,
    strategy: UnionExecutionStrategy,
    scheduler_workers: usize,
) -> Option<super::execution::plan::LogicalQueryNodeId> {
    if strategy == UnionExecutionStrategy::Sequential || scheduler_workers < 2 {
        return None;
    }
    let LogicalQueryOperator::Limit { input, .. } =
        logical_plan.node(logical_plan.root()).operator()
    else {
        return None;
    };
    let union = *input;
    let LogicalQueryOperator::Set {
        op: SetOperator::Union,
        inputs,
        ..
    } = logical_plan.node(union).operator()
    else {
        return None;
    };
    if inputs.len() != 2 || inputs[0] == inputs[1] {
        return None;
    }
    inputs
        .iter()
        .all(|&input| {
            matches!(
                logical_plan.node(input).operator(),
                LogicalQueryOperator::Seed(_)
            )
        })
        .then_some(())?;

    // The corrected M4 request-scoped, persistence-isolated A/B found no
    // stable cold-and-warm crossover, even at 1,001 analyzed files. Retain the
    // independently testable physical alternative, but keep production Auto
    // on the conservative sequential implementation until a later workload
    // supplies a measured selector with positive evidence.
    (strategy == UnionExecutionStrategy::Parallel).then_some(union)
}

fn detailed_result_without_evidence(
    result: CodeQueryResult,
    budget: CodeQueryExecutionBudget,
) -> DetailedCodeQueryResult {
    let detailed = DetailedCodeQueryResult {
        terminal_event_certificate: None,
        dispatch_event_certificate: None,
        gap_receipt: GapReceipt::from_completion(&result.completion()),
        gap_sites: GapCapture::current_gap_sites(),
        result,
        work: public_execution_work(execution_work_snapshot(
            budget,
            CodeQuerySemanticWork::default(),
        )),
        // This execution stopped before it counted any step: unknown, not zero.
        budgeted_work: budgeted_execution_work(budget, None, None, 0),
        candidate_site_set: None,
        evidence: Vec::new(),
        output_admission: None,
        profile: None,
        semantic_receipt: None,
        depth_answers: Vec::new(),
        reuse: ReuseVerdict::Content,
    };
    detailed.assert_invariants();
    detailed
}

/// The budgeted lanes `CodeQueryExecutionWork` drops, plus the per-step output
/// counts, for a caller that merges several executions of one query.
fn budgeted_execution_work(
    budget: CodeQueryExecutionBudget,
    step_outputs: Option<Vec<u64>>,
    candidate_sites: Option<usize>,
    peak_tracked_bytes: usize,
) -> CodeQueryBudgetedWork {
    let as_u64 = |value: usize| u64::try_from(value).unwrap_or(u64::MAX);
    CodeQueryBudgetedWork {
        admission: results::CodeQueryAdmissionWork {
            scanned_files: as_u64(budget.scanned_files),
            scanned_source_bytes: as_u64(budget.scanned_source_bytes),
            fact_nodes: as_u64(budget.fact_nodes.saturating_add(budget.examined_references)),
            pipeline_rows: as_u64(budget.pipeline_rows),
            call_answers: as_u64(
                budget
                    .call_declarations
                    .saturating_add(budget.call_sites)
                    .saturating_add(budget.call_terminals),
            ),
        },
        provenance_steps: as_u64(budget.provenance_steps),
        import_files_resolved: as_u64(budget.import_files_resolved),
        import_edges_resolved: as_u64(budget.import_edges_resolved),
        step_outputs,
        candidate_sites: candidate_sites.map(as_u64),
        peak_tracked_bytes,
    }
}

fn public_execution_work(work: QueryOperatorWorkProfile) -> CodeQueryExecutionWork {
    CodeQueryExecutionWork {
        scanned_files: work.scanned_files,
        scanned_source_bytes: work.scanned_source_bytes,
        fact_nodes: work.fact_nodes,
        pipeline_rows: work.pipeline_rows,
        examined_references: work.examined_references,
        semantic: work.semantic,
    }
}

fn execution_work_snapshot(
    budget: CodeQueryExecutionBudget,
    semantic: CodeQuerySemanticWork,
) -> QueryOperatorWorkProfile {
    let as_u64 = |value| u64::try_from(value).unwrap_or(u64::MAX);
    QueryOperatorWorkProfile {
        scanned_files: as_u64(
            budget
                .scanned_files
                .saturating_add(budget.call_scanned_files),
        ),
        scanned_source_bytes: as_u64(
            budget
                .scanned_source_bytes
                .saturating_add(budget.call_scanned_source_bytes),
        ),
        fact_nodes: as_u64(budget.fact_nodes),
        pipeline_rows: as_u64(budget.pipeline_rows),
        examined_references: as_u64(
            budget
                .examined_references
                .saturating_add(budget.call_examined_references),
        ),
        provenance_steps: as_u64(budget.provenance_steps),
        import_files_resolved: as_u64(budget.import_files_resolved),
        import_edges_resolved: as_u64(budget.import_edges_resolved),
        semantic,
    }
}

fn state_execution_work_snapshot(state: &QueryExecutionState<'_>) -> QueryOperatorWorkProfile {
    execution_work_snapshot(
        state.budget,
        state
            .semantic
            .as_ref()
            .map_or_else(CodeQuerySemanticWork::default, SemanticQueryContext::work),
    )
}

fn detailed_export_binding_range(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    file: &ProjectFile,
    definition: Option<&SourceExportLocalDefinition>,
    cache: &PipelineRenderCache,
) -> Option<CodeQueryRange> {
    let Some(SourceExportLocalDefinition::Defined { binding }) = definition else {
        return None;
    };
    let coordinates = cache.source_coordinates(analyzer, file)?;
    Some(render::range_for_offsets(
        &coordinates.source,
        &coordinates.line_starts,
        binding.range.start_byte,
        binding.range.end_byte,
    ))
}

fn pipeline_export_binding_range(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &PipelineValue,
    cache: &PipelineRenderCache,
) -> Option<CodeQueryRange> {
    match value {
        PipelineValue::Export(value) => {
            let row = value.row();
            detailed_export_binding_range(analyzer, &row.file, row.local_definition.as_ref(), cache)
        }
        PipelineValue::CrossDomain(value) => value
            .code()
            .and_then(|code| pipeline_export_binding_range(analyzer, code, cache)),
        _ => None,
    }
}

fn detailed_export_local_definition(
    definition: Option<&SourceExportLocalDefinition>,
    binding_range: Option<CodeQueryRange>,
) -> Option<DetailedCodeQueryExportLocalDefinition> {
    definition.map(|definition| match definition {
        SourceExportLocalDefinition::Defined { binding } => {
            DetailedCodeQueryExportLocalDefinition::Defined {
                binding_name: binding.name.clone(),
                binding_kind: binding.kind.label().to_owned(),
                start_byte: binding.range.start_byte,
                end_byte: binding.range.end_byte,
                range: binding_range.unwrap_or(CodeQueryRange {
                    start_line: binding.range.start_line,
                    start_column: 1,
                    end_line: binding.range.end_line,
                    end_column: 1,
                }),
            }
        }
        SourceExportLocalDefinition::Undefined => DetailedCodeQueryExportLocalDefinition::Undefined,
        SourceExportLocalDefinition::Unknown => DetailedCodeQueryExportLocalDefinition::Unknown,
    })
}

fn detailed_evidence_for_pipeline_value(
    result_index: usize,
    value: &PipelineValue,
    retained_source: Option<&str>,
    binding_range: Option<CodeQueryRange>,
) -> DetailedCodeQueryEvidence {
    match value {
        PipelineValue::Pair(pair) => detailed_evidence_for_pipeline_value(
            result_index,
            &pair.left.value,
            retained_source,
            binding_range,
        ),
        PipelineValue::StructuralMatch(seed) => {
            let fact = seed.facts.node(seed.fact_match.node);
            let span = seed.fact_match.display_span(&seed.facts);
            let byte_span = span.start_byte..span.end_byte;
            let path = rel_path_string(&seed.file);
            let stable_owner_candidate = canonical_ast_candidate(seed);
            DetailedCodeQueryEvidence {
                selected_pattern_source: seed.fact_match.selected_pattern_source.clone(),
                result_index,
                domain: DetailedCodeQueryDomain::StructuralMatch,
                key: DetailedCodeQueryKey::StructuralMatch {
                    kind: fact.kind.label().to_string(),
                    analyzer_id: Some(match_id(&path, fact.kind.label(), span)),
                },
                file: seed.file.clone(),
                source_slice_sha256: source_slice_sha256(seed.facts.source(), &byte_span),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::Primary(
                    stable_owner_candidate.clone().map(|candidate| {
                        DetailedCodeQueryIdentityCandidate {
                            file: seed.file.clone(),
                            candidate,
                        }
                    }),
                ),
                stable_owner_candidate,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Declaration(declaration) => {
            let file = declaration.unit.source().clone();
            let kind = declaration.kind_label();
            let fq_name = declaration.unit.fq_name();
            let byte_span = range_byte_span(declaration.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Declaration,
                key: DetailedCodeQueryKey::Declaration {
                    kind: kind.to_string(),
                    fq_name: fq_name.clone(),
                    analyzer_id: Some(declaration.declaration_id()),
                },
                file: file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::Primary(
                    detailed_identity_candidate_for_unit(&declaration.unit),
                ),
                stable_owner_candidate: stable_owner_candidate_for_unit(&file, &declaration.unit),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Semantic(value) => {
            let projection = value.detailed_projection();
            detailed_semantic_evidence(
                result_index,
                projection.domain,
                projection.key,
                projection.file,
                projection.byte_span,
                projection.language,
                projection.stable_id,
                retained_source,
            )
        }
        PipelineValue::File(file) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::File,
            key: DetailedCodeQueryKey::File,
            file: file.clone(),
            byte_span: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ReferenceSite(site) => {
            let target_fq_name = site.target.unit.fq_name();
            let byte_span = range_byte_span(site.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ReferenceSite,
                key: DetailedCodeQueryKey::ReferenceSite {
                    target_id: Some(site.target.declaration_id()),
                    target_fq_name,
                },
                file: site.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::ReferenceTarget(
                    detailed_identity_candidate_for_unit(&site.target.unit),
                ),
                stable_owner_candidate: site.enclosing.as_ref().and_then(|declaration| {
                    stable_owner_candidate_for_unit(&site.file, &declaration.unit)
                }),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallSite(site) => {
            let file = &site.0.file;
            let byte_span = range_byte_span(site.0.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallSite,
                key: DetailedCodeQueryKey::CallSite {
                    site_id: site.4.clone(),
                    caller_fq_name: site.0.caller.fq_name(),
                    callee_fq_name: site.callee_display_name(),
                },
                file: file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::Call {
                    caller: detailed_identity_candidate_for_unit(&site.0.caller),
                    callee: if site
                        .6
                        .as_ref()
                        .is_some_and(|target| target.boundary_kind.is_some())
                    {
                        None
                    } else {
                        detailed_identity_candidate_for_unit(&site.0.callee)
                    },
                },
                // A call-site wire ID identifies this row; it is not a stable
                // semantic owner accepted by policy finding anchors. Keep the
                // enclosing caller declaration as the owner, as before the
                // call-site identity projection was added.
                stable_owner_candidate: stable_owner_candidate_for_unit(file, &site.0.caller),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CrossDomain(value) => {
            // The evidence anchor is the carried code row, or the
            // configuration fact of a configuration witness. Both nested rows
            // remain whole in the rendered row itself.
            let anchor = match value.code() {
                Some(code) => detailed_evidence_for_pipeline_value(
                    result_index,
                    code,
                    retained_source,
                    binding_range,
                ),
                None => detailed_evidence_for_pipeline_value(
                    result_index,
                    &PipelineValue::ConfigurationFact(
                        value
                            .configuration()
                            .expect("a witness without code carries a configuration fact")
                            .clone(),
                    ),
                    retained_source,
                    binding_range,
                ),
            };
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                domain: DetailedCodeQueryDomain::CrossDomain,
                key: DetailedCodeQueryKey::CrossDomain {
                    id: value.id(),
                    code_id: value.code_id(),
                    configuration_id: value.configuration_id(),
                },
                identities: DetailedCodeQueryProvenanceIdentities::None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
                ..anchor
            }
        }
        PipelineValue::ExpressionSite(site) => {
            let file = &site.call_site.0.file;
            let byte_span = range_byte_span(site.range);
            let (input_kind, parameter_index, parameter_name) = expression_input_parts(&site.input);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ExpressionSite,
                key: DetailedCodeQueryKey::ExpressionSite {
                    input_kind: input_kind.to_string(),
                    parameter_index: parameter_index.map(|index| {
                        u32::try_from(index).expect("query parameter indexes fit in u32")
                    }),
                    parameter_name,
                },
                file: file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: stable_owner_candidate_for_unit(
                    file,
                    &site.call_site.0.caller,
                ),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::JsxAttributeValue(value) => {
            let node = value.seed.facts.node(value.value_node);
            let byte_span = node.range.start_byte..node.range.end_byte;
            let ast_id = value.ast_id();
            let candidate = canonical_ast_candidate_for_node(&value.seed, value.value_node);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::JsxAttributeValue,
                key: DetailedCodeQueryKey::JsxAttributeValue {
                    id: value.id(),
                    ast_id,
                },
                file: value.seed.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::Primary(candidate.as_ref().map(
                    |candidate| DetailedCodeQueryIdentityCandidate {
                        file: value.seed.file.clone(),
                        candidate: candidate.clone(),
                    },
                )),
                stable_owner_candidate: candidate,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::ReceiverAnalysis(value) => {
            let site = &value.report.site;
            let byte_span = range_byte_span(site.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ReceiverAnalysis,
                key: DetailedCodeQueryKey::ReceiverAnalysis {
                    analysis_kind: value.report.operation.as_str().to_string(),
                    outcome: receiver_query_outcome_label(&value.report.analysis).to_string(),
                    capture: value.capture.clone(),
                },
                file: site.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::MemberTargetAnalysis(value) => {
            let site = &value.report.site;
            let byte_span = range_byte_span(site.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::MemberTargetAnalysis,
                key: DetailedCodeQueryKey::MemberTargetAnalysis {
                    site_id: value.site_id.clone(),
                },
                file: site.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::ReceiverOutcome(value) => {
            let site = &value.report.site;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ReceiverOutcome,
                key: DetailedCodeQueryKey::ReceiverOutcome {
                    id: value.site_id.clone(),
                    site_id: value.site_id.clone(),
                },
                file: site.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(site.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::ReceiverEvidence(value) => {
            let site = &value.receiver.report.site;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ReceiverEvidence,
                key: DetailedCodeQueryKey::ReceiverEvidence {
                    id: value.id.clone(),
                    site_id: value.receiver.site_id.clone(),
                },
                file: site.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(site.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::PointsToCandidate(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::PointsToCandidate,
            key: DetailedCodeQueryKey::PointsToCandidate {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::FieldWriteValue(value) => {
            let node = value.seed.facts.node(value.rhs_node);
            let byte_span = range_byte_span(node.range);
            let rhs_ast_id = value.rhs_ast_id();
            let candidate = canonical_ast_candidate_for_node(&value.seed, value.rhs_node);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::FieldWriteValue,
                key: DetailedCodeQueryKey::FieldWriteValue {
                    id: value.id(),
                    assignment_ast_id: value.assignment_ast_id(),
                    rhs_ast_id,
                    receiver_identity_id: value
                        .target
                        .receiver_identity_id()
                        .expect("field-write targets retain an exact receiver identity"),
                    member_target_id: value.target.member_identity_id(),
                },
                file: value.seed.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::Primary(candidate.as_ref().map(
                    |candidate| DetailedCodeQueryIdentityCandidate {
                        file: value.seed.file.clone(),
                        candidate: candidate.clone(),
                    },
                )),
                stable_owner_candidate: candidate,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::RuntimeKeyedReadValue(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::RuntimeKeyedReadValue,
            key: DetailedCodeQueryKey::RuntimeKeyedReadValue { id: value.id() },
            file: value.file.clone(),
            source_slice_sha256: retained_source
                .and_then(|source| source_slice_sha256(source, &range_byte_span(value.range))),
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: value.endpoint.clone(),
        },
        PipelineValue::CallShape(value) => {
            let outcome = &value.report.outcome;
            let byte_span = range_byte_span(outcome.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallShape,
                key: DetailedCodeQueryKey::CallShape {
                    id: outcome.id.clone(),
                    site_id: outcome.site_id.clone(),
                },
                file: outcome.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallArgumentGroup(value) => {
            let outcome = &value.shape.report.outcome;
            let group = &value.shape.report.groups[value.group_index];
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallArgumentGroup,
                key: DetailedCodeQueryKey::CallArgumentGroup {
                    id: group.id.clone(),
                    site_id: group.site_id.clone(),
                },
                file: outcome.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(outcome.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallArgument(value) => {
            let outcome = &value.shape.report.outcome;
            let argument = &value.shape.report.arguments[value.argument_index];
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallArgument,
                key: DetailedCodeQueryKey::CallArgument {
                    id: argument.id.clone(),
                    group_id: argument.group_id.clone(),
                },
                file: outcome.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(argument.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallBinding(value) => {
            let row = value.row();
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallBinding,
                key: DetailedCodeQueryKey::CallBinding {
                    id: row.id.clone(),
                    site_id: row.site_id.clone(),
                },
                file: value.file().clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(row.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallEffect(value) => {
            let row = value.row();
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallEffect,
                key: DetailedCodeQueryKey::CallEffect {
                    id: row.id.clone(),
                    site_id: row.site_id.clone(),
                },
                file: value.file().clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(row.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallResultContract(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::CallResultContract,
            key: DetailedCodeQueryKey::CallResultContract {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::CallResultObligation(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::CallResultObligation,
            key: DetailedCodeQueryKey::CallResultObligation {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ResultSubjectUse(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::ResultSubjectUse,
            key: DetailedCodeQueryKey::ResultSubjectUse {
                id: value.row.id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: Some(CodeQueryStableOwnerCandidate::Derived {
                namespace: value.row.language.to_string(),
                derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
                semantic_key: value.row.id.clone(),
            }),
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ResultContractUse(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::ResultContractUse,
            key: DetailedCodeQueryKey::ResultContractUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ResultContractFailureUse(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::ResultContractFailureUse,
            key: DetailedCodeQueryKey::ResultContractFailureUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::NilnessOperation(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::NilnessOperation,
            key: DetailedCodeQueryKey::NilnessOperation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::SwitchCoverage(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::SwitchCoverage,
            key: DetailedCodeQueryKey::SwitchCoverage {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::AssignmentRelation(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::AssignmentRelation,
            key: DetailedCodeQueryKey::AssignmentRelation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ClassSetRow(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::ClassSetRow,
            key: DetailedCodeQueryKey::ClassSetRow {
                id: value.id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::AbsentMemberFinding(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::AbsentMemberFinding,
            key: DetailedCodeQueryKey::AbsentMemberFinding {
                id: value.id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::DetachedTaskTransfer(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::DetachedTaskTransfer,
            key: DetailedCodeQueryKey::DetachedTaskTransfer {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ProcedureEffect(value) => {
            let row = value.row();
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ProcedureEffect,
                key: DetailedCodeQueryKey::ProcedureEffect {
                    id: row.id.clone(),
                    procedure_id: row.procedure_declaration_id.clone(),
                    site_id: value.subject.site_id.clone(),
                },
                file: value.file().clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(value.subject.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallableSignature(value) => {
            let byte_span = range_byte_span(value.declaration.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CallableSignature,
                key: DetailedCodeQueryKey::CallableSignature {
                    id: value.report.signature.id.clone(),
                    declaration_id: value.declaration.declaration_id(),
                    site_id: value.declaration.site_id(),
                },
                file: value.file().clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::LiteralOccurrence(value) => {
            let byte_span = range_byte_span(value.source_range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::LiteralOccurrence,
                key: DetailedCodeQueryKey::LiteralOccurrence {
                    id: value.row.id.clone(),
                },
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CallableMetrics(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::CallableMetrics,
            key: DetailedCodeQueryKey::CallableMetrics {
                id: value.declaration.site_id(),
                callable_id: Some(value.declaration.unit.declaration_id().to_string()),
                site_id: value.declaration.site_id(),
            },
            file: value.file().clone(),
            source_slice_sha256: retained_source.and_then(|source| {
                source_slice_sha256(source, &range_byte_span(value.declaration.range))
            }),
            byte_span: Some(range_byte_span(value.declaration.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::SignatureParameter(value) => {
            let byte_span = range_byte_span(value.signature.declaration.range);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::SignatureParameter,
                key: DetailedCodeQueryKey::SignatureParameter {
                    id: value.row().id.clone(),
                    signature_id: value.row().signature_id.clone(),
                },
                file: value.file().clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::DecoratedParameter(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::DecoratedParameter,
            key: DetailedCodeQueryKey::DecoratedParameter {
                id: value.row.id.clone(),
                parameter_id: value.row.parameter_id.clone(),
            },
            file: value.file.clone(),
            source_slice_sha256: retained_source
                .and_then(|source| source_slice_sha256(source, &range_byte_span(value.range))),
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: value.semantic.as_deref().cloned(),
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::CallableApplicability(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::CallableApplicability,
            key: DetailedCodeQueryKey::CallableApplicability {
                id: value.row().id.clone(),
                site_ast_id: value.row().site_ast_id.clone(),
            },
            file: value.occurrence.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.occurrence.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::OverloadSelection(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::OverloadSelection,
            key: DetailedCodeQueryKey::OverloadSelection {
                id: value.row().id.clone(),
                site_ast_id: value.row().site_ast_id.clone(),
            },
            file: value.occurrence.file.clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.occurrence.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::MemberSelection(value) => {
            let row = &value.occurrence;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::MemberSelection,
                key: DetailedCodeQueryKey::MemberSelection {
                    id: value.stable_id(),
                    site_ast_id: row.ast_id(),
                },
                file: row.file.clone(),
                source_slice_sha256: None,
                byte_span: Some(range_byte_span(row.range)),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Occurrence(value) => {
            let row = &value.row;
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Occurrence,
                key: DetailedCodeQueryKey::Occurrence {
                    id: row.id(),
                    ast_id: row.ast_id(),
                    role: row.role.label().to_string(),
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: row
                    .enclosing
                    .as_ref()
                    .and_then(|unit| stable_owner_candidate_for_unit(&row.file, unit)),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::LexicalScope(value) => {
            let row = value.row();
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::LexicalScope,
                key: DetailedCodeQueryKey::LexicalScope {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    index: row.index,
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Binding(value) => {
            let row = value.row();
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Binding,
                key: DetailedCodeQueryKey::Binding {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    name: row.name.clone(),
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::GenerationSite(value) => {
            let row = value.row();
            let byte_span = row.site.start_byte..row.site.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::GenerationSite,
                key: DetailedCodeQueryKey::GenerationSite {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    kind: row.kind.label().to_string(),
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Export(value) => {
            let row = value.row();
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Export,
                key: DetailedCodeQueryKey::Export {
                    id: value.id(),
                    form: row.form.label().to_string(),
                    exported_name: row.exported_name.clone(),
                    local_definition: detailed_export_local_definition(
                        row.local_definition.as_ref(),
                        binding_range,
                    ),
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::DeclarationState(value) => {
            let row = value.row();
            let byte_span = row
                .declaration
                .map(|declaration| declaration.start_byte..declaration.end_byte);
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::DeclarationState,
                key: DetailedCodeQueryKey::DeclarationState {
                    id: value.id(),
                    fq_name: row.unit.fq_name().to_string(),
                    origin: row.origin.label().to_string(),
                },
                file: row.file.clone(),
                source_slice_sha256: byte_span.as_ref().and_then(|span| {
                    retained_source.and_then(|source| source_slice_sha256(source, span))
                }),
                byte_span,
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::StateEvent(value) => {
            let row = value.row();
            let byte_span = row.site.range.start_byte..row.site.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::StateEvent,
                key: DetailedCodeQueryKey::StateEvent {
                    id: value.id(),
                    ast_id: row.site.ast_id.clone(),
                    procedure_id: value.procedure_id.to_string(),
                    event_class: row.event_class.label().to_string(),
                },
                file: row.site.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::FieldWrite(value) => {
            let byte_span = value.range.start_byte..value.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::FieldWrite,
                key: value.detailed_key(),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::FieldRead(value) => {
            let byte_span = value.range.start_byte..value.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::FieldRead,
                key: value.detailed_key(),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::BindingInitializerCall(value) => {
            let row = &value.row;
            let byte_span = row.start_byte..row.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::BindingInitializerCall,
                key: DetailedCodeQueryKey::BindingInitializerCall {
                    id: row.id.clone(),
                    establishment_event_id: row.establishment_event_id.clone(),
                    site_ast_id: row.site_ast_id.clone(),
                },
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        // A topology row's location is the build file that declares it: the
        // build readers derive it from a build model rather than from a byte
        // span, so it carries no range and its evidence anchors on the whole
        // file, exactly as a `file` row does.
        PipelineValue::SourceSet(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::SourceSet,
            key: topology_rows::source_set_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::BuildTarget(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::BuildTarget,
            key: topology_rows::build_target_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::FileTargetOwnership(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::FileTargetOwnership,
            key: value.detailed_key(),
            file: value.file.clone(),
            byte_span: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::TopologyEdge(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::TopologyEdge,
            key: topology_rows::topology_edge_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::BuildConfiguration(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::BuildConfiguration,
            key: value.detailed_key(),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            source_slice_sha256: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ControlRelation(value) => {
            let (file, range) = control_relations::anchor(value);
            let byte_span = range.start_byte..range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ControlRelation,
                key: control_relations::detailed_key(value),
                file,
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::FailureHandlerState(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::FailureHandlerState,
                key: failure_handler_state::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::BranchRelation(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::BranchRelation,
                key: branch_relations::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::GuardedPath(value) => value.detailed_evidence(result_index, retained_source),
        PipelineValue::ContractCase(value) => {
            value.detailed_evidence(result_index, retained_source)
        }
        PipelineValue::ValueTransfer(value) => {
            value.detailed_evidence(result_index, retained_source)
        }
        PipelineValue::LoopRelation(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::LoopRelation,
                key: loop_relations::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Directive(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Directive,
                key: directives::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: value.owner.clone(),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: Some(value.source_occurrence),
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CppExpression(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CppExpression,
                key: cpp_expressions::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::StatementReachability(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::StatementReachability,
                key: statement_reachability::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: Some(value.source_occurrence),
                runtime_keyed_read: None,
            }
        }
        PipelineValue::PendingCleanupFlow(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::PendingCleanupFlow,
                key: pending_cleanup_flow::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::PythonRuleFact(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::PythonRuleFact,
                key: python_rule_facts::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::LockHeld(value) => {
            let byte_span = value.anchor.start_byte..value.anchor.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::LockHeld,
                key: locks::detailed_key(value),
                file: value.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::Guard(value) => {
            let (file, range) = guards::anchor(value);
            let byte_span = range.start_byte..range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::Guard,
                key: guards::detailed_key(value),
                file,
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::RewritePath(value) => {
            let row = value.row();
            let byte_span = row.origin.range.start_byte..row.origin.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::RewritePath,
                key: DetailedCodeQueryKey::RewritePath {
                    id: value.id(),
                    domain: row.domain.label().to_string(),
                    origin_specifier: row.origin.specifier.clone(),
                    outcome: row.outcome.kind().label().to_string(),
                },
                file: row.origin.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::FlowRelation(value) => {
            let target = value.target();
            let byte_span = target.site.range.start_byte..target.site.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::FlowRelation,
                key: DetailedCodeQueryKey::FlowRelation {
                    id: value.id(),
                    procedure_id: value.procedure_id.to_string(),
                    relation: value.row().relation.label().to_string(),
                    certainty: value.row().certainty.label().to_string(),
                },
                file: target.site.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::ReferenceEdge(value) => {
            let row = &value.row;
            let byte_span = row.site.range.start_byte..row.site.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ReferenceEdge,
                key: DetailedCodeQueryKey::ReferenceEdge {
                    id: value.id(),
                    ast_id: row.site.ast_id.clone(),
                    target_fq_name: value.target.unit.fq_name(),
                    provenance: row.provenance.label().to_string(),
                },
                file: row.site.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: row
                    .site
                    .enclosing
                    .as_ref()
                    .and_then(|unit| stable_owner_candidate_for_unit(&row.site.file, unit)),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::DispatchOutcome(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::DispatchOutcome,
            key: DetailedCodeQueryKey::DispatchOutcome {
                id: value.site_id.clone(),
                site_id: value.site_id.clone(),
            },
            file: value.file().clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::DispatchTarget(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::DispatchTarget,
            key: DetailedCodeQueryKey::DispatchTarget {
                id: value.id(),
                site_id: value.site.site_id.clone(),
                ordinal: value.ordinal,
                root_id: value.root_id.clone(),
                selection_key: value.selection_key(),
            },
            file: value.file().clone(),
            source_slice_sha256: retained_source
                .and_then(|source| source_slice_sha256(source, &range_byte_span(value.site.range))),
            byte_span: Some(range_byte_span(value.site.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: value
                .site
                .enclosing
                .as_ref()
                .and_then(|declaration| stable_owner_candidate_for_unit(value.file(), declaration)),
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::MemberFamily(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::MemberFamily,
            key: DetailedCodeQueryKey::MemberFamily {
                id: value.id(),
                member_id: value.member_id.clone(),
            },
            file: value.file().clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.member.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::MemberFamilyEdge(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::MemberFamilyEdge,
            key: DetailedCodeQueryKey::MemberFamilyEdge {
                id: value.id(),
                member_id: value.family.member_id.clone(),
                ordinal: value.ordinal,
            },
            file: value.file().clone(),
            source_slice_sha256: None,
            byte_span: Some(range_byte_span(value.family.member.range)),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::PythonHierarchyFact(value) => {
            let byte_span = range_byte_span(value.site_range.unwrap_or(value.root.range));
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::PythonHierarchyFact,
                key: DetailedCodeQueryKey::PythonHierarchyFact {
                    id: value.id(),
                    root_id: value.root_id.clone(),
                    declaration_id: value.endpoint_ids[0].clone(),
                    owner_id: value.endpoint_ids[1].clone(),
                    target_id: value.endpoint_ids[2].clone(),
                    target_owner_id: value.endpoint_ids[3].clone(),
                    fact_kind: value.fact_kind.to_owned(),
                    outcome: value.outcome.to_owned(),
                    coverage: value.coverage.to_owned(),
                    reason: value.reason.map(str::to_owned),
                    ancestry_basis: value.ancestry_basis.clone(),
                },
                file: value.file().clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::CandidateHop(value) => {
            let row = &value.occurrence;
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::CandidateHop,
                key: DetailedCodeQueryKey::CandidateHop {
                    id: value.id(),
                    candidate_id: value.candidate_id(),
                    hop: value.hop.hop,
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: row
                    .enclosing
                    .as_ref()
                    .and_then(|unit| stable_owner_candidate_for_unit(&row.file, unit)),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::ResolutionCandidate(value) => {
            let row = &value.occurrence;
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ResolutionCandidate,
                key: DetailedCodeQueryKey::ResolutionCandidate {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    ordinal: value.ordinal,
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: row
                    .enclosing
                    .as_ref()
                    .and_then(|unit| stable_owner_candidate_for_unit(&row.file, unit)),
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::QualifiedPath(value) => {
            let row = value.row();
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::QualifiedPath,
                key: DetailedCodeQueryKey::QualifiedPath {
                    id: value.id(),
                    ast_id: row.ast_id(),
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::PathSegment(value) => {
            let row = value.row();
            let byte_span = row.range.start_byte..row.range.end_byte;
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::PathSegment,
                key: DetailedCodeQueryKey::PathSegment {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    ordinal: row.ordinal,
                },
                file: row.file.clone(),
                source_slice_sha256: retained_source
                    .and_then(|source| source_slice_sha256(source, &byte_span)),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
        PipelineValue::DependencyEvidence(value) => DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::DependencyEvidence,
            key: dependency_evidence::evidence_key(value),
            file: value.file.clone(),
            source_slice_sha256: value.location.map(|l| l.slice_sha256),
            byte_span: Some(value.row.byte_range.clone()),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        },
        PipelineValue::ConfigurationFact(value) => {
            let fact = value.fact();
            let byte_span = fact.evidence().start_byte()..fact.evidence().end_byte();
            DetailedCodeQueryEvidence {
                selected_pattern_source: Default::default(),
                result_index,
                domain: DetailedCodeQueryDomain::ConfigurationFact,
                key: DetailedCodeQueryKey::ConfigurationFact {
                    id: value.id(),
                    fact_id: value.fact_id(),
                },
                file: value.file.clone(),
                source_slice_sha256: source_slice_sha256(&value.source, &byte_span),
                byte_span: Some(byte_span),
                identities: DetailedCodeQueryProvenanceIdentities::None,
                stable_owner_candidate: None,
                provenance: Vec::new(),
                decorated_parameter: None,
                call_path_evidence: None,
                source_occurrence: None,
                runtime_keyed_read: None,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn detailed_semantic_evidence(
    result_index: usize,
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: &ProjectFile,
    byte_span: std::ops::Range<usize>,
    language: &str,
    wire_id: String,
    retained_source: Option<&str>,
) -> DetailedCodeQueryEvidence {
    let candidate = detailed_semantic_wire_id_candidate(language, wire_id);
    DetailedCodeQueryEvidence {
        selected_pattern_source: Default::default(),
        result_index,
        domain,
        key,
        file: file.clone(),
        source_slice_sha256: retained_source
            .and_then(|source| source_slice_sha256(source, &byte_span)),
        byte_span: Some(byte_span),
        identities: DetailedCodeQueryProvenanceIdentities::Primary(Some(
            DetailedCodeQueryIdentityCandidate {
                file: file.clone(),
                candidate: candidate.clone(),
            },
        )),
        stable_owner_candidate: Some(candidate),
        provenance: Vec::new(),
        decorated_parameter: None,
        call_path_evidence: None,
        source_occurrence: None,
        runtime_keyed_read: None,
    }
}

fn detailed_semantic_wire_id_candidate(
    language: &str,
    wire_id: String,
) -> CodeQueryStableOwnerCandidate {
    CodeQueryStableOwnerCandidate::Derived {
        namespace: language.to_string(),
        derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
        semantic_key: wire_id,
    }
}

fn range_byte_span(range: Range) -> std::ops::Range<usize> {
    byte_span_from_offsets(range.start_byte, range.end_byte)
}

fn byte_span_from_offsets(start_byte: usize, end_byte: usize) -> std::ops::Range<usize> {
    start_byte..end_byte
}

struct PublicSourceMetadata {
    path: String,
    language: &'static str,
    range: CodeQueryRange,
    start_byte: usize,
    end_byte: usize,
}

fn public_source_metadata(
    file: &ProjectFile,
    source_range: Range,
    range: CodeQueryRange,
) -> PublicSourceMetadata {
    PublicSourceMetadata {
        path: rel_path_string(file),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        range,
        start_byte: source_range.start_byte,
        end_byte: source_range.end_byte,
    }
}

fn procedure_point_anchor(
    procedure: &SemanticProcedureValue,
    point: crate::analyzer::semantic::ProgramPointId,
    expectation: &'static str,
) -> (ProjectFile, Range) {
    let point = procedure.point_value(point).expect(expectation);
    (procedure.file().clone(), point.source_range())
}

fn completeness_label_for_coverage(covered: bool) -> &'static str {
    if covered { "complete" } else { "partial" }
}

fn source_slice_sha256(source: &str, byte_span: &std::ops::Range<usize>) -> Option<[u8; 32]> {
    source
        .as_bytes()
        .get(byte_span.clone())
        .map(|bytes| Sha256::digest(bytes).into())
}

/// The file carried by a code row, including artifact-only terminal rows.
fn code_row_file(value: &PipelineValue) -> &ProjectFile {
    match value {
        PipelineValue::File(file) => file,
        PipelineValue::ReceiverAnalysis(value) | PipelineValue::MemberTargetAnalysis(value) => {
            &value.report.site.file
        }
        other => terminal_source_file(other).expect("every other code row names its source file"),
    }
}

/// The file carried by a file-keyed difference row. A row can name a
/// presentation file even when its identity can merge rows from other files.
fn except_key_file(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::File(file) => Some(file),
        PipelineValue::StructuralMatch(_)
        | PipelineValue::Declaration(_)
        | PipelineValue::Occurrence(_)
        | PipelineValue::Binding(_)
        | PipelineValue::CallSite(_)
        | PipelineValue::PythonRuleFact(_)
        | PipelineValue::BranchRelation(_)
        | PipelineValue::FailureHandlerState(_)
        | PipelineValue::AssignmentRelation(_)
        | PipelineValue::LoopRelation(_)
        | PipelineValue::CallShape(_)
        | PipelineValue::CallArgumentGroup(_)
        | PipelineValue::CallArgument(_)
        | PipelineValue::CallBinding(_)
        | PipelineValue::CallEffect(_)
        | PipelineValue::LiteralOccurrence(_) => terminal_source_file(value),
        _ => None,
    }
}

/// A source path can scope a gap only if its native spelling is portable.
/// In particular, a literal backslash or a lossy UTF-8 replacement can
/// otherwise alias a different file in a slash-separated diagnostic.
fn attributed_rows_path(file: &ProjectFile) -> Option<String> {
    WorkspaceRelativePath::try_from_path(file.rel_path())
        .ok()
        .map(|path| path.as_str().to_owned())
}

fn except_row_path(row: &PipelineRow) -> Option<WorkspaceRelativePath> {
    WorkspaceRelativePath::try_from_path(except_key_file(&row.value)?.rel_path()).ok()
}

fn withhold_except_paths_checked(
    rows: &mut Vec<PipelineRow>,
    should_withhold: impl Fn(&PipelineRow, &str) -> bool,
    withholding: &mut DifferenceWithholding,
) -> (usize, bool) {
    let paths: Option<Vec<_>> = rows.iter().map(except_row_path).collect();
    if let Some(paths) = paths {
        let mut paths = paths.into_iter();
        let removed = withholding.retain_rows(rows, |row| {
            !should_withhold(row, paths.next().expect("each row has a path").as_str())
        });
        (removed, false)
    } else {
        // Without a validated native path the local withholding proof fails.
        withholding.has_unmapped_withheld_rows = true;
        (withholding.retain_rows(rows, |_| false), true)
    }
}

#[cfg(test)]
fn withhold_except_paths(rows: &mut Vec<PipelineRow>, contains: impl Fn(&str) -> bool) -> usize {
    withhold_except_paths_checked(
        rows,
        |_, path| contains(path),
        &mut DifferenceWithholding::default(),
    )
    .0
}

fn terminal_source_file(value: &PipelineValue) -> Option<&ProjectFile> {
    match value {
        PipelineValue::Pair(pair) => terminal_source_file(&pair.left.value),
        PipelineValue::StructuralMatch(seed) => Some(&seed.file),
        PipelineValue::Declaration(declaration) => Some(declaration.unit.source()),
        PipelineValue::Semantic(value) => Some(value.file()),
        PipelineValue::ReferenceSite(site) => Some(&site.file),
        PipelineValue::CallSite(site) => Some(&site.0.file),
        PipelineValue::ExpressionSite(site) => Some(&site.call_site.0.file),
        PipelineValue::JsxAttributeValue(value) => Some(&value.seed.file),
        PipelineValue::FieldWriteValue(value) => Some(&value.seed.file),
        PipelineValue::RuntimeKeyedReadValue(value) => Some(&value.file),
        PipelineValue::CallableSignature(value) => Some(value.file()),
        PipelineValue::LiteralOccurrence(value) => Some(&value.file),
        PipelineValue::CallableMetrics(value) => Some(value.file()),
        PipelineValue::SignatureParameter(value) => Some(value.file()),
        PipelineValue::DecoratedParameter(value) => Some(&value.file),
        PipelineValue::CallableApplicability(value) => Some(&value.occurrence.file),
        PipelineValue::OverloadSelection(value) => Some(&value.occurrence.file),
        PipelineValue::CallShape(value) => Some(&value.report.outcome.file),
        PipelineValue::CallArgumentGroup(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallArgument(value) => Some(&value.shape.report.outcome.file),
        PipelineValue::CallBinding(value) => Some(value.file()),
        PipelineValue::CallEffect(value) => Some(value.file()),
        PipelineValue::CallResultContract(value) => Some(value.file()),
        PipelineValue::CallResultObligation(value) => Some(value.file()),
        PipelineValue::ResultSubjectUse(value) => Some(&value.file),
        PipelineValue::ResultContractUse(value) => Some(value.file()),
        PipelineValue::ResultContractFailureUse(value) => Some(value.file()),
        PipelineValue::NilnessOperation(value) => Some(value.file()),
        PipelineValue::SwitchCoverage(value) => Some(value.file()),
        PipelineValue::AssignmentRelation(value) => Some(value.file()),
        PipelineValue::ClassSetRow(value) => Some(value.file()),
        PipelineValue::AbsentMemberFinding(value) => Some(value.file()),
        PipelineValue::DetachedTaskTransfer(value) => Some(value.file()),
        PipelineValue::ProcedureEffect(value) => Some(value.file()),
        PipelineValue::Occurrence(value) => Some(value.file()),
        PipelineValue::MemberSelection(value) => Some(&value.occurrence.file),
        PipelineValue::LexicalScope(value) => Some(value.file()),
        PipelineValue::QualifiedPath(value) => Some(value.file()),
        PipelineValue::PathSegment(value) => Some(value.file()),
        PipelineValue::DependencyEvidence(value) => Some(value.file()),
        PipelineValue::ConfigurationFact(value) => Some(value.file()),
        PipelineValue::CrossDomain(value) => Some(value.anchor_file()),
        PipelineValue::Binding(value) => Some(value.file()),
        PipelineValue::ResolutionCandidate(value) => Some(value.file()),
        PipelineValue::CandidateHop(value) => Some(value.file()),
        PipelineValue::DispatchOutcome(value) => Some(value.file()),
        PipelineValue::DispatchTarget(value) => Some(value.file()),
        PipelineValue::MemberFamily(value) => Some(value.file()),
        PipelineValue::MemberFamilyEdge(value) => Some(value.file()),
        PipelineValue::PythonHierarchyFact(value) => Some(value.file()),
        PipelineValue::GenerationSite(value) => Some(value.file()),
        PipelineValue::Export(value) => Some(value.file()),
        PipelineValue::DeclarationState(value) => Some(value.file()),
        PipelineValue::ReferenceEdge(value) => Some(value.file()),
        PipelineValue::StateEvent(value) => Some(value.file()),
        PipelineValue::BindingInitializerCall(value) => Some(&value.file),
        PipelineValue::FieldWrite(value) => Some(&value.file),
        PipelineValue::FieldRead(value) => Some(&value.file),
        PipelineValue::FlowRelation(value) => Some(value.file()),
        PipelineValue::ControlRelation(value) => Some(&value.file),
        PipelineValue::BranchRelation(value) => Some(&value.file),
        PipelineValue::GuardedPath(value) => Some(value.source_file()),
        PipelineValue::ContractCase(value) => Some(value.source_file()),
        PipelineValue::ValueTransfer(value) => Some(value.source_file()),
        PipelineValue::LoopRelation(value) => Some(&value.file),
        PipelineValue::Directive(value) => Some(&value.file),
        PipelineValue::CppExpression(value) => Some(&value.file),
        PipelineValue::FailureHandlerState(value) => Some(&value.file),
        PipelineValue::StatementReachability(value) => Some(&value.file),
        PipelineValue::PendingCleanupFlow(value) => Some(&value.file),
        PipelineValue::PythonRuleFact(value) => Some(&value.file),
        PipelineValue::Guard(value) => Some(value.procedure.file()),
        PipelineValue::LockHeld(value) => Some(&value.file),
        PipelineValue::SourceSet(value) | PipelineValue::BuildTarget(value) => Some(value.file()),
        PipelineValue::FileTargetOwnership(value) => Some(&value.file),
        PipelineValue::TopologyEdge(value) => Some(value.file()),
        PipelineValue::BuildConfiguration(value) => Some(value.file()),
        PipelineValue::RewritePath(value) => Some(value.file()),
        PipelineValue::ReceiverOutcome(value) => Some(&value.report.site.file),
        PipelineValue::ReceiverEvidence(value) => Some(&value.receiver.report.site.file),
        PipelineValue::PointsToCandidate(value) => Some(&value.file),
        PipelineValue::File(_)
        | PipelineValue::ReceiverAnalysis(_)
        | PipelineValue::MemberTargetAnalysis(_) => None,
    }
}

/// The configuration fact a row carries, if any. A configuration fact holds
/// the document source its byte offsets were ingested from, and that source
/// is the only one its coordinates may be rendered against: configuration
/// formats have no analyzer delegate, so `IAnalyzer::indexed_source` has no
/// snapshot of them.
macro_rules! held_configuration_fact {
    ($value_type:ident, $value:expr) => {
        match $value {
            $value_type::ConfigurationFact(value) => Some(value),
            $value_type::CrossDomain(value) => value.configuration(),
            _ => None,
        }
    };
}

/// Procedure provenance may leave the seed file. Hydrate the target's certified
/// facts while source/fact acquisition is still bounded and attributable.
#[allow(clippy::too_many_arguments)]
fn retain_procedure_owner_facts(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    cache: &mut PipelineRenderCache,
    facts_cache: &mut HashMap<ProjectFile, Arc<FileFacts>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> bool {
    let mut targets = BTreeSet::new();
    for trace in &row.traces {
        for step in trace.collect_steps() {
            if let PipelineTraceValue::Semantic(value) = &step.value
                && value.domain == DetailedCodeQueryDomain::Procedure
                && value.file != trace.seed.file
            {
                targets.insert(value.file.clone());
            }
        }
    }
    let mut halted = false;
    for file in targets {
        if cache.procedure_owner_target_facts.contains_key(&file)
            || cache.procedure_owner_unavailable.contains(&file)
        {
            continue;
        }
        if !procedure_owner_file_is_certified(analyzer, &file)
            || cache
                .sources
                .get(&file)
                .and_then(RetainedSource::coordinates)
                .is_none()
        {
            cache.procedure_owner_unavailable.insert(file);
            continue;
        }
        match receiver::receiver_facts_for_pipeline_row(
            analyzer,
            &row.traces,
            &file,
            facts_cache,
            budget,
            limits,
            cancellation,
            diagnostics,
            &mut None,
        ) {
            receiver::PipelineReceiverFacts::Available(facts, _) => {
                if retain_held_source_snapshot(
                    analyzer,
                    cache,
                    &file,
                    facts.source(),
                    crate::analyzer::common::language_for_file(&file),
                    Vec::new(),
                    diagnostics,
                ) {
                    halted = true;
                } else {
                    cache.procedure_owner_target_facts.insert(file, facts);
                }
            }
            receiver::PipelineReceiverFacts::Unavailable => {
                cache.procedure_owner_unavailable.insert(file);
            }
            receiver::PipelineReceiverFacts::Halted => {
                halted = true;
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    cache.procedure_owner_work.cancelled = true;
                }
            }
        }
    }
    halted
}

/// Retain every source that full-detail terminal and provenance rendering can
/// consult, before rendering is sealed against untracked cache misses.
fn retain_budgeted_pipeline_sources(
    analyzer: &dyn IAnalyzer,
    row: &PipelineRow,
    cache: &mut PipelineRenderCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    observe_source: &mut dyn FnMut(&ProjectFile, &str),
) -> bool {
    let mut files = BTreeSet::new();
    let mut exhausted = false;
    collect_pipeline_value_source_files(&row.value, &mut files);
    if let PipelineValue::StructuralMatch(seed) = &row.value {
        exhausted |= retain_held_source_snapshot(
            analyzer,
            cache,
            &seed.file,
            seed.facts.source(),
            seed.language,
            Vec::new(),
            diagnostics,
        );
    }
    if let Some(configuration) = held_configuration_fact!(PipelineValue, &row.value) {
        exhausted |= retain_held_configuration_snapshot(
            analyzer,
            cache,
            configuration,
            Vec::new(),
            diagnostics,
        );
    }
    for trace in &row.traces {
        exhausted |= retain_held_source_snapshot(
            analyzer,
            cache,
            &trace.seed.file,
            trace.seed.facts.source(),
            trace.seed.language,
            trace.branch.clone(),
            diagnostics,
        );
        for step in trace.collect_steps() {
            collect_trace_value_source_files(&step.value, &mut files);
            if let Some(configuration) = held_configuration_fact!(PipelineTraceValue, &step.value) {
                exhausted |= retain_held_configuration_snapshot(
                    analyzer,
                    cache,
                    configuration,
                    trace.branch.clone(),
                    diagnostics,
                );
            }
            if let Some(via) = &step.via {
                collect_via_source_files(via, &mut files);
            }
        }
    }

    for file in files {
        exhausted |= retain_budgeted_source_snapshot(
            analyzer,
            &file,
            cache,
            budget,
            limits,
            diagnostics,
            observe_source,
        );
    }
    exhausted
}

fn retain_held_configuration_snapshot(
    analyzer: &dyn IAnalyzer,
    cache: &mut PipelineRenderCache,
    configuration: &ConfigurationFactValue,
    branch: Vec<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> bool {
    retain_held_source_snapshot(
        analyzer,
        cache,
        configuration.file(),
        &configuration.source,
        Language::None,
        branch,
        diagnostics,
    )
}

fn retain_held_source_snapshot(
    analyzer: &dyn IAnalyzer,
    cache: &mut PipelineRenderCache,
    file: &ProjectFile,
    source: &str,
    language: Language,
    branch: Vec<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> bool {
    let conflict_before = cache.conflicting_sources.contains(file);
    if cache.retain_source_snapshot(file, source) {
        return false;
    }
    if !conflict_before {
        diagnostics.push(QueryExecutionState::diagnostic(analyzer, CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch,
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "conflicting analyzer-generation source snapshots for {} prevent exact result evidence",
                rel_path_string(file)
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }), Some(DerivationExecutionCause::Snapshot)));
    }
    true
}

macro_rules! collect_pipeline_source_files {
    ($value_type:ident, $value:expr, $files:expr $(, $extra:ident)? $(; $pair:ident)?) => {{
        let value = $value;
        let files = $files;

        match value {
            $($value_type::$pair(pair) => {
                collect_pipeline_value_source_files(&pair.left.value, files);
                collect_pipeline_value_source_files(&pair.right.value, files);
            })?
            $value_type::StructuralMatch(seed) => {
                files.insert(seed.file.clone());
            }
            $value_type::Declaration(declaration) => {
                files.insert(declaration.unit.source().clone());
            }
            $($value_type::$extra(value) => { files.insert(value.file().clone()); })?
            $value_type::Semantic(value) => {
                files.insert(value.file().clone());
            }
            $value_type::File(_) => {}
            $value_type::ReferenceSite(site) => collect_reference_source_files(site, files),
            $value_type::CallSite(site) => collect_call_source_files(site, files),
            $value_type::ExpressionSite(site) => collect_call_source_files(&site.call_site, files),
            $value_type::JsxAttributeValue(value) => {
                files.insert(value.seed.file.clone());
            }
            $value_type::ReceiverAnalysis(value) => collect_receiver_source_files(value, files),
            $value_type::MemberTargetAnalysis(value) => collect_receiver_source_files(value, files),
            $value_type::ReceiverOutcome(value) => collect_receiver_source_files(value, files),
            $value_type::ReceiverEvidence(value) => {
                collect_receiver_source_files(&value.receiver, files)
            }
            $value_type::PointsToCandidate(value) => {
                files.insert(value.file.clone());
            }
            $value_type::FieldWriteValue(value) => {
                files.insert(value.seed.file.clone());
                collect_receiver_source_files(&value.analysis, files);
                collect_member_target_source_files(&value.target, files);
            }
            $value_type::RuntimeKeyedReadValue(value) => {
                files.insert(value.file.clone());
            }
            $value_type::CallShape(value) => {
                files.insert(value.report.outcome.file.clone());
            }
            $value_type::CallArgumentGroup(value) => {
                files.insert(value.shape.report.outcome.file.clone());
            }
            $value_type::CallArgument(value) => {
                files.insert(value.shape.report.outcome.file.clone());
            }
            $value_type::CallBinding(value) => {
                files.insert(value.file().clone());
                if let Some(target) = &value.site.target {
                    files.insert(target.unit.source().clone());
                }
            }
            $value_type::CallEffect(value) => {
                files.insert(value.file().clone());
            }
            $value_type::CallResultContract(value) => {
                files.insert(value.file().clone());
            }
            $value_type::CallResultObligation(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ResultSubjectUse(value) => {
                files.insert(value.file.clone());
            }
            $value_type::ResultContractUse(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ResultContractFailureUse(value) => {
                files.insert(value.file().clone());
            }
            $value_type::NilnessOperation(value) => {
                files.insert(value.file().clone());
            }
            $value_type::SwitchCoverage(value) => {
                files.insert(value.file().clone());
            }
            $value_type::AssignmentRelation(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ClassSetRow(value) => {
                files.insert(value.file().clone());
            }
            $value_type::AbsentMemberFinding(value) => {
                files.insert(value.file().clone());
                files.extend(value.roots.iter().map(|root| root.origin_file.clone()));
            }
            $value_type::DetachedTaskTransfer(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ProcedureEffect(value) => {
                files.insert(value.file().clone());
            }
            $value_type::CallableSignature(value) => {
                files.insert(value.file().clone());
            }
            $value_type::LiteralOccurrence(value) => {
                files.insert(value.file.clone());
            }
            $value_type::CallableMetrics(value) => {
                files.insert(value.file().clone());
            }
            $value_type::SignatureParameter(value) => {
                files.insert(value.file().clone());
            }
            $value_type::DecoratedParameter(value) => {
                files.insert(value.file.clone());
            }
            $value_type::CallableApplicability(value) => {
                files.insert(value.occurrence.file.clone());
            }
            $value_type::OverloadSelection(value) => {
                files.insert(value.occurrence.file.clone());
            }
            $value_type::MemberSelection(value) => {
                files.insert(value.occurrence.file.clone());
            }
            $value_type::Occurrence(value) => {
                files.insert(value.file().clone());
            }
            $value_type::LexicalScope(value) => {
                files.insert(value.file().clone());
            }
            $value_type::Binding(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ResolutionCandidate(value) => {
                files.insert(value.file().clone());
            }
            $value_type::CandidateHop(value) => {
                files.insert(value.file().clone());
            }
            $value_type::DispatchOutcome(value) => {
                files.insert(value.file().clone());
            }
            $value_type::DispatchTarget(value) => {
                files.insert(value.file().clone());
            }
            $value_type::MemberFamily(value) => {
                files.insert(value.file().clone());
            }
            $value_type::MemberFamilyEdge(value) => {
                files.insert(value.file().clone());
            }
            $value_type::PythonHierarchyFact(value) => {
                files.insert(value.file().clone());
            }
            $value_type::GenerationSite(value) => {
                files.insert(value.file().clone());
            }
            $value_type::Export(value) => {
                files.insert(value.file().clone());
            }
            $value_type::DeclarationState(value) => {
                files.insert(value.file().clone());
            }
            $value_type::ReferenceEdge(value) => collect_edge_source_files(value, files),
            $value_type::StateEvent(value) => {
                files.insert(value.row().site.file.clone());
            }
            $value_type::BindingInitializerCall(value) => {
                files.insert(value.file.clone());
            }
            $value_type::FieldWrite(value) => {
                files.insert(value.file.clone());
            }
            $value_type::FieldRead(value) => {
                files.insert(value.file.clone());
            }
            $value_type::FlowRelation(value) => {
                files.insert(value.source().site.file.clone());
                files.insert(value.target().site.file.clone());
            }
            $value_type::ControlRelation(value) => {
                files.insert(value.file.clone());
            }
            $value_type::BranchRelation(value) => {
                files.insert(value.file.clone());
            }
            $value_type::GuardedPath(value) => { files.insert(value.source_file().clone()); }
            $value_type::ContractCase(value) => { files.insert(value.source_file().clone()); }
            $value_type::ValueTransfer(value) => { files.insert(value.source_file().clone()); }
            $value_type::LoopRelation(value) => {
                files.insert(value.file.clone());
            }
            $value_type::Directive(value) => {
                files.insert(value.file.clone());
            }
            $value_type::CppExpression(value) => {
                files.insert(value.file.clone());
            }
            $value_type::FailureHandlerState(value) => {
                files.insert(value.file.clone());
            }
            $value_type::StatementReachability(value) => {
                files.insert(value.file.clone());
            }
            $value_type::PendingCleanupFlow(value) => {
                files.insert(value.file.clone());
            }
            $value_type::PythonRuleFact(value) => {
                files.insert(value.file.clone());
            }
            $value_type::Guard(value) => {
                files.insert(value.procedure.file().clone());
            }
            $value_type::LockHeld(value) => { files.insert(value.file.clone()); }
            $value_type::SourceSet(value) | $value_type::BuildTarget(value) => {
                files.insert(value.file().clone());
            }
            $value_type::FileTargetOwnership(value) => { files.insert(value.file.clone()); }
            $value_type::TopologyEdge(value) => {
                files.insert(value.file().clone());
            }
            $value_type::BuildConfiguration(value) => {
                files.insert(value.file().clone());
            }
            $value_type::RewritePath(value) => {
                files.insert(value.file().clone());
            }
            $value_type::QualifiedPath(value) => {
                files.insert(value.file().clone());
            }
            $value_type::PathSegment(value) => {
                files.insert(value.file().clone());
            }
            $value_type::DependencyEvidence(_) => {}
            // Configuration facts carry their held document source; see
            // `held_configuration_fact`.
            $value_type::ConfigurationFact(_) => {}
            $value_type::CrossDomain(value) => {
                if let Some(code) = value.code() {
                    collect_pipeline_value_source_files(code, files);
                }
            }
        }
    }};
}

fn collect_pipeline_value_source_files(value: &PipelineValue, files: &mut BTreeSet<ProjectFile>) {
    collect_pipeline_source_files!(PipelineValue, value, files; Pair);
}

fn collect_trace_value_source_files(value: &PipelineTraceValue, files: &mut BTreeSet<ProjectFile>) {
    collect_pipeline_source_files!(PipelineTraceValue, value, files, PreparedSemantic);
}

fn collect_edge_source_files(value: &EdgeValue, files: &mut BTreeSet<ProjectFile>) {
    collect_reference_target_source_files(
        &value.row.site.file,
        &value.target.unit,
        value.enclosing.as_ref().map(|enclosing| &enclosing.unit),
        files,
    );
}

fn collect_via_source_files(via: &PipelineVia, files: &mut BTreeSet<ProjectFile>) {
    match via {
        PipelineVia::ReferenceSite(site) => collect_reference_source_files(site, files),
        PipelineVia::CallSite(site) => collect_call_source_files(site, files),
    }
}

fn collect_reference_source_files(site: &ReferenceSiteValue, files: &mut BTreeSet<ProjectFile>) {
    collect_reference_target_source_files(
        &site.file,
        &site.target.unit,
        site.enclosing.as_ref().map(|enclosing| &enclosing.unit),
        files,
    );
}

fn collect_reference_target_source_files(
    site_file: &ProjectFile,
    target: &CodeUnit,
    enclosing: Option<&CodeUnit>,
    files: &mut BTreeSet<ProjectFile>,
) {
    files.insert(site_file.clone());
    files.insert(target.source().clone());
    if let Some(enclosing) = enclosing {
        files.insert(enclosing.source().clone());
    }
}

fn collect_call_source_files(site: &CallSiteValue, files: &mut BTreeSet<ProjectFile>) {
    files.insert(site.0.file.clone());
    files.insert(site.0.caller.source().clone());
    files.insert(site.0.callee.source().clone());
}

fn collect_receiver_source_files(value: &ReceiverAnalysisValue, files: &mut BTreeSet<ProjectFile>) {
    files.insert(value.report.site.file.clone());
    match &value.report.analysis {
        ReceiverQueryAnalysis::Values(outcome) => {
            let mut stack = outcome
                .values()
                .or_else(|| outcome.possible_candidates())
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            while let Some(value) = stack.pop() {
                match value {
                    ReceiverValue::AllocationSite { ty, file, .. } => {
                        files.insert(ty.source().clone());
                        files.insert(file.clone());
                    }
                    ReceiverValue::InstanceType(unit)
                    | ReceiverValue::ClassOrStaticObject(unit)
                    | ReceiverValue::ModuleOrExportObject(unit)
                    | ReceiverValue::CurrentReceiver(unit) => {
                        files.insert(unit.source().clone());
                    }
                    ReceiverValue::FactoryReturn { factory, value } => {
                        files.insert(factory.source().clone());
                        stack.push(value);
                    }
                }
            }
        }
        ReceiverQueryAnalysis::MemberTargets(outcome) => {
            for target in outcome
                .values()
                .or_else(|| outcome.possible_candidates())
                .into_iter()
                .flatten()
            {
                collect_member_target_source_files(target, files);
            }
        }
    }
}

fn collect_member_target_source_files(
    target: &ReceiverMemberTarget,
    files: &mut BTreeSet<ProjectFile>,
) {
    if let ReceiverMemberTarget::Workspace { receiver, member } = target {
        if let Some(receiver) = receiver {
            files.insert(receiver.source().clone());
        }
        files.insert(member.source().clone());
    }
}

/// Hydrate one source through the execution budget.
///
// The point observation is allocation-free for normal analyzers. Providers
// without one can still report their known refusal inventory.
fn source_admission_refused(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> bool {
    analyzer
        .selected_source_admission_refused(file.rel_path())
        .unwrap_or_else(|| {
            analyzer
                .known_refused_sources()
                .iter()
                .any(|(_, refusal)| refusal.path() == file.rel_path())
        })
}

fn source_scan_file_counter(
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
) -> brokk_bifrost_core::analyzer::work_budget::LimitedCounter {
    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        budget
            .scanned_files
            .saturating_add(budget.call_scanned_files),
        limits.max_scanned_files,
    )
}

fn source_scan_byte_counter(
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
) -> brokk_bifrost_core::analyzer::work_budget::LimitedCounter {
    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        budget
            .scanned_source_bytes
            .saturating_add(budget.call_scanned_source_bytes),
        limits.max_scanned_source_bytes,
    )
}

/// Returns `true` when a hard query limit prevented retaining the snapshot.
/// The cache receives a negative entry in that case so public full-detail
/// rendering cannot retry the same read outside the tracker.
fn retain_budgeted_source_snapshot(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    cache: &mut PipelineRenderCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    observe_source: &mut dyn FnMut(&ProjectFile, &str),
) -> bool {
    if cache.sources.contains_key(file) {
        return false;
    }

    if source_admission_refused(analyzer, file) {
        cache.retain_loaded_source(file, RetainedSource::loaded(None));
        return false;
    }

    let mut projected = *budget;
    projected.scanned_files = projected.scanned_files.saturating_add(1);
    if source_scan_file_counter(&projected, limits)
        .try_allow(0)
        .is_err()
    {
        cache.retain_loaded_source(file, RetainedSource::BudgetRefused);
        push_budget_diagnostic(
            diagnostics,
            &projected,
            limits,
            Some(budget),
            "source_hydration",
        );
        return true;
    }

    #[cfg(test)]
    admission_acceptance::observe_source_load(file);
    let source = analyzer.indexed_source(file);
    projected.scanned_source_bytes = projected
        .scanned_source_bytes
        .saturating_add(source.as_ref().map_or(0, String::len));
    if let Some(source) = source.as_deref() {
        observe_source(file, source);
    }
    if source_scan_byte_counter(&projected, limits)
        .try_allow(0)
        .is_err()
    {
        cache.retain_loaded_source(file, RetainedSource::BudgetRefused);
        push_budget_diagnostic(
            diagnostics,
            &projected,
            limits,
            Some(budget),
            "source_hydration",
        );
        return true;
    }

    budget.scanned_files = projected.scanned_files;
    budget.scanned_source_bytes = projected.scanned_source_bytes;
    cache.retain_loaded_source(file, RetainedSource::loaded(source));
    false
}

fn detailed_provenance_for_row(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    row: &PipelineRow,
    cache: &mut PipelineRenderCache,
) -> Vec<DetailedCodeQueryProvenanceEvidence> {
    row.traces
        .iter()
        .map(|trace| DetailedCodeQueryProvenanceEvidence {
            branch: trace.branch.clone(),
            seed: detailed_seed_provenance_ref(&trace.seed),
            steps: trace
                .collect_steps()
                .into_iter()
                .map(|step| DetailedCodeQueryProvenanceStepEvidence {
                    op: step.op.label().to_string(),
                    result: {
                        let mut result =
                            detailed_trace_provenance_ref(analyzer, &step.value, cache);
                        if result.domain == DetailedCodeQueryDomain::Procedure {
                            result.identities = DetailedCodeQueryProvenanceIdentities::Primary(
                                result
                                    .byte_span
                                    .clone()
                                    .and_then(|span| {
                                        procedure_source_owner(
                                            analyzer,
                                            &trace.seed,
                                            &result.file,
                                            span,
                                            cache,
                                        )
                                    })
                                    .map(|candidate| DetailedCodeQueryIdentityCandidate {
                                        file: result.file.clone(),
                                        candidate,
                                    }),
                            );
                        }
                        result
                    },
                    via: step
                        .via
                        .as_ref()
                        .map(|via| detailed_via_provenance_ref(analyzer, via, cache)),
                })
                .collect(),
        })
        .collect()
}

fn detailed_seed_provenance_ref(seed: &SeedMatch) -> DetailedCodeQueryProvenanceRefEvidence {
    let fact = seed.facts.node(seed.fact_match.node);
    let span = seed.fact_match.display_span(&seed.facts);
    let byte_span = span.start_byte..span.end_byte;
    let path = rel_path_string(&seed.file);
    DetailedCodeQueryProvenanceRefEvidence {
        domain: DetailedCodeQueryDomain::StructuralMatch,
        key: DetailedCodeQueryKey::StructuralMatch {
            kind: fact.kind.label().to_string(),
            analyzer_id: Some(match_id(&path, fact.kind.label(), span)),
        },
        file: seed.file.clone(),
        source_slice_sha256: source_slice_sha256(seed.facts.source(), &byte_span),
        byte_span: Some(byte_span),
        display_range: Some(range_for_span(&seed.facts, span)),
        identities: DetailedCodeQueryProvenanceIdentities::Primary(
            canonical_ast_candidate(seed).map(|candidate| DetailedCodeQueryIdentityCandidate {
                file: seed.file.clone(),
                candidate,
            }),
        ),
    }
}

fn detailed_trace_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &PipelineTraceValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let semantic = |value: &SemanticTraceSnapshot| {
        let projection = value.detailed_projection();
        detailed_semantic_provenance_ref(
            analyzer,
            projection.domain,
            projection.key,
            projection.file,
            projection.byte_span,
            projection.display_range,
            projection.language,
            projection.stable_id,
            cache,
        )
    };
    match value {
        PipelineTraceValue::StructuralMatch(seed) => detailed_seed_provenance_ref(seed),
        PipelineTraceValue::Declaration(value) => {
            detailed_declaration_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::Semantic(value) => semantic(value),
        PipelineTraceValue::PreparedSemantic(value) => semantic(value),
        PipelineTraceValue::File(file) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::File,
            key: DetailedCodeQueryKey::File,
            file: file.clone(),
            byte_span: None,
            display_range: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::DependencyEvidence(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::DependencyEvidence,
            key: dependency_evidence::evidence_key(value),
            file: value.file.clone(),
            byte_span: Some(value.row.byte_range.clone()),
            display_range: value.display_range(),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: value.location.map(|l| l.slice_sha256),
        },
        PipelineTraceValue::ConfigurationFact(value) => {
            let evidence = value.fact().evidence();
            let byte_span = evidence.start_byte()..evidence.end_byte();
            let display_range =
                cache
                    .source_coordinates(analyzer, &value.file)
                    .map(|coordinates| {
                        range_for_offsets(
                            &coordinates.source,
                            &coordinates.line_starts,
                            byte_span.start,
                            byte_span.end,
                        )
                    });
            DetailedCodeQueryProvenanceRefEvidence {
                domain: DetailedCodeQueryDomain::ConfigurationFact,
                key: DetailedCodeQueryKey::ConfigurationFact {
                    id: value.id(),
                    fact_id: value.fact_id(),
                },
                file: value.file().clone(),
                byte_span: Some(byte_span),
                display_range,
                identities: DetailedCodeQueryProvenanceIdentities::None,
                source_slice_sha256: cached_source_slice_sha256(
                    analyzer,
                    cache,
                    value.file(),
                    &(evidence.start_byte()..evidence.end_byte()),
                ),
            }
        }
        PipelineTraceValue::CrossDomain(value) => {
            // The anchor is the carried code row, or the configuration fact of
            // a configuration witness; the domain and key name the pair.
            let anchor = match value.code() {
                Some(code) => detailed_trace_provenance_ref(
                    analyzer,
                    &pipeline_trace_value(code)
                        .expect("cross-domain code rows have a provenance value"),
                    cache,
                ),
                None => detailed_trace_provenance_ref(
                    analyzer,
                    &PipelineTraceValue::ConfigurationFact(
                        value
                            .configuration()
                            .expect("a witness without code carries a configuration fact")
                            .clone(),
                    ),
                    cache,
                ),
            };
            DetailedCodeQueryProvenanceRefEvidence {
                domain: DetailedCodeQueryDomain::CrossDomain,
                key: DetailedCodeQueryKey::CrossDomain {
                    id: value.id(),
                    code_id: value.code_id(),
                    configuration_id: value.configuration_id(),
                },
                identities: DetailedCodeQueryProvenanceIdentities::None,
                ..anchor
            }
        }
        PipelineTraceValue::ReferenceSite(value) => {
            detailed_reference_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::CallSite(value) => detailed_call_provenance_ref(analyzer, value, cache),
        PipelineTraceValue::ExpressionSite(value) => {
            detailed_expression_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::JsxAttributeValue(value) => {
            detailed_jsx_attribute_value_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverAnalysis(value) => {
            detailed_receiver_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::MemberTargetAnalysis(value) => {
            detailed_member_target_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverOutcome(value) => {
            detailed_receiver_outcome_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::ReceiverEvidence(value) => {
            detailed_receiver_evidence_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::PointsToCandidate(value) => {
            detailed_points_to_candidate_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::FieldWriteValue(value) => {
            detailed_field_write_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::RuntimeKeyedReadValue(value) => detailed_provenance_ref(
            analyzer,
            DetailedCodeQueryDomain::RuntimeKeyedReadValue,
            DetailedCodeQueryKey::RuntimeKeyedReadValue { id: value.id() },
            &value.file,
            value.range,
            cache,
            DetailedCodeQueryProvenanceIdentities::None,
        ),
        PipelineTraceValue::CallShape(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallShape,
            DetailedCodeQueryKey::CallShape {
                id: value.report.outcome.id.clone(),
                site_id: value.report.outcome.site_id.clone(),
            },
            &value.report.outcome.file,
            value.report.outcome.range,
            cache,
        ),
        PipelineTraceValue::CallArgumentGroup(value) => {
            let group = &value.shape.report.groups[value.group_index];
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::CallArgumentGroup,
                DetailedCodeQueryKey::CallArgumentGroup {
                    id: group.id.clone(),
                    site_id: group.site_id.clone(),
                },
                &value.shape.report.outcome.file,
                value.shape.report.outcome.range,
                cache,
            )
        }
        PipelineTraceValue::CallArgument(value) => {
            let argument = &value.shape.report.arguments[value.argument_index];
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::CallArgument,
                DetailedCodeQueryKey::CallArgument {
                    id: argument.id.clone(),
                    group_id: argument.group_id.clone(),
                },
                &value.shape.report.outcome.file,
                argument.range,
                cache,
            )
        }
        PipelineTraceValue::CallBinding(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::CallBinding,
                DetailedCodeQueryKey::CallBinding {
                    id: row.id.clone(),
                    site_id: row.site_id.clone(),
                },
                value.file(),
                row.range,
                cache,
            )
        }
        PipelineTraceValue::CallEffect(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::CallEffect,
                DetailedCodeQueryKey::CallEffect {
                    id: row.id.clone(),
                    site_id: row.site_id.clone(),
                },
                value.file(),
                row.range,
                cache,
            )
        }
        PipelineTraceValue::CallResultContract(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallResultContract,
            DetailedCodeQueryKey::CallResultContract {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::CallResultObligation(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallResultObligation,
            DetailedCodeQueryKey::CallResultObligation {
                id: value.id.clone(),
                site_id: value.site_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::ResultSubjectUse(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::ResultSubjectUse,
            key: DetailedCodeQueryKey::ResultSubjectUse {
                id: value.row.id.clone(),
            },
            file: value.file.clone(),
            byte_span: None,
            display_range: value.row.receiver_range,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::ResultContractUse(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::ResultContractUse,
            DetailedCodeQueryKey::ResultContractUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::ResultContractFailureUse(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::ResultContractFailureUse,
            DetailedCodeQueryKey::ResultContractFailureUse {
                id: value.id.clone(),
                acquisition_id: value.acquisition_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::NilnessOperation(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::NilnessOperation,
            DetailedCodeQueryKey::NilnessOperation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::SwitchCoverage(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::SwitchCoverage,
            DetailedCodeQueryKey::SwitchCoverage {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::AssignmentRelation(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::AssignmentRelation,
            DetailedCodeQueryKey::AssignmentRelation {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::ClassSetRow(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::ClassSetRow,
            DetailedCodeQueryKey::ClassSetRow {
                id: value.id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::AbsentMemberFinding(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::AbsentMemberFinding,
            DetailedCodeQueryKey::AbsentMemberFinding {
                id: value.id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::DetachedTaskTransfer(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::DetachedTaskTransfer,
            DetailedCodeQueryKey::DetachedTaskTransfer {
                id: value.id.clone(),
                procedure_id: value.procedure_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::ProcedureEffect(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::ProcedureEffect,
                DetailedCodeQueryKey::ProcedureEffect {
                    id: row.id.clone(),
                    procedure_id: row.procedure_declaration_id.clone(),
                    site_id: value.subject.site_id.clone(),
                },
                value.file(),
                value.subject.range,
                cache,
            )
        }
        PipelineTraceValue::MemberSelection(value) => {
            detailed_member_selection_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::Occurrence(value) => {
            detailed_occurrence_provenance_ref(analyzer, value, cache)
        }
        PipelineTraceValue::GenerationSite(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::GenerationSite,
                DetailedCodeQueryKey::GenerationSite {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    kind: row.kind.label().to_string(),
                },
                &row.file,
                row.site,
                cache,
            )
        }
        PipelineTraceValue::Export(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::Export,
                DetailedCodeQueryKey::Export {
                    id: value.id(),
                    form: row.form.label().to_string(),
                    exported_name: row.exported_name.clone(),
                    local_definition: detailed_export_local_definition(
                        row.local_definition.as_ref(),
                        detailed_export_binding_range(
                            analyzer,
                            &row.file,
                            row.local_definition.as_ref(),
                            cache,
                        ),
                    ),
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::DeclarationState(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::DeclarationState,
                DetailedCodeQueryKey::DeclarationState {
                    id: value.id(),
                    fq_name: row.unit.fq_name().to_string(),
                    origin: row.origin.label().to_string(),
                },
                &row.file,
                row.declaration.unwrap_or(Range {
                    start_byte: 0,
                    end_byte: 0,
                    start_line: 1,
                    end_line: 1,
                }),
                cache,
            )
        }
        PipelineTraceValue::LexicalScope(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::LexicalScope,
                DetailedCodeQueryKey::LexicalScope {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    index: row.index,
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::Binding(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::Binding,
                DetailedCodeQueryKey::Binding {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    name: row.name.clone(),
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::ResolutionCandidate(value) => {
            let row = &value.occurrence;
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::ResolutionCandidate,
                DetailedCodeQueryKey::ResolutionCandidate {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    ordinal: value.ordinal,
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::DispatchOutcome(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::DispatchOutcome,
            DetailedCodeQueryKey::DispatchOutcome {
                id: value.site_id.clone(),
                site_id: value.site_id.clone(),
            },
            value.file(),
            value.range,
            cache,
        ),
        PipelineTraceValue::DispatchTarget(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::DispatchTarget,
            DetailedCodeQueryKey::DispatchTarget {
                id: value.id(),
                site_id: value.site.site_id.clone(),
                ordinal: value.ordinal,
                root_id: value.root_id.clone(),
                selection_key: value.selection_key(),
            },
            value.file(),
            value.site.range,
            cache,
        ),
        PipelineTraceValue::CallableSignature(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallableSignature,
            DetailedCodeQueryKey::CallableSignature {
                id: value.report.signature.id.clone(),
                declaration_id: value.declaration.declaration_id(),
                site_id: value.declaration.site_id(),
            },
            value.file(),
            value.declaration.range,
            cache,
        ),
        PipelineTraceValue::LiteralOccurrence(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::LiteralOccurrence,
            DetailedCodeQueryKey::LiteralOccurrence {
                id: value.row.id.clone(),
            },
            &value.file,
            value.source_range,
            cache,
        ),
        PipelineTraceValue::SignatureParameter(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::SignatureParameter,
            DetailedCodeQueryKey::SignatureParameter {
                id: value.row().id.clone(),
                signature_id: value.row().signature_id.clone(),
            },
            value.file(),
            value.signature.declaration.range,
            cache,
        ),
        PipelineTraceValue::DecoratedParameter(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::DecoratedParameter,
            DetailedCodeQueryKey::DecoratedParameter {
                id: value.row.id.clone(),
                parameter_id: value.row.parameter_id.clone(),
            },
            &value.file,
            value.range,
            cache,
        ),
        PipelineTraceValue::CallableMetrics(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallableMetrics,
            DetailedCodeQueryKey::CallableMetrics {
                id: value.declaration.site_id(),
                callable_id: Some(value.declaration.declaration_id()),
                site_id: value.declaration.site_id(),
            },
            value.file(),
            value.declaration.range,
            cache,
        ),
        PipelineTraceValue::CallableApplicability(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CallableApplicability,
            DetailedCodeQueryKey::CallableApplicability {
                id: value.row().id.clone(),
                site_ast_id: value.row().site_ast_id.clone(),
            },
            &value.occurrence.file,
            value.occurrence.range,
            cache,
        ),
        PipelineTraceValue::OverloadSelection(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::OverloadSelection,
            DetailedCodeQueryKey::OverloadSelection {
                id: value.row().id.clone(),
                site_ast_id: value.row().site_ast_id.clone(),
            },
            &value.occurrence.file,
            value.occurrence.range,
            cache,
        ),
        PipelineTraceValue::MemberFamily(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::MemberFamily,
            DetailedCodeQueryKey::MemberFamily {
                id: value.id(),
                member_id: value.member_id.clone(),
            },
            value.file(),
            value.member.range,
            cache,
        ),
        PipelineTraceValue::MemberFamilyEdge(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::MemberFamilyEdge,
            DetailedCodeQueryKey::MemberFamilyEdge {
                id: value.id(),
                member_id: value.family.member_id.clone(),
                ordinal: value.ordinal,
            },
            value.file(),
            value.family.member.range,
            cache,
        ),
        PipelineTraceValue::PythonHierarchyFact(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::PythonHierarchyFact,
            DetailedCodeQueryKey::PythonHierarchyFact {
                id: value.id(),
                root_id: value.root_id.clone(),
                declaration_id: value.endpoint_ids[0].clone(),
                owner_id: value.endpoint_ids[1].clone(),
                target_id: value.endpoint_ids[2].clone(),
                target_owner_id: value.endpoint_ids[3].clone(),
                fact_kind: value.fact_kind.to_owned(),
                outcome: value.outcome.to_owned(),
                coverage: value.coverage.to_owned(),
                reason: value.reason.map(str::to_owned),
                ancestry_basis: value.ancestry_basis.clone(),
            },
            value.file(),
            value.site_range.unwrap_or(value.root.range),
            cache,
        ),
        PipelineTraceValue::CandidateHop(value) => {
            let row = &value.occurrence;
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::CandidateHop,
                DetailedCodeQueryKey::CandidateHop {
                    id: value.id(),
                    candidate_id: value.candidate_id(),
                    hop: value.hop.hop,
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::StateEvent(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::StateEvent,
                DetailedCodeQueryKey::StateEvent {
                    id: value.id(),
                    ast_id: row.site.ast_id.clone(),
                    procedure_id: value.procedure_id.to_string(),
                    event_class: row.event_class.label().to_string(),
                },
                &row.site.file,
                row.site.range,
                cache,
            )
        }
        PipelineTraceValue::FieldWrite(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::FieldWrite,
            value.detailed_key(),
            &value.file,
            value.range,
            cache,
        ),
        PipelineTraceValue::FieldRead(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::FieldRead,
            value.detailed_key(),
            &value.file,
            value.range,
            cache,
        ),
        PipelineTraceValue::BindingInitializerCall(value) => {
            let row = &value.row;
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::BindingInitializerCall,
                DetailedCodeQueryKey::BindingInitializerCall {
                    id: row.id.clone(),
                    establishment_event_id: row.establishment_event_id.clone(),
                    site_ast_id: row.site_ast_id.clone(),
                },
                &value.file,
                Range {
                    start_byte: row.start_byte,
                    end_byte: row.end_byte,
                    start_line: row.range.start_line,
                    end_line: row.range.end_line,
                },
                cache,
            )
        }
        PipelineTraceValue::RewritePath(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::RewritePath,
                DetailedCodeQueryKey::RewritePath {
                    id: value.id(),
                    domain: row.domain.label().to_string(),
                    origin_specifier: row.origin.specifier.clone(),
                    outcome: row.outcome.kind().label().to_string(),
                },
                &row.origin.file,
                row.origin.range,
                cache,
            )
        }
        PipelineTraceValue::SourceSet(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::SourceSet,
            key: topology_rows::source_set_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            display_range: Some(results::BUILD_FILE_ANCHOR_RANGE),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::BuildTarget(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::BuildTarget,
            key: topology_rows::build_target_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            display_range: Some(results::BUILD_FILE_ANCHOR_RANGE),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::FileTargetOwnership(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::FileTargetOwnership,
            key: value.detailed_key(),
            file: value.file.clone(),
            byte_span: None,
            display_range: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::TopologyEdge(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::TopologyEdge,
            key: topology_rows::topology_edge_key(value),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            display_range: Some(results::BUILD_FILE_ANCHOR_RANGE),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::BuildConfiguration(value) => DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::BuildConfiguration,
            key: value.detailed_key(),
            file: value.file().clone(),
            byte_span: Some(results::BUILD_FILE_ANCHOR_SPAN),
            display_range: Some(results::BUILD_FILE_ANCHOR_RANGE),
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        PipelineTraceValue::ControlRelation(value) => {
            let (file, range) = control_relations::anchor(value);
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::ControlRelation,
                control_relations::detailed_key(value),
                &file,
                range,
                cache,
            )
        }
        PipelineTraceValue::FailureHandlerState(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::FailureHandlerState,
            failure_handler_state::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::BranchRelation(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::BranchRelation,
            branch_relations::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::GuardedPath(value) => value.detailed_provenance(analyzer, cache),
        PipelineTraceValue::ContractCase(value) => value.detailed_provenance(analyzer, cache),
        PipelineTraceValue::ValueTransfer(value) => value.detailed_provenance(analyzer, cache),
        PipelineTraceValue::LoopRelation(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::LoopRelation,
            loop_relations::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::Directive(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::Directive,
            directives::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::CppExpression(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::CppExpression,
            cpp_expressions::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::StatementReachability(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::StatementReachability,
            statement_reachability::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::PendingCleanupFlow(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::PendingCleanupFlow,
            pending_cleanup_flow::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::PythonRuleFact(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::PythonRuleFact,
            python_rule_facts::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::LockHeld(value) => detailed_provenance_ref_no_identity(
            analyzer,
            DetailedCodeQueryDomain::LockHeld,
            locks::detailed_key(value),
            &value.file,
            value.anchor,
            cache,
        ),
        PipelineTraceValue::Guard(value) => {
            let (file, range) = guards::anchor(value);
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::Guard,
                guards::detailed_key(value),
                &file,
                range,
                cache,
            )
        }
        PipelineTraceValue::FlowRelation(value) => {
            let target = value.target();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::FlowRelation,
                DetailedCodeQueryKey::FlowRelation {
                    id: value.id(),
                    procedure_id: value.procedure_id.to_string(),
                    relation: value.row().relation.label().to_string(),
                    certainty: value.row().certainty.label().to_string(),
                },
                &target.site.file,
                target.site.range,
                cache,
            )
        }
        PipelineTraceValue::ReferenceEdge(value) => {
            let row = &value.row;
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::ReferenceEdge,
                DetailedCodeQueryKey::ReferenceEdge {
                    id: value.id(),
                    ast_id: row.site.ast_id.clone(),
                    target_fq_name: value.target.unit.fq_name(),
                    provenance: row.provenance.label().to_string(),
                },
                &row.site.file,
                row.site.range,
                cache,
            )
        }
        PipelineTraceValue::QualifiedPath(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::QualifiedPath,
                DetailedCodeQueryKey::QualifiedPath {
                    id: value.id(),
                    ast_id: row.ast_id(),
                },
                &row.file,
                row.range,
                cache,
            )
        }
        PipelineTraceValue::PathSegment(value) => {
            let row = value.row();
            detailed_provenance_ref_no_identity(
                analyzer,
                DetailedCodeQueryDomain::PathSegment,
                DetailedCodeQueryKey::PathSegment {
                    id: value.id(),
                    ast_id: row.ast_id(),
                    ordinal: row.ordinal,
                },
                &row.file,
                row.range,
                cache,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn detailed_semantic_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: &ProjectFile,
    byte_span: std::ops::Range<usize>,
    display_range: CodeQueryRange,
    language: &str,
    wire_id: String,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let candidate = detailed_semantic_wire_id_candidate(language, wire_id);
    DetailedCodeQueryProvenanceRefEvidence {
        domain,
        key,
        file: file.clone(),
        source_slice_sha256: cached_source_slice_sha256(analyzer, cache, file, &byte_span),
        byte_span: Some(byte_span),
        display_range: Some(display_range),
        identities: DetailedCodeQueryProvenanceIdentities::Primary(Some(
            DetailedCodeQueryIdentityCandidate {
                file: file.clone(),
                candidate,
            },
        )),
    }
}

fn detailed_via_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &PipelineVia,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    match value {
        PipelineVia::ReferenceSite(value) => {
            detailed_reference_provenance_ref(analyzer, value, cache)
        }
        PipelineVia::CallSite(value) => detailed_call_provenance_ref(analyzer, value, cache),
    }
}

fn detailed_declaration_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    declaration: &DeclarationValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let kind = declaration.kind_label();
    let fq_name = declaration.unit.fq_name();
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::Declaration,
        DetailedCodeQueryKey::Declaration {
            kind: kind.to_string(),
            fq_name,
            analyzer_id: Some(declaration.declaration_id()),
        },
        declaration.unit.source(),
        declaration.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::Primary(detailed_identity_candidate_for_unit(
            &declaration.unit,
        )),
    )
}

fn detailed_reference_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ReferenceSiteValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let target_fq_name = site.target.unit.fq_name();
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::ReferenceSite,
        DetailedCodeQueryKey::ReferenceSite {
            target_id: Some(site.target.declaration_id()),
            target_fq_name,
        },
        &site.file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::ReferenceTarget(
            detailed_identity_candidate_for_unit(&site.target.unit),
        ),
    )
}

fn detailed_call_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &CallSiteValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let file = &site.0.file;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::CallSite,
        DetailedCodeQueryKey::CallSite {
            site_id: site.4.clone(),
            caller_fq_name: site.0.caller.fq_name(),
            callee_fq_name: site.callee_display_name(),
        },
        file,
        site.0.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::Call {
            caller: detailed_identity_candidate_for_unit(&site.0.caller),
            callee: if site
                .6
                .as_ref()
                .is_some_and(|target| target.boundary_kind.is_some())
            {
                None
            } else {
                detailed_identity_candidate_for_unit(&site.0.callee)
            },
        },
    )
}

fn detailed_expression_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    site: &ExpressionSiteValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let file = &site.call_site.0.file;
    let (input_kind, parameter_index, parameter_name) = expression_input_parts(&site.input);
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::ExpressionSite,
        DetailedCodeQueryKey::ExpressionSite {
            input_kind: input_kind.to_string(),
            parameter_index: parameter_index
                .map(|index| u32::try_from(index).expect("query parameter indexes fit in u32")),
            parameter_name,
        },
        file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_jsx_attribute_value_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &JsxAttributeValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let node = value.seed.facts.node(value.value_node);
    let range = node.range;
    let ast_id = value.ast_id();
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::JsxAttributeValue,
        DetailedCodeQueryKey::JsxAttributeValue {
            id: value.id(),
            ast_id,
        },
        &value.seed.file,
        range,
        cache,
        DetailedCodeQueryProvenanceIdentities::Primary(
            canonical_ast_candidate_for_node(&value.seed, value.value_node).map(|candidate| {
                DetailedCodeQueryIdentityCandidate {
                    file: value.seed.file.clone(),
                    candidate,
                }
            }),
        ),
    )
}

fn detailed_receiver_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let site = &value.report.site;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::ReceiverAnalysis,
        DetailedCodeQueryKey::ReceiverAnalysis {
            analysis_kind: value.report.operation.as_str().to_string(),
            outcome: receiver_query_outcome_label(&value.report.analysis).to_string(),
            capture: value.capture.clone(),
        },
        &site.file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_member_target_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let site = &value.report.site;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::MemberTargetAnalysis,
        DetailedCodeQueryKey::MemberTargetAnalysis {
            site_id: value.site_id.clone(),
        },
        &site.file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_field_write_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &FieldWriteValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let range = value.seed.facts.node(value.rhs_node).range;
    let rhs_ast_id = value.rhs_ast_id();
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::FieldWriteValue,
        DetailedCodeQueryKey::FieldWriteValue {
            id: value.id(),
            assignment_ast_id: value.assignment_ast_id(),
            rhs_ast_id,
            receiver_identity_id: value
                .target
                .receiver_identity_id()
                .expect("field-write targets retain an exact receiver identity"),
            member_target_id: value.target.member_identity_id(),
        },
        &value.seed.file,
        range,
        cache,
        DetailedCodeQueryProvenanceIdentities::Primary(
            canonical_ast_candidate_for_node(&value.seed, value.rhs_node).map(|candidate| {
                DetailedCodeQueryIdentityCandidate {
                    file: value.seed.file.clone(),
                    candidate,
                }
            }),
        ),
    )
}

fn detailed_receiver_outcome_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ReceiverAnalysisValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let site = &value.report.site;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::ReceiverOutcome,
        DetailedCodeQueryKey::ReceiverOutcome {
            id: value.site_id.clone(),
            site_id: value.site_id.clone(),
        },
        &site.file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_receiver_evidence_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &ReceiverEvidenceValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let site = &value.receiver.report.site;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::ReceiverEvidence,
        DetailedCodeQueryKey::ReceiverEvidence {
            id: value.id.clone(),
            site_id: value.receiver.site_id.clone(),
        },
        &site.file,
        site.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_points_to_candidate_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &PointsToCandidateValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    detailed_provenance_ref_no_identity(
        analyzer,
        DetailedCodeQueryDomain::PointsToCandidate,
        DetailedCodeQueryKey::PointsToCandidate {
            id: value.id.clone(),
            site_id: value.site_id.clone(),
        },
        &value.file,
        value.range,
        cache,
    )
}

fn detailed_member_selection_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &MemberSelectionValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let row = &value.occurrence;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::MemberSelection,
        DetailedCodeQueryKey::MemberSelection {
            id: value.stable_id(),
            site_ast_id: row.ast_id(),
        },
        &row.file,
        row.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_occurrence_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    value: &OccurrenceValue,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let row = &value.row;
    detailed_provenance_ref(
        analyzer,
        DetailedCodeQueryDomain::Occurrence,
        DetailedCodeQueryKey::Occurrence {
            id: row.id(),
            ast_id: row.ast_id(),
            role: row.role.label().to_string(),
        },
        &row.file,
        row.range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

/// Builds provenance-ref evidence for row families without identity candidates.
fn detailed_provenance_ref_no_identity(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: &ProjectFile,
    range: Range,
    cache: &PipelineRenderCache,
) -> DetailedCodeQueryProvenanceRefEvidence {
    detailed_provenance_ref(
        analyzer,
        domain,
        key,
        file,
        range,
        cache,
        DetailedCodeQueryProvenanceIdentities::None,
    )
}

fn detailed_provenance_ref(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    domain: DetailedCodeQueryDomain,
    key: DetailedCodeQueryKey,
    file: &ProjectFile,
    range: Range,
    cache: &PipelineRenderCache,
    identities: DetailedCodeQueryProvenanceIdentities,
) -> DetailedCodeQueryProvenanceRefEvidence {
    let byte_span = range_byte_span(range);
    DetailedCodeQueryProvenanceRefEvidence {
        domain,
        key,
        file: file.clone(),
        source_slice_sha256: cached_source_slice_sha256(analyzer, cache, file, &byte_span),
        byte_span: Some(byte_span),
        display_range: cached_display_range(analyzer, cache, file, range),
        identities,
    }
}

fn cached_source_slice_sha256(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    cache: &PipelineRenderCache,
    file: &ProjectFile,
    byte_span: &std::ops::Range<usize>,
) -> Option<[u8; 32]> {
    cache
        .source_snapshot(analyzer, file)
        .and_then(|source| source_slice_sha256(source, byte_span))
}

fn cached_display_range(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    cache: &PipelineRenderCache,
    file: &ProjectFile,
    range: Range,
) -> Option<CodeQueryRange> {
    let coordinates = cache.source_coordinates(analyzer, file)?;
    Some(range_for_offsets(
        &coordinates.source,
        &coordinates.line_starts,
        range.start_byte,
        range.end_byte,
    ))
}

fn detailed_identity_candidate_for_unit(
    unit: &CodeUnit,
) -> Option<DetailedCodeQueryIdentityCandidate> {
    stable_identity_candidate_for_unit(unit).map(|candidate| DetailedCodeQueryIdentityCandidate {
        file: unit.source().clone(),
        candidate,
    })
}

fn stable_owner_candidate_for_unit(
    evidence_file: &ProjectFile,
    unit: &CodeUnit,
) -> Option<CodeQueryStableOwnerCandidate> {
    if unit.source() != evidence_file {
        return None;
    }
    stable_identity_candidate_for_unit(unit)
}

fn stable_identity_candidate_for_unit(unit: &CodeUnit) -> Option<CodeQueryStableOwnerCandidate> {
    if unit.is_synthetic() || unit.is_file_scope() || unit.is_anonymous() {
        return None;
    }
    Some(CodeQueryStableOwnerCandidate::Declaration {
        namespace: crate::analyzer::common::language_for_file(unit.source())
            .config_label()
            .to_string(),
        id: unit.declaration_id().to_string(),
    })
}

/// A source owner, independent of selected executable interpretation. The target
/// file's complete parser facts certify the owner and uniqueness of its key.
fn procedure_source_owners(
    language: Language,
    facts: &FileFacts,
    work: &mut ProcedureOwnerWork,
) -> Option<HashMap<(usize, usize), CodeQueryStableOwnerCandidate>> {
    if !facts.recovered_regions().is_empty() {
        return Some(HashMap::default());
    }
    let mut candidates = Vec::new();
    let mut counts = HashMap::<String, usize>::default();
    for (id, node) in facts.nodes().iter().enumerate() {
        if !work.charge(1) {
            return None;
        }
        if !node.kind.satisfies(NormalizedKind::Callable) {
            continue;
        }
        let Ok(id) = u32::try_from(id) else {
            return None;
        };
        let Some(candidate) =
            canonical_ast_candidate_for_node_with_visit(language, facts, id, |node| {
                work.charge(
                    1usize
                        .saturating_add(node.kind.label().len())
                        .saturating_add(
                            node.name.map_or(0, |name| name.text(facts.source()).len()),
                        ),
                )
            })
        else {
            if work.cancelled || work.refused.is_some() {
                return None;
            }
            continue;
        };
        let CodeQueryStableOwnerCandidate::Derived { semantic_key, .. } = &candidate else {
            continue;
        };
        *counts.entry(semantic_key.clone()).or_default() += 1;
        if node.name.is_some()
            && matches!(
                node.kind,
                NormalizedKind::Function | NormalizedKind::Method | NormalizedKind::Constructor
            )
        {
            candidates.push(((node.range.start_byte, node.range.end_byte), candidate));
        }
    }
    let mut owners = HashMap::default();
    for (range, candidate) in candidates {
        if !work.charge(1) {
            return None;
        }
        let CodeQueryStableOwnerCandidate::Derived { semantic_key, .. } = &candidate else {
            continue;
        };
        if counts.get(semantic_key) == Some(&1) {
            owners.insert(range, candidate);
        }
    }
    Some(owners)
}

fn procedure_owner_file_is_certified(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> bool {
    let language = crate::analyzer::common::language_for_file(file);
    let path = rel_path_string(file);
    analyzer.structural_fact_providers().iter().any(|provider| {
        provider.structural_language() == language
            && provider.structural_inventory_complete()
            && provider.structural_selection_authority().is_some()
            && matches!(provider.structural_file_read_key(file), Some(crate::analyzer::ReadKey::File { language: selected_language, rel_path, .. }) if selected_language == language && rel_path.as_ref() == path)
    })
}

fn procedure_source_owner(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    file: &ProjectFile,
    span: std::ops::Range<usize>,
    cache: &mut PipelineRenderCache,
) -> Option<CodeQueryStableOwnerCandidate> {
    if !cache.procedure_owner_work.charge(0)
        || !procedure_owner_file_is_certified(analyzer, file)
        || cache.conflicting_sources.contains(file)
        || cache
            .sources
            .get(file)
            .is_some_and(|entry| entry.coordinates().is_none())
    {
        return None;
    }
    let target_facts = if &seed.file == file {
        Arc::clone(&seed.facts)
    } else {
        Arc::clone(cache.procedure_owner_target_facts.get(file)?)
    };
    if !cache.procedure_owners.contains_key(file) {
        let owners = procedure_source_owners(
            crate::analyzer::common::language_for_file(file),
            &target_facts,
            &mut cache.procedure_owner_work,
        )?;
        cache
            .procedure_owners
            .insert(file.clone(), (Arc::clone(&target_facts), owners));
    }
    let (facts, owners) = cache.procedure_owners.get_mut(file)?;
    if !Arc::ptr_eq(facts, &target_facts) {
        if !cache.procedure_owner_work.charge(
            facts
                .source()
                .len()
                .saturating_add(target_facts.source().len())
                .saturating_add(facts.nodes().len())
                .saturating_add(target_facts.nodes().len())
                .saturating_add(facts.role_count())
                .saturating_add(target_facts.role_count())
                .saturating_add(facts.occurrence_role_count())
                .saturating_add(target_facts.occurrence_role_count()),
        ) {
            return None;
        }
        if facts.selection_digest() != target_facts.selection_digest() {
            return None;
        }
        *facts = target_facts;
    }
    owners.get(&(span.start, span.end)).cloned()
}

/// Hard cap on a stable semantic key, mirrored from the policy finding
/// identity validator. Keys over this limit are rejected there, which would
/// downgrade the finding to a weak anchor and mark the whole policy run
/// inconclusive, so the producer must stay within it.
fn canonical_ast_candidate(seed: &SeedMatch) -> Option<CodeQueryStableOwnerCandidate> {
    canonical_ast_candidate_for_node(seed, seed.fact_match.node)
}

fn canonical_ast_candidate_for_node(
    seed: &SeedMatch,
    node_id: u32,
) -> Option<CodeQueryStableOwnerCandidate> {
    canonical_ast_candidate_for_node_with_visit(seed.language, &seed.facts, node_id, |_| true)
}

fn canonical_ast_candidate_for_node_with_visit(
    language: Language,
    facts: &FileFacts,
    node_id: u32,
    visit: impl FnMut(&crate::analyzer::structural::facts::NormalizedNode) -> bool,
) -> Option<CodeQueryStableOwnerCandidate> {
    let semantic_key =
        brokk_bifrost_analysis::analyzer::structural::identity::canonical_ast_key_with_visit(
            facts, node_id, visit,
        )?;
    Some(CodeQueryStableOwnerCandidate::Derived {
        namespace: language.config_label().to_string(),
        derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
        semantic_key,
    })
}

#[derive(Default)]
struct QueryStepInstrumentation {
    rows_visited: usize,
    relation_expansions: usize,
    temporary_capacity_bytes_lower_bound: u64,
}
fn pipeline_expansion(value: PipelineValue) -> PipelineExpansion {
    pipeline_expansion_with_via(
        value,
        None,
        "every semantic query step produces a semantic value",
    )
}

fn parent_path_values<T>(
    mut tail: usize,
    depth: usize,
    mut value_and_parent: impl FnMut(usize) -> (T, Option<usize>),
) -> Vec<T> {
    let mut values = Vec::with_capacity(depth);
    loop {
        let (value, parent) = value_and_parent(tail);
        values.push(value);
        let Some(parent) = parent else {
            break;
        };
        tail = parent;
    }
    values.reverse();
    values
}

fn pipeline_expansion_with_via(
    value: PipelineValue,
    via: Option<PipelineVia>,
    expectation: &'static str,
) -> PipelineExpansion {
    let trace_value = pipeline_trace_value(&value).expect(expectation);
    PipelineExpansion {
        value,
        trace: vec![(trace_value, via)],
        call_path_evidence: None,
        budgeted: false,
    }
}

fn budgeted_declaration_expansion(declaration: DeclarationValue) -> PipelineExpansion {
    PipelineExpansion {
        value: PipelineValue::Declaration(declaration.clone()),
        trace: vec![(PipelineTraceValue::Declaration(declaration), None)],
        call_path_evidence: None,
        budgeted: true,
    }
}

fn pipeline_trace_value(value: &PipelineValue) -> Option<PipelineTraceValue> {
    match value {
        PipelineValue::Pair(_) => None,
        PipelineValue::StructuralMatch(seed) => {
            Some(PipelineTraceValue::StructuralMatch(seed.clone()))
        }
        PipelineValue::Declaration(declaration) => {
            Some(PipelineTraceValue::Declaration(declaration.clone()))
        }
        PipelineValue::Semantic(value) => Some(PipelineTraceValue::PreparedSemantic(Box::new(
            SemanticTraceSnapshot::of(value),
        ))),
        PipelineValue::File(file) => Some(PipelineTraceValue::File(file.clone())),
        PipelineValue::ReferenceSite(site) => Some(PipelineTraceValue::ReferenceSite(site.clone())),
        PipelineValue::CallSite(site) => Some(PipelineTraceValue::CallSite(site.clone())),
        PipelineValue::ExpressionSite(site) => {
            Some(PipelineTraceValue::ExpressionSite(site.clone()))
        }
        PipelineValue::JsxAttributeValue(value) => {
            Some(PipelineTraceValue::JsxAttributeValue(value.clone()))
        }
        PipelineValue::ReceiverAnalysis(value) => {
            Some(PipelineTraceValue::ReceiverAnalysis(value.clone()))
        }
        PipelineValue::MemberTargetAnalysis(value) => {
            Some(PipelineTraceValue::MemberTargetAnalysis(value.clone()))
        }
        PipelineValue::ReceiverOutcome(value) => {
            Some(PipelineTraceValue::ReceiverOutcome(value.clone()))
        }
        PipelineValue::ReceiverEvidence(value) => {
            Some(PipelineTraceValue::ReceiverEvidence(value.clone()))
        }
        PipelineValue::PointsToCandidate(value) => {
            Some(PipelineTraceValue::PointsToCandidate(value.clone()))
        }
        PipelineValue::FieldWriteValue(value) => {
            Some(PipelineTraceValue::FieldWriteValue(value.clone()))
        }
        PipelineValue::RuntimeKeyedReadValue(value) => {
            Some(PipelineTraceValue::RuntimeKeyedReadValue(value.clone()))
        }
        PipelineValue::CallShape(value) => Some(PipelineTraceValue::CallShape(value.clone())),
        PipelineValue::CallArgumentGroup(value) => {
            Some(PipelineTraceValue::CallArgumentGroup(value.clone()))
        }
        PipelineValue::CallArgument(value) => Some(PipelineTraceValue::CallArgument(value.clone())),
        PipelineValue::CallBinding(value) => Some(PipelineTraceValue::CallBinding(value.clone())),
        PipelineValue::CallEffect(value) => Some(PipelineTraceValue::CallEffect(value.clone())),
        PipelineValue::CallResultContract(value) => {
            Some(PipelineTraceValue::CallResultContract(value.clone()))
        }
        PipelineValue::CallResultObligation(value) => {
            Some(PipelineTraceValue::CallResultObligation(value.clone()))
        }
        PipelineValue::ResultSubjectUse(value) => {
            Some(PipelineTraceValue::ResultSubjectUse(value.clone()))
        }
        PipelineValue::ResultContractUse(value) => {
            Some(PipelineTraceValue::ResultContractUse(value.clone()))
        }
        PipelineValue::ResultContractFailureUse(value) => {
            Some(PipelineTraceValue::ResultContractFailureUse(value.clone()))
        }
        PipelineValue::NilnessOperation(value) => {
            Some(PipelineTraceValue::NilnessOperation(value.clone()))
        }
        PipelineValue::SwitchCoverage(value) => {
            Some(PipelineTraceValue::SwitchCoverage(value.clone()))
        }
        PipelineValue::AssignmentRelation(value) => {
            Some(PipelineTraceValue::AssignmentRelation(value.clone()))
        }
        PipelineValue::ClassSetRow(value) => Some(PipelineTraceValue::ClassSetRow(value.clone())),
        PipelineValue::AbsentMemberFinding(value) => {
            Some(PipelineTraceValue::AbsentMemberFinding(value.clone()))
        }
        PipelineValue::DetachedTaskTransfer(value) => {
            Some(PipelineTraceValue::DetachedTaskTransfer(value.clone()))
        }
        PipelineValue::ProcedureEffect(value) => {
            Some(PipelineTraceValue::ProcedureEffect(value.clone()))
        }
        PipelineValue::MemberSelection(value) => {
            Some(PipelineTraceValue::MemberSelection(value.clone()))
        }
        PipelineValue::Occurrence(value) => Some(PipelineTraceValue::Occurrence(value.clone())),
        PipelineValue::LexicalScope(value) => Some(PipelineTraceValue::LexicalScope(value.clone())),
        PipelineValue::Binding(value) => Some(PipelineTraceValue::Binding(value.clone())),
        PipelineValue::ResolutionCandidate(value) => {
            Some(PipelineTraceValue::ResolutionCandidate(value.clone()))
        }
        PipelineValue::CandidateHop(value) => Some(PipelineTraceValue::CandidateHop(value.clone())),
        PipelineValue::DispatchOutcome(value) => {
            Some(PipelineTraceValue::DispatchOutcome(value.clone()))
        }
        PipelineValue::DispatchTarget(value) => {
            Some(PipelineTraceValue::DispatchTarget(value.clone()))
        }
        PipelineValue::CallableSignature(value) => {
            Some(PipelineTraceValue::CallableSignature(value.clone()))
        }
        PipelineValue::LiteralOccurrence(value) => {
            Some(PipelineTraceValue::LiteralOccurrence(value.clone()))
        }
        PipelineValue::CallableMetrics(value) => {
            Some(PipelineTraceValue::CallableMetrics(value.clone()))
        }
        PipelineValue::CallableApplicability(value) => {
            Some(PipelineTraceValue::CallableApplicability(value.clone()))
        }
        PipelineValue::OverloadSelection(value) => {
            Some(PipelineTraceValue::OverloadSelection(value.clone()))
        }
        PipelineValue::SignatureParameter(value) => {
            Some(PipelineTraceValue::SignatureParameter(value.clone()))
        }
        PipelineValue::DecoratedParameter(value) => {
            Some(PipelineTraceValue::DecoratedParameter(value.clone()))
        }
        PipelineValue::MemberFamily(value) => Some(PipelineTraceValue::MemberFamily(value.clone())),
        PipelineValue::MemberFamilyEdge(value) => {
            Some(PipelineTraceValue::MemberFamilyEdge(value.clone()))
        }
        PipelineValue::PythonHierarchyFact(value) => {
            Some(PipelineTraceValue::PythonHierarchyFact(value.clone()))
        }
        PipelineValue::GenerationSite(value) => {
            Some(PipelineTraceValue::GenerationSite(value.clone()))
        }
        PipelineValue::Export(value) => Some(PipelineTraceValue::Export(value.clone())),
        PipelineValue::DeclarationState(value) => {
            Some(PipelineTraceValue::DeclarationState(value.clone()))
        }
        PipelineValue::StateEvent(value) => Some(PipelineTraceValue::StateEvent(value.clone())),
        PipelineValue::BindingInitializerCall(value) => {
            Some(PipelineTraceValue::BindingInitializerCall(value.clone()))
        }
        PipelineValue::FieldWrite(value) => Some(PipelineTraceValue::FieldWrite(value.clone())),
        PipelineValue::FieldRead(value) => Some(PipelineTraceValue::FieldRead(value.clone())),
        PipelineValue::FlowRelation(value) => Some(PipelineTraceValue::FlowRelation(value.clone())),
        PipelineValue::ControlRelation(value) => {
            Some(PipelineTraceValue::ControlRelation(value.clone()))
        }
        PipelineValue::BranchRelation(value) => {
            Some(PipelineTraceValue::BranchRelation(value.clone()))
        }
        PipelineValue::GuardedPath(value) => Some(PipelineTraceValue::GuardedPath(value.clone())),
        PipelineValue::ContractCase(value) => Some(PipelineTraceValue::ContractCase(value.clone())),
        PipelineValue::ValueTransfer(value) => {
            Some(PipelineTraceValue::ValueTransfer(value.clone()))
        }
        PipelineValue::LoopRelation(value) => Some(PipelineTraceValue::LoopRelation(value.clone())),
        PipelineValue::Directive(value) => Some(PipelineTraceValue::Directive(value.clone())),
        PipelineValue::CppExpression(value) => {
            Some(PipelineTraceValue::CppExpression(value.clone()))
        }
        PipelineValue::FailureHandlerState(value) => {
            Some(PipelineTraceValue::FailureHandlerState(value.clone()))
        }
        PipelineValue::StatementReachability(value) => {
            Some(PipelineTraceValue::StatementReachability(value.clone()))
        }
        PipelineValue::PendingCleanupFlow(value) => {
            Some(PipelineTraceValue::PendingCleanupFlow(value.clone()))
        }
        PipelineValue::PythonRuleFact(value) => {
            Some(PipelineTraceValue::PythonRuleFact(value.clone()))
        }
        PipelineValue::Guard(value) => Some(PipelineTraceValue::Guard(value.clone())),
        PipelineValue::LockHeld(value) => Some(PipelineTraceValue::LockHeld(value.clone())),
        PipelineValue::SourceSet(value) => Some(PipelineTraceValue::SourceSet(value.clone())),
        PipelineValue::BuildTarget(value) => Some(PipelineTraceValue::BuildTarget(value.clone())),
        PipelineValue::FileTargetOwnership(value) => {
            Some(PipelineTraceValue::FileTargetOwnership(value.clone()))
        }
        PipelineValue::TopologyEdge(value) => Some(PipelineTraceValue::TopologyEdge(value.clone())),
        PipelineValue::BuildConfiguration(value) => {
            Some(PipelineTraceValue::BuildConfiguration(value.clone()))
        }
        PipelineValue::RewritePath(value) => Some(PipelineTraceValue::RewritePath(value.clone())),
        PipelineValue::ReferenceEdge(value) => {
            Some(PipelineTraceValue::ReferenceEdge(value.clone()))
        }
        PipelineValue::QualifiedPath(value) => {
            Some(PipelineTraceValue::QualifiedPath(value.clone()))
        }
        PipelineValue::PathSegment(value) => Some(PipelineTraceValue::PathSegment(value.clone())),
        PipelineValue::DependencyEvidence(value) => {
            Some(PipelineTraceValue::DependencyEvidence(value.clone()))
        }
        PipelineValue::ConfigurationFact(value) => {
            Some(PipelineTraceValue::ConfigurationFact(value.clone()))
        }
        PipelineValue::CrossDomain(value) => Some(PipelineTraceValue::CrossDomain(value.clone())),
    }
}

#[cfg(test)]
mod proof_stop_diagnostic_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn refusal_grouping_preserves_whole_reserved_items() {
        use brokk_bifrost_core::bounded_output::{
            MAX_DIAGNOSTIC_MESSAGE_BYTES, bounded_diagnostic_items_reserving,
        };
        let first = format!(
            "call_bindings did not establish complete actual-to-formal coverage (dispatch outcome={}, coverage={}, target_count={}, binding coverage={})",
            "exceeded_budget",
            "exhaustive",
            usize::MAX,
            "unsupported"
        );
        let second = format!(
            "call_bindings established an exact declared target and actual-to-formal mapping, but exact selector proof remains unavailable (dispatch outcome={}, coverage={}, target_count={})",
            "exceeded_budget",
            "exhaustive",
            usize::MAX
        );
        let base = if first.len() > second.len() {
            first
        } else {
            second
        };
        assert_eq!(base.len() + 1, call_binding::REFUSAL_BASE_RESERVE);
        let items: Vec<_> = (0..1000).map(|i| format!("item-{i:04}")).collect();
        let label = bounded_diagnostic_items_reserving(
            call_binding::REFUSAL_BASE_RESERVE,
            format_args!("call-binding refusal: {items:?}"),
            format_args!("call-binding refusal: detail_kind=BindingDispatchReceiver"),
            items.iter(),
        );
        let retained = label.matches("\"item-").count();
        assert!(retained > 0 && retained < items.len());
        assert!(label.ends_with(&format!("], omitted_items={}", items.len() - retained)));
        let diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code":"semantic_analysis_partial", "impact":"incomplete", "incompleteness":"content",
            "language":"rust", "message":base,
            "related":[{"source":{"path":"main.rs","start_byte":0,"end_byte":1,
                "range":{"start_line":1,"end_line":1,"start_column":1,"end_column":2}},"label":label.as_str()}]
        })).unwrap();
        let result = merge_refused_sites(vec![diagnostic]);
        assert_eq!(result[0].message.as_str(), format!("{base}\n{label}"));
        assert!(result[0].message.len() <= MAX_DIAGNOSTIC_MESSAGE_BYTES);
    }

    #[test]
    fn refusal_grouping_keeps_cut_messages_distinct_and_deterministic() {
        let make = |reason: &str| {
            let mut diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
                "code":"semantic_analysis_partial", "impact":"incomplete", "incompleteness":"content",
                "language":"rust", "message":"placeholder"
            })).unwrap();
            let base = "x".repeat(brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
            diagnostic.message =
                brokk_bifrost_core::bounded_prose!("{base}\ncall-binding refusal: {reason}");
            diagnostic
        };
        let input = vec![make("left"), make("right")];
        assert!(!input[0].message.contains("\ncall-binding refusal:"));
        let first = merge_refused_sites(input.clone());
        let second = merge_refused_sites(input);
        assert_eq!(first.len(), 2);
        assert_ne!(first[0].message, first[1].message);
        assert_eq!(
            serde_json::to_value(first).unwrap(),
            serde_json::to_value(second).unwrap()
        );
    }

    #[test]
    #[hardwon("#12936: refusal grouping attributed both operands to the first branch")]
    fn refusal_groups_preserve_branch_provenance() {
        let make = |branch, offset| {
            serde_json::from_value::<CodeQueryDiagnostic>(serde_json::json!({
                "code":"semantic_analysis_partial", "impact":"incomplete", "incompleteness":"content",
                "language":"rust", "branch":[branch],
                "message":"call_bindings incomplete\ncall-binding refusal: CalleeUnresolved",
                "source":{"path":"main.rs","start_byte":offset,"end_byte":offset+1,
                    "range":{"start_line":1,"end_line":1,"start_column":offset+1,"end_column":offset+2}}
            })).unwrap()
        };
        let result = merge_refused_sites(vec![make(1, 8), make(0, 2), make(0, 0)]);
        assert_eq!(result.len(), 2);
        let first = result
            .iter()
            .find(|diagnostic| diagnostic.branch == [0])
            .unwrap();
        assert_eq!(first.source.as_ref().unwrap().start_byte, 0);
        assert_eq!(first.related.len(), 1);
        assert_eq!(first.related[0].source.start_byte, 2);
        let second = result
            .iter()
            .find(|diagnostic| diagnostic.branch == [1])
            .unwrap();
        assert_eq!(second.source.as_ref().unwrap().start_byte, 8);
        assert!(second.related.is_empty());
    }

    #[test]
    #[hardwon(
        "#15246: the first displayed call refusal site cannot stand for every diagnostic origin"
    )]
    fn refusal_groups_retain_origins_when_later_site_sorts_first() {
        let make = |path: &str| {
            let mut diagnostic: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
                "code": "semantic_analysis_partial", "impact": "incomplete",
                "incompleteness": "content", "language": "python",
                "message": "call_bindings incomplete\ncall-binding refusal: CalleeUnresolved",
                "source": {"path": path, "start_byte": 0, "end_byte": 1,
                    "range": {"start_line": 1, "end_line": 1, "start_column": 1, "end_column": 2}}
            }))
            .unwrap();
            diagnostic.set_origin_paths(DiagnosticOriginPaths::single_portable_path(path));
            diagnostic
        };
        let diagnostics = normalize_query_diagnostics(vec![make("src/f.py"), make("g.py")]);
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected one merged refusal: {diagnostics:?}");
        };
        assert_eq!(diagnostic.source.as_ref().unwrap().path, "g.py");
        assert_eq!(
            diagnostic.origin_paths(),
            &DiagnosticOriginPaths::Files(["g.py".to_owned(), "src/f.py".to_owned()].into())
        );
    }

    #[test]
    #[hardwon("#15246: merge and matching must preserve safe file and language-family attribution")]
    fn diagnostic_origin_paths_merge_and_match_findings() {
        use DiagnosticLanguageFamily::{JsTs, Jvm, Python};
        use DiagnosticOriginPaths::{Global, LanguageFamily};

        let mut files = DiagnosticOriginPaths::single_portable_path("a.py");
        files.merge(&DiagnosticOriginPaths::single_portable_path("b.py"));
        assert!(files.matches_finding("a.py", Some(Language::Python)));
        assert!(files.matches_finding("b.py", None));
        assert!(!files.matches_finding("c.py", Some(Language::Python)));
        let mut with_global = files.clone();
        with_global.merge(&Global);
        assert_eq!(with_global, Global);
        with_global.merge(&files);
        assert_eq!(with_global, Global);
        files.merge(&LanguageFamily(Python));
        assert_eq!(files, Global);

        let mut family = LanguageFamily(JsTs);
        family.merge(&LanguageFamily(JsTs));
        assert_eq!(family, LanguageFamily(JsTs));
        assert!(family.matches_finding("app.js", Some(Language::JavaScript)));
        assert!(family.matches_finding("app.ts", Some(Language::TypeScript)));
        family.merge(&LanguageFamily(Jvm));
        assert_eq!(family, Global);
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            assert!(LanguageFamily(Jvm).matches_finding("source", Some(language)));
        }
        assert!(LanguageFamily(Python).matches_finding("a.py", Some(Language::Python)));
        assert!(LanguageFamily(Python).matches_finding("unknown", None));
        assert!(!LanguageFamily(Python).matches_finding("main.rs", Some(Language::Rust)));
        let mut python = LanguageFamily(Python);
        python.merge(&DiagnosticOriginPaths::single_portable_path("a.py"));
        assert_eq!(python, Global);
    }

    #[test]
    #[hardwon("#12936: repeatedly sorting accumulated refusal sites made grouping quadratic")]
    fn many_refused_sites_merge_once_in_stable_order() {
        let prototype: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "semantic_analysis_partial", "impact": "incomplete",
            "incompleteness": "content", "language": "rust",
            "message": "call_bindings incomplete\ncall-binding refusal: CalleeUnresolved",
            "source": {"path": "main.rs", "start_byte": 0, "end_byte": 1,
                "range": {"start_line": 1, "end_line": 1, "start_column": 1, "end_column": 2}}
        }))
        .unwrap();
        let mut diagnostics = Vec::new();
        for offset in (0..8192).rev() {
            let mut diagnostic = prototype.clone();
            let source = diagnostic.source.as_mut().unwrap();
            source.start_byte = offset;
            source.end_byte = offset + 1;
            source.range.start_column = offset + 1;
            source.range.end_column = offset + 2;
            diagnostic.refusal_sites.insert(format!("site-{offset}"));
            // Overlapping branches and reused units can repeat the same site.
            diagnostics.push(diagnostic.clone());
            diagnostics.push(diagnostic);
        }
        let reversed = diagnostics.iter().rev().cloned().collect();
        let merged = merge_refused_sites(diagnostics);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].source.as_ref().unwrap().start_byte, 0);
        assert_eq!(merged[0].related.len(), 8191);
        assert_eq!(merged[0].refusal_sites.len(), 8192);
        for (index, related) in merged[0].related.iter().enumerate() {
            assert_eq!(related.source.start_byte, index + 1);
        }
        let repeated = merge_refused_sites(reversed);
        assert_eq!(merged, repeated);
        assert_eq!(merged[0].refusal_sites, repeated[0].refusal_sites);
    }

    #[test]
    #[hardwon("#16026: normalization must retain every undecided actual and loss signal")]
    fn duplicate_diagnostics_merge_undecided_call_evidence_and_refuse_reuse() {
        use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};
        use std::hash::{Hash, Hasher};

        let prototype: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "semantic_analysis_partial", "impact": "incomplete",
            "incompleteness": "content", "language": "rust",
            "message": "undecided call argument"
        }))
        .unwrap();
        let site = |id: &str, start| UndecidedCallSite {
            source_identity: Some(crate::analyzer::semantic::ContentIdentity::hash_bytes(
                b"source",
            )),
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                "main.rs",
            ),
            call_range: (10, 30),
            actual_range: Some((start, start + 1)),
            actual_id: Some(id.to_owned()),
        };
        let first_site = site("a", 12);
        let second_site = site("b", 16);
        let mut first = prototype.clone();
        let budget = ExecutionMemoryBudget::unlimited();
        first.undecided_call_sites = UndecidedCallSites::freeze(
            BTreeSet::from([first_site.clone()]),
            false,
            MemoryReservation::new(budget.clone()),
            budget.clone(),
        );
        let mut second = prototype.clone();
        second.undecided_call_sites = UndecidedCallSites::freeze(
            BTreeSet::from([second_site.clone()]),
            false,
            MemoryReservation::new(budget.clone()),
            budget.clone(),
        );
        second.undecided_call_sites.lost_sites = true;
        let hash = |diagnostic: &CodeQueryDiagnostic| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            diagnostic.hash(&mut hasher);
            hasher.finish()
        };
        assert_eq!(first, second);
        assert_eq!(hash(&first), hash(&second));
        assert!(prototype.reuse_verdict().is_content());
        assert!(!first.reuse_verdict().is_content());
        let mut lost_only = prototype.clone();
        lost_only.undecided_call_sites.lost_sites = true;
        assert!(!lost_only.reuse_verdict().is_content());

        let mut separate = prototype.clone();
        separate.branch = vec![1];
        let merged = normalize_query_diagnostics(vec![first.clone(), second.clone(), separate]);
        assert_eq!(
            merged.len(),
            2,
            "different branches keep distinct identities"
        );
        let combined = merged.iter().find(|item| item.branch.is_empty()).unwrap();
        assert_eq!(
            combined.undecided_call_sites.sites(),
            &std::collections::BTreeSet::from([first_site, second_site])
        );
        assert!(combined.undecided_call_sites.lost_sites);
        assert!(!combined.reuse_verdict().is_content());
        let reversed = normalize_query_diagnostics(vec![second, first]);
        assert_eq!(reversed.len(), 1);
        assert_eq!(
            reversed[0].undecided_call_sites,
            combined.undecided_call_sites
        );
    }

    #[test]
    fn witness_merge_denial_publishes_budget_cause_without_erasing_content() {
        use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};
        let budget = ExecutionMemoryBudget::new(0, None);
        let site = |start| UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                "main.rs",
            ),
            call_range: (start, start + 8),
            actual_range: Some((start + 2, start + 3)),
            actual_id: Some(format!("a{start}")),
        };
        let prototype = |message: &str| -> CodeQueryDiagnostic {
            serde_json::from_value(serde_json::json!({
                "code": "semantic_analysis_partial", "impact": "incomplete",
                "incompleteness": "content", "language": "rust", "message": message
            }))
            .unwrap()
        };
        let carrier = |start| {
            UndecidedCallSites::freeze(
                BTreeSet::from([site(start)]),
                false,
                MemoryReservation::new(budget.clone()),
                budget.clone(),
            )
        };
        for refusal in [false, true] {
            let message = if refusal {
                "incomplete\ncall-binding refusal: CalleeUnresolved"
            } else {
                "undecided argument"
            };
            let mut first = prototype(message);
            first.undecided_call_sites = carrier(10);
            let mut second = prototype(message);
            second.undecided_call_sites = carrier(30);
            let mut cancelled = prototype(message);
            cancelled.incompleteness =
                Incompleteness::Operational(DerivationExecutionCause::Cancelled);
            // Keeping the originals live makes both incoming carriers shared,
            // so the merge must reserve a copy instead of moving owned grants.
            let normalized =
                normalize_query_diagnostics(vec![first.clone(), second.clone(), cancelled]);
            assert_eq!(
                first.undecided_call_sites.sites(),
                &BTreeSet::from([site(10)])
            );
            assert_eq!(
                second.undecided_call_sites.sites(),
                &BTreeSet::from([site(30)])
            );
            assert!(!first.undecided_call_sites.lost_sites);
            assert!(!second.undecided_call_sites.lost_sites);
            assert!(normalized.iter().any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Cancelled)));
            assert!(
                normalized
                    .iter()
                    .any(|d| d.incompleteness == Incompleteness::Content
                        && d.undecided_call_sites.lost_sites),
                "{normalized:?}"
            );
            let budget_diagnostic = normalized
                .iter()
                .find(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
                .expect("merge denial must be published");
            assert!(budget_diagnostic.incompleteness_inventory().any(
                |cause| cause == Incompleteness::Operational(DerivationExecutionCause::Budget)
            ));
            let wire = serde_json::to_value(budget_diagnostic).unwrap();
            assert_eq!(wire["incompleteness"]["operational"], "budget");
        }
    }

    #[test]
    fn witness_capacity_loss_does_not_publish_budget_cause() {
        use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};
        let budget = ExecutionMemoryBudget::new(0, None);
        let site = |start| UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                "main.rs",
            ),
            call_range: (start, start + 1),
            actual_range: None,
            actual_id: None,
        };
        let prototype: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "semantic_analysis_partial", "impact": "incomplete",
            "incompleteness": "content", "language": "rust", "message": "undecided argument"
        }))
        .unwrap();
        let mut first = prototype.clone();
        first.undecided_call_sites = UndecidedCallSites::freeze(
            (0..UndecidedCallSites::CAPACITY).map(site).collect(),
            false,
            MemoryReservation::new(budget.clone()),
            budget.clone(),
        );
        let mut second = prototype;
        second.undecided_call_sites = UndecidedCallSites::freeze(
            BTreeSet::from([site(UndecidedCallSites::CAPACITY)]),
            false,
            MemoryReservation::new(budget.clone()),
            budget,
        );
        let normalized = normalize_query_diagnostics(vec![first, second]);
        assert_eq!(normalized.len(), 1);
        assert!(normalized[0].undecided_call_sites.lost_sites);
        assert_eq!(normalized[0].incompleteness, Incompleteness::Content);
        assert!(
            !normalized.iter().any(|d| d.incompleteness_inventory().any(
                |cause| cause == Incompleteness::Operational(DerivationExecutionCause::Budget)
            ))
        );
    }

    #[test]
    #[hardwon("#16026: refusal grouping must retain undecided call evidence")]
    fn refused_site_grouping_preserves_undecided_call_evidence() {
        use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};

        let prototype: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "semantic_analysis_partial", "impact": "incomplete",
            "incompleteness": "content", "language": "rust",
            "message": "call_bindings incomplete\ncall-binding refusal: CalleeUnresolved"
        }))
        .unwrap();
        let budget = ExecutionMemoryBudget::unlimited();
        let mut first = prototype.clone();
        let first_site = UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                "main.rs",
            ),
            call_range: (1, 8),
            actual_range: Some((3, 4)),
            actual_id: Some("first".to_owned()),
        };
        first.undecided_call_sites = UndecidedCallSites::freeze(
            BTreeSet::from([first_site]),
            false,
            MemoryReservation::new(budget.clone()),
            budget.clone(),
        );
        let mut second = prototype;
        let second_site = UndecidedCallSite {
            source_identity: None,
            file: ProjectFile::new(
                brokk_bifrost_core::test_support::absolute_test_root("workspace"),
                "main.rs",
            ),
            call_range: (10, 18),
            actual_range: Some((12, 13)),
            actual_id: Some("second".to_owned()),
        };
        second.undecided_call_sites = UndecidedCallSites::freeze(
            BTreeSet::from([second_site]),
            false,
            MemoryReservation::new(budget.clone()),
            budget.clone(),
        );
        second.undecided_call_sites.lost_sites = true;
        let merged = merge_refused_sites(vec![first, second]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].undecided_call_sites.sites().len(), 2);
        assert!(merged[0].undecided_call_sites.lost_sites);
        assert!(!merged[0].reuse_verdict().is_content());
    }

    #[test]
    #[hardwon(
        "#15952: clearing withheld paths must retain native file grouping and admitted evidence"
    )]
    fn selector_diagnostics_preserve_file_groups_and_owned_grants() {
        use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};

        let prototype: CodeQueryDiagnostic = serde_json::from_value(serde_json::json!({
            "code": "call_binding_selector_rejected", "impact": "incomplete",
            "incompleteness": "content", "language": "workspace",
            "message": "call_argument has undecided candidates"
        }))
        .unwrap();
        let files = 120usize;
        let budget = ExecutionMemoryBudget::new(files * 3, None);
        let mut input = Vec::new();
        for file_index in 0..files {
            for offset in 0..3 {
                let mut diagnostic = prototype.clone();
                let file = ProjectFile::new(
                    brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                    format!("file-{file_index:03}.py"),
                );
                let site = UndecidedCallSite {
                    source_identity: None,
                    file,
                    call_range: (offset, offset + 1),
                    actual_range: Some((offset, offset + 1)),
                    actual_id: Some(offset.to_string()),
                };
                diagnostic.undecided_call_sites = UndecidedCallSites::freeze(
                    [site].into(),
                    false,
                    budget.try_reserve(1).unwrap(),
                    budget.clone(),
                );
                // A downstream non-row-local operator clears this attribution.
                diagnostic.withheld_rows_path = None;
                diagnostic.step_index = Some(4);
                input.push(diagnostic);
            }
        }
        let merged = normalize_query_diagnostics(input);
        assert_eq!(merged.len(), files);
        for diagnostic in &merged {
            assert_eq!(diagnostic.undecided_call_sites.sites().len(), 3);
            assert!(!diagnostic.undecided_call_sites.lost_sites);
            assert!(diagnostic.withheld_rows_path.is_none());
        }
        let mut other_step = merged[0].clone();
        other_step.step_index = Some(5);
        assert_eq!(
            normalize_query_diagnostics(vec![merged[0].clone(), other_step]).len(),
            2
        );
        assert_eq!(budget.local_live_bytes(), files * 3);
        drop(merged);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[hardwon("#11145: cancelled proof stops lost the public cancellation diagnostic")]
    fn proof_stop_diagnostic_preserves_operational_channel() {
        for (cause, expected) in [
            (
                DerivationExecutionCause::Cancelled,
                CodeQueryDiagnosticCode::Cancelled,
            ),
            (
                DerivationExecutionCause::Budget,
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            ),
        ] {
            let mut diagnostics = Vec::new();
            fold_query_read_incompleteness(
                &mut diagnostics,
                [QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable, cause),
                    scope: QueryReadIncomplete::GLOBAL_STOP,
                }],
            );
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].code, expected);
        }
    }

    #[test]
    #[hardwon(
        "#14377: terminal pack-activation failure folded as generic semantic_analysis_partial or emitted synthetic pending"
    )]
    fn terminal_pack_activation_failure_folds_once_without_synthetic_pending() {
        use brokk_bifrost_analysis::analyzer::SemanticEvidenceUnavailableCause;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            SemanticModelActivationRead, SemanticModelOverlayStatus,
        };

        let cause = "workspace semantic-pack activation failed: rejected-array-nullable.json";
        let gap = QueryReadIncomplete::SemanticEvidenceUnavailable(
            SemanticEvidenceUnavailableCause::PackActivationFailed(cause.into()),
        );
        let mut diagnostics = Vec::new();
        fold_query_read_incompleteness(&mut diagnostics, [gap.clone(), gap]);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert_eq!(
            diagnostics[0].code,
            CodeQueryDiagnosticCode::SemanticPackActivationFailed
        );
        assert_eq!(
            diagnostics[0].incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Provider)
        );
        assert_eq!(
            diagnostics[0].message,
            brokk_bifrost_core::bounded_prose!(
                "semantic-pack activation failed, so this answer can be missing rows or read unknown wherever it needed a semantic model, including models unrelated to the failure: {cause}"
            )
        );

        let mut detail_diagnostics = Vec::new();
        fold_query_read_incompleteness(
            &mut detail_diagnostics,
            [QueryReadIncomplete::SemanticEvidenceUnavailable(
                "incomplete owner hierarchy".into(),
            )],
        );
        assert_eq!(detail_diagnostics.len(), 1);
        assert_eq!(
            detail_diagnostics[0].code,
            CodeQueryDiagnosticCode::SemanticAnalysisPartial
        );
        assert_eq!(detail_diagnostics[0].message, "incomplete owner hierarchy");

        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("Probe.cs");
        std::fs::write(
            &file,
            "class C { void M(System.Xml.XmlReaderSettings s) { var x = s.XmlResolver; } }\n",
        )
        .unwrap();
        let project: Arc<dyn brokk_bifrost_analysis::analyzer::Project> = Arc::new(
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(
                root.path().canonicalize().unwrap(),
            )
            .unwrap(),
        );
        let workspace =
            brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer::build_ephemeral_footgun(
                project,
                brokk_bifrost_analysis::analyzer::AnalyzerConfig::default(),
            )
            .unwrap();
        let unavailable_read = SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::Unavailable {
                reason: cause.to_owned(),
                budget: None,
            },
        );
        let query =
            crate::query::CodeQuery::from_sexp("(language csharp (member-targets (field_access)))")
                .unwrap();
        let result = {
            let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_activation_read(
                workspace.analyzer(),
                unavailable_read,
            );
            execute_code_query_detailed_eager_index_workspace(
                &workspace,
                SemanticFlowResources::from_workspace_state(
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                ),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
            )
        };
        let codes: Vec<_> = result.result.diagnostics.iter().map(|d| d.code()).collect();
        assert_eq!(
            codes,
            vec![CodeQueryDiagnosticCode::SemanticPackActivationFailed],
            "RQL must emit activation_failed exactly once with no synthetic pending: {:?}",
            result.result.diagnostics
        );
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15244: inline value variants inflated every retained row and trace slot"
)]
fn pipeline_row_layout_stays_compact() {
    use std::mem::size_of;
    eprintln!(
        "PipelineRow={} PipelineValue={} PipelineTrace={} PipelineTraceStep={} PipelineTraceValue={} QueryStep={}",
        size_of::<PipelineRow>(),
        size_of::<PipelineValue>(),
        size_of::<PipelineTrace>(),
        size_of::<PipelineTraceStep>(),
        size_of::<PipelineTraceValue>(),
        size_of::<QueryStep>()
    );
    assert!(size_of::<PipelineRow>() <= 256);
    assert!(size_of::<PipelineValue>() <= 160);
    assert!(size_of::<PipelineTrace>() <= 80);
    assert!(size_of::<PipelineTraceStep>() <= 160);
    assert!(size_of::<PipelineTraceValue>() <= 160);
}

pub use brokk_bifrost_rql_api::structural::search::guards::{
    GuardRemovalVocabularyRegistry, MatchGuardBindingSource,
};

pub use brokk_bifrost_rql_api::structural::search::query_plan_has_bounded_call_step;

use reached_sinks::ReachedSinkSitesExt;

#[cfg(test)]
mod rendered_output_budget_tests {
    use super::*;

    #[test]
    fn output_refusal_is_bounded_reported_and_released() {
        let budget = ExecutionMemoryBudget::new(MAX_RENDERED_OUTPUT_BYTES * 2, None);
        let mut reservation = MemoryReservation::new(budget.clone());
        let mut seed_cache = SeedMemo::default();
        reserve_rendered_output_bytes(
            Some(MAX_RENDERED_OUTPUT_BYTES),
            &mut seed_cache,
            &mut reservation,
            MAX_RENDERED_OUTPUT_BYTES,
        )
        .unwrap();
        let exceeded = reserve_rendered_output_bytes(
            Some(MAX_RENDERED_OUTPUT_BYTES),
            &mut seed_cache,
            &mut reservation,
            usize::MAX,
        )
        .unwrap_err();
        assert_eq!(reservation.bytes(), MAX_RENDERED_OUTPUT_BYTES);
        let mut diagnostics = Vec::new();
        push_memory_budget_diagnostic(&mut diagnostics, exceeded, "result_rendering");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].code,
            CodeQueryDiagnosticCode::PipelineBudgetExhausted
        );
        assert_eq!(
            diagnostics[0].exhausted_roots[0].stage.as_deref(),
            Some("result_rendering")
        );
        drop(reservation);
        assert_eq!(budget.local_live_bytes(), 0);
    }
}

/// #14874: a workspace request must carry its own deadline on the query scope
/// it installs, so analyzer reads that cannot take a token observe it.
#[cfg(test)]
mod ambient_query_cancellation_tests {
    use super::tests::inline_project::InlineTestProject;
    use super::*;
    use serde_json::json;

    thread_local! {
        static OBSERVED_CANCELLATION: std::cell::RefCell<Option<Option<CancellationToken>>> =
            const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn workspace_request_installs_the_operations_cancellation_on_its_scope() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def selected():\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let flow = brokk_bifrost_flow_lib::engine::FlowWorkspaceState::new();
        let query =
            CodeQuery::from_json(&json!({"match": {"kind": "function"}})).expect("function query");
        let token = CancellationToken::new();
        WORKSPACE_REQUEST_CANCELLATION_PROBE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|| {
                OBSERVED_CANCELLATION.with(|observed| {
                    *observed.borrow_mut() = Some(
                        brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation(),
                    );
                });
            }));
        });
        let response = execute_workspace_request_with_cancellation(
            &workspace,
            &flow,
            &query,
            CodeQueryExecutionLimits::default(),
            &token,
        );
        let observed = OBSERVED_CANCELLATION
            .with(|observed| observed.borrow_mut().take())
            .expect("the workspace request ran the probe");
        let observed = observed.expect("the request scope exposes its deadline");
        assert!(!observed.is_cancelled());
        // The observed handle is the caller's token: cancelling it is visible
        // to every read that consults the ambient deadline (#14874).
        token.cancel();
        assert!(observed.is_cancelled());
        let result = response.result().expect("the query executes");
        assert_eq!(result.results.len(), 1, "{result:?}");
    }
}

#[cfg(test)]
mod gap_site_projection_tests {
    use super::*;

    #[test]
    fn reference_scan_gap_sample_replays_once_per_scan_key() {
        let temp = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(temp.path().to_path_buf(), "site.rs");
        let key = GapSiteMemoKey::ReferenceOutbound(file);
        let outer = GapCapture::enter(true);
        let fill = GapSiteCapture::enter();
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable,
            GapSite::site(
                WorkspaceRelativePath::new("site.rs").unwrap(),
                None,
                "Indexed source snapshot is unavailable",
            ),
        );
        let sample = fill.finish();
        assert!(
            outer.gap_sites().is_empty(),
            "memo fill must not leak into the enclosing capture"
        );
        let shared_sample = Arc::new(sample.clone());
        let mut memo = std::collections::HashMap::new();
        memo.insert(
            0,
            CachedReferenceScan {
                gap_sites: Arc::clone(&shared_sample),
                ..Default::default()
            },
        );
        let mut diagnostics = Vec::new();
        memo.get(&0)
            .unwrap()
            .replay_diagnostics(key.clone(), &mut diagnostics);
        memo.get(&0)
            .unwrap()
            .replay_diagnostics(key, &mut diagnostics);
        let mut combined = GapSiteContributions::default();
        for (key, sample) in outer.memo_gap_sites() {
            assert!(Arc::ptr_eq(&sample, &shared_sample));
            combined.add_memo(key, sample);
        }
        assert_eq!(combined.into_sample(), sample);
    }

    #[test]
    fn same_seed_coalescing_is_independent_of_arm_order() {
        let mut low = GapSiteAccumulator::default();
        low.record(
            CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            Some(GapSite::run("one")),
        );
        let mut high = low.clone();
        high.record(
            CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete,
            Some(GapSite::run("two")),
        );
        let mut first = GapSiteContributions::default();
        first.add_seed("empty".into(), GapSiteAccumulator::default());
        assert!(first.seeds.is_empty(), "empty producers retain no identity");
        first.add_seed("seed".into(), low.clone());
        first.add_seed("seed".into(), high.clone());
        let mut reverse = GapSiteContributions::default();
        reverse.add_seed("seed".into(), high.clone());
        reverse.add_seed("seed".into(), low);
        assert_eq!(first.into_sample(), high);
        assert_eq!(reverse.into_sample(), high);
    }

    #[test]
    fn qualifying_survivors_match_after_diagnostic_replay() {
        let mut diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::QualifyingTypeUnresolved,
            Incompleteness::Content,
            "python",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("unresolved"),
            Vec::new(),
        );
        diagnostic.source = Some(CodeQuerySourceSpan {
            path: "src/a.py".into(),
            range: CodeQueryRange {
                start_line: 2,
                start_column: 1,
                end_line: 3,
                end_column: 1,
            },
            start_byte: 4,
            end_byte: 10,
        });
        let cold = vec![diagnostic.clone(), diagnostic];
        let replay: Vec<CodeQueryDiagnostic> =
            serde_json::from_str(&serde_json::to_string(&cold).unwrap()).unwrap();
        let mut a = GapSiteAccumulator::default();
        let mut b = GapSiteAccumulator::default();
        append_qualifying_gap_sites(&mut a, &cold);
        append_qualifying_gap_sites(&mut b, &replay);
        assert_eq!(a.select(32), b.select(32));
        let (items, omitted) = a.select(32);
        assert_eq!(omitted, 0);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].occurrences, 1);
        assert!(
            matches!(&items[0].site, GapSite::Site { location: Some(location), .. } if location.start_line == Some(2) && location.end_line == Some(2))
        );
    }
}
