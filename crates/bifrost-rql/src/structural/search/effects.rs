//! Pipeline execution for the `call_effects` and `procedure_effects` steps
//! (issue #2437, slice 2).
//!
//! Both steps consume the analyzer's existing dispatch and active model answers.
//! Native Rust and Go procedure effects use the shared execution composition
//! search, with invocation ownership from validated semantic IR. That route
//! preserves producer coverage, including uncertainty on retained named arms.
//!
//! Other languages retain the existing graph acquisition and solver:
//!
//! - the callee set of a call site is
//!   [`crate::structural::search::semantic::SemanticQueryContext::dispatch_at_source_with_cause`],
//!   the exact answer the `dispatch_outcome` and `dispatch_target` rows
//!   publish, so an effect row's proof is copied rather than re-derived. The
//!   existing path's coverage reinterpretation is under audit in #8971 and is
//!   not used by the native execution client;
//! - the call sites of a procedure are the facts arena's own call nodes inside
//!   the declaration's range, the same nodes `call_shape` derives from, so an
//!   effect row's `site_id` is literally a `call_shape` row id; and
//! - the effect declarations are the activated semantic-model set the analyzer
//!   already publishes ([`IAnalyzer::active_semantic_models`]), selected by the
//!   canonical `(language, owner, member, receiver, arity)` identity issue
//!   #1978 introduced for data-flow summaries.
//!
//! The algebra over those inputs — certainty meets, timing joins, coverage
//! degradation, the bounded fixpoint — lives in
//! [`crate::analyzer::usages::effects`] and is unit-tested without a workspace.

mod compose;

use super::dispatch::{DispatchBoundaryClass, DispatchCompleteness, DispatchProof};
use super::flow_state::projection_incompleteness;
use super::*;
use crate::analyzer::semantic_model::overlay::{
    ModelMembersState, ModelOwnerAnswer, ModelProvider, ModelProviderSelection, ModelSymbolRef,
    ModelTypeOwnerAnswer, SelectedModelResult,
};
use crate::analyzer::semantic_model::{
    SemanticModelSymbolKind, TypeRef, Visibility, target_needs_override_claim,
};
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};

use crate::analyzer::CallResultUse;
use crate::analyzer::CallResultUseOpenReason;
use crate::analyzer::CallResultUseSite;
use crate::analyzer::JavaCallResultUse;
use crate::analyzer::JavaCallResultUseOpen;
use crate::analyzer::JavaCallResultUseRelationIndex;
use crate::analyzer::NativeResultObligationBasis;
use crate::analyzer::RustNativeObligationProof;
use crate::analyzer::semantic::{
    ArgumentDomain, BackingStoreOffset, CallArgumentExpansion, CallInvocationMode, CallSiteHandle,
    CallableReferenceKind, CallableTarget, CallableTargetResolution, CallerReceiverBinding,
    CaptureMode, CaptureSource, ContentIdentity, GuardPredicate, MemoryAccessKind,
    MemoryLocationKind, SemanticCapability, SemanticEffect, SemanticGapDischarge,
    SemanticGapImpact, SemanticGapSubject, SemanticLocator, SemanticValueKind,
    SynchronizationPayload, ValueFlowKind, ValueUseKind,
};
use crate::analyzer::semantic::{
    ExactExternalProcedureTarget, LengthDelimitedDigest, SemanticLanguage,
    UnmaterializedExternalTarget,
};
use crate::analyzer::semantic_model::{
    CompiledConditionalIndirectWrite, CompiledConditionalResultRefinement,
    CompiledIndirectWriteTarget, CompiledNormalReturnRefinement, CompiledOperationPrecondition,
    CompiledPredicateProofEffect, CompiledProcedureTarget, CompiledResultContract,
    CompiledResultMemberContract, CompiledResultPredicate, CompiledResultUseObligation,
    CompiledSummaryInput, Completeness, ProcedureSummaryDeclarationKey,
    ResolvedActiveSemanticModels, ResultUseObligationKind, ReviewedBuiltinReceiverAssumption,
    ReviewedObligationBasis, ReviewedObligationTarget, SemanticModelActivationEvidence,
    SemanticModelMatchDisposition, SemanticModelOverlay,
};
use crate::analyzer::usages::CallRelationLimits;
use crate::analyzer::usages::call_shape::{call_shape_for_call, call_shapes_in_file};
use crate::analyzer::usages::effects::{
    ArmLookup, BoundDeclaredEffect, CallEffectArm, CallEffectReport, CallEffectSiteStatus,
    EffectCertainty, EffectCoverage, EffectGraph, EffectGraphEdge, EffectGraphProcedure,
    EffectNodeBasis, EffectProof, EffectReason, ModeledCallApplication, ModeledCallTargetCoverage,
    ModeledCallTargetLookup, ModeledProcedureKey, NativeCallTargetLookup, ProcedureEffectBudget,
    ProcedureEffectReport, call_effect_report, modeled_call_targets_for_shapes,
    modeled_procedure_key_for_unit, native_call_targets_for_shapes, summarize_procedure_effects,
};
use brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey;
use brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey;

use crate::structural::NormalizedKind;
use crate::structural::flow_state::{FlowStateIncompleteReason, GuardDominanceAnswer};
use brokk_bifrost_core::analyzer::cpp_facts::CppNativeObligationProof;
use brokk_bifrost_core::analyzer::model::{CallableArity, SignatureMetadata};
use brokk_bifrost_core::analyzer::structural::callable::{ArgumentListKind, CallKind};
use brokk_bifrost_core::analyzer::structural::flow_state::{
    FlowCertainty, FlowRelation, FlowStateAxis, StateEventClass,
};
use brokk_bifrost_core::analyzer::structural::native_obligation::NativeResultObligation;

/// An analyzer without a mounted C/C++ provider leaves the proof open.
fn cpp_native_result_obligation(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    result_ordinal: u32,
) -> CppNativeObligationProof {
    analyzer
        .cpp_native_result_obligation(analyzer, target, result_ordinal)
        .unwrap_or(CppNativeObligationProof::Open("native_cpp_analyzer"))
}

/// How many call nodes one procedure body contributes to the reachable call
/// graph before the walk reports itself truncated.
const MAX_CALL_SITES_PER_PROCEDURE: usize = 512;

/// Native C/C++ B4 rows are processed in one file window. Keep the
/// declaration projection bounded even if a malformed structural result
/// repeats ranges.
const MAX_NATIVE_CPP_DISPATCH_CACHE: usize = 2048;

/// Keep native C/C++ target projections available across repeated policy
/// branches in one query. The explicit bound keeps this query-local cache
/// from growing with the workspace while allowing a C and C++ branch that
/// canonicalize to the same analyzer language to share its file work.
const MAX_NATIVE_CPP_DISPATCH_QUERY_CACHE: usize = 32_768;

fn is_cpp_native_file(file: &ProjectFile) -> bool {
    crate::analyzer::common::language_for_file(file) == Language::Cpp
        && file
            .rel_path()
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| Language::Cpp.extensions().contains(&extension))
}

fn is_c_translation_unit(file: &ProjectFile) -> bool {
    is_cpp_native_file(file)
        && file
            .rel_path()
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension == "c")
}

/// Wrapper composition is recursive only across this deliberately tiny,
/// request-local bound. This makes stack depth independent of repository call
/// graph depth while still covering ordinary package facade chains.
const MAX_CONDITIONAL_WRAPPER_DEPTH: usize = 8;

/// Domain separator for the graph identity of an external member the workspace
/// holds no declaration for. It is separate from the analyzer's `DeclarationId`
/// wire domain, so a summarized external leaf can never collide with a
/// workspace declaration row.
const EXTERNAL_EFFECT_PROCEDURE_ID_DOMAIN: &[u8] =
    b"bifrost.code_query.external_effect_procedure.v1";

/// One derived call-effect report, shared by every row of the site.
#[derive(Debug, Clone)]
pub(super) struct CallEffectValue {
    pub(super) report: Arc<CallEffectReport>,
    /// The structural seed that selected the call shape. Assertion policies
    /// need its captures after the effect relation has filtered the row, so
    /// loop and value-origin assertions can still join on the same AST facts.
    pub(super) seed: Option<Arc<SeedMatch>>,
    /// The workspace declaration behind each dispatch arm, keyed by the arm's
    /// target identity, so rendering never re-resolves a callee.
    pub(super) callees: Arc<BTreeMap<String, DeclarationValue>>,
    pub(super) index: usize,
}

const CALL_RESULT_CONTRACT_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_result_contract.v1";
const CALL_RESULT_OBLIGATION_ID_DOMAIN: &[u8] = b"bifrost.code_query.call_result_obligation.v1";
const RESULT_CONTRACT_USE_ID_DOMAIN: &[u8] = b"bifrost.code_query.result_contract_use.v1";
const RESULT_CONTRACT_FAILURE_USE_ID_DOMAIN: &[u8] =
    b"bifrost.code_query.result_contract_failure_use.v1";
const RESULT_SUBJECT_USE_ID_DOMAIN: &[u8] = b"bifrost.code_query.result_subject_use.v1";
const RESULT_SUBJECT_ID_DOMAIN: &[u8] = b"bifrost.code_query.result_subject.v1";
const NILNESS_OPERATION_ID_DOMAIN: &[u8] = b"bifrost.code_query.nilness_operation.v1";
const SWITCH_COVERAGE_ID_DOMAIN: &[u8] = b"bifrost.code_query.switch_coverage.v1";
const DETACHED_TASK_TRANSFER_ID_DOMAIN: &[u8] = b"bifrost.code_query.detached_task_transfer.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ResultContractUseKind {
    Dereference,
    Field,
    Index,
    ReceiverCall,
    CallArgument,
}

impl ResultContractUseKind {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Dereference => "dereference",
            Self::Field => "field",
            Self::Index => "index",
            Self::ReceiverCall => "receiver_call",
            Self::CallArgument => "call_argument",
        }
    }
}

/// One structured operation whose pointer-like subject has a procedure-local
/// scalar nilness fact.
#[derive(Debug, Clone)]
pub(super) struct NilnessOperationValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) id: String,
    pub(super) procedure_id: String,
    pub(super) operation_point_id: String,
    pub(super) subject_value_id: u64,
    pub(super) use_kind: ResultContractUseKind,
    pub(super) fact: brokk_bifrost_flow_api::scalar_state::ScalarFact,
    pub(super) origin: &'static str,
    pub(super) proof: &'static str,
    pub(super) certainty: &'static str,
    pub(super) coverage: EffectCoverage,
    pub(super) reason: Option<&'static str>,
}

impl NilnessOperationValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

#[derive(Debug, Clone)]
pub(super) struct SwitchCoverageValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) id: String,
    pub(super) procedure_id: String,
    pub(super) switch_fact_id: u32,
    pub(super) kind: &'static str,
    pub(super) selector_value_id: Option<u64>,
    pub(super) selector_domain: &'static str,
    pub(super) case_count: usize,
    pub(super) has_true_case: bool,
    pub(super) has_false_case: bool,
    pub(super) default_present: bool,
    pub(super) verdict: &'static str,
    pub(super) proof: &'static str,
    pub(super) reason: Option<&'static str>,
}

impl SwitchCoverageValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

#[derive(Debug, Clone)]
pub(super) struct AssignmentRelationValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) name: Option<String>,
    pub(super) name_reason: Option<results::BindingNameUnknownReason>,
    pub(super) id: String,
    pub(super) procedure_id: String,
    pub(super) assignment_point_id: Option<String>,
    pub(super) target_value_id: Option<u64>,
    pub(super) rhs_value_id: Option<u64>,
    pub(super) relation_kind: &'static str,
    pub(super) storage_kind: &'static str,
    pub(super) verdict: &'static str,
    pub(super) proof: &'static str,
    pub(super) coverage: EffectCoverage,
    pub(super) reason: Option<&'static str>,
    pub(super) reason_codes: Vec<String>,
    pub(super) open_cause: Option<DerivationExecutionCause>,
    pub(super) open_reasons: Vec<CodeQueryWriteLivenessOpenReason>,
    pub(super) replacement_events: Vec<brokk_bifrost_flow_api::flow_state::StateEventRow>,
    pub(super) read_event: Option<brokk_bifrost_flow_api::flow_state::StateEventRow>,
    pub(super) related: Vec<CodeQueryRelatedSource>,
}

impl AssignmentRelationValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

#[derive(Debug, Clone)]
pub(super) struct DetachedTaskTransferValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) id: String,
    pub(super) procedure_id: String,
    pub(super) call_id: String,
    pub(super) call_point_id: String,
    pub(super) role: &'static str,
    pub(super) ordinal: Option<u32>,
    pub(super) value_id: String,
    pub(super) object_id: Option<String>,
    pub(super) object_cardinality: Option<&'static str>,
    pub(super) timing: &'static str,
    pub(super) proof: &'static str,
    pub(super) coverage: &'static str,
    pub(super) reason: Option<&'static str>,
}

impl DetachedTaskTransferValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ResultContractUseTiming {
    Direct,
    Deferred,
    Captured,
}

impl ResultContractUseTiming {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Deferred => "deferred",
            Self::Captured => "captured",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum OperationApplicability {
    Required,
    NotRequired,
    Unknown,
}

impl OperationApplicability {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::NotRequired => "not_required",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ResultUseGuardVerdict {
    Guarded,
    Unguarded,
    NotApplicable,
    Unknown,
}

impl ResultUseGuardVerdict {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Guarded => "guarded",
            Self::Unguarded => "unguarded",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundResultContract {
    contract: CompiledResultContract,
    fresh_allocation: bool,
    pack_id: Option<String>,
    model_id: Option<String>,
    summary_id: Option<String>,
}

fn retain_common_result_contracts(
    common: &mut Vec<BoundResultContract>,
    contracts: &[BoundResultContract],
) {
    common.retain_mut(|candidate| {
        let Some(contract) = contracts
            .iter()
            .find(|contract| contract.contract == candidate.contract)
        else {
            return false;
        };
        candidate.fresh_allocation &= contract.fresh_allocation;
        if candidate.pack_id != contract.pack_id
            || candidate.model_id != contract.model_id
            || candidate.summary_id != contract.summary_id
        {
            candidate.pack_id = None;
            candidate.model_id = None;
            candidate.summary_id = None;
        }
        true
    });
}

/// One positive reviewed result contract, or the mandatory terminal row for a
/// call shape where no universally applicable contract was established.
#[derive(Debug, Clone)]
pub(super) struct CallResultContractValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) id: String,
    pub(super) site_id: String,
    pub(super) site_ast_id: String,
    pub(super) target_id: Option<String>,
    /// Canonical modeled identity retained only when dispatch selected one
    /// exact arm. This is internal proof input; `callee_symbol` is display
    /// text and must never be reparsed to recover it.
    modeled_target: Option<ModeledProcedureKey>,
    selected_callable: Option<ModelSymbolRef>,
    pub(super) callee: Option<DeclarationValue>,
    pub(super) callee_symbol: Option<String>,
    pub(super) result_ordinal: Option<u32>,
    pub(super) condition_result_ordinal: Option<u32>,
    pub(super) predicate: Option<CompiledResultPredicate>,
    pub(super) result_success_predicate: Option<CompiledResultPredicate>,
    pub(super) proof: Option<EffectProof>,
    pub(super) coverage: EffectCoverage,
    pub(super) reason: Option<EffectReason>,
    pub(super) pack_id: Option<String>,
    pub(super) model_id: Option<String>,
    pub(super) summary_id: Option<String>,
    pub(super) arm_count: usize,
    pub(super) modeled_arm_count: usize,
    pub(super) terminal: bool,
    /// Exact when use-validation coverage is exhaustive; otherwise this is a
    /// lower bound over structured observations retained in the snapshot.
    pub(super) result_use_count: Option<usize>,
    /// Exact when use-validation coverage is exhaustive; otherwise this is a
    /// lower bound over observed uses proved unguarded in the retained CFG.
    pub(super) unguarded_result_use_count: Option<usize>,
    pub(super) use_validation: Option<&'static str>,
    pub(super) use_validation_coverage: Option<EffectCoverage>,
    /// Coverage of the exact success-guard relation. `None` is reserved for
    /// terminal rows, which carry no result contract.
    pub(super) success_guard_coverage: Option<EffectCoverage>,
    /// Exact normalized guards used by result-use validation.
    pub(super) success_guard_edges: Vec<crate::analyzer::semantic::ControlEdgeLocator>,
    /// Structured positive guard candidates retained when identity proof
    /// withholds an exact edge. Under exhaustive coverage these include the
    /// exact guards; under open coverage they are positioned partial evidence.
    pub(super) possible_success_guard_edges: Vec<crate::analyzer::semantic::ControlEdgeLocator>,
    pub(super) fresh_allocation: bool,
    pub(super) member_contracts: Vec<CompiledResultMemberContract>,
}

impl CallResultContractValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

/// Exact result-use classification joined to one reviewed obligation common
/// to every feasible JDK dispatch arm, or a terminal row explaining why that
/// join remains incomplete.
#[derive(Debug, Clone)]
pub(super) struct CallResultObligationValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) id: String,
    pub(super) site_id: String,
    pub(super) site_ast_id: String,
    pub(super) result_ordinal: Option<u32>,
    pub(super) obligation_kind: Option<&'static str>,
    pub(super) failure_predicate: Option<&'static str>,
    pub(super) provenance: Option<&'static str>,
    pub(super) obligation_basis: Option<&'static str>,
    pub(super) result_use: &'static str,
    pub(super) result_use_detail: Option<&'static str>,
    pub(super) coverage: EffectCoverage,
    pub(super) reason: Option<&'static str>,
    pub(super) pack_id: Option<String>,
    pub(super) model_id: Option<String>,
    pub(super) summary_id: Option<String>,
    pub(super) arm_count: usize,
    pub(super) modeled_arm_count: usize,
    pub(super) terminal: bool,
}

impl CallResultObligationValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

fn projected_result_contract(value: &CallResultContractValue) -> Option<CompiledResultContract> {
    let Some(result_ordinal) = value.result_ordinal else {
        debug_assert!(
            value.terminal
                && value.condition_result_ordinal.is_none()
                && value.predicate.is_none()
                && value.result_success_predicate.is_none(),
            "only terminal rows omit a result contract"
        );
        return None;
    };
    debug_assert!(
        !value.terminal,
        "positive result contracts are not terminal"
    );
    debug_assert_eq!(
        value.condition_result_ordinal.is_some(),
        value.predicate.is_some(),
        "result condition ordinal and predicate are present together"
    );
    debug_assert!(
        value.condition_result_ordinal.is_some() || value.result_success_predicate.is_some(),
        "direct result contracts carry a result-success predicate"
    );
    Some(CompiledResultContract {
        result_ordinal,
        condition_result_ordinal: value.condition_result_ordinal,
        predicate: value.predicate,
        result_success_predicate: value.result_success_predicate,
        member_contracts: value.member_contracts.clone(),
    })
}

/// One exact structured use of a protected call result.
///
/// The row is anchored at the operation, while the acquisition IDs retain the
/// reviewed result contract that made the use relevant. An unknown operation
/// applicability is deliberately a row with open coverage, never an inferred
/// receiver dereference.
#[derive(Debug, Clone)]
pub(super) struct ResultContractUseValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) id: String,
    pub(super) acquisition_id: String,
    pub(super) acquisition_site_id: String,
    pub(super) acquisition_site_ast_id: String,
    pub(super) operation_point_id: String,
    operation_point: crate::analyzer::semantic::ProgramPointId,
    subject_value: crate::analyzer::semantic::ValueId,
    pub(super) operation_site_id: Option<String>,
    pub(super) operation_site_ast_id: Option<String>,
    pub(super) result_ordinal: u32,
    pub(super) condition_result_ordinal: Option<u32>,
    pub(super) acquisition_predicate: Option<CompiledResultPredicate>,
    pub(super) result_success_predicate: Option<CompiledResultPredicate>,
    pub(super) required_predicate: Option<CompiledResultPredicate>,
    pub(super) use_kind: ResultContractUseKind,
    pub(super) timing: ResultContractUseTiming,
    pub(super) applicability: OperationApplicability,
    pub(super) guard: ResultUseGuardVerdict,
    pub(super) coverage: EffectCoverage,
    pub(super) member: Option<String>,
    pub(super) parameter_count: Option<u32>,
    pub(super) parameter_ordinal: Option<u32>,
    pub(super) pack_id: Option<String>,
    pub(super) model_id: Option<String>,
    pub(super) summary_id: Option<String>,
}

impl ResultContractUseValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

#[derive(Debug, Clone)]
pub(super) struct ResultContractFailureUseValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) ast_id: Option<String>,
    pub(super) id: String,
    pub(super) acquisition_id: String,
    pub(super) acquisition_site_id: String,
    pub(super) acquisition_site_ast_id: String,
    pub(super) procedure_id: String,
    pub(super) condition_result_ordinal: u32,
    /// Present only when semantic materialization identified the exact
    /// condition-result value. An open row retains positioned consumer
    /// evidence even when that identity is unavailable.
    pub(super) condition_value_id: Option<u64>,
    /// Present only when guard derivation proved the exact failure edge. Open
    /// rows deliberately omit it instead of inventing an edge identity.
    pub(super) failure_edge_id: Option<String>,
    pub(super) consumer_point_id: String,
    pub(super) consumer_call_id: Option<String>,
    pub(super) consumer_site_id: Option<String>,
    pub(super) consumer_site_ast_id: Option<String>,
    pub(super) operand_value_id: u64,
    pub(super) binding_value_id: Option<u64>,
    pub(super) establishment_point_id: Option<String>,
    pub(super) establishment_value_id: Option<u64>,
    pub(super) provenance: crate::query::FailureUseProvenance,
    pub(super) consumer: crate::query::FailureUseConsumer,
    pub(super) argument_ordinal: Option<u32>,
    pub(super) proof: EffectProof,
    pub(super) coverage: EffectCoverage,
    pub(super) pack_id: Option<String>,
    pub(super) model_id: Option<String>,
    pub(super) summary_id: Option<String>,
}

impl ResultContractFailureUseValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

impl CallEffectValue {
    pub(super) fn row(&self) -> &crate::analyzer::usages::effects::CallEffectRow {
        &self.report.rows[self.index]
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.report.file
    }

    pub(super) fn callee_declaration(&self) -> Option<&DeclarationValue> {
        self.callees.get(self.row().target_id.as_deref()?)
    }
}

/// One derived procedure-effect report, shared by every row of the procedure.
#[derive(Debug, Clone)]
pub(super) struct ProcedureEffectSubject {
    pub(super) declaration: DeclarationValue,
    pub(super) range: Range,
    pub(super) site_id: String,
    pub(super) report: Arc<ProcedureEffectReport>,
}

/// One row of one procedure's effect summary.
#[derive(Debug, Clone)]
pub(super) struct ProcedureEffectValue {
    pub(super) subject: ProcedureEffectSubject,
    pub(super) index: usize,
}

impl ProcedureEffectValue {
    pub(super) fn row(&self) -> &crate::analyzer::usages::effects::ProcedureEffectRow {
        &self.subject.report.rows[self.index]
    }

    pub(super) fn file(&self) -> &ProjectFile {
        self.subject.declaration.unit.source()
    }
}

/// What the activated pack set says about one canonical procedure identity.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelAnswer {
    /// One unique activated summary names the identity. `complete` is that
    /// summary's own completeness claim, `covers_overrides` is the author's
    /// explicit claim that every implementation outside the workspace conforms
    /// to it (#2371), and `effects` is its declared list, which is empty for a
    /// summary that declares no effect.
    ///
    /// The three are kept apart because only their conjunction proves an
    /// absence: an empty list on a *complete* summary is the reviewed claim
    /// "this procedure performs no declared effect", while the same empty list
    /// on a partial summary says nothing at all.
    Modeled {
        target: Arc<CompiledProcedureTarget>,
        complete: bool,
        callback_not_followed: bool,
        unknown_execution: bool,
        normal_continuation_absent: bool,
        covers_overrides: bool,
        effects: Vec<BoundDeclaredEffect>,
        result_contracts: Vec<BoundResultContract>,
        normal_return_refinements: Vec<CompiledNormalReturnRefinement>,
        conditional_result_refinements: Vec<CompiledConditionalResultRefinement>,
        conditional_indirect_writes: Vec<CompiledConditionalIndirectWrite>,
        preconditions: Option<Vec<CompiledOperationPrecondition>>,
    },
    Conflict,
    /// The activated models could not be read in full for the identity (their
    /// JVM-family part was open). It fails closed like `Conflict`, with its own
    /// reason, and is never an absence.
    InputUnavailable,
    Empty,
}

/// Argument-bound facts require a complete ordinary-argument mapping.
/// Receiver preconditions and other argument-independent facts do not.
/// Receiver routing is separately established from explicit application proof.
/// A failed mapping declines only facts that depend on ordinary arguments.
fn summary_argument_mapping(
    target: &CompiledProcedureTarget,
    arguments: &[crate::analyzer::semantic::SemanticCallArgument],
) -> Option<Box<[u32]>> {
    if !target.formals.is_empty() {
        let layout =
            brokk_bifrost_analysis::analyzer::semantic_model::runtime::summary_formal_layout(
                target,
            )?;
        let mapping = crate::analyzer::semantic::call_binding::bind_semantic_call_arguments(
            arguments, &layout,
        )?;
        return (mapping.len() == arguments.len()).then_some(mapping);
    }
    if arguments.iter().any(|arg| {
        arg.keyword.is_some()
            || arg.expansion != CallArgumentExpansion::Direct(ArgumentDomain::Positional)
    }) {
        return None;
    }
    let count = u32::try_from(arguments.len()).ok()?;
    if !target.accepts_parameter_count(count) {
        return None;
    }
    let last = if target.variadic {
        Some(target.parameter_count.checked_sub(1)?)
    } else {
        None
    };
    Some(
        (0..count)
            .map(|index| last.map_or(index, |last| index.min(last)))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormalActualBinding {
    Unique(usize),
    Omitted,
    Repeated,
}

fn formal_actual(mapping: &[u32], formal: u32) -> FormalActualBinding {
    let mut indices = mapping
        .iter()
        .enumerate()
        .filter(|(_, value)| **value == formal);
    match (indices.next(), indices.next()) {
        (None, _) => FormalActualBinding::Omitted,
        (Some((index, _)), None) => FormalActualBinding::Unique(index),
        (Some(_), Some(_)) => FormalActualBinding::Repeated,
    }
}

/// Classification shared by candidate discovery and contract projection.
enum ResultContractModel {
    Complete {
        contracts: Vec<BoundResultContract>,
        covers_overrides: bool,
    },
    NonReturning {
        covers_overrides: bool,
    },
    Incomplete,
    Conflict,
    InputUnavailable,
    Empty,
}

fn classify_result_contract_model(
    model: ModelAnswer,
    dispatch_exhaustive: bool,
) -> ResultContractModel {
    match model {
        ModelAnswer::Modeled {
            complete: true,
            result_contracts,
            covers_overrides,
            ..
        } => ResultContractModel::Complete {
            contracts: result_contracts,
            covers_overrides,
        },
        ModelAnswer::Modeled {
            complete: false,
            normal_continuation_absent: true,
            result_contracts,
            covers_overrides,
            ..
        } if dispatch_exhaustive && result_contracts.is_empty() => {
            ResultContractModel::NonReturning { covers_overrides }
        }
        ModelAnswer::Modeled { .. } => ResultContractModel::Incomplete,
        ModelAnswer::Conflict => ResultContractModel::Conflict,
        ModelAnswer::InputUnavailable => ResultContractModel::InputUnavailable,
        ModelAnswer::Empty => ResultContractModel::Empty,
    }
}

/// Per-query state shared by every effect row a single query derives.
type JavaLambdaResultUses = HashMap<
    (ProjectFile, ContentIdentity, Range),
    Result<JavaCallResultUse, JavaCallResultUseOpen>,
>;

fn cached_java_lambda_result_use(
    memo: &mut JavaLambdaResultUses,
    key: (ProjectFile, ContentIdentity, Range),
    analyzer: &dyn IAnalyzer,
    compute: impl FnOnce() -> Result<JavaCallResultUse, JavaCallResultUseOpen>,
) -> Result<JavaCallResultUse, JavaCallResultUseOpen> {
    if let Some(value) = memo.get(&key) {
        return *value;
    }
    let (value, stopped) =
        crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, compute);
    if !stopped {
        memo.insert(key, value);
    }
    value
}

type MethodRanges = Arc<brokk_bifrost_jvm::scala::imports::ScalaNativeMethods>;

type DispatchAnswerWithCause = (Arc<super::dispatch::DispatchSiteAnswer>, Incompleteness);

#[derive(Debug)]
struct RustInitializerCalls {
    ranges: Arc<HashSet<(usize, usize)>>,
    cause: Incompleteness,
}

type JsTsObligationTargetSet = HashSet<String>;

fn js_ts_accepts_member(targets: &JsTsObligationTargetSet, member: &str) -> bool {
    targets.contains(member)
}
type JsTsObligationTargets =
    Result<Option<Arc<JsTsObligationTargetSet>>, crate::analyzer::semantic_model::FamilyOpen>;

#[derive(Default)]
pub(super) struct EffectTraversalCache {
    pub(super) reporting: EffectReportingState,
    diagnostic_sources: PipelineRenderCache,
    models: CaptureScopedMemo<Option<Option<Arc<ResolvedActiveSemanticModels>>>>,
    keys: CaptureScopedMemo<HashMap<CodeUnit, Option<ModeledProcedureKey>>>,
    answers: CaptureScopedMemo<HashMap<ModeledProcedureKey, ModelAnswer>>,
    dispatch_answers: CaptureScopedMemo<HashMap<(ProjectFile, Range), DispatchAnswerWithCause>>,
    /// #12968: the parameter whose unchanged value is a call's receiver.
    receiver_parameters: CaptureScopedMemo<HashMap<DurableCallSiteKey, Option<u32>>>,
    /// #12968: the argument classes one entering call proves.
    argument_classes: CaptureScopedMemo<
        HashMap<
            DurableCallSiteKey,
            (
                Option<super::semantic::ArgumentClassesAnswer>,
                Incompleteness,
            ),
        >,
    >,
    /// #12968: one call's dispatch under one receiver-class hypothesis.
    conditional_dispatch_answers:
        CaptureScopedMemo<HashMap<(DurableCallSiteKey, Box<str>), DispatchAnswerWithCause>>,
    result_contract_names: CaptureScopedMemo<Option<Arc<ResultContractNameInventory>>>,
    js_ts_obligation_targets:
        CaptureScopedMemo<HashMap<crate::analyzer::Language, JsTsObligationTargets>>,
    reports: CaptureScopedMemo<HashMap<String, Arc<ProcedureEffectReport>>>,
    facts: CaptureScopedMemo<HashMap<ProjectFile, Option<Arc<FileFacts>>>>,
    scala_native_methods: HashMap<ProjectFile, (Option<MethodRanges>, Incompleteness)>,
    rust_static_const_initializer_calls: HashMap<ProjectFile, RustInitializerCalls>,
    result_member_call_shapes: CaptureScopedMemo<Option<ResultMemberCallShapeWindow>>,
    result_use_indexes: CaptureScopedMemo<Option<ResultUseIndexWindow>>,
    java_result_use_indexes:
        CaptureScopedMemo<HashMap<(ProjectFile, ContentIdentity), JavaCallResultUseRelationIndex>>,
    java_lambda_result_uses: CaptureScopedMemo<JavaLambdaResultUses>,
    native_result_use_indexes: CaptureScopedMemo<
        HashMap<
            (ProjectFile, ContentIdentity),
            Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>,
        >,
    >,
    result_assignment_conversion_proofs:
        CaptureScopedMemo<std::cell::RefCell<HashMap<ResultAssignmentConversionProofKey, bool>>>,
    // Derived scalars, bound to this query capture and provider selection.
    // All ordinals share one lowering; no operation-local identity is retained.
    // Survives file-window release: selected callable/provider selection keys
    // and scalar result identities hold no file state.
    go_result_types: CaptureScopedMemo<GoResultTypesMemo>,
    // Derived declaration answers for the exact bytes in this file window.
    go_binding_types: CaptureScopedMemo<GoBindingTypesMemo>,
    exact_sources: CaptureScopedMemo<HashMap<ProjectFile, Option<Arc<str>>>>,
    exact_source_identities:
        CaptureScopedMemo<std::cell::RefCell<HashMap<ProjectFile, Option<ContentIdentity>>>>,
    native_cpp_dispatches:
        CaptureScopedMemo<HashMap<(ProjectFile, Range), Arc<NativeCallTargetLookup>>>,
    modeled_call_targets: CaptureScopedMemo<Option<ModeledCallTargetWindow>>,
    conditional_wrapper_answers:
        CaptureScopedMemo<HashMap<(CodeUnit, usize), ConditionalProcedureSummaryAnswer>>,
    conditional_wrapper_visiting: HashSet<CodeUnit>,
    /// Whether any derived row so far was not exhaustive, so the query's own
    /// completion can record the incompleteness once.
    pub(super) incomplete: bool,
    /// Whether a bound rather than a missing fact caused the incompleteness.
    pub(super) truncated: bool,
    /// The execution dependences the derived rows marked, which the query
    /// joins into its reuse verdict with `truncated`.
    pub(super) reuse: ReuseVerdict,
}

#[derive(Default)]
pub(super) struct EffectReportingState {
    result_contract_incomplete_diagnostics:
        HashMap<(ProjectFile, &'static str), Vec<(CodeQueryDiagnosticCode, Incompleteness)>>,
    reported_truncated: bool,
}

struct ModeledCallTargetWindow {
    file: ProjectFile,
    lookups: HashMap<String, ModeledCallTargetLookup>,
}

type ResultMemberCallShapesByRange =
    HashMap<Range, Option<crate::analyzer::usages::call_shape::CallShapeReport>>;

struct ResultMemberCallShapeWindow {
    file: ProjectFile,
    shapes: Option<Arc<ResultMemberCallShapesByRange>>,
}

struct ResultUseIndexWindow {
    file: ProjectFile,
    artifact: std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>,
    /// A refusal keeps the cause it was refused with.
    indexes: HashMap<
        (crate::analyzer::semantic::ProcedureId, u64),
        Result<Arc<ResultUseIndex>, DerivationExecutionCause>,
    >,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedIntrinsicUse {
    point: crate::analyzer::semantic::ProgramPointId,
    point_id: Box<str>,
    range: Range,
    source_exact: bool,
    /// Exact selector-identity uncertainty: an unresolved field location or a
    /// load that may instead denote a method value. One positive declaration
    /// proof for this same selector closes both lowering symptoms.
    classification_open: bool,
    kind: ResultContractUseKind,
    /// Grammar-backed selector member locator. Intrinsic classification uses
    /// its exact anchor; index and dereference operations carry no member.
    member: Option<SemanticLocator>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedCallArgumentUse {
    call: crate::analyzer::semantic::CallSiteId,
    /// Ordinal in the written argument list. This is not a formal-parameter
    /// ordinal until exact call-application evidence proves whether a receiver
    /// is bound separately from the written arguments.
    argument_ordinal: u32,
    /// Whole-call fallback. A public call-argument row uses the ordinal-joined
    /// structural argument range whenever that shape exists; a semantic value
    /// range is identity evidence only and never becomes the operation anchor.
    range: Range,
    semantic_range: Option<Range>,
    range_exact: bool,
    expansion_exact: bool,
}

#[derive(Default)]
struct ResultUseIndex {
    assignment_conversions:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ValueId>>,
    assignment_conversion_sources_by_converted_value:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ValueId>>,
    assignment_conversion_points_by_converted_value:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ProgramPointId>>,
    assignment_value_flow_gap_at_procedure: bool,
    assignment_value_flow_gap_points: HashSet<crate::analyzer::semantic::ProgramPointId>,
    value_flow_gap_points_by_value: HashMap<
        crate::analyzer::semantic::ValueId,
        HashSet<crate::analyzer::semantic::ProgramPointId>,
    >,
    assigned_bindings_by_converted_value:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ValueId>>,
    converted_values_by_binding:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ValueId>>,
    establishment_events_by_value: HashMap<crate::analyzer::semantic::ValueId, Vec<usize>>,
    deferred_capture_sources:
        HashMap<crate::analyzer::semantic::ValueId, Option<crate::analyzer::semantic::ValueId>>,
    deferred_call_ids_by_source:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::CallSiteId>>,
    intrinsic_uses: HashMap<crate::analyzer::semantic::ValueId, Vec<IndexedIntrinsicUse>>,
    receiver_call_ids_by_value:
        HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::CallSiteId>>,
    call_argument_uses_by_value:
        HashMap<crate::analyzer::semantic::ValueId, Vec<IndexedCallArgumentUse>>,
}

/// One receiver observation and all typed assignment proofs supporting it.
#[derive(Debug, Clone)]
pub(super) struct NormalResultSubjectUse {
    pub(super) row: CodeQueryResultSubjectUse,
    pub(super) assignment_conversions: Vec<crate::analyzer::JavaLocalAssignmentEvidence>,
}

#[derive(Debug, Clone)]
pub(super) struct NormalResultSubjectUses {
    pub(super) uses: Vec<NormalResultSubjectUse>,
    pub(super) reuse: ReuseVerdict,
}

fn open_result_subject_use(
    result: &SemanticCallResultValue,
    outcome: CodeQueryResultSubjectOutcome,
    reason: &'static str,
) -> NormalResultSubjectUse {
    let origin = result.public();
    let mut digest = LengthDelimitedDigest::new(RESULT_SUBJECT_USE_ID_DOMAIN);
    digest.push(origin.id.as_bytes());
    digest.push(outcome.label().as_bytes());
    digest.push(reason.as_bytes());
    NormalResultSubjectUse {
        row: CodeQueryResultSubjectUse {
            id: digest.finish().to_string(),
            artifact_id: Some(
                result
                    .handle
                    .procedure()
                    .artifact()
                    .key()
                    .public_fingerprint()
                    .to_string(),
            ),
            procedure_id: Some(origin.procedure_id.clone()),
            path: origin.path.clone(),
            language: origin.language,
            origin: Some(origin),
            subject_id: None,
            receiver_call_id: None,
            receiver_site_id: None,
            receiver_site_ast_id: None,
            receiver_point_id: None,
            receiver_range: None,
            proof: "unproven",
            completeness: "partial",
            outcome,
            reason: Some(reason),
            witness_event_ids: Vec::new(),
            conversion_witnesses: Vec::new(),
        },
        assignment_conversions: Vec::new(),
    }
}

/// Trace one ordinary result using the same alias closure as result contracts.
/// Every establishment additionally needs Java reference-conversion evidence.
/// This relation identifies a returned reference, never an allocation.
pub(super) fn result_subject_use_expansions<'a>(
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    model_cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    result: &SemanticCallResultValue,
) -> NormalResultSubjectUses {
    use crate::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, loop_regions,
    };
    use crate::analyzer::usages::call_conversion::ConversionUnknown;
    use crate::structural::flow_state::FlowSubject;
    use CodeQueryResultSubjectOutcome as Outcome;

    let open = |outcome, reason| {
        let mut reuse = ReuseVerdict::Content;
        if matches!(outcome, Outcome::Cancelled | Outcome::BudgetExhausted) {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=result_subject detail={outcome:?}",
                    file!(),
                    line!()
                )
            });
            workspace.analyzer().mark_execution_dependent();
            reuse.join_in(EXECUTION_DEPENDENT);
        }
        NormalResultSubjectUses {
            uses: vec![open_result_subject_use(result, outcome, reason)],
            reuse,
        }
    };
    let stopped = || {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            Outcome::Cancelled
        } else {
            Outcome::BudgetExhausted
        }
    };
    let analyzer = workspace.analyzer();
    let file = result.file();
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return open(Outcome::Cancelled, "result_subject_cancelled");
    }
    if !result.source_mapping_exact() {
        return open(Outcome::Incomplete, "result_subject_origin_mapping_inexact");
    }
    if file.language() != Language::Java {
        return open(
            Outcome::Unsupported,
            "result_subject_reference_conversion_unsupported",
        );
    }
    let procedure = result.handle.procedure();
    let semantics = procedure.semantics();
    let call = semantics
        .call_site(result.handle.id())
        .expect("validated call result");
    let Ok(materialized) = semantic.materialized_outcome(file) else {
        return open(
            Outcome::Incomplete,
            "result_subject_semantic_state_unavailable",
        );
    };
    let state = flow_state_cache.for_materialized_procedure(
        workspace,
        file,
        materialized,
        procedure,
        cancellation,
    );
    let Some(derivation) = state
        .procedures
        .iter()
        .find(|row| row.procedure == procedure.id())
    else {
        return open(Outcome::Incomplete, "result_subject_flow_state_unavailable");
    };
    let index = match model_cache.result_use_index(semantic, file, procedure, derivation) {
        Ok(index) => index,
        Err(DerivationExecutionCause::Cancelled) => {
            return open(Outcome::Cancelled, "result_subject_use_index_unavailable");
        }
        Err(_) => {
            return open(
                Outcome::BudgetExhausted,
                "result_subject_use_index_unavailable",
            );
        }
    };
    let Some(source) = model_cache.exact_source(analyzer, file) else {
        return open(Outcome::Incomplete, "result_subject_source_unavailable");
    };
    // Reserve conservative query-local work before parser, CFG or witness walks.
    // The source is not retained outside this expansion. Final rows are charged
    // by the ordinary pipeline publication path.
    let events = derivation.events.len();
    let graph_size = semantics
        .points()
        .len()
        .saturating_add(semantics.control_edges().len());
    let walk_work = graph_size
        .saturating_add(events)
        .saturating_add(1)
        .saturating_mul(events.saturating_add(1))
        .saturating_mul(events.saturating_add(1));
    let retained_bound = source
        .len()
        .saturating_mul(32)
        .saturating_add(graph_size.saturating_mul(128))
        .saturating_add(events.saturating_mul(events).saturating_mul(256));
    if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        source.len(),
        limits.semantic.max_source_bytes,
    )
    .try_allow(0)
    .is_err()
        || brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            retained_bound,
            limits.semantic.max_retained_bytes,
        )
        .try_allow(0)
        .is_err()
        || !semantic.charge_consumer_traversal(
            file,
            source.len().saturating_add(walk_work),
            "normal-result subject proof",
        )
    {
        return open(stopped(), "result_subject_proof_budget_exhausted");
    }
    let Some(variant) = semantic.analyzer().selected_parse_variant(file) else {
        return open(Outcome::Incomplete, "result_subject_source_unavailable");
    };
    if ContentIdentity::from_source_bytes(source.as_bytes(), file.language(), variant)
        != procedure.artifact().key().revision().content()
    {
        return open(
            Outcome::Incomplete,
            "result_subject_source_generation_changed",
        );
    }
    if !derivation.result_occurrence_control_is_complete(procedure) {
        return open(
            Outcome::Incomplete,
            "result_subject_control_coverage_incomplete",
        );
    }
    let uncancelled = CancellationToken::new();
    let mut cfg_budget = CfgAlgorithmBudget::uniform(walk_work);
    let mut cfg_request =
        CfgAlgorithmRequest::new(&mut cfg_budget, cancellation.unwrap_or(&uncancelled));
    match loop_regions(semantics, &mut cfg_request) {
        Ok(regions)
            if regions
                .regions
                .iter()
                .any(|region| region.members.contains(&call.point)) =>
        {
            return open(
                Outcome::RepeatableOrigin,
                "result_subject_origin_can_repeat",
            );
        }
        Ok(_) => {}
        Err(CfgAlgorithmError::Cancelled { .. }) => {
            return open(Outcome::Cancelled, "result_subject_cancelled");
        }
        Err(CfgAlgorithmError::ExceededBudget(_)) => {
            return open(
                Outcome::BudgetExhausted,
                "result_subject_cfg_budget_exhausted",
            );
        }
        Err(_) => return open(Outcome::Incomplete, "result_subject_cfg_unavailable"),
    }
    let aliases =
        exact_local_result_alias_expansion(procedure, derivation, &index, result.value, &[]);
    if aliases.establishments.is_empty() {
        return open(
            Outcome::Unsupported,
            "result_subject_local_establishment_missing",
        );
    }
    let prover = match analyzer.local_assignment_conversion_prover(analyzer, file, &source) {
        Ok(prover) => prover,
        Err(_) => {
            return open(
                Outcome::Incomplete,
                "result_subject_assignment_source_unavailable",
            );
        }
    };
    let shapes = failure_use_call_shapes(workspace, semantic, model_cache, file);
    let reads = aliases
        .closure
        .reads
        .iter()
        .chain(&aliases.closure.uncertain_reads)
        .copied()
        .map(|event| derivation.event(event))
        .collect::<Vec<_>>();
    let relevant_values = aliases
        .closure
        .establishments
        .iter()
        .flat_map(|event| {
            let row = derivation.event(*event);
            [row.value, row.subject.value()]
        })
        .chain(reads.iter().map(|read| read.value))
        .chain([result.value])
        .collect::<Vec<_>>();
    // A captured alias can be observed in a different procedure. Retain local
    // receiver proofs, but do not claim exhaustive discovery across that boundary.
    let captured_alias = semantics
        .captures()
        .iter()
        .any(|capture| match capture.captured {
            crate::analyzer::semantic::CaptureSource::Value(value) => {
                relevant_values.contains(&value)
            }
            crate::analyzer::semantic::CaptureSource::Location(_) => false,
        });
    let complete = !captured_alias
        && !aliases.closure.proof_open
        && aliases.closure.uncertain_reads.is_empty()
        && aliases.closure.uncertain_transfers.is_empty()
        && aliases.closure.unclosed_transfers.is_empty()
        && shapes.is_some()
        && derivation.result_observation_enumeration_is_complete(
            procedure,
            &[call.point],
            &relevant_values,
        );
    let mut candidate_calls = reads
        .iter()
        .flat_map(|read| {
            index
                .receiver_call_ids_by_value
                .get(&read.value)
                .into_iter()
                .flatten()
                .copied()
        })
        .collect::<Vec<_>>();
    candidate_calls.sort_unstable();
    candidate_calls.dedup();
    let mut uses = Vec::new();
    let mut reuse = ReuseVerdict::Content;
    let mut partition_complete = complete;
    let origin = result.public();
    let mut subject_digest = LengthDelimitedDigest::new(RESULT_SUBJECT_ID_DOMAIN);
    subject_digest.push(origin.id.as_bytes());
    let subject_id = subject_digest.finish().to_string();
    let line_starts = compute_line_starts(&source);
    for call_id in candidate_calls {
        if !semantic.charge_consumer_traversal(file, 1, "normal-result receiver projection") {
            uses.push(open_result_subject_use(
                result,
                stopped(),
                "result_subject_projection_stopped",
            ));
            partition_complete = false;
            break;
        }
        let receiver_call = semantics.call_site(call_id).expect("indexed call exists");
        let shape = exact_result_member_call_shape(semantics, receiver_call, shapes.as_deref());
        let exact_read = exact_result_member_receiver_read(receiver_call, shape, &reads);
        let mut observation = open_result_subject_use(
            result,
            Outcome::UncertainReceiver,
            "result_subject_receiver_identity_open",
        );
        let handle = procedure
            .call_site_handle(call_id)
            .expect("indexed call has a handle");
        let receiver_call_id = super::semantic::call_site_wire_id(&handle);
        let mut digest = LengthDelimitedDigest::new(RESULT_SUBJECT_USE_ID_DOMAIN);
        digest.push(origin.id.as_bytes());
        digest.push(receiver_call_id.as_bytes());
        observation.row.id = digest.finish().to_string();
        observation.row.receiver_call_id = Some(receiver_call_id);
        observation.row.receiver_point_id =
            Some(crate::structural::flow_state::program_point_wire_id(
                &procedure
                    .point_handle(receiver_call.point)
                    .expect("validated receiver point"),
            ));
        if let Some(shape) = shape {
            observation.row.receiver_site_id = Some(shape.outcome.site_id.clone());
            observation.row.receiver_site_ast_id = Some(shape.outcome.site_ast_id.clone());
            observation.row.receiver_range = shape.outcome.receiver_range.map(|range| {
                range_for_offsets(&source, &line_starts, range.start_byte, range.end_byte)
            });
        }
        if let Some(read) = exact_read
            && let Some(witness) = derivation.exact_local_alias_read_identity_witness(
                procedure,
                &aliases.closure,
                read.event,
            )
        {
            let mut proven = true;
            for event in witness {
                let row = derivation.event(event);
                observation
                    .row
                    .witness_event_ids
                    .push(super::flow_state::state_event_id(&origin.procedure_id, row));
                if row.event_class != StateEventClass::Establish {
                    continue;
                }
                let FlowSubject::Binding { value: target } = &row.subject else {
                    proven = false;
                    break;
                };
                let target_range = semantics
                    .value(*target)
                    .and_then(|value| semantics.source_mapping(value.source))
                    .filter(|mapping| {
                        mapping.kind == crate::analyzer::semantic::SourceMappingKind::Exact
                    })
                    .map(|mapping| {
                        let span = mapping.locator.anchor().span();
                        Range {
                            start_byte: span.start_byte() as usize,
                            end_byte: span.end_byte() as usize,
                            start_line: span.start().line() as usize + 1,
                            end_line: span.end().line() as usize + 1,
                        }
                    });
                let Some(target_range) = target_range else {
                    proven = false;
                    break;
                };
                if !semantic.charge_consumer_traversal(
                    file,
                    source.len(),
                    "Java result-subject assignment typing",
                ) {
                    observation.row.outcome = stopped();
                    observation.row.reason = Some("result_subject_assignment_budget_exhausted");
                    proven = false;
                    break;
                }
                match prover.prove(row.site.range, target_range) {
                    Ok(certificate) if certificate.preserves_reference_identity() => {
                        observation.assignment_conversions.push(certificate);
                    }
                    Ok(_) => {
                        observation.row.outcome = Outcome::Unsupported;
                        observation.row.reason =
                            Some("result_subject_conversion_changes_reference_domain");
                        proven = false;
                        break;
                    }
                    Err(reason) => {
                        if matches!(
                            reason,
                            ConversionUnknown::Cancelled | ConversionUnknown::BudgetExhausted
                        ) {
                            brokk_bifrost_core::profiling::note_with(|| {
                                format!(
                                    "policy.units unbounded origin={}:{} cause=conversion detail={reason:?}",
                                    file!(),
                                    line!()
                                )
                            });
                            analyzer.mark_execution_dependent();
                            reuse.join_in(EXECUTION_DEPENDENT);
                        }
                        observation.row.outcome = match reason {
                            ConversionUnknown::Cancelled => Outcome::Cancelled,
                            ConversionUnknown::BudgetExhausted => Outcome::BudgetExhausted,
                            ConversionUnknown::AmbiguousBinding => Outcome::Ambiguous,
                            ConversionUnknown::UnsupportedLanguage
                            | ConversionUnknown::UnsupportedConversion
                            | ConversionUnknown::UnsupportedExpression => Outcome::Unsupported,
                            ConversionUnknown::GenericSubstitution => Outcome::Incomplete,
                            ConversionUnknown::UnresolvedSignature
                            | ConversionUnknown::UnresolvedSourceType
                            | ConversionUnknown::UnresolvedTargetType
                            | ConversionUnknown::IncompleteHierarchy
                            | ConversionUnknown::FixedLimit
                            | ConversionUnknown::SignatureApplicability => Outcome::Incomplete,
                        };
                        observation.row.reason = Some(reason.label());
                        proven = false;
                        break;
                    }
                }
            }
            if proven && !observation.assignment_conversions.is_empty() {
                observation.row.proof = "proven";
                observation.row.outcome = Outcome::Proven;
                observation.row.reason = None;
                observation.row.subject_id = Some(subject_id.clone());
            }
        }
        if observation.row.outcome != Outcome::Proven {
            partition_complete = false;
        }
        uses.push(observation);
    }
    if !semantic.charge_consumer_traversal(file, 0, "normal-result proof publication") {
        uses.push(open_result_subject_use(
            result,
            stopped(),
            "result_subject_publication_stopped",
        ));
        partition_complete = false;
    }
    if !partition_complete {
        uses.push(open_result_subject_use(
            result,
            Outcome::Incomplete,
            "result_subject_use_discovery_incomplete",
        ));
    }
    for observation in &mut uses {
        observation.row.completeness = if partition_complete {
            "complete"
        } else {
            "partial"
        };
    }
    NormalResultSubjectUses { uses, reuse }
}

impl ResultUseIndex {
    fn exact_assignment_conversion_bindings(
        &self,
        source_value: crate::analyzer::semantic::ValueId,
        converted_values: &[crate::analyzer::semantic::ValueId],
    ) -> Option<
        Vec<(
            crate::analyzer::semantic::ValueId,
            crate::analyzer::semantic::ValueId,
        )>,
    > {
        converted_values
            .iter()
            .map(|converted| {
                let [source] = self
                    .assignment_conversion_sources_by_converted_value
                    .get(converted)?
                    .as_slice()
                else {
                    return None;
                };
                let [binding] = self
                    .assigned_bindings_by_converted_value
                    .get(converted)?
                    .as_slice()
                else {
                    return None;
                };
                (*source == source_value).then_some((*converted, *binding))
            })
            .collect()
    }

    fn has_relevant_assignment_value_flow_gap(
        &self,
        flow_values: &HashSet<crate::analyzer::semantic::ValueId>,
        boundary_bindings: &HashSet<crate::analyzer::semantic::ValueId>,
        boundary_points: &HashSet<crate::analyzer::semantic::ProgramPointId>,
    ) -> bool {
        self.assignment_value_flow_gap_at_procedure
            || flow_values
                .iter()
                .any(|value| self.value_flow_gap_points_by_value.contains_key(value))
            || boundary_bindings.iter().any(|binding| {
                self.value_flow_gap_points_by_value
                    .get(binding)
                    .is_some_and(|points| !points.is_disjoint(boundary_points))
            })
            || boundary_points
                .iter()
                .any(|point| self.assignment_value_flow_gap_points.contains(point))
    }

    fn converted_establishments_from(
        &self,
        source: crate::analyzer::semantic::ValueId,
    ) -> Vec<usize> {
        self.establishment_events_for_converted_values(
            self.assignment_conversions
                .get(&source)
                .into_iter()
                .flatten(),
        )
    }

    fn exact_converted_establishments_from(
        &self,
        semantic: &mut SemanticQueryContext<'_>,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        derivation: &crate::structural::flow_state::FlowStateDerivation,
        source_value: crate::analyzer::semantic::ValueId,
        result_ordinal: u32,
        proof: Option<ResultAssignmentConversionProofContext<'_>>,
    ) -> ExactResultAssignmentConversion {
        // A Go assignment conversion is not an identity edge in general: a
        // nil pointer stored in an interface becomes a non-nil interface.
        // Promote its binding establishment only when the exact modeled
        // result type and the binding's explicit source type are identical.
        // The decision is all-or-none for this raw result. One extra source,
        // destination, missing establishment, or failed type proof keeps all
        // converted roots candidate-only so a partial lowering shape cannot
        // manufacture exact identity.
        let Some(converted_values) = self.assignment_conversions.get(&source_value) else {
            return ExactResultAssignmentConversion::default();
        };
        let Some(proof) = proof else {
            return ExactResultAssignmentConversion::open();
        };
        let identity_operation = "Go result assignment source identity";
        let cached_source_identity = proof
            .source_identities
            .read(&memo_attribution(proof.analyzer), |identities| {
                identities.borrow().get(proof.file).copied()
            });
        let source_identity = match cached_source_identity {
            Some(identity) => {
                if !semantic.charge_consumer_traversal(proof.file, 0, identity_operation) {
                    return ExactResultAssignmentConversion::open();
                }
                identity
            }
            None => {
                let identity = if semantic.charge_consumer_traversal(
                    proof.file,
                    proof.source.len(),
                    identity_operation,
                ) {
                    let Some(variant) = semantic.analyzer().selected_parse_variant(proof.file)
                    else {
                        return ExactResultAssignmentConversion::open();
                    };
                    let identity = ContentIdentity::from_source_bytes(
                        proof.source.as_bytes(),
                        proof.file.language(),
                        variant,
                    );
                    semantic
                        .charge_consumer_traversal(proof.file, 0, identity_operation)
                        .then_some(identity)
                } else {
                    None
                };
                proof
                    .source_identities
                    .read(&memo_attribution(proof.analyzer), |identities| {
                        identities.borrow_mut().insert(proof.file.clone(), identity)
                    });
                identity
            }
        };
        let Some(source_identity) = source_identity else {
            return ExactResultAssignmentConversion::open();
        };
        if source_identity != procedure.artifact().key().revision().content() {
            return ExactResultAssignmentConversion::open();
        }
        let semantics = procedure.semantics();
        let Some(converted_bindings) =
            self.exact_assignment_conversion_bindings(source_value, converted_values)
        else {
            return ExactResultAssignmentConversion::open();
        };
        if converted_bindings.iter().any(|(converted, binding)| {
            self.establishment_events_by_value
                .get(converted)
                .is_none_or(|events| {
                    events.is_empty()
                        || events.iter().any(|event| {
                            !matches!(
                                &derivation.event(*event).subject,
                                crate::structural::flow_state::FlowSubject::Binding { value }
                                    if value == binding
                            )
                        })
                })
        }) {
            return ExactResultAssignmentConversion::open();
        }
        let flow_values = std::iter::once(source_value)
            .chain(converted_bindings.iter().map(|(converted, _)| *converted))
            .collect::<HashSet<_>>();
        let boundary_bindings = converted_bindings
            .iter()
            .map(|(_, binding)| *binding)
            .collect::<HashSet<_>>();
        let boundary_points = converted_bindings
            .iter()
            .flat_map(|(converted, _)| {
                self.assignment_conversion_points_by_converted_value
                    .get(converted)
                    .into_iter()
                    .flatten()
                    .copied()
                    .chain(
                        self.establishment_events_by_value
                            .get(converted)
                            .into_iter()
                            .flatten()
                            .map(|event| derivation.event(*event).point),
                    )
            })
            .collect::<HashSet<_>>();
        if self.has_relevant_assignment_value_flow_gap(
            &flow_values,
            &boundary_bindings,
            &boundary_points,
        ) {
            return ExactResultAssignmentConversion::open();
        }
        let mut establishments = Vec::new();
        for (converted, binding) in converted_bindings {
            let Some(mapping) = semantics
                .value(binding)
                .and_then(|value| semantics.source_mapping(value.source))
                .filter(|mapping| {
                    mapping.kind == crate::analyzer::semantic::SourceMappingKind::Exact
                })
            else {
                return ExactResultAssignmentConversion::open();
            };
            let span = mapping.locator.anchor().span();
            let binding_declaration = Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            let proof_key = ResultAssignmentConversionProofKey {
                file: proof.file.clone(),
                modeled_target: proof.modeled_target.clone(),
                result_ordinal,
                binding_declaration,
                source_identity,
                selected_callable: proof.selected_callable.clone(),
                provider_selection: proof.provider_selection,
            };
            let exact = go_assignment_conversion_types_exact(
                semantic,
                &proof,
                proof_key,
                binding_declaration,
                source_identity,
                result_ordinal,
            );
            if !exact {
                return ExactResultAssignmentConversion::open();
            }
            let events = self
                .establishment_events_by_value
                .get(&converted)
                .expect("all converted values have validated establishment events");
            establishments.extend(events.iter().copied());
        }
        establishments.sort_unstable();
        establishments.dedup();
        ExactResultAssignmentConversion {
            establishments,
            proof_open: false,
        }
    }

    fn converted_establishments_for_bindings(
        &self,
        bindings: &HashSet<crate::analyzer::semantic::ValueId>,
    ) -> Vec<usize> {
        self.establishment_events_for_converted_values(bindings.iter().flat_map(|binding| {
            self.converted_values_by_binding
                .get(binding)
                .into_iter()
                .flatten()
        }))
    }

    fn establishment_events_for_converted_values<'a>(
        &self,
        converted_values: impl Iterator<Item = &'a crate::analyzer::semantic::ValueId>,
    ) -> Vec<usize> {
        let mut events = converted_values
            .flat_map(|converted| {
                self.establishment_events_by_value
                    .get(converted)
                    .into_iter()
                    .flatten()
                    .copied()
            })
            .collect::<Vec<_>>();
        events.sort_unstable();
        events.dedup();
        events
    }
}

type GoCanonicalType = brokk_bifrost_analysis::analyzer::resolution::CanonicalTypeIdentity;
type GoResultTypesMemo =
    std::cell::RefCell<HashMap<(ModelSymbolRef, [u8; 32]), Option<Vec<Option<GoCanonicalType>>>>>;
type GoBindingTypesMemo =
    std::cell::RefCell<HashMap<(ProjectFile, Range, ContentIdentity), Option<GoCanonicalType>>>;

#[derive(Clone, Copy)]
struct ResultAssignmentConversionProofContext<'a> {
    analyzer: &'a dyn IAnalyzer,
    file: &'a ProjectFile,
    source: &'a str,
    source_identities:
        &'a CaptureScopedMemo<std::cell::RefCell<HashMap<ProjectFile, Option<ContentIdentity>>>>,
    modeled_target: &'a ModeledProcedureKey,
    selected_callable: &'a ModelSymbolRef,
    provider_selection: [u8; 32],
    cancellation: Option<&'a CancellationToken>,
    proofs: &'a CaptureScopedMemo<
        std::cell::RefCell<HashMap<ResultAssignmentConversionProofKey, bool>>,
    >,
    result_types: &'a CaptureScopedMemo<GoResultTypesMemo>,
    binding_types: &'a CaptureScopedMemo<GoBindingTypesMemo>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ResultAssignmentConversionProofKey {
    file: ProjectFile,
    modeled_target: ModeledProcedureKey,
    selected_callable: ModelSymbolRef,
    provider_selection: [u8; 32],
    result_ordinal: u32,
    binding_declaration: Range,
    source_identity: ContentIdentity,
}

#[allow(clippy::too_many_arguments)]
fn result_assignment_conversion_proof_context<'a>(
    analyzer: &'a dyn IAnalyzer,
    file: &'a ProjectFile,
    modeled_target: Option<&'a ModeledProcedureKey>,
    selected_callable: Option<&'a ModelSymbolRef>,
    source: Option<&'a str>,
    source_identities: &'a CaptureScopedMemo<
        std::cell::RefCell<HashMap<ProjectFile, Option<ContentIdentity>>>,
    >,
    proofs: &'a CaptureScopedMemo<
        std::cell::RefCell<HashMap<ResultAssignmentConversionProofKey, bool>>,
    >,
    result_types: &'a CaptureScopedMemo<GoResultTypesMemo>,
    binding_types: &'a CaptureScopedMemo<GoBindingTypesMemo>,
    cancellation: Option<&'a CancellationToken>,
) -> Option<ResultAssignmentConversionProofContext<'a>> {
    let modeled_target = modeled_target.filter(|target| target.language == "go")?;
    Some(ResultAssignmentConversionProofContext {
        analyzer,
        file,
        source: source?,
        modeled_target,
        selected_callable: selected_callable?,
        provider_selection: analyzer
            .active_semantic_model_snapshot()?
            .active_models()
            .model_provider_selection()
            .digest(),
        source_identities,
        proofs,
        result_types,
        binding_types,
        cancellation,
    })
}

fn go_assignment_conversion_types_exact(
    semantic: &mut SemanticQueryContext<'_>,
    proof: &ResultAssignmentConversionProofContext<'_>,
    proof_key: ResultAssignmentConversionProofKey,
    binding_declaration: Range,
    source_identity: ContentIdentity,
    result_ordinal: u32,
) -> bool {
    let cached = proof
        .proofs
        .read(&memo_attribution(proof.analyzer), |proofs| {
            proofs.borrow().get(&proof_key).copied()
        });
    if let Some(exact) = cached {
        if proof
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            proof.analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
            );
            false
        } else {
            exact
                && semantic.charge_consumer_traversal(
                    proof.file,
                    0,
                    "Go result assignment type proof",
                )
        }
    } else {
        let cancellation = proof.cancellation.cloned().unwrap_or_default();
        let mut stopped = false;
        let result_key = (proof.selected_callable.clone(), proof.provider_selection);
        let result_types = proof
            .result_types
            .read(&memo_attribution(proof.analyzer), |memo| {
                memo.borrow().get(&result_key).cloned()
            });
        let result_types = if let Some(cached) = result_types {
            cached
        } else {
            // This memo and `semantic` belong to one query, so joining the
            // fill's verdict once covers every later hit.
            let (lowered, reuse) = proof
                .analyzer
                .selected_callable_result_type_identities(
                    proof.analyzer,
                    proof.file,
                    proof.selected_callable,
                    &cancellation,
                )
                .unwrap_or((
                    None,
                    brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
                ));
            semantic.join_reuse(reuse);
            let types = lowered.and_then(|(types, work)| {
                let charged = semantic.charge_consumer_traversal(
                    proof.file,
                    work,
                    "Go selected callable result lowering",
                );
                stopped |= !charged;
                charged.then_some(types)
            });
            if let Some(types) = &types {
                proof
                    .result_types
                    .read(&memo_attribution(proof.analyzer), |memo| {
                        memo.borrow_mut().insert(result_key, Some(types.clone()))
                    });
            }
            types
        };
        let result_types_present = result_types.is_some();
        let result_type =
            result_types.and_then(|types| types.get(result_ordinal as usize).copied().flatten());
        let binding_key = (proof.file.clone(), binding_declaration, source_identity);
        let binding_type = proof
            .binding_types
            .read(&memo_attribution(proof.analyzer), |memo| {
                memo.borrow().get(&binding_key).copied()
            });
        let binding_type = if let Some(cached) = binding_type {
            cached
        } else {
            use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
            let mut binding_stopped = false;
            let (answer, reuse) = proof
                .analyzer
                .explicit_binding_type_identity(
                    proof.analyzer,
                    proof.file,
                    proof.source,
                    binding_declaration,
                    &cancellation,
                )
                .unwrap_or((
                    brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Unavailable { reason: "language capability unavailable", work: Default::default() },
                    brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
                ));
            semantic.join_reuse(reuse);
            let (ty, work) = match answer {
                BoundedResolution::Complete { value, work } => (value, work),
                BoundedResolution::Exceeded { limit, work } => {
                    binding_stopped = true;
                    proof.analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                            format!("Go explicit binding type resolution budget exceeded: {limit:?}").into(),
                        ),
                    );
                    (None, work)
                }
                BoundedResolution::Unavailable { reason, work } => {
                    binding_stopped = true;
                    proof.analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                            format!("Go explicit binding type resolution input unavailable: {reason}").into(),
                        ),
                    );
                    (None, work)
                }
                BoundedResolution::Cancelled { work } => {
                    binding_stopped = true;
                    proof.analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
                    );
                    (None, work)
                }
            };
            let work = work
                .setup_nodes
                .saturating_add(work.scope_nodes)
                .saturating_add(work.resolution_rounds)
                .saturating_add(work.summary_expansions);
            let charged = semantic.charge_consumer_traversal(
                proof.file,
                work,
                "Go explicit binding type resolution",
            );
            binding_stopped |= !charged;
            stopped |= binding_stopped;
            let ty = charged.then_some(ty).flatten();
            if !binding_stopped {
                proof
                    .binding_types
                    .read(&memo_attribution(proof.analyzer), |memo| {
                        memo.borrow_mut().insert(binding_key, ty)
                    });
            }
            ty
        };
        let cancelled = cancellation.is_cancelled();
        if cancelled && !stopped {
            proof.analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled,
            );
        }
        stopped |= cancelled;
        let exact = !cancelled
            && proof
                .analyzer
                .assignment_conversion_types_identical(result_type, binding_type)
                .unwrap_or(false)
            && {
                let charged = semantic.charge_consumer_traversal(
                    proof.file,
                    0,
                    "Go result assignment type proof",
                );
                stopped |= !charged;
                charged
            };
        if !stopped && result_types_present {
            proof
                .proofs
                .read(&memo_attribution(proof.analyzer), |proofs| {
                    proofs.borrow_mut().insert(proof_key, exact)
                });
        }
        exact
    }
}

#[derive(Default)]
struct ExactResultAssignmentConversion {
    establishments: Vec<usize>,
    proof_open: bool,
}

impl ExactResultAssignmentConversion {
    fn open() -> Self {
        Self {
            establishments: Vec::new(),
            proof_open: true,
        }
    }
}

pub(super) fn is_go_assignment_conversion_target(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    target: crate::analyzer::semantic::ValueId,
) -> bool {
    semantics
        .value(target)
        .is_some_and(|value| value.kind.is_language_defined("go.assignment_conversion"))
}

fn build_result_use_index(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
) -> ResultUseIndex {
    let semantics = procedure.semantics();
    let mut index = ResultUseIndex::default();
    let mut converted_values = HashSet::default();
    let mut assignments = Vec::new();
    let mut transparent_assignment_sources = HashMap::default();
    let selector_callees = semantics
        .call_sites()
        .iter()
        .filter(|call| call.receiver.is_some())
        .map(|call| call.callee)
        .collect::<HashSet<_>>();
    let mut callable_ambiguous_values = HashSet::default();
    let mut unresolved_field_locations = HashSet::default();
    for gap in semantics.gaps() {
        match (gap.capability, gap.subject) {
            (SemanticCapability::CallableReferences, SemanticGapSubject::Value(value)) => {
                callable_ambiguous_values.insert(value);
            }
            (SemanticCapability::FieldMemory, SemanticGapSubject::MemoryLocation(location)) => {
                unresolved_field_locations.insert(location);
            }
            _ => {}
        }
        if gap.impacts.contains(SemanticGapImpact::ValueFlow) {
            if let SemanticGapSubject::Value(value) = gap.subject {
                index
                    .value_flow_gap_points_by_value
                    .entry(value)
                    .or_default()
                    .insert(gap.point);
            }
            if gap.capability == SemanticCapability::Assignments {
                match gap.subject {
                    SemanticGapSubject::FutureConstruction
                    | SemanticGapSubject::FutureActivation
                    | SemanticGapSubject::Procedure => {
                        index.assignment_value_flow_gap_at_procedure = true;
                    }
                    SemanticGapSubject::Point => {
                        index.assignment_value_flow_gap_points.insert(gap.point);
                    }
                    SemanticGapSubject::Value(_)
                    | SemanticGapSubject::CleanupOwners(_)
                    | SemanticGapSubject::MemoryLocation(_)
                    | SemanticGapSubject::CallSite(_)
                    | SemanticGapSubject::CallContinuation { .. }
                    | SemanticGapSubject::Capture(_)
                    | SemanticGapSubject::AsyncContinuation { .. } => {}
                }
            }
        }
    }

    let receiver_preparations = semantics.implicit_receiver_preparation_memory_events();
    for point in semantics.points() {
        // Go lowers a parenthesized expression as one otherwise-empty
        // assignment point from the exact inner value to a temporary whose
        // exact source range strictly contains it. Preserve that structured
        // identity through call application. Address-of uses an `Address`
        // target, while dereferences and type assertions carry additional
        // effects at their point, so neither can satisfy this proof.
        //
        // A wrapper that states its alias edge also carries a `ValueFlow` row
        // naming the same source and target, because parentheses denote the
        // operand's own value rather than a copy (issue #3405). Only a row
        // that keeps the two values one object -- ordinary local flow or the
        // same header at offset zero -- restates the assignment; a transfer
        // into distinct storage, a boxing or unboxing wrapper, or an offset
        // window is an operation and disqualifies the point.
        let assignment = point.events.iter().find_map(|event| match event.effect {
            SemanticEffect::Assignment { target, value } => Some((target, value)),
            _ => None,
        });
        let transparent = assignment.filter(|(target, value)| {
            semantics
                .value(*target)
                .is_some_and(|target| target.kind == SemanticValueKind::Temporary)
                && point.events.iter().all(|event| match event.effect {
                    SemanticEffect::Assignment {
                        target: event_target,
                        value: event_value,
                    } => (event_target, event_value) == (*target, *value),
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Local
                            | ValueFlowKind::AddressOf
                            | ValueFlowKind::BackingStore {
                                offset: BackingStoreOffset::Zero,
                            },
                        source,
                        target: event_target,
                    } => (event_target, source) == (*target, *value),
                    _ => false,
                })
        });
        if let Some((target, value)) = transparent {
            let exact_range = |value| {
                semantics
                    .value(value)
                    .and_then(|value| semantics.source_mapping(value.source))
                    .filter(|mapping| {
                        mapping.kind == crate::analyzer::semantic::SourceMappingKind::Exact
                    })
                    .map(|mapping| {
                        let span = mapping.locator.anchor().span();
                        Range {
                            start_byte: span.start_byte() as usize,
                            end_byte: span.end_byte() as usize,
                            start_line: span.start().line() as usize + 1,
                            end_line: span.end().line() as usize + 1,
                        }
                    })
            };
            if let (Some(target_range), Some(source_range)) =
                (exact_range(target), exact_range(value))
                && target_range != source_range
                && target_range.contains(&source_range)
            {
                // A syntax value can occur at several execution points (Go
                // materializes continuations per active defer scope). Those
                // points must agree on the transparent source, not be unique.
                if let Some(previous) =
                    transparent_assignment_sources.insert(target, (value, source_range))
                {
                    assert_eq!(
                        previous,
                        (value, source_range),
                        "one semantic temporary has one transparent assignment source"
                    );
                }
            }
        }
        for (event_index, event) in point.events.iter().enumerate() {
            if receiver_preparations.contains(&(point.id, event_index)) {
                continue;
            }
            match &event.effect {
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    let assignment_conversion =
                        is_go_assignment_conversion_target(semantics, *target);
                    if assignment_conversion {
                        index
                            .assignment_conversion_sources_by_converted_value
                            .entry(*target)
                            .or_default()
                            .push(*source);
                        index
                            .assignment_conversion_points_by_converted_value
                            .entry(*target)
                            .or_default()
                            .push(point.id);
                    }
                    if assignment_conversion && *kind == ValueFlowKind::LanguageDefined {
                        converted_values.insert(*target);
                        index
                            .assignment_conversions
                            .entry(*source)
                            .or_default()
                            .push(*target);
                    } else if semantics.value(*target).is_some_and(|value| {
                        matches!(
                            &value.kind,
                            SemanticValueKind::LanguageDefined(kind)
                                if kind.as_ref() == "go.defer_capture"
                        )
                    }) {
                        index
                            .deferred_capture_sources
                            .entry(*target)
                            .and_modify(|existing| {
                                if existing.is_some_and(|existing| existing != *source) {
                                    *existing = None;
                                }
                            })
                            .or_insert(Some(*source));
                    }
                }
                SemanticEffect::Assignment { target, value } => {
                    assignments.push((*target, *value));
                }
                SemanticEffect::MemoryLoad {
                    kind,
                    location,
                    result,
                } => {
                    let (base, use_kind, member) =
                        match (kind, semantics.memory_location(*location)) {
                            (
                                MemoryAccessKind::Field,
                                Some(crate::analyzer::semantic::MemoryLocation {
                                    kind: MemoryLocationKind::Field { base, member },
                                    ..
                                }),
                            ) => (
                                Some(*base),
                                Some(ResultContractUseKind::Field),
                                Some(member.clone()),
                            ),
                            (
                                MemoryAccessKind::Index,
                                Some(crate::analyzer::semantic::MemoryLocation {
                                    kind: MemoryLocationKind::Index { base, .. },
                                    ..
                                }),
                            ) => (Some(*base), Some(ResultContractUseKind::Index), None),
                            _ => (None, None, None),
                        };
                    // A field load that produces a receiver-qualified call's
                    // callee is selector evaluation, not proof that evaluating
                    // the receiver itself dereferences it. Go permits nil
                    // pointer receivers. The operation is classified below
                    // from its exact call shape and reviewed member contract.
                    if !selector_callees.contains(result)
                        && let (Some(base), Some(use_kind)) = (base, use_kind)
                    {
                        let mapping = semantics
                            .source_mapping(event.source)
                            .expect("validated semantic event has a source mapping");
                        let span = mapping.locator.anchor().span();
                        let point_id = super::semantic::program_point_wire_id(
                            &procedure
                                .point_handle(point.id)
                                .expect("validated procedure owns its semantic event point"),
                        );
                        index
                            .intrinsic_uses
                            .entry(base)
                            .or_default()
                            .push(IndexedIntrinsicUse {
                                point: point.id,
                                point_id: point_id.into(),
                                range: Range {
                                    start_byte: span.start_byte() as usize,
                                    end_byte: span.end_byte() as usize,
                                    start_line: span.start().line() as usize + 1,
                                    end_line: span.end().line() as usize + 1,
                                },
                                source_exact: mapping.kind
                                    == crate::analyzer::semantic::SourceMappingKind::Exact,
                                classification_open: callable_ambiguous_values.contains(result)
                                    || (use_kind == ResultContractUseKind::Field
                                        && unresolved_field_locations.contains(location)),
                                kind: use_kind,
                                member,
                            });
                    }
                }
                SemanticEffect::MemoryStore { kind, location, .. } => {
                    let (base, use_kind, member) =
                        match (kind, semantics.memory_location(*location)) {
                            (
                                MemoryAccessKind::Field,
                                Some(crate::analyzer::semantic::MemoryLocation {
                                    kind: MemoryLocationKind::Field { base, member },
                                    ..
                                }),
                            ) => (
                                Some(*base),
                                Some(ResultContractUseKind::Field),
                                Some(member.clone()),
                            ),
                            (
                                MemoryAccessKind::Index,
                                Some(crate::analyzer::semantic::MemoryLocation {
                                    kind: MemoryLocationKind::Index { base, .. },
                                    ..
                                }),
                            ) => (Some(*base), Some(ResultContractUseKind::Index), None),
                            _ => (None, None, None),
                        };
                    if let (Some(base), Some(use_kind)) = (base, use_kind) {
                        let mapping = semantics
                            .source_mapping(event.source)
                            .expect("validated semantic event has a source mapping");
                        let span = mapping.locator.anchor().span();
                        let point_id = super::semantic::program_point_wire_id(
                            &procedure
                                .point_handle(point.id)
                                .expect("validated procedure owns its semantic event point"),
                        );
                        index
                            .intrinsic_uses
                            .entry(base)
                            .or_default()
                            .push(IndexedIntrinsicUse {
                                point: point.id,
                                point_id: point_id.into(),
                                range: Range {
                                    start_byte: span.start_byte() as usize,
                                    end_byte: span.end_byte() as usize,
                                    start_line: span.start().line() as usize + 1,
                                    end_line: span.end().line() as usize + 1,
                                },
                                source_exact: mapping.kind
                                    == crate::analyzer::semantic::SourceMappingKind::Exact,
                                classification_open: use_kind == ResultContractUseKind::Field
                                    && unresolved_field_locations.contains(location),
                                kind: use_kind,
                                member,
                            });
                    }
                }
                SemanticEffect::ValueUse {
                    kind: ValueUseKind::Dereference,
                    value,
                } => {
                    let mapping = semantics
                        .source_mapping(event.source)
                        .expect("validated semantic event has a source mapping");
                    let span = mapping.locator.anchor().span();
                    let point_id = super::semantic::program_point_wire_id(
                        &procedure
                            .point_handle(point.id)
                            .expect("validated procedure owns its semantic event point"),
                    );
                    index
                        .intrinsic_uses
                        .entry(*value)
                        .or_default()
                        .push(IndexedIntrinsicUse {
                            point: point.id,
                            point_id: point_id.into(),
                            range: Range {
                                start_byte: span.start_byte() as usize,
                                end_byte: span.end_byte() as usize,
                                start_line: span.start().line() as usize + 1,
                                end_line: span.end().line() as usize + 1,
                            },
                            source_exact: mapping.kind
                                == crate::analyzer::semantic::SourceMappingKind::Exact,
                            classification_open: false,
                            kind: ResultContractUseKind::Dereference,
                            member: None,
                        });
                }
                _ => {}
            }
        }
    }

    for (target, value) in assignments {
        if converted_values.contains(&value) {
            index
                .assigned_bindings_by_converted_value
                .entry(value)
                .or_default()
                .push(target);
            index
                .converted_values_by_binding
                .entry(target)
                .or_default()
                .push(value);
        }
    }
    for values in index.assignment_conversions.values_mut() {
        values.sort_unstable();
        values.dedup();
    }
    for values in index
        .assignment_conversion_sources_by_converted_value
        .values_mut()
    {
        values.sort_unstable();
        values.dedup();
    }
    for points in index
        .assignment_conversion_points_by_converted_value
        .values_mut()
    {
        points.sort_unstable();
        points.dedup();
    }
    for values in index.assigned_bindings_by_converted_value.values_mut() {
        values.sort_unstable();
        values.dedup();
    }
    for values in index.converted_values_by_binding.values_mut() {
        values.sort_unstable();
        values.dedup();
    }

    for call in semantics.call_sites() {
        if let Some(receiver) = call.receiver {
            index
                .receiver_call_ids_by_value
                .entry(receiver)
                .or_default()
                .push(call.id);
            if let Some(source) = index
                .deferred_capture_sources
                .get(&receiver)
                .copied()
                .flatten()
            {
                index
                    .deferred_call_ids_by_source
                    .entry(source)
                    .or_default()
                    .push(call.id);
            }
        }
        let fallback_range = semantic_call_range(semantics, call);
        for (argument_ordinal, argument) in call.arguments.iter().enumerate() {
            let argument_ordinal = u32::try_from(argument_ordinal)
                .expect("semantic call argument ordinals fit the portable u32 contract");
            let mapping = semantics
                .value(argument.value)
                .and_then(|value| semantics.source_mapping(value.source));
            let semantic_range = mapping.map(|mapping| {
                let span = mapping.locator.anchor().span();
                Range {
                    start_byte: span.start_byte() as usize,
                    end_byte: span.end_byte() as usize,
                    start_line: span.start().line() as usize + 1,
                    end_line: span.end().line() as usize + 1,
                }
            });
            let Some(range) = fallback_range else {
                continue;
            };
            let indexed = IndexedCallArgumentUse {
                call: call.id,
                argument_ordinal,
                range,
                semantic_range,
                range_exact: mapping.is_some_and(|mapping| {
                    mapping.kind == crate::analyzer::semantic::SourceMappingKind::Exact
                }),
                expansion_exact: matches!(
                    argument.expansion,
                    CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                ),
            };
            index
                .call_argument_uses_by_value
                .entry(argument.value)
                .or_default()
                .push(indexed.clone());

            let mut transparent = argument.value;
            let mut visited = HashSet::default();
            while visited.insert(transparent)
                && let Some((source, source_range)) =
                    transparent_assignment_sources.get(&transparent).copied()
            {
                let mut inner = indexed.clone();
                inner.semantic_range = Some(source_range);
                index
                    .call_argument_uses_by_value
                    .entry(source)
                    .or_default()
                    .push(inner);
                transparent = source;
            }
        }
    }
    for uses in index.intrinsic_uses.values_mut() {
        uses.sort_unstable_by(|left, right| {
            (
                left.point.get(),
                left.range.start_byte,
                left.range.end_byte,
                left.kind.label(),
            )
                .cmp(&(
                    right.point.get(),
                    right.range.start_byte,
                    right.range.end_byte,
                    right.kind.label(),
                ))
        });
        uses.dedup();
    }
    for calls in index.receiver_call_ids_by_value.values_mut() {
        calls.sort_unstable();
        calls.dedup();
    }
    for uses in index.call_argument_uses_by_value.values_mut() {
        uses.sort_unstable_by_key(|use_| {
            (
                use_.call,
                use_.argument_ordinal,
                use_.range.start_byte,
                use_.range.end_byte,
            )
        });
        uses.dedup();
    }
    for calls in index.deferred_call_ids_by_source.values_mut() {
        calls.sort_unstable();
        calls.dedup();
    }
    for event in &derivation.events {
        if event.event_class == StateEventClass::Establish {
            index
                .establishment_events_by_value
                .entry(event.value)
                .or_default()
                .push(event.event);
        }
    }
    index
}

#[derive(Default)]
struct ResultContractNameInventory {
    members: HashMap<(String, String, bool), ResultContractArities>,
}

#[derive(Default)]
struct ResultContractArities(Vec<CallableArity>);

impl ResultContractArities {
    fn insert(&mut self, arity: CallableArity) {
        if !self.0.contains(&arity) {
            self.0.push(arity);
        }
    }

    fn accepts(&self, actual_parameter_count: usize) -> bool {
        self.0
            .iter()
            .any(|arity| arity.accepts(actual_parameter_count))
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static EFFECT_UNKNOWN_DISPATCH: std::cell::Cell<Option<Incompleteness>> = const { std::cell::Cell::new(None) };
    static EFFECT_DISPATCH_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static EFFECT_MODEL_CENSUS_OPEN: std::cell::Cell<Option<crate::analyzer::semantic_model::FamilyOpen>> = const { std::cell::Cell::new(None) };
    static EFFECT_MODEL_CENSUS_FILLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Exercise propagation of a provider failure through effect projections.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effect_dispatch_provider_failure_for_test<T>(run: impl FnOnce() -> T) -> T {
    with_unknown_dispatch(
        Incompleteness::Operational(DerivationExecutionCause::Provider),
        run,
    )
}

/// Exercise fallback after an unknown dispatch without a provider failure.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effect_unknown_dispatch_for_test<T>(run: impl FnOnce() -> T) -> T {
    with_unknown_dispatch(Incompleteness::Content, run)
}

#[cfg(any(test, feature = "test-support"))]
fn with_unknown_dispatch<T>(cause: Incompleteness, run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            EFFECT_UNKNOWN_DISPATCH.set(None);
        }
    }
    assert!(
        EFFECT_UNKNOWN_DISPATCH.replace(Some(cause)).is_none(),
        "nested dispatch injection"
    );
    let _reset = Reset;
    run()
}

/// Count effect adapter dispatch attempts on the calling thread.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effect_dispatch_count_for_test<T>(run: impl FnOnce() -> T) -> (T, usize) {
    EFFECT_DISPATCH_COUNT.set(0);
    let result = run();
    (result, EFFECT_DISPATCH_COUNT.get())
}

/// Count actual census fills on the calling thread.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effect_model_census_count_for_test<T>(run: impl FnOnce() -> T) -> (T, usize) {
    EFFECT_MODEL_CENSUS_FILLS.set(0);
    let result = run();
    (result, EFFECT_MODEL_CENSUS_FILLS.get())
}

/// Inject an open model census for testing its propagation.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effect_model_census_open_for_test<T>(
    open: crate::analyzer::semantic_model::FamilyOpen,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            EFFECT_MODEL_CENSUS_OPEN.set(None);
        }
    }
    assert!(EFFECT_MODEL_CENSUS_OPEN.replace(Some(open)).is_none());
    let _reset = Reset;
    run()
}

fn result_use_tree(
    analyzer: &dyn IAnalyzer,
    language: crate::analyzer::Language,
    source: &str,
) -> Option<tree_sitter::Tree> {
    let mut parser = tree_sitter::Parser::new();
    let grammar = crate::analyzer::parser_language_for(language)
        .expect("the result-use language grammar is installed");
    parser
        .set_language(&grammar)
        .expect("the result-use grammar matches tree-sitter");
    let tree = parser.parse(source, None);
    if tree.is_none() {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "result-use parser did not produce a tree".into(),
            ),
        );
    }
    tree
}

impl EffectTraversalCache {
    pub(super) fn with_active_semantic_models(
        models: Option<Arc<ResolvedActiveSemanticModels>>,
    ) -> Self {
        Self {
            models: CaptureScopedMemo::new(Some(models)),
            ..Self::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn facts_for_effects(
        &mut self,
        analyzer: &dyn IAnalyzer,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
        cache_profile: &mut Option<QueryCacheProfile>,
    ) -> Option<Arc<FileFacts>> {
        if let Some(facts) = self.facts.read(&memo_attribution(analyzer), |facts| {
            facts.get(file).cloned()
        }) {
            return facts;
        }
        semantic.effect_work.source_acquisitions =
            semantic.effect_work.source_acquisitions.saturating_add(1);
        let resolved = match receiver::receiver_facts_for_pipeline_row(
            analyzer,
            &[],
            file,
            &mut HashMap::default(),
            budget,
            limits,
            cancellation,
            diagnostics,
            cache_profile,
        ) {
            PipelineReceiverFacts::Available(facts, _) => {
                semantic.effect_work.source_bytes = semantic
                    .effect_work
                    .source_bytes
                    .saturating_add(facts.source().len() as u64);
                Some(facts)
            }
            PipelineReceiverFacts::Unavailable | PipelineReceiverFacts::Halted => None,
        };
        self.facts.read_mut(&memo_attribution(analyzer), |facts| {
            facts.insert(file.clone(), resolved.clone())
        });
        resolved
    }

    fn models(&mut self, analyzer: &dyn IAnalyzer) -> Option<Arc<ResolvedActiveSemanticModels>> {
        let Self { models, .. } = self;
        let attribution = memo_attribution(analyzer);
        models.read_mut(&attribution, |models| {
            models
                .get_or_insert_with(|| analyzer.active_semantic_models())
                .clone()
        })
    }

    /// Memoize complete, partial and open census answers in the query capture.
    fn js_ts_obligation_targets(
        &mut self,
        analyzer: &dyn IAnalyzer,
        language: crate::analyzer::Language,
    ) -> JsTsObligationTargets {
        let models = self.models(analyzer);
        let attribution = memo_attribution(analyzer);
        self.js_ts_obligation_targets
            .read_mut(&attribution, |memo| {
                if let Some(answer) = memo.get(&language) {
                    return answer.clone();
                }
                let answer = Self::build_js_ts_obligation_targets(analyzer, language, models);
                memo.insert(language, answer.clone());
                answer
            })
    }

    /// A conservative census of targets the JS/TS reviewed binding may accept.
    /// Retain every receiver summary with selected evidence; binding, uniqueness,
    /// arity and obligation checks are deliberately left to the final filter.
    fn build_js_ts_obligation_targets(
        analyzer: &dyn IAnalyzer,
        language: crate::analyzer::Language,
        models: Option<Arc<ResolvedActiveSemanticModels>>,
    ) -> JsTsObligationTargets {
        #[cfg(any(test, feature = "test-support"))]
        EFFECT_MODEL_CENSUS_FILLS.set(EFFECT_MODEL_CENSUS_FILLS.get() + 1);
        let language_name = match language {
            crate::analyzer::Language::JavaScript => "javascript",
            crate::analyzer::Language::TypeScript => "typescript",
            _ => unreachable!("JS/TS adapter language"),
        };
        // Test-injected opens obey the same realm scoping as production catalog
        // reads: an unrelated language's content gap cannot open the JS/TS
        // census. Terminal causes (read failure, cancellation, stale
        // membership) still cover every language.
        #[cfg(any(test, feature = "test-support"))]
        if let Some(open) = EFFECT_MODEL_CENSUS_OPEN.get()
            && open.covers(language_name)
        {
            return Err(open);
        }
        let input = crate::analyzer::semantic_model::SemanticModelInput::capture(analyzer);
        let complete = input
            .activation_read()
            .is_some_and(|read| read.is_model_complete());
        if !complete {
            return Ok(None);
        }
        let mut targets = HashSet::default();
        if let Some(models) = models {
            let shards = models.shards();
            let owners = models.procedure_summary_owner_spellings(language_name, "String")?;
            models.visit_procedure_summary_targets_for_language(
                language_name,
                |digest, _shard_language, summaries| {
                    for (_, target) in summaries {
                        if !target.has_receiver {
                            continue;
                        }
                        let Some((owner, member)) = crate::analyzer::semantic::oracle::dispatch::authored_procedure_target_identity(&target.path, &target.symbol) else {
                            continue;
                        };
                        if !owners.iter().any(|name| name == owner.as_ref()) {
                            continue;
                        }
                        if shards.iter().any(|shard| {
                            shard.manifest.content_sha256 == digest
                                && shard.manifest.language == language_name
                                && reviewed_js_ts_evidence_selected(language, &target.path, &shard.matched_evidence)
                        }) {
                            targets.insert(member.to_owned());
                        }
                    }
                },
            )?;
        }
        Ok(Some(Arc::new(targets)))
    }

    fn reviewed_cpp_libc_model_active(&mut self, analyzer: &dyn IAnalyzer) -> bool {
        self.models(analyzer).is_some_and(|models| {
            models
                .shards()
                .iter()
                .any(|shard| shard.manifest.pack_id == REVIEWED_LIBC_RESULT_USE_PACK_ID)
        })
    }

    /// Reuse one typed dispatch answer across effect classifications of the
    /// same exact call. The projected answer owns no semantic handles, so it
    /// remains valid across this query's artifact windows while avoiding a
    /// second oracle traversal and a second retained-work charge.
    fn dispatch_at_source_with_cause(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        range: Range,
    ) -> DispatchAnswerWithCause {
        #[cfg(any(test, feature = "test-support"))]
        EFFECT_DISPATCH_COUNT.set(EFFECT_DISPATCH_COUNT.get() + 1);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(cause) = EFFECT_UNKNOWN_DISPATCH.get() {
            return (
                Arc::new(super::dispatch::DispatchSiteAnswer::interrupted(
                    super::dispatch::DispatchStatus::Unknown,
                    None,
                    None,
                )),
                cause,
            );
        }
        let Self {
            dispatch_answers, ..
        } = self;
        let attribution = memo_attribution(semantic.analyzer());
        dispatch_answers.read_mut(&attribution, |dispatch_answers| {
            let key = (file.clone(), range);
            let (answer, incompleteness) = if let Some((answer, cause)) = dispatch_answers.get(&key)
            {
                (Arc::clone(answer), *cause)
            } else {
                let ((answer, cause), stopped) =
                    crate::analyzer::i_analyzer::capture_provider_stop_during(
                        semantic.analyzer(),
                        || semantic.dispatch_at_source_with_cause(file, range),
                    );
                let answer = Arc::new(answer);
                if !stopped {
                    dispatch_answers.insert(key, (Arc::clone(&answer), cause));
                }
                (answer, cause)
            };
            if incompleteness.execution_cause().is_some() {
                semantic.mark_execution_dependent();
            }
            (answer, incompleteness)
        })
    }

    /// #12968: [`SemanticQueryContext::receiver_parameter_origin`], once per
    /// call for this query.
    fn receiver_parameter(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        call: &DurableCallSiteKey,
    ) -> Option<u32> {
        let attribution = memo_attribution(semantic.analyzer());
        self.receiver_parameters.read_mut(&attribution, |memo| {
            if let Some(value) = memo.get(call) {
                return *value;
            }
            let (value, stopped) = crate::analyzer::i_analyzer::capture_provider_stop_during(
                semantic.analyzer(),
                || semantic.receiver_parameter_origin(file, call),
            );
            if !stopped {
                memo.insert(call.clone(), value);
            }
            value
        })
    }

    /// #12968: [`SemanticQueryContext::argument_classes`], once per entering
    /// call for this query.
    fn argument_classes(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        call: &DurableCallSiteKey,
    ) -> Option<super::semantic::ArgumentClassesAnswer> {
        let attribution = memo_attribution(semantic.analyzer());
        self.argument_classes.read_mut(&attribution, |memo| {
            let (answer, cause) = if let Some((answer, cause)) = memo.get(call) {
                (answer.clone(), *cause)
            } else {
                let ((answer, cause), stopped) =
                    crate::analyzer::i_analyzer::capture_provider_stop_during(
                        semantic.analyzer(),
                        || semantic.argument_classes(file, call),
                    );
                if !stopped {
                    memo.insert(call.clone(), (answer.clone(), cause));
                }
                (answer, cause)
            };
            if cause.execution_cause().is_some() {
                semantic.mark_execution_dependent();
            }
            answer
        })
    }

    /// #12968: [`SemanticQueryContext::conditional_dispatch`], once per call
    /// and hypothesis for this query.
    fn conditional_dispatch(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        call: &DurableCallSiteKey,
        class: &str,
    ) -> DispatchAnswerWithCause {
        let attribution = memo_attribution(semantic.analyzer());
        self.conditional_dispatch_answers
            .read_mut(&attribution, |memo| {
                let key = (call.clone(), Box::<str>::from(class));
                let (answer, cause) = if let Some((answer, cause)) = memo.get(&key) {
                    (Arc::clone(answer), *cause)
                } else {
                    let ((answer, cause), stopped) =
                        crate::analyzer::i_analyzer::capture_provider_stop_during(
                            semantic.analyzer(),
                            || semantic.conditional_dispatch(file, call, class),
                        );
                    let answer = Arc::new(answer);
                    if !stopped {
                        memo.insert(key, (Arc::clone(&answer), cause));
                    }
                    (answer, cause)
                };
                if cause.execution_cause().is_some() {
                    semantic.mark_execution_dependent();
                }
                (answer, cause)
            })
    }

    fn native_cpp_dispatch_for_shape(
        &self,
        analyzer: &dyn IAnalyzer,
        shape: &CallShapeValue,
    ) -> Option<Arc<NativeCallTargetLookup>> {
        let Self {
            native_cpp_dispatches,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        native_cpp_dispatches.read(&attribution, |native_cpp_dispatches| {
            let file = &shape.report.outcome.file;
            is_cpp_native_file(file)
                .then(|| {
                    native_cpp_dispatches
                        .get(&(file.clone(), shape.report.outcome.range))
                        .cloned()
                })
                .flatten()
        })
    }

    fn has_native_cpp_dispatch(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        range: Range,
    ) -> bool {
        let Self {
            native_cpp_dispatches,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        native_cpp_dispatches.read(&attribution, |native_cpp_dispatches| {
            native_cpp_dispatches.contains_key(&(file.clone(), range))
        })
    }

    fn scala_native_methods(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
    ) -> Option<MethodRanges> {
        let (ranges, cause) = self
            .scala_native_methods
            .entry(file.clone())
            .or_insert_with(|| {
                if !source.contains("native") {
                    return (
                        Some(Arc::new(
                            brokk_bifrost_jvm::scala::imports::ScalaNativeMethods::Candidates(
                                HashSet::default(),
                            ),
                        )),
                        Incompleteness::Content,
                    );
                }
                match crate::analyzer::usages::get_definition::parse_tree_for_language_outcome(
                    file,
                    Language::Scala,
                    source,
                ) {
                    Ok(tree) => (
                        tree.and_then(|tree| {
                            brokk_bifrost_jvm::scala::imports::native_method_ranges(
                                tree.root_node(),
                                source,
                            )
                        })
                        .map(Arc::new),
                        Incompleteness::Content,
                    ),
                    Err(cause) => (None, Incompleteness::Operational(cause)),
                }
            });
        if cause.execution_cause().is_some() {
            // dual-write: self.reuse
            analyzer.mark_execution_dependent();
            self.reuse.join_in(EXECUTION_DEPENDENT);
        }
        ranges.clone()
    }

    /// Exact Rust calls whose nearest enclosing executable context is a
    /// `static_item` or `const_item` initializer. Such expressions are
    /// evaluated independently of the function that lexically contains a
    /// local item declaration.
    fn rust_static_const_initializer_calls(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
    ) -> Arc<HashSet<(usize, usize)>> {
        if crate::analyzer::common::language_for_file(file) != Language::Rust {
            return Arc::new(HashSet::default());
        }
        let RustInitializerCalls { ranges, cause } = self
            .rust_static_const_initializer_calls
            .entry(file.clone())
            .or_insert_with(
                || match rust_static_const_initializer_call_ranges(file, source) {
                    Ok(ranges) => RustInitializerCalls {
                        ranges: Arc::new(ranges),
                        cause: Incompleteness::Content,
                    },
                    Err(cause) => RustInitializerCalls {
                        ranges: Arc::new(HashSet::default()),
                        cause: Incompleteness::Operational(cause),
                    },
                },
            );
        if cause.execution_cause().is_some() {
            analyzer.mark_execution_dependent();
            self.reuse.join_in(EXECUTION_DEPENDENT);
        }
        Arc::clone(ranges)
    }

    fn is_rust_static_const_initializer_call(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        range: Range,
    ) -> bool {
        crate::analyzer::common::language_for_file(file) == Language::Rust
            && self
                .rust_static_const_initializer_calls(analyzer, file, source)
                .contains(&(range.start_byte, range.end_byte))
    }

    /// Classify the exact call span against the same source snapshot that
    /// supplied its structural call-shape row. One index is built per source
    /// identity, so several candidate calls do not repeatedly parse a file.
    fn java_result_use_for_shape(
        &mut self,
        analyzer: &dyn IAnalyzer,
        semantic: &mut SemanticQueryContext<'_>,
        shape: &CallShapeValue,
    ) -> Result<JavaCallResultUse, JavaCallResultUseOpen> {
        let Self {
            java_result_use_indexes,
            java_lambda_result_uses,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        java_result_use_indexes.read_mut(&attribution, |java_result_use_indexes| {
            java_lambda_result_uses.read_mut(&attribution, |java_lambda_result_uses| {
                let source = shape
                    .source()
                    .ok_or(JavaCallResultUseOpen::UnclassifiedSyntax)?;
                let outcome = &shape.report.outcome;
                let key = (
                    outcome.file.clone(),
                    ContentIdentity::hash_bytes(source.as_bytes()),
                );
                if !java_result_use_indexes.contains_key(&key) {
                    let tree = result_use_tree(analyzer, crate::analyzer::Language::Java, source)
                        .ok_or(JavaCallResultUseOpen::UnclassifiedSyntax)?;
                    java_result_use_indexes.insert(
                        key.clone(),
                        JavaCallResultUseRelationIndex::new(tree.root_node()),
                    );
                }
                let syntactic = java_result_use_indexes
                    .get(&key)
                    .expect("the source index was just installed")
                    .at_span(outcome.range.start_byte, outcome.range.end_byte);
                match syntactic {
                    Ok(site) => match site.for_port(0) {
                        CallResultUse::Discarded => return Ok(JavaCallResultUse::Discarded),
                        CallResultUse::Consumed => return Ok(JavaCallResultUse::OtherContext),
                        CallResultUse::Open(CallResultUseOpenReason::UnclassifiedSyntax) => {}
                        CallResultUse::Open(_) | CallResultUse::IntentionalDiscard(_) => {
                            return Err(JavaCallResultUseOpen::UnclassifiedSyntax);
                        }
                    },
                    Err(CallResultUseOpenReason::UnclassifiedSyntax) => {}
                    Err(CallResultUseOpenReason::MissingCall) => {
                        return Err(JavaCallResultUseOpen::MissingCall);
                    }
                    Err(CallResultUseOpenReason::AmbiguousCall) => {
                        return Err(JavaCallResultUseOpen::AmbiguousCall);
                    }
                    Err(_) => return Err(JavaCallResultUseOpen::UnclassifiedSyntax),
                }
                let lambda_key = (key.0, key.1, outcome.range);
                cached_java_lambda_result_use(java_lambda_result_uses, lambda_key, analyzer, || {
                    semantic
                        .java_expression_lambda_result_use(
                            analyzer,
                            &outcome.file,
                            source,
                            outcome.range,
                        )
                        .ok_or(JavaCallResultUseOpen::UnclassifiedSyntax)
                })
            })
        })
    }

    fn java_result_use_site_for_shape(
        &mut self,
        analyzer: &dyn IAnalyzer,
        semantic: &mut SemanticQueryContext<'_>,
        shape: &CallShapeValue,
    ) -> Result<CallResultUseSite, CallResultUseOpenReason> {
        let result_use = self
            .java_result_use_for_shape(analyzer, semantic, shape)
            .map_err(|reason| match reason {
                JavaCallResultUseOpen::MissingCall => CallResultUseOpenReason::MissingCall,
                JavaCallResultUseOpen::AmbiguousCall => CallResultUseOpenReason::AmbiguousCall,
                JavaCallResultUseOpen::UnclassifiedSyntax => {
                    CallResultUseOpenReason::UnclassifiedSyntax
                }
            })?;
        let result_use = match result_use {
            JavaCallResultUse::Discarded => CallResultUse::Discarded,
            JavaCallResultUse::OtherContext => CallResultUse::Consumed,
        };
        let outcome = &shape.report.outcome;
        Ok(CallResultUseSite::new(
            outcome.range.start_byte,
            outcome.range.end_byte,
            result_use,
        ))
    }

    fn native_result_use_for_shape(
        &mut self,
        analyzer: &dyn IAnalyzer,
        shape: &CallShapeValue,
    ) -> Result<CallResultUseSite, CallResultUseOpenReason> {
        let Self {
            native_result_use_indexes,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        native_result_use_indexes.read_mut(&attribution, |native_result_use_indexes| {
            let source = shape
                .source()
                .ok_or(CallResultUseOpenReason::UnclassifiedSyntax)?;
            let outcome = &shape.report.outcome;
            let language = crate::analyzer::common::language_for_file(&outcome.file);
            let key = (
                outcome.file.clone(),
                ContentIdentity::from_source_bytes(
                    source.as_bytes(),
                    outcome.file.language(),
                    analyzer
                        .selected_parse_variant(&outcome.file)
                        .ok_or(CallResultUseOpenReason::UnclassifiedSyntax)?,
                ),
            );
            if !native_result_use_indexes.contains_key(&key) {
                let tree = result_use_tree(analyzer, language, source)
                    .ok_or(CallResultUseOpenReason::RecoveredSyntax)?;
                let index = brokk_bifrost_analysis::analyzer::languages::language_support_for_hook(
                    language,
                    "prepare_call_result_use",
                )
                .and_then(|support| support.prepare_call_result_use(tree.root_node(), source))
                .ok_or(CallResultUseOpenReason::UnsupportedSyntax)?;
                native_result_use_indexes.insert(key.clone(), index);
            }
            native_result_use_indexes
                .get(&key)
                .expect("the native source index was just installed")
                .at_span(outcome.range.start_byte, outcome.range.end_byte)
                .cloned()
        })
    }

    /// The canonical identity of one workspace callable, cached per unit.
    ///
    /// `None` means no key could be built, which is a coverage gap and never a
    /// looser match: the owner must be a qualified prefix of the declaration's
    /// own fully-qualified name, and the persisted signature contract must
    /// describe one callable identity -- though that identity may be published
    /// as several occurrence entries, such as an in-class prototype beside the
    /// definition that completes it (#3508) -- and must decide the receiver
    /// shape.
    fn key_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<ModeledProcedureKey> {
        let Self { keys, .. } = self;
        let attribution = memo_attribution(analyzer);
        keys.read_mut(&attribution, |keys| {
            if let Some(key) = keys.get(unit) {
                return key.clone();
            }
            let key = modeled_procedure_key_for_unit(analyzer, unit);
            keys.insert(unit.clone(), key.clone());
            key
        })
    }

    fn answer_for(&mut self, analyzer: &dyn IAnalyzer, key: &ModeledProcedureKey) -> ModelAnswer {
        if let Some(answer) = self.answers.read(&memo_attribution(analyzer), |answers| {
            answers.get(key).cloned()
        }) {
            return answer;
        }
        let answer = lookup_declared_effects(analyzer, self.models(analyzer).as_deref(), key);
        self.answers
            .read_mut(&memo_attribution(analyzer), |answers| {
                answers.insert(key.clone(), answer.clone())
            });
        answer
    }

    fn result_contract_names(
        &mut self,
        analyzer: &dyn IAnalyzer,
    ) -> Arc<ResultContractNameInventory> {
        let models = self.models(analyzer);
        let Self {
            result_contract_names,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        result_contract_names.read_mut(&attribution, |result_contract_names| {
            if result_contract_names.is_none() {
                let mut inventory = ResultContractNameInventory::default();
                if let Some(models) = models {
                    let names = models.result_contract_name_inventory();
                    // A partial inventory can only miss candidates, and the
                    // query that saw it reports itself incomplete.
                    if let Some(open) = names.jvm_open {
                        analyzer.record_query_incomplete(
                            if open.is_cancellation() {
                                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::Cancelled
                            } else {
                                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                                    format!("result-contract name inventory: {}", open.reason).into(),
                                )
                            },
                        );
                    }
                    if names.jvm_open.is_some_and(|open| open.is_cancellation()) {
                        return Arc::new(inventory);
                    }
                    for (language, member, has_receiver, arity) in names.rows {
                        inventory
                            .members
                            .entry((brokk_bifrost_core::analyzer::model::semantic_pack_realm(&language).to_owned(), member, has_receiver))
                            .or_default()
                            .insert(arity);
                    }
                }
                *result_contract_names = Some(Arc::new(inventory));
            }
            result_contract_names
                .as_ref()
                .expect("result-contract name inventory was initialized")
                .clone()
        })
    }

    fn may_name_result_contract(
        &mut self,
        analyzer: &dyn IAnalyzer,
        shape: &CallShapeValue,
        application: ModeledCallApplication,
    ) -> bool {
        let outcome = &shape.report.outcome;
        let Some(member) = outcome.callee_name.as_deref() else {
            return false;
        };
        let actual_parameter_count = shape.report.arguments.len();
        let language = crate::analyzer::common::language_for_file(&outcome.file)
            .config_label()
            .to_owned();
        let member = member.to_owned();
        let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(&language).to_owned();
        let inventory = self.result_contract_names(analyzer);
        [false, true].into_iter().any(|has_receiver| {
            application_accepts_result_contract(
                application,
                &language,
                has_receiver,
                actual_parameter_count,
                |parameter_count| {
                    inventory
                        .members
                        .get(&(realm.clone(), member.clone(), has_receiver))
                        .is_some_and(|arities| arities.accepts(parameter_count))
                },
            )
        })
    }

    fn exact_source(&mut self, analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Option<Arc<str>> {
        let Self {
            exact_source_identities,
            exact_sources,
            reuse,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        exact_source_identities.read_mut(&attribution, |exact_source_identities| {
            exact_sources.read_mut(&attribution, |exact_sources| {
                if !exact_sources.contains_key(file) {
                    // The identity is meaningful only for the exact bytes retained in
                    // this file window. Invalidate it whenever a new source snapshot
                    // is fetched, including after an explicit window preparation.
                    exact_source_identities.get_mut().remove(file);
                    let source = analyzer.indexed_source(file).map(Arc::from);
                    if source.is_none() {
                        analyzer.mark_execution_dependent();
                        reuse.join_in(EXECUTION_DEPENDENT);
                    }
                    exact_sources.insert(file.clone(), source);
                }
                exact_sources
                    .get(file)
                    .expect("the exact source cache was initialized")
                    .clone()
            })
        })
    }

    /// Derive exact structural call shapes once for the current result-contract
    /// file window. The structural snapshot's complete node-and-role work is
    /// charged before the scan, and an unavailable answer is cached so a
    /// cancelled or exhausted request cannot retry the same work per row.
    fn result_member_call_shapes(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        facts: Option<&FileFacts>,
    ) -> Option<Arc<ResultMemberCallShapesByRange>> {
        let Self {
            result_member_call_shapes,
            ..
        } = self;
        let attribution = memo_attribution(semantic.analyzer());
        result_member_call_shapes.read_mut(&attribution, |result_member_call_shapes| {
            let operation = "result-member call-shape indexing";
            if result_member_call_shapes
                .as_ref()
                .is_some_and(|window| &window.file == file)
            {
                if !semantic.charge_consumer_traversal(file, 0, operation) {
                    return None;
                }
                return result_member_call_shapes
                    .as_ref()
                    .and_then(|window| window.shapes.clone());
            }

            let shapes = facts.and_then(|facts| {
                if !semantic.charge_consumer_traversal(file, facts.work_item_count(), operation) {
                    return None;
                }
                let mut shapes = ResultMemberCallShapesByRange::default();
                // One call site cannot outnumber the snapshot's nodes. This keeps
                // the structural helper explicitly bounded while preserving the
                // complete file inventory paid for above.
                for shape in call_shapes_in_file(facts, file, facts.nodes().len()) {
                    shapes
                        .entry(shape.outcome.range)
                        .and_modify(|existing| *existing = None)
                        .or_insert(Some(shape));
                }
                // Cancellation can race with the synchronous structural walk.
                // Recheck it before publishing proof-bearing cached data.
                semantic
                    .charge_consumer_traversal(file, 0, operation)
                    .then(|| Arc::new(shapes))
            });
            *result_member_call_shapes = Some(ResultMemberCallShapeWindow {
                file: file.clone(),
                shapes,
            });
            result_member_call_shapes
                .as_ref()
                .and_then(|window| window.shapes.clone())
        })
    }

    /// Index the structured value and state rows used by result-contract
    /// consumers once per procedure derivation. An unavailable index is
    /// cached so cancellation or budget exhaustion cannot restart the same
    /// procedure-wide scan for every contract row.
    fn result_use_index(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        derivation: &crate::structural::flow_state::FlowStateDerivation,
    ) -> Result<Arc<ResultUseIndex>, DerivationExecutionCause> {
        let Self {
            result_use_indexes, ..
        } = self;
        let attribution = memo_attribution(semantic.analyzer());
        result_use_indexes.read_mut(&attribution, |result_use_indexes| {
            let operation = "result-use semantic indexing";
            let artifact = Arc::downgrade(procedure.artifact());
            let retains_artifact = result_use_indexes.as_ref().is_some_and(|window| {
                &window.file == file && std::sync::Weak::ptr_eq(&window.artifact, &artifact)
            });
            if !retains_artifact {
                *result_use_indexes = Some(ResultUseIndexWindow {
                    file: file.clone(),
                    artifact,
                    indexes: HashMap::default(),
                });
            }

            let key = (procedure.id(), derivation.generation);
            if let Some(cached) = result_use_indexes
                .as_ref()
                .and_then(|window| window.indexes.get(&key))
                .cloned()
            {
                // A cached refusal answers with its own cause, before a later
                // cancellation could be charged in its place.
                let index = cached?;
                semantic.charge_consumer_traversal_cause(file, 0, operation)?;
                return Ok(index);
            }

            let semantics = procedure.semantics();
            let available = (|| {
                // The builder scans semantic events once and then joins at most
                // one pending assignment per event. Charge that exact linear
                // upper bound before inspecting event contents.
                for point in semantics.points() {
                    let steps = point.events.len().saturating_add(1).saturating_mul(2);
                    semantic.charge_consumer_traversal_cause(file, steps, operation)?;
                }
                let remaining_steps = semantics
                    .call_sites()
                    .len()
                    .saturating_add(
                        semantics
                            .call_sites()
                            .iter()
                            .map(|call| call.arguments.len())
                            .sum::<usize>(),
                    )
                    .saturating_add(semantics.memory_locations().len())
                    .saturating_add(semantics.gaps().len())
                    .saturating_add(derivation.events.len());
                semantic.charge_consumer_traversal_cause(file, remaining_steps, operation)?;
                let index = Arc::new(build_result_use_index(procedure, derivation));
                // Cancellation can race with the synchronous structured walk.
                semantic
                    .charge_consumer_traversal_cause(file, 0, operation)
                    .map(|()| index)
            })();
            result_use_indexes
                .as_mut()
                .expect("result-use index window was initialized")
                .indexes
                .insert(key, available.clone());
            available
        })
    }

    /// The refusal cause of [`Self::result_use_index`], for tests outside this module.
    #[cfg(test)]
    pub(super) fn result_use_index_refusal(
        &mut self,
        semantic: &mut SemanticQueryContext<'_>,
        file: &ProjectFile,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
        derivation: &crate::structural::flow_state::FlowStateDerivation,
    ) -> Option<DerivationExecutionCause> {
        self.result_use_index(semantic, file, procedure, derivation)
            .err()
    }

    fn replace_modeled_call_target_window(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: ProjectFile,
        lookups: HashMap<String, ModeledCallTargetLookup>,
    ) {
        let Self {
            modeled_call_targets,
            ..
        } = self;
        let attribution = memo_attribution(analyzer);
        modeled_call_targets.read_mut(&attribution, |modeled_call_targets| {
            *modeled_call_targets = Some(ModeledCallTargetWindow { file, lookups });
        })
    }

    /// Release the source snapshot retained by one artifact-independent file
    /// window while preserving activated-model and declaration-key caches.
    pub(super) fn release_file_window(&mut self) {
        self.exact_sources = CaptureScopedMemo::default();
        self.exact_source_identities = CaptureScopedMemo::default();
        self.result_assignment_conversion_proofs = CaptureScopedMemo::default();
        self.go_binding_types = CaptureScopedMemo::default();
        self.result_member_call_shapes = CaptureScopedMemo::default();
        self.result_use_indexes = CaptureScopedMemo::default();
        // Native target projections are bounded query-local results. Keep
        // them across file windows so repeated policy branches do not rerun
        // the same resolver work for the same call sites.
        self.modeled_call_targets = CaptureScopedMemo::default();
    }
}

/// Collect exact call-expression spans nested in a Rust static or constant
/// initializer, stopping at a nearer function or deferred executable body.
/// The AST kinds are required here: normalized structural facts intentionally
/// do not retain item-specific syntax kinds.
fn rust_static_const_initializer_call_ranges(
    file: &ProjectFile,
    source: &str,
) -> Result<HashSet<(usize, usize)>, DerivationExecutionCause> {
    let Some(tree) = crate::analyzer::usages::get_definition::parse_tree_for_language_outcome(
        file,
        Language::Rust,
        source,
    )?
    else {
        return Ok(HashSet::default());
    };
    let mut result = HashSet::default();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression" {
            let mut ancestor = node.parent();
            while let Some(current) = ancestor {
                match current.kind() {
                    "function_item" | "closure_expression" | "async_block" => break,
                    "static_item" | "const_item" => {
                        if current
                            .child_by_field_name("value")
                            .is_some_and(|initializer| {
                                initializer.start_byte() <= node.start_byte()
                                    && node.end_byte() <= initializer.end_byte()
                            })
                        {
                            result.insert((node.start_byte(), node.end_byte()));
                        }
                        break;
                    }
                    _ => ancestor = current.parent(),
                }
            }
        }
        let mut cursor = node.walk();
        let mut children = node.named_children(&mut cursor).collect::<Vec<_>>();
        children.reverse();
        stack.extend(children);
    }
    Ok(result)
}

fn application_accepts_result_contract(
    application: ModeledCallApplication,
    language: &str,
    has_receiver: bool,
    written_parameter_count: usize,
    mut accepts: impl FnMut(usize) -> bool,
) -> bool {
    match application {
        ModeledCallApplication::PackageFunction => {
            !has_receiver && accepts(written_parameter_count)
        }
        ModeledCallApplication::BoundReceiver => has_receiver && accepts(written_parameter_count),
        ModeledCallApplication::ReceiverBindingUnknown => {
            has_receiver
                && (accepts(written_parameter_count)
                    || (language == Language::Go.config_label()
                        && written_parameter_count
                            .checked_sub(1)
                            .is_some_and(&mut accepts)))
        }
        ModeledCallApplication::Unknown => {
            accepts(written_parameter_count)
                || (has_receiver
                    && language == Language::Go.config_label()
                    && written_parameter_count
                        .checked_sub(1)
                        .is_some_and(&mut accepts))
        }
    }
}

/// Range runs a visitor not identified by its record. Reset may re-run an
/// AfterFunc callback and cannot distinguish it from a channel timer (#21593).
fn modeled_callback_not_followed(
    effect: &crate::analyzer::semantic_model::CompiledConcurrencyEffect,
) -> bool {
    use crate::analyzer::semantic_model::{CompiledConcurrencyEffect, CompiledSyncMapOperation};
    matches!(
        effect,
        CompiledConcurrencyEffect::TaskSpawn { .. }
            | CompiledConcurrencyEffect::OnceDo { .. }
            | CompiledConcurrencyEffect::SubtestRun { .. }
            | CompiledConcurrencyEffect::SubtestCleanup { .. }
            | CompiledConcurrencyEffect::TimerReset { .. }
            | CompiledConcurrencyEffect::SyncMap {
                operation: CompiledSyncMapOperation::Range,
                ..
            }
    )
}

fn lookup_declared_effects(
    analyzer: &dyn IAnalyzer,
    models: Option<&ResolvedActiveSemanticModels>,
    key: &ModeledProcedureKey,
) -> ModelAnswer {
    let Some(models) = models else {
        return ModelAnswer::Empty;
    };
    let matched = crate::analyzer::semantic_model::procedure_summaries_with_workspace_domain(
        analyzer,
        models,
        crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
        crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            &key.language,
            &key.owner,
            &key.member,
            key.has_receiver,
            key.parameter_count,
        )
        .with_ruby_member_domain(key.ruby_is_static)
        .with_ruby_workspace_source_path(key.ruby_workspace_source_path.as_deref()),
    );
    if matched.disposition == SemanticModelMatchDisposition::Conflict {
        return ModelAnswer::Conflict;
    }
    if matched.applicability
        == crate::analyzer::semantic_model::ProcedureSummaryApplicability::Incomplete
    {
        return ModelAnswer::InputUnavailable;
    }
    match matched.disposition {
        SemanticModelMatchDisposition::Empty => ModelAnswer::Empty,
        SemanticModelMatchDisposition::Conflict => ModelAnswer::Conflict,
        SemanticModelMatchDisposition::Open(_) => ModelAnswer::InputUnavailable,
        SemanticModelMatchDisposition::Unique => {
            let Some(selected) = matched.records.first() else {
                return ModelAnswer::Empty;
            };
            let effects = selected
                .declared_effects()
                .iter()
                .map(|effect| {
                    BoundDeclaredEffect::new(
                        effect,
                        selected.shard.manifest.pack_id.clone(),
                        selected.record.model_id.clone(),
                        selected.record.id.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let result_contracts: Vec<BoundResultContract> = selected
                .result_contracts()
                .iter()
                .cloned()
                .map(|contract| BoundResultContract {
                    fresh_allocation: selected.record.effects.iter().any(|effect| {
                        matches!(
                            effect,
                            crate::analyzer::semantic_model::CompiledSummaryEffect::Allocation {
                                output: crate::analyzer::semantic_model::CompiledSummaryOutput::IndexedNormalReturn { ordinal, path: None },
                                ..
                            } if *ordinal == contract.result_ordinal
                        )
                    }),
                    contract,
                    pack_id: Some(selected.shard.manifest.pack_id.clone()),
                    model_id: Some(selected.record.model_id.clone()),
                    summary_id: Some(selected.record.id.clone()),
                })
                .collect();
            let normal_return_refinements = selected.normal_return_refinements().to_vec();
            let conditional_result_refinements = selected.conditional_result_refinements().to_vec();
            let conditional_indirect_writes = selected.conditional_indirect_writes().to_vec();
            let preconditions = selected
                .preconditions()
                .map(|preconditions| preconditions.to_vec());
            let normal_continuation_absent =
                crate::analyzer::semantic_model::procedure_match_proves_normal_continuation_absent(
                    &matched,
                );
            debug_assert!(
                !normal_continuation_absent || result_contracts.is_empty(),
                "normal_continuation_absent summary must not carry normal-return result contracts"
            );
            ModelAnswer::Modeled {
                target: Arc::new(selected.record.target.clone()),
                complete: selected.record.completeness == Completeness::Complete,
                callback_not_followed: selected
                    .record
                    .concurrency_effects
                    .iter()
                    .any(modeled_callback_not_followed)
                    || crate::analyzer::semantic_model::model::has_uncovered_callable_formal(
                        &selected.record.target.formals,
                        &selected.record.concurrency_effects,
                    ),
                unknown_execution:
                    crate::analyzer::semantic_model::model::declares_unknown_execution(
                        &selected.record.effects,
                    ),
                normal_continuation_absent,
                covers_overrides: selected.record.covers_overrides,
                effects,
                result_contracts,
                normal_return_refinements,
                conditional_result_refinements,
                conditional_indirect_writes,
                preconditions,
            }
        }
    }
}

/// The canonical identity of one fully-qualified callee the workspace does not
/// materialize, built from the resolver's own published facts (#1978).
///
/// The language label is the semantic-pack spelling the taint side already
/// binds authored summaries with, so TSX and TypeScript select the same pack
/// while an effect declaration and a data-flow summary use the same rule.
fn external_modeled_key(target: &UnmaterializedExternalTarget) -> Option<ModeledProcedureKey> {
    // Identity alone is useful for navigation but cannot bind an authored
    // claim to the body that runs. All effect and refinement readers share
    // this admission point rather than reconstructing that claim from a name.
    target
        .admits_authored_summary()
        .then(|| ModeledProcedureKey {
            ruby_is_static: target.ruby_is_static,
            ruby_workspace_source_path: None,
            language: target.language().semantic_pack_label().to_owned(),
            owner: target.owner_fqn().to_owned(),
            member: target.member().to_owned(),
            has_receiver: target.has_receiver(),
            parameter_count: target.arity(),
        })
}

/// The graph identity of an external member, minted from its canonical key so
/// two arms naming the same member share one leaf node.
fn external_procedure_identity(key: &ModeledProcedureKey) -> String {
    let mut digest = LengthDelimitedDigest::new(EXTERNAL_EFFECT_PROCEDURE_ID_DOMAIN);
    digest.push(key.language.as_bytes());
    digest.push(key.owner.as_bytes());
    digest.push(key.member.as_bytes());
    digest.push(&[u8::from(key.has_receiver)]);
    digest.push(&key.parameter_count.to_le_bytes());
    if key.language == "ruby"
        && let Some(domain) = key.ruby_is_static
    {
        digest.push(&[u8::from(domain)]);
    }
    digest.finish().to_string()
}

/// Derive the direct effect rows of one already-derived call shape.
pub(super) fn call_effect_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    if shape.source().is_some_and(|source| {
        cache.is_rust_static_const_initializer_call(analyzer, &outcome.file, source, outcome.range)
    }) {
        return Vec::new();
    }
    let diagnostics_start = diagnostics.len();
    let DispatchedArms {
        status,
        arms,
        call_contexts: _,
        gap_evidence,
    } = dispatch_arms(
        analyzer,
        semantic,
        cache,
        diagnostics,
        &outcome.file,
        outcome.range,
    );
    GapCapture::absorb_current(gap_evidence);
    let report_arms = arms
        .iter()
        .map(|arm| arm.effect.clone())
        .collect::<Vec<_>>();
    let report = Arc::new(call_effect_report(
        &outcome.file,
        &outcome.site_id,
        &outcome.site_ast_id,
        outcome.range,
        status,
        &report_arms,
    ));
    let rendered_callees = Arc::new(
        arms.into_iter()
            .filter_map(|arm| {
                let unit = arm.callee?;
                let range = analyzer
                    .ranges_of(&unit)
                    .into_iter()
                    .min_by_key(primary_range_key)?;
                Some((arm.effect.target_id, DeclarationValue::new(unit, range)))
            })
            .collect::<BTreeMap<_, _>>(),
    );
    record_coverage(cache, diagnostics, &outcome.file, report.coverage);
    if coverage_gap_code(report.coverage).is_some()
        && !operational_call_site_recorded(
            &diagnostics[diagnostics_start..],
            &outcome.file,
            outcome.range,
        )
    {
        let rendered = render::render_source_range(
            analyzer,
            &outcome.file,
            &outcome.range,
            &mut cache.diagnostic_sources,
        );
        let location = brokk_bifrost_rql_api::structural::results::gap_site_location(
            None,
            &rendered,
            outcome.range.start_byte,
            outcome.range.end_byte,
        );
        record_call_coverage_site(
            &rel_path_string(&outcome.file),
            location,
            report.coverage,
            report.reason(),
        );
    }
    (0..report.rows.len())
        .map(|index| {
            pipeline_expansion(PipelineValue::CallEffect(Box::new(CallEffectValue {
                report: Arc::clone(&report),
                seed: shape.seed.clone(),
                callees: Arc::clone(&rendered_callees),
                index,
            })))
        })
        .collect()
}

/// Retain a call shape only when every resolved arm positively selects the
/// same activated result contract. Unresolved or conclusively unmodeled calls
/// are ordinary non-matches: this is a candidate-discovery filter, not the
/// mandatory relation emitted by `call_result_contract_expansions`.
pub(super) fn result_contract_call_expansions(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let Some(answer) = cache
        .modeled_call_targets
        .read(&memo_attribution(analyzer), |targets| {
            targets
                .as_ref()
                .filter(|window| window.file == outcome.file)
                .and_then(|window| window.lookups.get(&outcome.site_id))
                .cloned()
        })
    else {
        return Vec::new();
    };
    let dispatch_incompleteness = match answer.coverage {
        ModeledCallTargetCoverage::Cancelled => {
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        }
        ModeledCallTargetCoverage::Truncated => {
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        }
        _ => Incompleteness::Content,
    };
    if answer.arms.is_empty() {
        if matches!(
            answer.coverage,
            ModeledCallTargetCoverage::Open
                | ModeledCallTargetCoverage::Truncated
                | ModeledCallTargetCoverage::Unsupported
                | ModeledCallTargetCoverage::Cancelled
        ) && cache.may_name_result_contract(analyzer, shape, answer.call_application)
        {
            let coverage =
                modeled_call_target_coverage(analyzer, &mut cache.reuse, answer.coverage);
            record_result_contract_dispatch_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(coverage, dispatch_incompleteness),
            );
        }
        return Vec::new();
    }

    let mut common_contracts: Option<Vec<BoundResultContract>> = None;
    for arm in &answer.arms {
        let contracts = match classify_result_contract_model(
            cache.answer_for(analyzer, &arm.key),
            answer.coverage == ModeledCallTargetCoverage::Exhaustive,
        ) {
            ResultContractModel::Complete { contracts, .. } => contracts,
            ResultContractModel::NonReturning { .. } | ResultContractModel::Empty => Vec::new(),
            ResultContractModel::Incomplete
            | ResultContractModel::Conflict
            | ResultContractModel::InputUnavailable => {
                let coverage =
                    modeled_call_target_coverage(analyzer, &mut cache.reuse, answer.coverage)
                        .meet(EffectCoverage::Open);
                record_result_contract_dispatch_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(
                        coverage,
                        dispatch_incompleteness.combine(Incompleteness::Content),
                    ),
                );
                return Vec::new();
            }
        };
        match &mut common_contracts {
            None => common_contracts = Some(contracts),
            Some(common) => retain_common_result_contracts(common, &contracts),
        }
    }

    if common_contracts.as_ref().is_none_or(Vec::is_empty) {
        return Vec::new();
    }
    let coverage = modeled_call_target_coverage(analyzer, &mut cache.reuse, answer.coverage);
    if coverage != EffectCoverage::Exhaustive {
        record_result_contract_dispatch_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(coverage, dispatch_incompleteness),
        );
        return Vec::new();
    }

    vec![pipeline_expansion(PipelineValue::CallShape(shape.clone()))]
}

#[cfg(any(test, feature = "test-support"))]
static CANCELLED_MODELED_CALL_COVERAGES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Positive path witness for the cancelled cached-lookup regression.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn cancelled_modeled_call_coverages_for_test() -> usize {
    CANCELLED_MODELED_CALL_COVERAGES.load(std::sync::atomic::Ordering::Relaxed)
}

fn modeled_call_target_coverage(
    analyzer: &dyn IAnalyzer,
    reuse: &mut ReuseVerdict,
    coverage: ModeledCallTargetCoverage,
) -> EffectCoverage {
    match coverage {
        ModeledCallTargetCoverage::Exhaustive => EffectCoverage::Exhaustive,
        ModeledCallTargetCoverage::Unmodeled => EffectCoverage::Exhaustive,
        ModeledCallTargetCoverage::Open => EffectCoverage::Open,
        ModeledCallTargetCoverage::Cancelled => {
            #[cfg(any(test, feature = "test-support"))]
            CANCELLED_MODELED_CALL_COVERAGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=cancelled",
                    file!(),
                    line!()
                )
            });
            analyzer.mark_execution_dependent();
            analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
            reuse.join_in(EXECUTION_DEPENDENT);
            EffectCoverage::Open
        }
        ModeledCallTargetCoverage::Truncated => {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=budget:effect_coverage",
                    file!(),
                    line!()
                )
            });
            analyzer.mark_execution_dependent();
            analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
            reuse.join_in(EXECUTION_DEPENDENT);
            EffectCoverage::Truncated
        }
        ModeledCallTargetCoverage::Unsupported => EffectCoverage::Unsupported,
    }
}

/// Resolve all result-contract candidate call targets in one file with one
/// exact-source parse and one definition-resolution batch. The retained
/// products are canonical model keys and typed coverage only; they own no
/// semantic artifact handles.
pub(super) fn prepare_result_contract_call_lookups(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    shapes: &[&CallShapeValue],
) {
    let Some(first) = shapes.first() else {
        return;
    };
    let file = &first.report.outcome.file;
    debug_assert!(
        shapes
            .iter()
            .all(|shape| &shape.report.outcome.file == file)
    );
    let reports = shapes
        .iter()
        .map(|shape| shape.report.as_ref())
        .collect::<Vec<_>>();
    prepare_modeled_call_target_lookups(analyzer, cache, limits, cancellation, file, &reports);
    cache
        .exact_sources
        .read_mut(&memo_attribution(analyzer), |sources| sources.remove(file));
    cache
        .exact_source_identities
        .read_mut(&memo_attribution(analyzer), |identities| {
            identities.get_mut().remove(file)
        });
}

/// Resolve C/C++ targets once for the current B4 file window. The native
/// declaration proof can consume the shared resolver's target projection
/// without materializing a semantic artifact for every call site when the
/// resolver closes the target set.
pub(super) fn prepare_native_cpp_dispatches(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    file_shapes: &[&CallShapeValue],
) {
    let Some(first) = file_shapes.first() else {
        return;
    };
    let file = &first.report.outcome.file;
    debug_assert!(
        file_shapes
            .iter()
            .all(|shape| &shape.report.outcome.file == file)
    );
    if !is_cpp_native_file(file) || file_shapes.len() > MAX_NATIVE_CPP_DISPATCH_CACHE {
        return;
    }
    let Some(exact_source) = cache.exact_source(analyzer, file) else {
        return;
    };
    let dispatch_shapes = file_shapes
        .iter()
        .copied()
        .filter(|shape| {
            !cache.has_native_cpp_dispatch(analyzer, file, shape.report.outcome.range)
                && cache
                    .native_result_use_for_shape(analyzer, shape)
                    .is_ok_and(|site| {
                        site.overrides().is_empty()
                            && matches!(site.for_port(0), CallResultUse::Discarded)
                    })
        })
        .collect::<Vec<_>>();
    if dispatch_shapes.is_empty() {
        return;
    }
    let reports = dispatch_shapes
        .iter()
        .map(|shape| shape.report.as_ref())
        .collect::<Vec<_>>();
    let lookups = native_call_targets_for_shapes(
        analyzer,
        &reports,
        exact_source,
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 1,
            max_source_bytes: limits.semantic.max_source_bytes,
            max_candidates: limits.max_fact_nodes,
        },
        cancellation,
    );
    for (shape, lookup) in dispatch_shapes.into_iter().zip(lookups) {
        if cache
            .native_cpp_dispatches
            .read(&memo_attribution(analyzer), |dispatches| dispatches.len())
            >= MAX_NATIVE_CPP_DISPATCH_QUERY_CACHE
        {
            break;
        }
        cache
            .native_cpp_dispatches
            .read_mut(&memo_attribution(analyzer), |dispatches| {
                dispatches.insert((file.clone(), shape.report.outcome.range), Arc::new(lookup))
            });
    }
}

fn prepare_modeled_call_target_lookups(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    file: &ProjectFile,
    shapes: &[&crate::analyzer::usages::call_shape::CallShapeReport],
) {
    let Some(exact_source) = cache.exact_source(analyzer, file) else {
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            shapes
                .iter()
                .map(|shape| {
                    (
                        shape.outcome.site_id.clone(),
                        ModeledCallTargetLookup {
                            arms: Vec::new(),
                            call_application: ModeledCallApplication::Unknown,
                            coverage: ModeledCallTargetCoverage::Unsupported,
                        },
                    )
                })
                .collect(),
        );
        return;
    };
    let lookups = modeled_call_targets_for_shapes(
        analyzer,
        shapes,
        exact_source,
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 1,
            max_source_bytes: limits.semantic.max_source_bytes,
            // Each input shape came from the structural-fact pipeline bounded
            // by this same limit. The dispatch limit itself is the separate
            // per-call target-arm cap, not a second batch-site counter.
            max_candidates: limits.max_fact_nodes,
        },
        cancellation,
    );
    cache.replace_modeled_call_target_window(
        analyzer,
        file.clone(),
        shapes
            .iter()
            .zip(lookups)
            .map(|(shape, lookup)| (shape.outcome.site_id.clone(), lookup))
            .collect(),
    );
}

fn prepare_result_operation_call_lookups(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    file: &ProjectFile,
    shapes_by_range: &ResultMemberCallShapesByRange,
) {
    let mut shapes = shapes_by_range
        .values()
        .filter_map(Option::as_ref)
        .collect::<Vec<_>>();
    shapes.sort_unstable_by_key(|shape| {
        (
            shape.outcome.range.start_byte,
            shape.outcome.range.end_byte,
            shape.outcome.site_id.as_str(),
        )
    });
    shapes.dedup_by(|left, right| left.outcome.site_id == right.outcome.site_id);
    if cache
        .modeled_call_targets
        .read(&memo_attribution(analyzer), |targets| {
            targets.as_ref().is_some_and(|window| {
                &window.file == file
                    && shapes
                        .iter()
                        .all(|shape| window.lookups.contains_key(&shape.outcome.site_id))
            })
        })
    {
        return;
    }
    prepare_modeled_call_target_lookups(analyzer, cache, limits, cancellation, file, &shapes);
}

/// Project the result-validity contracts that every possible dispatch arm
/// agrees on. A contract is applicable only when it is common to the whole arm
/// set; selecting one modeled arm out of a dynamic call would turn pack order
/// into semantics.
#[allow(clippy::too_many_arguments)]
pub(super) fn call_result_contract_expansions<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let arm_count = answer.arms.len();
    let mut modeled_arm_count = 0usize;
    let mut model_conflict = false;
    let mut model_input_unavailable = false;
    let mut model_summary_incomplete = false;
    let mut has_incomplete_modeled_arm = false;
    let mut every_arm_closed = !answer.arms.is_empty();
    let mut every_arm_proven = !answer.arms.is_empty();
    let mut common_contracts: Option<Vec<BoundResultContract>> = None;
    let mut keys = Vec::with_capacity(arm_count);

    for arm in &answer.arms {
        every_arm_proven &= arm.proof == DispatchProof::Proven;
        let key = match &arm.target_unit {
            Some(unit) => cache.key_for(analyzer, unit),
            None => arm
                .unmaterialized_target
                .as_ref()
                .and_then(external_modeled_key),
        };
        let model = key
            .as_ref()
            .map(|key| cache.answer_for(analyzer, key))
            .unwrap_or(ModelAnswer::Empty);
        let (contracts, closes) = match classify_result_contract_model(
            model,
            answer.coverage == crate::analyzer::semantic::CandidateCoverage::Exhaustive,
        ) {
            ResultContractModel::Complete {
                contracts,
                covers_overrides,
            } => {
                modeled_arm_count = modeled_arm_count.saturating_add(1);
                let closes = key.as_ref().is_some_and(|key| {
                    covers_overrides || !target_needs_override_claim(key.has_receiver, false)
                });
                (contracts, closes)
            }
            ResultContractModel::NonReturning { covers_overrides } => {
                modeled_arm_count = modeled_arm_count.saturating_add(1);
                has_incomplete_modeled_arm = true;
                let closes = key.as_ref().is_some_and(|key| {
                    covers_overrides || !target_needs_override_claim(key.has_receiver, false)
                });
                (Vec::new(), closes)
            }
            ResultContractModel::Incomplete => {
                modeled_arm_count = modeled_arm_count.saturating_add(1);
                has_incomplete_modeled_arm = true;
                model_summary_incomplete = true;
                (Vec::new(), false)
            }
            ResultContractModel::Conflict => {
                model_conflict = true;
                (Vec::new(), false)
            }
            ResultContractModel::InputUnavailable => {
                model_input_unavailable = true;
                (Vec::new(), false)
            }
            // No active summary is a conclusive non-applicability result for
            // an exact canonical arm, not a claim about unmodeled behavior.
            ResultContractModel::Empty => (Vec::new(), key.is_some()),
        };
        every_arm_closed &= closes;
        match &mut common_contracts {
            None => common_contracts = Some(contracts),
            Some(common) => retain_common_result_contracts(common, &contracts),
        }
        keys.push(key);
    }

    let mut coverage = coverage_for(answer.coverage);
    if answer.coverage == crate::analyzer::semantic::CandidateCoverage::Open
        && !answer.arms.is_empty()
        && residual_discharged(&answer, &answer.unnamed_boundaries, every_arm_closed)
    {
        coverage = EffectCoverage::Exhaustive;
    }
    let mut reason = match answer.outcome {
        "unsupported" => {
            coverage = EffectCoverage::Unsupported;
            Some(EffectReason::DispatchUnsupported)
        }
        "cancelled" | "exceeded_budget" => {
            coverage = coverage.meet(EffectCoverage::Open);
            Some(EffectReason::DispatchInterrupted)
        }
        _ if answer.arms.is_empty() => {
            coverage = EffectCoverage::Open;
            Some(EffectReason::DispatchUnresolved)
        }
        _ => None,
    };
    if model_conflict {
        coverage = coverage.meet(EffectCoverage::Open);
        reason = Some(EffectReason::ModelConflict);
    } else if model_input_unavailable {
        coverage = coverage.meet(EffectCoverage::Open);
        reason = Some(EffectReason::ModelInputUnavailable);
    } else if coverage == EffectCoverage::Truncated {
        reason.get_or_insert(EffectReason::DispatchTruncated);
    } else if model_summary_incomplete {
        coverage = coverage.meet(EffectCoverage::Open);
        reason.get_or_insert(EffectReason::ModelSummaryIncomplete);
    } else if coverage == EffectCoverage::Open && reason.is_none() {
        reason = Some(EffectReason::DispatchUnresolved);
    }
    record_result_contract_dispatch_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(
            coverage,
            if model_conflict || model_input_unavailable || model_summary_incomplete {
                dispatch_incompleteness.combine(Incompleteness::Content)
            } else {
                dispatch_incompleteness
            },
        ),
    );

    let single_arm = (answer.arms.len() == 1).then(|| &answer.arms[0]);
    let target_id = single_arm.map(|arm| arm.target_id.clone());
    let modeled_target = (!has_incomplete_modeled_arm)
        .then(|| single_arm.and_then(|_| keys.first().cloned()).flatten())
        .flatten();
    // Only the Go-gated field proof (modeled_pointer_result_field) reads the
    // selection, so other languages skip the model reads entirely.
    let selected_callable = modeled_target
        .as_ref()
        .filter(|key| key.language == "go")
        .and_then(|key| {
            let overlay = analyzer.semantic_model_overlay_read().published()?;
            let descriptor = single_arm
                .and_then(|arm| arm.unmaterialized_target.as_ref())
                .and_then(|target| target.selected_external_descriptor.as_ref());
            let application = super::call_binding::structured_model_application(shape);
            let matched =
                brokk_bifrost_analysis::analyzer::semantic_model::selected_model_callable(
                    analyzer,
                    &overlay,
                    crate::analyzer::semantic_model::SemanticModelCallableKey::new(
                        &key.language,
                        &key.owner,
                        &key.member,
                        key.has_receiver,
                        key.parameter_count,
                    ),
                    descriptor,
                    &application,
                )?;
            let matched = matched.matched;
            // Go has no overloads. Partial inventory does not erase one positive
            // declaration, but ambiguous provenance or application shapes stay open.
            use crate::analyzer::semantic_model::{
                SemanticModelCallableDisposition as Disposition,
                SemanticModelCallableIncompleteReason as Incomplete,
            };
            if !matches!(
                matched.disposition,
                Disposition::Unique | Disposition::Incomplete(Incomplete::PartialModel)
            ) {
                return None;
            }
            let [symbol] = matched.records.as_slice() else {
                return None;
            };
            Some(ModelSymbolRef {
                symbol_id: symbol.id.clone(),
                provider: ModelProvider::from(&symbol.provenance),
            })
        });
    let callee = single_arm
        .and_then(|arm| arm.target_unit.as_ref())
        .and_then(|unit| {
            analyzer
                .ranges_of(unit)
                .into_iter()
                .min_by_key(primary_range_key)
                .map(|range| DeclarationValue::new(unit.clone(), range))
        });
    let callee_symbol = keys
        .first()
        .and_then(Option::as_ref)
        .filter(|first| keys.iter().all(|key| key.as_ref() == Some(*first)))
        .map(ModeledProcedureKey::display);
    let proof = (!answer.arms.is_empty()).then_some(if every_arm_proven {
        EffectProof::Proven
    } else {
        EffectProof::Unproven
    });

    let contracts = common_contracts.unwrap_or_default();
    if contracts.is_empty() {
        return vec![pipeline_expansion(PipelineValue::CallResultContract(
            Box::new(CallResultContractValue {
                file: outcome.file.clone(),
                range: outcome.range,
                id: result_contract_row_id(&outcome.site_id, None),
                site_id: outcome.site_id.clone(),
                site_ast_id: outcome.site_ast_id.clone(),
                target_id,
                modeled_target,
                selected_callable,
                callee,
                callee_symbol,
                result_ordinal: None,
                condition_result_ordinal: None,
                predicate: None,
                result_success_predicate: None,
                proof,
                coverage,
                reason,
                pack_id: None,
                model_id: None,
                summary_id: None,
                arm_count,
                modeled_arm_count,
                terminal: true,
                result_use_count: None,
                unguarded_result_use_count: None,
                use_validation: None,
                use_validation_coverage: None,
                success_guard_coverage: None,
                success_guard_edges: Vec::new(),
                possible_success_guard_edges: Vec::new(),
                fresh_allocation: false,
                member_contracts: Vec::new(),
            }),
        ))];
    }

    contracts
        .into_iter()
        .map(|bound| {
            let guards = result_contract_success_guards(
                analyzer,
                workspace,
                semantic,
                cache,
                flow_state_cache,
                cancellation,
                &outcome.file,
                outcome.range,
                &outcome.site_id,
                &outcome.site_ast_id,
                modeled_target.as_ref(),
                selected_callable.as_ref(),
                &bound.contract,
            );
            if guards.coverage != EffectCoverage::Exhaustive {
                record_result_contract_guard_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(
                        guards.coverage,
                        guards.incompleteness.combine(dispatch_incompleteness),
                    ),
                );
            }
            pipeline_expansion(PipelineValue::CallResultContract(Box::new(
                CallResultContractValue {
                    file: outcome.file.clone(),
                    range: outcome.range,
                    id: result_contract_row_id(&outcome.site_id, Some(&bound.contract)),
                    site_id: outcome.site_id.clone(),
                    site_ast_id: outcome.site_ast_id.clone(),
                    target_id: target_id.clone(),
                    modeled_target: modeled_target.clone(),
                    selected_callable: selected_callable.clone(),
                    callee: callee.clone(),
                    callee_symbol: callee_symbol.clone(),
                    result_ordinal: Some(bound.contract.result_ordinal),
                    condition_result_ordinal: bound.contract.condition_result_ordinal,
                    predicate: bound.contract.predicate,
                    result_success_predicate: bound.contract.result_success_predicate,
                    proof,
                    coverage,
                    reason,
                    pack_id: bound.pack_id,
                    model_id: bound.model_id,
                    summary_id: bound.summary_id,
                    arm_count,
                    modeled_arm_count,
                    terminal: false,
                    result_use_count: None,
                    unguarded_result_use_count: None,
                    use_validation: None,
                    use_validation_coverage: None,
                    success_guard_coverage: Some(guards.coverage),
                    success_guard_edges: guards
                        .edges
                        .iter()
                        .map(|edge| edge.durable_locator())
                        .collect(),
                    possible_success_guard_edges: guards
                        .possible_edges
                        .iter()
                        .map(|edge| edge.durable_locator())
                        .collect(),
                    fresh_allocation: bound.fresh_allocation,
                    member_contracts: bound.contract.member_contracts.clone(),
                },
            )))
        })
        .collect()
}

/// Join Rust's native `Result` and `#[must_use]` declaration proof to the
/// shared exact result-use relation. Rust has one result port per callable, so
/// the declaration proof is intentionally evaluated only after dispatch has
/// closed to a concrete workspace target. Trait and implementation targets
/// must independently agree before a native obligation is published.
fn native_rust_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let classification = cache.native_result_use_for_shape(analyzer, shape);
    if let Ok(site) = &classification {
        let result_use = site.for_port(0);
        if matches!(result_use, CallResultUse::Consumed) {
            let row = CallResultObligationValue {
                file: outcome.file.clone(),
                range: outcome.range,
                id: result_use_row_id(&outcome.site_id, 0),
                site_id: outcome.site_id.clone(),
                site_ast_id: outcome.site_ast_id.clone(),
                result_ordinal: Some(0),
                obligation_kind: None,
                failure_predicate: None,
                provenance: None,
                obligation_basis: None,
                result_use: result_use.label(),
                result_use_detail: result_use.detail(),
                coverage: EffectCoverage::Exhaustive,
                reason: None,
                pack_id: None,
                model_id: None,
                summary_id: None,
                arm_count: 0,
                modeled_arm_count: 0,
                terminal: true,
            };
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(EffectCoverage::Exhaustive, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    }
    let (answer, mut dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let (standard_drop_wrapper, drop_cause) = shape
        .source()
        .map(|source| {
            analyzer
                .rust_drop_proof(analyzer, &outcome.file, source, outcome.range)
                .unwrap_or((false, Some(DerivationExecutionCause::Provider)))
        })
        .unwrap_or((false, None));
    if let Some(cause) = drop_cause {
        dispatch_incompleteness =
            dispatch_incompleteness.combine(Incompleteness::Operational(cause));
    }
    let dispatch_coverage = coverage_for(answer.coverage);
    let dispatch_can_close = standard_drop_wrapper
        || (dispatch_coverage == EffectCoverage::Exhaustive
            && answer.unnamed_boundaries.is_empty()
            && !answer.arms.is_empty());

    let (result_use, result_use_detail, use_coverage, use_reason) = match &classification {
        Ok(site) => {
            let result_use = site.for_port(0);
            let detail = result_use.detail();
            let coverage = if matches!(result_use, CallResultUse::Open(_)) {
                EffectCoverage::Open
            } else {
                EffectCoverage::Exhaustive
            };
            let reason = matches!(result_use, CallResultUse::Open(_))
                .then_some(detail)
                .flatten();
            (result_use.label(), detail, coverage, reason)
        }
        Err(open_reason) => (
            CallResultUse::Open(*open_reason).label(),
            Some(open_reason.label()),
            EffectCoverage::Open,
            Some(open_reason.label()),
        ),
    };

    let mut native_obligation = None;
    let mut modeled_arm_count = 0;
    let mut reason = use_reason;
    let mut proof_complete = false;
    if standard_drop_wrapper && answer.arms.iter().all(|arm| arm.target_unit.is_none()) {
        // The resolver-proven prelude `drop` wrapper returns unit and has no
        // discarded-result obligation, even when dispatch publishes its named
        // unmaterialized external target (`std.mem.drop`).
        proof_complete = true;
    } else if dispatch_can_close {
        let mut common: Option<Option<NativeResultObligation>> = None;
        let mut all_proofs_agree = true;
        for arm in &answer.arms {
            let Some(target) = arm.target_unit.as_ref() else {
                all_proofs_agree = false;
                reason = Some("native_target_unknown");
                continue;
            };
            let (proof, cause) = analyzer
                .rust_obligation_proof(analyzer, target, 0)
                .unwrap_or((
                    RustNativeObligationProof::Open("native_rust_analyzer"),
                    Some(DerivationExecutionCause::Provider),
                ));
            if let Some(cause) = cause {
                dispatch_incompleteness =
                    dispatch_incompleteness.combine(Incompleteness::Operational(cause));
            }
            let candidate = match proof {
                RustNativeObligationProof::Obligation(obligation) => {
                    modeled_arm_count += 1;
                    Some(Some(obligation))
                }
                RustNativeObligationProof::NoObligation => Some(None),
                RustNativeObligationProof::Open(open_reason) => {
                    all_proofs_agree = false;
                    reason = Some(open_reason);
                    None
                }
            };
            if let Some(candidate) = candidate {
                if common.is_none() {
                    common = Some(candidate);
                } else if common != Some(candidate) {
                    all_proofs_agree = false;
                }
            }
        }
        if all_proofs_agree {
            proof_complete = true;
            native_obligation = common.flatten().map(|mut obligation| {
                if answer.arms.len() > 1 {
                    obligation.basis = NativeResultObligationBasis::DispatchAgreement;
                }
                obligation
            });
            if native_obligation.is_none() {
                reason = None;
            }
        }
    } else if answer.arms.is_empty() {
        reason = Some("dispatch_unresolved");
    } else if reason.is_none() {
        reason = Some("dispatch_open");
    }

    let coverage = use_coverage.meet(if proof_complete {
        EffectCoverage::Exhaustive
    } else {
        // A complete dispatch set is insufficient when one of its Rust
        // declarations has an unresolved return type or attribute. Keep the
        // obligation row open so filtered absence claims cannot read it as a
        // proved ordinary value.
        EffectCoverage::Open
    });
    let row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_use_row_id(&outcome.site_id, 0),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: Some(0),
        obligation_kind: native_obligation.map(|obligation| obligation.kind.label()),
        failure_predicate: None,
        provenance: native_obligation.map(|_| "native"),
        obligation_basis: native_obligation.map(|obligation| obligation.basis.label()),
        result_use,
        result_use_detail,
        coverage,
        reason,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: answer.arms.len(),
        modeled_arm_count,
        terminal: native_obligation.is_none(),
    };
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

const REVIEWED_LIBC_RESULT_USE_PACK_ID: &str = "bifrost.c.libc.result-use-obligations";

/// The reviewed libc pack is closed over this member vocabulary. The call
/// shape's name is the AST-selected callee token, so this is a value filter,
/// not a source-text resolution fallback. Calls whose member is not in this
/// set cannot match a reviewed libc summary and do not need semantic dispatch
/// after the native per-file lookup found no workspace target.
fn could_be_reviewed_cpp_libc_call(shape: &CallShapeValue) -> bool {
    matches!(
        shape.report.outcome.callee_name.as_deref(),
        Some(
            "close"
                | "fclose"
                | "fflush"
                | "fputc"
                | "fputs"
                | "putc"
                | "read"
                | "remove"
                | "rename"
                | "setvbuf"
                | "unlink"
                | "write"
        )
    )
}

fn exact_cpp_header_target_is_reviewed_libc(target: &ExactExternalProcedureTarget) -> bool {
    target.artifact().language().semantic_pack_label() == "cpp"
        && target.artifact().adapter().name() == "bifrost-cpp-headers"
        && target.procedure().language().semantic_pack_label() == "cpp"
}

fn unmaterialized_cpp_header_target_is_reviewed_libc(
    arm: &super::dispatch::DispatchArm,
    target: &UnmaterializedExternalTarget,
) -> bool {
    let Some(identity) = arm.external_callee_identity.as_ref() else {
        return false;
    };
    identity.language() == crate::analyzer::Language::Cpp
        && target.language().language() == crate::analyzer::Language::Cpp
        && target.has_resolver_owned_call_shape()
        && identity.owner_fqn() == target.owner_fqn()
        && identity.member() == target.member()
}

/// Join a reviewed libc status summary to the exact external declaration
/// proved by the C/C++ resolver. This runs before the native nodiscard adapter:
/// a workspace declaration with the same name is intentionally left to that
/// native path, while only a configured generated header or resolver-owned
/// header identity can enter the reviewed model.
struct ReviewedCppLibcCallContext<'a> {
    analyzer: &'a dyn IAnalyzer,
    cache: &'a mut EffectTraversalCache,
    diagnostics: &'a mut Vec<CodeQueryDiagnostic>,
    shape: &'a CallShapeValue,
    result_use: CallResultUse,
    result_use_detail: Option<&'static str>,
    use_coverage: EffectCoverage,
    use_reason: Option<&'static str>,
    answer: &'a super::dispatch::DispatchSiteAnswer,
    dispatch_incompleteness: Incompleteness,
}

fn reviewed_cpp_libc_call_result_obligation_expansions(
    context: ReviewedCppLibcCallContext<'_>,
) -> Option<Vec<PipelineExpansion>> {
    let ReviewedCppLibcCallContext {
        analyzer,
        cache,
        diagnostics,
        shape,
        result_use,
        result_use_detail,
        use_coverage,
        use_reason,
        answer,
        mut dispatch_incompleteness,
    } = context;
    if !matches!(result_use, CallResultUse::Discarded) {
        return None;
    }
    let outcome = &shape.report.outcome;
    let has_external_arm = answer.arms.iter().any(|arm| {
        arm.target_unit.is_none()
            && (arm.exact_external_target.is_some()
                || arm.unmaterialized_target.is_some()
                || arm.external_callee_identity.is_some())
    });
    if !has_external_arm {
        return None;
    }

    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: result_use.label(),
        result_use_detail,
        coverage: use_coverage.meet(coverage_for(answer.coverage)),
        reason: use_reason,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: answer.arms.len(),
        modeled_arm_count: 0,
        terminal: true,
    };
    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let mut closes_residual = !answer.arms.is_empty();
    if answer.arms.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for arm in &answer.arms {
            if arm.target_unit.is_some() {
                row.reason = Some("target_not_external");
                break;
            }
            let (summary, binding) = if let Some(target) = arm.unmaterialized_target.as_ref() {
                if !unmaterialized_cpp_header_target_is_reviewed_libc(arm, target) {
                    row.reason = Some("artifact_unselected");
                    break;
                }
                let matched = models.procedure_summaries_for_external_target(target);
                let summary = match matched.disposition {
                    SemanticModelMatchDisposition::Unique => {
                        let mut records = matched.records;
                        assert_eq!(records.len(), 1, "unique libc summary has one record");
                        records
                            .pop()
                            .expect("unique libc summary record is retained")
                    }
                    SemanticModelMatchDisposition::Conflict => {
                        row.reason = Some("model_conflict");
                        break;
                    }
                    SemanticModelMatchDisposition::Empty => {
                        row.reason = Some("model_unavailable");
                        break;
                    }
                    SemanticModelMatchDisposition::Open(open) => {
                        if let Some(cause) = SemanticModelOverlay::record_open_proof(
                            open,
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CppLibcResultObligations,
                        ) {
                            dispatch_incompleteness =
                                dispatch_incompleteness.combine(Incompleteness::Operational(cause));
                        }
                        row.coverage = row.coverage.meet(EffectCoverage::Open);
                        row.reason = Some("model_input_unavailable");
                        break;
                    }
                };
                if summary.shard.manifest.pack_id != REVIEWED_LIBC_RESULT_USE_PACK_ID
                    || summary.shard.manifest.language != "cpp"
                    || summary.shard.manifest.ecosystem != "cpp-headers"
                {
                    row.reason = Some("model_unavailable");
                    break;
                }
                let binding = match summary.bind_reviewed_result_use_obligations(
                    ReviewedObligationTarget::new(
                        target,
                        &summary.shard.matched_evidence,
                        ReviewedObligationBasis::LibcStandardDeclaration,
                    ),
                ) {
                    Ok(binding) => binding,
                    Err(_) => {
                        row.reason = Some("obligation_unavailable");
                        break;
                    }
                };
                (summary, binding)
            } else if let Some(target) = arm.exact_external_target.as_ref() {
                if !exact_cpp_header_target_is_reviewed_libc(target) {
                    row.reason = Some("artifact_unselected");
                    break;
                }
                let Some(member) = target
                    .procedure()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                else {
                    row.reason = Some("target_unresolved");
                    break;
                };
                let declaration = ProcedureSummaryDeclarationKey::new(
                    "cpp",
                    target.artifact().path().as_str(),
                    member,
                    target.has_receiver(),
                    target.parameter_count(),
                );
                let matched = models.procedure_summaries_for_declaration(declaration);
                let summary = match matched.disposition {
                    SemanticModelMatchDisposition::Unique => {
                        let mut records = matched.records;
                        assert_eq!(records.len(), 1, "unique libc summary has one record");
                        records
                            .pop()
                            .expect("unique libc summary record is retained")
                    }
                    SemanticModelMatchDisposition::Conflict => {
                        row.reason = Some("model_conflict");
                        break;
                    }
                    SemanticModelMatchDisposition::Empty => {
                        row.reason = Some("model_unavailable");
                        break;
                    }
                    SemanticModelMatchDisposition::Open(open) => {
                        if let Some(cause) = SemanticModelOverlay::record_open_proof(
                            open,
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CppLibcResultObligations,
                        ) {
                            dispatch_incompleteness =
                                dispatch_incompleteness.combine(Incompleteness::Operational(cause));
                        }
                        row.coverage = row.coverage.meet(EffectCoverage::Open);
                        row.reason = Some("model_input_unavailable");
                        break;
                    }
                };
                if summary.shard.manifest.pack_id != REVIEWED_LIBC_RESULT_USE_PACK_ID
                    || summary.shard.manifest.language != "cpp"
                    || summary.shard.manifest.ecosystem != "cpp-headers"
                {
                    row.reason = Some("model_unavailable");
                    break;
                }
                let binding = match summary.bind_reviewed_result_use_obligations_for_declaration(
                    declaration,
                    &summary.shard.matched_evidence,
                    ReviewedObligationBasis::LibcStandardDeclaration,
                ) {
                    Ok(binding) => binding,
                    Err(_) => {
                        row.reason = Some("obligation_unavailable");
                        break;
                    }
                };
                (summary, binding)
            } else {
                row.reason = Some("target_unresolved");
                break;
            };
            if summary.record.completeness != Completeness::Complete
                || (target_needs_override_claim(summary.record.target.has_receiver, false)
                    && !binding.covers_overrides())
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations() {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            closes_residual &=
                !target_needs_override_claim(summary.record.target.has_receiver, false)
                    || binding.covers_overrides();
            row.modeled_arm_count += 1;
        }
    } else {
        row.reason = Some("model_unavailable");
    }

    let contexts_with_arms = answer
        .arms
        .iter()
        .map(|arm| arm.call_context)
        .collect::<HashSet<_>>();
    let residuals_are_closable = !answer.unnamed_boundaries.is_empty()
        && !answer.call_contexts.is_empty()
        && answer
            .call_contexts
            .iter()
            .enumerate()
            .all(|(index, context)| {
                contexts_with_arms.contains(&index)
                    && residual_discharged(answer, &context.unnamed_boundaries, true)
            });
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none()
        && let Some(obligations) = common
    {
        let mut expansions = Vec::with_capacity(obligations.len());
        for obligation in obligations {
            let mut positive = row.clone();
            positive.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
            positive.result_ordinal = Some(obligation.result_ordinal);
            positive.obligation_kind = Some(match obligation.kind {
                ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                ResultUseObligationKind::FallibleStatus => "fallible_status",
            });
            positive.failure_predicate = obligation.failure_predicate.map(result_predicate_label);
            positive.provenance = Some("reviewed");
            positive.obligation_basis = Some("libc_standard_declaration");
            positive.terminal = false;
            expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(positive),
            )));
        }
        if !expansions.is_empty() {
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
            );
            return Some(expansions);
        }
        row.reason = Some("obligation_unavailable");
    } else if row.reason.is_none() {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
        row.reason = Some("obligation_unavailable");
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    Some(vec![pipeline_expansion(
        PipelineValue::CallResultObligation(Box::new(row)),
    )])
}

/// Join C and C++ native declaration attributes to the exact result-use
/// relation. A discarded call is positive only when every materialized
/// overload or dispatch arm proves the same `[[nodiscard]]`/`warn_unused_result`
/// obligation. The declaration proof remains query-scoped and therefore does
/// not retain a workspace-sized target map.
fn native_cpp_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let classification = match cache.native_result_use_for_shape(analyzer, shape) {
        // The shared C++ call-result index intentionally omits the
        // `static_cast` wrapper and classifies its inner call. The normalized
        // call-shape lowering can still expose that wrapper as a call-shaped
        // row, so close the wrapper as a consumed outer expression instead of
        // letting its missing index entry make an explicit discard open.
        Err(CallResultUseOpenReason::MissingCall)
            if outcome.call_kind == CallKind::Function
                && outcome.callee_name.as_deref() == Some("static_cast") =>
        {
            Ok(CallResultUseSite::new(
                outcome.range.start_byte,
                outcome.range.end_byte,
                CallResultUse::Consumed,
            ))
        }
        classification => classification,
    };
    let missing_semantic_ports = !is_c_translation_unit(&outcome.file)
        && classification.as_ref().is_ok_and(|site| {
            site.overrides().is_empty()
                && matches!(site.for_port(0), CallResultUse::Discarded)
                && semantic
                    .call_results_at_source(
                        &outcome.file,
                        outcome.range,
                        &outcome.site_id,
                        &outcome.site_ast_id,
                    )
                    .is_empty()
        });
    let (result_use, result_use_detail, use_coverage, use_reason) = match &classification {
        Ok(site) => {
            let result_use = if missing_semantic_ports && site.overrides().is_empty() {
                CallResultUse::Open(CallResultUseOpenReason::MissingResultPort)
            } else {
                site.for_port(0)
            };
            let detail = result_use.detail();
            let coverage = if matches!(result_use, CallResultUse::Open(_)) {
                EffectCoverage::Open
            } else {
                EffectCoverage::Exhaustive
            };
            let reason = matches!(result_use, CallResultUse::Open(_))
                .then_some(detail)
                .flatten();
            (result_use, detail, coverage, reason)
        }
        Err(open_reason) => (
            CallResultUse::Open(*open_reason),
            Some(open_reason.label()),
            EffectCoverage::Open,
            Some(open_reason.label()),
        ),
    };

    // The native declaration proof is relevant only to an unadorned discard.
    // Consumed values, explicit void casts, and syntax gaps still receive the
    // same result-use row but do not need dispatch or declaration work.
    if !matches!(result_use, CallResultUse::Discarded) {
        let row = CallResultObligationValue {
            file: outcome.file.clone(),
            range: outcome.range,
            id: result_use_row_id(&outcome.site_id, 0),
            site_id: outcome.site_id.clone(),
            site_ast_id: outcome.site_ast_id.clone(),
            result_ordinal: Some(0),
            obligation_kind: None,
            failure_predicate: None,
            provenance: None,
            obligation_basis: None,
            result_use: result_use.label(),
            result_use_detail,
            coverage: use_coverage,
            reason: use_reason,
            pack_id: None,
            model_id: None,
            summary_id: None,
            arm_count: 0,
            modeled_arm_count: 0,
            terminal: true,
        };
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(use_coverage, Incompleteness::Content),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }

    let reviewed_cpp_libc_model_active = cache.reviewed_cpp_libc_model_active(analyzer);
    let native_dispatch = cache
        .native_cpp_dispatch_for_shape(analyzer, shape)
        .filter(|lookup| {
            is_c_translation_unit(&outcome.file)
                || lookup.exhaustive
                || (lookup.targets.is_empty()
                    && (!could_be_reviewed_cpp_libc_call(shape) && reviewed_cpp_libc_model_active))
        });
    // The reviewed libc check needs an external dispatch arm. The native
    // prefetch only returns workspace targets, so a call it resolved to
    // workspace declarations cannot be a reviewed libc call. A targetless
    // call can reach that check only when its AST-selected member is in the
    // closed reviewed-libc vocabulary. Once that reviewed pack is active,
    // targetless non-member calls stay on the native open result even when
    // the resolver reports an external boundary; they cannot match the
    // reviewed pack and do not need semantic dispatch.
    let mut dispatch_incompleteness = Incompleteness::Content;
    let full_answer = native_dispatch
        .as_ref()
        .is_none_or(|lookup| lookup.targets.is_empty() && could_be_reviewed_cpp_libc_call(shape))
        .then(|| {
            let (answer, incompleteness) =
                cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
            dispatch_incompleteness = incompleteness;
            answer
        });
    if let Some(answer) = full_answer.as_ref()
        && let Some(expansions) =
            reviewed_cpp_libc_call_result_obligation_expansions(ReviewedCppLibcCallContext {
                analyzer,
                cache,
                diagnostics,
                shape,
                result_use,
                result_use_detail,
                use_coverage,
                use_reason,
                answer,
                dispatch_incompleteness,
            })
    {
        return expansions;
    }
    let (arm_count, dispatch_can_close, arm_targets, fallback_target) =
        if let Some(native_dispatch) = native_dispatch {
            (
                native_dispatch.targets.len(),
                native_dispatch.exhaustive,
                native_dispatch
                    .targets
                    .iter()
                    .cloned()
                    .map(Some)
                    .collect::<Vec<_>>(),
                None,
            )
        } else {
            let answer =
                full_answer.expect("the full dispatch answer exists without a native lookup");
            (
                answer.arms.len(),
                coverage_for(answer.coverage) == EffectCoverage::Exhaustive
                    && answer.unnamed_boundaries.is_empty()
                    && !answer.arms.is_empty(),
                answer
                    .arms
                    .iter()
                    .map(|arm| arm.target_unit.clone())
                    .collect::<Vec<_>>(),
                (answer.arms.len() == 1)
                    .then(|| answer.arms[0].target_unit.clone())
                    .flatten(),
            )
        };
    let mut native_obligation = None;
    let mut modeled_arm_count = 0;
    let mut reason = use_reason;
    let mut proof_complete = false;
    let mut base_contract = false;
    if dispatch_can_close {
        let mut common: Option<Option<NativeResultObligation>> = None;
        let mut all_proofs_agree = true;
        for target in &arm_targets {
            let Some(target) = target.as_ref() else {
                all_proofs_agree = false;
                reason = Some("native_target_unknown");
                continue;
            };
            let (proof, cause) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                    analyzer,
                    || cpp_native_result_obligation(analyzer, target, 0),
                );
            dispatch_incompleteness = dispatch_incompleteness
                .combine(cause.map_or(Incompleteness::Content, Incompleteness::Operational));
            let candidate = match proof {
                CppNativeObligationProof::Obligation(obligation) => {
                    modeled_arm_count += 1;
                    Some(Some(obligation))
                }
                CppNativeObligationProof::BaseContract(obligation) => {
                    modeled_arm_count += 1;
                    base_contract = true;
                    Some(Some(obligation))
                }
                CppNativeObligationProof::NoObligation => Some(None),
                CppNativeObligationProof::Open(open_reason) => {
                    all_proofs_agree = false;
                    reason = Some(open_reason);
                    None
                }
            };
            if let Some(candidate) = candidate {
                if common.is_none() {
                    common = Some(candidate);
                } else if common != Some(candidate) {
                    all_proofs_agree = false;
                }
            }
        }
        if all_proofs_agree {
            proof_complete = true;
            native_obligation = common.flatten().map(|mut obligation| {
                if arm_count > 1 {
                    obligation.basis = NativeResultObligationBasis::DispatchAgreement;
                }
                obligation
            });
            if native_obligation.is_none() {
                reason = None;
            }
        }
    } else if arm_count == 1 {
        // A virtual call with a nodiscard base declaration has a static
        // contract even when the general dispatcher retains an unnamed
        // override boundary. Ambiguous overloads retain multiple arms and do
        // not enter this fallback; they remain open as required by B4.
        if let Some(target) = fallback_target.as_ref() {
            let (proof, cause) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                    analyzer,
                    || cpp_native_result_obligation(analyzer, target, 0),
                );
            dispatch_incompleteness = dispatch_incompleteness
                .combine(cause.map_or(Incompleteness::Content, Incompleteness::Operational));
            if let CppNativeObligationProof::BaseContract(obligation) = proof {
                native_obligation = Some(obligation);
                modeled_arm_count = 1;
                base_contract = true;
                proof_complete = true;
                reason = None;
            }
        }
        if !proof_complete && reason.is_none() {
            reason = Some("dispatch_open");
        }
    } else if arm_count == 0 {
        reason = Some("dispatch_unresolved");
    } else if reason.is_none() {
        reason = Some("dispatch_open");
    }

    let coverage = use_coverage.meet(if proof_complete && (dispatch_can_close || base_contract) {
        EffectCoverage::Exhaustive
    } else {
        EffectCoverage::Open
    });
    let row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_use_row_id(&outcome.site_id, 0),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: Some(0),
        obligation_kind: native_obligation.map(|obligation| obligation.kind.label()),
        failure_predicate: None,
        provenance: native_obligation.map(|_| "native"),
        obligation_basis: native_obligation.map(|obligation| obligation.basis.label()),
        result_use: result_use.label(),
        result_use_detail,
        coverage,
        reason,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count,
        modeled_arm_count,
        terminal: native_obligation.is_none(),
    };
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

/// Join Go's native `error` result-type proof to the shared result-use
/// relation. A native obligation is eligible only when every retained dispatch
/// arm proves the same result port; a static function with one arm is the
/// signature-only case. The standard-library exclusions are checked from the
/// resolver-owned exact identity before requiring a materialized declaration.
fn native_go_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    bindings: &mut crate::analyzer::usages::call_relations::CallBindingCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let classification = cache.native_result_use_for_shape(analyzer, shape);
    let (answer, mut dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let selected_source = (answer.arms.len() == 1 && shape.report.outcome.receiver_range.is_none())
        .then(|| {
            super::call_binding::selected_source_callable_evidence(
                analyzer, bindings, semantic, shape, &answer,
            )
        })
        .flatten()
        .filter(|proof| proof.is_direct_go_application());
    let selected_source_arm = selected_source.is_some();
    // The inventory belongs to the application expression, not the selected
    // closure body. A missing inventory or port cannot prove absence.
    let function_value_ports = if selected_source_arm || answer.arms.is_empty() {
        let (ports, cause) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                analyzer,
                || {
                    if let Some(proof) = selected_source.as_ref() {
                        analyzer
                            .native_error_bound_function_value_obligations(
                                analyzer,
                                &outcome.file,
                                proof.source(),
                                outcome.range,
                                proof.binding(),
                                proof.callable_range(),
                                semantic.cancellation(),
                            )
                            .unwrap_or(None)
                    } else {
                        analyzer
                            .native_error_function_value_obligations(
                                analyzer,
                                &outcome.file,
                                outcome.range,
                                semantic.cancellation(),
                            )
                            .unwrap_or(None)
                    }
                },
            );
        dispatch_incompleteness = dispatch_incompleteness
            .combine(cause.map_or(Incompleteness::Content, Incompleteness::Operational));
        if cause.is_none() { ports } else { None }
    } else {
        None
    };
    let dispatch_coverage = coverage_for(answer.coverage);
    let mut arm_targets = Vec::with_capacity(answer.arms.len());
    let mut arm_result_counts = Vec::with_capacity(answer.arms.len());
    let mut all_arm_signatures_known = !answer.arms.is_empty();
    let mut excluded_reason = None;
    for arm in &answer.arms {
        let exclusion = arm
            .external_callee_identity
            .as_ref()
            .and_then(|identity| {
                analyzer
                    .native_obligation_exclusion(identity.owner_fqn(), identity.member())
                    .unwrap_or(None)
            })
            .or_else(|| {
                arm.unmaterialized_target.as_ref().and_then(|target| {
                    analyzer
                        .native_obligation_exclusion(target.owner_fqn(), target.member())
                        .unwrap_or(None)
                })
            });
        if let Some(reason) = exclusion {
            excluded_reason = Some(reason);
        }
        let Some(target) = arm.target_unit.as_ref() else {
            all_arm_signatures_known = false;
            arm_targets.push(None);
            arm_result_counts.push(None);
            continue;
        };
        let (metadata, cause) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                analyzer,
                || analyzer.signature_metadata(target),
            );
        dispatch_incompleteness = dispatch_incompleteness
            .combine(cause.map_or(Incompleteness::Content, Incompleteness::Operational));
        let result_count = match metadata.as_slice() {
            [metadata] if !metadata.result_type_identities().is_empty() => {
                Some(metadata.result_type_identities().len())
            }
            [metadata]
                if !(target.is_field()
                    && crate::analyzer::common::language_for_file(target.source())
                        == crate::analyzer::Language::Java)
                    && metadata.return_type_identity().is_some() =>
            {
                Some(1)
            }
            _ => None,
        };
        all_arm_signatures_known &= result_count.is_some();
        arm_targets.push(Some(target.clone()));
        arm_result_counts.push(result_count);
    }

    // An interface method's declaration signature is a Go language contract:
    // every implementation must use the same result list. The resolver may
    // still publish an open residual for the implementation set, but the
    // interface method target keeps the native result obligation closed.
    let interface_signature = arm_targets.iter().flatten().any(|target| {
        analyzer
            .signature_metadata(target)
            .first()
            .and_then(|metadata| metadata.dispatch_extensibility())
            == Some(crate::analyzer::DispatchExtensibility::Open)
    });

    // An expression statement has no semantic consumer port for results after
    // the first one. The declaration's structured result arity supplies those
    // ports without making the language adapter guess syntax or type shape.
    let mut ordinals = semantic
        .call_results_at_source(
            &outcome.file,
            outcome.range,
            &outcome.site_id,
            &outcome.site_ast_id,
        )
        .into_iter()
        .map(|result| u32::try_from(result.ordinal).expect("result ordinal fits u32"))
        .collect::<Vec<_>>();
    let missing_semantic_ports = ordinals.is_empty();
    if let Ok(site) = &classification {
        ordinals.extend(site.overrides().iter().map(|fact| fact.result_ordinal));
    }
    if (selected_source_arm || answer.arms.is_empty())
        && let Some(ports) = &function_value_ports
    {
        ordinals.extend(
            (0..ports.len())
                .map(|ordinal| u32::try_from(ordinal).expect("Go result ordinal fits u32")),
        );
    }
    for result_count in arm_result_counts.iter().flatten() {
        ordinals.extend(
            (0..*result_count)
                .map(|ordinal| u32::try_from(ordinal).expect("Go result ordinal fits u32")),
        );
    }
    if ordinals.is_empty() {
        ordinals.push(0);
    }
    ordinals.sort_unstable();
    ordinals.dedup();
    let dispatch_can_close = dispatch_coverage == EffectCoverage::Exhaustive
        && answer.unnamed_boundaries.is_empty()
        && !answer.arms.is_empty()
        && excluded_reason.is_none();
    let native_dispatch_can_close = dispatch_can_close
        || (interface_signature
            && all_arm_signatures_known
            && !answer.arms.is_empty()
            && excluded_reason.is_none());
    let native_dispatch_coverage = if interface_signature {
        EffectCoverage::Exhaustive
    } else {
        dispatch_coverage
    };

    let mut expansions = Vec::with_capacity(ordinals.len());
    for result_ordinal in ordinals {
        let (result_use, result_use_detail, use_coverage, use_reason) = match &classification {
            Ok(site) => {
                let result_use = if missing_semantic_ports && site.overrides().is_empty() {
                    CallResultUse::Open(CallResultUseOpenReason::MissingResultPort)
                } else {
                    site.for_port(result_ordinal)
                };
                let detail = result_use.detail();
                let coverage = if matches!(result_use, CallResultUse::Open(_)) {
                    EffectCoverage::Open
                } else {
                    EffectCoverage::Exhaustive
                };
                let reason = matches!(result_use, CallResultUse::Open(_))
                    .then_some(detail)
                    .flatten();
                (result_use.label(), detail, coverage, reason)
            }
            Err(open_reason) => (
                CallResultUse::Open(*open_reason).label(),
                Some(open_reason.label()),
                EffectCoverage::Open,
                Some(open_reason.label()),
            ),
        };

        let mut native_obligation = None;
        let mut modeled_arm_count = 0;
        let mut reason = use_reason;
        if let Some(excluded) = excluded_reason {
            reason = Some(excluded);
        } else if selected_source_arm {
            if let Some(Some(obligation)) = function_value_ports.as_ref().and_then(|ports| {
                usize::try_from(result_ordinal)
                    .ok()
                    .and_then(|ordinal| ports.get(ordinal))
            }) {
                native_obligation = Some(*obligation);
                modeled_arm_count = 1;
            } else {
                reason = Some("native_signature_unknown");
            }
        } else if native_dispatch_can_close {
            let mut common = None;
            let mut all_obligations_agree = true;
            for (target, result_count) in arm_targets.iter().zip(&arm_result_counts) {
                let Some(target) = target else {
                    all_obligations_agree = false;
                    continue;
                };
                let Some(result_count) = result_count else {
                    all_obligations_agree = false;
                    continue;
                };
                if usize::try_from(result_ordinal)
                    .ok()
                    .is_none_or(|ordinal| ordinal >= *result_count)
                {
                    all_obligations_agree = false;
                    continue;
                }
                let (obligation, cause) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                        analyzer,
                        || {
                            analyzer
                                .native_error_result_obligation(analyzer, target, result_ordinal)
                                .unwrap_or(None)
                        },
                    );
                dispatch_incompleteness = dispatch_incompleteness
                    .combine(cause.map_or(Incompleteness::Content, Incompleteness::Operational));
                if obligation.is_some() {
                    modeled_arm_count += 1;
                } else {
                    all_obligations_agree = false;
                }
                if let Some(obligation) = obligation {
                    if common.is_some_and(|existing| existing != obligation) {
                        all_obligations_agree = false;
                    } else {
                        common = Some(obligation);
                    }
                }
            }
            if all_obligations_agree {
                native_obligation = common.map(|mut obligation| {
                    if answer.arms.len() > 1 && !interface_signature {
                        obligation.basis = NativeResultObligationBasis::DispatchAgreement;
                    }
                    obligation
                });
            } else if !all_arm_signatures_known {
                reason = Some("native_signature_unknown");
            }
        } else if answer.arms.is_empty() {
            if let Some(Some(obligation)) = function_value_ports.as_ref().and_then(|ports| {
                usize::try_from(result_ordinal)
                    .ok()
                    .and_then(|ordinal| ports.get(ordinal))
            }) {
                native_obligation = Some(*obligation);
            } else {
                reason = Some("dispatch_unresolved");
            }
        } else if !all_arm_signatures_known {
            reason = Some("native_signature_unknown");
        } else if reason.is_none() {
            reason = Some("dispatch_open");
        }

        let mut coverage =
            use_coverage.meet(if native_obligation.is_some() && answer.arms.is_empty() {
                EffectCoverage::Exhaustive
            } else {
                native_dispatch_coverage
            });
        if !answer.arms.is_empty()
            && !all_arm_signatures_known
            && native_obligation.is_none()
            && excluded_reason.is_none()
        {
            coverage = coverage.meet(EffectCoverage::Open);
        }
        let row = CallResultObligationValue {
            file: outcome.file.clone(),
            range: outcome.range,
            id: result_use_row_id(&outcome.site_id, result_ordinal),
            site_id: outcome.site_id.clone(),
            site_ast_id: outcome.site_ast_id.clone(),
            result_ordinal: Some(result_ordinal),
            obligation_kind: native_obligation.map(|obligation| obligation.kind.label()),
            failure_predicate: None,
            provenance: native_obligation.map(|_| "native"),
            obligation_basis: native_obligation.map(|obligation| obligation.basis.label()),
            result_use,
            result_use_detail,
            coverage,
            reason,
            pack_id: None,
            model_id: None,
            summary_id: None,
            arm_count: answer.arms.len(),
            modeled_arm_count,
            terminal: native_obligation.is_none(),
        };
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(coverage, dispatch_incompleteness),
        );
        expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        )));
    }
    expansions
}

const REVIEWED_PYTHON_STATUS_RESULT_USE_PACK_ID: &str =
    "bifrost.python.status-result-use-obligations";

fn python_status_result_target(target: &UnmaterializedExternalTarget) -> bool {
    target.language() == SemanticLanguage::Standard(crate::analyzer::Language::Python)
        && target.has_resolver_owned_call_shape()
        && target.selected_python_artifact().is_none()
        && !target.has_receiver()
        && matches!(
            (target.owner_fqn(), target.member()),
            ("subprocess", "call") | ("os", "system")
        )
}

fn python_status_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Option<Vec<PipelineExpansion>> {
    let outcome = &shape.report.outcome;
    let (answer, mut dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let status_arm_count = answer
        .arms
        .iter()
        .filter(|arm| {
            arm.target_unit.is_none()
                && arm
                    .unmaterialized_target
                    .as_ref()
                    .is_some_and(python_status_result_target)
        })
        .count();
    if status_arm_count == 0 {
        return None;
    }
    let dispatch_is_exact = status_arm_count == answer.arms.len()
        && answer.unnamed_boundaries.is_empty()
        && !matches!(
            answer.outcome,
            "cancelled" | "exceeded_budget" | "unsupported" | "ambiguous" | "unproven"
        )
        && coverage_for(answer.coverage) != EffectCoverage::Truncated;
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "discarded",
        result_use_detail: None,
        coverage: coverage_for(answer.coverage),
        reason: (!dispatch_is_exact).then_some("dispatch_open"),
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: answer.arms.len(),
        modeled_arm_count: 0,
        terminal: true,
    };
    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    if dispatch_is_exact {
        if let Some(models) = cache.models(analyzer) {
            for arm in &answer.arms {
                let Some(target) = arm.unmaterialized_target.as_ref() else {
                    row.reason = Some("target_unresolved");
                    break;
                };
                if !python_status_result_target(target) {
                    row.reason = Some("obligation_unavailable");
                    break;
                }
                let matched = models.procedure_summaries_for_external_target(target);
                let records = matched
                    .records
                    .into_iter()
                    .filter(|summary| {
                        summary.shard.manifest.pack_id == REVIEWED_PYTHON_STATUS_RESULT_USE_PACK_ID
                    })
                    .collect::<Vec<_>>();
                let summary = match records.as_slice() {
                    [summary] => summary,
                    [] => {
                        row.reason = Some("model_unavailable");
                        break;
                    }
                    _ => {
                        row.reason = Some("model_conflict");
                        break;
                    }
                };
                if summary.shard.manifest.language != "python"
                    || summary.shard.manifest.ecosystem != "python"
                {
                    row.reason = Some("model_unavailable");
                    break;
                }
                let evidence = &summary.shard.matched_evidence;
                if evidence.language != "python"
                    || evidence.ecosystem != "python"
                    || evidence
                        .toolchain
                        .as_ref()
                        .map(|toolchain| toolchain.name.as_str())
                        != Some("cpython")
                {
                    row.reason = Some("artifact_unselected");
                    break;
                }
                let binding = match summary.bind_reviewed_result_use_obligations(
                    ReviewedObligationTarget::new(
                        target,
                        evidence,
                        ReviewedObligationBasis::PythonStandardLibraryFunction,
                    ),
                ) {
                    Ok(binding) => binding,
                    Err(_) => {
                        row.reason = Some("obligation_unavailable");
                        break;
                    }
                };
                if summary.record.completeness != Completeness::Complete {
                    row.reason = Some("obligation_unavailable");
                    break;
                }
                if let Some(existing) = &common {
                    if existing.as_slice() != binding.obligations()
                        || binding.basis() != ReviewedObligationBasis::PythonStandardLibraryFunction
                    {
                        row.reason = Some("obligation_conflict");
                        break;
                    }
                } else {
                    common = Some(binding.obligations().to_vec());
                    row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                    row.model_id = Some(summary.record.model_id.clone());
                    row.summary_id = Some(summary.record.id.clone());
                }
                if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                    || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                    || row.summary_id.as_deref() != Some(summary.record.id.as_str())
                {
                    row.pack_id = None;
                    row.model_id = None;
                    row.summary_id = None;
                }
                row.modeled_arm_count += 1;
            }
        } else {
            // No published snapshot means no Models read can certify absence.
            dispatch_incompleteness = dispatch_incompleteness.combine(Incompleteness::Operational(
                DerivationExecutionCause::Provider,
            ));
            row.reason = Some("model_unavailable");
        }
    }

    if row.reason.is_none() {
        if let Some(obligations) = common {
            row.coverage = EffectCoverage::Exhaustive;
            let mut expansions = Vec::with_capacity(obligations.len());
            for obligation in obligations {
                let mut positive = row.clone();
                positive.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
                positive.result_ordinal = Some(obligation.result_ordinal);
                positive.obligation_kind = Some(match obligation.kind {
                    ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                    ResultUseObligationKind::FallibleStatus => "fallible_status",
                });
                positive.failure_predicate =
                    obligation.failure_predicate.map(result_predicate_label);
                positive.provenance = Some("reviewed");
                positive.obligation_basis =
                    Some(ReviewedObligationBasis::PythonStandardLibraryFunction.label());
                positive.terminal = false;
                expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                    Box::new(positive),
                )));
            }
            if !expansions.is_empty() {
                record_result_obligation_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
                );
                return Some(expansions);
            }
            row.reason = Some("obligation_unavailable");
        } else if row.reason.is_none() {
            row.coverage = row.coverage.meet(EffectCoverage::Open);
            row.reason = Some("obligation_unavailable");
        }
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    Some(vec![pipeline_expansion(
        PipelineValue::CallResultObligation(Box::new(row)),
    )])
}

fn python_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    environment: &mut super::environment::EnvironmentTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    let dispatch_incompleteness = Incompleteness::Content;
    let result_use = match super::python_rule_facts::python_result_use_for_call_shape(
        analyzer,
        environment,
        shape,
    ) {
        Ok(result_use) => result_use,
        Err(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason);
            row.coverage = if reason == "unsupported_syntax" {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    };
    if result_use == "consumed" {
        row.result_use = "other_context";
        row.coverage = EffectCoverage::Exhaustive;
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }

    row.result_use = "discarded";
    if let Some(expansions) = python_status_call_result_obligation_expansions(
        analyzer,
        semantic,
        cache,
        diagnostics,
        shape,
    ) {
        return expansions;
    }
    let (answer, mut dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let synthetic_target = if answer.arms.is_empty()
        && dispatch_incompleteness.execution_cause().is_none()
        && answer.semantic_unsupported.is_none()
        && answer.exceeded_limit.is_none()
        && !matches!(
            answer.outcome,
            "cancelled" | "exceeded_budget" | "unsupported" | "ambiguous" | "unproven"
        ) {
        outcome.callee_name.as_deref().and_then(|member| {
            u32::try_from(shape.report.arguments.len())
                .ok()
                .and_then(|arity| {
                    UnmaterializedExternalTarget::new_modeled(
                        "builtins.str",
                        member,
                        SemanticLanguage::Standard(crate::analyzer::Language::Python),
                        arity,
                        true,
                    )
                })
        })
    } else {
        None
    };
    // The receiver proof solves type flow for the whole enclosing procedure,
    // so ask for it last. A proven absent summary leaves the row terminal
    // whatever the receiver is. Any other lookup answer, or no snapshot at
    // all, still needs the proof to name the row's reason.
    let synthetic_target = synthetic_target.filter(|target| {
        cache.models(analyzer).is_none_or(|models| {
            models
                .procedure_summaries_for_external_target(target)
                .disposition
                != SemanticModelMatchDisposition::Empty
        }) && semantic.python_exact_builtin_str_receiver(shape)
    });
    let synthetic_dispatch = synthetic_target.is_some();
    let arm_targets = if synthetic_dispatch {
        vec![synthetic_target]
    } else {
        answer
            .arms
            .iter()
            .map(|arm| arm.unmaterialized_target.clone())
            .collect::<Vec<_>>()
    };
    row.arm_count = arm_targets.len();
    row.coverage = if synthetic_dispatch {
        EffectCoverage::Exhaustive
    } else {
        coverage_for(answer.coverage)
    };
    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let mut common_basis = None;
    let mut closes_residual = !arm_targets.is_empty();
    if arm_targets.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for maybe_target in &arm_targets {
            let Some(target) = maybe_target.as_ref() else {
                row.reason = Some("target_unresolved");
                break;
            };
            if target.language().semantic_pack_label() != "python"
                || target.owner_fqn() != "builtins.str"
                || !target.has_receiver()
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let matched = models.procedure_summaries_for_external_target(target);
            let summary = match (matched.disposition, matched.records.as_slice()) {
                (SemanticModelMatchDisposition::Unique, [summary]) => summary,
                (SemanticModelMatchDisposition::Conflict, _) => {
                    row.reason = Some("model_conflict");
                    break;
                }
                _ => {
                    row.reason = Some("model_unavailable");
                    break;
                }
            };
            let evidence = &summary.shard.matched_evidence;
            if evidence.language != "python"
                || evidence.ecosystem != "python"
                || evidence
                    .toolchain
                    .as_ref()
                    .map(|toolchain| toolchain.name.as_str())
                    != Some("cpython")
            {
                row.reason = Some("artifact_unselected");
                break;
            }
            let basis = ReviewedObligationBasis::BuiltinReceiverAssumption(
                ReviewedBuiltinReceiverAssumption::PythonStr,
            );
            let binding = match summary.bind_reviewed_result_use_obligations(
                ReviewedObligationTarget::new(target, evidence, basis),
            ) {
                Ok(binding) => binding,
                Err(_) => {
                    row.reason = Some("obligation_unavailable");
                    break;
                }
            };
            if summary.record.completeness != Completeness::Complete
                || binding.obligations().iter().any(|obligation| {
                    obligation.kind == ResultUseObligationKind::PureTransformationValue
                        && !binding.ordinary_heap_unchanged()
                })
                || !binding.covers_overrides()
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations()
                    || common_basis != Some(binding.basis())
                {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                common_basis = Some(binding.basis());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            closes_residual &= binding.covers_overrides();
            row.modeled_arm_count += 1;
        }
    } else {
        // No published snapshot means no Models read can certify absence.
        dispatch_incompleteness = dispatch_incompleteness.combine(Incompleteness::Operational(
            DerivationExecutionCause::Provider,
        ));
        row.reason = Some("model_unavailable");
    }

    // An external member may publish one unresolved residual beside its
    // modeled arm. A complete reviewed summary may discharge that residual,
    // but no other residual kind is nameable by the binder.
    let residuals_are_closable = if synthetic_dispatch {
        true
    } else {
        let contexts_with_arms = answer
            .arms
            .iter()
            .map(|arm| arm.call_context)
            .collect::<HashSet<_>>();
        !answer.unnamed_boundaries.is_empty()
            && !answer.call_contexts.is_empty()
            && answer
                .call_contexts
                .iter()
                .enumerate()
                .all(|(index, context)| {
                    contexts_with_arms.contains(&index)
                        && residual_discharged(&answer, &context.unnamed_boundaries, true)
                })
    };
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none() {
        if let Some(obligations) = common {
            let basis = common_basis.expect("an obligation set carries its typed basis");
            let mut expansions = Vec::with_capacity(obligations.len());
            for obligation in obligations {
                let mut positive = row.clone();
                positive.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
                positive.result_ordinal = Some(obligation.result_ordinal);
                positive.obligation_kind = Some(match obligation.kind {
                    ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                    ResultUseObligationKind::FallibleStatus => "fallible_status",
                });
                positive.failure_predicate =
                    obligation.failure_predicate.map(result_predicate_label);
                positive.provenance = Some("reviewed");
                positive.obligation_basis = Some(basis.label());
                positive.terminal = false;
                expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                    Box::new(positive),
                )));
            }
            if !expansions.is_empty() {
                record_result_obligation_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
                );
                return expansions;
            }
            row.reason = Some("obligation_unavailable");
        } else {
            row.coverage = row.coverage.meet(EffectCoverage::Open);
            row.reason = Some("obligation_unavailable");
        }
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

fn csharp_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    // The policy relation is name-selected just like the Java adapter. An
    // unrelated call (for example HashSet<T>.Add, which is deliberately not a
    // reviewed B5 API) must not become an open obligation row merely because
    // the query requested call-result obligations for a broad call set.
    if !outcome
        .callee_name
        .as_deref()
        .is_some_and(csharp_reviewed_member)
    {
        return Vec::new();
    }
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    let classification = match cache.native_result_use_for_shape(analyzer, shape) {
        Ok(site) => site.for_port(0),
        Err(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    };
    match classification {
        CallResultUse::Consumed => {
            row.result_use = "other_context";
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::IntentionalDiscard(kind) => {
            row.result_use = "intentional_discard";
            row.result_use_detail = Some(kind.label());
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Open(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = EffectCoverage::Open;
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Discarded => {}
    }

    row.result_use = "discarded";
    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let arm_targets = answer
        .arms
        .iter()
        .map(|arm| arm.unmaterialized_target.clone())
        .collect::<Vec<_>>();
    row.arm_count = answer.arms.len();
    row.coverage = coverage_for(answer.coverage);
    // A same-named workspace method is a complete near miss, not an open
    // reviewed BCL obligation. The dispatch oracle has already proved the
    // distinction structurally: every arm is materialized in the workspace,
    // no unmaterialized external identity is present, and dispatch is
    // exhaustive and resolved. Keep a terminal no-obligation row so callers
    // can distinguish this complete negative from an absent relation.
    let workspace_only = answer.outcome == "resolved"
        && answer.coverage.is_exhaustive()
        && answer.unnamed_boundaries.is_empty()
        && !answer.arms.is_empty()
        && answer
            .arms
            .iter()
            .all(|arm| arm.target_unit.is_some() && arm.unmaterialized_target.is_none());
    if workspace_only {
        row.coverage = EffectCoverage::Exhaustive;
        row.terminal = true;
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }
    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let mut closes_residual = !arm_targets.is_empty();
    if arm_targets.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for maybe_target in &arm_targets {
            let Some(target) = maybe_target.as_ref() else {
                row.reason = Some("target_unresolved");
                break;
            };
            if target.language().semantic_pack_label() != "csharp"
                || !csharp_reviewed_owner(target.owner_fqn(), target.member())
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let matched = models.procedure_summaries_for_external_target(target);
            if matched.applicability
                != crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
            {
                row.reason = Some("model_unavailable");
                break;
            }
            let summary = match (matched.disposition, matched.records.as_slice()) {
                (SemanticModelMatchDisposition::Unique, [summary]) => summary,
                (SemanticModelMatchDisposition::Conflict, _) => {
                    row.reason = Some("model_conflict");
                    break;
                }
                _ => {
                    row.reason = Some("model_unavailable");
                    break;
                }
            };
            let evidence = &summary.shard.matched_evidence;
            if !csharp_bcl_evidence(evidence) {
                row.reason = Some("artifact_unselected");
                break;
            }
            let binding =
                match summary.bind_reviewed_result_use_obligations(ReviewedObligationTarget::new(
                    target,
                    evidence,
                    ReviewedObligationBasis::DispatchAgreement,
                )) {
                    Ok(binding) => binding,
                    Err(_) => {
                        row.reason = Some("obligation_unavailable");
                        break;
                    }
                };
            if summary.record.completeness != Completeness::Complete
                || (target_needs_override_claim(target.has_receiver(), false)
                    && !binding.covers_overrides())
                || binding.obligations().iter().any(|obligation| {
                    obligation.kind == ResultUseObligationKind::PureTransformationValue
                        && !binding.ordinary_heap_unchanged()
                })
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations() {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            closes_residual &= !target_needs_override_claim(target.has_receiver(), false)
                || binding.covers_overrides();
            row.modeled_arm_count += 1;
        }
    } else {
        row.reason = Some("model_unavailable");
    }

    let contexts_with_arms = answer
        .arms
        .iter()
        .map(|arm| arm.call_context)
        .collect::<HashSet<_>>();
    let residuals_are_closable = !answer.unnamed_boundaries.is_empty()
        && !answer.call_contexts.is_empty()
        && answer
            .call_contexts
            .iter()
            .enumerate()
            .all(|(index, context)| {
                contexts_with_arms.contains(&index)
                    && residual_discharged(&answer, &context.unnamed_boundaries, true)
            });
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none()
        && let Some(obligations) = common
    {
        let mut expansions = Vec::with_capacity(obligations.len());
        for obligation in obligations {
            let mut projected = row.clone();
            projected.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
            projected.result_ordinal = Some(obligation.result_ordinal);
            projected.obligation_kind = Some(match obligation.kind {
                ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                ResultUseObligationKind::FallibleStatus => "fallible_status",
            });
            projected.failure_predicate = obligation.failure_predicate.map(result_predicate_label);
            projected.provenance = Some("reviewed");
            projected.obligation_basis = Some("dispatch_agreement");
            projected.terminal = false;
            expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(projected),
            )));
        }
        if !expansions.is_empty() {
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
            );
            return expansions;
        }
        row.reason = Some("obligation_unavailable");
    } else if row.reason.is_none() {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
        row.reason = Some("obligation_unavailable");
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

fn csharp_reviewed_member(member: &str) -> bool {
    matches!(
        member,
        "Trim"
            | "TrimStart"
            | "TrimEnd"
            | "ToLower"
            | "ToUpper"
            | "ToLowerInvariant"
            | "ToUpperInvariant"
            | "Replace"
            | "Substring"
            | "TryParse"
            | "TryAdd"
            | "TryRemove"
            | "TryUpdate"
    )
}

fn csharp_reviewed_owner(owner: &str, member: &str) -> bool {
    matches!(
        (owner, member),
        (
            "System.String",
            "Trim"
                | "TrimStart"
                | "TrimEnd"
                | "ToLower"
                | "ToUpper"
                | "ToLowerInvariant"
                | "ToUpperInvariant"
                | "Replace"
                | "Substring"
        ) | (
            "System.Int32"
                | "System.Int64"
                | "System.Double"
                | "System.Decimal"
                | "System.Guid"
                | "System.DateTime",
            "TryParse"
        ) | ("System.Collections.Generic.Dictionary`2", "TryAdd")
            | (
                "System.Collections.Concurrent.ConcurrentDictionary`2",
                "TryAdd" | "TryRemove" | "TryUpdate"
            )
    )
}

fn csharp_bcl_evidence(evidence: &SemanticModelActivationEvidence) -> bool {
    evidence.language == "csharp"
        && evidence.ecosystem == "nuget"
        && evidence
            .package
            .as_ref()
            .is_some_and(|package| package.name == "Microsoft.NETCore.App.Ref")
        && evidence.target.as_deref() == Some("net8.0")
        && !evidence.verified_raw_artifacts.is_empty()
        && evidence.module.as_ref().is_some_and(|module| {
            matches!(
                module.name.as_str(),
                "System.Runtime" | "System.Collections" | "System.Collections.Concurrent"
            )
        })
}
fn javascript_typescript_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let language = crate::analyzer::common::language_for_file(&outcome.file);
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    let site = match cache.native_result_use_for_shape(analyzer, shape) {
        Ok(site) => site,
        Err(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    };
    match site.for_port(0) {
        CallResultUse::Consumed => {
            row.result_use = "other_context";
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::IntentionalDiscard(kind) => {
            row.result_use = "intentional_discard";
            row.result_use_detail = Some(kind.label());
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Discarded => {}
        CallResultUse::Open(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    }

    row.result_use = "discarded";
    let (accepted_targets, catalog_incompleteness) =
        match cache.js_ts_obligation_targets(analyzer, language) {
            Ok(Some(targets)) if targets.is_empty() => {
                row.reason = Some("model_unavailable");
                record_result_obligation_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(EffectCoverage::Open, Incompleteness::Content),
                );
                return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                    Box::new(row),
                ))];
            }
            Ok(targets) => (targets, Incompleteness::Content),
            Err(open) if open.is_execution_dependent() => {
                // dual-write: Incompleteness::Operational
                semantic.mark_execution_dependent();
                let cause = if open.is_cancellation() {
                    DerivationExecutionCause::Cancelled
                } else {
                    DerivationExecutionCause::Provider
                };
                (None, Incompleteness::Operational(cause))
            }
            // An unrelated content gap cannot change this adapter's answer.
            Err(_) => (None, Incompleteness::Content),
        };
    let certified_member = site
        .static_member_callee
        .as_ref()
        .and_then(|(start, end, name)| {
            (outcome.call_kind == CallKind::Method
                && outcome.receiver_range.is_some()
                && outcome
                    .callee_range
                    .as_ref()
                    .is_some_and(|range| range.start_byte == *start && range.end_byte == *end)
                && outcome.callee_name.as_deref() == Some(name.as_str()))
            .then_some(name.as_str())
        });
    if let (Some(targets), Some(member)) = (&accepted_targets, certified_member)
        && !matches!(member, "call" | "apply" | "bind")
        && !js_ts_accepts_member(targets, member)
    {
        row.reason = Some("model_unavailable");
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(EffectCoverage::Open, Incompleteness::Content),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }
    let (receiver_owner, basis) = match language {
        crate::analyzer::Language::TypeScript => (
            "String",
            ReviewedObligationBasis::BuiltinReceiverAssumption(
                ReviewedBuiltinReceiverAssumption::TypeScriptString,
            ),
        ),
        crate::analyzer::Language::JavaScript => {
            ("String", ReviewedObligationBasis::ExactLiteralReceiver)
        }
        _ => unreachable!("the JS/TS result-use adapter receives only JS or TS"),
    };
    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let dispatch_incompleteness = dispatch_incompleteness.combine(catalog_incompleteness);
    let synthetic_target = if answer.arms.is_empty()
        && dispatch_incompleteness.execution_cause().is_none()
        && answer.semantic_unsupported.is_none()
        && answer.exceeded_limit.is_none()
        && !matches!(
            answer.outcome,
            "cancelled" | "exceeded_budget" | "unsupported" | "ambiguous" | "unproven"
        )
        && match language {
            crate::analyzer::Language::TypeScript => {
                semantic.typescript_exact_builtin_string_receiver(shape)
            }
            crate::analyzer::Language::JavaScript => {
                semantic.javascript_exact_string_receiver(shape)
            }
            _ => unreachable!("the JS/TS result-use adapter receives only JS or TS"),
        } {
        outcome.callee_name.as_deref().and_then(|member| {
            u32::try_from(shape.report.arguments.len())
                .ok()
                .and_then(|arity| {
                    UnmaterializedExternalTarget::new_modeled(
                        receiver_owner,
                        member,
                        SemanticLanguage::Standard(language),
                        arity,
                        true,
                    )
                })
        })
    } else {
        None
    };
    let synthetic_dispatch = synthetic_target.is_some();
    let arm_targets = if synthetic_dispatch {
        vec![synthetic_target]
    } else {
        answer
            .arms
            .iter()
            .map(|arm| arm.unmaterialized_target.clone())
            .collect::<Vec<_>>()
    };
    row.arm_count = arm_targets.len();
    row.coverage = if synthetic_dispatch {
        EffectCoverage::Exhaustive
    } else {
        coverage_for(answer.coverage)
    };
    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let mut common_basis = None;
    let mut closes_residual = !arm_targets.is_empty();
    if arm_targets.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for maybe_target in &arm_targets {
            let Some(target) = maybe_target.as_ref() else {
                row.reason = Some("target_unresolved");
                break;
            };
            if target.language() != SemanticLanguage::Standard(language)
                || target.owner_fqn() != receiver_owner
                || !target.has_receiver()
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            // The reviewed basis describes the receiver, not an aliased function value.
            if site
                .static_member_callee
                .as_ref()
                .is_some_and(|(_, _, member)| target.member() != member)
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let matched = models.procedure_summaries_for_external_target(target);
            let summary = match (matched.disposition, matched.records.as_slice()) {
                (SemanticModelMatchDisposition::Unique, [summary]) => summary,
                (SemanticModelMatchDisposition::Conflict, _) => {
                    row.reason = Some("model_conflict");
                    break;
                }
                _ => {
                    row.reason = Some("model_unavailable");
                    break;
                }
            };
            if !reviewed_js_ts_evidence_selected(
                language,
                &summary.record.target.path,
                &summary.shard.matched_evidence,
            ) {
                row.reason = Some("artifact_unselected");
                break;
            }
            if let Some(targets) = &accepted_targets {
                assert!(
                    js_ts_accepts_member(targets, target.member()),
                    "accepted reviewed target missing from census"
                );
            }
            let binding = match summary.bind_reviewed_result_use_obligations(
                ReviewedObligationTarget::new(target, &summary.shard.matched_evidence, basis),
            ) {
                Ok(binding) => binding,
                Err(_) => {
                    row.reason = Some("obligation_unavailable");
                    break;
                }
            };
            if summary.record.completeness != Completeness::Complete
                || binding.obligations().iter().any(|obligation| {
                    obligation.kind == ResultUseObligationKind::PureTransformationValue
                        && !binding.ordinary_heap_unchanged()
                })
                || !binding.covers_overrides()
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations()
                    || common_basis != Some(binding.basis())
                {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                common_basis = Some(binding.basis());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            closes_residual &= binding.covers_overrides();
            row.modeled_arm_count += 1;
        }
    } else {
        row.reason = Some("model_unavailable");
    }

    let residuals_are_closable = if synthetic_dispatch {
        true
    } else {
        let contexts_with_arms = answer
            .arms
            .iter()
            .map(|arm| arm.call_context)
            .collect::<HashSet<_>>();
        !answer.unnamed_boundaries.is_empty()
            && !answer.call_contexts.is_empty()
            && answer
                .call_contexts
                .iter()
                .enumerate()
                .all(|(index, context)| {
                    contexts_with_arms.contains(&index)
                        && residual_discharged(&answer, &context.unnamed_boundaries, true)
                })
    };
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none() {
        if let Some(obligations) = common {
            let basis = common_basis.expect("an obligation set carries its typed basis");
            let mut expansions = Vec::with_capacity(obligations.len());
            for obligation in obligations {
                let mut positive = row.clone();
                positive.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
                positive.result_ordinal = Some(obligation.result_ordinal);
                positive.obligation_kind = Some(match obligation.kind {
                    ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                    ResultUseObligationKind::FallibleStatus => "fallible_status",
                });
                positive.failure_predicate =
                    obligation.failure_predicate.map(result_predicate_label);
                positive.provenance = Some("reviewed");
                positive.obligation_basis = Some(basis.label());
                positive.terminal = false;
                expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                    Box::new(positive),
                )));
            }
            if !expansions.is_empty() {
                record_result_obligation_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
                );
                return expansions;
            }
            row.reason = Some("obligation_unavailable");
        } else {
            row.coverage = row.coverage.meet(EffectCoverage::Open);
            row.reason = Some("obligation_unavailable");
        }
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

const REVIEWED_RUBY_CORE_RESULT_USE_PACK_ID: &str = "bifrost.ruby.core-result-use-obligations";

fn ruby_reviewed_pure_member(member: &str) -> bool {
    matches!(
        member,
        "strip" | "lstrip" | "rstrip" | "downcase" | "upcase" | "sub" | "gsub"
    )
}

fn ruby_reviewed_member(member: &str) -> bool {
    ruby_reviewed_pure_member(member) || member == "system"
}

fn ruby_core_evidence_selected(evidence: &SemanticModelActivationEvidence) -> bool {
    evidence.language == "ruby" && evidence.ecosystem == "rubygems"
}

fn reviewed_js_ts_evidence_selected(
    language: crate::analyzer::Language,
    declaration_path: &str,
    evidence: &crate::analyzer::semantic_model::SemanticModelActivationEvidence,
) -> bool {
    let package_matches = |name: &str, version: Option<&str>| {
        evidence.package.as_ref().is_some_and(|package| {
            package.name == name
                && version.is_none_or(|version| {
                    package
                        .version
                        .as_ref()
                        .is_some_and(|actual| actual.to_string() == version)
                })
        })
    };
    match language {
        crate::analyzer::Language::TypeScript => {
            evidence.language == "typescript"
                && evidence.ecosystem == "npm"
                && package_matches("typescript", Some("7.0.2"))
                && matches!(
                    (declaration_path, evidence.configuration.as_deref()),
                    (
                        "lib/lib.es5.d.ts",
                        Some("typescript-lib:es5" | "typescript-lib:es2019")
                    ) | ("lib/lib.es2019.string.d.ts", Some("typescript-lib:es2019"))
                )
                && evidence.verified_raw_artifacts.is_empty()
        }
        crate::analyzer::Language::JavaScript => {
            evidence.language == "javascript"
                && evidence.ecosystem == "npm"
                && package_matches("pkg:generic/nodejs.org/node@22.11.0", None)
                && evidence.configuration.as_deref()
                    == Some("70db7f8c799decb554bc25e8bf410079c8b377f2852ee2a982d56db40f054056")
                && evidence.contains_raw_sha256(
                    "24e5130fa7bc1eaab218a0c9cb05e03168fa381bb9e3babddc6a11f655799222",
                )
        }
        _ => false,
    }
}
fn ruby_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    let classification = match cache.native_result_use_for_shape(analyzer, shape) {
        Ok(site) => site.for_port(0),
        Err(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    };
    match classification {
        CallResultUse::Consumed => {
            row.result_use = "other_context";
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::IntentionalDiscard(kind) => {
            row.result_use = "intentional_discard";
            row.result_use_detail = Some(kind.label());
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Open(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Discarded => {}
    }

    row.result_use = "discarded";
    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let arm_targets = answer
        .arms
        .iter()
        .map(|arm| arm.unmaterialized_target.clone())
        .collect::<Vec<_>>();
    row.arm_count = answer.arms.len();
    row.coverage = coverage_for(answer.coverage);

    // Ruby permits reopening String, so the general dispatch oracle retains a
    // dynamic-dispatch residual even when its exact resolver proved a literal
    // (or another structured String fact). The reviewed builtin-receiver basis
    // is the explicit policy contract that closes that one residual; it does
    // not apply to subclasses, unknown values, or non-resolver-owned targets.
    let ruby_builtin_receiver_assumption =
        ruby_reviewed_pure_member(outcome.callee_name.as_deref().unwrap_or_default())
            && matches!(answer.outcome, "resolved" | "unproven")
            && answer.exceeded_limit.is_none()
            && answer.arms.len() == 1
            && !answer.unnamed_boundaries.is_empty()
            && answer
                .unnamed_boundaries
                .iter()
                .all(|boundary| boundary.closes_for_exact_builtin_receiver())
            && answer.arms[0].target_unit.is_none()
            && answer.arms[0]
                .unmaterialized_target
                .as_ref()
                .is_some_and(|target| {
                    target.language().semantic_pack_label() == "ruby"
                        && target.owner_fqn() == "String"
                        && target.has_receiver()
                        && target.has_resolver_owned_call_shape()
                });
    if ruby_builtin_receiver_assumption {
        row.coverage = EffectCoverage::Exhaustive;
    }

    // A same-named workspace implementation is a complete negative. It must
    // not inherit a core-library obligation merely because its member name is
    // also one of the reviewed Ruby spellings.
    let workspace_only = answer.outcome == "resolved"
        && answer.coverage.is_exhaustive()
        && answer.unnamed_boundaries.is_empty()
        && !answer.arms.is_empty()
        && answer
            .arms
            .iter()
            .all(|arm| arm.target_unit.is_some() && arm.unmaterialized_target.is_none());
    if workspace_only {
        row.coverage = EffectCoverage::Exhaustive;
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }

    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let mut common_basis = None;
    let mut closes_residual = !arm_targets.is_empty();
    if arm_targets.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for maybe_target in &arm_targets {
            let Some(target) = maybe_target.as_ref() else {
                row.reason = Some("target_unresolved");
                break;
            };
            let member = target.member();
            if !ruby_reviewed_member(member) {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let is_pure = ruby_reviewed_pure_member(member);
            let target_matches = if is_pure {
                target.owner_fqn() == "String" && target.has_receiver()
            } else if member == "system" {
                target.owner_fqn() == "Kernel"
            } else {
                false
            };
            if !target_matches || target.language().semantic_pack_label() != "ruby" {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let matched = models.procedure_summaries_for_external_target(target);
            let records = matched
                .records
                .into_iter()
                .filter(|summary| {
                    summary.shard.manifest.pack_id == REVIEWED_RUBY_CORE_RESULT_USE_PACK_ID
                })
                .collect::<Vec<_>>();
            let summary = match records.as_slice() {
                [summary] => summary,
                [] => {
                    row.reason = Some("model_unavailable");
                    break;
                }
                _ => {
                    row.reason = Some("model_conflict");
                    break;
                }
            };
            let evidence = &summary.shard.matched_evidence;
            if !ruby_core_evidence_selected(evidence)
                || summary.shard.manifest.language != "ruby"
                || summary.shard.manifest.ecosystem != "rubygems"
            {
                row.reason = Some("artifact_unselected");
                break;
            }
            let basis = if is_pure {
                ReviewedObligationBasis::BuiltinReceiverAssumption(
                    ReviewedBuiltinReceiverAssumption::RubyString,
                )
            } else {
                ReviewedObligationBasis::DispatchAgreement
            };
            let binding = match summary.bind_reviewed_result_use_obligations(
                ReviewedObligationTarget::new(target, evidence, basis),
            ) {
                Ok(binding) => binding,
                Err(_) => {
                    row.reason = Some("obligation_unavailable");
                    break;
                }
            };
            if summary.record.completeness != Completeness::Complete
                || !binding.covers_overrides()
                || binding.obligations().iter().any(|obligation| {
                    obligation.kind == ResultUseObligationKind::PureTransformationValue
                        && !binding.ordinary_heap_unchanged()
                })
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations()
                    || common_basis != Some(binding.basis())
                {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                common_basis = Some(binding.basis());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            closes_residual &= binding.covers_overrides();
            row.modeled_arm_count += 1;
        }
    } else {
        row.reason = Some("model_unavailable");
    }

    let contexts_with_arms = answer
        .arms
        .iter()
        .map(|arm| arm.call_context)
        .collect::<HashSet<_>>();
    let residuals_are_closable = !answer.unnamed_boundaries.is_empty()
        && !answer.call_contexts.is_empty()
        && answer
            .call_contexts
            .iter()
            .enumerate()
            .all(|(index, context)| {
                contexts_with_arms.contains(&index)
                    && residual_discharged(&answer, &context.unnamed_boundaries, true)
            });
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none() {
        if let Some(obligations) = common {
            let basis = common_basis.expect("an obligation set carries its typed basis");
            let mut expansions = Vec::with_capacity(obligations.len());
            for obligation in obligations {
                let mut positive = row.clone();
                positive.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
                positive.result_ordinal = Some(obligation.result_ordinal);
                positive.obligation_kind = Some(match obligation.kind {
                    ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                    ResultUseObligationKind::FallibleStatus => "fallible_status",
                });
                positive.failure_predicate =
                    obligation.failure_predicate.map(result_predicate_label);
                positive.provenance = Some("reviewed");
                positive.obligation_basis = Some(basis.label());
                positive.terminal = false;
                expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                    Box::new(positive),
                )));
            }
            if !expansions.is_empty() {
                record_result_obligation_coverage(
                    analyzer,
                    cache,
                    diagnostics,
                    &outcome.file,
                    EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
                );
                return expansions;
            }
            row.reason = Some("obligation_unavailable");
        } else {
            row.coverage = row.coverage.meet(EffectCoverage::Open);
            row.reason = Some("obligation_unavailable");
        }
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

/// A result-use obligation is a positive only when the exact Java call is an
/// discarded expression or adapts to a void functional method, and every
/// feasible dispatch arm binds the same
/// reviewed obligation from that arm's selected JDK artifact. Native adapter
/// rows use the same relation for syntax-only per-port classification.
fn php_call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    // PHP functions are selected by their resolved callable name. The
    // dispatch answer below is still required to prove the synthetic global
    // owner, so a workspace function with the same name is a complete
    // near-miss rather than an open reviewed obligation.
    if !php_call_selected(outcome.callee_name.as_deref()) {
        return Vec::new();
    }
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    let classification = match cache.native_result_use_for_shape(analyzer, shape) {
        Ok(site) => site.for_port(0),
        Err(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.coverage = if reason == CallResultUseOpenReason::UnsupportedSyntax {
                EffectCoverage::Unsupported
            } else {
                EffectCoverage::Open
            };
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
    };
    match classification {
        CallResultUse::Consumed => {
            row.result_use = "other_context";
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::IntentionalDiscard(kind) => {
            row.result_use = "intentional_discard";
            row.result_use_detail = Some(kind.label());
            row.coverage = EffectCoverage::Exhaustive;
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Open(reason) => {
            row.result_use = "open";
            row.result_use_detail = Some(reason.label());
            row.reason = Some("result_use_unclassified");
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, Incompleteness::Content),
            );
            return vec![pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(row),
            ))];
        }
        CallResultUse::Discarded => {}
    }
    row.result_use = "discarded";

    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
    let arm_targets = answer
        .arms
        .iter()
        .map(|arm| arm.unmaterialized_target.clone())
        .collect::<Vec<_>>();
    // The PHP resolver's global-function identity is a resolver-owned
    // synthetic target: it has no workspace declaration, but the ordered
    // namespace lookup has proved the global fallback. Treat that modeled
    // external arm like Python's synthetic builtin arm when deciding whether
    // the external residual is discharged. Unresolved or ambiguous calls do
    // not satisfy this shape and retain their open coverage.
    let synthetic_dispatch = !arm_targets.is_empty()
        && answer.unnamed_boundaries.is_empty()
        && answer
            .call_contexts
            .iter()
            .all(|context| context.unnamed_boundaries.is_empty())
        && answer.arms.iter().all(|arm| {
            arm.target_unit.is_none()
                && arm.unmaterialized_target.as_ref().is_some_and(|target| {
                    target.language().semantic_pack_label() == "php"
                        && php_reviewed_owner(target.owner_fqn(), target.member())
                        && !target.has_receiver()
                })
        });
    row.arm_count = answer.arms.len();
    row.coverage = if synthetic_dispatch {
        EffectCoverage::Exhaustive
    } else {
        coverage_for(answer.coverage)
    };
    let workspace_only = answer.outcome == "resolved"
        && answer.coverage.is_exhaustive()
        && answer.unnamed_boundaries.is_empty()
        && !answer.arms.is_empty()
        && answer
            .arms
            .iter()
            .all(|arm| arm.target_unit.is_some() && arm.unmaterialized_target.is_none());
    if workspace_only {
        row.coverage = EffectCoverage::Exhaustive;
        record_result_obligation_coverage(
            analyzer,
            cache,
            diagnostics,
            &outcome.file,
            EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
        );
        return vec![pipeline_expansion(PipelineValue::CallResultObligation(
            Box::new(row),
        ))];
    }

    let mut common: Option<Vec<CompiledResultUseObligation>> = None;
    let closes_residual = !arm_targets.is_empty();
    if arm_targets.is_empty() {
        row.reason = Some("dispatch_unresolved");
    } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
        row.reason = Some("dispatch_interrupted");
    } else if let Some(models) = cache.models(analyzer) {
        for maybe_target in &arm_targets {
            let Some(target) = maybe_target.as_ref() else {
                row.reason = Some("target_unresolved");
                break;
            };
            if target.language().semantic_pack_label() != "php"
                || !php_reviewed_owner(target.owner_fqn(), target.member())
                || target.has_receiver()
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            let matched = models.procedure_summaries_for_external_target(target);
            let summary = match (matched.disposition, matched.records.as_slice()) {
                (SemanticModelMatchDisposition::Unique, [summary]) => summary,
                (SemanticModelMatchDisposition::Conflict, _) => {
                    row.reason = Some("model_conflict");
                    break;
                }
                _ => {
                    row.reason = Some("model_unavailable");
                    break;
                }
            };
            let evidence = &summary.shard.matched_evidence;
            if !php_builtin_evidence(evidence) {
                row.reason = Some("artifact_unselected");
                break;
            }
            let binding =
                match summary.bind_reviewed_result_use_obligations(ReviewedObligationTarget::new(
                    target,
                    evidence,
                    ReviewedObligationBasis::DispatchAgreement,
                )) {
                    Ok(binding) => binding,
                    Err(_) => {
                        row.reason = Some("obligation_unavailable");
                        break;
                    }
                };
            if summary.record.completeness != Completeness::Complete
                || binding.obligations().iter().any(|obligation| {
                    obligation.kind == ResultUseObligationKind::PureTransformationValue
                        && !binding.ordinary_heap_unchanged()
                })
            {
                row.reason = Some("obligation_unavailable");
                break;
            }
            if let Some(existing) = &common {
                if existing.as_slice() != binding.obligations() {
                    row.reason = Some("obligation_conflict");
                    break;
                }
            } else {
                common = Some(binding.obligations().to_vec());
                row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                row.model_id = Some(summary.record.model_id.clone());
                row.summary_id = Some(summary.record.id.clone());
            }
            if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                || row.summary_id.as_deref() != Some(summary.record.id.as_str())
            {
                row.pack_id = None;
                row.model_id = None;
                row.summary_id = None;
            }
            row.modeled_arm_count += 1;
        }
    } else {
        row.reason = Some("model_unavailable");
    }

    let contexts_with_arms = answer
        .arms
        .iter()
        .map(|arm| arm.call_context)
        .collect::<HashSet<_>>();
    let residuals_are_closable = if synthetic_dispatch {
        true
    } else {
        !answer.unnamed_boundaries.is_empty()
            && !answer.call_contexts.is_empty()
            && answer
                .call_contexts
                .iter()
                .enumerate()
                .all(|(index, context)| {
                    contexts_with_arms.contains(&index)
                        && residual_discharged(&answer, &context.unnamed_boundaries, true)
                })
    };
    if row.reason.is_none()
        && row.coverage == EffectCoverage::Open
        && residuals_are_closable
        && closes_residual
    {
        row.coverage = EffectCoverage::Exhaustive;
    }
    if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
        row.reason = Some(if row.coverage == EffectCoverage::Truncated {
            "dispatch_truncated"
        } else {
            "dispatch_open"
        });
    }
    if row.reason.is_none()
        && let Some(obligations) = common
    {
        let mut expansions = Vec::with_capacity(obligations.len());
        for obligation in obligations {
            let mut projected = row.clone();
            projected.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
            projected.result_ordinal = Some(obligation.result_ordinal);
            projected.obligation_kind = Some(match obligation.kind {
                ResultUseObligationKind::PureTransformationValue => "pure_transformation_value",
                ResultUseObligationKind::FallibleStatus => "fallible_status",
            });
            projected.failure_predicate = obligation.failure_predicate.map(result_predicate_label);
            projected.provenance = Some("reviewed");
            projected.obligation_basis = Some(ReviewedObligationBasis::DispatchAgreement.label());
            projected.terminal = false;
            expansions.push(pipeline_expansion(PipelineValue::CallResultObligation(
                Box::new(projected),
            )));
        }
        if !expansions.is_empty() {
            record_result_obligation_coverage(
                analyzer,
                cache,
                diagnostics,
                &outcome.file,
                EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
            );
            return expansions;
        }
        row.reason = Some("obligation_unavailable");
    } else if row.reason.is_none() {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
        row.reason = Some("obligation_unavailable");
    } else {
        row.coverage = row.coverage.meet(EffectCoverage::Open);
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, dispatch_incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

fn php_reviewed_member(member: &str) -> bool {
    matches!(
        member,
        "trim"
            | "ltrim"
            | "rtrim"
            | "strtolower"
            | "strtoupper"
            | "str_replace"
            | "substr"
            | "file_put_contents"
            | "mkdir"
            | "unlink"
            | "rename"
            | "fclose"
            | "fwrite"
    )
}

fn php_call_selected(callee_name: Option<&str>) -> bool {
    match callee_name {
        Some(name) if php_reviewed_member(name) || name == "call_user_func" => true,
        // A dynamic callable has no resolved member name. Keep it as an open
        // row because it may invoke one of the reviewed global functions;
        // unrelated resolved names (sprintf, json_encode, and user APIs) do
        // not enter this relation.
        Some(name) => name.starts_with('$'),
        None => true,
    }
}

fn php_reviewed_owner(owner: &str, member: &str) -> bool {
    owner == "_php_global_" && php_reviewed_member(member)
}

fn php_builtin_evidence(evidence: &SemanticModelActivationEvidence) -> bool {
    evidence.language == "php"
        && evidence.ecosystem == "php"
        && evidence.package.is_none()
        && evidence.module.is_none()
        && evidence.target.is_none()
        && evidence.configuration.is_none()
        && evidence.verified_raw_artifacts.is_empty()
        && evidence
            .toolchain
            .as_ref()
            .is_some_and(|toolchain| toolchain.name == "php" && toolchain.version.is_some())
}

pub(super) fn call_result_obligation_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    environment: &mut super::environment::EnvironmentTraversalCache,
    bindings: &mut crate::analyzer::usages::call_relations::CallBindingCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    shape: &CallShapeValue,
) -> Vec<PipelineExpansion> {
    let outcome = &shape.report.outcome;
    let language = crate::analyzer::common::language_for_file(&outcome.file);
    if language == crate::analyzer::Language::Go {
        return native_go_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            bindings,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::Rust {
        return native_rust_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::Cpp {
        return native_cpp_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::Python {
        return python_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            environment,
            diagnostics,
            shape,
        );
    }
    if matches!(
        language,
        crate::analyzer::Language::JavaScript | crate::analyzer::Language::TypeScript
    ) {
        return javascript_typescript_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::CSharp {
        return csharp_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::Php {
        return php_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    if language == crate::analyzer::Language::Ruby {
        return ruby_call_result_obligation_expansions(
            analyzer,
            semantic,
            cache,
            diagnostics,
            shape,
        );
    }
    let mut incompleteness = Incompleteness::Content;
    let mut row = CallResultObligationValue {
        file: outcome.file.clone(),
        range: outcome.range,
        id: result_obligation_row_id(&outcome.site_id, None),
        site_id: outcome.site_id.clone(),
        site_ast_id: outcome.site_ast_id.clone(),
        result_ordinal: None,
        obligation_kind: None,
        failure_predicate: None,
        provenance: None,
        obligation_basis: None,
        result_use: "unknown",
        result_use_detail: None,
        coverage: EffectCoverage::Open,
        reason: None,
        pack_id: None,
        model_id: None,
        summary_id: None,
        arm_count: 0,
        modeled_arm_count: 0,
        terminal: true,
    };
    if language != crate::analyzer::Language::Java {
        row.result_use = "open";
        row.result_use_detail = Some(CallResultUseOpenReason::UnsupportedSyntax.label());
        row.coverage = EffectCoverage::Unsupported;
        row.reason = Some("unsupported_language");
    } else {
        match cache.java_result_use_site_for_shape(analyzer, semantic, shape) {
            Ok(site) if matches!(site.for_port(0), CallResultUse::Consumed) => {
                row.result_use = "other_context";
                row.coverage = EffectCoverage::Exhaustive;
            }
            Err(_) => row.reason = Some("result_use_unclassified"),
            Ok(site) if matches!(site.for_port(0), CallResultUse::Discarded) => {
                row.result_use = "discarded";
                let (answer, dispatch_incompleteness) =
                    cache.dispatch_at_source_with_cause(semantic, &outcome.file, outcome.range);
                incompleteness = incompleteness.combine(dispatch_incompleteness);
                row.arm_count = answer.arms.len();
                row.coverage = coverage_for(answer.coverage);
                let models = cache.models(analyzer);
                let mut common: Option<CompiledResultUseObligation> = None;
                let mut closes_residual = !answer.arms.is_empty();
                if answer.arms.is_empty() {
                    row.reason = Some("dispatch_unresolved");
                } else if matches!(answer.outcome, "cancelled" | "exceeded_budget") {
                    row.reason = Some("dispatch_interrupted");
                } else if let Some(models) = models {
                    for arm in &answer.arms {
                        let Some(target) = arm.unmaterialized_target.as_ref() else {
                            row.reason = Some("target_unresolved");
                            break;
                        };
                        if !target.has_resolver_owned_call_shape()
                            || target.selected_jdk_artifact().is_none()
                        {
                            row.reason = Some("artifact_unselected");
                            break;
                        }
                        let matched = models.procedure_summaries_for_selected_jdk_artifact(target);
                        let summary = match (matched.disposition, matched.records.as_slice()) {
                            (SemanticModelMatchDisposition::Unique, [summary]) => summary,
                            (SemanticModelMatchDisposition::Conflict, _) => {
                                row.reason = Some("model_conflict");
                                break;
                            }
                            (SemanticModelMatchDisposition::Open(_), _) => {
                                row.reason = Some("model_input_unavailable");
                                break;
                            }
                            _ => {
                                row.reason = Some("model_unavailable");
                                break;
                            }
                        };
                        let Some([obligation]) =
                            summary.bind_reviewed_jdk_result_use_obligations(target)
                        else {
                            row.reason = Some("obligation_unavailable");
                            break;
                        };
                        if let Some(existing) = &common {
                            if existing != obligation {
                                row.reason = Some("obligation_conflict");
                                break;
                            }
                        } else {
                            common = Some(obligation.clone());
                            row.pack_id = Some(summary.shard.manifest.pack_id.clone());
                            row.model_id = Some(summary.record.model_id.clone());
                            row.summary_id = Some(summary.record.id.clone());
                        }
                        if row.pack_id.as_deref() != Some(summary.shard.manifest.pack_id.as_str())
                            || row.model_id.as_deref() != Some(summary.record.model_id.as_str())
                            || row.summary_id.as_deref() != Some(summary.record.id.as_str())
                        {
                            row.pack_id = None;
                            row.model_id = None;
                            row.summary_id = None;
                        }
                        closes_residual &=
                            !target_needs_override_claim(target.has_receiver(), false)
                                || summary.record.covers_overrides;
                        row.modeled_arm_count += 1;
                    }
                } else {
                    row.reason = Some("model_unavailable");
                }
                // Cleanup lowering can publish several call observations for
                // one source call. Discharge each observation separately: an
                // armless observation or any additional residual stays open.
                let contexts_with_arms = answer
                    .arms
                    .iter()
                    .map(|arm| arm.call_context)
                    .collect::<HashSet<_>>();
                let residuals_are_closable = !answer.unnamed_boundaries.is_empty()
                    && !answer.call_contexts.is_empty()
                    && answer
                        .call_contexts
                        .iter()
                        .enumerate()
                        .all(|(index, context)| {
                            contexts_with_arms.contains(&index)
                                && residual_discharged(&answer, &context.unnamed_boundaries, true)
                        });
                if row.reason.is_none()
                    && row.coverage == EffectCoverage::Open
                    && residuals_are_closable
                    && closes_residual
                {
                    row.coverage = EffectCoverage::Exhaustive;
                }
                if row.reason.is_none() && row.coverage != EffectCoverage::Exhaustive {
                    row.reason = Some(if row.coverage == EffectCoverage::Truncated {
                        "dispatch_truncated"
                    } else {
                        "dispatch_open"
                    });
                }
                if row.reason.is_none()
                    && let Some(obligation) = common
                {
                    row.id = result_obligation_row_id(&outcome.site_id, Some(&obligation));
                    row.result_ordinal = Some(obligation.result_ordinal);
                    row.obligation_kind = Some(match obligation.kind {
                        ResultUseObligationKind::PureTransformationValue => {
                            "pure_transformation_value"
                        }
                        ResultUseObligationKind::FallibleStatus => "fallible_status",
                    });
                    row.failure_predicate =
                        obligation.failure_predicate.map(result_predicate_label);
                    row.provenance = Some("reviewed");
                    row.obligation_basis = Some("dispatch_agreement");
                    row.terminal = false;
                } else {
                    row.coverage = row.coverage.meet(EffectCoverage::Open);
                }
            }
            Ok(_) => row.reason = Some("result_use_unclassified"),
        }
    }
    record_result_obligation_coverage(
        analyzer,
        cache,
        diagnostics,
        &outcome.file,
        EffectDerivationCoverage::new(row.coverage, incompleteness),
    );
    vec![pipeline_expansion(PipelineValue::CallResultObligation(
        Box::new(row),
    ))]
}

fn result_obligation_row_id(
    site_id: &str,
    obligation: Option<&CompiledResultUseObligation>,
) -> String {
    let mut digest = LengthDelimitedDigest::new(CALL_RESULT_OBLIGATION_ID_DOMAIN);
    digest.push(site_id.as_bytes());
    if let Some(obligation) = obligation {
        digest.push(&obligation.result_ordinal.to_le_bytes());
        digest.push(match obligation.kind {
            ResultUseObligationKind::PureTransformationValue => b"pure_transformation_value",
            ResultUseObligationKind::FallibleStatus => b"fallible_status",
        });
        if let Some(predicate) = obligation.failure_predicate {
            digest.push(result_predicate_label(predicate).as_bytes());
        }
    }
    digest.finish().to_string()
}

fn result_use_row_id(site_id: &str, result_ordinal: u32) -> String {
    let mut digest = LengthDelimitedDigest::new(CALL_RESULT_OBLIGATION_ID_DOMAIN);
    digest.push(site_id.as_bytes());
    digest.push(b"result_use");
    digest.push(&result_ordinal.to_le_bytes());
    digest.finish().to_string()
}

#[allow(clippy::too_many_arguments)]
fn validate_result_contract_value_uses<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    value: &CallResultContractValue,
    contract: &CompiledResultContract,
) -> ResultContractUseValidation {
    let validation = validate_result_contract_uses(
        analyzer,
        workspace,
        semantic,
        cache,
        flow_state_cache,
        limits,
        cancellation,
        &value.file,
        value.range,
        &value.site_id,
        &value.site_ast_id,
        value.modeled_target.as_ref(),
        value.selected_callable.as_ref(),
        contract,
        value.coverage,
        &value.success_guard_edges,
    );
    if validation.coverage != EffectCoverage::Exhaustive {
        record_result_contract_use_coverage(
            analyzer,
            cache,
            diagnostics,
            &value.file,
            EffectDerivationCoverage::new(validation.coverage, validation.incompleteness),
        );
    }
    validation
}

/// Add resource-use validation to one already projected result contract. The
/// contract row and its source identity are preserved; only the optional use
/// fields are populated. Model projection and lifecycle composition therefore
/// do not inherit incompleteness from a consumer they did not request.
#[allow(clippy::too_many_arguments)]
pub(super) fn result_contract_use_expansions<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    value: &CallResultContractValue,
) -> Vec<PipelineExpansion> {
    let Some(contract) = projected_result_contract(value) else {
        return vec![pipeline_expansion(PipelineValue::CallResultContract(
            Box::new(value.clone()),
        ))];
    };
    let validation = validate_result_contract_value_uses(
        analyzer,
        workspace,
        semantic,
        cache,
        flow_state_cache,
        limits,
        cancellation,
        diagnostics,
        value,
        &contract,
    );
    let mut enriched = value.clone();
    enriched.result_use_count = Some(validation.use_count);
    enriched.unguarded_result_use_count = validation.unguarded_use_count;
    enriched.use_validation = Some(validation.status);
    enriched.use_validation_coverage = Some(validation.coverage);
    vec![pipeline_expansion(PipelineValue::CallResultContract(
        Box::new(enriched),
    ))]
}

/// Project one typed row per exact structured use of a protected result.
/// Unknown operation applicability remains visible with open coverage, while
/// reviewed no-precondition operations carry `not_required` and can never be
/// selected as an unguarded use.
#[allow(clippy::too_many_arguments)]
pub(super) fn result_contract_operation_use_expansions<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    value: &CallResultContractValue,
) -> Vec<PipelineExpansion> {
    let Some(contract) = projected_result_contract(value) else {
        return Vec::new();
    };
    let validation = validate_result_contract_value_uses(
        analyzer,
        workspace,
        semantic,
        cache,
        flow_state_cache,
        limits,
        cancellation,
        diagnostics,
        value,
        &contract,
    );
    validation
        .uses
        .into_iter()
        .map(|validated| {
            let observed = validated.observed;
            let id = result_contract_use_row_id(&value.id, &observed);
            pipeline_expansion(PipelineValue::ResultContractUse(Box::new(
                ResultContractUseValue {
                    file: observed.file,
                    range: observed.range,
                    ast_id: observed.ast_id,
                    id,
                    acquisition_id: value.id.clone(),
                    acquisition_site_id: value.site_id.clone(),
                    acquisition_site_ast_id: value.site_ast_id.clone(),
                    operation_point_id: observed.point_id.to_string(),
                    operation_point: observed.guard_point,
                    subject_value: observed.subject_value,
                    operation_site_id: observed.operation_site_id,
                    operation_site_ast_id: observed.operation_site_ast_id,
                    result_ordinal: contract.result_ordinal,
                    condition_result_ordinal: value.condition_result_ordinal,
                    acquisition_predicate: value.predicate,
                    result_success_predicate: value.result_success_predicate,
                    required_predicate: observed.required_predicate,
                    use_kind: observed.use_kind,
                    timing: observed.timing,
                    applicability: observed.applicability,
                    guard: validated.guard,
                    coverage: validated.coverage,
                    member: observed.member,
                    parameter_count: observed.parameter_count,
                    parameter_ordinal: observed.parameter_ordinal,
                    pack_id: value.pack_id.clone(),
                    model_id: value.model_id.clone(),
                    summary_id: value.summary_id.clone(),
                },
            )))
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct NilnessOperationCandidate {
    point: crate::analyzer::semantic::ProgramPointId,
    subject: crate::analyzer::semantic::ValueId,
    use_kind: ResultContractUseKind,
    range: Range,
    fact: Option<brokk_bifrost_flow_api::scalar_state::ScalarFact>,
    origin: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundConditionalIndirectWrite {
    actual_index: usize,
    result_ordinal: u32,
    target: CompiledIndirectWriteTarget,
    outcome: bool,
}

struct ModeledCallFacts {
    indirect_writes: Option<Vec<BoundConditionalIndirectWrite>>,
    preconditions: Option<Vec<CompiledOperationPrecondition>>,
}

fn complete_modeled_call_facts(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    shape: &crate::analyzer::usages::call_shape::CallShapeReport,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<ModeledCallFacts> {
    let answer = cache
        .modeled_call_targets
        .read(&memo_attribution(analyzer), |targets| {
            targets
                .as_ref()
                .filter(|window| window.file == shape.outcome.file)
                .and_then(|window| window.lookups.get(&shape.outcome.site_id))
                .cloned()
        })?;
    if answer.coverage != ModeledCallTargetCoverage::Exhaustive || answer.arms.is_empty() {
        return None;
    }
    let mut possible_writes = Some(Vec::<BoundConditionalIndirectWrite>::new());
    let mut common_preconditions = None::<Vec<CompiledOperationPrecondition>>;
    let mut preconditions_reviewed = true;
    for arm in &answer.arms {
        let ModelAnswer::Modeled {
            complete: true,
            target,
            conditional_indirect_writes,
            preconditions,
            ..
        } = cache.answer_for(analyzer, &arm.key)
        else {
            return None;
        };
        match answer.call_application {
            ModeledCallApplication::PackageFunction
                if call.receiver.is_none() && !target.has_receiver => {}
            ModeledCallApplication::BoundReceiver
                if call.receiver.is_some() && target.has_receiver => {}
            _ => return None,
        }
        if possible_writes.is_some() && !conditional_indirect_writes.is_empty() {
            if let Some(mapping) = summary_argument_mapping(&target, &call.arguments) {
                for write in conditional_indirect_writes {
                    match formal_actual(&mapping, write.parameter_ordinal) {
                        FormalActualBinding::Unique(actual_index) => {
                            let bound = BoundConditionalIndirectWrite {
                                actual_index,
                                result_ordinal: write.result_ordinal,
                                target: write.target,
                                outcome: write.outcome,
                            };
                            if let Some(writes) = &mut possible_writes
                                && !writes.contains(&bound)
                            {
                                writes.push(bound);
                            }
                        }
                        FormalActualBinding::Omitted => {}
                        FormalActualBinding::Repeated => {
                            possible_writes = None;
                            break;
                        }
                    }
                }
            } else {
                possible_writes = None;
            }
        }
        match (
            preconditions_reviewed,
            preconditions,
            &mut common_preconditions,
        ) {
            (true, Some(preconditions), None) => common_preconditions = Some(preconditions),
            (true, Some(preconditions), Some(common)) => {
                common.retain(|precondition| preconditions.contains(precondition));
            }
            (_, None, _) => preconditions_reviewed = false,
            (false, Some(_), _) => {}
        }
    }
    Some(ModeledCallFacts {
        indirect_writes: possible_writes,
        preconditions: preconditions_reviewed.then(|| common_preconditions.unwrap_or_default()),
    })
}

fn receiver_requires_non_null(preconditions: Option<&[CompiledOperationPrecondition]>) -> bool {
    let Some(preconditions) = preconditions else {
        return false;
    };
    let receiver = preconditions
        .iter()
        .filter(|precondition| {
            matches!(
                precondition.input,
                CompiledSummaryInput::Receiver { path: None }
            )
        })
        .collect::<Vec<_>>();
    matches!(
        receiver.as_slice(),
        [precondition] if precondition.predicate == CompiledResultPredicate::NonNull
    )
}

fn modeled_call_proves_normal_continuation_absent(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    shape: &crate::analyzer::usages::call_shape::CallShapeReport,
) -> bool {
    let Some(lookup) = cache
        .modeled_call_targets
        .read(&memo_attribution(analyzer), |targets| {
            targets
                .as_ref()
                .filter(|window| window.file == shape.outcome.file)
                .and_then(|window| window.lookups.get(&shape.outcome.site_id))
                .cloned()
        })
    else {
        return false;
    };
    if lookup.coverage != ModeledCallTargetCoverage::Exhaustive || lookup.arms.is_empty() {
        return false;
    }
    let Some(models) = cache.models(analyzer) else {
        return false;
    };
    lookup.arms.iter().all(|arm| {
        crate::analyzer::semantic_model::procedure_match_proves_normal_continuation_absent(
            &crate::analyzer::semantic_model::procedure_summaries_with_workspace_domain(
                analyzer,
                &models,
                crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
                crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
                    &arm.key.language,
                    &arm.key.owner,
                    &arm.key.member,
                    arm.key.has_receiver,
                    arm.key.parameter_count,
                )
                .with_ruby_member_domain(arm.key.ruby_is_static)
                .with_ruby_workspace_source_path(arm.key.ruby_workspace_source_path.as_deref()),
            ),
        )
    })
}

#[cfg(test)]
pub(super) fn test_modeled_call_proves_normal_continuation_absent(
    analyzer: &dyn IAnalyzer,
    shape: &crate::analyzer::usages::call_shape::CallShapeReport,
) -> bool {
    let mut cache = EffectTraversalCache::default();
    prepare_modeled_call_target_lookups(
        analyzer,
        &mut cache,
        CodeQueryExecutionLimits::default(),
        None,
        &shape.outcome.file,
        &[shape],
    );
    modeled_call_proves_normal_continuation_absent(analyzer, &mut cache, shape)
}

/// Whether a dialect has a nilness producer. Only Go does. The query preflight
/// reports every other language as unsupported coverage (#3803) so an empty
/// producer result is never mistaken for a complete answer.
pub(super) fn nilness_supports_dialect(dialect: crate::analyzer::LanguageDialect) -> bool {
    dialect == crate::analyzer::LanguageDialect::Standard(crate::analyzer::Language::Go)
}

#[cfg(test)]
thread_local! {
    pub(super) static CANCEL_NILNESS_FOR_TEST: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    pub(super) static CANCEL_NILNESS_STAGE_FOR_TEST: std::cell::RefCell<Option<(&'static str, usize, CancellationToken)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn nilness_test_cancel(stage: &'static str) {
    CANCEL_NILNESS_STAGE_FOR_TEST.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some((wanted, remaining, _)) = slot.as_mut()
            && *wanted == stage
        {
            *remaining -= 1;
            if *remaining == 0 {
                let (_, _, token) = slot.take().unwrap();
                token.cancel();
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn nilness_operation_expansions<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    procedure: &SemanticProcedureValue,
    facts: Option<&FileFacts>,
) -> Vec<PipelineExpansion> {
    use crate::analyzer::semantic::BindingOriginIndex;
    use crate::cancellation::is_cancelled_at_checkpoint;
    use brokk_bifrost_flow_api::scalar_state::ScalarFact;
    use brokk_bifrost_flow_lib::scalar_state::ScalarCallEffects;
    use brokk_bifrost_flow_lib::scalar_state::ScalarEdgeWrite;
    use brokk_bifrost_flow_lib::scalar_state::ScalarStateDerivation;
    use brokk_bifrost_flow_lib::scalar_state::{NIL_ORIGIN_WORK_LIMIT, ScalarTyping};

    #[cfg(test)]
    CANCEL_NILNESS_FOR_TEST.with(|token| {
        if let Some(token) = token.borrow_mut().take() {
            token.cancel();
        }
    });
    macro_rules! stop_if_cancelled {
        () => {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                super::pipeline::push_cancelled_diagnostic(diagnostics);
                return Vec::new();
            }
        };
    }
    let mut step = 0_usize;
    macro_rules! checkpoint {
        () => {{
            let cancelled = is_cancelled_at_checkpoint(cancellation, step);
            step = step.wrapping_add(1);
            if cancelled {
                super::pipeline::push_cancelled_diagnostic(diagnostics);
                return Vec::new();
            }
        }};
    }
    stop_if_cancelled!();
    let semantics = procedure.handle.semantics();
    if !nilness_supports_dialect(semantics.locator().language()) {
        return Vec::new();
    }
    let file = procedure.file();
    let shapes = cache.result_member_call_shapes(semantic, file, facts);
    if let Some(shapes) = shapes.as_deref() {
        prepare_result_operation_call_lookups(analyzer, cache, limits, cancellation, file, shapes);
    }
    stop_if_cancelled!();
    let shape_for_call = |call: &crate::analyzer::semantic::SemanticCallSite| {
        exact_semantic_call_range(semantics, call)
            .and_then(|range| shapes.as_deref()?.get(&range)?.as_ref())
    };
    let mut modeled_address_calls = Vec::new();
    let mut edge_writes = Vec::new();
    let mut infeasible_edges = Vec::new();
    let mut candidates = Vec::new();
    let mut call_callees = HashSet::default();
    let mut binding_origins = None;
    for call in semantics.call_sites() {
        checkpoint!();
        call_callees.insert(call.callee);
        let Some(shape) = shape_for_call(call) else {
            continue;
        };
        if modeled_call_proves_normal_continuation_absent(analyzer, cache, shape)
            && let Some(normal) = call.normal_continuation.target()
        {
            let mut normal_edges = Vec::new();
            for (edge, control) in semantics.successor_edges(call.point) {
                checkpoint!();
                if control.target_point == normal {
                    normal_edges.push(edge);
                }
            }
            debug_assert!(
                !normal_edges.is_empty(),
                "a retained normal call continuation has at least one CFG edge"
            );
            infeasible_edges.extend(normal_edges);
        }
        stop_if_cancelled!();
        let modeled_facts = complete_modeled_call_facts(analyzer, cache, shape, call);
        stop_if_cancelled!();
        let Some(facts) = modeled_facts else {
            continue;
        };
        if let Some(conditional_writes) = facts.indirect_writes {
            let mut call_edge_writes = Vec::new();
            let mut all_writes_represented = true;
            for write in conditional_writes {
                checkpoint!();
                if write.target != CompiledIndirectWriteTarget::Pointee {
                    all_writes_represented = false;
                    break;
                }
                let Some(argument) = call.arguments.get(write.actual_index) else {
                    all_writes_represented = false;
                    break;
                };
                stop_if_cancelled!();
                let target = binding_origins
                    .get_or_insert_with(|| BindingOriginIndex::new(&procedure.handle))
                    .addressed_binding_origins(argument.value)
                    .unique_binding();
                stop_if_cancelled!();
                let Some(target) = target else {
                    all_writes_represented = false;
                    break;
                };
                let Some(result) = call.normal_result(write.result_ordinal as usize) else {
                    all_writes_represented = false;
                    break;
                };
                stop_if_cancelled!();
                let Some((true_edge, false_edge)) =
                    direct_boolean_guard_edges(&procedure.handle, result)
                else {
                    all_writes_represented = false;
                    break;
                };
                stop_if_cancelled!();
                call_edge_writes.push(ScalarEdgeWrite {
                    edge: if write.outcome {
                        true_edge.id()
                    } else {
                        false_edge.id()
                    },
                    target,
                    fact: ScalarFact::Unknown,
                });
            }
            if all_writes_represented {
                modeled_address_calls.push(call.id);
                edge_writes.extend(call_edge_writes);
            }
        }
        let Some(receiver) = call.receiver else {
            continue;
        };
        if !receiver_requires_non_null(facts.preconditions.as_deref())
            || !shape.outcome.coverage.is_exact()
            || shape.outcome.call_kind != CallKind::Method
        {
            continue;
        }
        let Some(range) = shape.outcome.receiver_range else {
            continue;
        };
        candidates.push(NilnessOperationCandidate {
            point: call.point,
            subject: receiver,
            use_kind: ResultContractUseKind::ReceiverCall,
            range,
            fact: None,
            origin: "scalar_refinement",
        });
    }
    stop_if_cancelled!();
    modeled_address_calls.sort_unstable();
    stop_if_cancelled!();
    modeled_address_calls.dedup();
    stop_if_cancelled!();
    edge_writes.sort_unstable_by_key(|write| (write.edge, write.target));
    stop_if_cancelled!();
    edge_writes.dedup();
    stop_if_cancelled!();
    infeasible_edges.sort_unstable();
    stop_if_cancelled!();
    infeasible_edges.dedup();
    stop_if_cancelled!();
    let reference_receiver_calls = semantic.reference_receiver_calls(file, &procedure.handle);
    stop_if_cancelled!();
    let call_effects = ScalarCallEffects {
        modeled_address_calls: &modeled_address_calls,
        reference_receiver_calls: &reference_receiver_calls,
        edge_writes: &edge_writes,
        infeasible_edges: &infeasible_edges,
    };
    let Some(scalar) = ScalarStateDerivation::try_derive_with_call_effects(
        &procedure.handle,
        call_effects,
        cancellation,
    ) else {
        super::pipeline::push_cancelled_diagnostic(diagnostics);
        return Vec::new();
    };
    let procedure_id = procedure.wire_id();
    stop_if_cancelled!();
    let receiver_preparations = semantics.implicit_receiver_preparation_memory_events();
    stop_if_cancelled!();
    // A compound read-modify-write (`*p += 1`, `s.f %= d`) loads through its
    // location at the operation point and stores through the same location
    // at a separate write point that only the load's normal continuation
    // reaches. Both points map the same source node under their own
    // mappings. The load is the source operation's access; the store cannot
    // be the pointer's first use, so no producer (scalar or result contract)
    // reports a second operation at the write point.
    let source_span = |source| {
        semantics.source_mapping(source).map(|mapping| {
            let span = mapping.locator.anchor().span();
            (span.start_byte(), span.end_byte())
        })
    };
    stop_if_cancelled!();
    let mut source_loads =
        HashMap::<_, (crate::analyzer::semantic::ProgramPointId, bool)>::default();
    // Go ++ and -- load the operand as an expression, with a separate
    // location ID. The statement's IntegerOffset consumes that exact load
    // and its result is stored through the same base and member or address.
    // Match the offset and store at the same statement span so an explicit
    // assignment such as *p = *p + 1 retains both accesses.
    let mut offset_inputs = HashMap::default();
    let mut loaded_places =
        HashMap::<_, (crate::analyzer::semantic::ProgramPointId, bool)>::default();
    let mut deref_value_uses = HashSet::default();
    for point in semantics.points() {
        checkpoint!();
        for event in &point.events {
            checkpoint!();
            if matches!(
                event.effect,
                SemanticEffect::ValueUse {
                    kind: ValueUseKind::Dereference,
                    ..
                }
            ) {
                deref_value_uses.insert((point.id, event.source));
            }
            if let SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IntegerOffset { .. },
                source,
                target,
            } = event.effect
                && let Some(span) = source_span(event.source)
            {
                offset_inputs
                    .entry((target, span))
                    .or_insert_with(Vec::new)
                    .push(source);
            }
            if let SemanticEffect::MemoryLoad {
                location,
                result,
                kind,
            } = event.effect
                && let Some(span) = source_span(event.source)
            {
                if matches!(
                    kind,
                    MemoryAccessKind::Field | MemoryAccessKind::Dereference
                ) && let Some(place) = semantics.memory_location(location)
                {
                    loaded_places
                        .entry((result, &place.kind))
                        .and_modify(|(first, other)| *other |= *first != point.id)
                        .or_insert((point.id, false));
                }
                source_loads
                    .entry((location, span))
                    .and_modify(|(first, other)| *other |= *first != point.id)
                    .or_insert((point.id, false));
            }
        }
    }
    let mut compound_store_accesses = HashSet::default();
    for point in semantics.points() {
        checkpoint!();
        for (event_index, event) in point.events.iter().enumerate() {
            #[cfg(test)]
            nilness_test_cancel("discovery");
            checkpoint!();
            if let SemanticEffect::MemoryStore {
                kind,
                location,
                value,
            } = event.effect
            {
                let use_kind = match kind {
                    MemoryAccessKind::Dereference => Some(ResultContractUseKind::Dereference),
                    MemoryAccessKind::Field => Some(ResultContractUseKind::Field),
                    _ => None,
                };
                if let (Some(use_kind), Some(span)) = (use_kind, source_span(event.source)) {
                    let distinct_load = |(first, other): &(_, bool)| *first != point.id || *other;
                    if source_loads
                        .get(&(location, span))
                        .is_some_and(distinct_load)
                    {
                        compound_store_accesses.insert((point.id, use_kind));
                    } else if let Some(inputs) = offset_inputs.get(&(value, span))
                        && let Some(place) = semantics.memory_location(location)
                    {
                        for old in inputs {
                            checkpoint!();
                            if loaded_places
                                .get(&(*old, &place.kind))
                                .is_some_and(distinct_load)
                            {
                                compound_store_accesses.insert((point.id, use_kind));
                                break;
                            }
                        }
                    }
                }
            }
            if receiver_preparations.contains(&(point.id, event_index)) {
                continue;
            }
            let (subject, use_kind) = match event.effect {
                SemanticEffect::ValueUse {
                    kind: ValueUseKind::Dereference,
                    value,
                } => (value, ResultContractUseKind::Dereference),
                // One source operation can publish a use of the unwrapped
                // pointer and a load through its parenthesized value. Retain
                // the existing use's subject and identity in that case.
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Dereference,
                    ..
                } if deref_value_uses.contains(&(point.id, event.source)) => {
                    continue;
                }
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Dereference,
                    location,
                    ..
                }
                | SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Dereference,
                    location,
                    ..
                } => {
                    let Some(crate::analyzer::semantic::MemoryLocation {
                        kind: MemoryLocationKind::Dereference { address },
                        ..
                    }) = semantics.memory_location(location)
                    else {
                        unreachable!("validated dereference access names a dereference location");
                    };
                    (*address, ResultContractUseKind::Dereference)
                }
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Field,
                    location,
                    result,
                } => {
                    if call_callees.contains(&result) {
                        continue;
                    }
                    let Some(crate::analyzer::semantic::MemoryLocation {
                        kind: MemoryLocationKind::Field { base, .. },
                        ..
                    }) = semantics.memory_location(location)
                    else {
                        continue;
                    };
                    (*base, ResultContractUseKind::Field)
                }
                SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Field,
                    location,
                    ..
                } => {
                    let Some(crate::analyzer::semantic::MemoryLocation {
                        kind: MemoryLocationKind::Field { base, .. },
                        ..
                    }) = semantics.memory_location(location)
                    else {
                        continue;
                    };
                    (*base, ResultContractUseKind::Field)
                }
                _ => continue,
            };
            let Some(mapping) = semantics.source_mapping(event.source) else {
                continue;
            };
            let span = mapping.locator.anchor().span();
            let range = Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            candidates.push(NilnessOperationCandidate {
                point: point.id,
                subject,
                use_kind,
                range,
                fact: None,
                origin: "scalar_refinement",
            });
        }
    }

    // Compose reviewed result/error contracts into the same scalar relation.
    // This reuses the contract validator instead of teaching nilness a second
    // interpretation of result provenance or success guards.
    for call in semantics.call_sites() {
        checkpoint!();
        let Some(shape) = shape_for_call(call).filter(|shape| shape.outcome.coverage.is_exact())
        else {
            continue;
        };
        let shape = CallShapeValue {
            report: Arc::new(shape.clone()),
            seed: None,
            facts: None,
            resolved_external_callee: None,
            fixed_array_invocation: None,
        };
        stop_if_cancelled!();
        let expansions = result_contract_call_expansions(analyzer, cache, diagnostics, &shape);
        stop_if_cancelled!();
        if expansions.is_empty() {
            continue;
        }
        stop_if_cancelled!();
        let contracts = call_result_contract_expansions(
            analyzer,
            workspace,
            semantic,
            cache,
            flow_state_cache,
            cancellation,
            diagnostics,
            &shape,
        );
        stop_if_cancelled!();
        for contract in contracts {
            checkpoint!();
            let PipelineValue::CallResultContract(contract) = contract.value else {
                unreachable!("result-contract expansion returned another row kind");
            };
            stop_if_cancelled!();
            let operations = result_contract_operation_use_expansions(
                analyzer,
                workspace,
                semantic,
                cache,
                flow_state_cache,
                limits,
                cancellation,
                diagnostics,
                &contract,
            );
            stop_if_cancelled!();
            for operation in operations {
                checkpoint!();
                let PipelineValue::ResultContractUse(operation) = operation.value else {
                    unreachable!("result-contract-use expansion returned another row kind");
                };
                if operation.applicability != OperationApplicability::Required
                    || operation.required_predicate != Some(CompiledResultPredicate::NonNull)
                    || operation.guard != ResultUseGuardVerdict::Unguarded
                    || operation.coverage != EffectCoverage::Exhaustive
                    || procedure
                        .handle
                        .point_handle(operation.operation_point)
                        .is_none()
                {
                    continue;
                }
                candidates.push(NilnessOperationCandidate {
                    point: operation.operation_point,
                    subject: operation.subject_value,
                    use_kind: operation.use_kind,
                    range: operation.range,
                    fact: Some(ScalarFact::MaybeNil),
                    origin: "result_contract",
                });
            }
        }
    }

    let mut retained_candidates = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        checkpoint!();
        if !compound_store_accesses.contains(&(candidate.point, candidate.use_kind)) {
            retained_candidates.push(candidate);
        }
    }
    let candidates = retained_candidates;
    // A joined MaybeNil from a procedure-local nil proof is definite only
    // when some nil test reaches this operation on every path; a path that
    // also depends on an undecided, possibly correlated, branch is possible.
    // A reviewed result contract is itself the nil origin of an unguarded
    // use, so it stays definite. Certainty is decided before duplicates of
    // one operation collapse, so definite contract evidence survives a
    // possible local fact for the same operation.
    stop_if_cancelled!();
    let typing = ScalarTyping::default();
    stop_if_cancelled!();
    let mut nil_origins = None;
    let mut nil_origin_work = NIL_ORIGIN_WORK_LIMIT;
    let mut evaluated_candidates = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        checkpoint!();
        let fact = candidate
            .fact
            .unwrap_or_else(|| scalar.fact_at(candidate.point, candidate.subject));
        let fact = if matches!(
            fact,
            ScalarFact::Unconstrained | ScalarFact::Truthy | ScalarFact::Falsy
        ) {
            ScalarFact::Unknown
        } else {
            fact
        };
        let path_undecided = if fact == ScalarFact::MaybeNil
            && candidate.origin == "scalar_refinement"
        {
            if nil_origins.is_none() {
                stop_if_cancelled!();
                let Some(origins) =
                    scalar.try_nil_origins(&procedure.handle, call_effects, &typing, cancellation)
                else {
                    super::pipeline::push_cancelled_diagnostic(diagnostics);
                    return Vec::new();
                };
                nil_origins = Some(origins);
                stop_if_cancelled!();
            }
            stop_if_cancelled!();
            let Some(guaranteed) = nil_origins
                .as_ref()
                .expect("nil origins were initialized")
                .try_guarantees(
                    candidate.subject,
                    candidate.point,
                    &mut nil_origin_work,
                    cancellation,
                )
            else {
                super::pipeline::push_cancelled_diagnostic(diagnostics);
                return Vec::new();
            };
            stop_if_cancelled!();
            !guaranteed
        } else {
            false
        };
        evaluated_candidates.push((candidate, fact, path_undecided));
    }
    let mut candidates = evaluated_candidates;
    stop_if_cancelled!();
    candidates.sort_unstable_by_key(|(candidate, fact, path_undecided)| {
        let exact = !matches!(fact, ScalarFact::Unknown | ScalarFact::Unreachable);
        (
            candidate.point,
            candidate.subject,
            candidate.use_kind.label(),
            std::cmp::Reverse((
                exact,
                !path_undecided,
                candidate.origin == "scalar_refinement",
            )),
        )
    });
    stop_if_cancelled!();
    candidates.dedup_by(|(left, _, _), (right, _, _)| {
        left.point == right.point
            && left.subject == right.subject
            && left.use_kind == right.use_kind
    });

    stop_if_cancelled!();
    let mut rows = Vec::with_capacity(candidates.len());
    for (candidate, fact, path_undecided) in candidates {
        #[cfg(test)]
        nilness_test_cancel("rows");
        checkpoint!();
        let point_handle = procedure
            .handle
            .point_handle(candidate.point)
            .expect("validated nilness operation point resolves");
        let operation_point_id = super::semantic::program_point_wire_id(&point_handle);
        let mut digest = LengthDelimitedDigest::new(NILNESS_OPERATION_ID_DOMAIN);
        digest.push(procedure_id.as_bytes());
        digest.push(operation_point_id.as_bytes());
        digest.push(&candidate.subject.get().to_le_bytes());
        digest.push(candidate.use_kind.label().as_bytes());
        let exact = !matches!(fact, ScalarFact::Unknown | ScalarFact::Unreachable);
        rows.push(pipeline_expansion(PipelineValue::NilnessOperation(
            Box::new(NilnessOperationValue {
                file: procedure.file().clone(),
                range: candidate.range,
                ast_id: None,
                id: digest.finish().to_string(),
                procedure_id: procedure_id.clone(),
                operation_point_id,
                subject_value_id: candidate.subject.get().into(),
                use_kind: candidate.use_kind,
                fact,
                origin: candidate.origin,
                proof: if exact { "exact" } else { "unknown" },
                certainty: if path_undecided {
                    "possible"
                } else {
                    "definite"
                },
                coverage: if exact {
                    EffectCoverage::Exhaustive
                } else {
                    EffectCoverage::Open
                },
                reason: if !exact {
                    Some("scalar_fact_unknown")
                } else if path_undecided {
                    Some("nil_path_condition_undecided")
                } else {
                    None
                },
            }),
        )));
    }
    rows
}

/// One typed coverage row for every structured switch fact emitted by the
/// language adapter. Closed boolean domains are the only non-default case set
/// that can prove exhaustiveness; open and type-switch domains stay explicit
/// unknowns instead of being guessed from source spelling.
pub(super) fn switch_coverage_expansions(
    procedure: &SemanticProcedureValue,
) -> Vec<PipelineExpansion> {
    use crate::analyzer::semantic::{SwitchFactKind, SwitchSelectorDomain};

    let semantics = procedure.handle.semantics();
    let procedure_id = procedure.wire_id();
    semantics
        .switch_facts()
        .iter()
        .map(|fact| {
            let mut has_true_case = false;
            let mut has_false_case = false;
            let boolean_cases_exact = fact.cases.iter().all(|case| {
                match semantics.value(case.value).map(|value| &value.kind) {
                    Some(SemanticValueKind::Boolean(true)) => {
                        has_true_case = true;
                        true
                    }
                    Some(SemanticValueKind::Boolean(false)) => {
                        has_false_case = true;
                        true
                    }
                    _ => false,
                }
            });
            let (verdict, proof, reason) = match fact.kind {
                SwitchFactKind::Type => ("unknown", "unknown", Some("type_switch")),
                _ if fact.default_present => ("exhaustive", "exact", None),
                SwitchFactKind::Expression
                    if fact.selector_domain == SwitchSelectorDomain::Boolean
                        && boolean_cases_exact =>
                {
                    if has_true_case && has_false_case {
                        ("exhaustive", "exact", None)
                    } else {
                        ("non_exhaustive", "exact", Some("boolean_case_missing"))
                    }
                }
                SwitchFactKind::Expression
                    if fact.selector_domain == SwitchSelectorDomain::Boolean =>
                {
                    ("unknown", "unknown", Some("case_domain_open"))
                }
                SwitchFactKind::Expression => ("unknown", "unknown", Some("selector_domain_open")),
                SwitchFactKind::Expressionless => {
                    ("unknown", "unknown", Some("expressionless_without_default"))
                }
            };
            let mapping = semantics
                .source_mapping(fact.source)
                .expect("validated switch fact source mapping resolves");
            let span = mapping.locator.anchor().span();
            let range = Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            let mut digest = LengthDelimitedDigest::new(SWITCH_COVERAGE_ID_DOMAIN);
            digest.push(procedure_id.as_bytes());
            digest.push(&fact.id.get().to_le_bytes());
            pipeline_expansion(PipelineValue::SwitchCoverage(Box::new(
                SwitchCoverageValue {
                    file: procedure.file().clone(),
                    range,
                    ast_id: mapping.ast_identity.map(|identity| {
                        super::super::occurrence_rows::ast_id(
                            identity.content(),
                            identity.node_id(),
                        )
                    }),
                    id: digest.finish().to_string(),
                    procedure_id: procedure_id.clone(),
                    switch_fact_id: fact.id.get(),
                    kind: fact.kind.label(),
                    selector_value_id: fact.selector.map(|id| u64::from(id.get())),
                    selector_domain: fact.selector_domain.label(),
                    case_count: fact.cases.len(),
                    has_true_case,
                    has_false_case,
                    default_present: fact.default_present,
                    verdict,
                    proof,
                    reason,
                },
            )))
        })
        .collect()
}

pub(super) fn detached_task_transfer_expansions(
    semantic: &mut super::semantic::SemanticQueryContext<'_>,
    procedure: &SemanticProcedureValue,
) -> Vec<PipelineExpansion> {
    let semantics = procedure.handle.semantics();
    let procedure_id = procedure.wire_id();
    let mut transfers = brokk_bifrost_flow_api::detached_task::detached_task_transfers(semantics);
    for spawn in semantic.modeled_task_spawns(procedure) {
        let call = semantics
            .call_site(spawn.call.id())
            .expect("validated modeled task spawn call resolves");
        for capture in semantics.captures().iter().filter(|capture| {
            capture.callable == spawn.callable
                && matches!(capture.mode, CaptureMode::Value | CaptureMode::Move)
        }) {
            let CaptureSource::Value(value) = capture.captured else {
                continue;
            };
            let transfer = brokk_bifrost_flow_api::detached_task::DetachedTaskTransfer {
                call_site: call.id,
                point: call.point,
                observation_point: capture.point,
                value,
                role: brokk_bifrost_flow_api::detached_task::DetachedTransferRole::Capture,
                ordinal: Some(capture.destination.get()),
            };
            if !transfers.contains(&transfer) {
                transfers.push(transfer);
            }
        }
    }
    transfers
        .into_iter()
        .map(|transfer| {
            let call = procedure
                .handle
                .call_site_handle(transfer.call_site)
                .expect("validated detached transfer call resolves");
            let point = procedure
                .handle
                .point_handle(transfer.point)
                .expect("validated detached transfer point resolves");
            let observation_point = procedure
                .handle
                .point_handle(transfer.observation_point)
                .expect("validated detached transfer observation point resolves");
            let value = procedure
                .handle
                .value_handle(transfer.value)
                .expect("validated detached transfer value resolves");
            let mapping = semantics
                .value(transfer.value)
                .and_then(|value| semantics.source_mapping(value.source))
                .expect("validated detached transfer value has a source mapping");
            let span = mapping.locator.anchor().span();
            let range = Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            let value_id = super::semantic::semantic_value_wire_id(&value);
            let call_id = super::semantic::call_site_wire_id(&call);
            let call_point_id = super::semantic::program_point_wire_id(&point);
            let object = semantic.exact_object_identity(value, observation_point);
            let (object_id, object_cardinality, proof, coverage, reason) = match object {
                Ok(object) => (
                    Some(object.id),
                    Some(object.cardinality),
                    "exact",
                    "exhaustive",
                    None,
                ),
                Err(reason) => (None, None, "unknown", "open", Some(reason)),
            };
            let mut digest = LengthDelimitedDigest::new(DETACHED_TASK_TRANSFER_ID_DOMAIN);
            digest.push(procedure_id.as_bytes());
            digest.push(call_id.as_bytes());
            digest.push(transfer.role.label().as_bytes());
            digest.push(&transfer.ordinal.unwrap_or(u32::MAX).to_le_bytes());
            digest.push(value_id.as_bytes());
            pipeline_expansion(PipelineValue::DetachedTaskTransfer(Box::new(
                DetachedTaskTransferValue {
                    file: procedure.file().clone(),
                    range,
                    ast_id: mapping.ast_identity.map(|identity| {
                        super::super::occurrence_rows::ast_id(
                            identity.content(),
                            identity.node_id(),
                        )
                    }),
                    id: digest.finish().to_string(),
                    procedure_id: procedure_id.clone(),
                    call_id,
                    call_point_id,
                    role: transfer.role.label(),
                    ordinal: transfer.ordinal,
                    value_id,
                    object_id,
                    object_cardinality,
                    timing: "different_task",
                    proof,
                    coverage,
                    reason,
                },
            )))
        })
        .collect()
}

#[derive(Debug, Clone)]
struct FailureUseCandidate {
    point: crate::analyzer::semantic::ProgramPointId,
    operand: crate::analyzer::semantic::ValueId,
    consumer: crate::query::FailureUseConsumer,
    consumer_classification_closed: bool,
    consumer_identity_closed: bool,
    consumer_call_id: Option<String>,
    consumer_site_id: Option<String>,
    consumer_site_ast_id: Option<String>,
    argument_ordinal: Option<u32>,
}

#[derive(Debug, Default)]
struct FailureUseCandidates {
    values: Vec<FailureUseCandidate>,
    globally_open: bool,
    point_call_gaps: Vec<crate::analyzer::semantic::ProgramPointId>,
}

#[derive(Debug, Clone)]
struct FailureUseOrigin {
    range: Range,
    ast_id: Option<String>,
    binding: Option<crate::analyzer::semantic::ValueId>,
    establishment_point_id: Option<String>,
    establishment_value: Option<crate::analyzer::semantic::ValueId>,
    provenance: crate::query::FailureUseProvenance,
    closed: bool,
}

fn failure_use_consumer_point_id(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    candidate: &FailureUseCandidate,
    expectation: &'static str,
) -> String {
    super::semantic::program_point_wire_id(
        &procedure.point_handle(candidate.point).expect(expectation),
    )
}

#[allow(clippy::too_many_arguments)]
fn result_contract_failure_use_expansion(
    value: &CallResultContractValue,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    procedure_id: &str,
    candidate: &FailureUseCandidate,
    consumer_point_id: String,
    condition_result_ordinal: u32,
    condition_value: Option<crate::analyzer::semantic::ValueId>,
    failure_edge_id: Option<String>,
    origin: Option<FailureUseOrigin>,
    provenance: crate::query::FailureUseProvenance,
    closed: bool,
    fallback_range: Range,
) -> PipelineExpansion {
    debug_assert_eq!(
        procedure.artifact().key().path().as_path(),
        value.file.rel_path(),
        "ResultContractFailureUse.id row-file scope requires a same-file procedure"
    );
    let id = result_contract_failure_use_row_id(
        &value.id,
        failure_edge_id.as_deref(),
        &consumer_point_id,
        candidate.consumer_call_id.as_deref(),
        candidate.consumer_site_id.as_deref(),
        candidate.operand,
        candidate.consumer,
        candidate.argument_ordinal,
    );
    let (range, ast_id, binding_value_id, establishment_point_id, establishment_value_id) =
        match origin {
            Some(origin) => (
                origin.range,
                origin.ast_id,
                origin.binding.map(|value| u64::from(value.get())),
                origin.establishment_point_id,
                origin
                    .establishment_value
                    .map(|value| u64::from(value.get())),
            ),
            None => (fallback_range, None, None, None, None),
        };
    pipeline_expansion(PipelineValue::ResultContractFailureUse(Box::new(
        ResultContractFailureUseValue {
            file: value.file.clone(),
            range,
            ast_id,
            id,
            acquisition_id: value.id.clone(),
            acquisition_site_id: value.site_id.clone(),
            acquisition_site_ast_id: value.site_ast_id.clone(),
            procedure_id: procedure_id.to_owned(),
            condition_result_ordinal,
            condition_value_id: condition_value.map(|value| u64::from(value.get())),
            failure_edge_id,
            consumer_point_id,
            consumer_call_id: candidate.consumer_call_id.clone(),
            consumer_site_id: candidate.consumer_site_id.clone(),
            consumer_site_ast_id: candidate.consumer_site_ast_id.clone(),
            operand_value_id: u64::from(candidate.operand.get()),
            binding_value_id,
            establishment_point_id,
            establishment_value_id,
            provenance,
            consumer: candidate.consumer,
            argument_ordinal: candidate.argument_ordinal,
            proof: if closed {
                EffectProof::Proven
            } else {
                EffectProof::Unproven
            },
            coverage: if closed {
                EffectCoverage::Exhaustive
            } else {
                EffectCoverage::Open
            },
            pack_id: value.pack_id.clone(),
            model_id: value.model_id.clone(),
            summary_id: value.summary_id.clone(),
        },
    )))
}

fn semantic_value_range(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    value: crate::analyzer::semantic::ValueId,
) -> Option<Range> {
    let mapping = semantics
        .value(value)
        .and_then(|value| semantics.source_mapping(value.source))?;
    Some(semantic_source_range(mapping))
}

fn semantic_source_range(mapping: &crate::analyzer::semantic::SourceMapping) -> Range {
    let span = mapping.locator.anchor().span();
    Range {
        start_byte: span.start_byte() as usize,
        end_byte: span.end_byte() as usize,
        start_line: span.start().line() as usize + 1,
        end_line: span.end().line() as usize + 1,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnedCallClassification {
    Returned,
    NotReturned,
    Open,
}

fn call_result_return_classification(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: Option<&crate::structural::flow_state::FlowStateDerivation>,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> ReturnedCallClassification {
    let semantics = procedure.semantics();
    let results = call
        .result
        .into_iter()
        .chain(call.normal_results.iter().copied())
        .collect::<Vec<_>>();
    if results.is_empty() {
        return ReturnedCallClassification::NotReturned;
    }
    // Active procedure completion can recover a panic and then implicitly
    // return named results, or mutate them before that return. Its local gap
    // subject does not identify every affected result, so keep the negative
    // classification procedure-wide open. A retained direct/aliased return
    // below still proves the positive `Returned` classification.
    let mut open = derivation.is_none()
        || semantics.gaps().iter().any(|gap| {
            gap.control_flow_discharge() == SemanticGapDischarge::ExitOnlyProcedureCompletion
                && gap.impacts.contains(SemanticGapImpact::ReturnTransfer)
        });
    for result in results {
        let direct = semantics.points().iter().any(|point| {
            point.events.iter().any(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                        source,
                        ..
                    } if source == result
                )
            })
        });
        if direct {
            return ReturnedCallClassification::Returned;
        }
        let Some(derivation) = derivation else {
            continue;
        };
        let establishments = derivation
            .events
            .iter()
            .filter(|event| {
                event.event_class == StateEventClass::Establish && event.value == result
            })
            .map(|event| event.event)
            .collect::<Vec<_>>();
        if establishments.is_empty() {
            let call_span = semantics
                .source_mapping(call.source)
                .map(|mapping| mapping.locator.anchor().span());
            open |= semantics.gaps().iter().any(|gap| {
                let return_transfer_hole = gap.impacts.contains(SemanticGapImpact::ReturnTransfer);
                // Calls, callable-reference, and dynamic-dispatch gaps describe
                // callee target resolution. They do not make a retained caller-
                // side call occurrence possibly returned. Only a local value-
                // transfer hole can hide the alias/return edge used here.
                let local_value_transfer_hole = gap.impacts.contains(SemanticGapImpact::ValueFlow)
                    && !matches!(
                        gap.capability,
                        SemanticCapability::Calls
                            | SemanticCapability::CallableReferences
                            | SemanticCapability::DynamicDispatch
                    );
                if !return_transfer_hole && !local_value_transfer_hole {
                    return false;
                }
                if matches!(
                    gap.control_flow_discharge(),
                    SemanticGapDischarge::RetainedEvaluationOrder
                        | SemanticGapDischarge::RetainedControlTopology
                        | SemanticGapDischarge::NonRejoiningExceptionalExit
                ) {
                    return false;
                }
                match gap.subject {
                    SemanticGapSubject::FutureConstruction
                    | SemanticGapSubject::FutureActivation
                    | SemanticGapSubject::Procedure => true,
                    SemanticGapSubject::Point => {
                        gap.point == call.point
                            || call.normal_continuation.target() == Some(gap.point)
                            || call_span.is_some_and(|call| {
                                semantics
                                    .source_mapping(gap.source)
                                    .map(|mapping| mapping.locator.anchor().span())
                                    .is_some_and(|gap| {
                                        gap.start_byte() <= call.start_byte()
                                            && call.end_byte() <= gap.end_byte()
                                    })
                            })
                    }
                    SemanticGapSubject::Value(value) => value == result,
                    SemanticGapSubject::CleanupOwners(_) => gap
                        .subject
                        .contains_value(semantics.cleanup_chains(), result),
                    SemanticGapSubject::CallSite(site) => site == call.id,
                    SemanticGapSubject::CallContinuation { call_site, .. } => call_site == call.id,
                    SemanticGapSubject::MemoryLocation(_)
                    | SemanticGapSubject::Capture(_)
                    | SemanticGapSubject::AsyncContinuation { .. } => false,
                }
            });
            open |= derivation.completeness.reasons().iter().any(|reason| {
                (reason.blocks(FlowStateAxis::BindingEvents)
                    || reason.blocks(FlowStateAxis::ReachingRelation))
                    && !matches!(
                        reason,
                        FlowStateIncompleteReason::LoweringGap { .. }
                            | FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                            | FlowStateIncompleteReason::PropertyBaseNotCanonical { .. }
                    )
            });
            continue;
        }
        let aliases = derivation.exact_local_value_alias_closure(procedure, &establishments);
        open |= aliases.proof_open
            || !aliases.uncertain_reads.is_empty()
            || !aliases.uncertain_transfers.is_empty()
            || !aliases.unclosed_transfers.is_empty();
        let read_values = aliases
            .reads
            .iter()
            .map(|event| derivation.event(*event).value)
            .collect::<HashSet<_>>();
        let returned = semantics.points().iter().any(|point| {
            point.events.iter().any(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                        source,
                        ..
                    } if read_values.contains(&source)
                )
            })
        });
        if returned {
            return ReturnedCallClassification::Returned;
        }
    }
    if open {
        ReturnedCallClassification::Open
    } else {
        ReturnedCallClassification::NotReturned
    }
}

fn failure_use_candidates(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: Option<&crate::structural::flow_state::FlowStateDerivation>,
    call_shapes_by_range: Option<&ResultMemberCallShapesByRange>,
) -> FailureUseCandidates {
    let semantics = procedure.semantics();
    let mut answer = FailureUseCandidates::default();
    // A procedure-scoped Calls gap may have omitted a caller-side occurrence
    // anywhere, and a ReturnFlow gap may have omitted a direct return
    // consumer. ReturnFlow remains request-wide because this inventory does
    // not distinguish an omitted return expression from an omitted exit
    // transfer; its point is not yet a typed consumer occurrence. A
    // point-scoped Calls gap is narrower: retain its exact program point so the
    // caller can decide whether that omitted occurrence belongs to the
    // particular reviewed failure edge being projected. A later or sibling
    // spawned call must not open an earlier failure arm. Call-site gaps instead
    // qualify retained calls and are handled by each candidate's own identity
    // axes.
    for gap in semantics.gaps().iter().filter(|gap| {
        !matches!(
            gap.control_flow_discharge(),
            SemanticGapDischarge::RetainedEvaluationOrder
                | SemanticGapDischarge::RetainedControlTopology
                | SemanticGapDischarge::NonRejoiningExceptionalExit
        )
    }) {
        match (gap.capability, gap.subject) {
            (SemanticCapability::ReturnFlow, _) => answer.globally_open = true,
            (SemanticCapability::Calls, SemanticGapSubject::Procedure) => {
                answer.globally_open = true;
            }
            (SemanticCapability::Calls, SemanticGapSubject::Point) => {
                answer.point_call_gaps.push(gap.point);
            }
            _ => {}
        }
    }
    answer.point_call_gaps.sort_unstable();
    answer.point_call_gaps.dedup();
    for point in semantics.points() {
        let returned_values = point
            .events
            .iter()
            .filter_map(|event| match event.effect {
                SemanticEffect::ProcedureReturn { value } => Some(value),
                _ => None,
            })
            .collect::<Vec<_>>();
        if returned_values.is_empty() {
            continue;
        }
        for flow in &point.events {
            let SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                source,
                target,
            } = flow.effect
            else {
                continue;
            };
            if !returned_values
                .iter()
                .any(|returned| returned.is_none_or(|returned| returned == target))
            {
                continue;
            }
            answer.values.push(FailureUseCandidate {
                point: point.id,
                operand: source,
                consumer: crate::query::FailureUseConsumer::Return,
                consumer_classification_closed: true,
                consumer_identity_closed: true,
                consumer_call_id: None,
                consumer_site_id: None,
                consumer_site_ast_id: None,
                argument_ordinal: None,
            });
        }
    }
    for call in semantics.call_sites() {
        let returned = call_result_return_classification(procedure, derivation, call);
        let consumer_call_range = exact_semantic_call_range(semantics, call);
        let consumer_call_id = procedure
            .call_site_handle(call.id)
            .map(|handle| super::semantic::call_site_wire_id(&handle));
        let shape = exact_result_member_call_shape(semantics, call, call_shapes_by_range);
        let consumer_site_id = shape.map(|shape| shape.outcome.site_id.clone());
        let consumer_site_ast_id = shape.map(|shape| shape.outcome.site_ast_id.clone());
        let structural_identity_closed =
            shape.is_some_and(|shape| shape.outcome.coverage.is_exact());
        for (argument_ordinal, argument) in call.arguments.iter().enumerate() {
            let argument_identity_closed = matches!(
                argument.expansion,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional)
            );
            answer.values.push(FailureUseCandidate {
                point: call.point,
                operand: argument.value,
                consumer: if returned != ReturnedCallClassification::NotReturned {
                    crate::query::FailureUseConsumer::ReturnedCallArgument
                } else {
                    crate::query::FailureUseConsumer::CallArgument
                },
                consumer_classification_closed: returned != ReturnedCallClassification::Open,
                consumer_identity_closed: argument_identity_closed
                    && consumer_call_id.is_some()
                    && consumer_call_range.is_some()
                    && structural_identity_closed,
                consumer_call_id: consumer_call_id.clone(),
                consumer_site_id: consumer_site_id.clone(),
                consumer_site_ast_id: consumer_site_ast_id.clone(),
                argument_ordinal: Some(
                    u32::try_from(argument_ordinal)
                        .expect("semantic argument ordinals fit the public u32 contract"),
                ),
            });
        }
    }
    answer
}

fn failure_use_call_shapes(
    workspace: &WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    file: &ProjectFile,
) -> Option<Arc<ResultMemberCallShapesByRange>> {
    let facts = cache
        .facts
        .read_mut(&memo_attribution(workspace.analyzer()), |facts| {
            facts
                .entry(file.clone())
                .or_insert_with(|| {
                    workspace
                        .analyzer()
                        .structural_fact_providers()
                        .into_iter()
                        .find_map(|provider| provider.structural_facts(file))
                })
                .clone()
        });
    cache.result_member_call_shapes(semantic, file, facts.as_deref())
}

fn failure_use_origin(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    condition: crate::analyzer::semantic::ValueId,
    condition_aliases: &crate::structural::flow_state::ExactLocalValueAliasClosure,
    condition_bindings: &HashSet<crate::analyzer::semantic::ValueId>,
    candidate: &FailureUseCandidate,
    fallback_range: Range,
) -> FailureUseOrigin {
    let semantics = procedure.semantics();
    let mut reads = derivation
        .events
        .iter()
        .filter(|event| {
            event.event_class == StateEventClass::Read && event.value == candidate.operand
        })
        .collect::<Vec<_>>();
    reads.sort_unstable_by_key(|event| event.event);
    // Event completeness is scoped to this exact semantic operand. A global
    // FieldMemory gap at an unrelated selector (for example `file.Close`)
    // must not erase a retained local read, while a noncanonical property
    // load or binding flow for this operand must not become `independent`.
    let mut structured_origin_count = 0usize;
    let mut relevant_points = HashSet::default();
    relevant_points.insert(candidate.point);
    let mut relevant_values = HashSet::default();
    relevant_values.insert(candidate.operand);
    let mut relevant_locations = HashSet::default();
    let mut needs_binding_events = reads.iter().any(|event| {
        matches!(
            &event.subject,
            crate::structural::flow_state::FlowSubject::Binding { .. }
        )
    });
    let mut needs_property_events = reads.iter().any(|event| {
        matches!(
            &event.subject,
            crate::structural::flow_state::FlowSubject::Property { .. }
        )
    });
    for point in semantics.points() {
        for event in &point.events {
            match event.effect {
                SemanticEffect::ValueFlow { source, target, .. }
                    if target == candidate.operand
                        && semantics.value(source).is_some_and(|value| {
                            matches!(
                                value.kind,
                                SemanticValueKind::Local
                                    | SemanticValueKind::Parameter { .. }
                                    | SemanticValueKind::Receiver { .. }
                            )
                        }) =>
                {
                    structured_origin_count = structured_origin_count.saturating_add(1);
                    relevant_points.insert(point.id);
                    relevant_values.insert(source);
                    needs_binding_events = true;
                }
                SemanticEffect::MemoryLoad {
                    kind,
                    location,
                    result,
                } if result == candidate.operand => {
                    structured_origin_count = structured_origin_count.saturating_add(1);
                    relevant_points.insert(point.id);
                    relevant_locations.insert(location);
                    match kind {
                        // A keyed property load publishes a property flow
                        // subject exactly as a field load does.
                        MemoryAccessKind::Field
                        | MemoryAccessKind::Property
                        | MemoryAccessKind::Static
                        | MemoryAccessKind::Index
                        | MemoryAccessKind::Dereference => needs_property_events = true,
                        MemoryAccessKind::LexicalCell | MemoryAccessKind::Capture => {
                            needs_binding_events = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let hard_event_hole = derivation.completeness.reasons().iter().any(|reason| {
        ((needs_binding_events && reason.blocks(FlowStateAxis::BindingEvents))
            || (needs_property_events && reason.blocks(FlowStateAxis::PropertyEvents)))
            && !matches!(
                reason,
                FlowStateIncompleteReason::LoweringGap { .. }
                    | FlowStateIncompleteReason::BindingWithoutEstablishment { .. }
                    | FlowStateIncompleteReason::PropertyBaseNotCanonical { .. }
            )
    });
    let operand_span = semantics
        .value(candidate.operand)
        .and_then(|value| semantics.source_mapping(value.source))
        .map(|mapping| mapping.locator.anchor().span());
    let localized_event_gap = semantics.gaps().iter().any(|gap| {
        let blocks_origin_events = matches!(
            gap.capability,
            SemanticCapability::Assignments
                | SemanticCapability::Values
                | SemanticCapability::LocalFlow
                | SemanticCapability::ParameterFlow
                | SemanticCapability::ReceiverFlow
                | SemanticCapability::ReturnFlow
                | SemanticCapability::Allocations
                | SemanticCapability::FieldMemory
                | SemanticCapability::StaticMemory
                | SemanticCapability::IndexMemory
                | SemanticCapability::Captures
        );
        if !blocks_origin_events {
            return false;
        }
        match gap.subject {
            SemanticGapSubject::FutureConstruction
            | SemanticGapSubject::FutureActivation
            | SemanticGapSubject::Procedure => true,
            SemanticGapSubject::Point => {
                relevant_points.contains(&gap.point)
                    || operand_span.is_some_and(|operand| {
                        semantics
                            .source_mapping(gap.source)
                            .map(|mapping| mapping.locator.anchor().span())
                            .is_some_and(|gap| {
                                gap.start_byte() <= operand.start_byte()
                                    && operand.end_byte() <= gap.end_byte()
                            })
                    })
            }
            SemanticGapSubject::Value(value) => relevant_values.contains(&value),
            SemanticGapSubject::CleanupOwners(_) => relevant_values.iter().any(|value| {
                gap.subject
                    .contains_value(semantics.cleanup_chains(), *value)
            }),
            SemanticGapSubject::MemoryLocation(location) => relevant_locations.contains(&location),
            SemanticGapSubject::Capture(_) => operand_span.is_some_and(|operand| {
                semantics
                    .source_mapping(gap.source)
                    .map(|mapping| mapping.locator.anchor().span())
                    .is_some_and(|gap| {
                        gap.start_byte() <= operand.start_byte()
                            && operand.end_byte() <= gap.end_byte()
                    })
            }),
            SemanticGapSubject::CallSite(_)
            | SemanticGapSubject::CallContinuation { .. }
            | SemanticGapSubject::AsyncContinuation { .. } => false,
        }
    });
    let origin_events_closed =
        !hard_event_hole && !localized_event_gap && structured_origin_count == reads.len();
    if reads.len() == 1 {
        let read = reads[0];
        let binding = match &read.subject {
            crate::structural::flow_state::FlowSubject::Binding { value } => *value,
            crate::structural::flow_state::FlowSubject::Property { .. } => {
                return FailureUseOrigin {
                    range: read.site.range,
                    ast_id: read.site.ast_id.clone(),
                    binding: None,
                    establishment_point_id: None,
                    establishment_value: None,
                    provenance: crate::query::FailureUseProvenance::Unknown,
                    closed: false,
                };
            }
        };
        let identity_closed = origin_events_closed
            && condition_aliases.reads.contains(&read.event)
            && derivation.exact_local_alias_read_identity_is_closed(
                procedure,
                condition_aliases,
                read.event,
            );
        if identity_closed {
            let reaching = derivation
                .relations
                .iter()
                .filter(|relation| {
                    relation.target_event == read.event
                        && relation.relation == FlowRelation::Reaching
                        && relation.certainty == FlowCertainty::Exact
                })
                .collect::<Vec<_>>();
            debug_assert_eq!(
                reaching.len(),
                1,
                "a closed exact alias read has one reaching establishment"
            );
            let establishment = reaching
                .first()
                .map(|relation| derivation.event(relation.source_event));
            return FailureUseOrigin {
                range: read.site.range,
                ast_id: read.site.ast_id.clone(),
                binding: Some(binding),
                establishment_point_id: establishment.map(|event| event.point_id.to_string()),
                establishment_value: establishment.map(|event| event.value),
                provenance: crate::query::FailureUseProvenance::ConditionResult,
                closed: true,
            };
        }
        let reaching = derivation
            .relations
            .iter()
            .filter(|relation| {
                relation.target_event == read.event && relation.relation == FlowRelation::Reaching
            })
            .collect::<Vec<_>>();
        let reaching_complete = origin_events_closed
            && reaching.len() == 1
            && reaching[0].certainty == FlowCertainty::Exact
            && {
                let aliases = derivation
                    .exact_local_value_alias_closure(procedure, &[reaching[0].source_event]);
                aliases.reads.contains(&read.event)
                    && derivation
                        .exact_local_alias_read_identity_is_closed(procedure, &aliases, read.event)
            };
        if reaching_complete {
            let establishment = derivation.event(reaching[0].source_event);
            let distinct_binding = !condition_bindings.contains(&binding);
            let zero = semantics.value(establishment.value).is_some_and(|value| {
                matches!(
                    &value.kind,
                    SemanticValueKind::LanguageDefined(kind) if kind.as_ref() == "go.zero_value"
                )
            });
            let provenance = if !distinct_binding {
                crate::query::FailureUseProvenance::Unknown
            } else if zero {
                crate::query::FailureUseProvenance::DistinctZeroBinding
            } else {
                crate::query::FailureUseProvenance::DistinctBinding
            };
            return FailureUseOrigin {
                range: read.site.range,
                ast_id: read.site.ast_id.clone(),
                binding: Some(binding),
                establishment_point_id: Some(establishment.point_id.to_string()),
                establishment_value: Some(establishment.value),
                provenance,
                closed: provenance != crate::query::FailureUseProvenance::Unknown,
            };
        }
        return FailureUseOrigin {
            range: read.site.range,
            ast_id: read.site.ast_id.clone(),
            binding: Some(binding),
            establishment_point_id: None,
            establishment_value: None,
            provenance: crate::query::FailureUseProvenance::Unknown,
            closed: false,
        };
    }

    let direct_condition = candidate.operand == condition;
    let closed = origin_events_closed && reads.is_empty() && !semantics.gaps().iter().any(|gap| {
        gap.impacts.contains(SemanticGapImpact::ValueFlow)
            && matches!(gap.subject, SemanticGapSubject::Value(value) if value == candidate.operand)
    });
    FailureUseOrigin {
        range: semantic_value_range(semantics, candidate.operand).unwrap_or(fallback_range),
        ast_id: None,
        binding: None,
        establishment_point_id: None,
        establishment_value: None,
        provenance: if direct_condition {
            crate::query::FailureUseProvenance::ConditionResult
        } else if closed {
            crate::query::FailureUseProvenance::Independent
        } else {
            crate::query::FailureUseProvenance::Unknown
        },
        closed,
    }
}

#[allow(clippy::too_many_arguments)]
fn result_contract_failure_use_row_id(
    acquisition_id: &str,
    failure_edge_id: Option<&str>,
    point_id: &str,
    consumer_call_id: Option<&str>,
    consumer_site_id: Option<&str>,
    operand: crate::analyzer::semantic::ValueId,
    consumer: crate::query::FailureUseConsumer,
    argument_ordinal: Option<u32>,
) -> String {
    let mut digest = LengthDelimitedDigest::new(RESULT_CONTRACT_FAILURE_USE_ID_DOMAIN);
    digest.push(acquisition_id.as_bytes());
    match failure_edge_id {
        Some(failure_edge_id) => digest.push(failure_edge_id.as_bytes()),
        None => digest.push(b"open.failure.edge"),
    }
    digest.push(point_id.as_bytes());
    match (consumer_call_id, consumer_site_id) {
        (Some(consumer_call_id), consumer_site_id) => {
            digest.push(b"consumer.call");
            digest.push(consumer_call_id.as_bytes());
            if let Some(consumer_site_id) = consumer_site_id {
                digest.push(b"consumer.shape");
                digest.push(consumer_site_id.as_bytes());
            }
        }
        (None, None) => digest.push(b"procedure.return"),
        (None, Some(_)) => unreachable!("a structural consumer site has a semantic call"),
    }
    digest.push(&operand.get().to_le_bytes());
    digest.push(consumer.label().as_bytes());
    if let Some(argument_ordinal) = argument_ordinal {
        digest.push(&argument_ordinal.to_le_bytes());
    }
    digest.finish().to_string()
}

#[allow(clippy::too_many_arguments)]
fn open_result_contract_failure_use_expansions(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    filter: &crate::query::ResultContractFailureUseFilter,
    value: &CallResultContractValue,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: Option<&crate::structural::flow_state::FlowStateDerivation>,
    call_shapes_by_range: Option<&ResultMemberCallShapesByRange>,
    condition_result_ordinal: u32,
    condition_value: Option<crate::analyzer::semantic::ValueId>,
    incompleteness: Incompleteness,
    message: &'static str,
) -> Vec<PipelineExpansion> {
    record_result_contract_incomplete(
        analyzer,
        cache,
        diagnostics,
        &value.file,
        EffectDerivationCoverage::new(EffectCoverage::Open, incompleteness),
        message,
    );
    if !filter.accepts(
        crate::query::FailureUseProvenance::Unknown,
        crate::query::FailureUseConsumer::Return,
    ) && !filter.accepts(
        crate::query::FailureUseProvenance::Unknown,
        crate::query::FailureUseConsumer::ReturnedCallArgument,
    ) && !filter.accepts(
        crate::query::FailureUseProvenance::Unknown,
        crate::query::FailureUseConsumer::CallArgument,
    ) {
        return Vec::new();
    }

    let semantics = procedure.semantics();
    let procedure_id = super::semantic::procedure_wire_id(procedure);
    failure_use_candidates(procedure, derivation, call_shapes_by_range)
        .values
        .into_iter()
        .filter(|candidate| {
            filter.accepts(
                crate::query::FailureUseProvenance::Unknown,
                candidate.consumer,
            )
        })
        .map(|candidate| {
            let consumer_point_id = failure_use_consumer_point_id(
                procedure,
                &candidate,
                "a retained failure consumer belongs to its procedure",
            );
            result_contract_failure_use_expansion(
                value,
                procedure,
                &procedure_id,
                &candidate,
                consumer_point_id,
                condition_result_ordinal,
                condition_value,
                None,
                None,
                crate::query::FailureUseProvenance::Unknown,
                false,
                semantic_value_range(semantics, candidate.operand).unwrap_or(value.range),
            )
        })
        .collect()
}

/// Project structured return and call-argument values that execute inside the
/// exact failure arm of a reviewed conditional result contract.
#[allow(clippy::too_many_arguments)]
pub(super) fn result_contract_failure_use_expansions<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    filter: &crate::query::ResultContractFailureUseFilter,
    value: &CallResultContractValue,
) -> Vec<PipelineExpansion> {
    let Some(contract) = projected_result_contract(value) else {
        return Vec::new();
    };
    let (Some(condition_result_ordinal), Some(_)) =
        (contract.condition_result_ordinal, contract.predicate)
    else {
        return Vec::new();
    };
    let lookup = semantic.call_results_at_source_with_cause(
        &value.file,
        value.range,
        &value.site_id,
        &value.site_ast_id,
    );
    let results = lookup.as_deref().unwrap_or_default();
    let result = results
        .iter()
        .find(|result| result.ordinal == contract.result_ordinal as usize);
    let condition = results
        .iter()
        .find(|result| result.ordinal == condition_result_ordinal as usize);
    let procedure = condition
        .map(|condition| condition.handle.procedure())
        .or_else(|| result.map(|result| result.handle.procedure()));
    let Some(procedure) = procedure else {
        record_result_contract_incomplete(
            analyzer,
            cache,
            diagnostics,
            &value.file,
            EffectDerivationCoverage::new(
                EffectCoverage::Open,
                lookup.err().unwrap_or(Incompleteness::Content),
            ),
            "failure-arm projection did not identify a result procedure",
        );
        return Vec::new();
    };
    let condition_value = condition.map(|condition| condition.value);
    let call_shapes = failure_use_call_shapes(workspace, semantic, cache, &value.file);
    let (Some(result), Some(condition)) = (result, condition) else {
        return open_result_contract_failure_use_expansions(
            analyzer,
            cache,
            diagnostics,
            filter,
            value,
            procedure,
            None,
            call_shapes.as_deref(),
            condition_result_ordinal,
            condition_value,
            Incompleteness::Content,
            "failure-arm projection did not identify both contract results",
        );
    };
    if result.handle != condition.handle {
        return open_result_contract_failure_use_expansions(
            analyzer,
            cache,
            diagnostics,
            filter,
            value,
            procedure,
            None,
            call_shapes.as_deref(),
            condition_result_ordinal,
            condition_value,
            Incompleteness::Content,
            "failure-arm projection found contract results in different procedures",
        );
    }
    let procedure = condition.handle.procedure();
    let materialized = match semantic.materialized_outcome(&value.file) {
        Ok(state) => state,
        Err(err) => {
            return open_result_contract_failure_use_expansions(
                analyzer,
                cache,
                diagnostics,
                filter,
                value,
                procedure,
                None,
                call_shapes.as_deref(),
                condition_result_ordinal,
                Some(condition.value),
                err.cause(),
                "failure-arm projection could not materialize semantic state",
            );
        }
    };
    let file_state = flow_state_cache.for_materialized_procedure(
        workspace,
        &value.file,
        materialized,
        procedure,
        cancellation,
    );
    let Some(derivation) = file_state
        .procedures
        .iter()
        .find(|candidate| candidate.procedure == procedure.id())
    else {
        return open_result_contract_failure_use_expansions(
            analyzer,
            cache,
            diagnostics,
            filter,
            value,
            procedure,
            None,
            call_shapes.as_deref(),
            condition_result_ordinal,
            Some(condition.value),
            projection_incompleteness(&file_state, None),
            "failure-arm projection could not derive flow state",
        );
    };
    let result_use_index =
        match cache.result_use_index(semantic, &value.file, procedure, derivation) {
            Ok(index) => index,
            Err(cause) => {
                return open_result_contract_failure_use_expansions(
                    analyzer,
                    cache,
                    diagnostics,
                    filter,
                    value,
                    procedure,
                    Some(derivation),
                    call_shapes.as_deref(),
                    condition_result_ordinal,
                    Some(condition.value),
                    Incompleteness::Operational(cause),
                    "failure-arm projection could not index structured result uses",
                );
            }
        };
    let semantic_model_overlay = value
        .modeled_target
        .as_ref()
        .filter(|target| target.language == "go")
        .and_then(|_| semantic.semantic_model_overlay());
    let exact_source = semantic_model_overlay
        .as_ref()
        .and_then(|_| cache.exact_source(analyzer, &value.file));
    let assignment_conversion_proof = result_assignment_conversion_proof_context(
        analyzer,
        &value.file,
        value.modeled_target.as_ref(),
        value.selected_callable.as_ref(),
        exact_source.as_deref(),
        &cache.exact_source_identities,
        &cache.result_assignment_conversion_proofs,
        &cache.go_result_types,
        &cache.go_binding_types,
        cancellation,
    );
    let guards = result_contract_success_guards_for_values(
        semantic,
        procedure,
        derivation,
        &result_use_index,
        Some(condition.value),
        result.value,
        &contract,
        None,
        assignment_conversion_proof,
    );
    if guards.condition_failure_edges.is_empty() {
        if guards.condition_failure_coverage == EffectCoverage::Exhaustive {
            return Vec::new();
        }
        return open_result_contract_failure_use_expansions(
            analyzer,
            cache,
            diagnostics,
            filter,
            value,
            procedure,
            Some(derivation),
            call_shapes.as_deref(),
            condition_result_ordinal,
            Some(condition.value),
            projection_incompleteness(&file_state, Some(derivation)),
            "failure-arm projection did not establish an exact condition edge",
        );
    }

    let condition_conversion = result_use_index.exact_converted_establishments_from(
        semantic,
        procedure,
        derivation,
        condition.value,
        condition_result_ordinal,
        assignment_conversion_proof,
    );
    let mut condition_establishments = derivation
        .events
        .iter()
        .filter(|event| {
            event.event_class == StateEventClass::Establish && event.value == condition.value
        })
        .map(|event| event.event)
        .collect::<Vec<_>>();
    condition_establishments.extend(condition_conversion.establishments.iter().copied());
    condition_establishments.sort_unstable();
    condition_establishments.dedup();
    let mut condition_establishment_points = condition_establishments
        .iter()
        .map(|event| derivation.event(*event).point)
        .collect::<Vec<_>>();
    condition_establishment_points.sort_unstable();
    condition_establishment_points.dedup();
    let condition_aliases =
        derivation.exact_local_value_alias_closure(procedure, &condition_establishments);
    let condition_bindings = condition_aliases
        .establishments
        .iter()
        .filter_map(|event| match &derivation.event(*event).subject {
            crate::structural::flow_state::FlowSubject::Binding { value } => Some(*value),
            crate::structural::flow_state::FlowSubject::Property { .. } => None,
        })
        .collect::<HashSet<_>>();

    let candidates = failure_use_candidates(procedure, Some(derivation), call_shapes.as_deref());

    let procedure_id = super::semantic::procedure_wire_id(procedure);
    // Failure-arm provenance depends on the condition identity and its exact
    // opposite-predicate edge. Protected-result aliases after acquisition are
    // success-use evidence and must not downgrade this independent proof.
    let globally_closed = value.proof == Some(EffectProof::Proven)
        && value.coverage == EffectCoverage::Exhaustive
        && guards.condition_failure_coverage == EffectCoverage::Exhaustive
        && !condition_conversion.proof_open
        && !condition_aliases.proof_open
        && condition_aliases.uncertain_reads.is_empty()
        && condition_aliases.uncertain_transfers.is_empty()
        && condition_aliases.unclosed_transfers.is_empty();
    let mut expansions = Vec::new();
    let mut saw_open_candidate = candidates.globally_open || !globally_closed;
    for failure_edge in &guards.condition_failure_edges {
        let point_call_gaps_open = if candidates.point_call_gaps.is_empty() {
            false
        } else {
            derivation
                .any_guard_arm_dominates_result_uses(
                    procedure,
                    &condition_establishment_points,
                    std::slice::from_ref(failure_edge),
                    &candidates.point_call_gaps,
                )
                .is_none_or(|answers| {
                    answers
                        .iter()
                        .any(|answer| *answer != GuardDominanceAnswer::ClosedNegative)
                })
        };
        saw_open_candidate |= point_call_gaps_open;
        let failure_edge_id = super::semantic::control_edge_wire_id(failure_edge);
        for candidate in &candidates.values {
            let origin = failure_use_origin(
                procedure,
                derivation,
                condition.value,
                &condition_aliases,
                &condition_bindings,
                candidate,
                value.range,
            );
            let dominance = derivation.any_guard_arm_dominates_result_uses(
                procedure,
                &condition_establishment_points,
                std::slice::from_ref(failure_edge),
                &[candidate.point],
            );
            if dominance.as_deref() == Some([GuardDominanceAnswer::ClosedNegative].as_slice()) {
                continue;
            }
            let confined = dominance.as_deref() == Some([GuardDominanceAnswer::Proven].as_slice());
            let closed = confined
                && globally_closed
                && origin.closed
                && candidate.consumer_classification_closed
                && candidate.consumer_identity_closed;
            let provenance = if closed {
                origin.provenance
            } else {
                crate::query::FailureUseProvenance::Unknown
            };
            saw_open_candidate |= !closed;
            if !filter.accepts(provenance, candidate.consumer) {
                continue;
            }
            let consumer_point_id = failure_use_consumer_point_id(
                procedure,
                candidate,
                "a derived failure consumer belongs to its procedure",
            );
            expansions.push(result_contract_failure_use_expansion(
                value,
                procedure,
                &procedure_id,
                candidate,
                consumer_point_id,
                condition_result_ordinal,
                Some(condition.value),
                Some(failure_edge_id.clone()),
                Some(origin),
                provenance,
                closed,
                value.range,
            ));
        }
    }
    if saw_open_candidate {
        record_result_contract_incomplete(
            analyzer,
            cache,
            diagnostics,
            &value.file,
            EffectDerivationCoverage::new(
                EffectCoverage::Open,
                projection_incompleteness(&file_state, Some(derivation)),
            ),
            "failure-arm value provenance remained open",
        );
    }
    expansions
}

struct ResultContractSuccessGuards {
    incompleteness: Incompleteness,
    edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    possible_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    condition_candidate_success_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    condition_failure_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    condition_values: HashSet<crate::analyzer::semantic::ValueId>,
    condition_candidate_values: HashSet<crate::analyzer::semantic::ValueId>,
    subject_reads: Vec<(usize, crate::analyzer::semantic::ProgramPointId)>,
    subject_reads_exhaustive: bool,
    condition_discarded: bool,
    condition_identity_open: bool,
    condition_failure_coverage: EffectCoverage,
    result_identity_open: bool,
    has_result_success_edge: bool,
    coverage: EffectCoverage,
}

impl ResultContractSuccessGuards {
    fn unknown(incompleteness: Incompleteness) -> Self {
        Self {
            incompleteness,
            edges: Vec::new(),
            possible_edges: Vec::new(),
            condition_candidate_success_edges: Vec::new(),
            condition_failure_edges: Vec::new(),
            condition_values: HashSet::default(),
            condition_candidate_values: HashSet::default(),
            subject_reads: Vec::new(),
            subject_reads_exhaustive: false,
            condition_discarded: false,
            condition_identity_open: true,
            condition_failure_coverage: EffectCoverage::Open,
            result_identity_open: true,
            has_result_success_edge: false,
            coverage: EffectCoverage::Open,
        }
    }
}

struct ResultSuccessGuardSubject {
    edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    possible_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    candidate_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    failure_edges: Vec<crate::analyzer::semantic::ControlEdgeHandle>,
    read_values: HashSet<crate::analyzer::semantic::ValueId>,
    candidate_read_values: HashSet<crate::analyzer::semantic::ValueId>,
    reads: Vec<(usize, crate::analyzer::semantic::ProgramPointId)>,
    reads_exhaustive: bool,
    discarded: bool,
    identity_open: bool,
    failure_identity_open: bool,
    withheld_positive_edge: bool,
}

#[allow(clippy::too_many_arguments)]
fn result_contract_success_guards<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    model_cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    cancellation: Option<&CancellationToken>,
    file: &ProjectFile,
    range: Range,
    site_id: &str,
    site_ast_id: &str,
    modeled_target: Option<&ModeledProcedureKey>,
    selected_callable: Option<&ModelSymbolRef>,
    contract: &CompiledResultContract,
) -> ResultContractSuccessGuards {
    let results =
        match semantic.call_results_at_source_with_cause(file, range, site_id, site_ast_id) {
            Ok(results) => results,
            Err(cause) => return ResultContractSuccessGuards::unknown(cause),
        };
    let Some(result) = results
        .iter()
        .find(|result| result.ordinal == contract.result_ordinal as usize)
    else {
        return ResultContractSuccessGuards::unknown(Incompleteness::Content);
    };
    let condition = if let Some(condition_result_ordinal) = contract.condition_result_ordinal {
        let Some(condition) = results
            .iter()
            .find(|result| result.ordinal == condition_result_ordinal as usize)
        else {
            return ResultContractSuccessGuards::unknown(Incompleteness::Content);
        };
        Some(condition)
    } else {
        None
    };
    if condition.is_some_and(|condition| result.handle != condition.handle) {
        return ResultContractSuccessGuards::unknown(Incompleteness::Content);
    }

    let procedure = result.handle.procedure();
    let materialized = match semantic.materialized_outcome(file) {
        Ok(state) => state,
        Err(err) => return ResultContractSuccessGuards::unknown(err.cause()),
    };
    let file_state = flow_state_cache.for_materialized_procedure(
        workspace,
        file,
        materialized,
        procedure,
        cancellation,
    );
    let Some(derivation) = file_state
        .procedures
        .iter()
        .find(|candidate| candidate.procedure == procedure.id())
    else {
        return ResultContractSuccessGuards::unknown(projection_incompleteness(&file_state, None));
    };
    let result_use_index = match model_cache.result_use_index(semantic, file, procedure, derivation)
    {
        Ok(index) => index,
        Err(cause) => {
            return ResultContractSuccessGuards::unknown(Incompleteness::Operational(cause));
        }
    };
    let semantic_model_overlay = modeled_target
        .filter(|target| target.language == "go")
        .and_then(|_| semantic.semantic_model_overlay());
    let exact_source = semantic_model_overlay
        .as_ref()
        .and_then(|_| model_cache.exact_source(analyzer, file));
    let assignment_conversion_proof = result_assignment_conversion_proof_context(
        analyzer,
        file,
        modeled_target,
        selected_callable,
        exact_source.as_deref(),
        &model_cache.exact_source_identities,
        &model_cache.result_assignment_conversion_proofs,
        &model_cache.go_result_types,
        &model_cache.go_binding_types,
        cancellation,
    );
    let mut guards = result_contract_success_guards_for_values(
        semantic,
        procedure,
        derivation,
        &result_use_index,
        condition.map(|condition| condition.value),
        result.value,
        contract,
        None,
        assignment_conversion_proof,
    );
    guards.incompleteness = projection_incompleteness(&file_state, Some(derivation));
    guards
}

#[allow(clippy::too_many_arguments)]
fn result_contract_success_guards_for_values(
    semantic: &mut SemanticQueryContext<'_>,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_use_index: &ResultUseIndex,
    condition: Option<crate::analyzer::semantic::ValueId>,
    result: crate::analyzer::semantic::ValueId,
    contract: &CompiledResultContract,
    required_predicate: Option<CompiledResultPredicate>,
    assignment_conversion_proof: Option<ResultAssignmentConversionProofContext<'_>>,
) -> ResultContractSuccessGuards {
    // Contract projection asks for acquisition-success guards. Operation-use
    // validation instead asks for the operation's own precondition. The
    // contract's condition arm can establish that precondition only when the
    // reviewed result correlation says it does; an independently authored
    // guard on the result itself is always evaluated against the required
    // predicate.
    let condition = condition
        .zip(contract.predicate)
        .filter(|_| {
            required_predicate
                .is_none_or(|predicate| contract.result_success_predicate == Some(predicate))
        })
        .map(|(condition, predicate)| {
            result_success_guard_subject(
                semantic,
                procedure,
                derivation,
                result_use_index,
                condition,
                contract
                    .condition_result_ordinal
                    .expect("a condition value has a condition result ordinal"),
                predicate,
                assignment_conversion_proof,
            )
        });
    let result_predicate = required_predicate.or(contract.result_success_predicate);
    let result = result_predicate.map(|predicate| {
        result_success_guard_subject(
            semantic,
            procedure,
            derivation,
            result_use_index,
            result,
            contract.result_ordinal,
            predicate,
            assignment_conversion_proof,
        )
    });
    let has_result_success_edge = result
        .as_ref()
        .is_some_and(|subject| !subject.edges.is_empty());
    let result_identity_open = result.as_ref().is_some_and(|subject| subject.identity_open);
    let condition_identity_open = condition
        .as_ref()
        .is_some_and(|subject| subject.identity_open);
    let condition_failure_coverage = if condition
        .as_ref()
        .map(|subject| subject.failure_identity_open)
        .unwrap_or(true)
    {
        EffectCoverage::Open
    } else {
        EffectCoverage::Exhaustive
    };
    let withheld_positive_edge = condition
        .as_ref()
        .is_some_and(|subject| subject.withheld_positive_edge)
        || result
            .as_ref()
            .is_some_and(|subject| subject.withheld_positive_edge);
    let mut subject_reads = condition
        .as_ref()
        .map(|subject| subject.reads.clone())
        .unwrap_or_default();
    let subject_reads_exhaustive = condition
        .as_ref()
        .is_none_or(|subject| subject.reads_exhaustive)
        && result
            .as_ref()
            .is_none_or(|subject| subject.reads_exhaustive);
    let condition_success_edges = condition
        .as_ref()
        .map(|subject| subject.edges.clone())
        .unwrap_or_default();
    let condition_candidate_success_edges = condition
        .as_ref()
        .map(|subject| subject.candidate_edges.clone())
        .unwrap_or_default();
    let mut possible_edges = condition
        .as_ref()
        .map(|subject| subject.possible_edges.clone())
        .unwrap_or_default();
    let mut edges = condition_success_edges.clone();
    if let Some(result) = result {
        subject_reads.extend(result.reads);
        edges.extend(result.edges);
        possible_edges.extend(result.possible_edges);
    }
    subject_reads.sort_unstable_by_key(|(event, _)| *event);
    subject_reads.dedup_by_key(|(event, _)| *event);
    edges.sort_unstable_by_key(|edge| edge.id());
    edges.dedup_by_key(|edge| edge.id());
    possible_edges.sort_unstable_by_key(|edge| edge.id());
    possible_edges.dedup_by_key(|edge| edge.id());
    ResultContractSuccessGuards {
        incompleteness: Incompleteness::Content,
        edges,
        possible_edges,
        condition_candidate_success_edges,
        condition_failure_edges: condition
            .as_ref()
            .map(|subject| subject.failure_edges.clone())
            .unwrap_or_default(),
        condition_values: condition
            .as_ref()
            .map(|subject| subject.read_values.clone())
            .unwrap_or_default(),
        condition_candidate_values: condition
            .as_ref()
            .map(|subject| subject.candidate_read_values.clone())
            .unwrap_or_default(),
        subject_reads,
        subject_reads_exhaustive,
        condition_discarded: condition.as_ref().is_some_and(|subject| subject.discarded),
        condition_identity_open,
        condition_failure_coverage,
        result_identity_open,
        has_result_success_edge,
        // Withholding an otherwise matched edge makes the positive relation
        // open. Identity uncertainty can also hide an unpositioned guard, so
        // an empty candidate set is exhaustive only when both subjects are
        // closed.
        coverage: if withheld_positive_edge || condition_identity_open || result_identity_open {
            EffectCoverage::Open
        } else {
            EffectCoverage::Exhaustive
        },
    }
}

struct ReadIdentityClosure {
    by_event: HashMap<usize, bool>,
    every_event_by_value: HashMap<crate::analyzer::semantic::ValueId, bool>,
}

fn read_identity_closure(
    reads: impl IntoIterator<Item = (usize, crate::analyzer::semantic::ValueId, bool)>,
) -> ReadIdentityClosure {
    let mut by_event = HashMap::default();
    let mut every_event_by_value = HashMap::default();
    for (event, value, closed) in reads {
        by_event
            .entry(event)
            .and_modify(|existing| *existing &= closed)
            .or_insert(closed);
        every_event_by_value
            .entry(value)
            .and_modify(|existing| *existing &= closed)
            .or_insert(closed);
    }
    ReadIdentityClosure {
        by_event,
        every_event_by_value,
    }
}

fn uses_before_every_guard_subject_read(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_establishments: &[crate::analyzer::semantic::ProgramPointId],
    ordering_points: &[Option<crate::analyzer::semantic::ProgramPointId>],
    own_subject_read_events: &[Option<usize>],
    subject_reads: &[(usize, crate::analyzer::semantic::ProgramPointId)],
    subject_reads_exhaustive: bool,
) -> Box<[bool]> {
    debug_assert_eq!(ordering_points.len(), own_subject_read_events.len());
    if !subject_reads_exhaustive || subject_reads.is_empty() {
        return vec![false; ordering_points.len()].into_boxed_slice();
    }

    ordering_points
        .iter()
        .zip(own_subject_read_events)
        .map(|(ordering_point, own_subject_read_event)| {
            let Some(ordering_point) = ordering_point else {
                return false;
            };
            // A success edge or a modeled normal-return refinement can only
            // follow a read of the contract's condition/result subject. If
            // this use strictly dominates every other exhaustively enumerated
            // subject-read point, even omitted guard facts cannot guard it.
            // A direct operation's receiver read is evaluation of that same
            // operation, not a possible guard. Exclude only its exact event:
            // another subject read at the same point remains a frontier.
            let mut later_reads = subject_reads
                .iter()
                .filter_map(|(event, point)| {
                    (Some(*event) != *own_subject_read_event).then_some(*point)
                })
                .collect::<Vec<_>>();
            later_reads.sort_unstable();
            later_reads.dedup();
            if later_reads.contains(ordering_point) {
                return false;
            }
            later_reads.is_empty()
                || derivation
                    .any_candidate_dominates_result_uses(
                        procedure,
                        result_establishments,
                        &[*ordering_point],
                        &later_reads,
                    )
                    .is_some_and(|answers| answers.iter().all(|answer| *answer))
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn result_success_guard_subject(
    semantic: &mut SemanticQueryContext<'_>,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_use_index: &ResultUseIndex,
    value: crate::analyzer::semantic::ValueId,
    result_ordinal: u32,
    predicate: CompiledResultPredicate,
    assignment_conversion_proof: Option<ResultAssignmentConversionProofContext<'_>>,
) -> ResultSuccessGuardSubject {
    let semantics = procedure.semantics();
    let mut establishments = derivation
        .events
        .iter()
        .filter(|event| event.event_class == StateEventClass::Establish && event.value == value)
        .map(|event| event.event)
        .collect::<Vec<_>>();
    let converted = result_use_index.exact_converted_establishments_from(
        semantic,
        procedure,
        derivation,
        value,
        result_ordinal,
        assignment_conversion_proof,
    );
    establishments.extend(converted.establishments.iter().copied());
    establishments.sort_unstable();
    establishments.dedup();
    if establishments.is_empty() {
        let assignment_incomplete = semantics.gaps().iter().any(|gap| {
            gap.subject == SemanticGapSubject::Value(value)
                && gap.capability == SemanticCapability::Assignments
                && gap.impacts.contains(SemanticGapImpact::ValueFlow)
        });
        let identity_open = assignment_incomplete || converted.proof_open;
        let candidate_aliases = converted.proof_open.then(|| {
            derivation.exact_local_value_alias_closure(
                procedure,
                &result_use_index.converted_establishments_from(value),
            )
        });
        let candidate_reads = candidate_aliases
            .iter()
            .flat_map(|aliases| aliases.reads.iter().chain(&aliases.uncertain_reads))
            .map(|event| derivation.event(*event))
            .collect::<Vec<_>>();
        let candidate_read_values = candidate_reads
            .iter()
            .map(|event| event.value)
            .collect::<HashSet<_>>();
        let mut reads = candidate_reads
            .iter()
            .map(|event| (event.event, event.point))
            .collect::<Vec<_>>();
        reads.sort_unstable_by_key(|(event, _)| *event);
        reads.dedup_by_key(|(event, _)| *event);
        let possible_edges = if converted.proof_open {
            normalized_success_guard_edges(procedure, &candidate_read_values, predicate)
        } else {
            Vec::new()
        };
        let withheld_positive_edge = !possible_edges.is_empty();
        return ResultSuccessGuardSubject {
            edges: Vec::new(),
            possible_edges,
            candidate_edges: Vec::new(),
            failure_edges: Vec::new(),
            read_values: HashSet::default(),
            candidate_read_values,
            reads,
            reads_exhaustive: !identity_open,
            // An explicitly discarded port is a complete positive-projection
            // answer with no activation edge. A lowering gap instead keeps
            // identity open for the exhaustive validation wrapper. A direct
            // Go assignment conversion likewise preserves data flow without
            // proving that the destination retains this result identity.
            discarded: !identity_open,
            identity_open,
            failure_identity_open: identity_open,
            withheld_positive_edge,
        };
    }
    let aliases = derivation.exact_local_value_alias_closure(procedure, &establishments);
    let reads = aliases
        .reads
        .iter()
        .map(|event| derivation.event(*event))
        .collect::<Vec<_>>();
    let uncertain_reads = aliases
        .uncertain_reads
        .iter()
        .map(|event| derivation.event(*event))
        .collect::<Vec<_>>();
    let converted_candidate_aliases = converted.proof_open.then(|| {
        derivation.exact_local_value_alias_closure(
            procedure,
            &result_use_index.converted_establishments_from(value),
        )
    });
    let converted_candidate_reads = converted_candidate_aliases
        .iter()
        .flat_map(|aliases| aliases.reads.iter().chain(&aliases.uncertain_reads))
        .map(|event| derivation.event(*event))
        .collect::<Vec<_>>();
    let establishment_points = aliases
        .establishments
        .iter()
        .map(|event| derivation.event(*event).point)
        .collect::<Vec<_>>();
    // Exact and may-reaching reads are all structured uncertainty frontiers.
    // An unclosed transfer can hide later uses of the value, but it cannot
    // hide a guard before the read that feeds that transfer. Retain the point
    // even when identity beyond it is open so an earlier operation can still
    // be proved to precede every possible success check.
    let mut subject_reads = reads
        .iter()
        .chain(&uncertain_reads)
        .chain(&converted_candidate_reads)
        .map(|event| (event.event, event.point))
        .collect::<Vec<_>>();
    subject_reads.sort_unstable_by_key(|(event, _)| *event);
    subject_reads.dedup_by_key(|(event, _)| *event);
    let read_values = reads
        .iter()
        .map(|event| event.value)
        .collect::<HashSet<_>>();
    let read_identity = read_identity_closure(reads.iter().map(|read| {
        (
            read.event,
            read.value,
            derivation.exact_local_alias_read_identity_is_closed(procedure, &aliases, read.event),
        )
    }));
    let closed_read_values = read_identity
        .every_event_by_value
        .iter()
        .filter_map(|(value, closed)| closed.then_some(*value))
        .collect::<HashSet<_>>();
    let binding_subjects = aliases
        .establishments
        .iter()
        .map(|event| derivation.event(*event).subject.value())
        .collect::<HashSet<_>>();
    let mut relevant_values = binding_subjects;
    relevant_values.insert(value);
    relevant_values.extend(
        aliases
            .establishments
            .iter()
            .map(|event| derivation.event(*event).value),
    );
    relevant_values.extend(read_values.iter().copied());
    let relevant_value_list = relevant_values.iter().copied().collect::<Vec<_>>();
    let uncertain_read_values = uncertain_reads
        .iter()
        .chain(&converted_candidate_reads)
        .map(|event| event.value)
        .collect::<HashSet<_>>();
    let uncertain_edges =
        normalized_success_guard_edges(procedure, &uncertain_read_values, predicate);
    let mut edges = normalized_success_guard_edges(procedure, &read_values, predicate);
    let mut possible_edges = edges.clone();
    possible_edges.extend(uncertain_edges.iter().cloned());
    possible_edges.sort_unstable_by_key(|edge| edge.id());
    possible_edges.dedup_by_key(|edge| edge.id());
    let retained_edge_count = edges.len();
    // Publishing a positive result guard requires result identity to survive
    // the arm. Candidate confinement is a negative question: it needs the
    // exact authored edge for a closed condition read, then applies its own
    // per-use control-gap proof. Keep that edge before the global result-
    // identity filter so a later gap cannot erase the question itself.
    let candidate_edges = normalized_success_guard_edges(procedure, &closed_read_values, predicate);
    let closed_edges = candidate_edges
        .iter()
        .map(|edge| edge.id())
        .collect::<HashSet<_>>();
    edges.retain(|edge| closed_edges.contains(&edge.id()));
    let binding_identity_open = edges.len() != retained_edge_count;
    let identity_retained_edge_count = edges.len();
    edges.retain(|edge| {
        derivation.guard_arm_preserves_result_identity(
            procedure,
            &establishment_points,
            &relevant_value_list,
            edge,
        )
    });
    let control_identity_open = edges.len() != identity_retained_edge_count;
    let withheld_positive_edge = !uncertain_edges.is_empty()
        || ((binding_identity_open || control_identity_open) && retained_edge_count != 0);
    let failure_predicate = opposite_result_predicate(predicate);
    let failure_edges =
        normalized_success_guard_edges(procedure, &closed_read_values, failure_predicate);
    ResultSuccessGuardSubject {
        edges,
        possible_edges,
        candidate_edges,
        failure_edges,
        read_values: closed_read_values,
        candidate_read_values: read_values
            .iter()
            .copied()
            .chain(uncertain_read_values.iter().copied())
            .collect(),
        reads: subject_reads,
        // Candidate-scoped uncertainty is localized at the retained read
        // points above. Only a closure-wide proof gap leaves an unpositioned
        // read that ordering cannot reason about.
        reads_exhaustive: !aliases.proof_open && !converted.proof_open,
        discarded: false,
        identity_open: aliases.proof_open
            || converted.proof_open
            || !aliases.uncertain_reads.is_empty()
            || !aliases.uncertain_transfers.is_empty()
            || !aliases.unclosed_transfers.is_empty()
            || binding_identity_open
            || control_identity_open
            || !uncertain_edges.is_empty(),
        // Preserving the subject's identity after the authored guard matters
        // to positive result-use validation, but not to identifying which
        // opposite-predicate edge enters the failure arm.
        failure_identity_open: aliases.proof_open
            || converted.proof_open
            || !aliases.uncertain_reads.is_empty()
            || !aliases.uncertain_transfers.is_empty()
            || !aliases.unclosed_transfers.is_empty()
            || binding_identity_open
            || !uncertain_edges.is_empty(),
        withheld_positive_edge,
    }
}

struct ResultContractUseValidation {
    incompleteness: Incompleteness,
    use_count: usize,
    unguarded_use_count: Option<usize>,
    status: &'static str,
    coverage: EffectCoverage,
    uses: Vec<ValidatedResultUse>,
}

#[derive(Debug, Clone)]
struct ValidatedResultUse {
    observed: ObservedResultUse,
    guard: ResultUseGuardVerdict,
    coverage: EffectCoverage,
}

impl ResultContractUseValidation {
    fn unavailable(incompleteness: Incompleteness) -> Self {
        Self {
            incompleteness,
            ..Self::unknown(0)
        }
    }

    fn known(use_count: usize, unguarded_use_count: usize) -> Self {
        Self {
            use_count,
            unguarded_use_count: Some(unguarded_use_count),
            status: if use_count == 0 {
                "unused"
            } else if unguarded_use_count == 0 {
                "satisfied"
            } else {
                "violated"
            },
            coverage: EffectCoverage::Exhaustive,
            incompleteness: Incompleteness::Content,
            uses: Vec::new(),
        }
    }

    fn unknown(use_count: usize) -> Self {
        Self {
            use_count,
            unguarded_use_count: None,
            status: "unknown",
            coverage: EffectCoverage::Open,
            incompleteness: Incompleteness::Content,
            uses: Vec::new(),
        }
    }

    fn violated_open(use_count: usize, unguarded_use_count: usize) -> Self {
        debug_assert_ne!(unguarded_use_count, 0);
        debug_assert!(unguarded_use_count <= use_count);
        Self {
            use_count,
            unguarded_use_count: Some(unguarded_use_count),
            status: "violated",
            coverage: EffectCoverage::Open,
            incompleteness: Incompleteness::Content,
            uses: Vec::new(),
        }
    }
}

fn attach_observed_result_uses(
    mut validation: ResultContractUseValidation,
    observed: &[ObservedResultUse],
    required_uses: &[RequiredObservedResultUse],
    required_verdicts: &[ResultUseGuardVerdict],
) -> ResultContractUseValidation {
    debug_assert_eq!(required_uses.len(), required_verdicts.len());
    let verdict_by_index = required_uses
        .iter()
        .zip(required_verdicts)
        .map(|(required, verdict)| (required.observed_index, *verdict))
        .collect::<HashMap<_, _>>();
    validation.uses = observed
        .iter()
        .enumerate()
        .map(|(index, observed)| {
            let guard = match observed.applicability {
                OperationApplicability::Required => verdict_by_index
                    .get(&index)
                    .copied()
                    .unwrap_or(ResultUseGuardVerdict::Unknown),
                OperationApplicability::NotRequired => ResultUseGuardVerdict::NotApplicable,
                OperationApplicability::Unknown => ResultUseGuardVerdict::Unknown,
            };
            let coverage = if observed.applicability == OperationApplicability::Unknown
                || guard == ResultUseGuardVerdict::Unknown
                || (observed.identity_open
                    && observed.applicability == OperationApplicability::Required)
            {
                EffectCoverage::Open
            } else {
                EffectCoverage::Exhaustive
            };
            ValidatedResultUse {
                observed: observed.clone(),
                guard,
                coverage,
            }
        })
        .collect();
    // Preserve the aggregate relation's established meaning: this count is
    // every exact structured operation observed on the protected result, not
    // only the subset whose reviewed precondition requires a success guard.
    // The unguarded count remains the lower bound over required operations.
    validation.use_count = validation.uses.len();
    let unresolved_finding = validation.uses.iter().any(|result_use| {
        result_use.observed.applicability == OperationApplicability::Unknown
            || (result_use.observed.applicability == OperationApplicability::Required
                && result_use.guard == ResultUseGuardVerdict::Unknown)
    });
    if validation
        .uses
        .iter()
        .any(|result_use| result_use.coverage != EffectCoverage::Exhaustive)
    {
        validation.coverage = validation.coverage.meet(EffectCoverage::Open);
    }
    if unresolved_finding && validation.unguarded_use_count == Some(0) {
        validation.unguarded_use_count = None;
        validation.status = "unknown";
    } else if validation.coverage == EffectCoverage::Exhaustive
        && validation.unguarded_use_count == Some(0)
    {
        validation.status = if validation.uses.is_empty() {
            "unused"
        } else {
            "satisfied"
        };
    }
    validation
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OperationUseClassification {
    applicability: OperationApplicability,
    required_predicate: Option<CompiledResultPredicate>,
}

fn exact_go_unknown_selector_dual(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> bool {
    if call.declared_targets != CallableTargetResolution::Unknown {
        return false;
    }
    if call.receiver.is_none() {
        return false;
    }
    let mut function = false;
    let mut bound_method = false;
    let mut alternatives = 0usize;
    for (_, _, event) in semantics.callable_selection_events(call.id) {
        let Some(evidence) = semantics.evidence_row(event.evidence) else {
            return false;
        };
        if evidence.proof != crate::analyzer::semantic::ProofStatus::Proven
            || evidence.completeness != crate::analyzer::semantic::EvidenceCompleteness::Complete
        {
            return false;
        }
        let callable = match &event.effect {
            SemanticEffect::CallableReference { result, callable }
            | SemanticEffect::CallableCreation { result, callable }
                if *result == call.callee =>
            {
                callable
            }
            _ => continue,
        };
        alternatives = alternatives.saturating_add(1);
        if callable.targets != CallableTargetResolution::Unknown || callable.environment.is_some() {
            return false;
        }
        match (callable.kind, callable.bound_receiver) {
            (CallableReferenceKind::Function, None) if !function => function = true,
            (CallableReferenceKind::BoundMethod, Some(bound))
                if semantics.selected_receiver_matches(call.id, bound) && !bound_method =>
            {
                bound_method = true;
            }
            _ => return false,
        }
    }
    alternatives == 2 && function && bound_method
}

fn classify_result_member_operation(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    shape: Option<&crate::analyzer::usages::call_shape::CallShapeReport>,
    call: &crate::analyzer::semantic::SemanticCallSite,
    member_contracts: &[CompiledResultMemberContract],
) -> OperationUseClassification {
    let unknown = OperationUseClassification {
        applicability: OperationApplicability::Unknown,
        required_predicate: None,
    };
    let Some(shape) = shape else {
        return unknown;
    };
    let Some(receiver) = call.receiver else {
        return unknown;
    };
    let receiver_binding_is_exact = matches!(
        semantics.proven_caller_receiver_binding(call.id),
        Some(CallerReceiverBinding::Bound(bound)) if bound == receiver
    ) || exact_go_unknown_selector_dual(semantics, call);
    if !receiver_binding_is_exact {
        return unknown;
    }
    if !shape.outcome.coverage.is_exact()
        || shape.outcome.call_kind != CallKind::Method
        || shape.outcome.receiver_range.is_none()
        || shape
            .arguments
            .iter()
            .any(|argument| argument.name.is_some() || argument.spread)
        || call.arguments.iter().any(|argument| {
            !matches!(
                argument.expansion,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional)
            )
        })
    {
        return unknown;
    }
    let [group] = shape.groups.as_slice() else {
        return unknown;
    };
    if group.kind != ArgumentListKind::Ordinary
        || group.argument_count != shape.arguments.len()
        || call.arguments.len() != shape.arguments.len()
    {
        return unknown;
    }
    let Some(member) = shape.outcome.callee_name.as_deref() else {
        return unknown;
    };
    let matching = member_contracts
        .iter()
        .filter(|contract| {
            contract.member == member
                && usize::try_from(contract.parameter_count).ok() == Some(shape.arguments.len())
        })
        .collect::<Vec<_>>();
    let [contract] = matching.as_slice() else {
        return unknown;
    };
    if contract.completeness != Completeness::Complete {
        return unknown;
    }
    let Some(preconditions) = contract.preconditions.as_ref() else {
        return unknown;
    };
    if preconditions.is_empty() {
        return OperationUseClassification {
            applicability: OperationApplicability::NotRequired,
            required_predicate: None,
        };
    }
    let receiver_preconditions = preconditions
        .iter()
        .filter(|precondition| {
            matches!(
                &precondition.input,
                CompiledSummaryInput::Receiver { path: None }
            )
        })
        .collect::<Vec<_>>();
    let [receiver] = receiver_preconditions.as_slice() else {
        // Parameter-only operation requirements are not requirements on this
        // protected receiver. This first consumer intentionally stays open
        // until RQL has a typed parameter-use binding surface.
        return unknown;
    };
    if receiver.predicate != CompiledResultPredicate::NonNull {
        return unknown;
    }
    OperationUseClassification {
        applicability: OperationApplicability::Required,
        required_predicate: Some(receiver.predicate),
    }
}

fn exact_positional_call_argument<'a>(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    shape: Option<&'a crate::analyzer::usages::call_shape::CallShapeReport>,
    call: &crate::analyzer::semantic::SemanticCallSite,
    indexed: &IndexedCallArgumentUse,
) -> Option<&'a crate::analyzer::usages::call_shape::ArgumentRow> {
    let shape = shape?;
    if indexed.call != call.id
        || !indexed.range_exact
        || !indexed.expansion_exact
        || !shape.outcome.coverage.is_exact()
        || exact_semantic_call_range(semantics, call) != Some(shape.outcome.range)
        || shape
            .arguments
            .iter()
            .any(|argument| argument.name.is_some() || argument.spread)
        || call.arguments.iter().any(|argument| {
            argument.keyword.is_some()
                || !matches!(
                    argument.expansion,
                    CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                )
        })
    {
        return None;
    }
    let [group] = shape.groups.as_slice() else {
        return None;
    };
    if group.kind != ArgumentListKind::Ordinary
        || group.argument_count != shape.arguments.len()
        || call.arguments.len() != shape.arguments.len()
    {
        return None;
    }
    let argument = structured_call_argument(Some(shape), indexed)?;
    let semantic_range = indexed.semantic_range?;
    if semantic_range != argument.range
        && !(semantics.locator().language()
            == crate::analyzer::LanguageDialect::Standard(crate::analyzer::Language::Go)
            && argument.range.contains(&semantic_range))
    {
        return None;
    }
    Some(argument)
}

fn structured_call_argument<'a>(
    shape: Option<&'a crate::analyzer::usages::call_shape::CallShapeReport>,
    indexed: &IndexedCallArgumentUse,
) -> Option<&'a crate::analyzer::usages::call_shape::ArgumentRow> {
    let shape = shape?;
    let ordinal = usize::try_from(indexed.argument_ordinal).ok()?;
    let argument = shape.arguments.get(ordinal)?;
    (argument.argument_index == ordinal).then_some(argument)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CallArgumentOperationClassification {
    operation: OperationUseClassification,
    parameter_count: Option<u32>,
    parameter_ordinal: Option<u32>,
}

impl CallArgumentOperationClassification {
    const fn unknown() -> Self {
        Self {
            operation: OperationUseClassification {
                applicability: OperationApplicability::Unknown,
                required_predicate: None,
            },
            parameter_count: None,
            parameter_ordinal: None,
        }
    }
    const fn unknown_at(parameter_count: u32, parameter_ordinal: u32) -> Self {
        let mut result = Self::unknown();
        result.parameter_count = Some(parameter_count);
        result.parameter_ordinal = Some(parameter_ordinal);
        result
    }
}

/// Map one written positional argument to a formal parameter only after both
/// structural target resolution and semantic callable evaluation agree on the
/// receiver application. In particular, a Go method expression writes its
/// receiver as argument zero; `ReceiverBindingUnknown` must not let that value
/// inherit formal parameter zero's precondition.
fn exact_call_argument_parameter(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    shape: &crate::analyzer::usages::call_shape::CallShapeReport,
    call: &crate::analyzer::semantic::SemanticCallSite,
    answer: &ModeledCallTargetLookup,
) -> bool {
    match answer.call_application {
        ModeledCallApplication::PackageFunction => {
            call.receiver.is_none()
                && semantics.proven_caller_receiver_binding(call.id)
                    == Some(CallerReceiverBinding::Absent)
                && answer.arms.iter().all(|arm| !arm.key.has_receiver)
        }
        ModeledCallApplication::BoundReceiver => {
            let Some(receiver) = call.receiver else {
                return false;
            };
            shape.outcome.call_kind == CallKind::Method
                && shape.outcome.receiver_range.is_some()
                && (semantics.proven_caller_receiver_binding(call.id)
                    == Some(CallerReceiverBinding::Bound(receiver))
                    || exact_go_unknown_selector_dual(semantics, call))
                && answer.arms.iter().all(|arm| arm.key.has_receiver)
        }
        ModeledCallApplication::ReceiverBindingUnknown | ModeledCallApplication::Unknown => false,
    }
}

fn classify_call_argument_operation(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    shape: Option<&crate::analyzer::usages::call_shape::CallShapeReport>,
    call: &crate::analyzer::semantic::SemanticCallSite,
    indexed: &IndexedCallArgumentUse,
) -> CallArgumentOperationClassification {
    let unknown = CallArgumentOperationClassification::unknown();
    let Some(shape) = shape else {
        return unknown;
    };
    if exact_positional_call_argument(semantics, Some(shape), call, indexed).is_none() {
        return unknown;
    }
    let Some(answer) = cache
        .modeled_call_targets
        .read(&memo_attribution(analyzer), |targets| {
            targets
                .as_ref()
                .filter(|window| window.file == shape.outcome.file)
                .and_then(|window| window.lookups.get(&shape.outcome.site_id))
                .cloned()
        })
    else {
        return unknown;
    };
    if !exact_call_argument_parameter(semantics, shape, call, &answer) || answer.arms.is_empty() {
        return unknown;
    }
    let mut models = Vec::with_capacity(answer.arms.len());
    let mut coordinates = None;
    for arm in &answer.arms {
        let model = cache.answer_for(analyzer, &arm.key);
        let coord = match &model {
            ModelAnswer::Modeled { target, .. } => {
                let Some(mapping) = summary_argument_mapping(target, &call.arguments) else {
                    return unknown;
                };
                let Some(formal) = mapping.get(indexed.argument_ordinal as usize) else {
                    return unknown;
                };
                (target.parameter_count, *formal)
            }
            ModelAnswer::Empty | ModelAnswer::Conflict | ModelAnswer::InputUnavailable => {
                if indexed.argument_ordinal >= arm.key.parameter_count {
                    return unknown;
                }
                (arm.key.parameter_count, indexed.argument_ordinal)
            }
        };
        if coordinates.is_some_and(|previous| previous != coord) {
            return unknown;
        }
        coordinates = Some(coord);
        models.push(model);
    }
    let (parameter_count, parameter_ordinal) = coordinates.expect("nonempty arms");
    let unknown =
        CallArgumentOperationClassification::unknown_at(parameter_count, parameter_ordinal);
    if answer.coverage != ModeledCallTargetCoverage::Exhaustive {
        return unknown;
    }
    let mut common = None;
    for model in models {
        let ModelAnswer::Modeled {
            complete: true,
            preconditions: Some(preconditions),
            ..
        } = model
        else {
            return unknown;
        };
        let matching = preconditions
            .iter()
            .filter(|precondition| {
                matches!(
                    &precondition.input,
                    CompiledSummaryInput::Parameter { ordinal, path: None }
                        if *ordinal == parameter_ordinal
                )
            })
            .collect::<Vec<_>>();
        let classification = match matching.as_slice() {
            [] => OperationUseClassification {
                applicability: OperationApplicability::NotRequired,
                required_predicate: None,
            },
            [precondition] if precondition.predicate == CompiledResultPredicate::NonNull => {
                OperationUseClassification {
                    applicability: OperationApplicability::Required,
                    required_predicate: Some(precondition.predicate),
                }
            }
            // Result-use guard validation currently derives the protected
            // result's successful non-null frontier. A reviewed null
            // precondition agrees at dispatch, but proving its opposite-arm
            // guard requires a predicate-specific validation group. Keep that
            // operation open instead of labeling a non-null success guard as
            // satisfying a null entry requirement.
            [_] => return unknown,
            _ => return unknown,
        };
        match common {
            None => common = Some(classification),
            Some(common) if common == classification => {}
            Some(_) => return unknown,
        }
    }
    CallArgumentOperationClassification {
        operation: common.expect("one exhaustive modeled target was classified"),
        parameter_count: Some(parameter_count),
        parameter_ordinal: Some(parameter_ordinal),
    }
}

#[derive(Debug, Clone)]
struct ObservedResultUse {
    file: ProjectFile,
    range: Range,
    ast_id: Option<String>,
    /// Point at which the operation's reviewed precondition must hold.
    guard_point: crate::analyzer::semantic::ProgramPointId,
    /// Exact semantic value on which this operation imposes its precondition.
    subject_value: crate::analyzer::semantic::ValueId,
    /// Conservative witness from which this operation must occur before any
    /// later guard frontier. An exact zero-argument receiver read qualifies
    /// because no intervening user expression can establish the predicate.
    /// Calls with arguments stay open because an argument can do so.
    ordering_point: Option<crate::analyzer::semantic::ProgramPointId>,
    /// Exact semantic invocation for a receiver call. Program points are not
    /// call identities: more than one call may be lowered at one point.
    target_call: Option<crate::analyzer::semantic::CallSiteId>,
    /// Exact result-subject read performed while evaluating this same direct
    /// operation. It cannot be a guard for the operation, but every other
    /// subject read remains a possible guard frontier.
    own_subject_read_event: Option<usize>,
    point_id: Box<str>,
    operation_site_id: Option<String>,
    operation_site_ast_id: Option<String>,
    use_kind: ResultContractUseKind,
    timing: ResultContractUseTiming,
    applicability: OperationApplicability,
    required_predicate: Option<CompiledResultPredicate>,
    member: Option<String>,
    parameter_count: Option<u32>,
    parameter_ordinal: Option<u32>,
    identity_open: bool,
}

#[derive(Debug, Clone, Copy)]
struct RequiredObservedResultUse {
    observed_index: usize,
    guard_point: crate::analyzer::semantic::ProgramPointId,
    ordering_point: Option<crate::analyzer::semantic::ProgramPointId>,
    target_call: Option<crate::analyzer::semantic::CallSiteId>,
    identity_open: bool,
    own_subject_read_event: Option<usize>,
}

fn unique_exact_intrinsic_subject_read<'a>(
    value: crate::analyzer::semantic::ValueId,
    reads: &[(&'a crate::structural::flow_state::StateEventRow, bool)],
    non_excludable_events: &HashSet<usize>,
) -> Option<&'a crate::structural::flow_state::StateEventRow> {
    let read = unique_state_event_read(
        reads
            .iter()
            .filter(|(read, _)| read.value == value)
            .map(|(read, _)| *read),
    )?;
    (!non_excludable_events.contains(&read.event)).then_some(read)
}

fn unique_state_event_read<'a>(
    mut candidates: impl Iterator<Item = &'a crate::structural::flow_state::StateEventRow>,
) -> Option<&'a crate::structural::flow_state::StateEventRow> {
    let read = candidates.next()?;
    candidates.next().is_none().then_some(read)
}

#[derive(Clone, Copy)]
struct IntrinsicClassificationContext<'a> {
    cancellation: Option<&'a CancellationToken>,
    selected_callable: Option<&'a ModelSymbolRef>,
    selection: Option<&'a ModelProviderSelection>,
    modeled_target: Option<&'a ModeledProcedureKey>,
    result_ordinal: u32,
    semantic_model_overlay: Option<&'a SemanticModelOverlay>,
    exact_source: Option<&'a str>,
}

/// Whether positive declaration facts prove that this grammar-backed field
/// selection dereferences the pointer returned at the exact acquisition.
/// Missing or conflicting facts stay open because declaration packs may be
/// partial; a value-struct result also stays open because field access on it
/// does not carry the fallback non-null precondition.
///
/// Only a direct public field of the pointee proves the selection. The owner
/// may be unexported: the field's own visibility is checked below, and a
/// pointer to an unexported struct dereferences the same way. Go forbids a
/// field and a method with the same name on one type, so a direct field cannot be
/// shadowed even when the pack omits other members, provided the owner's
/// members are certified direct (`ModelMembersState::Exact`). A promoted field
/// stays open: no pack contract certifies that shallower owners list every
/// member, and an omitted shallower method with a pointer receiver would turn
/// the selector into a method value that does not dereference the pointer.
fn modeled_pointer_result_field(
    intrinsic: &IndexedIntrinsicUse,
    file: &ProjectFile,
    context: IntrinsicClassificationContext<'_>,
) -> bool {
    if intrinsic.kind != ResultContractUseKind::Field {
        return false;
    }
    if !context
        .modeled_target
        .is_some_and(|target| target.language == "go")
    {
        return false;
    }
    let Some(member) = intrinsic.member.as_ref().filter(|member| {
        member.language()
            == crate::analyzer::LanguageDialect::Standard(crate::analyzer::Language::Go)
            && member.path().as_path() == file.rel_path()
    }) else {
        return false;
    };
    let Some(source) = context.exact_source else {
        return false;
    };
    let span = member.anchor().span();
    let Some(field) = source.get(span.start_byte() as usize..span.end_byte() as usize) else {
        return false;
    };
    if field.is_empty() {
        return false;
    }
    let (Some(overlay), Some(callable), Some(selection)) = (
        context.semantic_model_overlay,
        context.selected_callable,
        context.selection,
    ) else {
        return false;
    };
    let uncancelled = CancellationToken::new();
    let cancellation = context.cancellation.unwrap_or(&uncancelled);
    let Ok(SelectedModelResult::Typed(TypeRef::Pointer { element: inner })) = overlay
        .selected_callable_result(
            callable,
            selection,
            context.result_ordinal as usize,
            cancellation,
        )
    else {
        return false;
    };
    let TypeRef::Declared {
        arguments,
        nullable: false,
        ..
    } = inner.as_ref()
    else {
        return false;
    };
    if !arguments.is_empty() {
        return false;
    }
    let Ok(ModelTypeOwnerAnswer::Unique { owner, declaration }) =
        overlay.model_type_owner("go", &inner, selection, cancellation)
    else {
        return false;
    };
    if declaration.kind != SemanticModelSymbolKind::Struct {
        return false;
    }
    let Ok(Some(ModelOwnerAnswer::Declared(members))) =
        overlay.model_member_declarations(&owner, selection, cancellation)
    else {
        return false;
    };
    if members.members_state != ModelMembersState::Exact {
        return false;
    }
    let mut named = members
        .members
        .iter()
        .filter(|member| member.declaration.name == field);
    let Some(member) = named.next() else {
        return false;
    };
    named.next().is_none()
        && member.declaration.kind == SemanticModelSymbolKind::Field
        && member.declaration.visibility == Visibility::Public
        && !member.declaration.is_static()
        && !member.declaration.has_receiver()
        && !member.declaration.composed_identity().ambiguous
}

fn intrinsic_result_uses_for_reads(
    index: &ResultUseIndex,
    reads: &[(&crate::structural::flow_state::StateEventRow, bool)],
    non_excludable_events: &HashSet<usize>,
    timing: ResultContractUseTiming,
    classification: IntrinsicClassificationContext<'_>,
) -> Vec<ObservedResultUse> {
    let mut values = Vec::new();
    let mut seen_values = HashSet::default();
    for (read, _) in reads {
        if seen_values.insert(read.value) {
            values.push(read.value);
        }
    }

    let mut observed = Vec::new();
    for value in values {
        let candidates = reads
            .iter()
            .filter(|(read, _)| read.value == value)
            .collect::<Vec<_>>();
        for intrinsic in index.intrinsic_uses.get(&value).into_iter().flatten() {
            let fallback = *candidates[0];
            let classification_open = intrinsic.classification_open
                && !modeled_pointer_result_field(intrinsic, &fallback.0.site.file, classification);
            // The exact base ValueId is shared by the lexical operand read
            // and this intrinsic operation. Their program points deliberately
            // differ: Go evaluates the operand before the field load or
            // dereference. Join by that structured value identity, while
            // retaining ambiguity and candidate-local uncertainty as open.
            let own_subject_read_event =
                unique_exact_intrinsic_subject_read(value, reads, non_excludable_events)
                    .map(|read| read.event);
            observed.push(ObservedResultUse {
                file: fallback.0.site.file.clone(),
                range: intrinsic.range,
                ast_id: None,
                guard_point: intrinsic.point,
                subject_value: value,
                ordering_point: Some(intrinsic.point),
                target_call: None,
                own_subject_read_event,
                point_id: intrinsic.point_id.clone(),
                operation_site_id: None,
                operation_site_ast_id: None,
                use_kind: intrinsic.kind,
                timing,
                applicability: if classification_open {
                    OperationApplicability::Unknown
                } else {
                    OperationApplicability::Required
                },
                // Dereference, field, and index operations require a non-null
                // operand. `result_success_predicate` describes acquisition
                // correlation; it is not the operation's precondition and can
                // legitimately be `null` for a different API contract.
                required_predicate: (!classification_open)
                    .then_some(CompiledResultPredicate::NonNull),
                member: None,
                parameter_count: None,
                parameter_ordinal: None,
                identity_open: candidates.iter().any(|candidate| candidate.1)
                    || !intrinsic.source_exact
                    || own_subject_read_event.is_none(),
            });
        }
    }
    observed
}

fn exact_result_member_call_shape<'a>(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &crate::analyzer::semantic::SemanticCallSite,
    call_shapes_by_range: Option<&'a ResultMemberCallShapesByRange>,
) -> Option<&'a crate::analyzer::usages::call_shape::CallShapeReport> {
    exact_semantic_call_range(semantics, call)
        .and_then(|range| call_shapes_by_range?.get(&range).and_then(Option::as_ref))
}

fn unique_exact_receiver_read<'a>(
    receiver: crate::analyzer::semantic::ValueId,
    file: &ProjectFile,
    receiver_range: Range,
    reads: &[&'a crate::structural::flow_state::StateEventRow],
) -> Option<&'a crate::structural::flow_state::StateEventRow> {
    unique_state_event_read(reads.iter().copied().filter(|read| {
        read.value == receiver && &read.site.file == file && read.site.range == receiver_range
    }))
}

fn exact_result_member_receiver_read<'a>(
    call: &crate::analyzer::semantic::SemanticCallSite,
    shape: Option<&crate::analyzer::usages::call_shape::CallShapeReport>,
    reads: &[&'a crate::structural::flow_state::StateEventRow],
) -> Option<&'a crate::structural::flow_state::StateEventRow> {
    let shape = shape?;
    if !shape.outcome.coverage.is_exact()
        || shape.outcome.call_kind != CallKind::Method
        || call.receiver.is_none()
    {
        return None;
    }
    unique_exact_receiver_read(
        call.receiver?,
        &shape.outcome.file,
        shape.outcome.receiver_range?,
        reads,
    )
}

struct ExactLocalResultAliasExpansion {
    establishments: Vec<usize>,
    closure: crate::structural::flow_state::ExactLocalValueAliasClosure,
}

/// The contract-independent half of an exact normal-result use proof.
/// Normal call-result establishments come from ResultUseIndex; callers may
/// append independently proven conversion establishments without changing the
/// alias semantics. Both contract validation and subject projection use this
/// one boundary around the flow layer's exact local-copy closure.
fn exact_local_result_alias_expansion(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_use_index: &ResultUseIndex,
    result_value: crate::analyzer::semantic::ValueId,
    additional_establishments: &[usize],
) -> ExactLocalResultAliasExpansion {
    let mut establishments = result_use_index
        .establishment_events_by_value
        .get(&result_value)
        .into_iter()
        .flatten()
        .copied()
        .filter(|event| {
            let row = derivation.event(*event);
            row.event_class == StateEventClass::Establish && row.value == result_value
        })
        .collect::<Vec<_>>();
    establishments.extend_from_slice(additional_establishments);
    establishments.sort_unstable();
    establishments.dedup();
    let closure = derivation.exact_local_value_alias_closure(procedure, &establishments);
    ExactLocalResultAliasExpansion {
        establishments,
        closure,
    }
}

fn result_member_use_for_call(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    call: &crate::analyzer::semantic::SemanticCallSite,
    call_shapes_by_range: Option<&ResultMemberCallShapesByRange>,
    member_contracts: &[CompiledResultMemberContract],
    fallback_site: &crate::structural::flow_state::StateEventSite,
    timing: ResultContractUseTiming,
    identity_open: bool,
) -> ObservedResultUse {
    let semantics = procedure.semantics();
    let exact_call_range = exact_semantic_call_range(semantics, call);
    let shape = exact_result_member_call_shape(semantics, call, call_shapes_by_range);
    let classification = classify_result_member_operation(semantics, shape, call, member_contracts);
    ObservedResultUse {
        file: fallback_site.file.clone(),
        range: shape.map_or_else(
            || exact_call_range.unwrap_or(fallback_site.range),
            |shape| shape.outcome.range,
        ),
        ast_id: match (shape, exact_call_range) {
            (Some(shape), _) => Some(shape.outcome.site_ast_id.clone()),
            (None, Some(_)) => None,
            (None, None) => fallback_site.ast_id.clone(),
        },
        guard_point: call.point,
        subject_value: call
            .receiver
            .expect("receiver result uses retain an exact semantic receiver"),
        ordering_point: Some(call.point),
        target_call: Some(call.id),
        own_subject_read_event: None,
        point_id: super::semantic::program_point_wire_id(
            &procedure
                .point_handle(call.point)
                .expect("validated procedure owns its semantic call point"),
        )
        .into(),
        operation_site_id: shape.map(|shape| shape.outcome.site_id.clone()),
        operation_site_ast_id: shape.map(|shape| shape.outcome.site_ast_id.clone()),
        use_kind: ResultContractUseKind::ReceiverCall,
        timing,
        applicability: classification.applicability,
        required_predicate: classification.required_predicate,
        member: shape.and_then(|shape| shape.outcome.callee_name.clone()),
        parameter_count: shape.and_then(|shape| u32::try_from(shape.arguments.len()).ok()),
        parameter_ordinal: None,
        identity_open,
    }
}

fn exact_result_call_argument_read<'a>(
    value: crate::analyzer::semantic::ValueId,
    file: &ProjectFile,
    range: Range,
    reads: &[&'a crate::structural::flow_state::StateEventRow],
) -> Option<&'a crate::structural::flow_state::StateEventRow> {
    let mut matching = reads
        .iter()
        .copied()
        .filter(|read| read.value == value && &read.site.file == file && read.site.range == range);
    let read = matching.next()?;
    matching.next().is_none().then_some(read)
}

#[allow(clippy::too_many_arguments)]
fn result_call_argument_use_for_call(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    call: &crate::analyzer::semantic::SemanticCallSite,
    indexed: &IndexedCallArgumentUse,
    call_shapes_by_range: Option<&ResultMemberCallShapesByRange>,
    fallback_site: &crate::structural::flow_state::StateEventSite,
    exact_read: Option<&crate::structural::flow_state::StateEventRow>,
    timing: ResultContractUseTiming,
    identity_open: bool,
) -> ObservedResultUse {
    let semantics = procedure.semantics();
    let shape = exact_result_member_call_shape(semantics, call, call_shapes_by_range);
    let structural_argument = structured_call_argument(shape, indexed);
    let classification =
        classify_call_argument_operation(analyzer, cache, semantics, shape, call, indexed);
    debug_assert_eq!(
        classification.operation.applicability == OperationApplicability::Required,
        classification.operation.required_predicate.is_some()
    );
    ObservedResultUse {
        file: shape.map_or_else(
            || fallback_site.file.clone(),
            |shape| shape.outcome.file.clone(),
        ),
        range: structural_argument.map_or(indexed.range, |argument| argument.range),
        ast_id: None,
        guard_point: call.point,
        subject_value: call.arguments[indexed.argument_ordinal as usize].value,
        ordering_point: exact_read.map(|read| read.point),
        target_call: Some(call.id),
        own_subject_read_event: exact_read.map(|read| read.event),
        point_id: super::semantic::program_point_wire_id(
            &procedure
                .point_handle(call.point)
                .expect("validated procedure owns its semantic call point"),
        )
        .into(),
        operation_site_id: shape.map(|shape| shape.outcome.site_id.clone()),
        operation_site_ast_id: shape.map(|shape| shape.outcome.site_ast_id.clone()),
        use_kind: ResultContractUseKind::CallArgument,
        timing,
        applicability: classification.operation.applicability,
        required_predicate: classification.operation.required_predicate,
        member: shape.and_then(|shape| shape.outcome.callee_name.clone()),
        parameter_count: classification.parameter_count,
        parameter_ordinal: classification.parameter_ordinal,
        identity_open,
    }
}

fn captured_callable_invocation_enumeration_is_open(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    callable: crate::analyzer::semantic::ValueId,
    target: crate::analyzer::semantic::ProcedureId,
) -> bool {
    let mut aliases = std::iter::once(callable).collect::<HashSet<_>>();
    loop {
        let mut changed = false;
        for point in semantics.points() {
            for event in &point.events {
                let (source, target) = match event.effect {
                    SemanticEffect::Assignment { target, value } => (value, target),
                    SemanticEffect::ValueFlow { source, target, .. } => (source, target),
                    _ => continue,
                };
                if aliases.contains(&source) {
                    changed |= aliases.insert(target);
                }
            }
        }
        if !changed {
            break;
        }
    }

    for call in semantics.call_sites() {
        let exact_target = matches!(
            &call.declared_targets,
            CallableTargetResolution::Proven(CallableTarget::Local(candidate))
                if *candidate == target
        );
        let may_target_callable = call
            .declared_targets
            .candidates()
            .iter()
            .any(|candidate| matches!(candidate, CallableTarget::Local(candidate) if *candidate == target));
        if (may_target_callable && !exact_target)
            || (aliases.contains(&call.callee) && !exact_target)
            || call.receiver.is_some_and(|value| aliases.contains(&value))
            || call
                .arguments
                .iter()
                .any(|argument| aliases.contains(&argument.value))
        {
            return true;
        }
    }

    if semantics.gaps().iter().any(|gap| {
        gap.impacts.contains(SemanticGapImpact::ValueFlow)
            && matches!(gap.subject, SemanticGapSubject::Value(value) if aliases.contains(&value))
    }) {
        return true;
    }

    semantics.points().iter().any(|point| {
        point.events.iter().any(|event| match event.effect {
            SemanticEffect::MemoryStore { value, .. }
            | SemanticEffect::AggregateInitializer { value, .. }
            | SemanticEffect::ValueUse { value, .. } => aliases.contains(&value),
            SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                value.is_some_and(|value| aliases.contains(&value))
            }
            SemanticEffect::AsyncSuspend { awaited, .. } => {
                awaited.is_some_and(|value| aliases.contains(&value))
            }
            SemanticEffect::CaptureBind { capture } => {
                semantics
                    .capture(capture)
                    .is_some_and(|capture| match capture.captured {
                        CaptureSource::Value(value) => aliases.contains(&value),
                        CaptureSource::Location(_) => false,
                    })
            }
            _ => false,
        })
    })
}

fn capture_observes_result_binding(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    captured: CaptureSource,
    mode: &CaptureMode,
    binding_subjects: &HashSet<crate::analyzer::semantic::ValueId>,
    storage_locations: &HashSet<crate::analyzer::semantic::MemoryLocationId>,
) -> bool {
    match captured {
        CaptureSource::Value(value) => {
            matches!(mode, CaptureMode::Value | CaptureMode::Move)
                && binding_subjects.contains(&value)
        }
        CaptureSource::Location(location) => {
            matches!(mode, CaptureMode::SharedCell | CaptureMode::MutableCell)
                && (storage_locations.contains(&location)
                    || semantics.memory_location(location).is_some_and(|location| {
                        binding_subjects
                            .iter()
                            .any(|subject| location.kind.uses_value(*subject))
                    }))
        }
    }
}

fn normalized_success_guard_edges(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    condition_read_values: &HashSet<crate::analyzer::semantic::ValueId>,
    predicate: CompiledResultPredicate,
) -> Vec<crate::analyzer::semantic::ControlEdgeHandle> {
    let mut edges = procedure
        .semantics()
        .guard_facts()
        .iter()
        .filter(|guard| {
            guard
                .subject
                .is_some_and(|value| condition_read_values.contains(&value))
        })
        .filter_map(|guard| {
            let take_true = match (predicate, guard.predicate) {
                (
                    CompiledResultPredicate::Null,
                    GuardPredicate::NullComparison { null_on_true },
                ) => null_on_true,
                (
                    CompiledResultPredicate::NonNull,
                    GuardPredicate::NullComparison { null_on_true },
                ) => !null_on_true,
                // An opaque predicate whose subject is the condition value is
                // still an exact direct Boolean decision: the typed control
                // edges retain which successor observes true and false. More
                // complex expressions name their own temporary value and do
                // not join the reviewed result identity above.
                (CompiledResultPredicate::True, GuardPredicate::Truthy { value })
                    if direct_boolean_guard_matches(
                        guard.subject,
                        &guard.predicate,
                        Some(value),
                    ) =>
                {
                    true
                }
                (CompiledResultPredicate::False, GuardPredicate::Truthy { value })
                    if direct_boolean_guard_matches(
                        guard.subject,
                        &guard.predicate,
                        Some(value),
                    ) =>
                {
                    false
                }
                (CompiledResultPredicate::True, GuardPredicate::Opaque { .. })
                    if direct_boolean_guard_matches(guard.subject, &guard.predicate, None) =>
                {
                    true
                }
                (CompiledResultPredicate::False, GuardPredicate::Opaque { .. })
                    if direct_boolean_guard_matches(guard.subject, &guard.predicate, None) =>
                {
                    false
                }
                (
                    CompiledResultPredicate::Null
                    | CompiledResultPredicate::NonNull
                    | CompiledResultPredicate::True
                    | CompiledResultPredicate::False,
                    GuardPredicate::ConstantBoolean { .. }
                    | GuardPredicate::ConstantEquality { .. }
                    | GuardPredicate::OrderedIntegerComparison { .. }
                    | GuardPredicate::OrderedFloatComparison { .. }
                    | GuardPredicate::NanComparison { .. }
                    | GuardPredicate::InstanceOf { .. }
                    | GuardPredicate::ExactClass { .. }
                    | GuardPredicate::HasMember { .. }
                    | GuardPredicate::Truthy { .. }
                    | GuardPredicate::NullComparison { .. }
                    | GuardPredicate::ValueEquality { .. }
                    | GuardPredicate::ValueOrdering { .. }
                    | GuardPredicate::Opaque { .. },
                ) => return None,
                (
                    CompiledResultPredicate::Eof
                    | CompiledResultPredicate::NonZero
                    | CompiledResultPredicate::MinusOne,
                    _,
                ) => return None,
            };
            let edge = if take_true {
                guard.true_edge
            } else {
                guard.false_edge
            }?;
            procedure.control_edge_handle(edge)
        })
        .collect::<Vec<_>>();
    edges.sort_unstable_by_key(|edge| edge.id());
    edges.dedup_by_key(|edge| edge.id());
    edges
}

fn opposite_result_predicate(predicate: CompiledResultPredicate) -> CompiledResultPredicate {
    match predicate {
        CompiledResultPredicate::Null => CompiledResultPredicate::NonNull,
        CompiledResultPredicate::NonNull => CompiledResultPredicate::Null,
        CompiledResultPredicate::True => CompiledResultPredicate::False,
        CompiledResultPredicate::False => CompiledResultPredicate::True,
        CompiledResultPredicate::Eof
        | CompiledResultPredicate::NonZero
        | CompiledResultPredicate::MinusOne => {
            unreachable!("sentinel result predicates have no Boolean opposite")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConditionalProcedureSummaryAnswer {
    Complete(Vec<CompiledConditionalResultRefinement>),
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BoundConditionalResultRefinement {
    result_ordinal: u32,
    outcome: bool,
    actual_index: usize,
    predicate: CompiledResultPredicate,
    proof_effect: CompiledPredicateProofEffect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConditionalCallSummaryAnswer {
    Complete(Vec<BoundConditionalResultRefinement>),
    Open,
}

#[derive(Debug, Clone)]
enum ConditionalGuardArmEvidence {
    Positive(crate::analyzer::semantic::ControlEdgeHandle),
    ClosedNegative(crate::analyzer::semantic::ControlEdgeHandle),
    Open,
}

#[derive(Debug, Clone)]
enum ConditionalResultConsumption {
    DirectGuard {
        true_edge: crate::analyzer::semantic::ControlEdgeHandle,
        false_edge: crate::analyzer::semantic::ControlEdgeHandle,
    },
    ProvenDiscard,
    DetachedOnly {
        consumers: Box<[crate::analyzer::semantic::CallSiteId]>,
    },
    Open,
}

#[derive(Debug, Clone)]
struct ConditionalPredicateCall {
    call: crate::analyzer::semantic::CallSiteId,
    read_point: crate::analyzer::semantic::ProgramPointId,
    // Whether the modeled condition result cannot control each reviewed use.
    // A discarded result closes every use. A result consumed only by detached
    // work closes only those uses reached through the parent's exact linear
    // continuation before any control or synchronization boundary.
    caller_control_irrelevant_for_uses: Box<[bool]>,
    positive_edges: Box<[crate::analyzer::semantic::ControlEdgeHandle]>,
    closed_negative_for_uses: Box<[bool]>,
    success_arm_confines_for_uses: Box<[bool]>,
    failure_arm_confines_for_uses: Box<[bool]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionalPredicateUseAnswer {
    Positive,
    ClosedNegative,
    Irrelevant,
    Open,
}

fn semantic_call_range(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<Range> {
    let mapping = semantics.source_mapping(call.source)?;
    Some(semantic_source_range(mapping))
}

fn exact_semantic_call_range(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<Range> {
    let mapping = semantics.source_mapping(call.source)?;
    if mapping.kind != crate::analyzer::semantic::SourceMappingKind::Exact {
        return None;
    }
    semantic_call_range(semantics, call)
}

struct ExactConditionalWrapper {
    call: crate::analyzer::semantic::CallSiteId,
    inner_parameter_to_outer_parameter: Vec<u32>,
}

fn exact_conditional_wrapper_shape(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
) -> Option<ExactConditionalWrapper> {
    let semantics = procedure.semantics();
    let [call] = semantics.call_sites() else {
        return None;
    };
    if call.receiver.is_some()
        || call.normal_continuation.target().is_none()
        || call.exceptional_continuation.target().is_none()
        || !call.normal_results.is_empty()
        || call.result.is_none()
        || !semantics.guard_facts().is_empty()
        || !semantics.captures().is_empty()
        || !semantics.allocations().is_empty()
    {
        return None;
    }

    let mut parameters = semantics
        .values()
        .iter()
        .filter_map(|value| match &value.kind {
            SemanticValueKind::Parameter {
                ordinal,
                multiplicity,
                ..
            } if *multiplicity == crate::analyzer::semantic::FormalMultiplicity::One => {
                Some((*ordinal, value.id))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if semantics.values().iter().any(|value| {
        matches!(
            &value.kind,
            SemanticValueKind::Parameter {
                multiplicity: crate::analyzer::semantic::FormalMultiplicity::Rest(_),
                ..
            } | SemanticValueKind::Receiver { .. }
        )
    }) {
        return None;
    }
    parameters.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    if parameters.len() != call.arguments.len()
        || parameters
            .iter()
            .enumerate()
            .any(|(index, (ordinal, _))| *ordinal as usize != index)
    {
        return None;
    }
    let parameter_by_value = parameters
        .iter()
        .map(|(ordinal, value)| (*value, *ordinal))
        .collect::<HashMap<_, _>>();
    let parameter_flows = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .filter_map(|event| match event.effect {
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Parameter,
                source,
                target,
            } => Some((source, target)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut inner_parameter_to_outer_parameter = Vec::with_capacity(call.arguments.len());
    let mut used_outer_parameters = HashSet::default();
    let mut used_parameter_flows = HashSet::default();
    for argument in &call.arguments {
        if !matches!(
            argument.expansion,
            CallArgumentExpansion::Direct(ArgumentDomain::Positional)
        ) {
            return None;
        }
        let direct_outer = parameter_by_value.get(&argument.value).copied();
        let flowed_outer = parameter_flows
            .iter()
            .filter(|(_, target)| *target == argument.value)
            .filter_map(|(source, target)| {
                parameter_by_value
                    .get(source)
                    .copied()
                    .map(|outer| (outer, (*source, *target)))
            })
            .collect::<Vec<_>>();
        let (outer, flow) = match (direct_outer, flowed_outer.as_slice()) {
            (Some(outer), []) => (outer, None),
            (None, [(outer, flow)]) => (*outer, Some(*flow)),
            _ => return None,
        };
        if !used_outer_parameters.insert(outer) {
            return None;
        }
        if let Some(flow) = flow {
            used_parameter_flows.insert(flow);
        }
        inner_parameter_to_outer_parameter.push(outer);
    }
    if used_outer_parameters.len() != parameters.len()
        || used_parameter_flows.len() != parameter_flows.len()
    {
        return None;
    }

    let returns = semantics
        .points()
        .iter()
        .flat_map(|point| {
            point
                .events
                .iter()
                .filter_map(move |event| match event.effect {
                    SemanticEffect::ProcedureReturn { value } => Some((point.id, value)),
                    _ => None,
                })
        })
        .collect::<Vec<_>>();
    let [(return_point, Some(return_value))] = returns.as_slice() else {
        return None;
    };
    let return_flows = semantics
        .points()
        .iter()
        .flat_map(|point| {
            point
                .events
                .iter()
                .filter_map(move |event| match event.effect {
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } if matches!(
                        kind,
                        ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. }
                    ) =>
                    {
                        Some((point.id, kind, source, target))
                    }
                    _ => None,
                })
        })
        .collect::<Vec<_>>();
    let [(flow_point, ValueFlowKind::Return, source, target)] = return_flows.as_slice() else {
        return None;
    };
    if flow_point != return_point
        || *source != call.result?
        || target != return_value
        || !exact_tail_normal_path(semantics, call, *return_point)
    {
        return None;
    }

    let allowed_gaps = semantics
        .gaps()
        .iter()
        .filter(|gap| {
            (gap.capability == SemanticCapability::CallableReferences
                && gap.subject == SemanticGapSubject::Value(call.callee))
                || (gap.capability == SemanticCapability::Calls
                    && gap.subject == SemanticGapSubject::CallSite(call.id))
        })
        .map(|gap| gap.id)
        .collect::<HashSet<_>>();
    if allowed_gaps.len() != semantics.gaps().len() {
        return None;
    }
    let pure = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .all(|event| match &event.effect {
            SemanticEffect::Entry
            | SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit => true,
            SemanticEffect::CallableReference { result, callable } => {
                *result == call.callee && callable.bound_receiver.is_none()
            }
            SemanticEffect::Invoke { call_site }
            | SemanticEffect::CallContinuation { call_site, .. } => *call_site == call.id,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Field,
                result,
                ..
            } => *result == call.callee,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Return,
                source,
                target,
            } => {
                *source == call.result.expect("wrapper has one result") && *target == *return_value
            }
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Parameter,
                source,
                target,
            } => used_parameter_flows.contains(&(*source, *target)),
            SemanticEffect::ProcedureReturn { value } => *value == Some(*return_value),
            SemanticEffect::Gap { gap } => allowed_gaps.contains(gap),
            SemanticEffect::Assignment { .. }
            | SemanticEffect::ValueFlow { .. }
            | SemanticEffect::ValueUse { .. }
            | SemanticEffect::Allocation { .. }
            | SemanticEffect::MemoryLoad { .. }
            | SemanticEffect::MemoryStore { .. }
            | SemanticEffect::AggregateInitializer { .. }
            | SemanticEffect::Synchronization { .. }
            | SemanticEffect::CallableCreation { .. }
            | SemanticEffect::CaptureBind { .. }
            | SemanticEffect::Throw { .. }
            | SemanticEffect::AsyncSuspend { .. }
            | SemanticEffect::MemoryInterference
            | SemanticEffect::AsyncResume { .. } => false,
        });
    if !pure
        || semantics.control_edges().iter().any(|edge| {
            !matches!(
                edge.kind,
                crate::analyzer::semantic::ControlEdgeKind::Normal
                    | crate::analyzer::semantic::ControlEdgeKind::Exceptional
            )
        })
    {
        return None;
    }

    Some(ExactConditionalWrapper {
        call: call.id,
        inner_parameter_to_outer_parameter,
    })
}

fn exact_tail_normal_path(
    semantics: &crate::analyzer::semantic::ProcedureSemantics,
    call: &crate::analyzer::semantic::SemanticCallSite,
    return_point: crate::analyzer::semantic::ProgramPointId,
) -> bool {
    let Some(normal_point) = call.normal_continuation.target() else {
        return false;
    };
    if normal_point == return_point {
        return true;
    }
    let Some(point) = semantics.point(normal_point) else {
        return false;
    };
    let [event] = point.events.as_ref() else {
        return false;
    };
    if !matches!(
        event.effect,
        SemanticEffect::CallContinuation {
            call_site,
            kind: crate::analyzer::semantic::CallContinuationKind::Normal,
        } if call_site == call.id
    ) {
        return false;
    }
    let successors = semantics.successor_edges(normal_point).collect::<Vec<_>>();
    matches!(
        successors.as_slice(),
        [(_, edge)]
            if edge.kind == crate::analyzer::semantic::ControlEdgeKind::Normal
                && edge.target_point == return_point
    )
}

fn map_conditional_wrapper_refinements(
    refinements: Vec<BoundConditionalResultRefinement>,
    wrapper: &ExactConditionalWrapper,
) -> Option<Vec<CompiledConditionalResultRefinement>> {
    let mut mapped = refinements
        .into_iter()
        .map(|refinement| {
            if refinement.result_ordinal != 0 {
                return None;
            }
            Some(CompiledConditionalResultRefinement {
                result_ordinal: 0,
                outcome: refinement.outcome,
                parameter_ordinal: *wrapper
                    .inner_parameter_to_outer_parameter
                    .get(refinement.actual_index)?,
                predicate: refinement.predicate,
                proof_effect: refinement.proof_effect,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    mapped.sort();
    mapped.dedup();
    Some(mapped)
}

fn conditional_summary_for_workspace_procedure(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    unit: &CodeUnit,
    depth: usize,
) -> ConditionalProcedureSummaryAnswer {
    if depth >= MAX_CONDITIONAL_WRAPPER_DEPTH {
        return ConditionalProcedureSummaryAnswer::Open;
    }
    let key = (unit.clone(), MAX_CONDITIONAL_WRAPPER_DEPTH - depth);
    if let Some(answer) = cache
        .conditional_wrapper_answers
        .read(&memo_attribution(analyzer), |answers| {
            answers.get(&key).cloned()
        })
    {
        return answer;
    }
    if !cache.conditional_wrapper_visiting.insert(unit.clone()) {
        return ConditionalProcedureSummaryAnswer::Open;
    }
    let (answer, stopped) =
        crate::analyzer::i_analyzer::capture_provider_stop_during(analyzer, || {
            (|| {
                let range = analyzer
                    .ranges_of(unit)
                    .into_iter()
                    .min_by_key(primary_range_key)?;
                let declaration = DeclarationValue::new(unit.clone(), range);
                let procedure = semantic.unique_procedure_of_declaration(&declaration)?;
                let semantics = procedure.semantics();
                let traversal_steps = semantics
                    .values()
                    .len()
                    .saturating_add(semantics.allocations().len())
                    .saturating_add(semantics.memory_locations().len())
                    .saturating_add(semantics.captures().len())
                    .saturating_add(semantics.call_sites().len())
                    .saturating_add(semantics.source_mappings().len())
                    .saturating_add(semantics.gaps().len())
                    .saturating_add(semantics.control_edges().len())
                    .saturating_add(semantics.guard_facts().len())
                    .saturating_add(semantics.points().len())
                    .saturating_add(
                        semantics
                            .points()
                            .iter()
                            .map(|point| point.events.len())
                            .sum::<usize>(),
                    );
                if !semantic.charge_consumer_traversal(
                    unit.source(),
                    traversal_steps,
                    "conditional wrapper composition",
                ) {
                    return None;
                }
                let wrapper = exact_conditional_wrapper_shape(&procedure)?;
                let call = procedure.semantics().call_site(wrapper.call)?;
                let range = exact_semantic_call_range(procedure.semantics(), call)?;
                let inner = conditional_summary_for_call(
                    analyzer,
                    semantic,
                    cache,
                    unit.source(),
                    range,
                    call,
                    depth.saturating_add(1),
                );
                let ConditionalCallSummaryAnswer::Complete(refinements) = inner else {
                    return None;
                };
                map_conditional_wrapper_refinements(refinements, &wrapper)
                    .map(ConditionalProcedureSummaryAnswer::Complete)
            })()
            .unwrap_or(ConditionalProcedureSummaryAnswer::Open)
        });
    cache.conditional_wrapper_visiting.remove(unit);
    if !stopped {
        cache
            .conditional_wrapper_answers
            .read_mut(&memo_attribution(analyzer), |answers| {
                answers.insert(key, answer.clone())
            });
    }
    answer
}

fn conditional_summary_for_call(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    file: &ProjectFile,
    range: Range,
    call: &crate::analyzer::semantic::SemanticCallSite,
    depth: usize,
) -> ConditionalCallSummaryAnswer {
    let (answer, _dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, file, range);
    if answer.arms.is_empty()
        || matches!(
            answer.outcome,
            "ambiguous" | "cancelled" | "exceeded_budget" | "unsupported" | "unproven"
        )
    {
        return ConditionalCallSummaryAnswer::Open;
    }
    let mut common: Option<Vec<BoundConditionalResultRefinement>> = None;
    let mut every_arm_closes_residual = true;
    for arm in &answer.arms {
        if arm.proof != DispatchProof::Proven
            || arm
                .unmaterialized_target
                .as_ref()
                .is_some_and(|t| t.receiver_is_first_argument())
        {
            return ConditionalCallSummaryAnswer::Open;
        }
        let key = match &arm.target_unit {
            Some(unit) => {
                if arm.completeness != DispatchCompleteness::Complete {
                    return ConditionalCallSummaryAnswer::Open;
                }
                cache.key_for(analyzer, unit)
            }
            None => arm
                .unmaterialized_target
                .as_ref()
                .and_then(external_modeled_key),
        };
        let model = key.as_ref().map(|key| cache.answer_for(analyzer, key));
        let (refinements, closes_residual) = match model {
            Some(ModelAnswer::Modeled {
                complete: true,
                target,
                covers_overrides,
                conditional_result_refinements,
                ..
            }) => {
                let Some(key) = key.as_ref() else {
                    return ConditionalCallSummaryAnswer::Open;
                };
                let implicit_receiver = arm
                    .unmaterialized_target
                    .as_ref()
                    .is_some_and(|t| t.implicit_receiver);
                if (target.has_receiver && !implicit_receiver)
                    || (arm.target_unit.is_none()
                        && !covers_overrides
                        && target_needs_override_claim(key.has_receiver, false))
                {
                    return ConditionalCallSummaryAnswer::Open;
                }
                let Some(mapping) = summary_argument_mapping(&target, &call.arguments) else {
                    return ConditionalCallSummaryAnswer::Open;
                };
                let bound = conditional_result_refinements
                    .into_iter()
                    .filter_map(|r| {
                        let FormalActualBinding::Unique(actual_index) =
                            formal_actual(&mapping, r.parameter_ordinal)
                        else {
                            return None;
                        };
                        Some(BoundConditionalResultRefinement {
                            result_ordinal: r.result_ordinal,
                            outcome: r.outcome,
                            actual_index,
                            predicate: r.predicate,
                            proof_effect: r.proof_effect,
                        })
                    })
                    .collect();
                (bound, arm.target_unit.is_none() && !key.has_receiver)
            }
            Some(ModelAnswer::Empty) | None if arm.target_unit.is_some() => {
                if call.arguments.iter().any(|a| {
                    a.keyword.is_some()
                        || !matches!(
                            a.expansion,
                            CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                        )
                }) {
                    return ConditionalCallSummaryAnswer::Open;
                }
                let Some(unit) = arm.target_unit.as_ref() else {
                    return ConditionalCallSummaryAnswer::Open;
                };
                let ConditionalProcedureSummaryAnswer::Complete(refinements) =
                    conditional_summary_for_workspace_procedure(
                        analyzer, semantic, cache, unit, depth,
                    )
                else {
                    return ConditionalCallSummaryAnswer::Open;
                };
                let bound = refinements
                    .into_iter()
                    .filter_map(|r| {
                        let actual_index = r.parameter_ordinal as usize;
                        (actual_index < call.arguments.len()).then_some(
                            BoundConditionalResultRefinement {
                                result_ordinal: r.result_ordinal,
                                outcome: r.outcome,
                                actual_index,
                                predicate: r.predicate,
                                proof_effect: r.proof_effect,
                            },
                        )
                    })
                    .collect();
                (bound, false)
            }
            _ => return ConditionalCallSummaryAnswer::Open,
        };
        every_arm_closes_residual &= closes_residual;
        match &mut common {
            None => common = Some(refinements),
            Some(common) => common.retain(|r| refinements.contains(r)),
        }
    }
    let exhaustive = answer.coverage == crate::analyzer::semantic::CandidateCoverage::Exhaustive
        || (answer.coverage == crate::analyzer::semantic::CandidateCoverage::Open
            && residual_discharged(
                &answer,
                &answer.unnamed_boundaries,
                every_arm_closes_residual,
            ));
    if exhaustive {
        ConditionalCallSummaryAnswer::Complete(common.unwrap_or_default())
    } else {
        ConditionalCallSummaryAnswer::Open
    }
}

fn direct_boolean_guard_edges(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    result: crate::analyzer::semantic::ValueId,
) -> Option<(
    crate::analyzer::semantic::ControlEdgeHandle,
    crate::analyzer::semantic::ControlEdgeHandle,
)> {
    let guards = procedure
        .semantics()
        .guard_facts()
        .iter()
        .filter(|guard| direct_boolean_guard_matches(guard.subject, &guard.predicate, Some(result)))
        .collect::<Vec<_>>();
    let [guard] = guards.as_slice() else {
        return None;
    };
    let true_edge = procedure.control_edge_handle(guard.true_edge?)?;
    let false_edge = procedure.control_edge_handle(guard.false_edge?)?;
    Some((true_edge, false_edge))
}

fn direct_boolean_guard_matches(
    subject: Option<crate::analyzer::semantic::ValueId>,
    predicate: &GuardPredicate,
    expected_subject: Option<crate::analyzer::semantic::ValueId>,
) -> bool {
    if expected_subject.is_some_and(|expected| subject != Some(expected)) {
        return false;
    }
    match predicate {
        GuardPredicate::Truthy { value } => {
            subject == Some(*value) && expected_subject.is_none_or(|expected| expected == *value)
        }
        GuardPredicate::Opaque { .. } => subject.is_some(),
        _ => false,
    }
}

fn conditional_result_consumption(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    call: &crate::analyzer::semantic::SemanticCallSite,
    result: crate::analyzer::semantic::ValueId,
) -> ConditionalResultConsumption {
    if let Some((true_edge, false_edge)) = direct_boolean_guard_edges(procedure, result) {
        return ConditionalResultConsumption::DirectGuard {
            true_edge,
            false_edge,
        };
    }

    let Some(_origin) = call.normal_continuation.target() else {
        return ConditionalResultConsumption::Open;
    };
    if !derivation.result_observation_account_is_available(procedure) {
        return ConditionalResultConsumption::Open;
    }

    let semantics = procedure.semantics();
    let Some(result_span) = semantics
        .value(result)
        .and_then(|value| semantics.source_mapping(value.source))
        .map(|mapping| mapping.locator.anchor().span())
    else {
        return ConditionalResultConsumption::Open;
    };
    let gap_encloses_result = |gap: &crate::analyzer::semantic::SemanticGap| {
        semantics.source_mapping(gap.source).is_none_or(|mapping| {
            let gap_span = mapping.locator.anchor().span();
            gap_span.start_byte() <= result_span.start_byte()
                && gap_span.end_byte() >= result_span.end_byte()
        })
    };
    let call_consumers = semantics
        .call_sites()
        .iter()
        .filter(|candidate| {
            candidate.callee == result
                || candidate.receiver == Some(result)
                || candidate
                    .arguments
                    .iter()
                    .any(|argument| argument.value == result)
        })
        .collect::<Vec<_>>();
    let guard_consumes = semantics
        .guard_facts()
        .iter()
        .any(|guard| guard.subject == Some(result));
    let capture_consumes = semantics.captures().iter().any(|capture| {
        capture.callable == result
            || match capture.captured {
                CaptureSource::Value(value) => value == result,
                CaptureSource::Location(location) => semantics
                    .memory_location(location)
                    .is_some_and(|location| location.kind.uses_value(result)),
            }
    });
    let effect_consumes = semantics.points().iter().any(|point| {
        point.events.iter().any(|event| match &event.effect {
            SemanticEffect::Assignment { value, .. }
            | SemanticEffect::ValueFlow { source: value, .. }
            | SemanticEffect::ValueUse { value, .. } => *value == result,
            SemanticEffect::MemoryStore {
                location, value, ..
            } => {
                *value == result
                    || semantics
                        .memory_location(*location)
                        .is_some_and(|location| location.kind.uses_value(result))
            }
            SemanticEffect::MemoryLoad { location, .. } => semantics
                .memory_location(*location)
                .is_some_and(|location| location.kind.uses_value(result)),
            SemanticEffect::Synchronization {
                subject, payload, ..
            } => {
                *subject == result
                    || matches!(
                        payload,
                        Some(SynchronizationPayload::Send { value, .. }) if *value == result
                    )
            }
            SemanticEffect::AggregateInitializer {
                aggregate, value, ..
            } => *aggregate == result || *value == result,
            SemanticEffect::CallableCreation { callable, .. }
            | SemanticEffect::CallableReference { callable, .. } => {
                callable.bound_receiver == Some(result)
            }
            SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                *value == Some(result)
            }
            SemanticEffect::AsyncSuspend { awaited, .. } => *awaited == Some(result),
            SemanticEffect::Entry
            | SemanticEffect::MemoryInterference
            | SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit
            | SemanticEffect::Allocation { .. }
            | SemanticEffect::CaptureBind { .. }
            | SemanticEffect::Invoke { .. }
            | SemanticEffect::CallContinuation { .. }
            | SemanticEffect::AsyncResume { .. }
            | SemanticEffect::Gap { .. } => false,
        })
    });
    let gap_consumes = semantics.gaps().iter().any(|gap| {
        if !gap.impacts.contains(SemanticGapImpact::ValueFlow)
            || matches!(
                gap.control_flow_discharge(),
                SemanticGapDischarge::RetainedEvaluationOrder
                    | SemanticGapDischarge::RetainedControlTopology
                    | SemanticGapDischarge::NonRejoiningExceptionalExit
            )
        {
            return false;
        }
        match gap.subject {
            SemanticGapSubject::Value(value) => value == result,
            SemanticGapSubject::CleanupOwners(_) => gap
                .subject
                .contains_value(semantics.cleanup_chains(), result),
            SemanticGapSubject::MemoryLocation(location) => semantics
                .memory_location(location)
                .is_some_and(|location| location.kind.uses_value(result)),
            SemanticGapSubject::Capture(capture) => {
                semantics
                    .capture(capture)
                    .is_some_and(|capture| match capture.captured {
                        CaptureSource::Value(value) => value == result,
                        CaptureSource::Location(location) => semantics
                            .memory_location(location)
                            .is_some_and(|location| location.kind.uses_value(result)),
                    })
            }
            // An unscoped gap can hide consumption of this ephemeral result
            // only inside the same structured source evaluation. A later
            // unrelated statement cannot recover an unbound value. Requiring
            // the exact result span to be nested in the gap keeps unsupported
            // parent expressions open without letting a later capture or
            // spawn contaminate an already-discarded boolean.
            SemanticGapSubject::FutureConstruction
            | SemanticGapSubject::FutureActivation
            | SemanticGapSubject::Procedure
            | SemanticGapSubject::Point => gap_encloses_result(gap),
            SemanticGapSubject::CallSite(_)
            | SemanticGapSubject::CallContinuation { .. }
            | SemanticGapSubject::AsyncContinuation { .. } => false,
        }
    });
    if call_consumers
        .iter()
        .any(|consumer| consumer.invocation_mode == CallInvocationMode::Ordinary)
        || guard_consumes
        || capture_consumes
        || effect_consumes
        || gap_consumes
    {
        ConditionalResultConsumption::Open
    } else if !call_consumers.is_empty() {
        ConditionalResultConsumption::DetachedOnly {
            consumers: call_consumers
                .into_iter()
                .map(|consumer| consumer.id)
                .collect(),
        }
    } else {
        ConditionalResultConsumption::ProvenDiscard
    }
}

fn detached_consumers_are_irrelevant_for_uses(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_establishments: &[crate::analyzer::semantic::ProgramPointId],
    consumers: &[crate::analyzer::semantic::CallSiteId],
    use_points: &[Option<crate::analyzer::semantic::ProgramPointId>],
) -> Box<[bool]> {
    let mut consumers = consumers.to_vec();
    consumers.sort_unstable();
    consumers.dedup();
    let Some(handles) = consumers
        .iter()
        .copied()
        .map(|consumer| procedure.call_site_handle(consumer))
        .collect::<Option<Vec<_>>>()
    else {
        return vec![false; use_points.len()].into_boxed_slice();
    };
    let present = use_points
        .iter()
        .enumerate()
        .filter_map(|(index, point)| point.map(|point| (index, point)))
        .collect::<Vec<_>>();
    let points = present.iter().map(|(_, point)| *point).collect::<Vec<_>>();
    let Some(reached) = derivation.detached_consumers_cannot_gate_result_uses(
        procedure,
        result_establishments,
        &handles,
        &points,
    ) else {
        return vec![false; use_points.len()].into_boxed_slice();
    };
    let mut answers = vec![false; use_points.len()];
    for ((index, _), reached) in present.into_iter().zip(reached) {
        answers[index] = reached;
    }
    answers.into_boxed_slice()
}

fn is_direct_bindable_argument(argument: &crate::analyzer::semantic::SemanticCallArgument) -> bool {
    matches!(
        argument.expansion,
        CallArgumentExpansion::Direct(
            ArgumentDomain::Positional
                | ArgumentDomain::Keyword
                | ArgumentDomain::PositionalOrKeyword
        )
    )
}

fn conditional_guard_arm(
    call: &crate::analyzer::semantic::SemanticCallSite,
    refinements: &[BoundConditionalResultRefinement],
    result_consumptions: &HashMap<crate::analyzer::semantic::ValueId, ConditionalResultConsumption>,
    exact_condition_values: &HashSet<crate::analyzer::semantic::ValueId>,
    predicate: CompiledResultPredicate,
    outcome: bool,
) -> ConditionalGuardArmEvidence {
    let applicable = refinements
        .iter()
        .filter(|refinement| refinement.outcome == outcome && refinement.predicate == predicate)
        .filter(|refinement| {
            call.arguments
                .get(refinement.actual_index)
                .is_some_and(|argument| {
                    is_direct_bindable_argument(argument)
                        && exact_condition_values.contains(&argument.value)
                })
        })
        .collect::<Vec<_>>();
    let [refinement] = applicable.as_slice() else {
        return ConditionalGuardArmEvidence::Open;
    };
    let Some(result) = call.normal_result(refinement.result_ordinal as usize) else {
        return ConditionalGuardArmEvidence::Open;
    };
    let Some(ConditionalResultConsumption::DirectGuard {
        true_edge,
        false_edge,
    }) = result_consumptions.get(&result)
    else {
        return ConditionalGuardArmEvidence::Open;
    };
    let edge = if outcome {
        true_edge.clone()
    } else {
        false_edge.clone()
    };
    match refinement.proof_effect {
        CompiledPredicateProofEffect::Establishes => ConditionalGuardArmEvidence::Positive(edge),
        CompiledPredicateProofEffect::DoesNotEstablish => {
            ConditionalGuardArmEvidence::ClosedNegative(edge)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn conditional_predicate_calls(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    file: &ProjectFile,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_establishments: &[crate::analyzer::semantic::ProgramPointId],
    use_points: &[crate::analyzer::semantic::ProgramPointId],
    use_ordering_points: &[Option<crate::analyzer::semantic::ProgramPointId>],
    condition_candidate_success_edges: &[crate::analyzer::semantic::ControlEdgeHandle],
    condition_failure_edges: &[crate::analyzer::semantic::ControlEdgeHandle],
    normal_return_calls: &[CallSiteHandle],
    candidate_condition_values: &HashSet<crate::analyzer::semantic::ValueId>,
    modelable_condition_values: &HashSet<crate::analyzer::semantic::ValueId>,
    predicate: CompiledResultPredicate,
) -> Vec<ConditionalPredicateCall> {
    let semantics = procedure.semantics();
    let mut candidates = Vec::new();
    // Raw exact reads enumerate every call that could validate the condition,
    // including void or otherwise unmodeled consumers. Only the independently
    // identity-closed subset can bind an authored refinement. This keeps an
    // address escape or another open consumer visible without globally
    // disqualifying a separate exact modeled call.
    for call in semantics.call_sites() {
        if !call
            .arguments
            .iter()
            .any(|argument| candidate_condition_values.contains(&argument.value))
        {
            continue;
        }
        let exact_condition_argument = call.arguments.iter().any(|argument| {
            is_direct_bindable_argument(argument)
                && candidate_condition_values.contains(&argument.value)
        });
        let exact_modelable_condition_argument = call.arguments.iter().any(|argument| {
            matches!(
                argument.expansion,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional)
            ) && modelable_condition_values.contains(&argument.value)
        });
        // Detached completion cannot itself gate the parent, but the child may
        // communicate back through shared state. Close only uses reached by the
        // parent's exact linear continuation before any control or
        // synchronization boundary; every other use remains an open candidate.
        if call.invocation_mode != CallInvocationMode::Ordinary {
            candidates.push(ConditionalPredicateCall {
                call: call.id,
                read_point: call.point,
                caller_control_irrelevant_for_uses: detached_consumers_are_irrelevant_for_uses(
                    procedure,
                    derivation,
                    result_establishments,
                    &[call.id],
                    use_ordering_points,
                ),
                positive_edges: Box::new([]),
                closed_negative_for_uses: vec![false; use_points.len()].into_boxed_slice(),
                success_arm_confines_for_uses: vec![false; use_points.len()].into_boxed_slice(),
                failure_arm_confines_for_uses: vec![false; use_points.len()].into_boxed_slice(),
            });
            continue;
        }
        // An unmodeled consumer reached only through the contract's exact
        // failure arm cannot make that already-failing arm a success proof.
        // A consumer confined to the success arm is already redundant and
        // cannot validate a separate failure path after the arms rejoin.
        // Keep authored conditional and normal-return positives separate;
        // either can still satisfy a later use through its own control edge.
        let modeled_normal_return = normal_return_calls
            .iter()
            .any(|candidate| candidate.id() == call.id);
        let arm_confinement_for_uses =
            |edges: &[crate::analyzer::semantic::ControlEdgeHandle]| {
                if !exact_modelable_condition_argument || edges.is_empty() {
                    return vec![false; use_points.len()].into_boxed_slice();
                }
                derivation
                    .any_guard_arm_confines_candidate_for_result_uses(
                        procedure,
                        result_establishments,
                        edges,
                        call.point,
                        use_points,
                    )
                    .unwrap_or_else(|| vec![false; use_points.len()].into_boxed_slice())
            };
        let success_arm_confines_for_uses =
            arm_confinement_for_uses(condition_candidate_success_edges);
        // A modeled normal-return refinement on this exact call may combine
        // with the bypassing success arm even when neither continuation alone
        // dominates a joined use. We do not prove collective vertex cuts, so
        // keep that candidate open rather than failure-closing it.
        let failure_arm_confines_for_uses = if modeled_normal_return {
            vec![false; use_points.len()].into_boxed_slice()
        } else {
            arm_confinement_for_uses(condition_failure_edges)
        };
        let Some(range) = exact_semantic_call_range(semantics, call) else {
            candidates.push(ConditionalPredicateCall {
                call: call.id,
                read_point: call.point,
                caller_control_irrelevant_for_uses: vec![false; use_points.len()]
                    .into_boxed_slice(),
                positive_edges: Box::new([]),
                closed_negative_for_uses: vec![false; use_points.len()].into_boxed_slice(),
                success_arm_confines_for_uses,
                failure_arm_confines_for_uses,
            });
            continue;
        };
        let summary = if exact_condition_argument && call.receiver.is_none() {
            conditional_summary_for_call(analyzer, semantic, cache, file, range, call, 0)
        } else {
            ConditionalCallSummaryAnswer::Open
        };
        let (true_arm, false_arm) = match summary {
            ConditionalCallSummaryAnswer::Complete(refinements) => {
                let modeled_results = refinements
                    .iter()
                    .filter(|refinement| refinement.predicate == predicate)
                    .filter(|refinement| {
                        call.arguments
                            .get(refinement.actual_index)
                            .is_some_and(|argument| {
                                is_direct_bindable_argument(argument)
                                    && modelable_condition_values.contains(&argument.value)
                            })
                    })
                    .filter_map(|refinement| call.normal_result(refinement.result_ordinal as usize))
                    .collect::<HashSet<_>>();
                let result_consumptions = modeled_results
                    .iter()
                    .map(|result| {
                        (
                            *result,
                            conditional_result_consumption(procedure, derivation, call, *result),
                        )
                    })
                    .collect::<HashMap<_, _>>();
                let results_have_no_direct_caller_control = !modeled_results.is_empty()
                    && result_consumptions.values().all(|consumption| {
                        matches!(
                            consumption,
                            ConditionalResultConsumption::ProvenDiscard
                                | ConditionalResultConsumption::DetachedOnly { .. }
                        )
                    });
                if results_have_no_direct_caller_control {
                    let detached_consumers = result_consumptions
                        .values()
                        .filter_map(|consumption| match consumption {
                            ConditionalResultConsumption::DetachedOnly { consumers } => {
                                Some(consumers.as_ref())
                            }
                            ConditionalResultConsumption::DirectGuard { .. }
                            | ConditionalResultConsumption::ProvenDiscard
                            | ConditionalResultConsumption::Open => None,
                        })
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>();
                    let caller_control_irrelevant_for_uses = if detached_consumers.is_empty() {
                        vec![true; use_points.len()].into_boxed_slice()
                    } else {
                        detached_consumers_are_irrelevant_for_uses(
                            procedure,
                            derivation,
                            result_establishments,
                            &detached_consumers,
                            use_ordering_points,
                        )
                    };
                    candidates.push(ConditionalPredicateCall {
                        call: call.id,
                        read_point: call.point,
                        caller_control_irrelevant_for_uses,
                        positive_edges: Box::new([]),
                        closed_negative_for_uses: vec![false; use_points.len()].into_boxed_slice(),
                        success_arm_confines_for_uses,
                        failure_arm_confines_for_uses,
                    });
                    continue;
                }
                (
                    conditional_guard_arm(
                        call,
                        &refinements,
                        &result_consumptions,
                        modelable_condition_values,
                        predicate,
                        true,
                    ),
                    conditional_guard_arm(
                        call,
                        &refinements,
                        &result_consumptions,
                        modelable_condition_values,
                        predicate,
                        false,
                    ),
                )
            }
            ConditionalCallSummaryAnswer::Open => (
                ConditionalGuardArmEvidence::Open,
                ConditionalGuardArmEvidence::Open,
            ),
        };
        let arms = [true_arm, false_arm];
        let positive_edges = arms
            .iter()
            .filter_map(|arm| match arm {
                ConditionalGuardArmEvidence::Positive(edge) => Some(edge.clone()),
                ConditionalGuardArmEvidence::ClosedNegative(_)
                | ConditionalGuardArmEvidence::Open => None,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let closed_negative_edges =
            arms.iter()
                .filter_map(|arm| match arm {
                    ConditionalGuardArmEvidence::ClosedNegative(edge) => Some(edge.clone()),
                    ConditionalGuardArmEvidence::Positive(_)
                    | ConditionalGuardArmEvidence::Open => None,
                })
                .collect::<Vec<_>>();
        let closed_negative_for_uses = if closed_negative_edges.is_empty() {
            vec![false; use_points.len()].into_boxed_slice()
        } else {
            derivation
                .any_guard_arm_confines_result_uses_for_negative_evidence(
                    procedure,
                    result_establishments,
                    &closed_negative_edges,
                    use_points,
                )
                .unwrap_or_else(|| vec![false; use_points.len()].into_boxed_slice())
        };
        candidates.push(ConditionalPredicateCall {
            call: call.id,
            read_point: call.point,
            caller_control_irrelevant_for_uses: vec![false; use_points.len()].into_boxed_slice(),
            positive_edges,
            closed_negative_for_uses,
            success_arm_confines_for_uses,
            failure_arm_confines_for_uses,
        });
    }
    candidates
}

fn conditional_predicate_use_answer(
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    derivation: &crate::structural::flow_state::FlowStateDerivation,
    result_establishments: &[crate::analyzer::semantic::ProgramPointId],
    candidate: &ConditionalPredicateCall,
    use_index: usize,
    use_point: crate::analyzer::semantic::ProgramPointId,
    target_call: Option<crate::analyzer::semantic::CallSiteId>,
) -> ConditionalPredicateUseAnswer {
    debug_assert_eq!(
        candidate.success_arm_confines_for_uses.len(),
        candidate.failure_arm_confines_for_uses.len()
    );
    debug_assert_eq!(
        candidate.success_arm_confines_for_uses.len(),
        candidate.closed_negative_for_uses.len()
    );
    debug_assert_eq!(
        candidate.success_arm_confines_for_uses.len(),
        candidate.caller_control_irrelevant_for_uses.len()
    );
    debug_assert!(use_index < candidate.success_arm_confines_for_uses.len());
    if let (Some(target_call), Some(candidate_call)) = (
        target_call.and_then(|call| procedure.semantics().call_site(call)),
        procedure.semantics().call_site(candidate.call),
    ) && target_call.normal_result_is_argument_to(candidate_call)
    {
        return ConditionalPredicateUseAnswer::Irrelevant;
    }
    if candidate.caller_control_irrelevant_for_uses[use_index] {
        return ConditionalPredicateUseAnswer::Irrelevant;
    }
    let mut positive = false;
    let mut positive_open = false;
    for edge in &candidate.positive_edges {
        match derivation.any_guard_arm_dominates_result_uses(
            procedure,
            result_establishments,
            std::slice::from_ref(edge),
            &[use_point],
        ) {
            Some(answers) => match answers[0] {
                GuardDominanceAnswer::Proven => {
                    positive = true;
                    break;
                }
                GuardDominanceAnswer::ClosedNegative => {}
                GuardDominanceAnswer::Open => positive_open = true,
            },
            None => positive_open = true,
        }
    }
    let closed_negative = candidate.closed_negative_for_uses[use_index];
    if positive && closed_negative {
        return ConditionalPredicateUseAnswer::Open;
    }
    if positive {
        return ConditionalPredicateUseAnswer::Positive;
    }
    if positive_open && closed_negative {
        return ConditionalPredicateUseAnswer::Open;
    }
    if closed_negative {
        return ConditionalPredicateUseAnswer::ClosedNegative;
    }
    let strictly_precedes = use_point != candidate.read_point
        && derivation
            .any_candidate_dominates_targets(procedure, &[use_point], &[candidate.read_point])
            .is_some_and(|answers| answers[0]);
    if strictly_precedes || candidate.success_arm_confines_for_uses[use_index] {
        ConditionalPredicateUseAnswer::Irrelevant
    } else if positive_open {
        ConditionalPredicateUseAnswer::Open
    } else if candidate.failure_arm_confines_for_uses[use_index]
        && !candidate.positive_edges.is_empty()
    {
        // The bypassing success edge and this modeled positive outcome may
        // jointly cover the use even when neither edge dominates alone.
        ConditionalPredicateUseAnswer::Open
    } else if candidate.failure_arm_confines_for_uses[use_index] {
        ConditionalPredicateUseAnswer::ClosedNegative
    } else {
        ConditionalPredicateUseAnswer::Open
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_result_contract_uses<'a>(
    analyzer: &dyn IAnalyzer,
    workspace: &'a WorkspaceAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    model_cache: &mut EffectTraversalCache,
    flow_state_cache: &mut FlowStateTraversalCache<'a>,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    file: &ProjectFile,
    range: Range,
    site_id: &str,
    site_ast_id: &str,
    modeled_target: Option<&ModeledProcedureKey>,
    selected_callable: Option<&ModelSymbolRef>,
    contract: &CompiledResultContract,
    acquisition_coverage: EffectCoverage,
    projected_success_guard_edges: &[crate::analyzer::semantic::ControlEdgeLocator],
) -> ResultContractUseValidation {
    let results =
        match semantic.call_results_at_source_with_cause(file, range, site_id, site_ast_id) {
            Ok(results) => results,
            Err(cause) => return ResultContractUseValidation::unavailable(cause),
        };
    let Some(result) = results
        .iter()
        .find(|result| result.ordinal == contract.result_ordinal as usize)
    else {
        return ResultContractUseValidation::unknown(0);
    };
    let condition = if let Some(condition_result_ordinal) = contract.condition_result_ordinal {
        let Some(condition) = results
            .iter()
            .find(|result| result.ordinal == condition_result_ordinal as usize)
        else {
            return ResultContractUseValidation::unknown(0);
        };
        Some(condition)
    } else {
        None
    };
    if condition.is_some_and(|condition| result.handle != condition.handle) {
        return ResultContractUseValidation::unknown(0);
    }

    let procedure = result.handle.procedure();
    let semantics = procedure.semantics();
    let Ok(projected_success_guard_handles) = projected_success_guard_edges
        .iter()
        .map(|edge| edge.resolve(procedure))
        .collect::<Result<Vec<_>, _>>()
    else {
        return ResultContractUseValidation::unknown(0);
    };
    let materialized = match semantic.materialized_outcome(file) {
        Ok(state) => state,
        Err(err) => return ResultContractUseValidation::unavailable(err.cause()),
    };
    // Every ordinary result-use proof is intraprocedural. Derive the parent
    // procedure first and pay for the complete file only if this exact result
    // is captured into a child below. Most reviewed result contracts have no
    // relevant capture, so deriving every sibling procedure here needlessly
    // broadens optional use validation after contract projection established
    // the parent at procedure scope.
    let procedure_state = flow_state_cache.for_materialized_procedure(
        workspace,
        file,
        materialized.clone(),
        procedure,
        cancellation,
    );
    let Some(derivation) = procedure_state
        .procedures
        .iter()
        .find(|candidate| candidate.procedure == procedure.id())
    else {
        return ResultContractUseValidation::unavailable(projection_incompleteness(
            &procedure_state,
            None,
        ));
    };
    let result_use_index = match model_cache.result_use_index(semantic, file, procedure, derivation)
    {
        Ok(index) => index,
        Err(cause) => {
            return ResultContractUseValidation::unavailable(Incompleteness::Operational(cause));
        }
    };
    let mut incompleteness = projection_incompleteness(&procedure_state, Some(derivation));
    let semantic_model_overlay = modeled_target
        .filter(|target| target.language == "go")
        .and_then(|_| semantic.semantic_model_overlay());
    let exact_source = semantic_model_overlay
        .as_ref()
        .and_then(|_| model_cache.exact_source(analyzer, file));
    let provider_selection = analyzer
        .active_semantic_model_snapshot()
        .map(|snapshot| snapshot.active_models().model_provider_selection());
    let intrinsic_classification = IntrinsicClassificationContext {
        cancellation,
        selected_callable,
        selection: provider_selection.as_ref(),
        modeled_target,
        result_ordinal: contract.result_ordinal,
        semantic_model_overlay: semantic_model_overlay.as_deref(),
        exact_source: exact_source.as_deref(),
    };
    let assignment_conversion_proof = result_assignment_conversion_proof_context(
        analyzer,
        file,
        modeled_target,
        selected_callable,
        exact_source.as_deref(),
        &model_cache.exact_source_identities,
        &model_cache.result_assignment_conversion_proofs,
        &model_cache.go_result_types,
        &model_cache.go_binding_types,
        cancellation,
    );
    let projected_success_guards = result_contract_success_guards_for_values(
        semantic,
        procedure,
        derivation,
        &result_use_index,
        condition.map(|condition| condition.value),
        result.value,
        contract,
        None,
        assignment_conversion_proof,
    );
    let projected_guard_ids = projected_success_guard_handles
        .iter()
        .map(|edge| edge.id())
        .collect::<Vec<_>>();
    let recomputed_guard_ids = projected_success_guards
        .edges
        .iter()
        .map(|edge| edge.id())
        .collect::<Vec<_>>();
    let guard_projection_matches = projected_guard_ids == recomputed_guard_ids;
    let success_guards = result_contract_success_guards_for_values(
        semantic,
        procedure,
        derivation,
        &result_use_index,
        condition.map(|condition| condition.value),
        result.value,
        contract,
        Some(CompiledResultPredicate::NonNull),
        assignment_conversion_proof,
    );

    let result_conversion = result_use_index.exact_converted_establishments_from(
        semantic,
        procedure,
        derivation,
        result.value,
        contract.result_ordinal,
        assignment_conversion_proof,
    );
    let result_aliases = exact_local_result_alias_expansion(
        procedure,
        derivation,
        &result_use_index,
        result.value,
        &result_conversion.establishments,
    )
    .closure;
    let mut result_establishment_points = result_aliases
        .establishments
        .iter()
        .map(|event| derivation.event(*event).point)
        .collect::<Vec<_>>();
    if result_establishment_points.is_empty()
        && let Some(call) = semantics.call_site(result.handle.id())
    {
        // An explicitly discarded result still comes into existence at its
        // call. Use that structured origin so a later control/value gap cannot
        // turn an omitted assignment or read into a certified zero-use count.
        result_establishment_points.push(call.point);
    }
    result_establishment_points.sort_unstable();
    result_establishment_points.dedup();
    let result_binding_subjects = result_aliases
        .establishments
        .iter()
        .map(|event| derivation.event(*event).subject.value())
        .collect::<HashSet<_>>();
    let result_establishment_values = result_aliases
        .establishments
        .iter()
        .map(|event| derivation.event(*event).value)
        .collect::<HashSet<_>>();
    let converted_result_establishments = if result_conversion.proof_open {
        result_use_index.converted_establishments_from(result.value)
    } else {
        Vec::new()
    };
    let converted_result_aliases = (!converted_result_establishments.is_empty()).then(|| {
        derivation.exact_local_value_alias_closure(procedure, &converted_result_establishments)
    });
    let converted_result_read_events = converted_result_aliases
        .iter()
        .flat_map(|aliases| aliases.reads.iter().chain(&aliases.uncertain_reads))
        .copied()
        .collect::<HashSet<_>>();
    let mut capture_binding_subjects = result_binding_subjects.clone();
    if let Some(aliases) = &converted_result_aliases {
        capture_binding_subjects.extend(aliases.establishments.iter().filter_map(|event| {
            let event = derivation.event(*event);
            matches!(
                &event.subject,
                crate::structural::flow_state::FlowSubject::Binding { .. }
            )
            .then_some(event.subject.value())
        }));
        result_establishment_points.extend(
            aliases
                .establishments
                .iter()
                .map(|event| derivation.event(*event).point),
        );
        result_establishment_points.sort_unstable();
        result_establishment_points.dedup();
    }
    let mut converted_binding_establishments =
        result_use_index.converted_establishments_for_bindings(&result_binding_subjects);
    converted_binding_establishments
        .retain(|event| !result_conversion.establishments.contains(event));
    let converted_binding_aliases = (!converted_binding_establishments.is_empty()).then(|| {
        derivation.exact_local_value_alias_closure(procedure, &converted_binding_establishments)
    });
    let converted_binding_read_events = converted_binding_aliases
        .iter()
        .flat_map(|aliases| aliases.reads.iter().chain(&aliases.uncertain_reads))
        .copied()
        .collect::<HashSet<_>>();
    // A same-subject read is not necessarily a use of this call result: a
    // field can be read before this assignment or overwritten later. Keep
    // only reads for which this exact establishment is the sole reaching
    // definition. A `May` relation can include an infeasible retained-CFG path
    // (for example, the false arm of `if true`) and therefore cannot certify a
    // use or a violation.
    let result_read_events = &result_aliases.reads;
    let uncertain_result_read_events = &result_aliases.uncertain_reads;
    let result_reads = derivation
        .events
        .iter()
        .filter(|event| result_read_events.contains(&event.event))
        .collect::<Vec<_>>();
    let result_read_values = result_reads
        .iter()
        .map(|read| read.value)
        .collect::<HashSet<_>>();
    let converted_result_reads = derivation
        .events
        .iter()
        .filter(|event| {
            converted_result_read_events.contains(&event.event)
                && !result_read_events.contains(&event.event)
        })
        .collect::<Vec<_>>();
    let converted_result_read_values = converted_result_reads
        .iter()
        .map(|read| read.value)
        .collect::<HashSet<_>>();
    let mut capture_source_values = result_establishment_values.clone();
    capture_source_values.insert(result.value);
    capture_source_values.extend(result_read_values.iter().copied());
    capture_source_values.extend(converted_result_read_values.iter().copied());
    let result_storage_locations = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .filter_map(|event| match event.effect {
            SemanticEffect::MemoryStore {
                location, value, ..
            } if capture_source_values.contains(&value) => Some(location),
            _ => None,
        })
        .collect::<HashSet<_>>();
    let read_identity = read_identity_closure(result_reads.iter().map(|read| {
        (
            read.event,
            read.value,
            derivation.exact_local_alias_read_identity_is_closed(
                procedure,
                &result_aliases,
                read.event,
            ),
        )
    }));
    let captured_result_may_be_used = semantics.captures().iter().any(|capture| {
        capture_observes_result_binding(
            semantics,
            capture.captured,
            &capture.mode,
            &capture_binding_subjects,
            &result_storage_locations,
        )
    });
    let direct_call_argument_may_be_used = result_read_values.iter().any(|value| {
        result_use_index
            .call_argument_uses_by_value
            .contains_key(value)
    }) || converted_result_read_values.iter().any(|value| {
        result_use_index
            .call_argument_uses_by_value
            .contains_key(value)
    });
    let needs_result_member_facts = result_read_values
        .iter()
        .flat_map(|source| {
            result_use_index
                .receiver_call_ids_by_value
                .get(source)
                .into_iter()
                .flatten()
                .chain(
                    result_use_index
                        .deferred_call_ids_by_source
                        .get(source)
                        .into_iter()
                        .flatten(),
                )
        })
        .next()
        .is_some()
        || converted_result_read_values.iter().any(|source| {
            result_use_index
                .receiver_call_ids_by_value
                .contains_key(source)
                || result_use_index
                    .deferred_call_ids_by_source
                    .contains_key(source)
        })
        || direct_call_argument_may_be_used
        || captured_result_may_be_used;
    let result_member_facts = needs_result_member_facts
        .then(|| {
            model_cache
                .facts
                .read_mut(&memo_attribution(analyzer), |facts| {
                    facts
                        .entry(file.clone())
                        .or_insert_with(|| {
                            analyzer
                                .structural_fact_providers()
                                .into_iter()
                                .find_map(|provider| provider.structural_facts(file))
                        })
                        .clone()
                })
        })
        .flatten();
    let result_member_call_shapes = needs_result_member_facts
        .then(|| {
            model_cache.result_member_call_shapes(semantic, file, result_member_facts.as_deref())
        })
        .flatten();
    if (direct_call_argument_may_be_used || captured_result_may_be_used)
        && let Some(shapes) = result_member_call_shapes.as_deref()
    {
        prepare_result_operation_call_lookups(
            analyzer,
            model_cache,
            limits,
            cancellation,
            file,
            shapes,
        );
    }
    let mut observed_uses = Vec::<ObservedResultUse>::new();
    let mut observed_direct_calls = HashSet::default();
    let mut observed_call_arguments = HashSet::default();
    let direct_intrinsic_reads = result_reads
        .iter()
        .map(|read| {
            let identity_open = !read_identity
                .every_event_by_value
                .get(&read.value)
                .copied()
                .unwrap_or(false)
                || converted_binding_read_events.contains(&read.event)
                || acquisition_coverage != EffectCoverage::Exhaustive;
            (*read, identity_open)
        })
        .collect::<Vec<_>>();
    // An unclosed transfer downstream of one exact read keeps observation
    // enumeration open, but it does not make that read ambiguous as the
    // operand of its own intrinsic operation. Retain the exact event so local
    // ordering can still prove that operation unguarded. May-reaching reads
    // remain non-excludable because they do not identify this result alone.
    let non_excludable_result_read_events = uncertain_result_read_events.clone();
    observed_uses.extend(intrinsic_result_uses_for_reads(
        &result_use_index,
        &direct_intrinsic_reads,
        &non_excludable_result_read_events,
        ResultContractUseTiming::Direct,
        intrinsic_classification,
    ));
    let mut direct_receiver_call_ids = result_read_values
        .iter()
        .flat_map(|value| {
            result_use_index
                .receiver_call_ids_by_value
                .get(value)
                .into_iter()
                .flatten()
        })
        .copied()
        .collect::<Vec<_>>();
    direct_receiver_call_ids.sort_unstable();
    direct_receiver_call_ids.dedup();
    for call_id in direct_receiver_call_ids {
        let Some(call) = semantics.call_site(call_id) else {
            continue;
        };
        let Some(receiver) = call.receiver else {
            continue;
        };
        let shape =
            exact_result_member_call_shape(semantics, call, result_member_call_shapes.as_deref());
        // A lowered value may be reused by later source reads. The exact call
        // shape names this operation's receiver syntax, so only its one exact
        // state-read site can use event-local identity. Missing or ambiguous
        // joins stay visible as operations but cannot carry a closed proof.
        let receiver_read = exact_result_member_receiver_read(call, shape, &result_reads);
        let fallback_read = result_reads
            .iter()
            .copied()
            .find(|read| read.value == receiver)
            .expect("receiver-call index key came from a retained result read");
        let identity_open = receiver_read.is_none_or(|read| {
            !read_identity
                .by_event
                .get(&read.event)
                .copied()
                .unwrap_or(false)
                || converted_binding_read_events.contains(&read.event)
        });
        let mut use_value = result_member_use_for_call(
            procedure,
            call,
            result_member_call_shapes.as_deref(),
            &contract.member_contracts,
            &fallback_read.site,
            ResultContractUseTiming::Direct,
            identity_open,
        );
        use_value.ordering_point = None;
        if let Some(receiver_read) = receiver_read
            && !uncertain_result_read_events.contains(&receiver_read.event)
            && !result_aliases
                .unclosed_transfers
                .contains(&receiver_read.event)
            && use_value.parameter_count == Some(0)
        {
            use_value.ordering_point = Some(receiver_read.point);
            use_value.own_subject_read_event = Some(receiver_read.event);
        }
        if acquisition_coverage != EffectCoverage::Exhaustive || identity_open {
            use_value.applicability = OperationApplicability::Unknown;
            use_value.required_predicate = None;
        }
        observed_direct_calls.insert(call_id);
        observed_uses.push(use_value);
    }
    let mut direct_call_arguments = result_read_values
        .iter()
        .flat_map(|value| {
            result_use_index
                .call_argument_uses_by_value
                .get(value)
                .into_iter()
                .flatten()
                .cloned()
                .map(|indexed| (*value, indexed))
        })
        .collect::<Vec<_>>();
    direct_call_arguments.sort_unstable_by_key(|(_, indexed)| {
        (
            indexed.call,
            indexed.argument_ordinal,
            indexed.range.start_byte,
            indexed.range.end_byte,
        )
    });
    direct_call_arguments.dedup_by(|left, right| {
        left.1.call == right.1.call && left.1.argument_ordinal == right.1.argument_ordinal
    });
    for (source, indexed) in direct_call_arguments {
        let Some(call) = semantics.call_site(indexed.call) else {
            continue;
        };
        let shape =
            exact_result_member_call_shape(semantics, call, result_member_call_shapes.as_deref());
        let exact_argument = exact_positional_call_argument(semantics, shape, call, &indexed);
        let exact_read = exact_argument.and_then(|_| {
            exact_result_call_argument_read(
                source,
                &shape
                    .expect("exact positional argument has a call shape")
                    .outcome
                    .file,
                indexed
                    .semantic_range
                    .expect("exact positional argument has an exact semantic range"),
                &result_reads,
            )
        });
        let fallback_read = result_reads
            .iter()
            .copied()
            .find(|read| read.value == source)
            .expect("call-argument index key came from a retained result read");
        let identity_open = exact_read.is_none_or(|read| {
            !read_identity
                .by_event
                .get(&read.event)
                .copied()
                .unwrap_or(false)
                || converted_binding_read_events.contains(&read.event)
                || uncertain_result_read_events.contains(&read.event)
                || result_aliases.unclosed_transfers.contains(&read.event)
        });
        let mut use_value = result_call_argument_use_for_call(
            analyzer,
            model_cache,
            procedure,
            call,
            &indexed,
            result_member_call_shapes.as_deref(),
            &fallback_read.site,
            exact_read,
            ResultContractUseTiming::Direct,
            identity_open,
        );
        if acquisition_coverage != EffectCoverage::Exhaustive || identity_open {
            use_value.applicability = OperationApplicability::Unknown;
            use_value.required_predicate = None;
        }
        observed_call_arguments.insert((indexed.call, indexed.argument_ordinal));
        observed_uses.push(use_value);
    }
    let converted_intrinsic_reads = converted_result_reads
        .iter()
        .map(|read| (*read, true))
        .collect::<Vec<_>>();
    observed_uses.extend(intrinsic_result_uses_for_reads(
        &result_use_index,
        &converted_intrinsic_reads,
        &converted_result_read_events,
        ResultContractUseTiming::Direct,
        intrinsic_classification,
    ));
    for read in &converted_result_reads {
        for call_id in result_use_index
            .receiver_call_ids_by_value
            .get(&read.value)
            .into_iter()
            .flatten()
        {
            if !observed_direct_calls.insert(*call_id) {
                continue;
            }
            let Some(call) = semantics.call_site(*call_id) else {
                continue;
            };
            let mut use_value = result_member_use_for_call(
                procedure,
                call,
                result_member_call_shapes.as_deref(),
                &contract.member_contracts,
                &read.site,
                ResultContractUseTiming::Direct,
                true,
            );
            use_value.applicability = OperationApplicability::Unknown;
            use_value.required_predicate = None;
            observed_uses.push(use_value);
        }
        for indexed in result_use_index
            .call_argument_uses_by_value
            .get(&read.value)
            .into_iter()
            .flatten()
        {
            if !observed_call_arguments.insert((indexed.call, indexed.argument_ordinal)) {
                continue;
            }
            let Some(call) = semantics.call_site(indexed.call) else {
                continue;
            };
            let mut use_value = result_call_argument_use_for_call(
                analyzer,
                model_cache,
                procedure,
                call,
                indexed,
                result_member_call_shapes.as_deref(),
                &read.site,
                None,
                ResultContractUseTiming::Direct,
                true,
            );
            use_value.applicability = OperationApplicability::Unknown;
            use_value.required_predicate = None;
            observed_uses.push(use_value);
        }
    }
    // Go evaluates and captures a deferred receiver at registration, then
    // invokes the call on a path-specialized cleanup route. The exact
    // language-defined value identity joins those two phases. Count each
    // invocation point, not the registration-time copy, so a success check
    // after `defer file.Close()` cannot guard the failure cleanup.
    let converted_binding_read_values = result_reads
        .iter()
        .filter(|read| converted_binding_read_events.contains(&read.event))
        .map(|read| read.value)
        .collect::<HashSet<_>>();
    let mut observed_deferred_calls = HashSet::default();
    for source in &result_read_values {
        let Some(source_read) = result_reads.iter().find(|read| read.value == *source) else {
            continue;
        };
        for call_id in result_use_index
            .deferred_call_ids_by_source
            .get(source)
            .into_iter()
            .flatten()
        {
            let Some(call) = semantics.call_site(*call_id) else {
                continue;
            };
            observed_deferred_calls.insert(call.id);
            let identity_open = !read_identity
                .every_event_by_value
                .get(source)
                .copied()
                .unwrap_or(false)
                || converted_binding_read_values.contains(source);
            let mut use_value = result_member_use_for_call(
                procedure,
                call,
                result_member_call_shapes.as_deref(),
                &contract.member_contracts,
                &source_read.site,
                ResultContractUseTiming::Deferred,
                identity_open,
            );
            if acquisition_coverage != EffectCoverage::Exhaustive || identity_open {
                use_value.applicability = OperationApplicability::Unknown;
                use_value.required_predicate = None;
            }
            observed_uses.push(use_value);
        }
    }
    for source in &converted_result_read_values {
        let Some(source_read) = converted_result_reads
            .iter()
            .find(|read| read.value == *source)
        else {
            continue;
        };
        for call_id in result_use_index
            .deferred_call_ids_by_source
            .get(source)
            .into_iter()
            .flatten()
        {
            if !observed_deferred_calls.insert(*call_id) {
                continue;
            }
            let Some(call) = semantics.call_site(*call_id) else {
                continue;
            };
            let mut use_value = result_member_use_for_call(
                procedure,
                call,
                result_member_call_shapes.as_deref(),
                &contract.member_contracts,
                &source_read.site,
                ResultContractUseTiming::Deferred,
                true,
            );
            use_value.applicability = OperationApplicability::Unknown;
            use_value.required_predicate = None;
            observed_uses.push(use_value);
        }
    }
    let uncertain_resource_use_count = derivation
        .events
        .iter()
        .filter(|event| uncertain_result_read_events.contains(&event.event))
        .filter(|event| {
            result_use_index.intrinsic_uses.contains_key(&event.value)
                || result_use_index
                    .receiver_call_ids_by_value
                    .contains_key(&event.value)
                || result_use_index
                    .deferred_call_ids_by_source
                    .contains_key(&event.value)
                || result_use_index
                    .call_argument_uses_by_value
                    .contains_key(&event.value)
        })
        .count();
    let mut capture_use_enumeration_open = false;
    let mut capture_file_state = None;
    for capture in semantics.captures() {
        if !capture_observes_result_binding(
            semantics,
            capture.captured,
            &capture.mode,
            &capture_binding_subjects,
            &result_storage_locations,
        ) {
            continue;
        }
        let Some(child_handle) = procedure.artifact().procedure_handle(capture.target) else {
            capture_use_enumeration_open = true;
            continue;
        };
        let child = child_handle.semantics();
        let mut capture_inputs = child
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter_map(|event| match event.effect {
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Capture,
                    location,
                    result,
                } if location == capture.destination => Some(result),
                _ => None,
            })
            .collect::<HashSet<_>>();
        if let Some(binding) = child
            .memory_location(capture.destination)
            .and_then(|location| match location.kind {
                MemoryLocationKind::Capture { binding, .. } => binding,
                _ => None,
            })
        {
            capture_inputs.insert(binding);
        }
        if capture_inputs.is_empty() {
            capture_use_enumeration_open = true;
            continue;
        }
        let file_state = capture_file_state.get_or_insert_with(|| {
            flow_state_cache.for_materialized_file(
                workspace,
                file,
                materialized.clone(),
                cancellation,
            )
        });
        let child_derivation = file_state
            .procedures
            .iter()
            .find(|candidate| candidate.procedure == capture.target);
        incompleteness =
            incompleteness.combine(projection_incompleteness(file_state, child_derivation));
        let Some(child_derivation) = child_derivation else {
            capture_use_enumeration_open = true;
            continue;
        };
        let child_use_index =
            match model_cache.result_use_index(semantic, file, &child_handle, child_derivation) {
                Ok(index) => index,
                Err(cause) => {
                    incompleteness = incompleteness.combine(Incompleteness::Operational(cause));
                    capture_use_enumeration_open = true;
                    continue;
                }
            };
        let captured_reads = child_derivation
            .events
            .iter()
            .filter(|event| {
                event.event_class == StateEventClass::Read
                    && capture_inputs.contains(&event.subject.value())
            })
            .collect::<Vec<_>>();
        let mut child_relevant_values = capture_inputs.iter().copied().collect::<HashSet<_>>();
        child_relevant_values.extend(captured_reads.iter().map(|event| event.value));
        let child_observations_complete = child_derivation.result_observations_are_complete(
            &child_handle,
            &[child.entry_point()],
            &child_relevant_values.iter().copied().collect::<Vec<_>>(),
        );
        if !child_observations_complete {
            capture_use_enumeration_open = true;
        }

        let captured_intrinsic_reads = captured_reads
            .iter()
            .map(|read| (*read, true))
            .collect::<Vec<_>>();
        let captured_non_excludable_events = captured_reads
            .iter()
            .map(|read| read.event)
            .collect::<HashSet<_>>();
        let captured_intrinsic = intrinsic_result_uses_for_reads(
            &child_use_index,
            &captured_intrinsic_reads,
            &captured_non_excludable_events,
            ResultContractUseTiming::Captured,
            intrinsic_classification,
        );
        let mut captured_operation_count = captured_intrinsic.len();
        observed_uses.extend(captured_intrinsic);
        let mut captured_calls = HashSet::default();
        let mut captured_call_arguments = HashSet::default();
        for read in &captured_reads {
            for call_id in child_use_index
                .receiver_call_ids_by_value
                .get(&read.value)
                .into_iter()
                .flatten()
            {
                if !captured_calls.insert(*call_id) {
                    continue;
                }
                let Some(call) = child.call_site(*call_id) else {
                    continue;
                };
                let mut use_value = result_member_use_for_call(
                    &child_handle,
                    call,
                    result_member_call_shapes.as_deref(),
                    &contract.member_contracts,
                    &read.site,
                    ResultContractUseTiming::Captured,
                    true,
                );
                if acquisition_coverage != EffectCoverage::Exhaustive
                    || !child_observations_complete
                {
                    use_value.applicability = OperationApplicability::Unknown;
                    use_value.required_predicate = None;
                }
                captured_operation_count = captured_operation_count.saturating_add(1);
                observed_uses.push(use_value);
            }
            for call_id in child_use_index
                .deferred_call_ids_by_source
                .get(&read.value)
                .into_iter()
                .flatten()
            {
                if !captured_calls.insert(*call_id) {
                    continue;
                }
                let Some(call) = child.call_site(*call_id) else {
                    continue;
                };
                let mut use_value = result_member_use_for_call(
                    &child_handle,
                    call,
                    result_member_call_shapes.as_deref(),
                    &contract.member_contracts,
                    &read.site,
                    ResultContractUseTiming::Captured,
                    true,
                );
                if acquisition_coverage != EffectCoverage::Exhaustive
                    || !child_observations_complete
                {
                    use_value.applicability = OperationApplicability::Unknown;
                    use_value.required_predicate = None;
                }
                captured_operation_count = captured_operation_count.saturating_add(1);
                observed_uses.push(use_value);
            }
            for indexed in child_use_index
                .call_argument_uses_by_value
                .get(&read.value)
                .into_iter()
                .flatten()
            {
                if !captured_call_arguments.insert((indexed.call, indexed.argument_ordinal)) {
                    continue;
                }
                let Some(call) = child.call_site(indexed.call) else {
                    continue;
                };
                let shape = exact_result_member_call_shape(
                    child,
                    call,
                    result_member_call_shapes.as_deref(),
                );
                let exact_argument = exact_positional_call_argument(child, shape, call, indexed);
                let exact_read = exact_argument.and_then(|_| {
                    exact_result_call_argument_read(
                        read.value,
                        &shape
                            .expect("exact positional argument has a call shape")
                            .outcome
                            .file,
                        indexed
                            .semantic_range
                            .expect("exact positional argument has an exact semantic range"),
                        &captured_reads,
                    )
                });
                let mut use_value = result_call_argument_use_for_call(
                    analyzer,
                    model_cache,
                    &child_handle,
                    call,
                    indexed,
                    result_member_call_shapes.as_deref(),
                    &read.site,
                    exact_read,
                    ResultContractUseTiming::Captured,
                    true,
                );
                if acquisition_coverage != EffectCoverage::Exhaustive
                    || !child_observations_complete
                {
                    use_value.applicability = OperationApplicability::Unknown;
                    use_value.required_predicate = None;
                }
                captured_operation_count = captured_operation_count.saturating_add(1);
                observed_uses.push(use_value);
            }
        }
        if captured_operation_count == 0 {
            continue;
        }

        // The parent procedure cannot yet compose a condition captured by the
        // same child with that child's resource read. Even an exactly placed
        // invocation is therefore an observed use with unknown guard status,
        // never evidence of an unguarded use by itself.
        capture_use_enumeration_open |= captured_callable_invocation_enumeration_is_open(
            semantics,
            capture.callable,
            capture.target,
        );

        // A child read happens when the closure is invoked, never merely when
        // its environment is created. Only the call site's proven local target
        // establishes that exact invocation point. Raw callable-value equality
        // is insufficient for language-defined deferred copies, and an
        // ambiguous or unresolved target cannot place the child execution.
        let invocation_points = semantics
            .call_sites()
            .iter()
            .filter(|call| {
                matches!(
                    &call.declared_targets,
                    CallableTargetResolution::Proven(CallableTarget::Local(target))
                        if *target == capture.target
                )
            })
            .map(|call| call.point)
            .collect::<Vec<_>>();
        if invocation_points.is_empty() {
            capture_use_enumeration_open = true;
            continue;
        }
    }
    let mut required_uses = observed_uses
        .iter()
        .enumerate()
        .filter(|(_, result_use)| {
            result_use.applicability == OperationApplicability::Required
                && result_use.timing != ResultContractUseTiming::Captured
        })
        .map(|(observed_index, result_use)| RequiredObservedResultUse {
            observed_index,
            guard_point: result_use.guard_point,
            ordering_point: result_use.ordering_point,
            target_call: result_use.target_call,
            identity_open: result_use.identity_open,
            own_subject_read_event: result_use.own_subject_read_event,
        })
        .collect::<Vec<_>>();
    required_uses.sort_unstable_by_key(|required| required.observed_index);
    let use_guard_points = required_uses
        .iter()
        .map(|required| required.guard_point)
        .collect::<Vec<_>>();
    let use_ordering_points = required_uses
        .iter()
        .map(|required| required.ordering_point)
        .collect::<Vec<_>>();
    let use_target_calls = required_uses
        .iter()
        .map(|required| required.target_call)
        .collect::<Vec<_>>();
    let use_guard_classification_open = required_uses
        .iter()
        .map(|required| required.identity_open)
        .collect::<Vec<_>>();
    let own_subject_read_events = required_uses
        .iter()
        .map(|required| required.own_subject_read_event)
        .collect::<Vec<_>>();
    let mut result_relevant_values = result_binding_subjects.clone();
    result_relevant_values.insert(result.value);
    result_relevant_values.extend(result_establishment_values);
    result_relevant_values.extend(result_read_values.iter().copied());
    result_relevant_values.extend(converted_result_read_values.iter().copied());
    if let Some(aliases) = &converted_result_aliases {
        result_relevant_values.extend(aliases.establishments.iter().flat_map(|event| {
            let event = derivation.event(*event);
            [event.subject.value(), event.value]
        }));
    }
    let result_observations_complete = derivation.result_observation_enumeration_is_complete(
        procedure,
        &result_establishment_points,
        &result_relevant_values.iter().copied().collect::<Vec<_>>(),
    );
    let observed_use_count = use_guard_points.len();
    let finish = |mut validation: ResultContractUseValidation,
                  verdicts: &[ResultUseGuardVerdict]| {
        validation.incompleteness = incompleteness;
        attach_observed_result_uses(validation, &observed_uses, &required_uses, verdicts)
    };
    if !guard_projection_matches {
        return finish(
            ResultContractUseValidation::unknown(observed_use_count),
            &vec![ResultUseGuardVerdict::Unknown; required_uses.len()],
        );
    }
    let observation_enumeration_open = uncertain_resource_use_count != 0
        || !result_aliases.uncertain_transfers.is_empty()
        || result_aliases.proof_open
        || !result_aliases.unclosed_transfers.is_empty()
        || converted_result_aliases.as_ref().is_some_and(|aliases| {
            aliases.proof_open
                || !aliases.uncertain_transfers.is_empty()
                || !aliases.unclosed_transfers.is_empty()
        })
        || converted_binding_aliases.as_ref().is_some_and(|aliases| {
            aliases.proof_open
                || !aliases.uncertain_transfers.is_empty()
                || !aliases.unclosed_transfers.is_empty()
        })
        || result_conversion.proof_open
        || capture_use_enumeration_open
        || observed_uses
            .iter()
            .any(|result_use| result_use.applicability == OperationApplicability::Unknown)
        || !result_observations_complete;
    let observed_guard_classification_open = use_guard_classification_open.iter().any(|open| *open);
    let ResultContractSuccessGuards {
        incompleteness: _,
        edges: success_guard_edges,
        possible_edges: _,
        condition_candidate_success_edges,
        condition_failure_edges,
        condition_values: condition_read_values,
        condition_candidate_values,
        subject_reads,
        subject_reads_exhaustive,
        condition_discarded,
        condition_identity_open,
        condition_failure_coverage: _,
        result_identity_open,
        has_result_success_edge,
        coverage: guard_projection_coverage,
    } = success_guards;
    let guard_evidence_open = condition_identity_open
        || result_identity_open
        || guard_projection_coverage != EffectCoverage::Exhaustive;
    let mut predicate_binding_values = derivation
        .events
        .iter()
        .filter(|event| {
            event.event_class == StateEventClass::Read
                && condition_read_values.contains(&event.value)
        })
        .map(|event| event.subject.value())
        .collect::<Vec<_>>();
    predicate_binding_values.sort_unstable();
    predicate_binding_values.dedup();
    let use_precedes_guard_subject_reads = uses_before_every_guard_subject_read(
        procedure,
        derivation,
        &result_establishment_points,
        &use_ordering_points,
        &own_subject_read_events,
        &subject_reads,
        subject_reads_exhaustive,
    );
    if condition_discarded && !has_result_success_edge && !result_identity_open {
        let unguarded = use_guard_classification_open
            .iter()
            .filter(|open| !**open)
            .count();
        let validation = if use_guard_points.is_empty() && observation_enumeration_open {
            ResultContractUseValidation::unknown(0)
        } else if unguarded != 0
            && (observation_enumeration_open || observed_guard_classification_open)
        {
            ResultContractUseValidation::violated_open(use_guard_points.len(), unguarded)
        } else if observed_guard_classification_open {
            ResultContractUseValidation::unknown(use_guard_points.len())
        } else if observation_enumeration_open {
            ResultContractUseValidation::violated_open(
                use_guard_points.len(),
                use_guard_points.len(),
            )
        } else {
            ResultContractUseValidation::known(use_guard_points.len(), use_guard_points.len())
        };
        let verdicts = use_guard_classification_open
            .iter()
            .map(|open| {
                if *open {
                    ResultUseGuardVerdict::Unknown
                } else {
                    ResultUseGuardVerdict::Unguarded
                }
            })
            .collect::<Vec<_>>();
        return finish(validation, &verdicts);
    }
    if use_guard_points.is_empty() {
        let validation = if observation_enumeration_open || observed_guard_classification_open {
            ResultContractUseValidation::unknown(0)
        } else {
            ResultContractUseValidation::known(0, 0)
        };
        return finish(validation, &[]);
    }

    // A direct guard that already protects every use is a complete proof. Do
    // not search the containing procedure for modeled validator calls after
    // that proof has been established: each such search performs semantic
    // dispatch, and unrelated calls cannot strengthen the answer.
    let guard_answers = if success_guard_edges.is_empty() {
        None
    } else {
        Some(derivation.any_guard_arm_dominates_result_uses(
            procedure,
            &result_establishment_points,
            &success_guard_edges,
            &use_guard_points,
        ))
    };
    if guard_answers
        .as_ref()
        .and_then(|answers| answers.as_ref())
        .is_some_and(|answers| {
            answers
                .iter()
                .all(|answer| *answer == GuardDominanceAnswer::Proven)
        })
    {
        let validation = if observation_enumeration_open {
            ResultContractUseValidation::unknown(use_guard_points.len())
        } else {
            ResultContractUseValidation::known(use_guard_points.len(), 0)
        };
        let verdicts = use_guard_classification_open
            .iter()
            .map(|open| {
                if *open {
                    ResultUseGuardVerdict::Unknown
                } else {
                    ResultUseGuardVerdict::Guarded
                }
            })
            .collect::<Vec<_>>();
        return finish(validation, &verdicts);
    }

    let normal_return_calls = if condition_identity_open || condition_discarded {
        Vec::new()
    } else if let Some(predicate) = contract.predicate {
        normal_return_refinement_calls(
            analyzer,
            semantic,
            model_cache,
            file,
            procedure,
            &condition_read_values,
            predicate,
        )
    } else {
        Vec::new()
    };
    let conditional_calls = if condition_identity_open || condition_discarded {
        Vec::new()
    } else if let Some(predicate) = contract.predicate {
        conditional_predicate_calls(
            analyzer,
            semantic,
            model_cache,
            file,
            procedure,
            derivation,
            &result_establishment_points,
            &use_guard_points,
            &use_ordering_points,
            &condition_candidate_success_edges,
            &condition_failure_edges,
            &normal_return_calls,
            &condition_candidate_values,
            &condition_read_values,
            predicate,
        )
    } else {
        Vec::new()
    };
    // A dispatch budget failure while looking for modeled validators is not
    // evidence that no validator exists. The query as a whole is incomplete,
    // and this candidate must stay unknown so a positive relational finding
    // cannot turn the interrupted lookup into a claimed unguarded use.
    if semantic.work().budget_exhausted {
        let unguarded = use_precedes_guard_subject_reads
            .iter()
            .zip(&use_guard_classification_open)
            .filter(|(precedes, identity_open)| **precedes && !**identity_open)
            .count();
        let validation = if unguarded == 0 {
            ResultContractUseValidation::unknown(use_guard_points.len())
        } else {
            ResultContractUseValidation::violated_open(use_guard_points.len(), unguarded)
        };
        let verdicts = use_precedes_guard_subject_reads
            .iter()
            .zip(&use_guard_classification_open)
            .map(|(precedes, identity_open)| {
                if *precedes && !*identity_open {
                    ResultUseGuardVerdict::Unguarded
                } else {
                    ResultUseGuardVerdict::Unknown
                }
            })
            .collect::<Vec<_>>();
        return finish(validation, &verdicts);
    }
    if success_guard_edges.is_empty()
        && normal_return_calls.is_empty()
        && conditional_calls.is_empty()
    {
        let guard_facts_complete = procedure
            .artifact()
            .capabilities()
            .is_complete(SemanticCapability::GuardFacts);
        if !guard_evidence_open && guard_facts_complete {
            let unguarded = use_guard_classification_open
                .iter()
                .filter(|open| !**open)
                .count();
            let validation = if unguarded != 0
                && (observation_enumeration_open || observed_guard_classification_open)
            {
                ResultContractUseValidation::violated_open(use_guard_points.len(), unguarded)
            } else if observation_enumeration_open || observed_guard_classification_open {
                ResultContractUseValidation::unknown(use_guard_points.len())
            } else {
                ResultContractUseValidation::known(use_guard_points.len(), use_guard_points.len())
            };
            let verdicts = use_guard_classification_open
                .iter()
                .map(|open| {
                    if *open {
                        ResultUseGuardVerdict::Unknown
                    } else {
                        ResultUseGuardVerdict::Unguarded
                    }
                })
                .collect::<Vec<_>>();
            return finish(validation, &verdicts);
        }
        let unguarded = use_precedes_guard_subject_reads
            .iter()
            .zip(&use_guard_classification_open)
            .filter(|(precedes, identity_open)| **precedes && !**identity_open)
            .count();
        if unguarded != 0 {
            let verdicts = use_precedes_guard_subject_reads
                .iter()
                .zip(&use_guard_classification_open)
                .map(|(precedes, identity_open)| {
                    if *precedes && !*identity_open {
                        ResultUseGuardVerdict::Unguarded
                    } else {
                        ResultUseGuardVerdict::Unknown
                    }
                })
                .collect::<Vec<_>>();
            let every_required_use_is_closed_unguarded = unguarded == use_guard_points.len()
                && !observation_enumeration_open
                && !observed_guard_classification_open;
            let validation = if every_required_use_is_closed_unguarded {
                ResultContractUseValidation::known(use_guard_points.len(), unguarded)
            } else {
                ResultContractUseValidation::violated_open(use_guard_points.len(), unguarded)
            };
            return finish(validation, &verdicts);
        }
        // Preserve candidate-local uncertainty on the row. The caller also
        // lowers run completion because a later relational filter can remove
        // this row and otherwise turn an unproved negative into a clean run.
        return finish(
            ResultContractUseValidation::unknown(use_guard_points.len()),
            &vec![ResultUseGuardVerdict::Unknown; required_uses.len()],
        );
    }

    // Flow-state has already derived this procedure's dominator tree to mark
    // exact reaching definitions. Reuse that exact result: asking the control-
    // relation cache here would pay for the same tree a second time under an
    // unrelated ledger, once per positive procedure.
    // Keep normalized guard arms separate from modeled normal-return
    // continuations. A validated normal continuation can consume retained
    // control topology because every source-local normal successor remains in
    // the CFG. Retained evaluation order stays open unless flow-state proves
    // this exact validator result is an argument of the target invocation and
    // no intervening operand can replace or escape the predicate binding.
    let normal_return_answers = if normal_return_calls.is_empty() {
        None
    } else {
        Some(derivation.any_normal_return_dominates_result_uses(
            procedure,
            &result_establishment_points,
            &predicate_binding_values,
            &normal_return_calls,
            &use_guard_points,
            &use_target_calls,
        ))
    };
    let mut unguarded = 0usize;
    let mut guard_classification_open = false;
    let mut guard_verdicts = Vec::with_capacity(use_guard_points.len());
    for index in 0..use_guard_points.len() {
        let precedes_every_guard_subject_read = use_precedes_guard_subject_reads[index];
        let mut participating = false;
        let mut proven = false;
        let mut unknown = guard_evidence_open && !precedes_every_guard_subject_read;
        if let Some(answers) = &guard_answers {
            participating = true;
            match answers {
                Some(answers) => match answers[index] {
                    GuardDominanceAnswer::Proven => proven = true,
                    GuardDominanceAnswer::ClosedNegative => {}
                    GuardDominanceAnswer::Open => {
                        unknown |= !precedes_every_guard_subject_read;
                    }
                },
                None => unknown |= !precedes_every_guard_subject_read,
            }
        }
        if let Some(answers) = &normal_return_answers {
            participating = true;
            match answers {
                Some(answers) => proven |= answers[index],
                None => unknown |= !precedes_every_guard_subject_read,
            }
        }
        for candidate in &conditional_calls {
            participating = true;
            match conditional_predicate_use_answer(
                procedure,
                derivation,
                &result_establishment_points,
                candidate,
                index,
                use_guard_points[index],
                use_target_calls[index],
            ) {
                ConditionalPredicateUseAnswer::Positive => proven = true,
                ConditionalPredicateUseAnswer::ClosedNegative
                | ConditionalPredicateUseAnswer::Irrelevant => {}
                ConditionalPredicateUseAnswer::Open => {
                    unknown |= !precedes_every_guard_subject_read;
                }
            }
        }
        debug_assert!(participating, "a success candidate class is present");
        if proven {
            guard_verdicts.push(ResultUseGuardVerdict::Guarded);
            continue;
        }
        if use_guard_classification_open[index] {
            guard_classification_open = true;
            guard_verdicts.push(ResultUseGuardVerdict::Unknown);
            continue;
        }
        if unknown {
            guard_classification_open = true;
            guard_verdicts.push(ResultUseGuardVerdict::Unknown);
            continue;
        }
        unguarded += 1;
        guard_verdicts.push(ResultUseGuardVerdict::Unguarded);
    }
    let validation =
        if unguarded != 0 && (observation_enumeration_open || guard_classification_open) {
            ResultContractUseValidation::violated_open(use_guard_points.len(), unguarded)
        } else if observation_enumeration_open || guard_classification_open {
            ResultContractUseValidation::unknown(use_guard_points.len())
        } else {
            ResultContractUseValidation::known(use_guard_points.len(), unguarded)
        };
    finish(validation, &guard_verdicts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundNormalReturnSubject {
    Receiver,
    Argument(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundNormalReturnRefinement {
    subject: BoundNormalReturnSubject,
    predicate: CompiledResultPredicate,
}

fn reduced_receiver_argument_mapping(
    target: &CompiledProcedureTarget,
    arguments: &[crate::analyzer::semantic::SemanticCallArgument],
) -> Option<Box<[u32]>> {
    if target.formals.is_empty() {
        let written_count = target.parameter_count.checked_sub(1)?;
        if target.variadic || arguments.len() != written_count as usize {
            return None;
        }
        if arguments.iter().any(|a| {
            a.keyword.is_some()
                || a.expansion != CallArgumentExpansion::Direct(ArgumentDomain::Positional)
        }) {
            return None;
        }
        let count = u32::try_from(arguments.len()).ok()?.checked_add(1)?;
        return target
            .accepts_parameter_count(count)
            .then(|| (1..count).collect::<Vec<_>>().into_boxed_slice());
    }
    let mut layout =
        brokk_bifrost_analysis::analyzer::semantic_model::runtime::summary_formal_layout(target)?;
    if layout
        .slots
        .first()
        .is_none_or(|slot| slot.variadic.is_some())
    {
        return None;
    }
    layout.slots.remove(0);
    let mapping =
        crate::analyzer::semantic::call_binding::bind_semantic_call_arguments(arguments, &layout)?;
    if mapping.len() != arguments.len() {
        return None;
    }
    mapping
        .iter()
        .map(|index| index.checked_add(1))
        .collect::<Option<Vec<_>>>()
        .map(Vec::into_boxed_slice)
}

fn normal_return_refinement_calls(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    file: &ProjectFile,
    procedure: &crate::analyzer::semantic::ProcedureHandle,
    condition_values: &HashSet<crate::analyzer::semantic::ValueId>,
    predicate: CompiledResultPredicate,
) -> Vec<CallSiteHandle> {
    let semantics = procedure.semantics();
    let mut candidates = Vec::new();
    for call in semantics.call_sites() {
        // A detached invocation only establishes that its task was scheduled.
        // Its callee has not returned on the parent continuation, so a modeled
        // normal-return refinement cannot guard a later parent operation.
        if call.invocation_mode != CallInvocationMode::Ordinary {
            continue;
        }
        if call.normal_continuation.target().is_none() {
            continue;
        }
        // A normal-return refinement can establish this exact condition only
        // when the condition value is passed directly to the refined
        // parameter. Filter on the structured semantic arguments before
        // dispatching: calls that cannot possibly refine this condition are
        // irrelevant, however many other calls the procedure contains.
        if !call.arguments.iter().any(|argument| {
            matches!(argument.expansion, CallArgumentExpansion::Direct(_))
                && condition_values.contains(&argument.value)
        }) && !call
            .receiver
            .is_some_and(|receiver| condition_values.contains(&receiver))
        {
            continue;
        }
        let Some(range) = semantic_call_range(semantics, call) else {
            continue;
        };
        let (answer, _dispatch_incompleteness) =
            cache.dispatch_at_source_with_cause(semantic, file, range);
        if answer.arms.is_empty() {
            continue;
        }
        let mut every_arm_closed = true;
        let mut common: Option<Vec<BoundNormalReturnRefinement>> = None;
        let Some(call_handle) = procedure.call_site_handle(call.id) else {
            continue;
        };
        for arm in &answer.arms {
            let key = match &arm.target_unit {
                Some(unit) => cache.key_for(analyzer, unit),
                None => arm
                    .unmaterialized_target
                    .as_ref()
                    .and_then(external_modeled_key),
            };
            let Some(key) = key else {
                common = Some(Vec::new());
                break;
            };
            let (refinements, target, closes) = match cache.answer_for(analyzer, &key) {
                ModelAnswer::Modeled {
                    complete,
                    covers_overrides,
                    normal_return_refinements,
                    target,
                    ..
                } if !normal_return_refinements.is_empty() => (
                    normal_return_refinements,
                    target,
                    complete
                        && (covers_overrides
                            || !target_needs_override_claim(key.has_receiver, false)),
                ),
                ModelAnswer::Modeled { .. }
                | ModelAnswer::Conflict
                | ModelAnswer::InputUnavailable
                | ModelAnswer::Empty => {
                    common = Some(Vec::new());
                    break;
                }
            };
            let reduced = arm
                .unmaterialized_target
                .as_ref()
                .is_some_and(|t| t.receiver_is_first_argument());
            let implicit = arm
                .unmaterialized_target
                .as_ref()
                .is_some_and(|t| t.implicit_receiver);
            let (ordinary, offset) = if reduced {
                if call.receiver.is_none() {
                    common = Some(Vec::new());
                    break;
                }
                (&call.arguments[..], 0)
            } else if !target.has_receiver || implicit || call.receiver.is_some() {
                (&call.arguments[..], 0)
            } else if call_handle.receiver_argument_index(true) == Some(0)
                && call.arguments.first().is_some_and(|a| {
                    a.keyword.is_none()
                        && a.expansion == CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                })
            {
                (&call.arguments[1..], 1)
            } else {
                common = Some(Vec::new());
                break;
            };
            let mapping = if reduced {
                reduced_receiver_argument_mapping(&target, ordinary)
            } else {
                summary_argument_mapping(&target, ordinary)
            };
            let Some(mapping) = mapping else {
                common = Some(Vec::new());
                break;
            };
            let refinements = refinements
                .into_iter()
                .filter_map(|r| {
                    let subject = if reduced && r.parameter_ordinal == 0 {
                        BoundNormalReturnSubject::Receiver
                    } else {
                        let FormalActualBinding::Unique(index) =
                            formal_actual(&mapping, r.parameter_ordinal)
                        else {
                            return None;
                        };
                        BoundNormalReturnSubject::Argument(offset + index)
                    };
                    Some(BoundNormalReturnRefinement {
                        subject,
                        predicate: r.predicate,
                    })
                })
                .collect::<Vec<_>>();
            every_arm_closed &= closes;
            match &mut common {
                None => common = Some(refinements),
                Some(common) => common.retain(|candidate| refinements.contains(candidate)),
            }
        }
        let exhaustive = answer.coverage
            == crate::analyzer::semantic::CandidateCoverage::Exhaustive
            || (answer.coverage == crate::analyzer::semantic::CandidateCoverage::Open
                && residual_discharged(&answer, &answer.unnamed_boundaries, every_arm_closed));
        if !exhaustive || !every_arm_closed {
            continue;
        }
        let establishes = common.unwrap_or_default().into_iter().any(|refinement| {
            let value = match refinement.subject {
                BoundNormalReturnSubject::Receiver => call.receiver,
                BoundNormalReturnSubject::Argument(index) => {
                    call.arguments.get(index).map(|argument| argument.value)
                }
            };
            refinement.predicate == predicate
                && value.is_some_and(|value| condition_values.contains(&value))
        });
        if establishes {
            candidates.push(
                procedure
                    .call_site_handle(call.id)
                    .expect("validated semantic call has a scoped handle"),
            );
        }
    }
    candidates
}

fn result_contract_row_id(site_id: &str, contract: Option<&CompiledResultContract>) -> String {
    let mut digest = LengthDelimitedDigest::new(CALL_RESULT_CONTRACT_ID_DOMAIN);
    digest.push(site_id.as_bytes());
    if let Some(contract) = contract {
        digest.push(&contract.result_ordinal.to_le_bytes());
        if let (Some(condition_result_ordinal), Some(predicate)) =
            (contract.condition_result_ordinal, contract.predicate)
        {
            digest.push(&condition_result_ordinal.to_le_bytes());
            digest.push(result_predicate_label(predicate).as_bytes());
        } else {
            debug_assert!(
                contract.condition_result_ordinal.is_none() && contract.predicate.is_none(),
                "compiled result conditions are present or absent together"
            );
            debug_assert!(
                contract.result_success_predicate.is_some(),
                "direct result contracts carry a result-success predicate"
            );
            digest.push(b"direct-result-validity");
        }
        if let Some(predicate) = contract.result_success_predicate {
            digest.push(result_predicate_label(predicate).as_bytes());
        }
    } else {
        digest.push(b"terminal");
    }
    digest.finish().to_string()
}

fn result_contract_use_row_id(acquisition_id: &str, result_use: &ObservedResultUse) -> String {
    debug_assert!(
        result_use.parameter_ordinal.is_none()
            || result_use.use_kind == ResultContractUseKind::CallArgument,
        "only call-argument result uses may carry a parameter ordinal"
    );
    debug_assert!(
        result_use.use_kind != ResultContractUseKind::CallArgument
            || result_use.parameter_count.is_some() == result_use.parameter_ordinal.is_some(),
        "a call-argument formal count and ordinal are proved together"
    );
    let mut digest = LengthDelimitedDigest::new(RESULT_CONTRACT_USE_ID_DOMAIN);
    digest.push(acquisition_id.as_bytes());
    digest.push(result_use.point_id.as_bytes());
    digest.push(rel_path_string(&result_use.file).as_bytes());
    digest.push(&result_use.range.start_byte.to_le_bytes());
    digest.push(&result_use.range.end_byte.to_le_bytes());
    digest.push(result_use.use_kind.label().as_bytes());
    digest.push(result_use.timing.label().as_bytes());
    if let Some(ast_id) = &result_use.ast_id {
        digest.push(ast_id.as_bytes());
    }
    if let Some(site_id) = &result_use.operation_site_id {
        digest.push(site_id.as_bytes());
    }
    if let Some(parameter_ordinal) = result_use.parameter_ordinal {
        digest.push(&parameter_ordinal.to_le_bytes());
    }
    digest.finish().to_string()
}

pub(super) const fn result_predicate_label(predicate: CompiledResultPredicate) -> &'static str {
    match predicate {
        CompiledResultPredicate::Null => "null",
        CompiledResultPredicate::NonNull => "non_null",
        CompiledResultPredicate::True => "true",
        CompiledResultPredicate::False => "false",
        CompiledResultPredicate::Eof => "eof",
        CompiledResultPredicate::NonZero => "nonzero",
        CompiledResultPredicate::MinusOne => "minus_one",
    }
}

/// Native declaration proofs can retain an ordinary negative/open value after
/// a store or prepared-source failure. Retain the read provenance too.
/// Coverage and its derivation provenance travel together. Open is a shape of
/// answer, not evidence of a provider failure.
#[derive(Clone, Copy, Debug)]
struct EffectDerivationCoverage {
    coverage: EffectCoverage,
    incompleteness: Incompleteness,
}

impl EffectDerivationCoverage {
    fn new(coverage: EffectCoverage, incompleteness: Incompleteness) -> Self {
        let incompleteness = if coverage == EffectCoverage::Truncated {
            incompleteness.combine(Incompleteness::Operational(
                DerivationExecutionCause::Budget,
            ))
        } else {
            incompleteness
        };
        Self {
            coverage,
            incompleteness,
        }
    }
}

fn record_result_contract_dispatch_coverage(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
) {
    record_result_contract_incomplete(
        analyzer,
        cache,
        diagnostics,
        file,
        coverage,
        "dispatch did not establish one exhaustive result-contract answer",
    );
}

fn record_result_obligation_coverage(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
) {
    record_effect_coverage_incomplete(
        analyzer,
        cache,
        diagnostics,
        file,
        coverage,
        CodeQueryDiagnosticCode::ResultObligationDerivationIncomplete,
        "reviewed result-use obligation or exact discard proof is incomplete",
    );
}

fn record_result_contract_guard_coverage(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
) {
    record_result_contract_incomplete(
        analyzer,
        cache,
        diagnostics,
        file,
        coverage,
        "success-guard projection did not establish one exhaustive result-contract answer",
    );
}

fn record_result_contract_use_coverage(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
) {
    record_result_contract_incomplete(
        analyzer,
        cache,
        diagnostics,
        file,
        coverage,
        "result-use validation did not establish one exhaustive success-guard answer",
    );
}

fn record_result_contract_incomplete(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
    message: &'static str,
) {
    record_effect_coverage_incomplete(
        analyzer,
        cache,
        diagnostics,
        file,
        coverage,
        CodeQueryDiagnosticCode::ResultContractDerivationIncomplete,
        message,
    );
}

fn record_effect_coverage_incomplete(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectDerivationCoverage,
    code: CodeQueryDiagnosticCode,
    message: &'static str,
) {
    let EffectDerivationCoverage {
        coverage,
        incompleteness,
    } = coverage;
    if coverage == EffectCoverage::Exhaustive {
        return;
    }
    cache.incomplete = true;
    cache.truncated |= coverage == EffectCoverage::Truncated;
    let diagnostic = super::QueryExecutionState::diagnostic(
        analyzer,
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            // Every caller passes the call-site/anchor file. Match the Option III
            // per-file content provenance contract (55a31d5c967); QueryExecutionState::diagnostic
            // promotes non-Content incompleteness (Operational/ConfiguredCap) back to Global.
            origin_paths: DiagnosticOriginPaths::single_file(file),
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness,
            related: Vec::new(),
            source: None,
            code,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(file).config_label(),
            message: brokk_bifrost_core::bounded_prose!("{message} in `{}`", rel_path_string(file)),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }),
        None,
    );
    let seen = cache
        .reporting
        .result_contract_incomplete_diagnostics
        .entry((file.clone(), message))
        .or_default();
    if seen.contains(&(diagnostic.code, diagnostic.incompleteness)) {
        return;
    }
    seen.push((diagnostic.code, diagnostic.incompleteness));
    diagnostics.push(diagnostic);
}

/// Note a derivation's coverage on the query so the result's completion can
/// state the incompleteness once.
///
/// This is what keeps a non-exhaustive effect relation out of a clean absence
/// verdict: the relational evaluator reads the query's `CodeQueryCompletion`,
/// so a row that admits a missing effect must also make the query incomplete.
fn record_coverage(
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    coverage: EffectCoverage,
) {
    let language = crate::analyzer::common::language_for_file(file).config_label();
    match coverage {
        EffectCoverage::Exhaustive => {}
        EffectCoverage::Truncated => {
            cache.truncated = true;
            if !std::mem::replace(&mut cache.reporting.reported_truncated, true) {
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::EffectBudgetExhausted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language,
                    message:
                        brokk_bifrost_core::bounded_output::BoundedProse::fixed("effect derivation reached a bound; the retained effect set may be missing rows"),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
            }
            cache.incomplete = true;
        }
        EffectCoverage::Open | EffectCoverage::Unsupported => {
            cache.incomplete = true;
        }
    }
}

fn coverage_gap_code(coverage: EffectCoverage) -> Option<CodeQueryDiagnosticCode> {
    match coverage {
        EffectCoverage::Exhaustive => None,
        EffectCoverage::Truncated => Some(CodeQueryDiagnosticCode::EffectBudgetExhausted),
        EffectCoverage::Open | EffectCoverage::Unsupported => {
            Some(CodeQueryDiagnosticCode::EffectDerivationIncomplete)
        }
    }
}

fn operational_call_site_recorded(
    diagnostics: &[CodeQueryDiagnostic],
    file: &ProjectFile,
    range: Range,
) -> bool {
    let path = rel_path_string(file);
    diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::EffectDerivationIncomplete
            && diagnostic.incompleteness != Incompleteness::Content
            && diagnostic.source.as_ref().is_some_and(|source| {
                source.path == path
                    && source.start_byte == range.start_byte
                    && source.end_byte == range.end_byte
            })
    })
}

fn record_call_coverage_site(
    path: &str,
    location: Option<GapSiteLocation>,
    coverage: EffectCoverage,
    reason: Option<EffectReason>,
) {
    let Some(code) = coverage_gap_code(coverage) else {
        return;
    };
    let message = match reason {
        Some(reason) => format!("call effect coverage is {coverage:?} ({reason:?})"),
        None => format!("call effect coverage is {coverage:?}"),
    };
    let site = WorkspaceRelativePath::new(path)
        .ok()
        .and_then(|path| GapSite::site(path, location, &message));
    GapCapture::record_gap_site(code, site);
}

fn record_procedure_coverage_site(
    path: &str,
    location: Option<GapSiteLocation>,
    callable: &str,
    coverage: EffectCoverage,
    reason: Option<EffectReason>,
) {
    let Some(code) = coverage_gap_code(coverage) else {
        return;
    };
    let message = format!("{callable}: execution coverage={coverage:?}, reason={reason:?}");
    let site = WorkspaceRelativePath::new(path)
        .ok()
        .and_then(|path| GapSite::site(path, location, &message));
    GapCapture::record_gap_site(code, site);
}

#[allow(clippy::too_many_arguments)]
fn record_root_coverage_diagnostic(
    analyzer: &dyn IAnalyzer,
    sources: &mut PipelineRenderCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    range: Range,
    callable: &str,
    coverage: EffectCoverage,
    reason: Option<EffectReason>,
    incompleteness: Incompleteness,
) -> bool {
    let diagnostic = CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness,
        source: Some(CodeQuerySourceSpan {
            path: rel_path_string(file),
            range: render::render_source_range(analyzer, file, &range, sources),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        }),
        related: Vec::new(),
        code: coverage_gap_code(coverage).expect("root diagnostic requires incomplete coverage"),
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "{callable}: execution coverage={coverage:?}, reason={reason:?}"
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    if incompleteness == Incompleteness::Content {
        let capture = GapCapture::enter(true);
        diagnostics.push(CodeQueryDiagnostic::new(diagnostic));
        drop(capture);
        false
    } else {
        diagnostics.push(CodeQueryDiagnostic::new_with_gap_callable(
            diagnostic,
            Some(callable.to_owned()),
        ));
        true
    }
}

/// Report one open callee at its own source, independently of the requesting root.
/// Exact repeats are deduplicated by policy diagnostic normalization.
fn record_open_callee(
    analyzer: &dyn IAnalyzer,
    sources: &mut PipelineRenderCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    range: Option<Range>,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    incompleteness: Incompleteness,
) -> GapEvidence {
    let diagnostic = CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness,
        source: range.map(|range| CodeQuerySourceSpan {
            path: rel_path_string(file),
            range: render::render_source_range(analyzer, file, &range, sources),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        }),
        related: Vec::new(),
        code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    };
    if incompleteness != Incompleteness::Content {
        // A provider or budget failure may affect more than this site, even
        // if receiver specialization later proves this site unreachable.
        diagnostics.push(CodeQueryDiagnostic::new(diagnostic));
        return GapEvidence::default();
    }
    // This content diagnostic belongs to one effect-graph site. Preserve its
    // event separately until the graph proves whether that site is reachable.
    let capture = GapCapture::enter(true);
    diagnostics.push(CodeQueryDiagnostic::new(diagnostic));
    let evidence = capture.evidence();
    drop(capture);
    evidence
}

/// One call site's dispatch answer, reduced to what both row families need.
struct DispatchedArms {
    status: CallEffectSiteStatus,
    arms: Vec<DispatchedArm>,
    call_contexts: Vec<super::dispatch::DispatchCallContext>,
    gap_evidence: GapEvidence,
}

/// One arm plus its exact semantic caller and optional graph target. Keeping
/// this association intact prevents a nested callable's source-contained call
/// from becoming an edge of its lexical parent.
struct DispatchedArm {
    /// Index into the same cached oracle answer, before effect-row sorting.
    dispatch_index: usize,
    effect: CallEffectArm,
    call_context: usize,
    callee: Option<CodeUnit>,
    external_callee: Option<ExternalEffectCallee>,
}

/// One external member an activated summary declares effects for: a leaf of the
/// effect graph, carrying those declarations and what establishes them.
#[derive(Debug, Clone)]
struct ExternalEffectCallee {
    key: ModeledProcedureKey,
    declared: Vec<BoundDeclaredEffect>,
    /// `CompleteSummary` when the summary is the member's whole effect set, so
    /// the leaf keeps its callers exhaustive. `Unestablished` when the pack
    /// declares effects the caller should still see but does not claim to state
    /// them all, so the leaf reports the same open coverage an unread body does.
    basis: EffectNodeBasis,
    callback_not_followed: bool,
    unknown_execution: bool,
}

/// Whether a dispatch arm to the external member `key` is known to name
/// exactly one implementation. The oracle marks a Rust external receiver arm
/// Complete only through the exact closed bound-receiver proof: one inherent
/// method on one concrete nominal type, which nothing can override. Go's
/// closed concrete-receiver arms carry the same proof but are not admitted
/// here yet, so their summaries still need an override claim and the leaf
/// fails closed. Other languages' Complete external arms make no
/// exact-dispatch claim.
fn external_arm_dispatch_is_exact(key: &ModeledProcedureKey, arm_complete: bool) -> bool {
    arm_complete && key.language == Language::Rust.config_label()
}

/// Classify one arm whose callee the workspace does not materialize, and mint
/// the graph leaf it contributes, if any.
///
/// Three answers are possible and the difference between them is the whole
/// honesty rule of this slice.
///
/// * A *complete* summary that also speaks for every implementation the
///   workspace cannot see is the arm's whole answer, so the arm closes. An
///   empty declared list under that condition is the reviewed claim "this
///   member performs no declared effect" -- the known-empty proof Milestone L
///   rests on -- and refusing to believe it is what made authored external
///   content inert here. "Speaks for every implementation" is #2371's rule
///   verbatim: an explicit `covers_overrides`, or a receiverless callee, which
///   has no overrides to cover and whose complete summary is therefore already
///   the whole statement.
/// * Any other summary still *declares* what it declares. Those effects reach
///   the caller, because a partial model of an external member is exactly how a
///   positive claim like "this writes to a stream" is authored, but the arm
///   does not close: an undeclared effect may still happen below it.
/// * A conflict between activated packs, and no summary at all, claim nothing.
///
/// A Rust arm the dispatch reports Complete is exact dispatch
/// ([`external_arm_dispatch_is_exact`]), so it also speaks for its one
/// implementation without an override claim (#12846).
fn external_arm_lookup(
    answer: ModelAnswer,
    key: &ModeledProcedureKey,
    arm_complete: bool,
) -> (ArmLookup, Option<ExternalEffectCallee>) {
    let (complete, covers_overrides, effects, callback_not_followed, unknown_execution) =
        match answer {
            ModelAnswer::Modeled {
                complete,
                covers_overrides,
                effects,
                callback_not_followed,
                unknown_execution,
                ..
            } => (
                complete,
                covers_overrides,
                effects,
                callback_not_followed,
                unknown_execution,
            ),
            ModelAnswer::Conflict => return (ArmLookup::Conflict, None),
            ModelAnswer::InputUnavailable => return (ArmLookup::InputUnavailable, None),
            ModelAnswer::Empty => return (ArmLookup::Unmodeled { analyzable: false }, None),
        };
    let closes = complete
        && (covers_overrides
            || !target_needs_override_claim(
                key.has_receiver,
                external_arm_dispatch_is_exact(key, arm_complete),
            ));
    if !closes && effects.is_empty() {
        let leaf = (callback_not_followed || unknown_execution).then(|| ExternalEffectCallee {
            key: key.clone(),
            declared: Vec::new(),
            basis: EffectNodeBasis::Unestablished,
            callback_not_followed,
            unknown_execution,
        });
        return (ArmLookup::Unmodeled { analyzable: false }, leaf);
    }
    let leaf = ExternalEffectCallee {
        key: key.clone(),
        declared: effects.clone(),
        callback_not_followed,
        unknown_execution,
        basis: if closes {
            EffectNodeBasis::CompleteSummary
        } else {
            EffectNodeBasis::Unestablished
        },
    };
    let lookup = if closes {
        ArmLookup::SummarizedExternal(effects)
    } else {
        ArmLookup::Declared(effects)
    };
    (lookup, Some(leaf))
}

/// Only ask the authored model store after the target proves its identity is
/// applicable to this call. Name-only Rust targets can lack that proof.
fn unmaterialized_effect_lookup(
    target: Option<&UnmaterializedExternalTarget>,
    complete: bool,
    answer_for: impl FnOnce(&ModeledProcedureKey) -> ModelAnswer,
) -> (
    Option<ModeledProcedureKey>,
    ArmLookup,
    Option<ExternalEffectCallee>,
) {
    let Some(key) = target.and_then(external_modeled_key) else {
        return (None, ArmLookup::Unmodeled { analyzable: false }, None);
    };
    let (lookup, leaf) = external_arm_lookup(answer_for(&key), &key, complete);
    (Some(key), lookup, leaf)
}

/// Pair retained dispatch arms with their authored declarations. Coverage
/// adjudication remains separate so the native client can preserve the
/// producer's exact coverage and residuals.
fn classify_dispatch_arms(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    answer: &super::dispatch::DispatchSiteAnswer,
) -> Vec<DispatchedArm> {
    let mut arms = Vec::with_capacity(answer.arms.len());
    for (dispatch_index, arm) in answer.arms.iter().enumerate() {
        let callee = arm.target_unit.clone();
        let mut external_callee = None;
        let proof = if arm.proof == DispatchProof::Proven {
            EffectProof::Proven
        } else {
            EffectProof::Unproven
        };
        let complete = arm.completeness == DispatchCompleteness::Complete;
        let (key, lookup, declaration_id) = match &arm.target_unit {
            Some(unit) => {
                let declaration_id = Some(declaration_identity(unit));
                match cache.key_for(analyzer, unit) {
                    Some(key) => {
                        let lookup = match cache.answer_for(analyzer, &key) {
                            ModelAnswer::Modeled { effects, .. } if !effects.is_empty() => {
                                ArmLookup::Declared(effects)
                            }
                            ModelAnswer::Conflict => ArmLookup::Conflict,
                            ModelAnswer::InputUnavailable => ArmLookup::InputUnavailable,
                            // The target is a workspace declaration with a
                            // readable body, so its own effects are reachable
                            // through propagation rather than missing. A
                            // summary that declares none therefore adds
                            // nothing, whatever its completeness claims.
                            ModelAnswer::Modeled { .. } | ModelAnswer::Empty => {
                                ArmLookup::Unmodeled { analyzable: true }
                            }
                        };
                        (Some(key), lookup, declaration_id)
                    }
                    None => (None, ArmLookup::Unkeyable, declaration_id),
                }
            }
            // The oracle named a target the workspace does not materialize, so
            // there is no declaration to key a lookup from. When the resolver
            // published the callee's canonical member identity, the activated
            // packs are asked for that identity directly -- the same lookup
            // #1978 binds a data-flow summary to an unmaterialized external
            // callee with. An arm the resolver could not name has no identity
            // at all and stays unmodeled, which is the #2579 family.
            None => {
                let (key, lookup, leaf) = unmaterialized_effect_lookup(
                    arm.unmaterialized_target.as_ref(),
                    complete,
                    |key| cache.answer_for(analyzer, key),
                );
                external_callee = leaf;
                (key, lookup, None)
            }
        };
        arms.push(DispatchedArm {
            dispatch_index,
            effect: CallEffectArm {
                target_id: arm.target_id.clone(),
                callee_declaration_id: declaration_id,
                key,
                proof,
                complete,
                execution_timing: arm.execution_timing,
                lookup,
            },
            call_context: arm.call_context,
            callee,
            external_callee,
        });
    }
    arms.sort_by(|left, right| {
        (&left.effect.target_id, left.call_context)
            .cmp(&(&right.effect.target_id, right.call_context))
    });
    arms
}

/// Run dispatch at one call range and pair every arm with its pack answer.
fn dispatch_arms(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    range: Range,
) -> DispatchedArms {
    let (answer, dispatch_incompleteness) =
        cache.dispatch_at_source_with_cause(semantic, file, range);
    dispatched_arms_from_answer(
        analyzer,
        cache,
        diagnostics,
        file,
        range,
        &answer,
        dispatch_incompleteness,
    )
}

/// Classify one dispatch answer at one call range, pairing every arm with
/// its pack answer and reporting the site when it stays open.
fn dispatched_arms_from_answer(
    analyzer: &dyn IAnalyzer,
    cache: &mut EffectTraversalCache,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    file: &ProjectFile,
    range: Range,
    answer: &super::dispatch::DispatchSiteAnswer,
    dispatch_incompleteness: Incompleteness,
) -> DispatchedArms {
    let arms = classify_dispatch_arms(analyzer, cache, answer);
    let mut gap_evidence = GapEvidence::default();
    // The site's coverage is read after the arms are classified: whether an
    // unresolved residual is discharged depends on what the activated packs
    // answered for the arms beside it.
    let coverage = site_coverage(answer, &arms);
    let status = match answer.outcome {
        "resolved" | "ambiguous" => CallEffectSiteStatus::Answered { coverage },
        "unsupported" => CallEffectSiteStatus::Interrupted {
            reason: EffectReason::DispatchUnsupported,
        },
        "cancelled" | "exceeded_budget" => CallEffectSiteStatus::Interrupted {
            reason: EffectReason::DispatchInterrupted,
        },
        _ if arms.is_empty() => CallEffectSiteStatus::Interrupted {
            reason: EffectReason::DispatchUnresolved,
        },
        _ => CallEffectSiteStatus::Answered { coverage },
    };
    let site = format!(
        "{}:bytes[{}..{}]",
        rel_path_string(file),
        range.start_byte,
        range.end_byte
    );
    if !coverage.is_exhaustive()
        || matches!(status, CallEffectSiteStatus::Interrupted { .. })
        || arms
            .iter()
            .any(|arm| !arm.effect.complete && !arm.effect.lookup.is_closed_by_summary())
    {
        gap_evidence = gap_evidence.union(record_open_callee(
            analyzer,
            &mut cache.diagnostic_sources,
            diagnostics,
            file,
            Some(range),
            {
                let items = answer
                    .unnamed_boundaries
                    .iter()
                    .map(|item| item as &dyn std::fmt::Debug)
                    .chain(
                        answer
                            .coverage_reasons
                            .iter()
                            .map(|item| item as &dyn std::fmt::Debug),
                    )
                    .collect::<Vec<_>>();
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "{site}: dispatch={}, coverage={coverage:?}, unsupported={:?}, limit={:?}, residuals={:?}, reasons={:?}",
                        answer.outcome,
                        answer.semantic_unsupported,
                        answer.exceeded_limit,
                        answer
                            .unnamed_boundaries
                            .iter()
                            .map(|boundary| boundary.label())
                            .collect::<Vec<_>>(),
                        answer.coverage_reasons
                    ),
                    format_args!(
                        "{site}: dispatch={}, coverage={coverage:?}, unsupported={:?}, limit={:?}; residuals and reasons",
                        answer.outcome, answer.semantic_unsupported, answer.exceeded_limit
                    ),
                    items.iter(),
                )
            },
            dispatch_incompleteness,
        ));
    }
    for arm in &arms {
        let reason = match &arm.effect.lookup {
            ArmLookup::Unkeyable => Some("CalleeUnkeyable"),
            ArmLookup::Conflict => Some("ModelConflict"),
            ArmLookup::InputUnavailable => Some("ModelInputUnavailable"),
            ArmLookup::Unmodeled { analyzable: false } => Some("CalleeUnmodeled"),
            ArmLookup::Declared(_) if arm.external_callee.is_some() => Some("IncompleteSummary"),
            _ => None,
        };
        if let Some(reason) = reason {
            let (callee_file, callee_range) = match &arm.callee {
                Some(callee) => (callee.source(), analyzer.ranges_of(callee).first().copied()),
                None => (file, Some(range)),
            };
            gap_evidence = gap_evidence.union(record_open_callee(
                analyzer,
                &mut cache.diagnostic_sources,
                diagnostics,
                callee_file,
                callee_range,
                brokk_bifrost_core::bounded_prose!(
                    "{reason}, callee={:?}, target={:?}",
                    arm.effect.key,
                    arm.effect.target_id
                ),
                Incompleteness::Content,
            ));
        }
    }
    DispatchedArms {
        status,
        arms,
        call_contexts: answer.call_contexts.clone(),
        gap_evidence,
    }
}

fn coverage_for(coverage: crate::analyzer::semantic::CandidateCoverage) -> EffectCoverage {
    use crate::analyzer::semantic::CandidateCoverage;
    match coverage {
        CandidateCoverage::Exhaustive => EffectCoverage::Exhaustive,
        CandidateCoverage::Open => EffectCoverage::Open,
        CandidateCoverage::Truncated => EffectCoverage::Truncated,
    }
}

/// The candidate coverage one site contributes to its effect rows: the dispatch
/// oracle's own answer, with two proof-carrying reinterpretations of `Open`.
///
/// `Open` is not one fact. `workspace_oracle::dispatch_coverage` publishes it
/// both when the callee simply has no workspace definition
/// (`DefinitionLookupStatus::NotFound` and its neighbours, which is every
/// external call) and when the oracle found a residual it could not name. Read
/// as "a callee may be missing", the first spelling makes an external call
/// permanently non-exhaustive no matter what a pack says about it, which is
/// what left authored external content unusable in this relation.
///
/// What actually says the arm set is incomplete is a residual boundary. Those
/// carry no locator, so they never become arms, and `unnamed_boundaries` is the
/// only place they are visible here. Two shapes upgrade:
///
/// * No residual at all, and at least one arm. Then the callee set is exactly
///   the arms, and whether the site is exhaustive is decided arm by arm by
///   `call_effect_report`: an unmodeled, unkeyable or conflicted arm still
///   opens it.
/// * Exactly one `unresolved` residual, at least one arm, and every arm closed
///   by an authored complete summary that speaks for the implementations the
///   workspace cannot see. This is #2371's external-residual discharge rule,
///   the same one `ValueFlowPlan::authored_arm_closure` applies to taint, held
///   to the same guards: a `truncated` residual, a second residual, an
///   `external` boundary that named nothing, and any arm the summary does not
///   close all refuse it.
///
/// The armless family of #2579 is untouched: those sites publish a residual and
/// no arm at all, so both shapes refuse them and no target-keyed content can
/// address them.
fn site_coverage(
    answer: &super::dispatch::DispatchSiteAnswer,
    arms: &[DispatchedArm],
) -> EffectCoverage {
    use crate::analyzer::semantic::CandidateCoverage;
    // An arm without authority to bind a summary cannot become exhaustive,
    // even if another summary could otherwise discharge an unresolved residual.
    if answer.arms.iter().any(|arm| {
        arm.unmaterialized_target
            .as_ref()
            .is_some_and(|target| !target.admits_authored_summary())
    }) {
        return EffectCoverage::Open;
    }
    if answer.coverage != CandidateCoverage::Open || arms.is_empty() {
        return coverage_for(answer.coverage);
    }
    let arms_closed = arms
        .iter()
        .all(|arm| arm.effect.lookup.is_closed_by_summary());
    if residual_discharged(answer, &answer.unnamed_boundaries, arms_closed) {
        EffectCoverage::Exhaustive
    } else {
        EffectCoverage::Open
    }
}

/// Whether an `Open` site's unnamed residuals are discharged: none at all, or
/// exactly one `unresolved` residual while every arm is closed by an authored
/// summary (`arms_closed`). An operational stop never is: its unnamed
/// `unresolved` boundary is the stop, not the external residual a summary
/// speaks for, and the answer's `unknown` label also covers ordinary external
/// calls, so only the typed cause separates them (#8971).
fn residual_discharged(
    answer: &super::dispatch::DispatchSiteAnswer,
    residuals: &[DispatchBoundaryClass],
    arms_closed: bool,
) -> bool {
    !answer.has_operational_stop
        && match residuals {
            [] => true,
            [DispatchBoundaryClass::Unresolved] => arms_closed,
            _ => false,
        }
}

/// The `declaration` domain's own identity for one workspace unit, so an
/// effect row joins a declaration row by id equality.
fn declaration_identity(unit: &CodeUnit) -> String {
    unit.declaration_id().to_string()
}

/// Derive the transitive effect summary of one declaration.
#[allow(clippy::too_many_arguments)]
pub(super) fn procedure_effect_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    declaration: &DeclarationValue,
) -> Vec<PipelineExpansion> {
    procedure_effect_expansions_for_root(
        analyzer,
        semantic,
        cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        cache_profile,
        declaration,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn procedure_effect_expansions_for_procedure(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    procedure: &SemanticProcedureValue,
) -> Vec<PipelineExpansion> {
    let locator = procedure.handle.semantics().locator();
    let file = procedure.file();
    let unit = super::dispatch::declaration_at_locator(analyzer, locator, file)
        .expect("a published procedure row has an enclosing indexed declaration");
    let span = procedure.byte_span();
    let range = analyzer
        .ranges_of(&unit)
        .into_iter()
        .filter(|range| range.start_byte <= span.start && span.end <= range.end_byte)
        .min_by_key(|range| range.end_byte - range.start_byte)
        .expect("the enclosing indexed declaration contains the procedure row");
    let declaration = DeclarationValue::new(unit, range);
    procedure_effect_expansions_for_root(
        analyzer,
        semantic,
        cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        cache_profile,
        &declaration,
        Some(procedure),
    )
}

#[allow(clippy::too_many_arguments)]
fn procedure_effect_expansions_for_root(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    declaration: &DeclarationValue,
    root_procedure: Option<&SemanticProcedureValue>,
) -> Vec<PipelineExpansion> {
    let identity = root_procedure.map_or_else(
        || declaration_identity(&declaration.unit),
        SemanticProcedureValue::wire_id,
    );
    let (range, site_id) = root_procedure.map_or_else(
        || (declaration.range, declaration.site_id()),
        |procedure| {
            let span = procedure.byte_span();
            let public_range = procedure.public().range;
            let range = Range {
                start_byte: span.start,
                end_byte: span.end,
                start_line: public_range.start_line,
                end_line: public_range.end_line,
            };
            let site_id = declaration
                .unit
                .declaration_site_id(range.start_byte, range.end_byte)
                .to_string();
            (range, site_id)
        },
    );
    let callable_name = root_procedure.map_or_else(
        || declaration.unit.fq_name(),
        |procedure| {
            format!(
                "{} ({})",
                declaration.unit.fq_name(),
                procedure.public().procedure_kind
            )
        },
    );
    let mut recorded_display_site = false;
    let report = match cache.reports.read(&memo_attribution(analyzer), |reports| {
        reports.get(&identity).cloned()
    }) {
        Some(report) => {
            semantic.effect_work.request_hits = semantic.effect_work.request_hits.saturating_add(1);
            report
        }
        None if compose::admitted(declaration) => {
            let (report, recorded) = compose::report(
                semantic,
                cache,
                budget,
                limits,
                cancellation,
                diagnostics,
                cache_profile,
                declaration,
                root_procedure,
                &identity,
                range,
            );
            recorded_display_site = recorded;
            cache
                .reports
                .read_mut(&memo_attribution(analyzer), |reports| {
                    reports.insert(identity.clone(), Arc::clone(&report));
                });
            report
        }
        None => {
            semantic.effect_work.acquisitions = semantic.effect_work.acquisitions.saturating_add(1);
            let graph = discover_effect_graph(
                analyzer,
                semantic,
                cache,
                budget,
                limits,
                cancellation,
                diagnostics,
                cache_profile,
                declaration,
                root_procedure,
                ProcedureEffectBudget::default(),
            );
            semantic.effect_work.acquired_procedures = semantic
                .effect_work
                .acquired_procedures
                .saturating_add(graph.procedures.len() as u64);
            semantic.effect_work.acquired_edges = semantic
                .effect_work
                .acquired_edges
                .saturating_add(graph.edges.len() as u64);
            let summary = summarize_procedure_effects(&graph, ProcedureEffectBudget::default());
            semantic.effect_work.scc_node_visits = semantic
                .effect_work
                .scc_node_visits
                .saturating_add(summary.work.scc_node_visits);
            semantic.effect_work.scc_edge_visits = semantic
                .effect_work
                .scc_edge_visits
                .saturating_add(summary.work.scc_edge_visits);
            semantic.effect_work.scc_components = semantic
                .effect_work
                .scc_components
                .saturating_add(summary.work.scc_components);
            semantic.effect_work.propagation_rounds = semantic
                .effect_work
                .propagation_rounds
                .saturating_add(summary.work.propagation_rounds);
            semantic.effect_work.propagation_node_visits = semantic
                .effect_work
                .propagation_node_visits
                .saturating_add(summary.work.propagation_node_visits);
            semantic.effect_work.propagation_edge_visits = semantic
                .effect_work
                .propagation_edge_visits
                .saturating_add(summary.work.propagation_edge_visits);
            semantic.effect_work.inherited_effect_candidates = semantic
                .effect_work
                .inherited_effect_candidates
                .saturating_add(summary.work.inherited_effect_candidates);
            semantic.effect_work.coverage_rounds = semantic
                .effect_work
                .coverage_rounds
                .saturating_add(summary.work.coverage_rounds);
            semantic.effect_work.coverage_edge_visits = semantic
                .effect_work
                .coverage_edge_visits
                .saturating_add(summary.work.coverage_edge_visits);
            semantic.effect_work.projected_rows = semantic
                .effect_work
                .projected_rows
                .saturating_add(summary.work.projected_rows);
            let reports = summary.reports;
            let mut selected = None;
            for report in reports {
                let report = Arc::new(report);
                if report.procedure_declaration_id == identity {
                    selected = Some(Arc::clone(&report));
                }
                cache
                    .reports
                    .read_mut(&memo_attribution(analyzer), |reports| {
                        reports.insert(report.procedure_declaration_id.clone(), report)
                    });
            }
            match selected {
                Some(report) => report,
                None => return Vec::new(),
            }
        }
    };
    record_coverage(
        cache,
        diagnostics,
        declaration.unit.source(),
        report.coverage,
    );
    if !recorded_display_site && report.coverage != EffectCoverage::Exhaustive {
        let file = declaration.unit.source();
        let rendered =
            render::render_source_range(analyzer, file, &range, &mut cache.diagnostic_sources);
        let location = brokk_bifrost_rql_api::structural::results::gap_site_location(
            Some(callable_name.clone()),
            &rendered,
            range.start_byte,
            range.end_byte,
        );
        record_procedure_coverage_site(
            &rel_path_string(file),
            location,
            &callable_name,
            report.coverage,
            report.reason,
        );
    }
    let subject = ProcedureEffectSubject {
        declaration: declaration.clone(),
        range,
        site_id,
        report,
    };
    (0..subject.report.rows.len())
        .map(|index| {
            pipeline_expansion(PipelineValue::ProcedureEffect(Box::new(
                ProcedureEffectValue {
                    subject: subject.clone(),
                    index,
                },
            )))
        })
        .collect()
}

/// One procedure node's identity in the effect graph: its declaration and,
/// for a root selected by its semantic procedure row, that procedure.
type EffectUnitKey = (CodeUnit, Option<String>);

/// The receiver classes one specialized procedure node assumes: sorted
/// `(parameter ordinal, class)` pairs, classes named in the procedure's own
/// language (#12968). The empty context is the context-free node.
type ReceiverContext = Box<[(u32, Box<str>)]>;

/// One call site of a walked procedure body, kept so a copy of the procedure
/// specialized for receiver classes can be assembled without re-reading its
/// facts (#12968).
struct WalkedSite {
    file: ProjectFile,
    range: Range,
    site_id: String,
    /// The exact semantic call of the site's one matching call context.
    call: Option<DurableCallSiteKey>,
    /// The typed gaps this site contributes to its procedure.
    gaps: Vec<EffectReason>,
    /// The callees this site contributes, in dispatch order.
    arms: Vec<SiteArm>,
    /// For each arm with a workspace callee, the edge the context-free walk
    /// created for it, so specialization can retarget that edge.
    workspace_edges: Vec<Option<usize>>,
    /// The diagnostics this site pushed, as indices into the query's list.
    diagnostics: std::ops::Range<usize>,
    /// Receipt for this site's provisional effect diagnostics.
    gap_evidence: GapEvidence,
    /// When the site's dispatch named no arm and its receiver is the unchanged
    /// value of one of the procedure's parameters, that parameter.
    receiver_parameter: Option<u32>,
}

/// One callee a call site contributes.
#[derive(Clone)]
struct SiteArm {
    callee: Option<CodeUnit>,
    external: Option<ExternalEffectCallee>,
    certainty: EffectCertainty,
    execution_timing: crate::analyzer::semantic::ExecutionTiming,
}

/// The context-free walk of one procedure body.
struct WalkedProcedure {
    body_certainty: EffectCertainty,
    unit: EffectUnitKey,
    depth: usize,
    /// The one semantic procedure every matching call context of the body
    /// names, or `None` when there is none or they disagree. Argument classes
    /// apply to a specialized copy only for this exact procedure.
    procedure: Option<DurableProcedureKey>,
    procedure_disagrees: bool,
    sites: Vec<WalkedSite>,
}

/// A procedure node specialized for one receiver context.
struct SpecializedNode {
    index: usize,
    unit: EffectUnitKey,
    walked: usize,
    context: ReceiverContext,
    /// Diagnostics pushed while assembling this node's discharged sites.
    diagnostics: std::ops::Range<usize>,
    gap_evidence: GapEvidence,
    /// Sites whose recorded diagnostics this node still depends on.
    kept_sites: Vec<usize>,
}

/// The query inputs one effect-graph discovery runs under.
struct EffectWalkInputs<'q, 's> {
    analyzer: &'q dyn IAnalyzer,
    semantic: &'q mut SemanticQueryContext<'s>,
    cache: &'q mut EffectTraversalCache,
    budget: &'q mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&'q CancellationToken>,
    diagnostics: &'q mut Vec<CodeQueryDiagnostic>,
    cache_profile: &'q mut Option<QueryCacheProfile>,
}

struct EffectGraphBuilder {
    graph: EffectGraph,
    bounds: ProcedureEffectBudget,
    index_by_unit: HashMap<EffectUnitKey, usize>,
    // External leaves are keyed by their canonical member identity rather than
    // by a workspace unit, so two call sites naming the same external member
    // share one node and one edge target.
    index_by_external: HashMap<ModeledProcedureKey, usize>,
    queue: Vec<(EffectUnitKey, usize)>,
    cursor: usize,
    root_unit: CodeUnit,
    root_procedure_id: Option<String>,
    root_procedure_span: Option<std::ops::Range<usize>>,
    root_procedure_is_declaration: bool,
    /// Context-free walks by node index.
    walked: Vec<WalkedProcedure>,
    walked_by_node: HashMap<usize, usize>,
    /// Parameters whose receiver class could discharge a call of the procedure,
    /// directly or by passing the parameter on.
    interest: HashMap<EffectUnitKey, Vec<u32>>,
    specialized: Vec<SpecializedNode>,
    specialized_by_context: HashMap<(EffectUnitKey, ReceiverContext), usize>,
    contexts_per_unit: HashMap<EffectUnitKey, usize>,
}

impl EffectGraphBuilder {
    fn push_node(
        &mut self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        unit: &CodeUnit,
        procedure_id: Option<&str>,
        display_name: Option<String>,
    ) -> Option<usize> {
        let key = (unit.clone(), procedure_id.map(str::to_owned));
        if let Some(index) = self.index_by_unit.get(&key) {
            return Some(*index);
        }
        if !self.admit_node() {
            return None;
        }
        let analyzer = inputs.analyzer;
        let identity = procedure_id.map_or_else(|| declaration_identity(unit), str::to_owned);
        let declaration_only =
            SignatureMetadata::unit_is_declaration_only(&analyzer.signature_metadata(unit));
        let (declared, basis, callback_not_followed, unknown_execution) =
            match inputs.cache.key_for(analyzer, unit) {
                Some(key) => match inputs.cache.answer_for(analyzer, &key) {
                    ModelAnswer::Modeled {
                        complete,
                        covers_overrides,
                        effects,
                        callback_not_followed,
                        unknown_execution,
                        ..
                    } => {
                        // A declaration with no runnable entry has no body to read,
                        // so only a reviewed summary that speaks for every
                        // implementation can state its effects in full -- the same
                        // closing rule an external member's leaf follows (#3508).
                        // Everything else leaves the declaration's own effect set
                        // unestablished, because the body it would have to read is
                        // not here.
                        let established = declaration_only
                            && complete
                            && (covers_overrides
                                || !target_needs_override_claim(key.has_receiver, false));
                        let basis = if established {
                            EffectNodeBasis::CompleteSummary
                        } else {
                            EffectNodeBasis::Unestablished
                        };
                        (
                            effects,
                            basis,
                            declaration_only && callback_not_followed,
                            declaration_only && unknown_execution,
                        )
                    }
                    ModelAnswer::Conflict | ModelAnswer::InputUnavailable | ModelAnswer::Empty => {
                        (Vec::new(), EffectNodeBasis::Unestablished, false, false)
                    }
                },
                None => (Vec::new(), EffectNodeBasis::Unestablished, false, false),
            };
        let index = self.graph.procedures.len();
        self.graph.procedures.push(EffectGraphProcedure {
            declaration_id: identity,
            display_name: display_name.unwrap_or_else(|| unit.fq_name()),
            declared,
            basis,
            declaration_only,
            local_gaps: [
                callback_not_followed.then_some(EffectReason::ModeledCallbackNotFollowed),
                unknown_execution.then_some(EffectReason::ModeledUnknownCall),
            ]
            .into_iter()
            .flatten()
            .collect(),
        });
        self.index_by_unit.insert(key, index);
        Some(index)
    }

    /// Charge one node against the procedure bound, as every node does, so
    /// neither an authored external member nor a receiver specialization can
    /// buy extra graph capacity.
    fn admit_node(&mut self) -> bool {
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.graph.procedures.len(),
            self.bounds.max_procedures,
        )
        .try_allow(1)
        .is_err()
        {
            self.graph.truncated = true;
            return false;
        }
        true
    }

    fn admit_edge(&mut self) -> bool {
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.graph.edges.len(),
            self.bounds.max_edges,
        )
        .try_allow(1)
        .is_err()
        {
            self.graph.truncated = true;
            return false;
        }
        true
    }

    fn push_external_node(&mut self, external: &ExternalEffectCallee) -> Option<usize> {
        if let Some(index) = self.index_by_external.get(&external.key) {
            return Some(*index);
        }
        if !self.admit_node() {
            return None;
        }
        let index = self.graph.procedures.len();
        self.graph.procedures.push(EffectGraphProcedure {
            declaration_id: external_procedure_identity(&external.key),
            display_name: external.key.display(),
            declared: external.declared.clone(),
            basis: external.basis,
            declaration_only: false,
            local_gaps: Vec::new(),
        });
        self.index_by_external.insert(external.key.clone(), index);
        Some(index)
    }

    /// The graph key of a workspace callee: the root keeps its selected
    /// semantic procedure when the selection is the whole declaration.
    fn callee_key(&self, callee: &CodeUnit) -> EffectUnitKey {
        let procedure_id = (self.root_procedure_is_declaration && *callee == self.root_unit)
            .then(|| self.root_procedure_id.clone())
            .flatten();
        (callee.clone(), procedure_id)
    }

    /// Admit a workspace callee's context-free node and queue its body.
    fn workspace_callee(
        &mut self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        callee: &CodeUnit,
        depth: usize,
    ) -> Option<usize> {
        let key = self.callee_key(callee);
        let index = self.push_node(inputs, &key.0, key.1.as_deref(), None)?;
        // A callee already queued is already going to be walked at a depth no
        // greater than this one. The fixpoint, rather than this walk, resolves
        // cycles.
        if self.queue.iter().all(|(queued, _)| queued != &key) {
            self.queue.push((key, depth.saturating_add(1)));
        }
        Some(index)
    }

    /// Walk every queued body that has not been walked yet.
    fn walk_pending(&mut self, inputs: &mut EffectWalkInputs<'_, '_>) {
        while self.cursor < self.queue.len() {
            let (unit_key, depth) = self.queue[self.cursor].clone();
            self.cursor += 1;
            if inputs
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.graph.truncated = true;
                self.cursor = self.queue.len();
                break;
            }
            let Some(node) = self.index_by_unit.get(&unit_key).copied() else {
                continue;
            };
            if depth > self.bounds.max_depth {
                self.graph.truncated = true;
                continue;
            }
            self.walk_body(inputs, node, unit_key, depth);
        }
    }

    fn walk_body(
        &mut self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        node: usize,
        unit_key: EffectUnitKey,
        depth: usize,
    ) {
        let analyzer = inputs.analyzer;
        let (unit, procedure_scope) = &unit_key;
        let file = unit.source().clone();
        let Some(facts) = inputs.cache.facts_for_effects(
            analyzer,
            inputs.semantic,
            &file,
            inputs.budget,
            inputs.limits,
            inputs.cancellation,
            inputs.diagnostics,
            inputs.cache_profile,
        ) else {
            return;
        };
        let static_const_initializer_calls =
            inputs
                .cache
                .rust_static_const_initializer_calls(analyzer, &file, facts.source());
        let ranges = analyzer.ranges_of(unit);
        // A declaration with no runnable entry has no body to enumerate: its
        // sites are declaration sites, and reading one as a body would claim an
        // empty effect set it never proved (#3508). The node keeps the basis
        // `push_node` decided from the summary answer.
        if ranges.is_empty() || self.graph.procedures[node].declaration_only {
            return;
        }
        self.graph.procedures[node].basis = EffectNodeBasis::BodyRead;
        // One declaration can own several source sites -- a prototype and its
        // out-of-line definition inside one translation unit (#1650) -- and the
        // body is the union of the calls they contain.
        let body_spans = ranges.as_slice();
        let procedure_body_span = if self.root_procedure_id == *procedure_scope {
            self.root_procedure_span.clone()
        } else {
            None
        };

        // The native implementation is unmodeled. Keep written body sites
        // as possible evidence because annotation resolution is conservative.
        let native_candidate = crate::analyzer::common::language_for_file(&file) == Language::Scala
            && inputs
                .cache
                .scala_native_methods(analyzer, &file, facts.source())
                .is_none_or(|methods| {
                    procedure_body_span.as_ref().map_or_else(
                        || {
                            body_spans
                                .iter()
                                .any(|span| methods.may_be_native((span.start_byte, span.end_byte)))
                        },
                        |span| methods.may_be_native((span.start, span.end)),
                    )
                });
        let body_certainty = if native_candidate {
            self.graph.procedures[node]
                .local_gaps
                .push(EffectReason::CalleeUnmodeled);
            EffectCertainty::Possible
        } else {
            EffectCertainty::Definite
        };

        let mut call_nodes = facts
            .nodes()
            .iter()
            .enumerate()
            // Spawn expressions remain selectable through call-shape queries,
            // but their callees do not complete in the caller. Procedure
            // effects here model caller-observable call completion.
            .filter(|(_, fact)| fact.kind == NormalizedKind::Call)
            .filter(|(_, fact)| {
                !static_const_initializer_calls
                    .contains(&(fact.range.start_byte, fact.range.end_byte))
            })
            .filter(|(_, fact)| {
                procedure_body_span.as_ref().map_or_else(
                    || {
                        body_spans.iter().any(|span| {
                            fact.range.start_byte >= span.start_byte
                                && fact.range.end_byte <= span.end_byte
                        })
                    },
                    |span| fact.range.start_byte >= span.start && fact.range.end_byte <= span.end,
                )
            })
            .map(|(id, fact)| (fact.range.start_byte, fact.range.end_byte, id))
            .collect::<Vec<_>>();
        call_nodes.sort_unstable();
        if call_nodes.len() > MAX_CALL_SITES_PER_PROCEDURE {
            call_nodes.truncate(MAX_CALL_SITES_PER_PROCEDURE);
            self.graph.truncated = true;
        }

        let honors_hypotheses = crate::analyzer::languages::language_support_for_hook(
            crate::analyzer::common::language_for_file(&file),
            "honors_receiver_hypotheses",
        )
        .is_some_and(|support| support.honors_receiver_hypotheses());
        let mut walked = WalkedProcedure {
            body_certainty,
            unit: unit_key.clone(),
            depth,
            procedure: None,
            procedure_disagrees: false,
            sites: Vec::new(),
        };
        for (_, _, call_id) in call_nodes {
            if !self.admit_edge() {
                break;
            }
            let call_id = match u32::try_from(call_id) {
                Ok(value) => value,
                Err(_) => continue,
            };
            let Some(shape) = call_shape_for_call(&facts, &file, call_id, None) else {
                continue;
            };
            // A curried sequence reports one site from any of its nodes, so
            // only the site whose own outcome range starts here contributes an
            // edge; the rest would be duplicates of it.
            if shape.outcome.range.start_byte != facts.node(call_id).range.start_byte {
                continue;
            }
            let diagnostics_start = inputs.diagnostics.len();
            let DispatchedArms {
                status,
                arms,
                call_contexts,
                gap_evidence,
            } = dispatch_arms(
                analyzer,
                inputs.semantic,
                inputs.cache,
                inputs.diagnostics,
                &shape.outcome.file,
                shape.outcome.range,
            );
            let mut site = WalkedSite {
                file: shape.outcome.file.clone(),
                range: shape.outcome.range,
                site_id: shape.outcome.site_id.clone(),
                call: None,
                gaps: Vec::new(),
                arms: Vec::new(),
                workspace_edges: Vec::new(),
                diagnostics: diagnostics_start..inputs.diagnostics.len(),
                gap_evidence,
                receiver_parameter: None,
            };
            if let Some(call) = classify_site(
                unit,
                procedure_scope.as_deref(),
                status,
                arms,
                &call_contexts,
                &mut site,
            ) {
                match &walked.procedure {
                    None if !walked.procedure_disagrees => walked.procedure = Some(call.0.clone()),
                    Some(procedure) if *procedure != call.0 => {
                        walked.procedure = None;
                        walked.procedure_disagrees = true;
                    }
                    _ => {}
                }
                if honors_hypotheses && site.arms.is_empty() && !site.gaps.is_empty() {
                    site.receiver_parameter =
                        inputs
                            .cache
                            .receiver_parameter(inputs.semantic, &site.file, &call);
                }
                site.call = Some(call);
            }
            self.graph.procedures[node]
                .local_gaps
                .extend(site.gaps.iter().copied());
            for arm in &site.arms {
                let mut workspace_edge = None;
                if let Some(callee_unit) = &arm.callee {
                    match self.workspace_callee(inputs, callee_unit, depth) {
                        Some(callee) => {
                            workspace_edge = Some(self.graph.edges.len());
                            self.graph.edges.push(EffectGraphEdge {
                                caller: node,
                                callee,
                                site_id: site.site_id.clone(),
                                certainty: arm.certainty.meet(body_certainty),
                                execution_timing: arm.execution_timing,
                            });
                        }
                        None => {
                            self.graph.procedures[node]
                                .local_gaps
                                .push(EffectReason::ProcedureBudgetExhausted);
                            site.workspace_edges.push(None);
                            continue;
                        }
                    }
                }
                site.workspace_edges.push(workspace_edge);
                // An external modeled member is a graph leaf: there is no
                // workspace body to queue, but the exact call timing still
                // composes with its declared effects.
                if let Some(external) = &arm.external {
                    let Some(callee) = self.push_external_node(external) else {
                        self.graph.procedures[node]
                            .local_gaps
                            .push(EffectReason::ProcedureBudgetExhausted);
                        continue;
                    };
                    self.graph.edges.push(EffectGraphEdge {
                        caller: node,
                        callee,
                        site_id: site.site_id.clone(),
                        certainty: arm.certainty.meet(body_certainty),
                        execution_timing: arm.execution_timing,
                    });
                }
            }
            walked.sites.push(site);
        }
        self.graph.procedures[node].local_gaps.sort_unstable();
        self.graph.procedures[node].local_gaps.dedup();
        self.walked_by_node.insert(node, self.walked.len());
        self.walked.push(walked);
    }

    /// Recompute, to a fixpoint over the context-free walks, the parameters
    /// whose receiver class could discharge a call of each procedure: its own
    /// parameter-receiver sites, plus each parameter it passes unchanged to a
    /// callee parameter that is itself of interest. Only edges into a
    /// procedure of interest pay for argument classification.
    fn compute_interest(&mut self, inputs: &mut EffectWalkInputs<'_, '_>) {
        macro_rules! stop_interest {
            () => {
                if crate::cancellation::optional_is_cancelled(inputs.cancellation) {
                    self.graph.truncated = true;
                    return;
                }
            };
        }
        let mut step = 0_usize;
        for walked in &self.walked {
            if crate::cancellation::is_cancelled_at_checkpoint(inputs.cancellation, step) {
                self.graph.truncated = true;
                return;
            }
            step = step.wrapping_add(1);
            let mut parameters = Vec::new();
            for site in &walked.sites {
                if crate::cancellation::is_cancelled_at_checkpoint(inputs.cancellation, step) {
                    self.graph.truncated = true;
                    return;
                }
                step = step.wrapping_add(1);
                if let Some(parameter) = site.receiver_parameter {
                    parameters.push(parameter);
                }
            }
            stop_interest!();
            parameters.sort_unstable();
            stop_interest!();
            parameters.dedup();
            stop_interest!();
            if !parameters.is_empty() {
                let entry = self.interest.entry(walked.unit.clone()).or_default();
                entry.extend(parameters);
                stop_interest!();
                entry.sort_unstable();
                stop_interest!();
                entry.dedup();
                stop_interest!();
            }
        }
        loop {
            if crate::cancellation::is_cancelled_at_checkpoint(inputs.cancellation, step) {
                self.graph.truncated = true;
                return;
            }
            step = step.wrapping_add(1);
            let mut grew = false;
            for walked_index in 0..self.walked.len() {
                if crate::cancellation::is_cancelled_at_checkpoint(inputs.cancellation, step) {
                    self.graph.truncated = true;
                    return;
                }
                step = step.wrapping_add(1);
                for site_index in 0..self.walked[walked_index].sites.len() {
                    if crate::cancellation::is_cancelled_at_checkpoint(inputs.cancellation, step) {
                        self.graph.truncated = true;
                        return;
                    }
                    step = step.wrapping_add(1);
                    let site = &self.walked[walked_index].sites[site_index];
                    let Some(call) = site.call.clone() else {
                        continue;
                    };
                    let file = site.file.clone();
                    let mut callees = Vec::new();
                    for arm in &site.arms {
                        if crate::cancellation::is_cancelled_at_checkpoint(
                            inputs.cancellation,
                            step,
                        ) {
                            self.graph.truncated = true;
                            return;
                        }
                        step = step.wrapping_add(1);
                        if let Some(callee) = &arm.callee {
                            callees.push(self.callee_key(callee));
                        }
                    }
                    for callee in callees {
                        if crate::cancellation::is_cancelled_at_checkpoint(
                            inputs.cancellation,
                            step,
                        ) {
                            self.graph.truncated = true;
                            return;
                        }
                        step = step.wrapping_add(1);
                        let Some(wanted) = self.interest.get(&callee).cloned() else {
                            continue;
                        };
                        if crate::cancellation::optional_is_cancelled(inputs.cancellation) {
                            self.graph.truncated = true;
                            return;
                        }
                        let facts = self.argument_facts(inputs, &file, &call, &callee);
                        if crate::cancellation::optional_is_cancelled(inputs.cancellation) {
                            self.graph.truncated = true;
                            return;
                        }
                        let Some(facts) = facts else {
                            continue;
                        };
                        for ordinal in wanted {
                            if crate::cancellation::is_cancelled_at_checkpoint(
                                inputs.cancellation,
                                step,
                            ) {
                                self.graph.truncated = true;
                                return;
                            }
                            step = step.wrapping_add(1);
                            let mut caller = None;
                            for (candidate, class) in &facts {
                                if crate::cancellation::is_cancelled_at_checkpoint(
                                    inputs.cancellation,
                                    step,
                                ) {
                                    self.graph.truncated = true;
                                    return;
                                }
                                step = step.wrapping_add(1);
                                if *candidate == ordinal {
                                    if let crate::analyzer::semantic::ArgumentClass::CallerParameter(value) = class {
                                        caller = Some(*value);
                                    }
                                    break;
                                }
                            }
                            let Some(caller) = caller else {
                                continue;
                            };
                            let unit = self.walked[walked_index].unit.clone();
                            let entry = self.interest.entry(unit).or_default();
                            if let Err(position) = entry.binary_search(&caller) {
                                stop_interest!();
                                entry.insert(position, caller);
                                stop_interest!();
                                grew = true;
                            }
                        }
                    }
                }
            }
            if !grew {
                break;
            }
        }
    }

    /// The argument classes `call` proves for `callee`, when the call's unique
    /// callee is exactly the semantic procedure the callee's body was walked
    /// as.
    fn argument_facts(
        &self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        file: &ProjectFile,
        call: &DurableCallSiteKey,
        callee: &EffectUnitKey,
    ) -> Option<Vec<(u32, crate::analyzer::semantic::ArgumentClass)>> {
        let walked = self
            .index_by_unit
            .get(callee)
            .and_then(|node| self.walked_by_node.get(node))
            .map(|walked| &self.walked[*walked])?;
        let procedure = walked.procedure.as_ref()?;
        let facts = inputs.cache.argument_classes(inputs.semantic, file, call)?;
        (facts.callee == *procedure).then_some(facts.classes)
    }

    /// The receiver context an edge through `call` gives `callee` when its
    /// caller runs under `caller_context`.
    fn callee_context(
        &self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        file: &ProjectFile,
        call: Option<&DurableCallSiteKey>,
        callee: &EffectUnitKey,
        caller_context: &[(u32, Box<str>)],
    ) -> ReceiverContext {
        let (Some(call), Some(wanted)) = (call, self.interest.get(callee)) else {
            return Box::default();
        };
        let wanted = wanted.clone();
        let Some(facts) = self.argument_facts(inputs, file, call, callee) else {
            return Box::default();
        };
        let mut context = Vec::new();
        for ordinal in wanted {
            let class = match facts
                .iter()
                .find(|(candidate, _)| *candidate == ordinal)
                .map(|(_, class)| class)
            {
                Some(crate::analyzer::semantic::ArgumentClass::Class(class)) => class.clone(),
                Some(crate::analyzer::semantic::ArgumentClass::CallerParameter(caller)) => {
                    match caller_context
                        .iter()
                        .find(|(candidate, _)| candidate == caller)
                    {
                        Some((_, class)) => class.clone(),
                        None => continue,
                    }
                }
                None => continue,
            };
            context.push((ordinal, class));
        }
        context.into_boxed_slice()
    }

    /// The node for `callee` under `context`: the context-free node for the
    /// empty context, otherwise a specialized copy, created on first use.
    /// `None` when the per-procedure context cap or the procedure bound
    /// refuses a new copy.
    fn node_for_context(
        &mut self,
        callee: &EffectUnitKey,
        context: ReceiverContext,
    ) -> Option<usize> {
        let base = *self.index_by_unit.get(callee)?;
        if context.is_empty() {
            return Some(base);
        }
        let key = (callee.clone(), context);
        if let Some(index) = self.specialized_by_context.get(&key) {
            return Some(*index);
        }
        let walked = *self.walked_by_node.get(&base)?;
        // Past the cap the edge keeps the context-free node, and its caller
        // reports the bound: an answer that depends on a limit is operational.
        let count = self
            .contexts_per_unit
            .get(callee)
            .copied()
            .unwrap_or_default();
        if count >= self.bounds.max_receiver_contexts_per_procedure || !self.admit_node() {
            return None;
        }
        self.contexts_per_unit.insert(callee.clone(), count + 1);
        let template = &self.graph.procedures[base];
        let mut digest = LengthDelimitedDigest::new(b"bifrost.effects.receiver_context.v1");
        for (ordinal, class) in key.1.iter() {
            digest.push(&ordinal.to_le_bytes());
            digest.push(class.as_bytes());
        }
        let procedure = EffectGraphProcedure {
            declaration_id: format!("{}|receivers:{}", template.declaration_id, digest.finish()),
            // Witness chains render procedure names; the context is visible
            // in the node's diagnostic instead.
            display_name: template.display_name.clone(),
            declared: template.declared.clone(),
            basis: template.basis,
            declaration_only: template.declaration_only,
            local_gaps: Vec::new(),
        };
        let index = self.graph.procedures.len();
        self.graph.procedures.push(procedure);
        self.specialized.push(SpecializedNode {
            index,
            unit: callee.clone(),
            walked,
            context: key.1.clone(),
            diagnostics: 0..0,
            gap_evidence: GapEvidence::default(),
            kept_sites: Vec::new(),
        });
        self.specialized_by_context.insert(key, index);
        Some(index)
    }

    /// Retarget the context-free node's workspace edges whose call proves
    /// receiver classes for an interested callee.
    fn specialize_context_free_edges(
        &mut self,
        inputs: &mut EffectWalkInputs<'_, '_>,
        walked_index: usize,
    ) {
        let node = *self
            .index_by_unit
            .get(&self.walked[walked_index].unit)
            .expect("a walked procedure has a node");
        for site_index in 0..self.walked[walked_index].sites.len() {
            let site = &self.walked[walked_index].sites[site_index];
            let file = site.file.clone();
            let call = site.call.clone();
            let targets = site
                .arms
                .iter()
                .zip(&site.workspace_edges)
                .filter_map(|(arm, edge)| Some((arm.callee.as_ref()?, (*edge)?)))
                .map(|(callee, edge)| (self.callee_key(callee), edge))
                .collect::<Vec<_>>();
            for (callee, edge) in targets {
                let context = self.callee_context(inputs, &file, call.as_ref(), &callee, &[]);
                if context.is_empty() {
                    continue;
                }
                match self.node_for_context(&callee, context) {
                    Some(target) => self.graph.edges[edge].callee = target,
                    None => self.graph.procedures[node]
                        .local_gaps
                        .push(EffectReason::ProcedureBudgetExhausted),
                }
            }
        }
    }

    /// Assemble one specialized copy from its procedure's context-free walk:
    /// each parameter-receiver site whose parameter the context names is
    /// answered again under that receiver class; every other site contributes
    /// what it contributed to the context-free node, with its workspace
    /// callees specialized by the same rule.
    fn assemble_specialized(&mut self, inputs: &mut EffectWalkInputs<'_, '_>, specialized: usize) {
        let SpecializedNode {
            index: node,
            walked: walked_index,
            ..
        } = self.specialized[specialized];
        let context = self.specialized[specialized].context.clone();
        let (unit, procedure_scope) = self.walked[walked_index].unit.clone();
        let depth = self.walked[walked_index].depth;
        let procedure = self.walked[walked_index].procedure.clone();
        let diagnostics_start = inputs.diagnostics.len();
        let mut gap_evidence = GapEvidence::default();
        let body_certainty = self.walked[walked_index].body_certainty;
        let mut gaps = Vec::new();
        if body_certainty == EffectCertainty::Possible {
            gaps.push(EffectReason::CalleeUnmodeled);
        }
        let mut kept_sites = Vec::new();
        for site_index in 0..self.walked[walked_index].sites.len() {
            let site = &self.walked[walked_index].sites[site_index];
            let file = site.file.clone();
            let range = site.range;
            let site_id = site.site_id.clone();
            let call = site.call.clone();
            let hypothesis = site
                .receiver_parameter
                .and_then(|ordinal| context.iter().find(|(candidate, _)| *candidate == ordinal))
                .filter(|_| {
                    call.as_ref()
                        .zip(procedure.as_ref())
                        .is_some_and(|(call, procedure)| call.0 == *procedure)
                })
                .map(|(_, class)| class.clone());
            let arms = match (hypothesis, &call) {
                (Some(class), Some(call_key)) => {
                    let (answer, incompleteness) =
                        inputs
                            .cache
                            .conditional_dispatch(inputs.semantic, &file, call_key, &class);
                    let DispatchedArms {
                        status,
                        arms,
                        call_contexts,
                        gap_evidence: site_evidence,
                    } = dispatched_arms_from_answer(
                        inputs.analyzer,
                        inputs.cache,
                        inputs.diagnostics,
                        &file,
                        range,
                        &answer,
                        incompleteness,
                    );
                    gap_evidence = gap_evidence.union(site_evidence);
                    let mut discharged = WalkedSite {
                        file: file.clone(),
                        range,
                        site_id: site_id.clone(),
                        call: None,
                        gaps: Vec::new(),
                        arms: Vec::new(),
                        workspace_edges: Vec::new(),
                        diagnostics: 0..0,
                        gap_evidence: GapEvidence::default(),
                        receiver_parameter: None,
                    };
                    classify_site(
                        &unit,
                        procedure_scope.as_deref(),
                        status,
                        arms,
                        &call_contexts,
                        &mut discharged,
                    );
                    gaps.extend(discharged.gaps);
                    discharged.arms
                }
                _ => {
                    gaps.extend(site.gaps.iter().copied());
                    kept_sites.push(site_index);
                    site.arms.clone()
                }
            };
            for arm in arms {
                if !self.admit_edge() {
                    break;
                }
                if let Some(callee_unit) = &arm.callee {
                    let Some(base) = self.workspace_callee(inputs, callee_unit, depth) else {
                        gaps.push(EffectReason::ProcedureBudgetExhausted);
                        continue;
                    };
                    // A callee first named under this hypothesis has no walk
                    // yet; read its body before specializing the edge.
                    if !self.walked_by_node.contains_key(&base) {
                        self.walk_pending(inputs);
                        self.compute_interest(inputs);
                        if inputs
                            .cancellation
                            .is_some_and(CancellationToken::is_cancelled)
                        {
                            return;
                        }
                    }
                    let callee = self.callee_key(callee_unit);
                    let callee_context =
                        self.callee_context(inputs, &file, call.as_ref(), &callee, &context);
                    let target = match self.node_for_context(&callee, callee_context) {
                        Some(target) => target,
                        None => {
                            gaps.push(EffectReason::ProcedureBudgetExhausted);
                            base
                        }
                    };
                    self.graph.edges.push(EffectGraphEdge {
                        caller: node,
                        callee: target,
                        site_id: site_id.clone(),
                        certainty: arm.certainty.meet(body_certainty),
                        execution_timing: arm.execution_timing,
                    });
                }
                if let Some(external) = &arm.external {
                    let Some(callee) = self.push_external_node(external) else {
                        gaps.push(EffectReason::ProcedureBudgetExhausted);
                        continue;
                    };
                    self.graph.edges.push(EffectGraphEdge {
                        caller: node,
                        callee,
                        site_id: site_id.clone(),
                        certainty: arm.certainty.meet(body_certainty),
                        execution_timing: arm.execution_timing,
                    });
                }
            }
        }
        gaps.sort_unstable();
        gaps.dedup();
        self.graph.procedures[node].local_gaps = gaps;
        self.specialized[specialized].diagnostics = diagnostics_start..inputs.diagnostics.len();
        self.specialized[specialized].gap_evidence = gap_evidence;
        self.specialized[specialized].kept_sites = kept_sites;
    }

    /// Specialize procedures for the receiver classes their callers prove
    /// (#12968). Every context-free node's edges are retargeted first, then
    /// each specialized copy is assembled; assembling one can name new
    /// callees and new copies, which join the same worklists.
    fn specialize(&mut self, inputs: &mut EffectWalkInputs<'_, '_>) {
        if self.walked.iter().all(|walked| {
            walked
                .sites
                .iter()
                .all(|site| site.receiver_parameter.is_none())
        }) {
            return;
        }
        self.compute_interest(inputs);
        let mut walked_cursor = 0;
        let mut specialized_cursor = 0;
        loop {
            if inputs
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.graph.truncated = true;
                return;
            }
            if walked_cursor < self.walked.len() {
                self.specialize_context_free_edges(inputs, walked_cursor);
                walked_cursor += 1;
            } else if specialized_cursor < self.specialized.len() {
                self.assemble_specialized(inputs, specialized_cursor);
                specialized_cursor += 1;
            } else {
                return;
            }
        }
    }

    /// The node indices the root reaches.
    fn reachable(&self) -> Vec<bool> {
        let mut reachable = vec![false; self.graph.procedures.len()];
        let mut outgoing = vec![Vec::new(); self.graph.procedures.len()];
        for edge in &self.graph.edges {
            outgoing[edge.caller].push(edge.callee);
        }
        let mut stack = vec![0usize];
        while let Some(node) = stack.pop() {
            if std::mem::replace(&mut reachable[node], true) {
                continue;
            }
            stack.extend(outgoing[node].iter().copied());
        }
        reachable
    }
}

/// Reduce one site's classified dispatch answer to the gaps and callees it
/// contributes to the procedure `unit` (scoped to `procedure_scope` for a root
/// selected by its procedure row). Returns the exact call of the site's one
/// matching call context, if there is exactly one.
fn classify_site(
    unit: &CodeUnit,
    procedure_scope: Option<&str>,
    status: CallEffectSiteStatus,
    arms: Vec<DispatchedArm>,
    call_contexts: &[super::dispatch::DispatchCallContext],
    site: &mut WalkedSite,
) -> Option<DurableCallSiteKey> {
    let in_scope = |context: &super::dispatch::DispatchCallContext| {
        procedure_scope.map_or_else(
            || context.caller_is_exact && context.caller.as_ref() == Some(unit),
            |procedure_id| context.procedure_id == *procedure_id,
        )
    };
    let matching_contexts = call_contexts
        .iter()
        .enumerate()
        .filter_map(|(index, context)| in_scope(context).then_some(index))
        .collect::<HashSet<_>>();
    let unknown_caller = call_contexts
        .iter()
        .any(|context| in_scope(context) && context.caller.is_none());
    if matching_contexts.is_empty() {
        if call_contexts.is_empty() || unknown_caller {
            site.gaps.push(EffectReason::DispatchUnresolved);
        }
        // Every exact context belongs to another semantic procedure: this is
        // a source-contained call in a nested declaration, not an edge of the
        // procedure currently being summarized.
        return None;
    }
    if unknown_caller {
        site.gaps.push(EffectReason::DispatchUnresolved);
    }
    let call = match matching_contexts.iter().collect::<Vec<_>>().as_slice() {
        [index] => call_contexts[**index].call.clone(),
        _ => None,
    };
    let arms = arms
        .into_iter()
        .filter(|arm| matching_contexts.contains(&arm.call_context))
        .collect::<Vec<_>>();
    let site_coverage = match status {
        CallEffectSiteStatus::Answered { coverage } => coverage,
        CallEffectSiteStatus::Interrupted { reason } => {
            site.gaps.push(reason);
            EffectCoverage::Open
        }
    };
    if !site_coverage.is_exhaustive() {
        site.gaps.push(EffectReason::DispatchUnresolved);
    }
    let exact_site = site_coverage.is_exhaustive() && arms.len() == 1 && !unknown_caller;
    for arm in &arms {
        if arm
            .external_callee
            .as_ref()
            .is_some_and(|leaf| leaf.callback_not_followed)
        {
            site.gaps.push(EffectReason::ModeledCallbackNotFollowed);
        }
        if arm
            .external_callee
            .as_ref()
            .is_some_and(|leaf| leaf.unknown_execution)
        {
            site.gaps.push(EffectReason::ModeledUnknownCall);
        }
        match &arm.effect.lookup {
            ArmLookup::Unkeyable => site.gaps.push(EffectReason::CalleeUnkeyable),
            ArmLookup::Conflict => site.gaps.push(EffectReason::ModelConflict),
            ArmLookup::InputUnavailable => site.gaps.push(EffectReason::ModelInputUnavailable),
            ArmLookup::Unmodeled { analyzable: false } => {
                site.gaps.push(EffectReason::CalleeUnmodeled)
            }
            ArmLookup::Declared(_)
            | ArmLookup::SummarizedExternal(_)
            | ArmLookup::Unmodeled { analyzable: true } => {}
        }
    }
    let certainty = if exact_site {
        EffectCertainty::Definite
    } else {
        EffectCertainty::Possible
    };
    site.arms = arms
        .into_iter()
        .map(|arm| SiteArm {
            callee: arm.callee,
            external: arm.external_callee,
            certainty,
            execution_timing: arm.effect.execution_timing,
        })
        .collect();
    call
}

/// Walk the reachable call graph of one declaration, breadth first, bounded.
///
/// A callee is either a workspace callable the dispatch answer named, which the
/// walk queues and reads the body of, or an external member a complete
/// activated summary models, which enters the graph as a leaf: its own callees
/// are outside the workspace and are not analyzable, so it has no outgoing
/// edge, and the summary is what establishes its effect set. Admitting the leaf
/// is what lets a positive declaration on an external member reach a workspace
/// caller's `procedure_effect` rows instead of only closing the call site's own
/// coverage.
///
/// A call whose target the workspace does not index and no pack models, an
/// ambiguous dispatch and an exhausted bound each become a typed gap on the
/// *calling* procedure, so the fixpoint can degrade that procedure's coverage
/// rather than losing the fact.
///
/// #12968: a call whose receiver is the unchanged value of a parameter is
/// answered per receiver context. The root is always the context-free node,
/// so its own parameters stay open; a procedure is specialized only along an
/// edge whose call proves the classes of the arguments it passes, and that
/// copy's answer is used only for that edge. Every other way of invoking the
/// procedure reaches its context-free node or is not part of the root's
/// answer. The summary is parametric, never a union over the workspace's
/// call sites.
#[allow(clippy::too_many_arguments)]
fn discover_effect_graph(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    cache: &mut EffectTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    root: &DeclarationValue,
    root_procedure: Option<&SemanticProcedureValue>,
    bounds: ProcedureEffectBudget,
) -> EffectGraph {
    let root_procedure_id = root_procedure.map(SemanticProcedureValue::wire_id);
    let root_procedure_span = root_procedure.map(SemanticProcedureValue::byte_span);
    let root_procedure_is_declaration = root_procedure_span
        .as_ref()
        .is_some_and(|span| span.start == root.range.start_byte && span.end == root.range.end_byte);
    let mut builder = EffectGraphBuilder {
        graph: EffectGraph::default(),
        bounds,
        index_by_unit: HashMap::default(),
        index_by_external: HashMap::default(),
        queue: Vec::new(),
        cursor: 0,
        root_unit: root.unit.clone(),
        root_procedure_id: root_procedure_id.clone(),
        root_procedure_span,
        root_procedure_is_declaration,
        walked: Vec::new(),
        walked_by_node: HashMap::default(),
        interest: HashMap::default(),
        specialized: Vec::new(),
        specialized_by_context: HashMap::default(),
        contexts_per_unit: HashMap::default(),
    };
    let mut inputs = EffectWalkInputs {
        analyzer,
        semantic,
        cache,
        budget,
        limits,
        cancellation,
        diagnostics,
        cache_profile,
    };
    let root_key = (root.unit.clone(), root_procedure_id.clone());
    let root_display_name = root_procedure.map(|procedure| {
        format!(
            "{} ({})",
            root.unit.fq_name(),
            procedure.public().procedure_kind
        )
    });
    if builder
        .push_node(
            &mut inputs,
            &root.unit,
            root_procedure_id.as_deref(),
            root_display_name,
        )
        .is_none()
    {
        return builder.graph;
    }
    builder.queue.push((root_key, 0));
    builder.walk_pending(&mut inputs);
    builder.specialize(&mut inputs);

    // Diagnostics of sites only an unreachable node depends on are dropped:
    // a context-free node every edge into which was specialized away, or a
    // copy specialized for an edge out of such a node. Nothing else moves, so
    // the order of every retained diagnostic is the order it was found in.
    let reachable = builder.reachable();
    let mut dropped = vec![false; inputs.diagnostics.len()];
    let site_ranges = builder
        .walked
        .iter()
        .flat_map(|walked| walked.sites.iter().map(|site| site.diagnostics.clone()))
        .chain(
            builder
                .specialized
                .iter()
                .map(|node| node.diagnostics.clone()),
        )
        .collect::<Vec<_>>();
    for range in &site_ranges {
        for index in range.clone() {
            dropped[index] = true;
        }
    }
    let mut keep = |range: &std::ops::Range<usize>| {
        for index in range.clone() {
            dropped[index] = false;
        }
    };
    for walked in &builder.walked {
        let node = builder.index_by_unit[&walked.unit];
        if reachable[node] {
            for site in &walked.sites {
                keep(&site.diagnostics);
            }
        }
    }
    for specialized in &builder.specialized {
        if reachable[specialized.index] {
            keep(&specialized.diagnostics);
            for site in &specialized.kept_sites {
                keep(&builder.walked[specialized.walked].sites[*site].diagnostics);
            }
        }
    }
    // A provisional open-site event follows the same reachability proof as
    // its diagnostics. Other events produced while walking the graph stayed
    // in the enclosing capture and cannot be discarded here.
    for walked in &builder.walked {
        for site in &walked.sites {
            if site.diagnostics.clone().any(|index| !dropped[index]) {
                GapCapture::absorb_current(site.gap_evidence.clone());
            }
        }
    }
    for specialized in &builder.specialized {
        if reachable[specialized.index] {
            GapCapture::absorb_current(specialized.gap_evidence.clone());
        }
    }
    if dropped.iter().any(|dropped| *dropped) {
        let mut index = 0;
        inputs.diagnostics.retain(|_| {
            let keep = !dropped[index];
            index += 1;
            keep
        });
    }

    let EffectGraphBuilder {
        mut graph,
        index_by_unit,
        specialized,
        ..
    } = builder;
    graph.edges.sort_by(|left, right| {
        (
            left.caller,
            left.callee,
            &left.site_id,
            left.execution_timing,
        )
            .cmp(&(
                right.caller,
                right.callee,
                &right.site_id,
                right.execution_timing,
            ))
    });
    graph.edges.dedup();
    // Preserve discovery order for raw query diagnostics as well as policy reports.
    let mut indexed_units = index_by_unit
        .iter()
        .map(|((unit, _), node)| (unit, *node, None))
        .chain(
            specialized
                .iter()
                .map(|node| (&node.unit.0, node.index, Some(&node.context))),
        )
        .collect::<Vec<_>>();
    indexed_units.sort_unstable_by_key(|(_, node, _)| *node);
    for (unit, node, context) in indexed_units {
        if !reachable[node] {
            continue;
        }
        let procedure = &graph.procedures[node];
        if !procedure.basis.is_established() || !procedure.local_gaps.is_empty() {
            let receivers = context.map_or_else(String::new, |context| {
                format!(
                    ", receivers={:?}",
                    context
                        .iter()
                        .map(|(ordinal, class)| format!("parameter {ordinal}: {class}"))
                        .collect::<Vec<_>>()
                )
            });
            let evidence = record_open_callee(
                analyzer,
                &mut inputs.cache.diagnostic_sources,
                inputs.diagnostics,
                unit.source(),
                analyzer.ranges_of(unit).first().copied(),
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!(
                        "callee={}, identity={}, basis={:?}{receivers}, reasons={:?}",
                        unit.fq_name(),
                        procedure.declaration_id,
                        procedure.basis,
                        procedure.local_gaps,
                    ),
                    format_args!(
                        "callee={}, identity={}, basis={:?}{receivers}; reasons",
                        unit.fq_name(),
                        procedure.declaration_id,
                        procedure.basis
                    ),
                    procedure.local_gaps.iter(),
                ),
                procedure
                    .local_gaps
                    .iter()
                    .fold(Incompleteness::Content, |cause, reason| {
                        cause.combine(match reason {
                            EffectReason::DispatchInterrupted
                            | EffectReason::ProcedureUnreadable => {
                                Incompleteness::Operational(DerivationExecutionCause::Provider)
                            }
                            EffectReason::DispatchTruncated
                            | EffectReason::ProcedureBudgetExhausted
                            | EffectReason::EffectBudgetExhausted => {
                                Incompleteness::Operational(DerivationExecutionCause::Budget)
                            }
                            EffectReason::DispatchUnresolved
                            | EffectReason::DispatchUnsupported
                            | EffectReason::CalleeUnkeyable
                            | EffectReason::ModelConflict
                            | EffectReason::ModelInputUnavailable
                            | EffectReason::ModelSummaryIncomplete
                            | EffectReason::ModeledCallbackNotFollowed
                            | EffectReason::ModeledUnknownCall
                            | EffectReason::CalleeUnmodeled => Incompleteness::Content,
                        })
                    }),
            );
            GapCapture::absorb_current(evidence);
        }
    }
    graph
}

#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "../../../../../test-support/inline_project.rs"]
mod inline_project;

#[cfg(test)]
mod modeled_call_target_window_tests {
    fn test_summary_target() -> super::CompiledProcedureTarget {
        super::CompiledProcedureTarget {
            path: String::new(),
            symbol: String::new(),
            has_receiver: false,
            variadic: false,
            parameter_count: 0,
            formals: Vec::new(),
        }
    }
    use super::inline_project::InlineTestProject;
    use super::*;

    use crate::analyzer::AnalyzerConfig;
    use crate::analyzer::semantic::{SemanticBudget, SemanticRequest};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22157: bind summary input formals to caller actuals before composing and intersecting refinements"
    )]
    fn effects_summary_formals_bind_to_actuals_before_composition() {
        use crate::analyzer::semantic::{CallSiteId, SemanticCallArgument, ValueId};
        let arg = |n| SemanticCallArgument::direct(ValueId::new(n), ArgumentDomain::Positional);
        let keyword = |n, name| SemanticCallArgument::keyword(ValueId::new(n), name);
        let target: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path": "m.py", "symbol": "f", "has_receiver": false,
            "parameter_count": 3, "variadic": false,
            "formals": [
                {"name":"obj"}, {"name":"optional", "optional":true}, {"name":"cls"}
            ]
        }))
        .unwrap();
        let mapping = summary_argument_mapping(&target, &[arg(0), keyword(1, "cls")]).unwrap();
        assert_eq!(&*mapping, &[0, 2]);
        assert_eq!(formal_actual(&mapping, 1), FormalActualBinding::Omitted);
        assert_eq!(formal_actual(&mapping, 2), FormalActualBinding::Unique(1));
        let reordered =
            summary_argument_mapping(&target, &[keyword(0, "cls"), keyword(1, "obj")]).unwrap();
        assert_eq!(&*reordered, &[2, 0]);
        let leading: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path":"m.py", "symbol":"f", "has_receiver":false, "parameter_count":2,
            "formals":[{"name":"optional","optional":true},{"name":"obj"}]
        }))
        .unwrap();
        let mapping = summary_argument_mapping(&leading, &[keyword(0, "obj")]).unwrap();
        assert_eq!(&*mapping, &[1]);
        let rest: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path":"m.py", "symbol":"f", "has_receiver":false, "parameter_count":2,"variadic":true,
            "formals":[{"name":"obj"},{"name":"args","variadic_kind":"positional"}]
        }))
        .unwrap();
        let mapping = summary_argument_mapping(&rest, &[arg(0), arg(1), arg(2)]).unwrap();
        assert_eq!(&*mapping, &[0, 1, 1]);
        assert_eq!(formal_actual(&mapping, 1), FormalActualBinding::Repeated);
        let legacy = CompiledProcedureTarget {
            parameter_count: 1,
            ..test_summary_target()
        };
        assert!(summary_argument_mapping(&legacy, &[keyword(0, "obj")]).is_none());
        let legacy_rest = CompiledProcedureTarget {
            parameter_count: 2,
            variadic: true,
            ..test_summary_target()
        };
        let mapping = summary_argument_mapping(&legacy_rest, &[arg(0), arg(1), arg(2)]).unwrap();
        assert_eq!(&*mapping, &[0, 1, 1]);
        assert_eq!(formal_actual(&mapping, 0), FormalActualBinding::Unique(0));
        assert_eq!(formal_actual(&mapping, 1), FormalActualBinding::Repeated);
        assert!(reduced_receiver_argument_mapping(&legacy_rest, &[arg(0)]).is_none());
        let rest_receiver = CompiledProcedureTarget {
            parameter_count: 1,
            variadic: true,
            formals: rest.formals[1..].to_vec(),
            ..test_summary_target()
        };
        assert!(reduced_receiver_argument_mapping(&rest_receiver, &[arg(0)]).is_none());
        let mut trailing = arg(0);
        trailing.expansion = CallArgumentExpansion::LastFormal;
        assert!(summary_argument_mapping(&legacy, &[trailing]).is_none());
        assert_eq!(
            &*summary_argument_mapping(&legacy, &[arg(0)]).unwrap(),
            &[0]
        );
        let wrapper = ExactConditionalWrapper {
            call: CallSiteId::new(0),
            inner_parameter_to_outer_parameter: vec![2, 0],
        };
        let refinement = BoundConditionalResultRefinement {
            result_ordinal: 0,
            outcome: true,
            actual_index: 1,
            predicate: CompiledResultPredicate::NonNull,
            proof_effect: CompiledPredicateProofEffect::Establishes,
        };
        let mapped =
            map_conditional_wrapper_refinements(vec![refinement.clone()], &wrapper).unwrap();
        assert_eq!(mapped[0].parameter_ordinal, 0);
        assert_eq!(mapped[0].result_ordinal, 0);
        let mut distinct = refinement.clone();
        distinct.actual_index = 0;
        assert_ne!(refinement, distinct);
        assert_eq!(refinement, refinement.clone());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22157: indirect writes preserve all possible caller actuals"
    )]
    fn effects_indirect_writes_union_bound_actuals() {
        use crate::analyzer::semantic::{
            CallInvocationMode, CallableTargetResolution, ControlContinuation, ExecutionTiming,
            SemanticCallArgument, SemanticCallSite, ValueId,
        };
        use crate::analyzer::usages::effects::{ModeledCallTargetArm, ModeledCallTargetOrigin};
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                "package main\nfunc target(x int) {}\nfunc f() { target(1) }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let shape = test_result_contract_shape(&workspace, &file, "target");
        let mut call = SemanticCallSite {
            id: Default::default(),
            point: Default::default(),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: ValueId::new(0),
            receiver: None,
            member_selection: None,
            arguments: vec![
                SemanticCallArgument::keyword(ValueId::new(1), "a"),
                SemanticCallArgument::keyword(ValueId::new(2), "b"),
            ]
            .into_boxed_slice(),
            normal_results: Box::new([]),
            result: None,
            thrown: None,
            declared_targets: CallableTargetResolution::Unknown,
            target_evidence: Default::default(),
            normal_continuation: ControlContinuation::Unknown,
            exceptional_continuation: ControlContinuation::Unknown,
            source: Default::default(),
            evidence: Default::default(),
        };
        let target = |first: &str, second: &str| -> CompiledProcedureTarget {
            serde_json::from_value(serde_json::json!({
                "path":"x.py", "symbol":"f", "has_receiver":false, "parameter_count":2,
                "formals":[{"name": first},{"name":second}]
            }))
            .unwrap()
        };
        let key = ModeledProcedureKey {
            ruby_is_static: None,
            ruby_workspace_source_path: None,
            language: "python".into(),
            owner: "x".into(),
            member: "one".into(),
            has_receiver: false,
            parameter_count: 2,
        };
        let mut other = key.clone();
        other.member = "two".into();
        let model = |target| ModelAnswer::Modeled {
            target: Arc::new(target),
            complete: true,
            callback_not_followed: false,
            unknown_execution: false,
            normal_continuation_absent: false,
            covers_overrides: false,
            effects: vec![],
            result_contracts: vec![],
            normal_return_refinements: vec![],
            conditional_result_refinements: vec![],
            conditional_indirect_writes: vec![CompiledConditionalIndirectWrite {
                result_ordinal: 0,
                outcome: true,
                parameter_ordinal: 1,
                target: CompiledIndirectWriteTarget::Pointee,
            }],
            preconditions: Some(vec![]),
        };
        let mut cache = EffectTraversalCache::default();
        let attribution = memo_attribution(analyzer);
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), model(target("a", "b")));
            answers.insert(other.clone(), model(target("b", "a")));
        });
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            [(
                shape.report.outcome.site_id.clone(),
                ModeledCallTargetLookup {
                    arms: vec![
                        ModeledCallTargetArm {
                            key: key.clone(),
                            origin: ModeledCallTargetOrigin::UnmaterializedExternal,
                        },
                        ModeledCallTargetArm {
                            key: other.clone(),
                            origin: ModeledCallTargetOrigin::UnmaterializedExternal,
                        },
                    ],
                    call_application: ModeledCallApplication::PackageFunction,
                    coverage: ModeledCallTargetCoverage::Exhaustive,
                },
            )]
            .into_iter()
            .collect(),
        );
        let writes = complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call)
            .expect("bound call")
            .indirect_writes
            .unwrap();
        let mut indices = writes
            .iter()
            .map(|write| write.actual_index)
            .collect::<Vec<_>>();
        indices.sort_unstable();
        assert_eq!(
            indices,
            [0, 1],
            "both possible writes must invalidate their actuals"
        );
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(other.clone(), model(target("a", "b")));
        });
        let writes = complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call)
            .expect("agreeing arms")
            .indirect_writes
            .unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].actual_index, 1);
        let omitted: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path":"x.py", "symbol":"f", "has_receiver":false, "parameter_count":3,
            "formals":[{"name":"a"},{"name":"b","optional":true},{"name":"c"}]
        }))
        .unwrap();
        call.arguments = vec![
            SemanticCallArgument::keyword(ValueId::new(1), "a"),
            SemanticCallArgument::keyword(ValueId::new(2), "c"),
        ]
        .into_boxed_slice();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), model(omitted.clone()));
            answers.insert(other.clone(), model(omitted));
        });
        let writes = complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call)
            .expect("omitted write")
            .indirect_writes
            .unwrap();
        assert!(writes.is_empty());
        let repeated: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path":"x.py", "symbol":"f", "has_receiver":false, "parameter_count":2, "variadic":true,
            "formals":[{"name":"a"},{"name":"args","variadic_kind":"positional"}]
        }))
        .unwrap();
        call.arguments = (0..3)
            .map(|i| SemanticCallArgument::direct(ValueId::new(i), ArgumentDomain::Positional))
            .collect();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), model(repeated.clone()));
            answers.insert(other.clone(), model(repeated));
        });
        let facts =
            complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call).unwrap();
        assert!(facts.preconditions.is_some());
        assert!(
            facts.indirect_writes.is_none(),
            "a repeated formal must not select an arbitrary pointer"
        );
        call.receiver = Some(ValueId::new(0));
        assert!(complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call).is_none());
        call.arguments[0].expansion = CallArgumentExpansion::Spread(ArgumentDomain::Positional);
        let mut receiver_model = model(target("a", "b"));
        let ModelAnswer::Modeled {
            target,
            conditional_indirect_writes,
            preconditions,
            ..
        } = &mut receiver_model
        else {
            panic!("model")
        };
        Arc::make_mut(target).has_receiver = true;
        conditional_indirect_writes.clear();
        *preconditions = Some(vec![CompiledOperationPrecondition {
            input: CompiledSummaryInput::Receiver { path: None },
            predicate: CompiledResultPredicate::NonNull,
        }]);
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), receiver_model.clone());
            answers.insert(other.clone(), receiver_model.clone());
        });
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            [(
                shape.report.outcome.site_id.clone(),
                ModeledCallTargetLookup {
                    arms: vec![ModeledCallTargetArm {
                        key: key.clone(),
                        origin: ModeledCallTargetOrigin::UnmaterializedExternal,
                    }],
                    call_application: ModeledCallApplication::BoundReceiver,
                    coverage: ModeledCallTargetCoverage::Exhaustive,
                },
            )]
            .into_iter()
            .collect(),
        );
        let facts =
            complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call).unwrap();
        assert!(facts.indirect_writes.unwrap().is_empty());
        assert!(receiver_requires_non_null(facts.preconditions.as_deref()));
        let ModelAnswer::Modeled {
            conditional_indirect_writes,
            ..
        } = &mut receiver_model
        else {
            panic!("model")
        };
        conditional_indirect_writes.push(CompiledConditionalIndirectWrite {
            result_ordinal: 0,
            outcome: true,
            parameter_ordinal: 0,
            target: CompiledIndirectWriteTarget::Pointee,
        });
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), receiver_model);
        });
        let facts =
            complete_modeled_call_facts(analyzer, &mut cache, &shape.report, &call).unwrap();
        assert!(facts.indirect_writes.is_none());
        assert!(receiver_requires_non_null(facts.preconditions.as_deref()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22157: modeled preconditions and return refinements use bound caller arguments"
    )]
    fn effects_formal_preconditions_and_return_refinements_bind_actuals() {
        use super::super::dispatch::{DispatchArm, DispatchSiteAnswer, DispatchStatus};
        use crate::analyzer::semantic::{
            CandidateCoverage, ExecutionTiming, SemanticBudget, SemanticRequest,
        };
        use crate::analyzer::usages::effects::{
            ModeledCallTargetArm, ModeledCallTargetOrigin, modeled_procedure_key_for_unit,
        };
        let source = "package main\nfunc target(a, b *int) bool { return true }\nfunc target2(a, b *int) bool { return true }\nfunc f(a, b *int) { if target(a, b) {} }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("semantic artifact");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("f")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .expect("f procedure");
        let call = procedure
            .semantics()
            .call_sites()
            .first()
            .expect("target call");
        let shape = test_result_contract_shape(&workspace, &file, "target");
        let unit = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .expect("target unit");
        let key = modeled_procedure_key_for_unit(analyzer, &unit).expect("target key");
        let target: CompiledProcedureTarget = serde_json::from_value(serde_json::json!({
            "path":"m.go", "symbol":"target", "has_receiver":false, "parameter_count":3,
            "formals":[{"name":"a"},{"name":"omitted","optional":true,"passing_mode":"named_only"},{"name":"b"}]
        })).unwrap();
        let mut cache = EffectTraversalCache::default();
        let attribution = memo_attribution(analyzer);
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(
                key.clone(),
                ModelAnswer::Modeled {
                    target: Arc::new(target),
                    complete: true,
                    callback_not_followed: false,
                    unknown_execution: false,
                    normal_continuation_absent: false,
                    covers_overrides: false,
                    effects: vec![],
                    result_contracts: vec![],
                    normal_return_refinements: vec![CompiledNormalReturnRefinement {
                        parameter_ordinal: 2,
                        predicate: CompiledResultPredicate::NonNull,
                    }],
                    conditional_result_refinements: vec![CompiledConditionalResultRefinement {
                        result_ordinal: 0,
                        outcome: true,
                        parameter_ordinal: 2,
                        predicate: CompiledResultPredicate::NonNull,
                        proof_effect: CompiledPredicateProofEffect::Establishes,
                    }],
                    conditional_indirect_writes: vec![],
                    preconditions: Some(vec![CompiledOperationPrecondition {
                        input: CompiledSummaryInput::Parameter {
                            ordinal: 2,
                            path: None,
                        },
                        predicate: CompiledResultPredicate::NonNull,
                    }]),
                },
            );
        });
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            [(
                shape.report.outcome.site_id.clone(),
                ModeledCallTargetLookup {
                    arms: vec![ModeledCallTargetArm {
                        key: key.clone(),
                        origin: ModeledCallTargetOrigin::WorkspaceBody,
                    }],
                    call_application: ModeledCallApplication::PackageFunction,
                    coverage: ModeledCallTargetCoverage::Exhaustive,
                },
            )]
            .into_iter()
            .collect(),
        );
        let indexed = IndexedCallArgumentUse {
            call: call.id,
            argument_ordinal: 1,
            range: shape.report.arguments[1].range,
            semantic_range: Some(shape.report.arguments[1].range),
            range_exact: true,
            expansion_exact: true,
        };
        let operation = classify_call_argument_operation(
            analyzer,
            &mut cache,
            procedure.semantics(),
            Some(&shape.report),
            call,
            &indexed,
        );
        assert_eq!(
            operation.operation.applicability,
            OperationApplicability::Required
        );
        assert_eq!(operation.parameter_count, Some(3));
        assert_eq!(operation.parameter_ordinal, Some(2));
        let original = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        for reviewed in [Some(CompiledResultPredicate::Null), None] {
            let mut model = original.clone();
            let ModelAnswer::Modeled { preconditions, .. } = &mut model else {
                panic!("model")
            };
            *preconditions = reviewed.map(|predicate| {
                vec![CompiledOperationPrecondition {
                    input: CompiledSummaryInput::Parameter {
                        ordinal: 2,
                        path: None,
                    },
                    predicate,
                }]
            });
            cache.answers.read_mut(&attribution, |answers| {
                answers.insert(key.clone(), model);
            });
            let result = classify_call_argument_operation(
                analyzer,
                &mut cache,
                procedure.semantics(),
                Some(&shape.report),
                call,
                &indexed,
            );
            assert_eq!(
                result.operation.applicability,
                OperationApplicability::Unknown
            );
            assert_eq!(
                (result.parameter_count, result.parameter_ordinal),
                (Some(3), Some(2))
            );
        }
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), ModelAnswer::Empty);
        });
        let result = classify_call_argument_operation(
            analyzer,
            &mut cache,
            procedure.semantics(),
            Some(&shape.report),
            call,
            &indexed,
        );
        assert_eq!(
            (result.parameter_count, result.parameter_ordinal),
            (Some(2), Some(1))
        );
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), original);
        });
        let range = exact_semantic_call_range(procedure.semantics(), call).expect("exact call");
        let mut dispatch = DispatchSiteAnswer::interrupted(DispatchStatus::Resolved, None, None);
        dispatch.has_operational_stop = false;
        dispatch.coverage = CandidateCoverage::Exhaustive;
        dispatch.arms.push(DispatchArm {
            call_context: 0,
            target_kind: None,
            target_procedure: None,
            target_locator: None,
            boundary: None,
            execution_timing: ExecutionTiming::SameInvocation,
            target_id: "target".into(),
            target_path: "main.go".into(),
            target_unit: Some(unit.clone()),
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_target: None,
            proof: DispatchProof::Proven,
            override_demoted: false,
            static_member: false,
            completeness: DispatchCompleteness::Complete,
            boundary_kind: None,
            boundary_reason: None,
        });
        cache.dispatch_answers.read_mut(&attribution, |answers| {
            answers.insert(
                (file.clone(), range),
                (Arc::new(dispatch.clone()), Incompleteness::Content),
            );
        });
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let ConditionalCallSummaryAnswer::Complete(refinements) = conditional_summary_for_call(
            analyzer,
            &mut semantic,
            &mut cache,
            &file,
            range,
            call,
            0,
        ) else {
            panic!("modeled conditional answer")
        };
        assert_eq!(refinements.len(), 1);
        assert_eq!(refinements[0].actual_index, 1);
        assert_eq!(refinements[0].result_ordinal, 0);
        let mut keyword_call = call.clone();
        keyword_call.arguments[1] =
            crate::analyzer::semantic::SemanticCallArgument::keyword(call.arguments[1].value, "b");
        let ConditionalCallSummaryAnswer::Complete(keyword_refinements) =
            conditional_summary_for_call(
                analyzer,
                &mut semantic,
                &mut cache,
                &file,
                range,
                &keyword_call,
                0,
            )
        else {
            panic!("keyword call must bind")
        };
        let result = call.normal_result(0).expect("guard result");
        let (true_edge, false_edge) =
            direct_boolean_guard_edges(&procedure, result).expect("direct guard edges");
        let consumptions = [(
            result,
            ConditionalResultConsumption::DirectGuard {
                true_edge,
                false_edge,
            },
        )]
        .into_iter()
        .collect();
        let values = [call.arguments[1].value].into_iter().collect();
        assert!(matches!(
            conditional_guard_arm(
                &keyword_call,
                &keyword_refinements,
                &consumptions,
                &values,
                CompiledResultPredicate::NonNull,
                true
            ),
            ConditionalGuardArmEvidence::Positive(_)
        ));
        let original = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        let mut legacy = original.clone();
        let ModelAnswer::Modeled { target, .. } = &mut legacy else {
            panic!("modeled answer")
        };
        Arc::make_mut(target).formals.clear();
        Arc::make_mut(target).parameter_count = 2;
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), legacy);
        });
        assert!(matches!(
            conditional_summary_for_call(
                analyzer,
                &mut semantic,
                &mut cache,
                &file,
                range,
                &keyword_call,
                0
            ),
            ConditionalCallSummaryAnswer::Open
        ));
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), original);
        });
        let calls = normal_return_refinement_calls(
            analyzer,
            &mut semantic,
            &mut cache,
            &file,
            &procedure,
            &[call.arguments[1].value].into_iter().collect(),
            CompiledResultPredicate::NonNull,
        );
        assert_eq!(calls.len(), 1);
        let calls = normal_return_refinement_calls(
            analyzer,
            &mut semantic,
            &mut cache,
            &file,
            &procedure,
            &[call.arguments[0].value].into_iter().collect(),
            CompiledResultPredicate::NonNull,
        );
        assert!(calls.is_empty());
        let unit2 = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == "target2")
            .expect("second target unit");
        let key2 = modeled_procedure_key_for_unit(analyzer, &unit2).expect("second key");
        let mut second = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        let ModelAnswer::Modeled { target, .. } = &mut second else {
            panic!("modeled answer")
        };
        *Arc::make_mut(target) = serde_json::from_value(serde_json::json!({
            "path":"m.go", "symbol":"target2", "has_receiver":false, "parameter_count":4,
            "formals":[{"name":"skip0","optional":true,"passing_mode":"named_only"},{"name":"skip1","optional":true,"passing_mode":"named_only"},{"name":"subject"},{"name":"other"}]
        })).unwrap();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key2.clone(), second);
        });
        let mut second_arm = dispatch.arms[0].clone();
        second_arm.target_id = "target2".into();
        second_arm.target_unit = Some(unit2);
        dispatch.arms.push(second_arm);
        cache.dispatch_answers.read_mut(&attribution, |answers| {
            answers.insert(
                (file.clone(), range),
                (Arc::new(dispatch), Incompleteness::Content),
            );
        });
        let ConditionalCallSummaryAnswer::Complete(refinements) = conditional_summary_for_call(
            analyzer,
            &mut semantic,
            &mut cache,
            &file,
            range,
            call,
            0,
        ) else {
            panic!("two-arm answer")
        };
        assert!(
            refinements.is_empty(),
            "different caller actuals must not intersect"
        );
        assert!(
            normal_return_refinement_calls(
                analyzer,
                &mut semantic,
                &mut cache,
                &file,
                &procedure,
                &[call.arguments[1].value].into_iter().collect(),
                CompiledResultPredicate::NonNull
            )
            .is_empty()
        );
        let mut agreed = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        let ModelAnswer::Modeled { target, .. } = &mut agreed else {
            panic!("modeled answer")
        };
        *Arc::make_mut(target) = serde_json::from_value(serde_json::json!({
            "path":"m.go", "symbol":"target2", "has_receiver":false, "parameter_count":4,
            "formals":[{"name":"a"},{"name":"skip","optional":true,"passing_mode":"named_only"},{"name":"b"},{"name":"tail","optional":true,"passing_mode":"named_only"}]
        })).unwrap();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key2.clone(), agreed);
        });
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            [(
                shape.report.outcome.site_id.clone(),
                ModeledCallTargetLookup {
                    arms: vec![
                        ModeledCallTargetArm {
                            key: key.clone(),
                            origin: ModeledCallTargetOrigin::WorkspaceBody,
                        },
                        ModeledCallTargetArm {
                            key: key2.clone(),
                            origin: ModeledCallTargetOrigin::WorkspaceBody,
                        },
                    ],
                    call_application: ModeledCallApplication::PackageFunction,
                    coverage: ModeledCallTargetCoverage::Exhaustive,
                },
            )]
            .into_iter()
            .collect(),
        );
        let operation = classify_call_argument_operation(
            analyzer,
            &mut cache,
            procedure.semantics(),
            Some(&shape.report),
            call,
            &indexed,
        );
        assert_eq!(
            operation.operation.applicability,
            OperationApplicability::Unknown
        );
        assert_eq!(operation.parameter_ordinal, None);
        let ConditionalCallSummaryAnswer::Complete(refinements) = conditional_summary_for_call(
            analyzer,
            &mut semantic,
            &mut cache,
            &file,
            range,
            call,
            0,
        ) else {
            panic!("agreeing answer")
        };
        assert_eq!(refinements.len(), 1);
        assert_eq!(refinements[0].actual_index, 1);
        assert_eq!(
            normal_return_refinement_calls(
                analyzer,
                &mut semantic,
                &mut cache,
                &file,
                &procedure,
                &[call.arguments[1].value].into_iter().collect(),
                CompiledResultPredicate::NonNull
            )
            .len(),
            1
        );
        let mut differing_precondition = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        let ModelAnswer::Modeled { preconditions, .. } = &mut differing_precondition else {
            panic!("model")
        };
        *preconditions = Some(Vec::new());
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key2.clone(), differing_precondition.clone());
        });
        let operation = classify_call_argument_operation(
            analyzer,
            &mut cache,
            procedure.semantics(),
            Some(&shape.report),
            call,
            &indexed,
        );
        assert_eq!(
            operation.operation.applicability,
            OperationApplicability::Unknown
        );
        assert_eq!(
            (operation.parameter_count, operation.parameter_ordinal),
            (Some(3), Some(2))
        );
        let ModelAnswer::Modeled { target, .. } = &mut differing_precondition else {
            panic!("model")
        };
        *Arc::make_mut(target) = serde_json::from_value(serde_json::json!({"path":"m.go", "symbol":"target2", "has_receiver":false, "parameter_count":3, "formals":[{"name":"a"},{"name":"b"},{"name":"skip","optional":true,"passing_mode":"named_only"}]})).unwrap();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key2, differing_precondition);
        });
        let operation = classify_call_argument_operation(
            analyzer,
            &mut cache,
            procedure.semantics(),
            Some(&shape.report),
            call,
            &indexed,
        );
        assert_eq!(
            (operation.parameter_count, operation.parameter_ordinal),
            (None, None)
        );
        let mut external = UnmaterializedExternalTarget::new_modeled(
            "example.Owner",
            "validate",
            SemanticLanguage::Standard(Language::Java),
            2,
            true,
        )
        .unwrap();
        external.implicit_receiver = true;
        let external_key = external_modeled_key(&external).expect("modeled external target");
        let mut external_model = cache
            .answers
            .read(&attribution, |answers| answers.get(&key).unwrap().clone());
        let ModelAnswer::Modeled {
            target,
            covers_overrides,
            ..
        } = &mut external_model
        else {
            panic!("model")
        };
        Arc::make_mut(target).has_receiver = true;
        *covers_overrides = true;
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(external_key, external_model);
        });
        let mut external_dispatch =
            DispatchSiteAnswer::interrupted(DispatchStatus::Resolved, None, None);
        external_dispatch.has_operational_stop = false;
        external_dispatch.coverage = CandidateCoverage::Exhaustive;
        external_dispatch.arms.push(DispatchArm {
            call_context: 0,
            target_kind: None,
            target_procedure: None,
            target_locator: None,
            boundary: None,
            execution_timing: ExecutionTiming::SameInvocation,
            target_id: "external".into(),
            target_path: "external".into(),
            target_unit: None,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_target: Some(external.clone()),
            proof: DispatchProof::Proven,
            override_demoted: false,
            static_member: false,
            completeness: DispatchCompleteness::Complete,
            boundary_kind: None,
            boundary_reason: None,
        });
        cache.dispatch_answers.read_mut(&attribution, |answers| {
            answers.insert(
                (file.clone(), range),
                (Arc::new(external_dispatch.clone()), Incompleteness::Content),
            );
        });
        assert!(
            matches!(conditional_summary_for_call(analyzer, &mut semantic, &mut cache, &file, range, call, 0), ConditionalCallSummaryAnswer::Complete(refinements) if refinements.len() == 1)
        );
        external.implicit_receiver = false;
        external_dispatch.arms[0].unmaterialized_target = Some(external);
        cache.dispatch_answers.read_mut(&attribution, |answers| {
            answers.insert(
                (file.clone(), range),
                (Arc::new(external_dispatch), Incompleteness::Content),
            );
        });
        assert!(matches!(
            conditional_summary_for_call(
                analyzer,
                &mut semantic,
                &mut cache,
                &file,
                range,
                call,
                0
            ),
            ConditionalCallSummaryAnswer::Open
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22157: nilness_operation_expansions preserves receiver preconditions on unbindable spreads and keeps conservative address invalidation when conditional writes are unrepresented"
    )]
    fn nilness_operation_preserves_receiver_and_conservative_address_invalidation() {
        use crate::analyzer::semantic::{SemanticBudget, SemanticRequest};
        use crate::analyzer::usages::effects::{ModeledCallTargetArm, ModeledCallTargetOrigin};
        use brokk_bifrost_flow_api::scalar_state::ScalarFact;
        let source = "package p\ntype T struct{}\nfunc (m *T) Check(args ...int) bool { return true }\nfunc tryFill(x **T) bool { return true }\nfunc discarded(m *T, args ...int) {\n var x *T\n m.Check(args...)\n tryFill(&x)\n x.Check(args...)\n}\nfunc guarded(m *T, args ...int) {\n var x *T\n if tryFill(&x) {} else { x.Check(args...) }\n}\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("semantic artifact");
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find_map(|p| p.structural_facts(&file))
            .expect("call facts");
        let shapes = call_shapes_in_file(&facts, &file, facts.nodes().len());
        let key = |member: &str, has_receiver| ModeledProcedureKey {
            ruby_is_static: None,
            ruby_workspace_source_path: None,
            language: "go".into(),
            owner: "p".into(),
            member: member.into(),
            has_receiver,
            parameter_count: 1,
        };
        let check_key = key("Check", true);
        let fill_key = key("tryFill", false);
        let model = |has_receiver| ModelAnswer::Modeled {
            target: Arc::new(CompiledProcedureTarget {
                parameter_count: 1,
                has_receiver,
                ..test_summary_target()
            }),
            complete: true,
            callback_not_followed: false,
            unknown_execution: false,
            normal_continuation_absent: false,
            covers_overrides: false,
            effects: vec![],
            result_contracts: vec![],
            normal_return_refinements: vec![],
            conditional_result_refinements: vec![],
            conditional_indirect_writes: vec![CompiledConditionalIndirectWrite {
                result_ordinal: 0,
                outcome: true,
                parameter_ordinal: 0,
                target: CompiledIndirectWriteTarget::Pointee,
            }],
            preconditions: Some(if has_receiver {
                vec![CompiledOperationPrecondition {
                    input: CompiledSummaryInput::Receiver { path: None },
                    predicate: CompiledResultPredicate::NonNull,
                }]
            } else {
                vec![]
            }),
        };
        let mut cache = EffectTraversalCache::default();
        let attribution = memo_attribution(analyzer);
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(check_key.clone(), model(true));
            answers.insert(fill_key.clone(), model(false));
        });
        let lookups = shapes
            .iter()
            .map(|shape| {
                let (key, application) = match shape.outcome.callee_name.as_deref() {
                    Some("Check") => (check_key.clone(), ModeledCallApplication::BoundReceiver),
                    Some("tryFill") => (fill_key.clone(), ModeledCallApplication::PackageFunction),
                    other => panic!("unexpected fixture call: {other:?}"),
                };
                (
                    shape.outcome.site_id.clone(),
                    ModeledCallTargetLookup {
                        arms: vec![ModeledCallTargetArm {
                            key,
                            origin: ModeledCallTargetOrigin::WorkspaceBody,
                        }],
                        call_application: application,
                        coverage: ModeledCallTargetCoverage::Exhaustive,
                    },
                )
            })
            .collect();
        cache.replace_modeled_call_target_window(analyzer, file.clone(), lookups);
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let mut flow = FlowStateTraversalCache::default();
        let mut diagnostics = Vec::new();
        let mut run = |name: &str| {
            let handle = artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some(name)
                })
                .and_then(|p| artifact.procedure_handle(p.id()))
                .expect("fixture procedure");
            let procedure = super::super::semantic::SemanticProcedureValue::fixture(
                handle,
                file.clone(),
                source,
            );
            nilness_operation_expansions(
                analyzer,
                &workspace,
                &mut semantic,
                &mut cache,
                &mut flow,
                CodeQueryExecutionLimits::default(),
                None,
                &mut diagnostics,
                &procedure,
                Some(&facts),
            )
        };
        let discarded = run("discarded");
        let row_at = |rows: &[PipelineExpansion], line| {
            rows.iter().find_map(|row| match &row.value {
                PipelineValue::NilnessOperation(row)
                    if row.range.start_line == line
                        && row.use_kind == ResultContractUseKind::ReceiverCall =>
                {
                    Some(row.fact)
                }
                _ => None,
            })
        };
        assert!(
            row_at(&discarded, 7).is_some(),
            "the spread receiver precondition produces a receiver-call row"
        );
        assert_eq!(
            row_at(&discarded, 9),
            Some(ScalarFact::Unknown),
            "ignored result retains conservative address invalidation"
        );
        let guarded = run("guarded");
        assert_eq!(
            row_at(&guarded, 13),
            Some(ScalarFact::Nil),
            "the non-writing edge retains the nil fact"
        );
    }

    #[test]
    fn java_lambda_memo_retries_unprepared_provider_but_keeps_ordinary_provider_limit() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use crate::analyzer::read_ledger::ReadLedger;
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            ProofStop, ProofStopScope, ProviderProofStop, QueryReadIncomplete,
        };
        use brokk_bifrost_jvm::java::graph_support::JavaSource;
        use brokk_bifrost_jvm_analysis::analyzer::jvm::external::with_external_data_stop_for_test;

        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "app/App.java",
                "package app; import dep.Missing; class App {}",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let java = crate::analyzer::multi_analyzer::resolve_analyzer::<
            brokk_bifrost_jvm_analysis::analyzer::java::JavaAnalyzer,
        >(analyzer)
        .expect("Java delegate");
        let file = project.file("app/App.java");
        let key = (
            file.clone(),
            ContentIdentity::hash_bytes(b"lambda"),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 0,
                end_line: 0,
            },
        );
        let ledger = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        let mut memo = JavaLambdaResultUses::default();
        let mut calls = 0;
        with_external_data_stop_for_test(|| {
            for _ in 0..2 {
                let outcome =
                    cached_java_lambda_result_use(&mut memo, key.clone(), analyzer, || {
                        calls += 1;
                        assert!(
                            java.resolved_imports(&file).is_err(),
                            "the real external acquisition stopped"
                        );
                        Err(JavaCallResultUseOpen::UnclassifiedSyntax)
                    });
                assert!(outcome.is_err());
                assert!(
                    memo.is_empty(),
                    "a stopped lambda lookup must not be cached"
                );
            }
        });
        assert_eq!(calls, 2, "same-capture lookup must retry acquisition");
        assert!(ledger.channels().bound_to_execution());
        assert!(ledger.publishable_keys().is_none());
        drop(scope);

        let scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::new(ReadLedger::new()));
        let mut ordinary_calls = 0;
        for _ in 0..2 {
            let outcome = cached_java_lambda_result_use(&mut memo, key.clone(), analyzer, || {
                ordinary_calls += 1;
                analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                    stop: ProofStop::Provider(ProviderProofStop::AnalyzerUnavailable),
                    scope: ProofStopScope::Global,
                });
                Err(JavaCallResultUseOpen::UnclassifiedSyntax)
            });
            assert!(outcome.is_err());
        }
        assert_eq!(
            ordinary_calls, 1,
            "ordinary Provider-cause limits keep prior memo behavior"
        );
        assert_eq!(memo.len(), 1);
        drop(scope);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17742: an incomplete conflicting Ruby summary was reported as unavailable input"
    )]
    fn ruby_declared_effect_lookup_preserves_model_conflict() {
        use crate::analyzer::semantic_model::{
            CatalogOptions, CompilerOptions, ProcedureSummaryApplicability,
            ProcedureSummaryMemberKey, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelInput, SemanticModelRuntimeLimits,
            SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource,
            SessionPackSourceKind, SourceFormat, acquire_active_semantic_models_with_read,
            compile_source,
        };
        let source = serde_json::json!({
            "schema_version": 49, "pack_id": "test.ruby.effect-conflict", "version": "0.1.0",
            "producer": {"name": "test", "version": "0.1.0"}, "language": "ruby", "ecosystem": "rubygems",
            "compatibility": {"toolchains": []}, "provenance": {"source": "synthetic test"},
            "license": "NOASSERTION", "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "declarations", "activation": [{}], "payload": {"kind": "declaration_facts",
                "types": [{"id": "type.mustache", "name": "Mustache", "type_kind": "class", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "mustache.rb", "symbol": "Mustache"}}],
                "members": [{"id": "member.render", "owner": "type.mustache", "name": "render", "member_kind": "method",
                    "visibility": "public", "is_static": true, "callable_family_complete": true,
                    "signature": {"parameters": [
                        {"name": "data", "type": {"kind": "named", "name": "untyped"}},
                        {"name": "ctx", "type": {"kind": "named", "name": "untyped"}}]},
                    "locator": {"kind": "artifact", "path": "mustache.rb", "symbol": "Mustache::render"}}]}},
                {"id": "summaries", "activation": [{}], "payload": {"kind": "procedure_summaries", "summaries": [{
                    "id": "summary.render", "target": {"path": "mustache.rb", "symbol": "Mustache.render", "has_receiver": true, "parameter_count": 2},
                    "completeness": "complete", "transfers": [], "effects": []}]}}]
        });
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let project = InlineTestProject::with_language(Language::Ruby)
            .file("main.rb", "class Mustache\n  def self.render(data, ctx); data; end\n  def render(other, options); other; end\nend\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:ruby-effect-conflict".into(),
                },
            )
            .unwrap();
        let (outcome, activation) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation:
                    crate::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "ruby".into(),
                    ecosystem: "rubygems".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            &CancellationToken::default(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "{outcome:?}"
        );
        let input = SemanticModelInput::Activation(activation);
        let models = input.snapshot().unwrap().active_models();
        let key = ModeledProcedureKey {
            language: "ruby".into(),
            owner: "Mustache".into(),
            member: "render".into(),
            has_receiver: true,
            parameter_count: 2,
            ruby_is_static: Some(true),
            ruby_workspace_source_path: None,
        };
        let matched = crate::analyzer::semantic_model::procedure_summaries_with_workspace_domain(
            workspace.analyzer(),
            models,
            crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
            ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
                .with_ruby_member_domain(Some(true)),
        );
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Conflict);
        assert_eq!(
            matched.applicability,
            ProcedureSummaryApplicability::Incomplete
        );
        assert!(matches!(
            lookup_declared_effects(workspace.analyzer(), Some(models), &key),
            ModelAnswer::Conflict
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18313: an external Ruby summary bound a workspace body that shadowed its owner"
    )]
    fn ruby_external_summary_does_not_bind_a_shadowing_workspace_body() {
        use crate::analyzer::semantic_model::{
            CatalogOptions, CompilerOptions, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelInput, SemanticModelRuntimeLimits,
            SemanticModelRuntimeOutcome, SemanticPackCatalog, SessionPackSource,
            SessionPackSourceKind, SourceFormat, acquire_active_semantic_models_with_read,
            compile_source,
        };
        use crate::analyzer::usages::effects::modeled_procedure_key_for_unit;
        let source = serde_json::json!({
            "schema_version": 49, "pack_id": "test.ruby.ws-shadow", "version": "0.1.0",
            "producer": {"name": "test", "version": "0.1.0"}, "language": "ruby", "ecosystem": "rubygems",
            "compatibility": {"toolchains": []}, "provenance": {"source": "synthetic test"},
            "license": "NOASSERTION", "completeness": "complete", "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "declarations", "activation": [{}], "payload": {"kind": "declaration_facts",
                "types": [{"id": "type.net-http", "name": "Net::HTTP", "type_kind": "class", "visibility": "public",
                    "locator": {"kind": "artifact", "path": "net/http.rb", "symbol": "Net::HTTP"}}],
                "members": [{"id": "member.get", "owner": "type.net-http", "name": "get", "member_kind": "method",
                    "visibility": "public", "is_static": true, "callable_family_complete": true,
                    "signature": {"parameters": [
                        {"name": "_uri", "type": {"kind": "named", "name": "untyped"}}]},
                    "locator": {"kind": "artifact", "path": "net/http.rb", "symbol": "Net::HTTP::get"}}]}},
                {"id": "summaries", "activation": [{}], "payload": {"kind": "procedure_summaries", "summaries": [{
                    "id": "summary.get", "target": {"path": "net/http.rb", "symbol": "Net::HTTP.get", "has_receiver": true, "parameter_count": 1},
                    "completeness": "complete", "transfers": [], "effects": [],
                    "declared_effects": [{"id": "bifrost.network_io", "timing": "immediate", "certainty": "definite"}]}]}}]
        });
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let project = InlineTestProject::with_language(Language::Ruby)
            .file(
                "net.rb",
                "module Net\n  class HTTP\n    def self.get(_uri)\n      \"/audit\"\n    end\n  end\nend\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:ruby-ws-shadow".into(),
                },
            )
            .unwrap();
        let (outcome, activation) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation:
                    crate::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "ruby".into(),
                    ecosystem: "rubygems".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            &CancellationToken::default(),
        );
        assert!(
            matches!(outcome, SemanticModelRuntimeOutcome::Ready { .. }),
            "{outcome:?}"
        );
        let input = SemanticModelInput::Activation(activation);
        let models = input.snapshot().unwrap().active_models();
        let unit = workspace
            .analyzer()
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_callable() && unit.terminal_name() == "get")
            .expect("workspace get declaration");
        let workspace_key = modeled_procedure_key_for_unit(workspace.analyzer(), &unit)
            .expect("workspace modeled key");
        assert_eq!(workspace_key.owner, "Net::HTTP");
        assert_eq!(workspace_key.member, "get");
        assert_eq!(
            workspace_key.ruby_workspace_source_path.as_deref(),
            Some("net.rb")
        );
        assert!(
            matches!(
                lookup_declared_effects(workspace.analyzer(), Some(models), &workspace_key),
                ModelAnswer::Empty
            ),
            "a summary authored for net/http.rb must not lend its effect to net.rb's body"
        );
        let external_key = ModeledProcedureKey {
            ruby_workspace_source_path: None,
            ..workspace_key
        };
        match lookup_declared_effects(workspace.analyzer(), Some(models), &external_key) {
            ModelAnswer::Modeled { effects, .. } => assert_eq!(
                effects
                    .iter()
                    .map(|effect| effect.effect_id.as_str())
                    .collect::<Vec<_>>(),
                vec!["bifrost.network_io"]
            ),
            other => panic!("an unmaterialized external target keeps its summary: {other:?}"),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22096: open call-effects expose the actual call site")]
    fn open_call_effect_expansion_records_location() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "import missing\ndef run():\n    missing.foo()\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query =
            CodeQuery::from_sexp("(call-effects (call-shape (call :callee \"foo\")))").unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
        let result = super::super::execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert!(
            !result.result.results.is_empty(),
            "{}",
            result.result.render_text()
        );
        let (sites, _) = result.gap_sites.select(32);
        assert!(sites.iter().any(|item| matches!(&item.site, GapSite::Site { file, location: Some(location), cause } if file.as_str() == "main.py" && location.start_line == Some(3) && cause.contains("call effect coverage"))), "{sites:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22096: mixed and cancelled call-effect expansions retain one located gap"
    )]
    fn mixed_and_cancelled_call_effect_expansions() {
        use crate::analyzer::semantic::CandidateCoverage;
        use crate::analyzer::semantic::ExecutionTiming;
        use crate::analyzer::usages::effects::{EffectCertainty, EffectTiming};
        use crate::structural::search::dispatch::{
            DispatchArm, DispatchSiteAnswer, DispatchStatus,
        };
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                "package main\nfunc target() {}\nfunc f() { target() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let shape = test_result_contract_shape(&workspace, &file, "target");
        let range = shape.report.outcome.range;
        let unit = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let key = modeled_procedure_key_for_unit(analyzer, &unit).unwrap();
        let make_arm = |id: &str, target: Option<CodeUnit>| DispatchArm {
            call_context: 0,
            target_kind: None,
            target_procedure: None,
            target_locator: None,
            boundary: None,
            execution_timing: ExecutionTiming::SameInvocation,
            target_id: id.into(),
            target_path: "main.go".into(),
            target_unit: target,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_target: None,
            proof: DispatchProof::Proven,
            override_demoted: false,
            static_member: false,
            completeness: DispatchCompleteness::Complete,
            boundary_kind: None,
            boundary_reason: None,
        };
        for cancelled in [false, true] {
            let capture = GapCapture::enter(true);
            let mut cache = EffectTraversalCache::default();
            let attribution = memo_attribution(analyzer);
            let cause = if cancelled {
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            } else {
                Incompleteness::Content
            };
            let mut answer = DispatchSiteAnswer::interrupted(
                if cancelled {
                    DispatchStatus::Cancelled
                } else {
                    DispatchStatus::Resolved
                },
                None,
                None,
            );
            if !cancelled {
                answer.coverage = CandidateCoverage::Exhaustive;
                answer.arms = vec![
                    make_arm("modeled", Some(unit.clone())),
                    make_arm("missing", None),
                ];
                cache.answers.read_mut(&attribution, |answers| {
                    answers.insert(
                        key.clone(),
                        ModelAnswer::Modeled {
                            target: Arc::new(test_summary_target()),
                            complete: false,
                            callback_not_followed: false,
                            unknown_execution: false,
                            normal_continuation_absent: false,
                            covers_overrides: false,
                            effects: vec![BoundDeclaredEffect {
                                effect_id: "test.effect".into(),
                                timing: EffectTiming::Immediate,
                                execution_timing: ExecutionTiming::SameInvocation,
                                certainty: EffectCertainty::Definite,
                                pack_id: "test".into(),
                                model_id: "test".into(),
                                summary_id: "test".into(),
                            }],
                            result_contracts: vec![],
                            normal_return_refinements: vec![],
                            conditional_result_refinements: vec![],
                            conditional_indirect_writes: vec![],
                            preconditions: None,
                        },
                    );
                });
            }
            cache.dispatch_answers.read_mut(&attribution, |answers| {
                answers.insert((file.clone(), range), (Arc::new(answer), cause));
            });
            let mut semantic =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            let mut diagnostics = Vec::new();
            let rows = call_effect_expansions(
                analyzer,
                &mut semantic,
                &mut cache,
                &mut diagnostics,
                &shape,
            );
            assert!(!rows.is_empty());
            let PipelineValue::CallEffect(value) = &rows[0].value else {
                panic!("expected call effect")
            };
            if cancelled {
                assert!(
                    diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.incompleteness == cause)
                );
            } else {
                assert_eq!(value.report.reason(), Some(EffectReason::CalleeUnmodeled));
                assert!(
                    value
                        .report
                        .rows
                        .iter()
                        .any(|row| row.effect_id.as_deref() == Some("test.effect"))
                );
            }
            let sites = capture.gap_sites();
            let (items, omitted) = sites.select(32);
            assert_eq!(omitted, 0);
            assert_eq!(sites.total_observations(), 1, "{items:?}");
            assert!(
                matches!(&items[0].site, GapSite::Site { file, location: Some(location), .. } if file.as_str() == "main.go" && location.start_line == Some(3))
            );
            assert_eq!(
                sites.group_observations(&CodeQueryDiagnosticCode::EffectBudgetExhausted),
                0
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22096: call coverage locations preserve proof and operational stops"
    )]
    fn call_effect_coverage_site_is_display_only() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc main() { missing() }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let range = Range {
            start_byte: 27,
            end_byte: 36,
            start_line: 1,
            end_line: 1,
        };
        let mut sources = PipelineRenderCache::default();
        let rendered = render::render_source_range(analyzer, &file, &range, &mut sources);
        let location = brokk_bifrost_rql_api::structural::results::gap_site_location(
            None,
            &rendered,
            range.start_byte,
            range.end_byte,
        );
        for (coverage, reason) in [
            (EffectCoverage::Open, Some(EffectReason::CalleeUnmodeled)),
            (EffectCoverage::Open, Some(EffectReason::DispatchUnresolved)),
            (
                EffectCoverage::Unsupported,
                Some(EffectReason::DispatchUnsupported),
            ),
            (
                EffectCoverage::Truncated,
                Some(EffectReason::DispatchTruncated),
            ),
            (EffectCoverage::Exhaustive, None),
        ] {
            let capture = GapCapture::enter(true);
            let evidence = format!("{:?}", capture.evidence());
            let owners = capture.identical_body_owner_reuse();
            record_call_coverage_site(&rel_path_string(&file), location.clone(), coverage, reason);
            let sites = capture.gap_sites();
            assert_eq!(
                sites.total_observations(),
                u64::from(coverage != EffectCoverage::Exhaustive)
            );
            if let Some(code) = coverage_gap_code(coverage) {
                let (items, omitted) = sites.select(10);
                assert_eq!(omitted, 0);
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].group, code);
                assert!(
                    matches!(&items[0].site, GapSite::Site { file, location: Some(location), .. } if file.as_str() == "main.go" && location.start_line == Some(2) && location.end_line == Some(2))
                );
            }
            assert_eq!(format!("{:?}", capture.evidence()), evidence);
            assert_eq!(capture.identical_body_owner_reuse(), owners);
        }
        let capture = GapCapture::enter(true);
        let mut diagnostics = Vec::new();
        let _ = record_open_callee(
            analyzer,
            &mut sources,
            &mut diagnostics,
            &file,
            Some(range),
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("dispatch cancelled"),
            Incompleteness::Operational(DerivationExecutionCause::Cancelled),
        );
        assert!(operational_call_site_recorded(&diagnostics, &file, range));
        assert_eq!(
            diagnostics[0].incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        );
        assert_eq!(capture.gap_sites().total_observations(), 1);
        assert_eq!(
            capture
                .gap_sites()
                .group_observations(&CodeQueryDiagnosticCode::EffectBudgetExhausted),
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22051: effect display sites must not alter proof or owner evidence"
    )]
    fn procedure_effect_display_does_not_change_proof_on_operational_stop() {
        for coverage in [
            EffectCoverage::Open,
            EffectCoverage::Unsupported,
            EffectCoverage::Truncated,
        ] {
            let capture = GapCapture::enter(true);
            let evidence = format!("{:?}", capture.evidence());
            let owners = capture.identical_body_owner_reuse();
            let receipt = GapCapture::current(&CodeQueryCompletion::Complete, false, &[]);
            let location = GapSiteLocation::new(Some("p.f".into()), Some((4, 6)));
            for count in 1..=2 {
                record_procedure_coverage_site(
                    "f.go",
                    location.clone(),
                    "p.f",
                    coverage,
                    Some(EffectReason::DispatchInterrupted),
                );
                assert_eq!(capture.gap_sites().total_observations(), count);
                let sites = capture.gap_sites();
                let code = coverage_gap_code(coverage).unwrap();
                let other = if coverage == EffectCoverage::Truncated {
                    CodeQueryDiagnosticCode::EffectDerivationIncomplete
                } else {
                    CodeQueryDiagnosticCode::EffectBudgetExhausted
                };
                assert_eq!(sites.group_observations(&code), count);
                assert_eq!(sites.group_observations(&other), 0);
            }
            assert_eq!(format!("{:?}", capture.evidence()), evidence);
            assert_eq!(capture.identical_body_owner_reuse(), owners);
            assert_eq!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                receipt
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22051: operational root coverage emits one located site per expansion matching cache hit"
    )]
    fn operational_root_coverage_site_matches_cache_hit() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc main() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let range = Range {
            start_byte: 13,
            end_byte: 27,
            start_line: 1,
            end_line: 1,
        };
        for (coverage, cause) in [
            (EffectCoverage::Truncated, DerivationExecutionCause::Budget),
            (EffectCoverage::Open, DerivationExecutionCause::Cancelled),
        ] {
            let capture = GapCapture::enter(true);
            let mut sources = PipelineRenderCache::default();
            let mut diagnostics = Vec::new();
            let reason = Some(EffectReason::DispatchInterrupted);
            assert!(record_root_coverage_diagnostic(
                analyzer,
                &mut sources,
                &mut diagnostics,
                &file,
                range,
                "p.main",
                coverage,
                reason,
                Incompleteness::Operational(cause)
            ));
            let code = coverage_gap_code(coverage).unwrap();
            let other = if coverage == EffectCoverage::Truncated {
                CodeQueryDiagnosticCode::EffectDerivationIncomplete
            } else {
                CodeQueryDiagnosticCode::EffectBudgetExhausted
            };
            let sites = capture.gap_sites();
            assert_eq!(sites.group_observations(&code), 1);
            assert_eq!(sites.group_observations(&other), 0);
            let (items, omitted) = sites.select(10);
            assert_eq!(omitted, 0);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].occurrences, 1);
            assert!(
                matches!(&items[0].site, GapSite::Site { location: Some(location), .. } if location.callable.as_deref() == Some("p.main"))
            );
            let rendered = render::render_source_range(analyzer, &file, &range, &mut sources);
            let location = brokk_bifrost_rql_api::structural::results::gap_site_location(
                Some("p.main".into()),
                &rendered,
                range.start_byte,
                range.end_byte,
            );
            record_procedure_coverage_site(
                &rel_path_string(&file),
                location,
                "p.main",
                coverage,
                reason,
            );
            let (items, omitted) = capture.gap_sites().select(10);
            assert_eq!(omitted, 0);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].occurrences, 2);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6522: unreachable effect sites must not discard operational gaps"
    )]
    fn unreachable_effect_site_only_discards_its_content_gap() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc main() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let mut cache = PipelineRenderCache::default();
        let mut diagnostics = Vec::new();
        {
            let _capture = GapCapture::enter(true);
            let _unreachable = record_open_callee(
                workspace.analyzer(),
                &mut cache,
                &mut diagnostics,
                &file,
                None,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("content gap"),
                Incompleteness::Content,
            );
            assert_eq!(
                GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::NoGap
            );
        }
        {
            let _capture = GapCapture::enter(true);
            let _unreachable = record_open_callee(
                workspace.analyzer(),
                &mut cache,
                &mut diagnostics,
                &file,
                None,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("content gap"),
                Incompleteness::Content,
            );
            let _operational = record_open_callee(
                workspace.analyzer(),
                &mut cache,
                &mut diagnostics,
                &file,
                None,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("budget gap"),
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            );
            assert!(
                matches!(GapCapture::current(&CodeQueryCompletion::Complete, false, &[]),
                GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::UnknownWithCauses(ref causes)) if !causes.binding_proof_covers())
            );
        }
        {
            let _capture = GapCapture::enter(true);
            let reachable = record_open_callee(
                workspace.analyzer(),
                &mut cache,
                &mut diagnostics,
                &file,
                None,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("content gap"),
                Incompleteness::Content,
            );
            GapCapture::absorb_current(reachable);
            assert!(GapCapture::current(&CodeQueryCompletion::Complete, false, &[]).is_unknown());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21663: partial empty modeled execution produced a false exhaustive call effect"
    )]
    fn partial_empty_execution_flags_keep_exhaustive_dispatch_call_effect_open() {
        use crate::analyzer::semantic::ExecutionTiming;
        let key = ModeledProcedureKey {
            ruby_is_static: None,
            ruby_workspace_source_path: None,
            language: "go".into(),
            owner: "example".into(),
            member: "callback".into(),
            has_receiver: false,
            parameter_count: 1,
        };
        let root = std::env::temp_dir().join("bifrost-21663-call-effect");
        let file = ProjectFile::new(&root, "main.go");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        for (callback_not_followed, unknown_execution) in [(true, false), (false, true)] {
            let answer = ModelAnswer::Modeled {
                target: Arc::new(test_summary_target()),
                complete: false,
                callback_not_followed,
                unknown_execution,
                normal_continuation_absent: false,
                covers_overrides: false,
                effects: vec![],
                result_contracts: vec![],
                normal_return_refinements: vec![],
                conditional_result_refinements: vec![],
                conditional_indirect_writes: vec![],
                preconditions: None,
            };
            let (lookup, leaf) = external_arm_lookup(answer, &key, true);
            let leaf = leaf.expect("execution gap retains its leaf");
            assert_eq!(leaf.callback_not_followed, callback_not_followed);
            assert_eq!(leaf.unknown_execution, unknown_execution);
            let arm = CallEffectArm {
                target_id: "example.callback".into(),
                callee_declaration_id: None,
                key: Some(key.clone()),
                proof: EffectProof::Proven,
                complete: true,
                execution_timing: ExecutionTiming::SameInvocation,
                lookup,
            };
            let report = call_effect_report(
                &file,
                "site",
                "ast",
                range,
                CallEffectSiteStatus::Answered {
                    coverage: EffectCoverage::Exhaustive,
                },
                &[arm],
            );
            assert_eq!(report.coverage, EffectCoverage::Open);
            assert_eq!(report.rows[0].reason, Some(EffectReason::CalleeUnmodeled));
        }
    }

    #[test]
    fn generic_rust_member_requires_applicability_for_effects_and_coverage() {
        use crate::analyzer::semantic::ExecutionTiming;
        use crate::analyzer::store::active_models::RustExternalMemberApplicability;
        use crate::analyzer::usages::effects::EffectTiming;
        use crate::structural::search::dispatch::{
            DispatchArm, DispatchSiteAnswer, DispatchStatus,
        };

        let mut target = UnmaterializedExternalTarget::new_modeled(
            "example::Generic",
            "make",
            SemanticLanguage::Standard(Language::Rust),
            0,
            false,
        )
        .expect("generic owner target");
        assert!(!target.is_target_identity_only());
        assert_eq!(
            target.rust_member_applicability(),
            RustExternalMemberApplicability::Unknown
        );

        let declared = BoundDeclaredEffect {
            effect_id: "authored.effect".into(),
            timing: EffectTiming::Immediate,
            execution_timing: ExecutionTiming::SameInvocation,
            certainty: EffectCertainty::Definite,
            pack_id: "pack".into(),
            model_id: "model".into(),
            summary_id: "summary".into(),
        };
        let model = || ModelAnswer::Modeled {
            target: Arc::new(test_summary_target()),
            callback_not_followed: false,
            unknown_execution: false,
            complete: true,
            normal_continuation_absent: false,
            covers_overrides: false,
            effects: vec![declared.clone()],
            result_contracts: vec![],
            normal_return_refinements: vec![],
            conditional_result_refinements: vec![],
            conditional_indirect_writes: vec![],
            preconditions: None,
        };
        let (key, lookup, leaf) = unmaterialized_effect_lookup(Some(&target), false, |_| {
            panic!("an unknown member must never look up an authored effect")
        });
        assert!(key.is_none() && leaf.is_none());
        assert!(matches!(lookup, ArmLookup::Unmodeled { analyzable: false }));

        let mut answer = DispatchSiteAnswer::interrupted(DispatchStatus::Unproven, None, None);
        // The fixture models a published answer, not an operational stop.
        answer.has_operational_stop = false;
        answer.unnamed_boundaries = vec![DispatchBoundaryClass::Unresolved];
        answer.arms.push(DispatchArm {
            call_context: 0,
            target_kind: None,
            target_procedure: None,
            target_locator: None,
            boundary: None,
            execution_timing: ExecutionTiming::SameInvocation,
            target_id: "generic.make".into(),
            target_path: "generic.make".into(),
            target_unit: None,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_target: Some(target.clone()),
            proof: DispatchProof::Unproven,
            override_demoted: false,
            static_member: false,
            completeness: DispatchCompleteness::Partial,
            boundary_kind: None,
            boundary_reason: None,
        });
        // Even if another arm supplies a closing summary, it cannot discharge
        // the residual for this unproved generic member.
        let mut arms = vec![DispatchedArm {
            dispatch_index: 0,
            effect: CallEffectArm {
                target_id: "generic.make".into(),
                callee_declaration_id: None,
                key: None,
                proof: EffectProof::Unproven,
                complete: false,
                execution_timing: ExecutionTiming::SameInvocation,
                lookup: ArmLookup::SummarizedExternal(vec![declared.clone()]),
            },
            call_context: 0,
            callee: None,
            external_callee: None,
        }];
        assert_eq!(site_coverage(&answer, &arms), EffectCoverage::Open);

        target.set_rust_member_applicability(RustExternalMemberApplicability::Applies);
        let (key, lookup, leaf) = unmaterialized_effect_lookup(Some(&target), false, |_| model());
        assert!(key.is_some());
        assert!(
            matches!(&lookup, ArmLookup::SummarizedExternal(effects) if effects == &[declared])
        );
        assert!(leaf.is_some());
        answer.arms[0].unmaterialized_target = Some(target);
        arms[0].effect.lookup = lookup;
        assert_eq!(site_coverage(&answer, &arms), EffectCoverage::Exhaustive);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8971: a Snapshot or Provider dispatch stop became an unnamed unresolved residual that closing summaries discharged, publishing exhaustive effects"
    )]
    fn operational_dispatch_stop_is_never_a_discharged_residual() {
        use crate::analyzer::semantic::ExecutionTiming;
        use crate::analyzer::usages::effects::EffectTiming;
        use crate::structural::search::dispatch::{DispatchSiteAnswer, DispatchStatus};

        let declared = BoundDeclaredEffect {
            effect_id: "authored.effect".into(),
            timing: EffectTiming::Immediate,
            execution_timing: ExecutionTiming::SameInvocation,
            certainty: EffectCertainty::Definite,
            pack_id: "pack".into(),
            model_id: "model".into(),
            summary_id: "summary".into(),
        };
        let closed_arm = || DispatchedArm {
            dispatch_index: 0,
            effect: CallEffectArm {
                target_id: "external.call".into(),
                callee_declaration_id: None,
                key: None,
                proof: EffectProof::Unproven,
                complete: true,
                execution_timing: ExecutionTiming::SameInvocation,
                lookup: ArmLookup::SummarizedExternal(vec![declared.clone()]),
            },
            call_context: 0,
            callee: None,
            external_callee: None,
        };
        // The `unknown` label is not the separator: an ordinary external call
        // with no workspace definition is `unknown` too, and its residual is
        // legitimately discharged (#2371). Only the typed stop differs.
        for (operational_stop, expected) in [
            (false, EffectCoverage::Exhaustive),
            (true, EffectCoverage::Open),
        ] {
            let mut answer = DispatchSiteAnswer::interrupted(DispatchStatus::Unknown, None, None);
            answer.unnamed_boundaries = vec![DispatchBoundaryClass::Unresolved];
            answer.has_operational_stop = operational_stop;
            assert_eq!(
                site_coverage(&answer, &[closed_arm()]),
                expected,
                "operational_stop={operational_stop}"
            );
            // Every other discharge site (result contracts, per-context
            // result obligations, conditional and normal-return summaries)
            // asks the same shared predicate.
            for residuals in [&[][..], &[DispatchBoundaryClass::Unresolved][..]] {
                assert_eq!(
                    residual_discharged(&answer, residuals, true),
                    !operational_stop,
                    "residuals={residuals:?}, operational_stop={operational_stop}"
                );
            }
            assert!(!residual_discharged(
                &answer,
                &[DispatchBoundaryClass::Unresolved],
                false
            ));
            assert!(!residual_discharged(
                &answer,
                &[
                    DispatchBoundaryClass::Unresolved,
                    DispatchBoundaryClass::Truncated
                ],
                true
            ));
        }
    }

    #[test]
    fn direct_boolean_result_predicates_select_the_typed_guard_arms() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                r#"package main
func observe() {}
func inspect(ok bool) {
    if ok { observe() } else { observe() }
}
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Go artifact materialization");
        let artifact = outcome
            .available_value()
            .expect("Go artifact remains available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("inspect")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("inspect procedure");
        let [guard] = procedure.semantics().guard_facts() else {
            panic!("one direct Boolean guard: {:#?}", procedure.semantics());
        };
        assert!(
            matches!(guard.predicate, GuardPredicate::Truthy { value } if guard.subject == Some(value))
        );
        let subject = guard
            .subject
            .expect("a direct guard names its Boolean value");
        let subjects = [subject].into_iter().collect::<HashSet<_>>();
        let true_edges =
            normalized_success_guard_edges(&procedure, &subjects, CompiledResultPredicate::True);
        let false_edges =
            normalized_success_guard_edges(&procedure, &subjects, CompiledResultPredicate::False);

        assert_eq!(
            true_edges.iter().map(|edge| edge.id()).collect::<Vec<_>>(),
            [guard.true_edge.expect("the true arm is retained")]
        );
        assert_eq!(
            false_edges.iter().map(|edge| edge.id()).collect::<Vec<_>>(),
            [guard.false_edge.expect("the false arm is retained")]
        );
        assert_eq!(
            opposite_result_predicate(CompiledResultPredicate::True),
            CompiledResultPredicate::False
        );
        assert_eq!(
            opposite_result_predicate(CompiledResultPredicate::False),
            CompiledResultPredicate::True
        );
    }

    #[test]
    fn failure_use_identity_includes_the_consumer_call_site() {
        let operand = crate::analyzer::semantic::ValueId::new(7);
        let first = result_contract_failure_use_row_id(
            "acquisition",
            Some("failure-edge"),
            "point",
            Some("call-one"),
            Some("shape-one"),
            operand,
            crate::query::FailureUseConsumer::CallArgument,
            Some(0),
        );
        let second = result_contract_failure_use_row_id(
            "acquisition",
            Some("failure-edge"),
            "point",
            Some("call-two"),
            Some("shape-two"),
            operand,
            crate::query::FailureUseConsumer::CallArgument,
            Some(0),
        );
        let returned = result_contract_failure_use_row_id(
            "acquisition",
            Some("failure-edge"),
            "point",
            None,
            None,
            operand,
            crate::query::FailureUseConsumer::Return,
            None,
        );
        assert_ne!(first, second);
        assert_ne!(first, returned);
    }

    #[test]
    fn failure_candidate_inventory_scopes_omitted_calls_to_their_points() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                r#"package main
func inspect(value any) {
    switch value.(type) {
    case bool:
        return
    }
}
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Go artifact materialization");
        let artifact = outcome
            .available_value()
            .cloned()
            .expect("Go artifact remains available");
        let procedure = artifact
            .procedure_handle(artifact.procedures().first().expect("one procedure").id())
            .expect("procedure handle");

        let candidates = failure_use_candidates(&procedure, None, None);
        assert!(
            !candidates.globally_open,
            "a point-scoped omission must not poison every failure arm"
        );
        assert!(
            !candidates.point_call_gaps.is_empty(),
            "the omitted call remains attached to its exact CFG point"
        );
        assert!(
            procedure.semantics().gaps().iter().any(|gap| {
                gap.capability == SemanticCapability::Calls
                    && matches!(gap.subject, SemanticGapSubject::Point)
            }),
            "the regression must exercise an actual caller-side Calls gap"
        );
    }

    #[test]
    fn active_cleanup_completion_keeps_negative_return_classification_open() {
        const SOURCE: &str = r#"package main

type item struct { value int }

func acquire() int { return 1 }
func cleanup() { recover() }

func inspect(input *item) (result int) {
    defer cleanup()
    result = acquire()
    _ = input.value
    select {}
}
"#;
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Go artifact materialization");
        let artifact = outcome
            .available_value()
            .cloned()
            .expect("Go artifact remains available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("inspect")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("inspect procedure");
        assert!(procedure.semantics().gaps().iter().any(|gap| {
            gap.discharge == SemanticGapDischarge::ExitOnlyProcedureCompletion
                && gap.capability == SemanticCapability::ExceptionalControlFlow
                && gap.impacts.contains(SemanticGapImpact::ReturnTransfer)
        }));
        let acquisition = procedure
            .semantics()
            .call_sites()
            .iter()
            .find(|call| {
                let mapping = procedure
                    .semantics()
                    .source_mapping(call.source)
                    .expect("a call has a source mapping");
                let span = mapping.locator.anchor().span();
                &SOURCE[span.start_byte() as usize..span.end_byte() as usize] == "acquire()"
            })
            .expect("acquire call");
        assert!(
            acquisition.result.is_some() || !acquisition.normal_results.is_empty(),
            "the regression requires a retained call result"
        );
        assert!(
            !procedure.semantics().points().iter().any(|point| {
                point.events.iter().any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. },
                            ..
                        }
                    )
                })
            }),
            "the marker, not a retained normal return, must keep classification open"
        );
        let mut flow_cache = super::super::flow_state::FlowStateTraversalCache::default();
        let state = flow_cache.for_materialized_procedure(
            &workspace,
            &file,
            outcome,
            &procedure,
            Some(&cancellation),
        );
        let derivation = state
            .procedures
            .iter()
            .find(|candidate| candidate.procedure == procedure.id())
            .expect("flow state for inspect");

        assert_eq!(
            call_result_return_classification(&procedure, Some(derivation), acquisition),
            ReturnedCallClassification::Open,
            "panic recovery can implicitly return the named result, so NotReturned is unsound"
        );
    }

    #[test]
    fn result_use_identity_keeps_event_local_and_universal_closure_separate() {
        let reused = crate::analyzer::semantic::ValueId::new(0);
        let closed = crate::analyzer::semantic::ValueId::new(1);
        let identities =
            read_identity_closure([(0, reused, true), (1, closed, true), (2, reused, false)]);

        assert_eq!(identities.by_event.get(&0), Some(&true));
        assert_eq!(identities.by_event.get(&2), Some(&false));
        assert_eq!(identities.every_event_by_value.get(&reused), Some(&false));
        assert_eq!(identities.every_event_by_value.get(&closed), Some(&true));
    }

    #[test]
    fn same_point_second_subject_read_is_not_excluded() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                "package main\nfunc identity(value int) int { return value }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("Go artifact materialization");
        let artifact = outcome
            .available_value()
            .cloned()
            .expect("Go artifact remains available");
        let semantics = artifact.procedures().first().expect("one Go procedure");
        let procedure = artifact
            .procedure_handle(semantics.id())
            .expect("procedure handle");
        let mut flow_cache = super::super::flow_state::FlowStateTraversalCache::default();
        let state = flow_cache.for_materialized_procedure(
            &workspace,
            &file,
            outcome,
            &procedure,
            Some(&cancellation),
        );
        let derivation = state
            .procedures
            .iter()
            .find(|candidate| candidate.procedure == procedure.id())
            .expect("flow state for the selected procedure");
        let point = procedure.semantics().entry_point();

        assert_eq!(
            &*uses_before_every_guard_subject_read(
                &procedure,
                derivation,
                &[point],
                &[Some(point)],
                &[Some(7)],
                &[(7, point)],
                true,
            ),
            &[true],
            "the operation's own exact subject-read event is harmless"
        );
        assert_eq!(
            &*uses_before_every_guard_subject_read(
                &procedure,
                derivation,
                &[point],
                &[Some(point)],
                &[Some(7)],
                &[(7, point), (8, point)],
                true,
            ),
            &[false],
            "a distinct subject read at the same point remains a possible guard frontier"
        );
    }

    fn state_read(
        event: usize,
        value: crate::analyzer::semantic::ValueId,
        file: ProjectFile,
        range: Range,
    ) -> crate::structural::flow_state::StateEventRow {
        crate::structural::flow_state::StateEventRow {
            event,
            procedure: crate::analyzer::semantic::ProcedureId::new(0),
            event_class: StateEventClass::Read,
            read_cause: None,
            subject: crate::structural::flow_state::FlowSubject::Binding { value },
            point: crate::analyzer::semantic::ProgramPointId::new(0),
            point_id: "point".into(),
            value,
            site: crate::structural::flow_state::StateEventSite {
                file,
                range,
                ast_id: None,
            },
            generation: 0,
        }
    }

    #[test]
    fn direct_receiver_read_join_requires_one_exact_site() {
        let root = std::env::temp_dir().join("bifrost-rql-result-receiver-read");
        let file = ProjectFile::new(&root, "main.go");
        let other_file = ProjectFile::new(&root, "other.go");
        let receiver = crate::analyzer::semantic::ValueId::new(0);
        let other_value = crate::analyzer::semantic::ValueId::new(1);
        let receiver_range = Range {
            start_byte: 17,
            end_byte: 21,
            start_line: 2,
            end_line: 2,
        };
        let other_range = Range {
            start_byte: 30,
            end_byte: 34,
            start_line: 3,
            end_line: 3,
        };
        let exact = state_read(0, receiver, file.clone(), receiver_range);
        let wrong_range = state_read(1, receiver, file.clone(), other_range);
        let wrong_value = state_read(2, other_value, file.clone(), receiver_range);
        let wrong_file = state_read(3, receiver, other_file, receiver_range);

        assert_eq!(
            unique_exact_receiver_read(
                receiver,
                &file,
                receiver_range,
                &[&exact, &wrong_range, &wrong_value, &wrong_file],
            )
            .map(|read| read.event),
            Some(0)
        );
        assert_eq!(
            unique_exact_receiver_read(receiver, &file, receiver_range, &[&wrong_range]),
            None
        );

        let duplicate = state_read(4, receiver, file.clone(), receiver_range);
        assert_eq!(
            unique_exact_receiver_read(receiver, &file, receiver_range, &[&exact, &duplicate]),
            None,
            "ambiguous read identity must fail open"
        );
    }

    #[test]
    fn intrinsic_subject_read_join_uses_value_identity_across_points() {
        let root = std::env::temp_dir().join("bifrost-rql-result-intrinsic-read");
        let file = ProjectFile::new(&root, "main.go");
        let value = crate::analyzer::semantic::ValueId::new(0);
        let other_value = crate::analyzer::semantic::ValueId::new(1);
        let range = Range {
            start_byte: 17,
            end_byte: 21,
            start_line: 2,
            end_line: 2,
        };
        let mut operand_read = state_read(0, value, file.clone(), range);
        operand_read.point = crate::analyzer::semantic::ProgramPointId::new(1);
        let intrinsic_operation_point = crate::analyzer::semantic::ProgramPointId::new(2);
        assert_ne!(
            operand_read.point, intrinsic_operation_point,
            "Go evaluates the operand before the intrinsic field load or dereference"
        );
        let other = state_read(1, other_value, file.clone(), range);
        let reads = [(&operand_read, false), (&other, false)];
        assert_eq!(
            unique_exact_intrinsic_subject_read(value, &reads, &HashSet::default())
                .map(|read| read.event),
            Some(0),
            "the exact operand ValueId joins across distinct evaluation points"
        );

        let duplicate = state_read(2, value, file, range);
        assert_eq!(
            unique_exact_intrinsic_subject_read(
                value,
                &[(&operand_read, false), (&duplicate, false)],
                &HashSet::default(),
            ),
            None,
            "ambiguous reads of one semantic value must stay open"
        );
        assert_eq!(
            unique_exact_intrinsic_subject_read(
                value,
                &[(&operand_read, false)],
                &std::iter::once(operand_read.event).collect(),
            ),
            None,
            "candidate-local uncertainty keeps the exact operation open"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23691: a refused call-result lookup became a file-local content gap in the guard projection"
    )]
    fn result_contract_source_call_stop_is_operational() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", "package main\nfunc target() (int, error) { return 1, nil }\nfunc f() { _, _ = target() }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.go");
        let shape = test_result_contract_shape(&workspace, &file, "target");
        let site = &shape.report.outcome;
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        for (max_retained_bytes, code, cause) in [
            (
                1,
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                DerivationExecutionCause::Budget,
            ),
            (
                CodeQuerySemanticLimits::default().max_retained_bytes,
                CodeQueryDiagnosticCode::Cancelled,
                DerivationExecutionCause::Cancelled,
            ),
        ] {
            let token = CancellationToken::default();
            let mut semantic = SemanticQueryContext::new(
                &workspace,
                Some(&token),
                CodeQuerySemanticLimits {
                    max_retained_bytes,
                    ..Default::default()
                },
            );
            if cause == DerivationExecutionCause::Cancelled {
                // Cancel between materialization and source-call index construction.
                assert!(
                    semantic
                        .materialized_outcome(&file)
                        .expect("artifact")
                        .available_value()
                        .is_some()
                );
                token.cancel();
            }
            let mut cache = EffectTraversalCache::default();
            let guards = result_contract_success_guards(
                workspace.analyzer(),
                &workspace,
                &mut semantic,
                &mut cache,
                &mut FlowStateTraversalCache::default(),
                Some(&token),
                &file,
                site.range,
                &site.site_id,
                &site.site_ast_id,
                None,
                None,
                &bound_contract(false).contract,
            );
            let expected = Incompleteness::Operational(cause);
            assert!(
                semantic
                    .take_diagnostics()
                    .iter()
                    .any(|d| d.code == code && d.incompleteness == expected)
            );
            let mut diagnostics = Vec::new();
            record_result_contract_guard_coverage(
                workspace.analyzer(),
                &mut cache,
                &mut diagnostics,
                &file,
                EffectDerivationCoverage::new(guards.coverage, guards.incompleteness),
            );
            let [guard] = diagnostics.as_slice() else {
                panic!("{diagnostics:#?}")
            };
            assert_eq!(guard.incompleteness, expected);
            assert_eq!(guard.origin_paths, DiagnosticOriginPaths::Global);
        }
    }

    fn bound_contract(fresh_allocation: bool) -> BoundResultContract {
        BoundResultContract {
            contract: CompiledResultContract {
                result_ordinal: 0,
                condition_result_ordinal: Some(1),
                predicate: Some(CompiledResultPredicate::Null),
                result_success_predicate: None,
                member_contracts: Vec::new(),
            },
            fresh_allocation,
            pack_id: Some("pack".to_owned()),
            model_id: Some("model".to_owned()),
            summary_id: Some("summary".to_owned()),
        }
    }

    fn test_result_contract_shape(
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        member: &str,
    ) -> CallShapeValue {
        let facts = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(file))
            .expect("call facts");
        let shape = crate::analyzer::usages::call_shape::call_shapes_in_file(
            &facts,
            file,
            facts.nodes().len(),
        )
        .into_iter()
        .find(|shape| shape.outcome.callee_name.as_deref() == Some(member))
        .expect("fixture call shape");
        CallShapeValue {
            report: Arc::new(shape),
            seed: None,
            facts: None,
            resolved_external_callee: None,
            fixed_array_invocation: None,
        }
    }

    type PartialEmptyArmlessCase<'a> = (
        Language,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        bool,
        usize,
        bool,
    );

    fn exercise_partial_empty_armless_inventory(cases: &[PartialEmptyArmlessCase<'_>]) {
        use crate::analyzer::semantic_model::{
            CatalogOptions, CompilerOptions, HostActivationContext,
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
            SessionPackSource, SessionPackSourceKind, SourceFormat, acquire_active_semantic_models,
            compile_source,
        };
        for &(
            language,
            file_name,
            source,
            pack_language,
            ecosystem,
            target_symbol,
            nonreturning,
            arity,
            expect_gap,
        ) in cases
        {
            let project = InlineTestProject::with_language(language)
                .file(file_name, source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let file = project.file(file_name);
            let shape = test_result_contract_shape(&workspace, &file, "PartialOpen");
            assert_eq!(shape.report.arguments.len(), arity);
            let effects = if nonreturning {
                Vec::new()
            } else {
                vec![serde_json::json!({
                    "kind": "allocation", "event": "test.partial.allocation",
                    "output": { "kind": "indexed_normal_return", "ordinal": 0 }
                })]
            };
            let authored = serde_json::json!({
                "schema_version": 27, "pack_id": "test.partial-inventory", "version": "1.0.0",
                "producer": { "name": "test", "version": "1.0.0" },
                "language": pack_language, "ecosystem": ecosystem, "compatibility": { "toolchains": [] },
                "provenance": { "source": "test:partial-inventory", "revision": "reviewed" },
                "license": "Apache-2.0", "completeness": "complete",
                "safety": { "generated_code_only": false, "review_required": false },
                "shards": [{ "id": "summaries", "activation": [{}], "payload": {
                    "kind": "procedure_summaries", "summaries": [{ "id": "partial-open",
                        "target": { "path": if pack_language == "go" { "lib/Owner.go" } else { "lib/Owner.java" }, "symbol": target_symbol,
                            "has_receiver": true, "parameter_count": 1 },
                        "completeness": "partial", "normal_continuation_absent": nonreturning,
                        "normal_result_count": 1, "transfers": [], "effects": effects,
                        "result_contracts": []
                    }]
                }}]
            });
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&authored).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap_or_else(|diagnostics| panic!("pack: {diagnostics:#?}"));
            let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
            catalog
                .register_session_pack(
                    &pack,
                    &SessionPackSource {
                        kind: SessionPackSourceKind::Embedded,
                        source_id: "test:partial-inventory".into(),
                    },
                )
                .unwrap();
            let activation = acquire_active_semantic_models(
                workspace.analyzer(),
                &catalog,
                None,
                &SemanticModelActivationRequest {
                    release_selection: Default::default(),
                    host_activation: HostActivationContext::library_none(),
                    approximate_standard_libraries: Vec::new(),
                    bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                    evidence: vec![SemanticModelActivationEvidence {
                        authored_block: None,
                        language: pack_language.into(),
                        ecosystem: ecosystem.into(),
                        package: None,
                        module: None,
                        toolchain: None,
                        target: None,
                        configuration: None,
                        production_input_digest: None,
                        verified_raw_artifacts: Vec::new(),
                    }],
                    controls: Vec::new(),
                    limits: SemanticModelRuntimeLimits::default(),
                },
                &CancellationToken::default(),
            );
            let SemanticModelRuntimeOutcome::Ready { active, .. } = &activation else {
                panic!("activation: {activation:#?}");
            };
            assert!(
                active
                    .shards()
                    .iter()
                    .any(|shard| shard.manifest.pack_id == "test.partial-inventory"),
                "the summary pack must be active: {activation:#?}"
            );
            let analyzer = workspace.analyzer();
            let _scope = crate::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
            let mut cache = EffectTraversalCache::default();
            if language == Language::Kotlin {
                // The inline workspace has no selected JDK dependency set. Use the
                // activated pack's decoded shard; catalog parity covers SQL rows.
                let validated = crate::analyzer::semantic_model::catalog::validate_pack(
                    &pack,
                    &crate::analyzer::semantic_model::DecodeLimits::default(),
                )
                .unwrap();
                let activated_shards = active.shards();
                assert_eq!(activated_shards.len(), validated.shards.len());
                let shards = activated_shards
                    .into_iter()
                    .zip(validated.shards)
                    .map(|(shard, validated)| {
                        Arc::new(crate::analyzer::semantic_model::ActiveSemanticModelShard {
                            metadata: Arc::clone(&shard.metadata),
                            decoded: Some(validated.decoded),
                        })
                    })
                    .collect();
                let decoded = ResolvedActiveSemanticModels::new(
                    active.active_model_set_hash().to_owned(),
                    None,
                    shards,
                    Default::default(),
                    Vec::new(),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                );
                cache
                    .models
                    .read_mut(&memo_attribution(analyzer), |models| {
                        *models = Some(Some(Arc::new(decoded)));
                    });
            }
            cache.replace_modeled_call_target_window(
                analyzer,
                file.clone(),
                [(
                    shape.report.outcome.site_id.clone(),
                    ModeledCallTargetLookup {
                        arms: Vec::new(),
                        call_application: ModeledCallApplication::BoundReceiver,
                        coverage: ModeledCallTargetCoverage::Open,
                    },
                )]
                .into_iter()
                .collect(),
            );
            let mut diagnostics = Vec::new();
            assert!(
                result_contract_call_expansions(analyzer, &mut cache, &mut diagnostics, &shape)
                    .is_empty()
            );
            assert_eq!(
                diagnostics.iter().any(|diagnostic| diagnostic.code
                    == CodeQueryDiagnosticCode::ResultContractDerivationIncomplete),
                expect_gap,
                "{language:?} {target_symbol} nonreturning={nonreturning}: {diagnostics:#?}; active inventory={:#?}; cache keys={:?}; file language={:?}; shape={:#?}",
                active.result_contract_name_inventory(),
                cache
                    .result_contract_names(analyzer)
                    .members
                    .keys()
                    .collect::<Vec<_>>(),
                file.language(),
                shape.report.outcome
            );
            assert_eq!(cache.incomplete, expect_gap);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20935: armless partial-empty summaries must remain incomplete"
    )]
    fn partial_empty_armless_inventory_respects_arity() {
        exercise_partial_empty_armless_inventory(&[
            (
                Language::Go,
                "main.go",
                "package main\nfunc f(x Missing) { x.PartialOpen(1) }",
                "go",
                "go",
                "external.Owner.PartialOpen(name int)",
                false,
                1,
                true,
            ),
            (
                Language::Go,
                "main.go",
                "package main\nfunc f(x Missing) { x.PartialOpen(1, 2) }",
                "go",
                "go",
                "external.Owner.PartialOpen(name int)",
                false,
                2,
                false,
            ),
            (
                Language::Go,
                "main.go",
                "package main\nfunc f(x Missing) { x.PartialOpen(1) }",
                "go",
                "go",
                "external.Owner.PartialOpen(name int)",
                true,
                1,
                false,
            ),
        ]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20935: a Kotlin armless call must see Java partial summaries in the JVM realm"
    )]
    fn partial_empty_armless_inventory_crosses_jvm_realm() {
        exercise_partial_empty_armless_inventory(&[(
            Language::Kotlin,
            "main.kt",
            "fun f(x: Missing) { x.PartialOpen(1) }",
            "java",
            "jdk",
            "lib.Owner.PartialOpen(int)",
            false,
            1,
            true,
        )]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20935: partial summary must retain a truncated dispatch budget cause"
    )]
    fn truncated_partial_result_contract_preserves_budget_on_both_paths() {
        use super::super::dispatch::{DispatchArm, DispatchSiteAnswer, DispatchStatus};
        use crate::analyzer::semantic::CandidateCoverage;
        use crate::analyzer::usages::effects::{
            ModeledCallTargetArm, ModeledCallTargetOrigin, modeled_procedure_key_for_unit,
        };
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "main.go",
                "package main\nfunc target(x int) int { return x }\nfunc f() { _ = target(1) }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let shape = test_result_contract_shape(&workspace, &file, "target");
        let unit = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let key = modeled_procedure_key_for_unit(analyzer, &unit).expect("target model key");
        let partial = ModelAnswer::Modeled {
            target: Arc::new(test_summary_target()),
            callback_not_followed: false,
            unknown_execution: false,
            complete: false,
            normal_continuation_absent: false,
            covers_overrides: false,
            effects: Vec::new(),
            result_contracts: vec![bound_contract(false)],
            normal_return_refinements: Vec::new(),
            conditional_result_refinements: Vec::new(),
            conditional_indirect_writes: Vec::new(),
            preconditions: None,
        };
        let attribution = memo_attribution(analyzer);
        let mut cache = EffectTraversalCache::default();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key.clone(), partial.clone());
        });
        cache.replace_modeled_call_target_window(
            analyzer,
            file.clone(),
            [(
                shape.report.outcome.site_id.clone(),
                ModeledCallTargetLookup {
                    arms: vec![ModeledCallTargetArm {
                        key: key.clone(),
                        origin: ModeledCallTargetOrigin::WorkspaceBody,
                    }],
                    call_application: ModeledCallApplication::PackageFunction,
                    coverage: ModeledCallTargetCoverage::Truncated,
                },
            )]
            .into_iter()
            .collect(),
        );
        let budget = Incompleteness::Operational(DerivationExecutionCause::Budget);
        let mut diagnostics = Vec::new();
        assert!(
            result_contract_call_expansions(analyzer, &mut cache, &mut diagnostics, &shape)
                .is_empty()
        );
        assert!(
            diagnostics.iter().any(|d| d.code
                == CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
                && d.incompleteness == budget),
            "{diagnostics:#?}"
        );
        let mut dispatch = DispatchSiteAnswer::interrupted(DispatchStatus::Resolved, None, None);
        dispatch.coverage = CandidateCoverage::Truncated;
        dispatch.arms.push(DispatchArm {
            call_context: 0,
            target_kind: None,
            target_procedure: None,
            target_locator: None,
            boundary: None,
            execution_timing: crate::analyzer::semantic::ExecutionTiming::SameInvocation,
            target_id: "target".into(),
            target_path: "main.go".into(),
            target_unit: Some(unit),
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_target: None,
            proof: DispatchProof::Proven,
            override_demoted: false,
            static_member: false,
            completeness: DispatchCompleteness::Partial,
            boundary_kind: None,
            boundary_reason: None,
        });
        cache.dispatch_answers.read_mut(&attribution, |answers| {
            answers.insert(
                (file.clone(), shape.report.outcome.range),
                (Arc::new(dispatch), budget),
            );
        });
        cache
            .reporting
            .result_contract_incomplete_diagnostics
            .clear();
        cache.answers.read_mut(&attribution, |answers| {
            answers.insert(key, partial);
        });
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let mut flow = FlowStateTraversalCache::default();
        let mut diagnostics = Vec::new();
        let rows = call_result_contract_expansions(
            analyzer,
            &workspace,
            &mut semantic,
            &mut cache,
            &mut flow,
            None,
            &mut diagnostics,
            &shape,
        );
        let [row] = rows.as_slice() else {
            panic!("expected terminal row")
        };
        let PipelineValue::CallResultContract(value) = &row.value else {
            panic!("expected result contract")
        };
        assert_eq!(value.coverage, EffectCoverage::Truncated);
        assert_eq!(value.reason, Some(EffectReason::DispatchTruncated));
        assert!(
            diagnostics.iter().any(|d| d.code
                == CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
                && d.incompleteness == budget),
            "{diagnostics:#?}"
        );
        assert!(cache.truncated);
    }

    #[test]
    fn common_result_contract_requires_fresh_allocation_on_every_arm() {
        let mut common = vec![bound_contract(true)];

        retain_common_result_contracts(&mut common, &[bound_contract(false)]);

        assert_eq!(common.len(), 1);
        assert!(
            !common[0].fresh_allocation,
            "one non-fresh dispatch arm prevents a universal fresh-result claim"
        );
    }

    #[test]
    fn common_result_contract_omits_nonunanimous_provenance() {
        let mut common = vec![bound_contract(true)];
        let mut other = bound_contract(true);
        other.summary_id = Some("other-summary".to_owned());

        retain_common_result_contracts(&mut common, &[other]);

        assert_eq!(common.len(), 1);
        assert_eq!(common[0].pack_id, None);
        assert_eq!(common[0].model_id, None);
        assert_eq!(common[0].summary_id, None);
    }

    fn lookup() -> ModeledCallTargetLookup {
        ModeledCallTargetLookup {
            arms: Vec::new(),
            call_application: ModeledCallApplication::Unknown,
            coverage: ModeledCallTargetCoverage::Unmodeled,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "b82b65513132: a memoized stopped Go assignment proof replayed without its typed cause"
    )]
    fn stopped_go_assignment_proof_replays_its_cause_in_one_memo_owner() {
        use crate::analyzer::i_analyzer::capture_read_execution_cause;
        use crate::analyzer::read_ledger::{DerivationExecutionCause, ReadLedger};

        let source = "package p\nfunc f() { var err error; _ = err }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let file = project.file("main.go");
        let ledger = Arc::new(ReadLedger::new());
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let mut semantic = SemanticQueryContext::new(
            &workspace,
            Some(&cancellation),
            CodeQuerySemanticLimits::default(),
        );
        let cache = EffectTraversalCache::default();
        let modeled_target = ModeledProcedureKey {
            ruby_is_static: None,
            ruby_workspace_source_path: None,
            language: "go".to_owned(),
            owner: "p".to_owned(),
            member: "f".to_owned(),
            has_receiver: false,
            parameter_count: 0,
        };
        let selected_callable = ModelSymbolRef {
            symbol_id: "f".into(),
            provider: ModelProvider {
                pack_id: "test".into(),
                pack_version: "1".into(),
                pack_digest: "test".into(),
            },
        };
        let provider_selection = [0; 32];
        let source_identity = ContentIdentity::hash_bytes(source.as_bytes());
        let binding_start = "package p\nfunc f() { var ".len();
        let binding_declaration = Range {
            start_byte: binding_start,
            end_byte: binding_start + 3,
            start_line: 2,
            end_line: 2,
        };
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            cache
                .go_result_types
                .read(&memo_attribution(analyzer), |memo| {
                    memo.borrow_mut().insert(
                        (selected_callable.clone(), provider_selection),
                        Some(vec![None]),
                    );
                });
        }
        let proof = ResultAssignmentConversionProofContext {
            analyzer,
            file: &file,
            source,
            source_identities: &cache.exact_source_identities,
            modeled_target: &modeled_target,
            selected_callable: &selected_callable,
            provider_selection,
            cancellation: Some(&cancellation),
            proofs: &cache.result_assignment_conversion_proofs,
            result_types: &cache.go_result_types,
            binding_types: &cache.go_binding_types,
        };
        let proof_key = ResultAssignmentConversionProofKey {
            file: file.clone(),
            modeled_target: modeled_target.clone(),
            selected_callable: selected_callable.clone(),
            provider_selection,
            result_ordinal: 0,
            binding_declaration,
            source_identity,
        };
        for _ in 0..2 {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let (exact, cause) = capture_read_execution_cause(analyzer, || {
                go_assignment_conversion_types_exact(
                    &mut semantic,
                    &proof,
                    proof_key.clone(),
                    binding_declaration,
                    source_identity,
                    0,
                )
            });
            assert!(!exact);
            assert_eq!(cause, Some(DerivationExecutionCause::Cancelled));
        }

        let live = CancellationToken::default();
        let canonical = {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            match analyzer.explicit_binding_type_identity(
                analyzer,
                &file,
                source,
                binding_declaration,
                &live,
            ).unwrap_or((brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Unavailable { reason: "language capability unavailable", work: Default::default() }, brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content))
            .0
            {
                brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Complete {
                    value: Some(identity), ..
                } => identity,
                other => panic!("explicit error binding needs a canonical identity: {other:?}"),
            }
        };
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            cache
                .go_result_types
                .read(&memo_attribution(analyzer), |memo| {
                    memo.borrow_mut().insert(
                        (selected_callable.clone(), provider_selection),
                        Some(vec![Some(canonical)]),
                    );
                });
        }
        let warm_proof = ResultAssignmentConversionProofContext {
            cancellation: Some(&live),
            ..proof
        };
        let mut warm_semantic =
            SemanticQueryContext::new(&workspace, Some(&live), CodeQuerySemanticLimits::default());
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let (exact, cause) = capture_read_execution_cause(analyzer, || {
                go_assignment_conversion_types_exact(
                    &mut warm_semantic,
                    &warm_proof,
                    proof_key.clone(),
                    binding_declaration,
                    source_identity,
                    0,
                )
            });
            assert!(
                exact,
                "the explicit error binding matches its modeled result"
            );
            assert_eq!(cause, None);
            assert_eq!(
                cache
                    .result_assignment_conversion_proofs
                    .read(&memo_attribution(analyzer), |memo| {
                        memo.borrow().get(&proof_key).copied()
                    }),
                Some(true),
            );
        }
        live.cancel();
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let (exact, cause) = capture_read_execution_cause(analyzer, || {
                go_assignment_conversion_types_exact(
                    &mut warm_semantic,
                    &warm_proof,
                    proof_key.clone(),
                    binding_declaration,
                    source_identity,
                    0,
                )
            });
            assert!(!exact);
            assert_eq!(cause, Some(DerivationExecutionCause::Cancelled));
        }

        let live_false = CancellationToken::default();
        let false_proof = ResultAssignmentConversionProofContext {
            cancellation: Some(&live_false),
            ..proof
        };
        let false_key = ResultAssignmentConversionProofKey {
            result_ordinal: 1,
            ..proof_key
        };
        let mut false_semantic = SemanticQueryContext::new(
            &workspace,
            Some(&live_false),
            CodeQuerySemanticLimits::default(),
        );
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let (exact, cause) = capture_read_execution_cause(analyzer, || {
                go_assignment_conversion_types_exact(
                    &mut false_semantic,
                    &false_proof,
                    false_key.clone(),
                    binding_declaration,
                    source_identity,
                    1,
                )
            });
            assert!(!exact);
            assert_eq!(cause, None);
            assert_eq!(
                cache
                    .result_assignment_conversion_proofs
                    .read(&memo_attribution(analyzer), |memo| {
                        memo.borrow().get(&false_key).copied()
                    }),
                Some(false),
            );
        }
        live_false.cancel();
        {
            let _query = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let (exact, cause) = capture_read_execution_cause(analyzer, || {
                go_assignment_conversion_types_exact(
                    &mut false_semantic,
                    &false_proof,
                    false_key.clone(),
                    binding_declaration,
                    source_identity,
                    1,
                )
            });
            assert!(!exact);
            assert_eq!(cause, Some(DerivationExecutionCause::Cancelled));
        }
    }

    #[test]
    fn assignment_conversion_join_is_all_or_none_for_one_raw_result() {
        let source = crate::analyzer::semantic::ValueId::new(0);
        let other_source = crate::analyzer::semantic::ValueId::new(1);
        let first_converted = crate::analyzer::semantic::ValueId::new(2);
        let second_converted = crate::analyzer::semantic::ValueId::new(3);
        let first_binding = crate::analyzer::semantic::ValueId::new(4);
        let second_binding = crate::analyzer::semantic::ValueId::new(5);
        let other_binding = crate::analyzer::semantic::ValueId::new(6);
        let converted = [first_converted, second_converted];
        let mut index = ResultUseIndex::default();
        index
            .assignment_conversion_sources_by_converted_value
            .insert(first_converted, vec![source]);
        index
            .assignment_conversion_sources_by_converted_value
            .insert(second_converted, vec![source]);
        index
            .assigned_bindings_by_converted_value
            .insert(first_converted, vec![first_binding]);
        index
            .assigned_bindings_by_converted_value
            .insert(second_converted, vec![second_binding]);

        assert_eq!(
            index.exact_assignment_conversion_bindings(source, &converted),
            Some(vec![
                (first_converted, first_binding),
                (second_converted, second_binding),
            ])
        );

        let boundary_point = crate::analyzer::semantic::ProgramPointId::new(0);
        let later_point = crate::analyzer::semantic::ProgramPointId::new(1);
        let flow_values = [source, first_converted, second_converted]
            .into_iter()
            .collect::<HashSet<_>>();
        let boundary_bindings = [first_binding, second_binding]
            .into_iter()
            .collect::<HashSet<_>>();
        let boundary_points = [boundary_point].into_iter().collect::<HashSet<_>>();
        assert!(!index.has_relevant_assignment_value_flow_gap(
            &flow_values,
            &boundary_bindings,
            &boundary_points,
        ));
        index
            .value_flow_gap_points_by_value
            .entry(source)
            .or_default()
            .insert(later_point);
        assert!(index.has_relevant_assignment_value_flow_gap(
            &flow_values,
            &boundary_bindings,
            &boundary_points,
        ));
        index.value_flow_gap_points_by_value.clear();
        index
            .assignment_value_flow_gap_points
            .insert(boundary_point);
        assert!(index.has_relevant_assignment_value_flow_gap(
            &flow_values,
            &boundary_bindings,
            &boundary_points,
        ));
        index.assignment_value_flow_gap_points.clear();
        index
            .value_flow_gap_points_by_value
            .entry(first_binding)
            .or_default()
            .insert(later_point);
        assert!(
            !index.has_relevant_assignment_value_flow_gap(
                &flow_values,
                &boundary_bindings,
                &boundary_points,
            ),
            "a later binding gap remains the alias closure's responsibility"
        );
        index
            .value_flow_gap_points_by_value
            .get_mut(&first_binding)
            .expect("first binding gap points")
            .insert(boundary_point);
        assert!(index.has_relevant_assignment_value_flow_gap(
            &flow_values,
            &boundary_bindings,
            &boundary_points,
        ));
        index.value_flow_gap_points_by_value.clear();

        index
            .assignment_conversion_sources_by_converted_value
            .get_mut(&second_converted)
            .expect("second conversion source")
            .push(other_source);
        assert_eq!(
            index.exact_assignment_conversion_bindings(source, &converted),
            None,
            "one multi-source conversion opens the complete raw result"
        );

        index
            .assignment_conversion_sources_by_converted_value
            .insert(second_converted, vec![source]);
        index
            .assigned_bindings_by_converted_value
            .get_mut(&second_converted)
            .expect("second conversion binding")
            .push(other_binding);
        assert_eq!(
            index.exact_assignment_conversion_bindings(source, &converted),
            None,
            "one multi-destination conversion opens the complete raw result"
        );
    }

    #[test]
    fn effect_file_window_releases_file_local_caches() {
        let analyzer = &crate::analyzer::MultiAnalyzer::default();
        let attribution = memo_attribution(analyzer);
        let root = std::env::temp_dir().join("bifrost-rql-modeled-target-window");
        let first = ProjectFile::new(&root, "first.go");
        let second = ProjectFile::new(&root, "second.go");
        let mut cache = EffectTraversalCache {
            result_member_call_shapes: CaptureScopedMemo::new(Some(ResultMemberCallShapeWindow {
                file: first.clone(),
                shapes: Some(Arc::new(ResultMemberCallShapesByRange::default())),
            })),
            ..EffectTraversalCache::default()
        };
        cache
            .result_assignment_conversion_proofs
            .read_mut(&attribution, |proofs| {
                proofs.get_mut().insert(
                    ResultAssignmentConversionProofKey {
                        file: first.clone(),
                        modeled_target: ModeledProcedureKey {
                            ruby_is_static: None,
                            ruby_workspace_source_path: None,
                            language: "go".to_owned(),
                            owner: "net".to_owned(),
                            member: "Listen".to_owned(),
                            has_receiver: false,
                            parameter_count: 2,
                        },
                        selected_callable: ModelSymbolRef {
                            symbol_id: "Listen".into(),
                            provider: crate::analyzer::semantic_model::overlay::ModelProvider {
                                pack_id: "test".into(),
                                pack_version: "1".into(),
                                pack_digest: "test".into(),
                            },
                        },
                        provider_selection: [0; 32],
                        result_ordinal: 1,
                        binding_declaration: Range {
                            start_byte: 0,
                            end_byte: 3,
                            start_line: 1,
                            end_line: 1,
                        },
                        source_identity: ContentIdentity::hash_bytes(b"var err error"),
                    },
                    true,
                )
            });
        cache
            .exact_source_identities
            .read_mut(&attribution, |identities| {
                identities.get_mut().insert(
                    first.clone(),
                    Some(ContentIdentity::hash_bytes(b"var err error")),
                )
            });
        cache.replace_modeled_call_target_window(
            analyzer,
            first,
            [
                ("first-a".to_owned(), lookup()),
                ("first-b".to_owned(), lookup()),
            ]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            cache
                .modeled_call_targets
                .read(&attribution, |targets| targets
                    .as_ref()
                    .expect("first file window")
                    .lookups
                    .len()),
            2
        );

        cache.replace_modeled_call_target_window(
            analyzer,
            second.clone(),
            [("second".to_owned(), lookup())].into_iter().collect(),
        );
        cache.modeled_call_targets.read(&attribution, |targets| {
            let window = targets.as_ref().expect("replacement file window");
            assert_eq!(window.file, second);
            assert_eq!(window.lookups.len(), 1);
            assert!(window.lookups.contains_key("second"));
        });

        cache.release_file_window();
        assert!(
            cache
                .result_member_call_shapes
                .read(&attribution, Option::is_none)
        );
        assert!(
            cache
                .modeled_call_targets
                .read(&attribution, Option::is_none)
        );
        assert!(
            cache
                .result_assignment_conversion_proofs
                .read(&attribution, |proofs| proofs.borrow().is_empty())
        );
        assert!(
            cache
                .exact_source_identities
                .read(&attribution, |identities| identities.borrow().is_empty())
        );
    }

    #[test]
    fn record_effect_coverage_incomplete_preserves_distinct_causes_and_origins() {
        let analyzer = &crate::analyzer::MultiAnalyzer::default();
        let root = std::env::temp_dir().join("bifrost-rql-effect-diag-dedup");
        let file = ProjectFile::new(&root, "main.go");
        let mut cache = EffectTraversalCache::default();
        let mut diagnostics = Vec::new();
        let message = "dispatch did not establish one exhaustive result-contract answer";
        let code = CodeQueryDiagnosticCode::ResultContractDerivationIncomplete;
        for (coverage, incompleteness) in [
            (EffectCoverage::Open, Incompleteness::Content),
            (EffectCoverage::Open, Incompleteness::Content),
            (
                EffectCoverage::Truncated,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            ),
            (
                EffectCoverage::Truncated,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            ),
            (
                EffectCoverage::Open,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled),
            ),
            (EffectCoverage::Open, Incompleteness::ConfiguredCap),
        ] {
            record_effect_coverage_incomplete(
                analyzer,
                &mut cache,
                &mut diagnostics,
                &file,
                EffectDerivationCoverage::new(coverage, incompleteness),
                code,
                message,
            );
        }
        let observed: Vec<_> = diagnostics
            .iter()
            .map(|diag| (diag.origin_paths.clone(), diag.incompleteness))
            .collect();
        assert_eq!(
            observed,
            vec![
                (
                    DiagnosticOriginPaths::single_file(&file),
                    Incompleteness::Content
                ),
                (
                    DiagnosticOriginPaths::Global,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                ),
                (
                    DiagnosticOriginPaths::Global,
                    Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                ),
                (DiagnosticOriginPaths::Global, Incompleteness::ConfiguredCap),
            ]
        );
    }
}
