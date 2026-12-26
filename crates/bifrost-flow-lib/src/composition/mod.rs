//! Label-free local transfer operations shared by composition clients.

mod call_structure;
pub use call_structure::{CallStructureDispatch, CallStructureProvider};

#[cfg(any(test, feature = "test-support"))]
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::dataflow::SemanticInputStatus;
use crate::taint::compose::{
    BlockedGap, BudgetLane, CallHandoffBinding, CallHandoffExit, CallModel, CallObjectContinuity,
    Callers, Completeness, Dispatch, DispatchCandidate as ComposeCandidate,
    ExternalBodyUnavailableGap, FallbackPorts, HopQuality, IncompleteCause, InteriorFlow,
    InteriorFlows, InteriorObservation, InteriorSeed, InteriorTarget, InteriorWitnessStep,
    ModelTransfer, Openness, OperationalCause, ProcedureEndpoints, WritebackBinding,
};
use crate::taint::compose::{bound_return_member_match, is_returned_member};
use crate::value_flow::{
    BindingCoverage, CallSiteCoverage, DurableCallSiteKey, DurableProcedureKey, ValueFlowCarrier,
    ValueFlowObservationPhase, ValueFlowPlan, ValueFlowPlanLimits, ValueFlowProvider,
    WorkspaceValueFlowProvider, caller_content_locations, caller_storage_locations,
};
use brokk_bifrost_analysis::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::semantic::FieldMatch;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::GuardEdgeKill;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
    CallProjectionMasks, CallerMemberIndex, ExtendedPartialFlows, ExtraObservation, ExtraPhase,
    ExtraSeed, ExtraTarget, GuardProjectionMode, ImplicitHeapRead, PartialFlowOutcome,
    PartialFlowPort, ProcedurePartialFlows, call_input_value, caller_exact_read_location,
    caller_location_carriers, caller_read_location, compute_partial_flows,
    compute_partial_flows_with_implicit_reads_and_call_masks, exact_location_covers_read,
    file_local_procedure_relations, input_port_seed, join_crossed,
    partial_flows_from_projection_in_mode_with_call_masks,
    ports::{call_port_values, written_heap_ports},
};
use brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin;
use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::{
    GapOpenness, ProcedureOpenness, abort_paths_run_user_code, classify_gap_openness,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AccessPathRoot, CallArgumentEndpoint, CallBinding, CallBindings, CallSiteHandle, CallSiteId,
    CallStorageRelationIndex, CandidateCoverage, ControlContinuation, DispatchBoundary,
    DispatchResult, EvidenceCompleteness, ExactCallSiteKey, ExactProcedureIdentity, IntrinsicCall,
    IntrinsicTransfer, OracleCallContext, ProcedureHandle, ProcedurePortHandle, ProcedurePortKind,
    ProgramPointId, ProofStatus, SemanticArtifact, SemanticArtifactKey, SemanticCallSite,
    SemanticCapability, SemanticExecutionBudget, SemanticGapKind, SemanticOutcome,
    SemanticProviderError, SemanticRequest, ValueFlowEndpoint, ValueFlowSnapshot, ValueId,
};
use brokk_bifrost_analysis::analyzer::usages::call_relations::CallerInventoryCoverage;
use brokk_bifrost_analysis::analyzer::usages::{CallRelationLimits, CallRelationService, CallSite};
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    OwnedMemoCapability, ReplayingMemo, ReplayingMemoEntry, workspace_memo_attribution,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope, WorkspaceAnalyzer};

/// Find static reads using the caller's snapshot provider and request receipts.
pub fn static_load_inventory<P: ValueFlowProvider + ?Sized>(
    handle: &ProcedureHandle,
    _provider: &P,
    request: &mut SemanticRequest<'_>,
) -> Result<crate::taint::compose::StaticLoadInventory, P::Error> {
    let language = handle.artifact().key().language().language();
    let mut status = match language {
        brokk_bifrost_analysis::analyzer::Language::Go
        | brokk_bifrost_analysis::analyzer::Language::Rust => SemanticInputStatus::Complete,
        brokk_bifrost_analysis::analyzer::Language::None
        | brokk_bifrost_analysis::analyzer::Language::Java
        | brokk_bifrost_analysis::analyzer::Language::Cpp
        | brokk_bifrost_analysis::analyzer::Language::JavaScript
        | brokk_bifrost_analysis::analyzer::Language::TypeScript
        | brokk_bifrost_analysis::analyzer::Language::Python
        | brokk_bifrost_analysis::analyzer::Language::Php
        | brokk_bifrost_analysis::analyzer::Language::Scala
        | brokk_bifrost_analysis::analyzer::Language::CSharp
        | brokk_bifrost_analysis::analyzer::Language::Ruby
        | brokk_bifrost_analysis::analyzer::Language::Kotlin => SemanticInputStatus::Unsupported {
            capability: SemanticCapability::StaticMemory,
        },
    };
    let mut cause = (!status.is_complete()).then_some(IncompleteCause::Content);
    let locations = match brokk_bifrost_analysis::analyzer::semantic::visit_static_references(
        handle.semantics().static_reference_view(),
        |count| !request.cancellation.is_cancelled() && request.charge_execution_traversal(count),
    ) {
        Some(locations) => locations,
        None => {
            status = SemanticInputStatus::Complete;
            cause = Some(IncompleteCause::Operational(OperationalCause::Budget(
                BudgetLane::Semantic,
            )));
            Vec::new()
        }
    };
    Ok(crate::taint::compose::StaticLoadInventory {
        selected: Some(handle.exact_identity()),
        locations,
        status,
        cause,
    })
}

/// Query-local discovery for one composed value-flow question.
pub struct WorkspaceCompositionDiscovery<'a> {
    workspace: &'a WorkspaceAnalyzer,
    provider: WorkspaceValueFlowProvider<'a>,
    attribution: OwnedMemoCapability,
    artifacts: CompositionMap<SemanticArtifactKey, Arc<SemanticArtifact>>,
}

/// The calling language's proven intrinsic, shared by composition clients.
pub fn language_intrinsic_call(
    workspace: &WorkspaceAnalyzer,
    call: &CallSiteHandle,
) -> Result<Option<IntrinsicCall>, SemanticProviderError> {
    match brokk_bifrost_analysis::analyzer::languages::language_support(
        call.procedure().artifact().key().language().language(),
    ) {
        Some(support) => support.intrinsic_call(workspace, call),
        None => Ok(None),
    }
}

/// The admitted value-flow client has no authored models. It still uses the
/// same language intrinsic classification as policy composition.
pub struct UnitCallModels<'a> {
    workspace: &'a WorkspaceAnalyzer,
}

impl<'a> UnitCallModels<'a> {
    pub fn new(workspace: &'a WorkspaceAnalyzer) -> Self {
        Self { workspace }
    }

    fn intrinsic_model(
        &self,
        call: &CallSiteHandle,
    ) -> Result<Option<CallModel<()>>, SemanticProviderError> {
        let Some(intrinsic) = language_intrinsic_call(self.workspace, call)? else {
            return Ok(None);
        };
        let actual = match intrinsic.transfer {
            IntrinsicTransfer::ReceiverToResult => {
                Some(PartialFlowPort::CallReceiver { call: call.id() })
            }
            IntrinsicTransfer::ArgumentToResult => Some(PartialFlowPort::CallArgument {
                call: call.id(),
                ordinal: 0,
            }),
            IntrinsicTransfer::FreshResult => None,
        };
        Ok(Some(CallModel {
            absent_returned_variants: Box::default(),
            endpoint_projections: false,
            summary: None,
            summary_target: None,
            transfers: actual
                .into_iter()
                .map(|actual| ModelTransfer {
                    actual,
                    output: PartialFlowPort::CallResult {
                        call: call.id(),
                        ordinal: None,
                    },
                    function: (),
                    proven: true,
                    unresolved_output_storage: false,
                    preserves_member_contents: false,
                })
                .collect(),
            writeback: Box::default(),
            receiver_reads: Box::default(),
            proven: true,
            completeness: Completeness::Complete,
            retains_dispatch: false,
            authored: None,
        }))
    }
}

impl CallModelSource for UnitCallModels<'_> {
    type Error = SemanticProviderError;
    type Function = ();

    fn dispatch_model(
        &self,
        call: &CallSiteHandle,
        _answer: &SemanticOutcome<DispatchResult>,
        _absent_variants: &[PartialFlowPort],
    ) -> Result<CallModelDecision<()>, Self::Error> {
        Ok(CallModelDecision {
            model: self.intrinsic_model(call)?,
            continuation: HopQuality::CERTAIN,
        })
    }

    fn covers_caller_candidate(
        &self,
        call: &CallSiteHandle,
        _answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<bool, Self::Error> {
        Ok(self.intrinsic_model(call)?.is_some())
    }
}

impl<'a> WorkspaceCompositionDiscovery<'a> {
    /// The analyzer this discovery reads.
    #[doc(hidden)]
    pub fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.workspace
    }

    pub fn new(workspace: &'a WorkspaceAnalyzer, provider: WorkspaceValueFlowProvider<'a>) -> Self {
        Self {
            workspace,
            provider,
            attribution: workspace_memo_attribution(workspace),
            artifacts: ReplayingMemo::new(RefCell::new(HashMap::new())),
        }
    }

    #[doc(hidden)]
    pub fn modeled_fresh_call_result_origin(
        &self,
        call: &CallSiteHandle,
        result: &brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshCallResultOrigin>,
        SemanticProviderError,
    >{
        let dispatch = self.provider.resolve_call(call, request)?;
        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshResultOracle::modeled_fresh_call_result_origin(
            self.provider.oracle(),
            call,
            result,
            context,
            &dispatch,
            request,
        )
    }
}

impl ValueFlowProvider for WorkspaceCompositionDiscovery<'_> {
    type Error = SemanticProviderError;
    fn payload_projection_identity(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        SemanticOutcome<Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>>,
        Self::Error,
    > {
        self.provider
            .payload_projection_identity(procedure, request)
    }

    fn payload_constructor_output(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        SemanticOutcome<
            Option<brokk_bifrost_analysis::analyzer::semantic::PayloadConstructorOutput>,
        >,
        Self::Error,
    > {
        self.provider.payload_constructor_output(call, request)
    }
    fn selected_executable_procedure(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ProcedureHandle>, Self::Error> {
        WorkspaceValueFlowProvider::select_executable_procedure(self.workspace, procedure, request)
    }

    fn procedure_snapshot(
        &self,
        procedure: &ProcedureHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ValueFlowSnapshot>, Self::Error> {
        self.provider
            .procedure_snapshot(procedure, context, request)
    }

    fn resolve_call(
        &self,
        call: &CallSiteHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<DispatchResult>, Self::Error> {
        self.provider.resolve_call(call, request)
    }

    fn call_bindings(
        &self,
        call: &CallSiteHandle,
        candidate: &brokk_bifrost_analysis::analyzer::semantic::DispatchCandidate,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<CallBindings>, Self::Error> {
        self.provider
            .call_bindings(call, candidate, context, request)
    }
}

impl LocalTransferDiscovery for WorkspaceCompositionDiscovery<'_> {
    fn call_conversion_may_run_user_code(
        &self,
        call: &CallSiteHandle,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<bool>, Self::Error> {
        self.provider
            .oracle()
            .call_conversion_may_run_user_code(call, dispatch, request)
    }

    fn workspace(&self) -> &WorkspaceAnalyzer {
        self.workspace
    }

    fn refuse_locator(
        &self,
        refusal: brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal,
    ) -> Self::Error {
        SemanticProviderError::CandidateLocatorRefusal(refusal)
    }

    fn locator_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        match error {
            SemanticProviderError::CandidateLocatorRefusal(refusal) => Some(*refusal),
            _ => None,
        }
    }

    fn procedure(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, Self::Error> {
        // A hit replays the reads of the fill that materialized the artifact,
        // the semantic-model read among them, so a warm query records the
        // same inputs as a cold one (#11953).
        let artifact = self
            .artifacts
            .read(&self.attribution.capability(), |memo, capture| {
                if let Some(entry) = memo.borrow().get(&key.0).cloned() {
                    return Ok::<_, SemanticProviderError>(entry);
                }
                let entry = Arc::new(capture.try_build(|| {
                    let root = self.workspace.analyzer().project().root();
                    let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
                        root.to_path_buf(),
                        key.0.path().as_path(),
                    );
                    let outcome = self
                        .workspace
                        .materialize_program_semantics(&file, request)?;
                    self.require_outcome(&outcome, "composition procedure lookup")?;
                    let artifact = outcome.available_value().cloned().ok_or_else(|| {
                        self.unavailable(format!(
                            "composition could not materialize {}",
                            key.0.path()
                        ))
                    })?;
                    if artifact.key() != &key.0 {
                        return Err(self.unavailable(format!(
                            "the artifact of {} changed during composition",
                            key.0.path()
                        )));
                    }
                    Ok::<_, SemanticProviderError>(artifact)
                })?);
                if entry.retainable_in(
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                ) {
                    memo.borrow_mut().insert(key.0.clone(), Arc::clone(&entry));
                } else {
                    brokk_bifrost_core::profile_count!(
                        "memo.not_retained.run.composition_artifacts",
                        1
                    );
                }
                Ok(entry)
            })?;
        let artifact = Arc::clone(&artifact);
        // Structural discovery supplies the base body to the selection owner.
        let handle = artifact.procedure_handle(key.1).ok_or_else(|| {
            self.unavailable(format!("procedure {:?} is not in {}", key.1, key.0.path()))
        })?;
        debug_assert_eq!(artifact.key(), &key.0);
        if brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
            self.workspace.analyzer().read_ledger_attached()
        }) {
            self.workspace.analyzer().record_read(
                brokk_bifrost_analysis::analyzer::ReadKey::semantic_artifact(artifact.key()),
            );
        }
        Ok(handle)
    }

    fn require_outcome<T>(
        &self,
        outcome: &SemanticOutcome<T>,
        operation: &str,
    ) -> Result<(), Self::Error> {
        match outcome {
            SemanticOutcome::Cancelled { .. } | SemanticOutcome::ExceededBudget { .. } => {
                Err(self.unavailable(format!("{operation} was interrupted")))
            }
            _ => Ok(()),
        }
    }

    fn prefetch_callers(
        &self,
        _sites: &[CallSite],
        _request: &SemanticRequest<'_>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn expect_calls(&self, _calls: &[CallSiteHandle]) {}
    fn provider_error(&self, detail: String) -> Self::Error {
        SemanticProviderError::internal(detail)
    }
    fn unavailable(&self, detail: String) -> Self::Error {
        SemanticProviderError::internal(detail)
    }
}

/// Query-local discovery for shared composition. Implementations replay their
/// consumer's artifact and dispatch reads even when a memo supplies the answer.
pub trait LocalTransferDiscovery: ValueFlowProvider {
    /// Observe the origin of an actually selected partial-flow answer.
    /// Called only after a stored row was returned or a fresh projection was
    /// completed, never for a lookup attempt or a cancelled projection.
    fn selected_flow_origin(&self, _procedure: &ProcedureHandle, _stored: bool) {}

    /// Test harnesses may force the ordinary fresh projection path.
    fn skip_stored_partial_flows_for_test(&self) -> bool {
        false
    }

    /// Whether the stored base producer stopped before recording flows.
    fn stored_producer_exceeded_budget(&self, procedure: &ProcedureHandle) -> bool {
        !self.skip_stored_partial_flows_for_test()
            && procedure.interpretation()
                == brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::Base
            && procedure.artifact().key().mount()
                == brokk_bifrost_analysis::analyzer::semantic::WorkspaceMountId::from_root(
                    self.workspace().analyzer().project().root(),
                )
            && procedure.artifact().base_exceeded_partial_flow_procedure(
                u32::try_from(procedure.id().index()).expect("procedure index fits u32"),
            )
    }

    /// Check the stored stop only after observing whether the workspace changes this projection.
    fn stored_producer_exceeded_without_bypass(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        if !self.stored_producer_exceeded_budget(handle) {
            return Ok(false);
        }
        let bypass = self.bypasses_stored_flows(handle, request)?;
        self.require_outcome(&bypass, "stored producer projection bypass")?;
        Ok(!bypass.available_value().copied().unwrap_or(false))
    }

    fn refuse_locator(
        &self,
        refusal: brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal,
    ) -> Self::Error;
    fn locator_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal>;

    /// Reacquire a body before reading a retained procedure-local locator.
    fn locator_procedure(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, Self::Error> {
        let handle = self.selected_procedure(key, request)?;
        handle
            .validate_durable_locator(key)
            .map_err(|error| self.refuse_locator(error))?;
        Ok(handle)
    }

    /// Select an executable handle without acquiring its flows.
    fn selected_procedure(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, Self::Error> {
        let base = self.procedure(key, request)?;
        self.selected_procedure_handle(&base, request)
    }

    fn selected_procedure_handle(
        &self,
        base: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, Self::Error> {
        let outcome = self
            .workspace()
            .executable_procedure_handle(base, request)
            .map_err(|error| self.provider_error(error.to_string()))?;
        self.require_outcome(&outcome, "selected procedure handle")?;
        outcome
            .available_value()
            .map(|selected| {
                let handle = &selected.handle;
                let side = &selected.side;
                debug_assert!(
                    *side != brokk_bifrost_analysis::analyzer::semantic::service::CandidateProcedureSide::Base
                        || !handle.is_candidate_alternate()
                );
                handle.clone()
            })
            .ok_or_else(|| self.unavailable("selected procedure handle unavailable".to_owned()))
    }

    /// Acquire one executable interpretation, paired flows, and all underlying reads.
    fn selected_procedure_and_flows(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::service::SelectedCandidateProcedure<
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        >,
        Self::Error,
    > {
        let (selected, receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                self.workspace().analyzer(),
                || {
                    let base = self.procedure(key, request)?;
                    self.selected_procedure_and_flows_handle(&base, request)
                },
            );
        receipt.replay(self.workspace().analyzer());
        let mut selected = selected?;
        selected.admissions = receipt;
        Ok(selected)
    }

    fn selected_procedure_and_flows_handle(
        &self,
        base: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::semantic::service::SelectedCandidateProcedure<
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        >,
        Self::Error,
    > {
        use brokk_bifrost_analysis::analyzer::semantic::service::CandidateProcedureOutcome;
        let (outcome, receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                self.workspace().analyzer(),
                || {
                    // Acquisition charges the request budget directly; its refusals
                    // join this capture as their verdict, beside their ambient marks.
                    brokk_bifrost_analysis::analyzer::i_analyzer::join_semantic_refusals(
                        self.workspace().analyzer(),
                        || {
                            use brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation;
                            use brokk_bifrost_analysis::analyzer::semantic::service::SelectedCandidateProcedure;
                            let executable = self
                                .workspace()
                                .executable_procedure_handle(base, request)
                                .map_err(|error| self.provider_error(error.to_string()))?;
                            self.require_outcome(&executable, "selected executable procedure")?;
                            let selected = executable.available_value().ok_or_else(|| {
                                self.unavailable(
                                    "selected executable procedure unavailable".to_owned(),
                                )
                            })?;
                            let side = selected.side;
                            let procedure = selected.handle.clone();
                            let bypass = self.bypasses_stored_flows(&procedure, request)?;
                            self.require_outcome(&bypass, "selected payload projection")?;
                            let bypass_stored = bypass.available_value().copied().unwrap_or(false);
                            let flows = if self.skip_stored_partial_flows_for_test()
                                || procedure.interpretation()
                                    == ProcedureInterpretation::ExecutableAlternate
                                || bypass_stored
                            {
                                None
                            } else {
                                let stored = self
                                    .workspace()
                                    .stored_flows_for_selected_procedure(selected, request)
                                    .map_err(|error| self.provider_error(error.to_string()))?;
                                self.require_outcome(
                                    &stored,
                                    "stored flows for selected procedure",
                                )?;
                                // The lookup owns this table already. Move it into the
                                // pair rather than cloning another complete flow graph.
                                let SemanticOutcome::Complete { value, .. } = stored else {
                                    return Err(self.unavailable(
                                        "stored flows for selected procedure unavailable"
                                            .to_owned(),
                                    ));
                                };
                                value
                            };
                            let (flows, origin) = match flows {
                                Some(flows)
                                    if flows.outcome != PartialFlowOutcome::ExceededBudget
                                        || procedure.interpretation()
                                            != ProcedureInterpretation::Base
                                        || self.stored_producer_exceeded_budget(&procedure) =>
                                {
                                    self.selected_flow_origin(&procedure, true);
                                    (flows, brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal)
                                }
                                _ if !bypass_stored
                                    && self.stored_producer_exceeded_budget(&procedure) =>
                                {
                                    self.selected_flow_origin(&procedure, true);
                                    (ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget), brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal)
                                }
                                _ => {
                                    let snapshot = self.procedure_snapshot(
                                        &procedure,
                                        &OracleCallContext::empty(),
                                        request,
                                    )?;
                                    self.require_outcome(&snapshot, "selected payload relations")?;
                                    // Preserve the provider's incomplete status as the
                                    // paired file-local path does. An available snapshot
                                    // is not, by itself, a complete relation set.
                                    let Some(flows) = brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::partial_flows_from_projection(
                                &procedure, Ok(snapshot), request,
                            ) else {
                                return Ok(CandidateProcedureOutcome::Cancelled);
                            };
                                    self.selected_flow_origin(&procedure, false);
                                    (flows, brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace)
                                }
                            };
                            Ok(CandidateProcedureOutcome::Selected(
                                SelectedCandidateProcedure {
                                    side,
                                    procedure,
                                    flows,
                                    origin,
                                    admissions: (),
                                },
                            ))
                        },
                    )
                },
            );
        receipt.replay(self.workspace().analyzer());
        match outcome? {
            CandidateProcedureOutcome::Selected(selected) => Ok(
                brokk_bifrost_analysis::analyzer::semantic::service::SelectedCandidateProcedure {
                    side: selected.side,
                    procedure: selected.procedure,
                    flows: selected.flows,
                    origin: selected.origin,
                    admissions: receipt,
                },
            ),
            CandidateProcedureOutcome::Cancelled => {
                self.require_outcome(
                    &SemanticOutcome::<()>::Cancelled {
                        partial: None,
                        work: Default::default(),
                    },
                    "selected procedure acquisition",
                )?;
                unreachable!("discovery must reject a cancelled acquisition")
            }
            CandidateProcedureOutcome::ExceededBudget(exceeded) => {
                self.require_outcome(
                    &SemanticOutcome::<()>::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: Default::default(),
                    },
                    "selected procedure acquisition",
                )?;
                unreachable!("discovery must reject a budget-stopped acquisition")
            }
        }
    }

    fn call_conversion_may_run_user_code(
        &self,
        call: &CallSiteHandle,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<bool>, Self::Error>;
    /// Whether this discovery's query-time projection modifies the procedure's
    /// relations or gaps and must bypass persisted stored partial flows.
    fn bypasses_stored_flows(
        &self,
        procedure: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<bool>, Self::Error> {
        Ok(self
            .payload_projection_identity(procedure, request)?
            .map(|identity| identity.is_some()))
    }
    /// Procedure openness evaluated through the same oracle that supplies
    /// snapshots and projection identities for this discovery.
    fn procedure_openness(
        &self,
        handle: &ProcedureHandle,
        context: &OracleCallContext,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<ProcedureOpenness>, Self::Error> {
        self.workspace()
            .semantic_oracle_provider()
            .procedure_openness(handle, context, request)
            .map_err(|error| self.provider_error(error.to_string()))
    }
    fn workspace(&self) -> &WorkspaceAnalyzer;
    fn procedure(
        &self,
        key: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureHandle, Self::Error>;
    fn require_outcome<T>(
        &self,
        outcome: &SemanticOutcome<T>,
        operation: &str,
    ) -> Result<(), Self::Error>;
    fn prefetch_callers(
        &self,
        sites: &[CallSite],
        request: &SemanticRequest<'_>,
    ) -> Result<(), Self::Error>;
    fn expect_calls(&self, calls: &[CallSiteHandle]);
    fn provider_error(&self, detail: String) -> Self::Error;
    fn unavailable(&self, detail: String) -> Self::Error;
}

/// A client's decision about one call after the raw dispatch has been read.
/// Both methods are required so caller certification cannot assume an absent
/// model means a complete answer.
pub trait CallModelSource {
    type Error: std::fmt::Display;
    type Function: Clone + Eq + std::hash::Hash + std::fmt::Debug;

    fn dispatch_model(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
        _absent_variants: &[PartialFlowPort],
    ) -> Result<CallModelDecision<Self::Function>, Self::Error>;

    fn covers_caller_candidate(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<bool, Self::Error>;

    fn boundary_member_rows(
        &self,
        _procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<ProcedurePartialFlows>>, Self::Error> {
        Ok(None)
    }

    /// See [`crate::taint::compose::CompositionProvider::returns_field_owner`].
    fn returns_field_owner(
        &self,
        _callee: &DurableProcedureKey,
        _field: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        _request: &mut SemanticRequest<'_>,
    ) -> bool {
        false
    }
}

/// Query-local answers needed by the label-free openness decision.
pub trait LocalOpennessClient<D: LocalTransferDiscovery> {
    /// The procedure's partial-flow head, whose relation completeness the
    /// openness decision reads.
    fn relations_head(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, D::Error>;
    fn openness_sweep(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureOpenness, D::Error>;
    /// A client may retire a global value obligation only after its actual
    /// interior requests have accounted for that exact obligation.
    fn value_obligation_accounted(
        &self,
        _handle: &ProcedureHandle,
        _gap: brokk_bifrost_analysis::analyzer::semantic::GapKey,
    ) -> bool {
        false
    }
    fn dispatch_completeness(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Completeness, D::Error>;
}

/// The client decides whether containing-value reads apply and runs the
/// fixpoint with any client-specific observation filter.
pub trait InteriorProjectionClient {
    type Error: std::fmt::Display;

    fn selected_entry_workspace(&self) -> &WorkspaceAnalyzer;

    fn record_value_obligation_accounting(
        &self,
        _handle: &ProcedureHandle,
        _gaps: &[brokk_bifrost_analysis::analyzer::semantic::GapKey],
        _request: &mut SemanticRequest<'_>,
    ) {
    }
    fn stored_producer_exceeded_budget(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error>;
    fn implicit_heap_reads(&self) -> bool;
    #[allow(clippy::too_many_arguments)]
    fn run_interior_fixpoint(
        &self,
        handle: &ProcedureHandle,
        snapshot: &ValueFlowSnapshot,
        seeds: &[ExtraSeed],
        observations: &[ExtraObservation],
        witnesses: bool,
        implicit_reads: &[ImplicitHeapRead],
        edge_kills: &[GuardEdgeKill],
        request: &mut SemanticRequest<'_>,
    ) -> Result<ExtendedPartialFlows, Self::Error>;
}

/// One admitted RQL value-flow search. All memos die with this value.
type UnitDispatchMemo = CompositionMap<ExactCallSiteKey, (Dispatch, Option<CallModel<()>>)>;

/// Owned by the per-query composition provider and released when it drops.
/// All composition and ordered answer memos share this query-local limit.
#[doc(hidden)]
pub struct CompositionMemoBudget {
    remaining: AtomicUsize,
}

impl CompositionMemoBudget {
    pub fn new(bytes: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(bytes),
        }
    }

    pub fn try_charge(&self, bytes: usize) -> bool {
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_sub(bytes)
            })
            .is_ok()
    }
}

// A frontier projection shares the same bound as retained Unit memos, but
// unlike a memo its reservation ends with the query-local projection.
struct UnitFrontierReservation {
    budget: Arc<CompositionMemoBudget>,
    bytes: usize,
}

impl UnitFrontierReservation {
    fn reserve(
        budget: &Arc<CompositionMemoBudget>,
        bytes: usize,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        let guard_bytes =
            brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of::<Self>());
        let bytes = bytes.checked_add(guard_bytes)?;
        budget.try_charge(bytes).then(|| {
            Box::new(Self {
                budget: Arc::clone(budget),
                bytes,
            }) as Box<dyn std::any::Any + Send + Sync>
        })
    }
}

impl Drop for UnitFrontierReservation {
    fn drop(&mut self) {
        self.budget
            .remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_add(self.bytes)
            })
            .expect("a frontier reservation is refunded once");
    }
}

#[doc(hidden)]
pub type CompositionEntry<T> =
    Arc<ReplayingMemoEntry<T, brokk_bifrost_analysis::analyzer::ReadKey>>;
#[doc(hidden)]
pub type CompositionMap<K, V> = ReplayingMemo<RefCell<HashMap<K, CompositionEntry<V>>>>;

// The typed operational signals are PartialFlowOutcome::ExceededBudget,
// SemanticInputStatus::{Cancelled, ExceededBudget}, and composition
// Incompleteness::{Cancelled, Budget}. A request stop also blocks insertion.
#[doc(hidden)]
pub fn admit_composition_entry<K: Eq + Hash + Clone, V>(
    memo: &RefCell<HashMap<K, CompositionEntry<V>>>,
    key: &K,
    entry: impl Into<CompositionEntry<V>>,
    budget: &CompositionMemoBudget,
    operational_stop: bool,
) -> CompositionEntry<V> {
    admit_composition_entry_in_scope(
        memo,
        key,
        entry,
        budget,
        operational_stop,
        brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
    )
}

fn admit_composition_entry_in_scope<K: Eq + Hash + Clone, V>(
    memo: &RefCell<HashMap<K, CompositionEntry<V>>>,
    key: &K,
    entry: impl Into<CompositionEntry<V>>,
    budget: &CompositionMemoBudget,
    operational_stop: bool,
    scope: brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope,
) -> CompositionEntry<V> {
    let entry = entry.into();
    let retainable = entry.retainable_in(scope);
    if !retainable {
        brokk_bifrost_core::profile_count!("memo.not_retained.run.composition", 1);
    }
    if !operational_stop && retainable {
        let heap = RefCell::new(
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::default(),
        );
        let bytes = entry
            .retained_bytes(|key| {
                brokk_bifrost_analysis::analyzer::store::cache_budget::retained_read_key(
                    &mut heap.borrow_mut(),
                    key,
                );
                0
            })
            .saturating_add(heap.into_inner().total());
        if budget.try_charge(bytes) {
            memo.borrow_mut().insert(key.clone(), Arc::clone(&entry));
            return entry;
        }
    }
    // Not retained. The build already forwarded its reads to the live
    // capture, and `MemoReadCapture::finish` does not replay them twice.
    entry
}

#[cfg(any(test, feature = "test-support"))]
fn next_unit_scope_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn admit_unit_composition_entry<K: Eq + Hash + Clone, V>(
    #[cfg(any(test, feature = "test-support"))] owner: u64,
    #[cfg(any(test, feature = "test-support"))] reader: u64,
    memo: &RefCell<HashMap<K, CompositionEntry<V>>>,
    key: &K,
    entry: impl Into<CompositionEntry<V>>,
    budget: &CompositionMemoBudget,
    operational_stop: bool,
) -> CompositionEntry<V> {
    #[cfg(any(test, feature = "test-support"))]
    assert_eq!(owner, reader, "unit composition memo has another owner");
    admit_composition_entry_in_scope(
        memo,
        key,
        entry,
        budget,
        operational_stop,
        brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit,
    )
}

#[doc(hidden)]
pub fn partial_flows_weight(flows: &ProcedurePartialFlows) -> usize {
    let layout = std::alloc::Layout::new::<[usize; 2]>()
        .extend(std::alloc::Layout::new::<ProcedurePartialFlows>())
        .expect("an Arc head layout is representable")
        .0
        .pad_to_align();
    let nested = brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(flows)
        .saturating_sub(std::mem::size_of::<ProcedurePartialFlows>());
    std::mem::size_of::<Arc<ProcedurePartialFlows>>()
        .saturating_add(brokk_bifrost_core::allocation_size::allocation_size(
            layout.size(),
        ))
        .saturating_add(nested)
}

#[doc(hidden)]
pub fn openness_weight(openness: &Openness) -> usize {
    match openness {
        Openness::Closed => std::mem::size_of::<Openness>(),
        Openness::Open {
            residual, reason, ..
        } => {
            std::mem::size_of::<Openness>()
                + std::mem::size_of_val(residual.as_ref())
                + reason.len()
        }
    }
}

#[doc(hidden)]
pub fn dispatch_weight(dispatch: &Dispatch) -> usize {
    let mut bytes = std::mem::size_of::<Dispatch>()
        + dispatch.candidates.capacity() * std::mem::size_of::<ComposeCandidate>();
    for candidate in &dispatch.candidates {
        bytes += candidate
            .written_heap_ports
            .as_ref()
            .map_or(0, |ports| std::mem::size_of_val(ports.as_ref()));
        bytes += std::mem::size_of_val(candidate.arguments.as_ref());
        bytes += std::mem::size_of_val(candidate.writeback.as_ref());
        bytes += std::mem::size_of_val(candidate.returns.as_ref());
        for binding in candidate.writeback.iter() {
            bytes += std::mem::size_of_val(binding.direct_fields.as_ref());
            bytes += std::mem::size_of_val(binding.storage.as_ref());
        }
    }
    bytes
}

struct UnitReplayEntry {
    identity: ExactProcedureIdentity,
    origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
    ordinary: Option<Box<[CallSiteId]>>,
    _ordinary_reservation: Option<Box<dyn std::any::Any + Send + Sync>>,
}

#[derive(Default)]
struct UnitReplayOwner {
    // Issued IDs below this offset were evicted to fund required work.
    base: usize,
    entries: Vec<UnitReplayEntry>,
    reservation: Option<Box<dyn std::any::Any + Send + Sync>>,
}

pub struct UnitCompositionProvider<'a> {
    #[cfg(any(test, feature = "test-support"))]
    memo_owner: u64,
    #[cfg(any(test, feature = "test-support"))]
    reader_unit: u64,
    discovery: WorkspaceCompositionDiscovery<'a>,
    models: UnitCallModels<'a>,
    plan: &'a ValueFlowPlan,
    execution_budget: SemanticExecutionBudget,
    max_callers: usize,
    #[cfg(any(test, feature = "test-support"))]
    test_refused_call: Option<DurableCallSiteKey>,
    #[cfg(any(test, feature = "test-support"))]
    test_budget_call: Option<DurableCallSiteKey>,
    #[cfg(any(test, feature = "test-support"))]
    test_writeback_call: Option<DurableCallSiteKey>,
    #[cfg(any(test, feature = "test-support"))]
    test_resolutions: RefCell<HashMap<DurableCallSiteKey, usize>>,
    #[cfg(any(test, feature = "test-support"))]
    test_writeback_bindings: Cell<usize>,
    attribution: OwnedMemoCapability,
    memo_budget: Arc<CompositionMemoBudget>,
    replay_owner: RefCell<UnitReplayOwner>,
    partial: CompositionMap<
        ExactProcedureIdentity,
        brokk_bifrost_analysis::analyzer::usages::common::AdmittedMemoValue<(
            Arc<ProcedurePartialFlows>,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        )>,
    >,
    dispatches: UnitDispatchMemo,
    sweeps: CompositionMap<ExactProcedureIdentity, ProcedureOpenness>,
    openness: CompositionMap<ExactProcedureIdentity, Openness>,
    /// Write-only diagnostic inventory for excluded reverse-call candidates.
    excluded_callers: RefCell<
        Vec<(
            brokk_bifrost_analysis::analyzer::ProjectFile,
            brokk_bifrost_analysis::analyzer::Range,
        )>,
    >,
}

impl<'a> UnitCompositionProvider<'a> {
    pub fn new(
        workspace: &'a WorkspaceAnalyzer,
        provider: WorkspaceValueFlowProvider<'a>,
        plan: &'a ValueFlowPlan,
        execution_budget: SemanticExecutionBudget,
        max_callers: usize,
        max_retained_bytes: usize,
    ) -> Self {
        assert!(plan.composition_exclusion().is_none());
        #[cfg(any(test, feature = "test-support"))]
        let unit = next_unit_scope_id();
        Self {
            #[cfg(any(test, feature = "test-support"))]
            memo_owner: unit,
            #[cfg(any(test, feature = "test-support"))]
            reader_unit: unit,
            discovery: WorkspaceCompositionDiscovery::new(workspace, provider),
            models: UnitCallModels::new(workspace),
            plan,
            execution_budget,
            max_callers,
            #[cfg(any(test, feature = "test-support"))]
            test_refused_call: None,
            #[cfg(any(test, feature = "test-support"))]
            test_budget_call: None,
            #[cfg(any(test, feature = "test-support"))]
            test_writeback_call: None,
            #[cfg(any(test, feature = "test-support"))]
            test_resolutions: RefCell::new(HashMap::new()),
            #[cfg(any(test, feature = "test-support"))]
            test_writeback_bindings: Cell::new(0),
            attribution: workspace_memo_attribution(workspace),
            memo_budget: Arc::new(CompositionMemoBudget::new(max_retained_bytes)),
            replay_owner: RefCell::new(UnitReplayOwner::default()),
            partial: ReplayingMemo::new(RefCell::new(HashMap::new())),
            dispatches: ReplayingMemo::new(RefCell::new(HashMap::new())),
            sweeps: ReplayingMemo::new(RefCell::new(HashMap::new())),
            openness: ReplayingMemo::new(RefCell::new(HashMap::new())),
            excluded_callers: RefCell::new(Vec::new()),
        }
    }

    /// Exercise ordinary-flow reprojection for a particular refused occurrence.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_refused_closed_call_for_test(mut self, call: DurableCallSiteKey) -> Self {
        self.test_refused_call = Some(call);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_budget_closed_call_for_test(mut self, call: DurableCallSiteKey) -> Self {
        self.test_budget_call = Some(call);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_writeback_closed_call_for_test(mut self, call: DurableCallSiteKey) -> Self {
        self.test_writeback_call = Some(call);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn closed_call_resolutions_for_test(&self, call: &DurableCallSiteKey) -> usize {
        self.test_resolutions
            .borrow()
            .get(call)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn writeback_bindings_for_test(&self) -> usize {
        self.test_writeback_bindings.get()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_note_resolution(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), SemanticProviderError> {
        *self
            .test_resolutions
            .borrow_mut()
            .entry(call.clone())
            .or_default() += 1;
        if self.test_budget_call.as_ref() == Some(call) {
            let work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
                nested_entries: usize::MAX,
                ..Default::default()
            };
            let _ = request.budget.admit(work);
            return Err(self
                .discovery
                .unavailable("test dispatch budget exceeded".to_owned()));
        }
        Ok(())
    }

    /// Certify this occurrence against the same raw dispatch and caller-side
    /// evaluation evidence used by the ICFG, and the selected flow head.
    fn permits_exact_shape(
        &self,
        raw: &CallStructureDispatch,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, SemanticProviderError> {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallContinuationKind, closed_call_transfer,
        };
        let call = &raw.handle;
        #[cfg(any(test, feature = "test-support"))]
        if self.test_refused_call.as_ref() == Some(&call.durable_key()) {
            return Ok(false);
        }
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return Ok(false);
        };
        let certificate = call.procedure().semantics().certified_call(call.id());
        if closed_call_transfer(certificate, CallContinuationKind::Normal).is_none() {
            return Ok(false);
        }
        if brokk_bifrost_analysis::analyzer::semantic::icfg::closed_call_outcome(&raw.answer)
            .is_none()
            || request.stop_observed()
        {
            return Ok(false);
        }
        let Some(answer) = raw.answer.available_value() else {
            return Ok(false);
        };
        // Unit composition has no curated or external summaries. An intrinsic
        // model or a selected payload projection still takes precedence.
        if self.models.intrinsic_model(call)?.is_some()
            || !crate::value_flow::closed_call_arms_admissible(
                row,
                certificate,
                !answer.candidates().is_empty(),
                answer.coverage(),
                answer.boundaries().iter(),
                |_| true,
            )
        {
            return Ok(false);
        }
        let conversion =
            self.discovery
                .call_conversion_may_run_user_code(call, &raw.answer, request)?;
        if !matches!(conversion, SemanticOutcome::Complete { value: false, .. }) {
            return Ok(false);
        }
        let payload = self.discovery.payload_constructor_output(call, request)?;
        if !matches!(payload, SemanticOutcome::Complete { value: None, .. }) {
            return Ok(false);
        }
        let gaps =
            brokk_bifrost_analysis::analyzer::semantic::icfg::undischarged_call_evaluation_gaps(
                self.discovery.workspace(),
                call.procedure(),
                row,
                request,
            )?;
        if !gaps.is_empty() || request.stop_observed() {
            return Ok(false);
        }
        Ok(true)
    }

    fn masked_head(
        &self,
        handle: &ProcedureHandle,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, SemanticProviderError> {
        let mut staged = request.staged_with_execution_budget(&self.execution_budget);
        let snapshot =
            self.discovery
                .procedure_snapshot(handle, &OracleCallContext::empty(), &mut staged)?;
        self.discovery
            .require_outcome(&snapshot, "closed-call projection")?;
        let head = partial_flows_from_projection_in_mode_with_call_masks(
            handle,
            Ok(snapshot),
            GuardProjectionMode::LegacyAutomatic,
            masks,
            &mut staged,
        )
        .ok_or_else(|| {
            self.discovery
                .unavailable("closed-call projection interrupted".to_owned())
        })?;
        Ok(Arc::new(head))
    }

    /// Optional replay evidence yields to required frontier work. IDs remain
    /// monotone so an evicted receipt cannot resolve to a later entry.
    fn reclaim_replay_receipts(&self) -> bool {
        let Ok(mut owner) = self.replay_owner.try_borrow_mut() else {
            return false;
        };
        if owner.entries.is_empty() && owner.reservation.is_none() {
            return false;
        }
        owner.base = owner.base.saturating_add(owner.entries.len());
        let entries = std::mem::take(&mut owner.entries);
        let reservation = owner.reservation.take();
        drop(owner);
        drop(entries);
        drop(reservation);
        true
    }

    fn replay_receipt(
        &self,
        identity: ExactProcedureIdentity,
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        ordinary: Option<&std::collections::HashSet<CallSiteId>>,
    ) -> crate::taint::compose::HeadReplayReceipt {
        use crate::taint::compose::HeadReplayReceipt;
        use brokk_bifrost_core::allocation_size::allocation_size;
        let mut owner = self.replay_owner.borrow_mut();
        let Some(receipt) = owner
            .base
            .checked_add(owner.entries.len())
            .and_then(HeadReplayReceipt::from_index)
        else {
            return HeadReplayReceipt::BUDGET_REFUSED;
        };
        let ordinary_bytes = match ordinary {
            Some(calls) => match calls.len().checked_mul(std::mem::size_of::<CallSiteId>()) {
                Some(bytes) => allocation_size(bytes),
                None => return HeadReplayReceipt::BUDGET_REFUSED,
            },
            None => 0,
        };
        if ordinary_bytes == usize::MAX {
            return HeadReplayReceipt::BUDGET_REFUSED;
        }
        let ordinary_reservation = if ordinary_bytes == 0 {
            None
        } else {
            let Some(reservation) =
                UnitFrontierReservation::reserve(&self.memo_budget, ordinary_bytes)
            else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            Some(reservation)
        };
        if owner.entries.len() == owner.entries.capacity() {
            let Some(capacity) = owner.entries.capacity().max(4).checked_mul(2) else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let Some(bytes) = capacity
                .checked_mul(std::mem::size_of::<UnitReplayEntry>())
                .map(allocation_size)
                .filter(|bytes| *bytes != usize::MAX)
            else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let Some(reservation) = UnitFrontierReservation::reserve(&self.memo_budget, bytes)
            else {
                return HeadReplayReceipt::BUDGET_REFUSED;
            };
            let mut entries = Vec::new();
            if entries.try_reserve_exact(capacity).is_err() {
                return HeadReplayReceipt::BUDGET_REFUSED;
            }
            if allocation_size(
                entries
                    .capacity()
                    .saturating_mul(std::mem::size_of::<UnitReplayEntry>()),
            ) > bytes
            {
                return HeadReplayReceipt::BUDGET_REFUSED;
            }
            entries.append(&mut owner.entries);
            owner.entries = entries;
            owner.reservation = Some(reservation);
        }
        let ordinary = if let Some(calls) = ordinary {
            let mut recorded = Vec::new();
            if recorded.try_reserve_exact(calls.len()).is_err() {
                return HeadReplayReceipt::BUDGET_REFUSED;
            }
            if allocation_size(
                recorded
                    .capacity()
                    .saturating_mul(std::mem::size_of::<CallSiteId>()),
            ) > ordinary_bytes
            {
                return HeadReplayReceipt::BUDGET_REFUSED;
            }
            recorded.extend(calls.iter().copied());
            recorded.sort_unstable();
            Some(recorded.into_boxed_slice())
        } else {
            None
        };
        owner.entries.push(UnitReplayEntry {
            identity,
            origin,
            ordinary,
            _ordinary_reservation: ordinary_reservation,
        });
        receipt
    }

    #[allow(clippy::too_many_arguments)] // The masked provider seam carries selection, mask, origin and request inputs.
    fn masked_interior(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, SemanticProviderError> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        self.masked_interior_for_handle(
            handle,
            seeds,
            observations,
            witnesses,
            masks,
            origin,
            request,
        )
    }

    #[allow(clippy::too_many_arguments)] // The per-handle variant keeps the selected procedure out of the inputs.
    fn masked_interior_for_handle(
        &self,
        handle: ProcedureHandle,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, SemanticProviderError> {
        let answer = match origin {
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal => {
                file_local_procedure_relations(&handle, &OracleCallContext::empty(), request)
                    .map_err(|error| self.discovery.provider_error(error.to_string()))?
            }
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace => {
                self.discovery
                    .procedure_snapshot(&handle, &OracleCallContext::empty(), request)?
            }
        };
        let Some(snapshot) = answer.available_value() else {
            return Ok(unavailable_snapshot_interior(
                handle,
                SemanticInputStatus::from_outcome(&answer),
                "the procedure's value-flow snapshot is unavailable",
            ));
        };
        let client = UnitMaskedInterior {
            provider: self,
            masks,
        };
        interior_from_snapshot(
            &client,
            handle,
            snapshot,
            origin,
            seeds,
            observations,
            witnesses,
            &[],
            &self.execution_budget,
            request,
        )
    }
}

impl CallModelSource for UnitCompositionProvider<'_> {
    type Error = SemanticProviderError;
    type Function = ();

    fn boundary_member_rows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Arc<ProcedurePartialFlows>>, Self::Error> {
        Ok(Some(
            <Self as crate::taint::compose::CompositionProvider>::partial_flows(
                self, procedure, request,
            )?,
        ))
    }

    fn dispatch_model(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
        absent_variants: &[PartialFlowPort],
    ) -> Result<CallModelDecision<()>, Self::Error> {
        #[cfg(any(test, feature = "test-support"))]
        if self.test_writeback_call.as_ref() == Some(&call.durable_key()) {
            return Ok(CallModelDecision {
                model: Some(CallModel {
                    absent_returned_variants: Box::default(),
                    endpoint_projections: false,
                    summary: None,
                    summary_target: None,
                    transfers: vec![ModelTransfer {
                        actual: PartialFlowPort::CallArgument {
                            call: call.id(),
                            ordinal: 0,
                        },
                        output: PartialFlowPort::CallReceiver { call: call.id() },
                        function: (),
                        proven: true,
                        unresolved_output_storage: false,
                        preserves_member_contents: false,
                    }],
                    writeback: Box::default(),
                    receiver_reads: Box::default(),
                    proven: true,
                    completeness: Completeness::Complete,
                    retains_dispatch: false,
                    authored: None,
                }),
                continuation: HopQuality::CERTAIN,
            });
        }
        self.models.dispatch_model(call, answer, absent_variants)
    }

    fn covers_caller_candidate(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<bool, Self::Error> {
        self.models.covers_caller_candidate(call, answer)
    }
}

struct UnitMaskedInterior<'p, 'w, 'm> {
    provider: &'p UnitCompositionProvider<'w>,
    masks: CallProjectionMasks<'m>,
}

impl InteriorProjectionClient for UnitMaskedInterior<'_, '_, '_> {
    type Error = SemanticProviderError;
    fn stored_producer_exceeded_budget(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        if self.masks.ordinary.is_some_and(|calls| !calls.is_empty()) {
            return Ok(false);
        }
        self.provider
            .discovery
            .stored_producer_exceeded_without_bypass(handle, request)
    }
    fn selected_entry_workspace(&self) -> &WorkspaceAnalyzer {
        self.provider.discovery.workspace
    }
    fn implicit_heap_reads(&self) -> bool {
        false
    }
    fn run_interior_fixpoint(
        &self,
        handle: &ProcedureHandle,
        snapshot: &ValueFlowSnapshot,
        seeds: &[ExtraSeed],
        observations: &[ExtraObservation],
        witnesses: bool,
        implicit_reads: &[ImplicitHeapRead],
        edge_kills: &[GuardEdgeKill],
        request: &mut SemanticRequest<'_>,
    ) -> Result<ExtendedPartialFlows, Self::Error> {
        assert!(
            edge_kills.is_empty(),
            "unit value flow has no conditional sanitizer labels"
        );
        Ok(compute_partial_flows_with_implicit_reads_and_call_masks(
            handle,
            snapshot,
            seeds,
            observations,
            witnesses,
            implicit_reads,
            self.masks,
            request,
        ))
    }
}

impl LocalOpennessClient<WorkspaceCompositionDiscovery<'_>> for UnitCompositionProvider<'_> {
    fn relations_head(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, SemanticProviderError> {
        crate::taint::compose::CompositionProvider::partial_flows(self, procedure, request)
    }

    fn openness_sweep(
        &self,
        handle: &ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureOpenness, SemanticProviderError> {
        let key = handle.exact_identity();
        let answer = self.sweeps.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&key).cloned() {
                    return Ok(entry);
                }
                let entry = capture.try_build_weighted(|| {
                    let sweep =
                        openness_sweep(&self.discovery, handle, &self.execution_budget, request)?;
                    let weight =
                        brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&sweep);
                    Ok::<_, SemanticProviderError>((sweep, weight))
                })?;
                Ok(admit_unit_composition_entry(
                    #[cfg(any(test, feature = "test-support"))]
                    self.memo_owner,
                    #[cfg(any(test, feature = "test-support"))]
                    self.reader_unit,
                    memo,
                    &key,
                    entry,
                    &self.memo_budget,
                    request.stop_observed(),
                ))
            },
        )?;
        Ok((*answer).clone())
    }

    fn dispatch_completeness(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Completeness, SemanticProviderError> {
        Ok(
            crate::taint::compose::CompositionProvider::dispatch(self, call, request)?
                .0
                .completeness,
        )
    }
}

enum PartialFlowMemoReadError {
    Provider(SemanticProviderError),
    Unretained(
        (
            Arc<ProcedurePartialFlows>,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        ),
    ),
}

impl UnitCompositionProvider<'_> {
    fn partial_flows_for_selected(
        &self,
        procedure: &DurableProcedureKey,
        expected: Option<ExactProcedureIdentity>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<(
            Arc<ProcedurePartialFlows>,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
            ExactProcedureIdentity,
        )>,
        SemanticProviderError,
    > {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            MemoValueAdmission, QueryMemoOwner, try_capture_partial_flow_product_memo_entry,
        };
        let selected = self.discovery.selected_procedure(procedure, request)?;
        let memo_key = selected.exact_identity();
        if expected.is_some_and(|expected| expected != memo_key) {
            return Ok(None);
        }
        let mismatched = std::cell::Cell::new(false);
        let flows = self.partial.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, PartialFlowMemoReadError> {
                if let Some(entry) = memo.borrow().get(&memo_key).cloned() {
                    return Ok(entry);
                }
                let admission = try_capture_partial_flow_product_memo_entry(
                    QueryMemoOwner::CompositionPartialFlow,
                    self.discovery.workspace().analyzer(),
                    capture,
                    request,
                    |request| {
                        let paired = self.discovery.selected_procedure_and_flows_handle(&selected, request)?;
                        if paired.procedure.exact_identity() != memo_key {
                            mismatched.set(true);
                            return Err(self.discovery.unavailable("selected flow head changed interpretation".to_owned()));
                        }
                        Ok((Arc::new(paired.flows), paired.origin))
                    },
                    |product| product.0.as_ref(),
                    |product| partial_flows_weight(&product.0).saturating_add(
                        std::mem::size_of::<(Arc<ProcedurePartialFlows>, brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin)>()
                            - std::mem::size_of::<Arc<ProcedurePartialFlows>>()
                    ),
                    || self.discovery.artifacts.clear(),
                ).map_err(PartialFlowMemoReadError::Provider)?;
                match admission {
                    MemoValueAdmission::Admitted(entry) => Ok(admit_unit_composition_entry(
                    #[cfg(any(test, feature = "test-support"))] self.memo_owner,
                    #[cfg(any(test, feature = "test-support"))] self.reader_unit,
                        memo, &memo_key, entry, &self.memo_budget, false,
                    )),
                    MemoValueAdmission::Unretained(flows) => Err(PartialFlowMemoReadError::Unretained(flows)),
                }
            },
        );
        if mismatched.get() {
            return Ok(None);
        }
        match flows {
            Ok(product) => Ok(Some((Arc::clone(&product.0), product.1, memo_key))),
            Err(PartialFlowMemoReadError::Unretained(product)) => {
                Ok(Some((product.0, product.1, memo_key)))
            }
            Err(PartialFlowMemoReadError::Provider(error)) => Err(error),
        }
    }
}

impl crate::taint::compose::CompositionProvider for UnitCompositionProvider<'_> {
    fn semantic_provider_error(&self, error: &Self::Error) -> Option<SemanticProviderError> {
        Some(error.clone())
    }
    type Error = SemanticProviderError;
    type Fact = ();
    type Function = ();

    fn static_loads(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::StaticLoadInventory, Self::Error> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        static_load_inventory(&handle, &self.discovery, request)
    }

    fn acquisition_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
        self.discovery.locator_refusal(error)
    }

    fn partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, Self::Error> {
        self.partial_flows_for_selected(procedure, None, request)?
            .map(|product| product.0)
            .ok_or_else(|| {
                self.discovery
                    .unavailable("selected flow head changed interpretation".to_owned())
            })
    }

    fn selected_empty_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        expected: ExactProcedureIdentity,
        request: &mut SemanticRequest<'_>,
    ) -> Result<
        Option<(
            Arc<ProcedurePartialFlows>,
            crate::taint::compose::ProjectedPartialFlows<()>,
        )>,
        Self::Error,
    > {
        let Some((flows, origin, identity)) =
            self.partial_flows_for_selected(procedure, Some(expected), request)?
        else {
            return Ok(None);
        };
        let receipt = self.replay_receipt(identity, origin, None);
        Ok(Some((
            Arc::clone(&flows),
            vec![(None, flows, origin, receipt)],
        )))
    }

    fn projected_partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::ProjectedPartialFlows<()>, Self::Error> {
        let (flows, origin, identity) = self
            .partial_flows_for_selected(procedure, None, request)?
            .ok_or_else(|| {
                self.discovery
                    .unavailable("selected flow head changed interpretation".to_owned())
            })?;
        let receipt = self.replay_receipt(identity, origin, None);
        Ok(vec![(None, flows, origin, receipt)])
    }

    fn supports_call_frontier(&self) -> bool {
        true
    }

    fn reserve_call_frontier(&self, bytes: usize) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        UnitFrontierReservation::reserve(&self.memo_budget, bytes).or_else(|| {
            self.reclaim_replay_receipts()
                .then(|| UnitFrontierReservation::reserve(&self.memo_budget, bytes))
                .flatten()
        })
    }

    fn reserve_call_decision(
        &self,
        decision: &crate::taint::compose::ClosedCallDecision<()>,
        conversion_bytes: usize,
    ) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        decision.retained_heap_with(&mut heap, |(), _| {});
        let bytes = heap
            .total()
            .checked_add(std::mem::size_of_val(decision))?
            .checked_add(conversion_bytes)?;
        self.reserve_call_frontier(bytes)
    }

    fn closed_call_candidates(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::ClosedCallCandidates, Self::Error> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        // The selected immutable body's sparse inventory is authoritative,
        // including the empty case and alternate interpretations.
        let rows = handle.semantics().certified_calls();
        if rows.is_empty() {
            return Ok(crate::taint::compose::ClosedCallCandidates::SelectedEmpty(
                handle.exact_identity(),
            ));
        }
        Ok(crate::taint::compose::ClosedCallCandidates::collect_exact(
            self,
            rows.len(),
            rows.iter().map(|row| row.call()),
        ))
    }

    fn projected_partial_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::FrontierProjections<()>, Self::Error> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        let head = self.masked_head(&handle, masks, request)?;
        let mut result = crate::taint::compose::FrontierProjections::default();
        if !result.hold(self, &head) {
            return Ok(result);
        }
        result.baseline = Some(Arc::clone(&head));
        let origin =
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace;
        let receipt = self.replay_receipt(handle.exact_identity(), origin, masks.ordinary);
        result.partitions.push((None, head, origin, receipt));
        Ok(result)
    }

    fn interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        self.masked_interior(
            procedure,
            seeds,
            observations,
            witnesses,
            CallProjectionMasks::default(),
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace,
            request,
        )
    }

    fn projected_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::FrontierInteriors<()>, Self::Error> {
        let flows = self.masked_interior(
            procedure,
            seeds,
            observations,
            witnesses,
            masks,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace,
            request,
        )?;
        let mut result = crate::taint::compose::FrontierInteriors::default();
        if !result.hold(self, &flows) {
            return Ok(result);
        }
        result.partitions.push((None, flows));
        Ok(result)
    }

    fn stored_interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        self.masked_interior(
            procedure,
            seeds,
            observations,
            witnesses,
            CallProjectionMasks::default(),
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal,
            request,
        )
    }

    fn projected_stored_interior_flows_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        witnesses: bool,
        masks: CallProjectionMasks<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::FrontierInteriors<()>, Self::Error> {
        let flows = self.masked_interior(
            procedure,
            seeds,
            observations,
            witnesses,
            masks,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal,
            request,
        )?;
        let mut result = crate::taint::compose::FrontierInteriors::default();
        if !result.hold(self, &flows) {
            return Ok(result);
        }
        result.partitions.push((None, flows));
        Ok(result)
    }

    fn head_replay_failure(
        &self,
        receipt: crate::taint::compose::HeadReplayReceipt,
    ) -> Option<crate::taint::compose::HeadReplayFailure> {
        use crate::taint::compose::{HeadReplayFailure, HeadReplayReceipt};
        if receipt == HeadReplayReceipt::BUDGET_REFUSED {
            return Some(HeadReplayFailure::Budget);
        }
        if receipt == HeadReplayReceipt::UNAVAILABLE {
            return Some(HeadReplayFailure::Content);
        }
        let index = receipt.index()?;
        let owner = self.replay_owner.borrow();
        if index < owner.base {
            return Some(HeadReplayFailure::Budget);
        }
        if index - owner.base >= owner.entries.len() {
            return Some(HeadReplayFailure::Content);
        }
        None
    }

    fn same_head_replay_receipt(
        &self,
        left: crate::taint::compose::HeadReplayReceipt,
        right: crate::taint::compose::HeadReplayReceipt,
    ) -> bool {
        let owner = self.replay_owner.borrow();
        let entry = |receipt: crate::taint::compose::HeadReplayReceipt| {
            receipt
                .index()
                .and_then(|i| i.checked_sub(owner.base))
                .and_then(|i| owner.entries.get(i))
        };
        let (Some(left), Some(right)) = (entry(left), entry(right)) else {
            return false;
        };
        left.identity == right.identity
            && left.origin == right.origin
            && left.ordinary == right.ordinary
    }

    fn projected_head_witness_flows(
        &self,
        procedure: &DurableProcedureKey,
        seeds: &[InteriorSeed],
        observations: &[InteriorObservation],
        origin: brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin,
        receipt: crate::taint::compose::HeadReplayReceipt,
        partition_ordinal: usize,
        partition_function: Option<&()>,
        masks: Option<CallProjectionMasks<'_>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<crate::taint::compose::FrontierInteriors<()>>, Self::Error> {
        match self.head_replay_failure(receipt) {
            Some(crate::taint::compose::HeadReplayFailure::Budget) => {
                return Ok(Some(crate::taint::compose::FrontierInteriors {
                    refused: true,
                    ..Default::default()
                }));
            }
            Some(crate::taint::compose::HeadReplayFailure::Content) => return Ok(None),
            None => {}
        }
        let handle = self.discovery.selected_procedure(procedure, request)?;
        let matches = {
            let owner = self.replay_owner.borrow();
            receipt
                .index()
                .and_then(|i| i.checked_sub(owner.base))
                .and_then(|i| owner.entries.get(i))
                .is_some_and(|entry| {
                    entry.identity == handle.exact_identity()
                        && entry.origin == origin
                        && match (&entry.ordinary, masks.as_ref().and_then(|m| m.ordinary)) {
                            (None, None) => true,
                            (Some(recorded), Some(current)) => {
                                recorded.len() == current.len()
                                    && recorded.iter().all(|call| current.contains(call))
                            }
                            _ => false,
                        }
                })
        };
        if !matches || partition_ordinal != 0 || partition_function.is_some() {
            return Ok(None);
        }
        let flows = self.masked_interior_for_handle(
            handle,
            seeds,
            observations,
            true,
            masks.unwrap_or_default(),
            origin,
            request,
        )?;
        let mut result = crate::taint::compose::FrontierInteriors::default();
        if !result.hold(self, &flows) {
            return Ok(Some(result));
        }
        result.partitions.push((None, flows));
        Ok(Some(result))
    }

    fn dispatch(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Dispatch, Option<CallModel<()>>), Self::Error> {
        let memo_key = (
            self.discovery
                .locator_procedure(&call.0, request)?
                .exact_identity(),
            call.1,
        );
        let entry = self.dispatches.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&memo_key).cloned() {
                    return Ok(entry);
                }
                let entry = capture.try_build_weighted(|| {
                    #[cfg(any(test, feature = "test-support"))]
                    self.test_note_resolution(call, request)?;
                    let raw = self.discovery.dispatch(call, request)?;
                    let local = dispatch_from_structure(&self.discovery, self, raw, request)?;
                    #[cfg(any(test, feature = "test-support"))]
                    if self.test_writeback_call.as_ref() == Some(call) {
                        self.test_writeback_bindings.set(
                            local
                                .model
                                .as_ref()
                                .map_or(0, |model| model.writeback.len()),
                        );
                    }
                    let weight = dispatch_weight(&local.dispatch)
                        + std::mem::size_of::<Option<CallModel<()>>>()
                        + local.model.as_ref().map_or(0, |model| {
                            model.transfers.capacity() * std::mem::size_of::<ModelTransfer<()>>()
                                + std::mem::size_of_val(model.writeback.as_ref())
                                + std::mem::size_of_val(model.receiver_reads.as_ref())
                                + model
                                    .authored
                                    .as_ref()
                                    .map_or(0, |arms| std::mem::size_of_val(arms.as_ref()))
                        });
                    Ok::<_, SemanticProviderError>(((local.dispatch, local.model), weight))
                })?;
                // The model returns with its dispatch, so a refused build is
                // not retained: the next dispatch of the call recomputes it.
                let operational_stop = request.stop_observed();
                Ok(admit_unit_composition_entry(
                    #[cfg(any(test, feature = "test-support"))]
                    self.memo_owner,
                    #[cfg(any(test, feature = "test-support"))]
                    self.reader_unit,
                    memo,
                    &memo_key,
                    entry,
                    &self.memo_budget,
                    operational_stop,
                ))
            },
        )?;
        Ok(entry.clone())
    }

    fn callers(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Callers, Self::Error> {
        CallStructureProvider::callers(
            &self.discovery,
            |call, answer| CallModelSource::covers_caller_candidate(self, call, answer),
            procedure,
            self.max_callers,
            &self.execution_budget,
            &self.excluded_callers,
            request,
        )
    }

    fn lexical_parent(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<DurableProcedureKey>, Self::Error> {
        CallStructureProvider::lexical_parent(&self.discovery, procedure, request)
    }

    fn unmodeled_call_behavior(&self) -> crate::dataflow::UnmodeledCallBehavior {
        self.plan.unmodeled_call_behavior()
    }

    fn fallback_ports(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, Self::Error> {
        let handle = self.discovery.locator_procedure(&call.0, request)?;
        let site = handle.semantics().call_site(call.1).ok_or_else(|| {
            self.discovery
                .unavailable(format!("call {:?} is not in its procedure", call.1))
        })?;
        Ok(fallback_ports(site))
    }

    fn resolve_closed_call(
        &self,
        call: &DurableCallSiteKey,
        probe_flows: &ProcedurePartialFlows,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::ClosedCallDecision<()>, Self::Error> {
        use crate::taint::compose::{ClosedCallDecision, ClosedCallTransfer};
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallContinuationKind, closed_call_transfer,
        };
        #[cfg(any(test, feature = "test-support"))]
        self.test_note_resolution(call, request)?;
        let raw = self.discovery.dispatch(call, request)?;
        let certificate = raw.handle.procedure().semantics().certified_call(call.1);
        let transfer = closed_call_transfer(certificate, CallContinuationKind::Normal);
        // Both exits come from the same selected call handle and the same
        // occurrence-level admission; never reselect by numeric call ID.
        let exceptional = closed_call_transfer(certificate, CallContinuationKind::Exceptional)
            .filter(|transfer| {
                crate::taint::compose::closed_call_ports_covered(
                    call.1,
                    transfer,
                    &probe_flows.ports,
                )
            });
        let eligible = probe_flows.outcome == PartialFlowOutcome::Complete
            && transfer.as_ref().is_some_and(|transfer| {
                crate::taint::compose::closed_call_ports_covered(
                    call.1,
                    transfer,
                    &probe_flows.ports,
                )
            })
            && self.permits_exact_shape(&raw, request)?;
        // Retain the selected ordinary answer even when the scalar exit is
        // exact. Qualified member queries need this same occurrence's real
        // dispatch and writeback rather than a second selection.
        let local = dispatch_from_structure(&self.discovery, self, raw, request)?;
        #[cfg(any(test, feature = "test-support"))]
        if self.test_writeback_call.as_ref() == Some(call) {
            self.test_writeback_bindings.set(
                local
                    .model
                    .as_ref()
                    .map_or(0, |model| model.writeback.len()),
            );
        }
        let operational = request.stop_observed()
            || matches!(
                local.dispatch.completeness,
                Completeness::Incomplete {
                    cause: IncompleteCause::Operational(_),
                    ..
                }
            );
        let decision = if operational {
            ClosedCallTransfer::Unsupported
        } else if eligible && local.model.is_none() {
            ClosedCallTransfer::Exact(transfer.expect("eligible transfer"))
        } else {
            ClosedCallTransfer::Ordinary
        };
        let exceptional = if matches!(decision, ClosedCallTransfer::Exact(_)) {
            exceptional
        } else {
            None
        };
        Ok(ClosedCallDecision {
            transfer: decision,
            exceptional,
            dispatch: local.dispatch,
            model: local.model,
        })
    }

    fn openness_for_calls(
        &self,
        procedure: &DurableProcedureKey,
        reached: &HashSet<CallSiteId>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        decide_openness_for_calls(&self.discovery, self, procedure, Some(reached), request)
    }

    fn missing_return_openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        missing_return_openness(&self.discovery, self, procedure, request)
    }

    fn authored_models(&self) -> Vec<Box<[crate::value_flow::AuthoredArmClosure]>> {
        Vec::new()
    }

    fn openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        let memo_key = self
            .discovery
            .selected_procedure(procedure, request)?
            .exact_identity();
        let openness = self.openness.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&memo_key).cloned() {
                    return Ok(entry);
                }
                let entry = capture.try_build_weighted(|| {
                    let openness = decide_openness(&self.discovery, self, procedure, request)?;
                    let weight = openness_weight(&openness);
                    Ok::<_, SemanticProviderError>((openness, weight))
                })?;
                let operational_stop = request.stop_observed()
                    || matches!(
                        entry.value(),
                        Openness::Open {
                            status: SemanticInputStatus::Cancelled
                                | SemanticInputStatus::ExceededBudget { .. },
                            ..
                        }
                    );
                Ok(admit_unit_composition_entry(
                    #[cfg(any(test, feature = "test-support"))]
                    self.memo_owner,
                    #[cfg(any(test, feature = "test-support"))]
                    self.reader_unit,
                    memo,
                    &memo_key,
                    entry,
                    &self.memo_budget,
                    operational_stop,
                ))
            },
        )?;
        Ok((*openness).clone())
    }

    fn endpoints(
        &self,
        _procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints<(), ()>, Self::Error> {
        Ok(ProcedureEndpoints::none())
    }

    fn source_evidence(
        &self,
        _source: &crate::taint::compose::BoundSource<()>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, Self::Error> {
        Ok(HopQuality::CERTAIN)
    }
}

pub struct CallModelDecision<Function> {
    pub model: Option<CallModel<Function>>,
    pub continuation: HopQuality,
}

/// A raw call answer and the coverage facts a consumer reports in its own diagnostics.
pub struct LocalDispatch<Function> {
    pub dispatch: Dispatch,
    pub model: Option<CallModel<Function>>,
    pub handle: CallSiteHandle,
    pub status: SemanticInputStatus,
    pub coverage: CallSiteCoverage,
    pub boundaries: Box<[DispatchBoundary]>,
}

/// Project independent source-root products through the existing worklist.
/// Ordinary boundary/partial-flow products are neither replaced nor stored by
/// this entry point. Each selected product contains only its certified seed.
#[allow(clippy::too_many_arguments)]
pub fn interior_source_root_products<C: InteriorProjectionClient>(
    client: &C,
    handle: ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    snapshot_origin: PartialFlowOrigin,
    seeds: &[InteriorSeed],
    observations: &[InteriorObservation],
    witnesses: bool,
    edge_kills: &[GuardEdgeKill],
    execution_budget: &SemanticExecutionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<Vec<InteriorFlows>, C::Error> {
    let partitions =
        crate::value_flow::partition_source_roots(seeds.iter().map(|seed| match seed {
            InteriorSeed::Source { selected_entry, .. } => selected_entry.clone(),
            _ => None,
        }));
    let mut products = Vec::with_capacity(partitions.len());
    for partition in partitions {
        let selected_seeds = partition
            .indices
            .iter()
            .map(|&index| seeds[index].clone())
            .collect::<Vec<_>>();
        let (root, snapshot, origin) = match &partition.entry {
            Some(entry) => {
                let [
                    InteriorSeed::Source {
                        point,
                        phase,
                        carrier,
                        ..
                    },
                ] = selected_seeds.as_slice()
                else {
                    unreachable!("selected products have one source root");
                };
                let root = entry.observation().point().procedure();
                if root.durable_key() != handle.durable_key()
                    || root
                        .point_handle(*point)
                        .is_none_or(|point| !entry.matches_source(&point, *phase, carrier))
                {
                    products.push(incomplete_interior(
                        handle.clone(),
                        "selected entry names another source root",
                    ));
                    continue;
                }
                entry.replay_reads(client.selected_entry_workspace());
                (
                    root.clone(),
                    entry.selected_snapshot(),
                    PartialFlowOrigin::Workspace,
                )
            }
            None => (handle.clone(), snapshot, snapshot_origin),
        };
        let mut product = interior_from_snapshot(
            client,
            root,
            snapshot,
            origin,
            &selected_seeds,
            observations,
            witnesses,
            edge_kills,
            execution_budget,
            request,
        )?;
        for flow in &mut product.flows {
            flow.seed = partition.indices[flow.seed];
        }
        products.push(product);
    }
    Ok(products)
}

/// A legacy caller requesting one aggregate keeps all residual uncertainty.
/// Root-aware callers consume the independent products without merging status.
pub fn merge_interior_source_products(products: Vec<InteriorFlows>) -> InteriorFlows {
    let mut products = products.into_iter();
    let mut answer = products
        .next()
        .expect("source partitioning retains an ordinary empty root");
    for product in products {
        answer.flows.extend(product.flows);
        if !matches!(product.completeness, Completeness::Complete) {
            answer.completeness = product
                .completeness
                .preserving_operational_cause(&answer.completeness);
        }
    }
    answer
}

/// A component explicitly produced by an admitted projected model. Keep its
/// point-local selector evidence; native IR need not contain this component.
/// Search and witness reconstruction use the same construction.
pub(crate) fn projected_return_seed(
    handle: &ProcedureHandle,
    port: &PartialFlowPort,
) -> Option<InteriorSeed> {
    let PartialFlowPort::Heap {
        root,
        selectors,
        tail,
    } = port
    else {
        return None;
    };
    let PartialFlowPort::CallResult { call, ordinal } = root.as_ref() else {
        return None;
    };
    let row = handle.semantics().call_site(*call)?;
    let (result, ControlContinuation::Target(point)) =
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::call_result_delivery_for(
            handle, row, *ordinal,
        )?
    else {
        return None;
    };
    let value = handle.value_handle(result).expect("a call result is live");
    let origin = crate::value_flow::value_location(
        &value,
        brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
    )
    .ok()?;
    let location = caller_read_location(handle, &origin, selectors, *tail);
    Some(InteriorSeed::Source {
        point,
        phase: ValueFlowObservationPhase::AfterEffects,
        carrier: ValueFlowCarrier::Location(Box::new(location)),
        selected_entry: None,
    })
}

fn implicit_read_seed_carriers(
    handle: &ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    extra_seeds: &[ExtraSeed],
    read: &brokk_bifrost_analysis::analyzer::semantic::AbstractLocation,
    completeness: &mut Completeness,
) -> Vec<(ValueFlowEndpoint, bool)> {
    let mut seed_carriers = Vec::new();
    for seed in extra_seeds {
        if let ValueFlowEndpoint::Port(port) = &seed.carrier
            && matches!(read.path().root(),
                AccessPathRoot::ProcedurePort(root) | AccessPathRoot::CaptureSlot(root)
                    if root == port)
        {
            seed_carriers.push((seed.carrier.clone(), false));
            continue;
        }
        let value = match &seed.carrier {
            ValueFlowEndpoint::Value(value) => Some(value.clone()),
            ValueFlowEndpoint::Port(_) => handle
                .semantics()
                .values()
                .iter()
                .map(|value| {
                    handle
                        .value_handle(value.id)
                        .expect("a procedure's semantic value is live")
                })
                .find(|value| ValueFlowEndpoint::for_value(value.clone()) == seed.carrier),
            ValueFlowEndpoint::Location(_) => None,
        };
        let Some(value) = value else {
            continue;
        };
        let seed_origins =
            caller_content_locations(&value, snapshot, ValueFlowPlanLimits::default());
        if !seed_origins.complete {
            *completeness =
                content_incomplete("the storage behind a taint source is not fully known")
                    .preserving_operational_cause(completeness);
        }
        for seed_origin in &seed_origins.locations {
            if exact_location_covers_read(&seed_origin.location, read) {
                seed_carriers.push((
                    seed.carrier.clone(),
                    !seed_origins.complete
                        || seed_origins.locations.len() > 1
                        || !seed_origin.proven_complete,
                ));
                break;
            }
        }
    }
    seed_carriers
}

/// The seeded locations that are proven to name the member the seed carries.
fn proven_seed_locations<'a>(
    extra_seeds: &'a [ExtraSeed],
    owner_of_extra: &'a [FieldMatch],
) -> impl Iterator<Item = &'a brokk_bifrost_analysis::analyzer::semantic::AbstractLocation> {
    extra_seeds
        .iter()
        .zip(owner_of_extra)
        .filter_map(|(seed, owner)| match &seed.carrier {
            ValueFlowEndpoint::Location(location) if *owner == FieldMatch::Same => {
                Some(location.as_ref())
            }
            _ => None,
        })
}

/// #12777: the whole call-result seeds that do not expand onto `read`. When
/// a member seed carries `read` itself, as `Heap{CallResult, path}`,
/// expanding the whole result it is rooted at onto it as well would report
/// the read as a suffix-free whole use, which opens every returned member.
/// A whole use that copies the value still reaches through its relations,
/// and a policy source on the same value still expands.
fn withheld_whole_result_seeds(
    seeds: &[InteriorSeed],
    extra_seeds: &[ExtraSeed],
    owner_of_extra: &[FieldMatch],
    request_of_extra: &[usize],
    read: &brokk_bifrost_analysis::analyzer::semantic::AbstractLocation,
) -> Vec<usize> {
    let AccessPathRoot::Value(root) = read.path().root() else {
        return Vec::new();
    };
    if !proven_seed_locations(extra_seeds, owner_of_extra).any(|seeded| seeded == read) {
        return Vec::new();
    }
    let whole = ValueFlowEndpoint::for_value(root.clone());
    extra_seeds
        .iter()
        .zip(request_of_extra)
        .enumerate()
        .filter(|(_, (seed, request))| {
            seed.carrier == whole
                && matches!(
                    seeds[**request],
                    InteriorSeed::Port(PartialFlowPort::CallResult { .. })
                )
        })
        .map(|(index, _)| index)
        .collect()
}

/// Project a local interior run, retaining all carrier and path uncertainty.
#[allow(clippy::too_many_arguments)]
pub fn interior_from_snapshot<C: InteriorProjectionClient>(
    client: &C,
    handle: ProcedureHandle,
    snapshot: &ValueFlowSnapshot,
    snapshot_origin: PartialFlowOrigin,
    seeds: &[InteriorSeed],
    observations: &[InteriorObservation],
    witnesses: bool,
    edge_kills: &[GuardEdgeKill],
    execution_budget: &SemanticExecutionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<InteriorFlows, C::Error> {
    let feasibility =
        brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::ProcedureFeasibility::new(
            handle.semantics(),
        );
    let dead_call = |call| {
        handle
            .semantics()
            .call_site(call)
            .is_some_and(|site| feasibility.is_dead(site.point))
    };
    let caller_members = CallerMemberIndex::new(snapshot);
    let mut extra_seeds = Vec::with_capacity(seeds.len());
    // The request seed index of each extra seed. A heap input port that no
    // relation reads carries no value the run can follow, so it has none.
    let mut request_of_extra = Vec::with_capacity(seeds.len());
    // Whether the caller's spelling of a written member proves its owner.
    let mut owner_of_extra = Vec::with_capacity(seeds.len());
    for (index, seed) in seeds.iter().enumerate() {
        let call_port = |port: &PartialFlowPort| {
            let root = match port {
                PartialFlowPort::Heap { root, .. } => root.as_ref(),
                _ => port,
            };
            match root {
                PartialFlowPort::CallReceiver { call }
                | PartialFlowPort::CallArgument { call, .. }
                | PartialFlowPort::CallResult { call, .. }
                | PartialFlowPort::CallThrown { call } => Some(*call),
                _ => None,
            }
        };
        let dead = match seed {
            InteriorSeed::Source { point, .. } => feasibility.is_dead(*point),
            InteriorSeed::Port(port) => call_port(port).is_some_and(dead_call),
            InteriorSeed::Writeback { call, .. } => dead_call(*call),
        };
        if dead {
            continue;
        }
        let extras = match seed {
            InteriorSeed::Source {
                point,
                phase,
                carrier,
                ..
            } => vec![(
                ExtraSeed {
                    point: *point,
                    phase: extra_phase(phase),
                    carrier: endpoint_of(carrier),
                },
                FieldMatch::Same,
            )],
            InteriorSeed::Port(port) => match input_port_seed(&handle, snapshot, port) {
                Some(seed) => vec![(seed, FieldMatch::Same)],
                None if matches!(port, PartialFlowPort::Heap { root, .. }
                    if matches!(root.as_ref(), PartialFlowPort::CallResult { .. })) =>
                {
                    return Ok(incomplete_interior(
                        handle,
                        "a call-result member has no live continuation seed",
                    ));
                }
                None if matches!(port, PartialFlowPort::Heap { .. }) => Vec::new(),
                None => {
                    return Ok(incomplete_interior(
                        handle,
                        "an input port seed is not live in its procedure",
                    ));
                }
            },
            InteriorSeed::Writeback {
                call,
                storage,
                selectors,
                tail,
            } => {
                let site = handle
                    .semantics()
                    .call_site(*call)
                    .expect("a writeback seed names a call of its procedure");
                let ControlContinuation::Target(point) = site.normal_continuation else {
                    return Ok(incomplete_interior(
                        handle,
                        "a heap writeback has no known normal-return continuation",
                    ));
                };
                let Some(location) = caller_exact_read_location(&handle, storage, selectors, *tail)
                else {
                    return Ok(incomplete_interior(
                        handle,
                        "a heap writeback has no exact caller location",
                    ));
                };
                caller_members
                    .spellings(location)
                    .into_iter()
                    .map(|(location, found)| {
                        (
                            ExtraSeed {
                                point,
                                phase: ExtraPhase::BeforeEffects,
                                carrier: ValueFlowEndpoint::Location(Box::new(location)),
                            },
                            found,
                        )
                    })
                    .collect()
            }
        };
        for (extra, found) in extras {
            let continuation = match seed {
                InteriorSeed::Writeback { call, .. } => Some((
                    *call,
                    brokk_bifrost_analysis::analyzer::semantic::ControlEdgeKind::Normal,
                )),
                InteriorSeed::Port(port) => {
                    let root = match port {
                        PartialFlowPort::Heap { root, .. } => root.as_ref(),
                        _ => port,
                    };
                    match root {
                        PartialFlowPort::CallThrown { call } => Some((*call, brokk_bifrost_analysis::analyzer::semantic::ControlEdgeKind::Exceptional)),
                        PartialFlowPort::CallResult { call, .. } | PartialFlowPort::CallReceiver { call } | PartialFlowPort::CallArgument { call, .. } => Some((*call, brokk_bifrost_analysis::analyzer::semantic::ControlEdgeKind::Normal)),
                        _ => None,
                    }
                }
                InteriorSeed::Source { .. } => None,
            };
            if feasibility.is_dead(extra.point)
                || continuation.is_some_and(|(call, kind)| {
                    handle.semantics().call_site(call).is_some_and(|site| {
                        !feasibility.allows_continuation(
                            handle.semantics(),
                            site.point,
                            extra.point,
                            kind,
                            &[],
                        )
                    })
                })
            {
                continue;
            }
            extra_seeds.push(extra);
            request_of_extra.push(index);
            owner_of_extra.push(found);
        }
    }
    let mut implicit_reads = Vec::new();
    let mut extra_observations = Vec::with_capacity(observations.len());
    // The request observation of each extra observation, whether the evidence
    // that names its carrier is uncertain, and whether that carrier is proven
    // to be the observed member. A caller-side location can be backed by
    // several caller locations, each its own carrier.
    let mut observation_of_extra = Vec::with_capacity(observations.len());
    let mut pending_member_reads = HashSet::new();
    let mut completeness = Completeness::Complete;
    for (index, observation) in observations.iter().enumerate() {
        let dead = match observation {
            InteriorObservation::Sink { point, .. } => feasibility.is_dead(*point),
            InteriorObservation::Location(location) => dead_call(location.call),
        };
        if dead {
            continue;
        }
        match observation {
            InteriorObservation::Sink {
                point,
                phase,
                carrier,
            } => {
                extra_observations.push(ExtraObservation {
                    point: *point,
                    phase: extra_phase(phase),
                    carrier: endpoint_of(carrier),
                });
                observation_of_extra.push((index, false, FieldMatch::Same));
            }
            InteriorObservation::Location(location) => {
                let site = handle
                    .semantics()
                    .call_site(location.call)
                    .expect("a caller-side location names a call of its procedure");
                let value = call_input_value(site, &location.actual)
                    .expect("a caller-side location is rooted at a call input of its call");
                let actual = handle
                    .value_handle(value)
                    .expect("a call's input is a live value of its procedure");
                // The callee reads what the caller left in the storage
                // behind the actual, found as the ICFG engine's
                // call-location rules find it.
                let origins =
                    caller_content_locations(&actual, snapshot, ValueFlowPlanLimits::default());
                if !origins.complete {
                    completeness = content_incomplete(
                        "the storage behind a caller-side location's actual is not fully known",
                    )
                    .preserving_operational_cause(&completeness);
                }
                let several = !origins.complete || origins.locations.len() > 1;
                if origins.locations.is_empty() {
                    completeness =
                        content_incomplete("a caller-side member input has no storage origin")
                            .preserving_operational_cause(&completeness);
                }
                for origin in &origins.locations {
                    // Track containing-value taint at the substituted read
                    // so a later strong write can kill that descendant.
                    let mut bound_by_implicit_read = false;
                    let mut implicit_observations = Vec::new();
                    let implicit = client
                        .implicit_heap_reads()
                        .then(|| {
                            caller_exact_read_location(
                                &handle,
                                &origin.location,
                                &location.selectors,
                                location.tail,
                            )
                        })
                        .flatten()
                        .map(|read| caller_members.spellings(read))
                        .unwrap_or_default();
                    for (read, found) in implicit {
                        let seed_carriers = implicit_read_seed_carriers(
                            &handle,
                            snapshot,
                            &extra_seeds,
                            &read,
                            &mut completeness,
                        );
                        if found == FieldMatch::Same {
                            implicit_observations.push(extra_observations.len());
                            bound_by_implicit_read |= !seed_carriers.is_empty()
                                || proven_seed_locations(&extra_seeds, &owner_of_extra)
                                    .any(|location| exact_location_covers_read(location, &read));
                        }
                        extra_observations.push(ExtraObservation {
                            point: site.point,
                            phase: ExtraPhase::BeforeEffects,
                            carrier: ValueFlowEndpoint::Location(Box::new(read.clone())),
                        });
                        observation_of_extra.push((
                            index,
                            several || !origin.proven_complete,
                            found,
                        ));
                        let withheld_seeds = withheld_whole_result_seeds(
                            seeds,
                            &extra_seeds,
                            &owner_of_extra,
                            &request_of_extra,
                            &read,
                        );
                        implicit_reads.push(ImplicitHeapRead {
                            location: read,
                            seed_carriers,
                            withheld_seeds,
                        });
                    }
                    let mut carriers = caller_location_carriers(
                        snapshot,
                        &origin.location,
                        &location.selectors,
                        location.tail,
                    );
                    let read = caller_read_location(
                        &handle,
                        &origin.location,
                        &location.selectors,
                        location.tail,
                    );
                    if !read.path().is_exact() {
                        // An authored Element read may have no native snapshot
                        // carrier. Observe that same uncertain location without
                        // manufacturing a source or exact prefix coverage.
                        let endpoint = ValueFlowEndpoint::Location(Box::new(read));
                        carriers.retain(|(carrier, _)| carrier != &endpoint);
                        extra_observations.push(ExtraObservation {
                            point: site.point,
                            phase: ExtraPhase::BeforeEffects,
                            carrier: endpoint,
                        });
                        observation_of_extra.push((index, true, FieldMatch::Same));
                        completeness = content_incomplete(
                            "a summarized caller-side element observation is uncertain",
                        )
                        .preserving_operational_cause(&completeness);
                    }
                    // Carrier search is not reach-checked and does not follow
                    // a cell's whole-value stores, so it never certifies a
                    // member input rooted at a lexical cell.
                    let lexical_root = matches!(
                        origin.location.path().root(),
                        AccessPathRoot::LexicalCell(_)
                    );
                    let copied_actual_without_carrier = if !bound_by_implicit_read
                        && carriers.iter().all(|(_, found)| *found != FieldMatch::Same)
                    {
                        let actual_endpoint = ValueFlowEndpoint::for_value(actual.clone());
                        snapshot.relations().iter().any(|relation| {
                            relation.target == actual_endpoint
                                && relation.transfer.is_some_and(|transfer| {
                                    transfer.kind
                                        == brokk_bifrost_analysis::analyzer::semantic::TransferKind::AggregateCopy
                                })
                        })
                    } else {
                        false
                    };
                    if lexical_root || copied_actual_without_carrier {
                        pending_member_reads.extend(implicit_observations.iter().copied());
                        if implicit_observations.is_empty() {
                            completeness = content_incomplete(
                                "a caller-side member input has no bound carrier",
                            )
                            .preserving_operational_cause(&completeness);
                        }
                    }
                    for (carrier, found) in carriers {
                        let uncertain = several
                            || !origin.proven_complete
                            || matches!(&carrier, ValueFlowEndpoint::Location(location) if !location.path().is_exact());
                        extra_observations.push(ExtraObservation {
                            point: site.point,
                            phase: ExtraPhase::BeforeEffects,
                            carrier,
                        });
                        observation_of_extra.push((index, uncertain, found));
                    }
                }
            }
        }
    }
    if client.implicit_heap_reads() {
        let mut known_reads = implicit_reads
            .iter()
            .map(|read| read.location.clone())
            .collect::<HashSet<_>>();
        for selected in &snapshot.payload_projection().replacements {
            for relation in &selected.relations {
                let ValueFlowEndpoint::Location(location) = &relation.source else {
                    continue;
                };
                if !known_reads.insert(location.as_ref().clone()) {
                    continue;
                }
                let seed_carriers = implicit_read_seed_carriers(
                    &handle,
                    snapshot,
                    &extra_seeds,
                    location,
                    &mut completeness,
                );
                implicit_reads.push(ImplicitHeapRead {
                    location: location.as_ref().clone(),
                    seed_carriers,
                    withheld_seeds: withheld_whole_result_seeds(
                        seeds,
                        &extra_seeds,
                        &owner_of_extra,
                        &request_of_extra,
                        location,
                    ),
                });
            }
        }
    }
    // A directly awaited call delivers its result port at the await's
    // resume, so that call's dispatch, not this procedure, answers whether
    // the awaited output is produced (#18156). Its obligation is still
    // accounted here.
    let direct_awaits =
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::of(&handle);
    let value_obligations = handle
        .semantics()
        .logical_gaps()
        .filter(|gap| {
            gap.base.discharge
                == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
        })
        .collect::<Vec<_>>();
    let has_interference = handle.semantics().points().iter().any(|point| {
        point.events.iter().any(|event| {
            event.effect == brokk_bifrost_analysis::analyzer::semantic::SemanticEffect::MemoryInterference
        })
    });
    let call_dependency_edges =
        handle
            .semantics()
            .call_sites()
            .iter()
            .fold(0usize, |count, call| {
                count
                    .saturating_add(call.arguments.len())
                    .saturating_add(call.normal_result_values().count())
                    .saturating_add(2)
            });
    let dependency_work = brokk_bifrost_analysis::analyzer::semantic::SemanticWork {
        events: snapshot
            .relations()
            .len()
            .saturating_add(call_dependency_edges)
            .saturating_mul(4),
        values: handle.semantics().values().len(),
        control_edges: handle.semantics().control_edges().len(),
        nested_entries: snapshot
            .relations()
            .len()
            .saturating_add(call_dependency_edges)
            .saturating_mul(4)
            .saturating_add(handle.semantics().values().len()),
        ..Default::default()
    };
    let dependency_requested = !value_obligations.is_empty() || has_interference;
    let dependency_admitted = !dependency_requested
        || (!request.cancellation.is_cancelled()
            && request.budget.admit(dependency_work).is_ok()
            && request.charge_execution_traversal(
                dependency_work
                    .events
                    .saturating_add(dependency_work.values)
                    .saturating_add(dependency_work.control_edges),
            ));
    if dependency_requested && !dependency_admitted {
        completeness = Completeness::operational(
            if request.cancellation.is_cancelled() {
                OperationalCause::Cancelled
            } else {
                OperationalCause::Budget(BudgetLane::Semantic)
            },
            "requested dependency accounting did not finish",
        )
        .preserving_operational_cause(&completeness);
    }
    if dependency_requested && dependency_admitted {
        let roots = extra_seeds
            .iter()
            .map(|seed| crate::value_flow::ValueFlowCarrier::from(&seed.carrier))
            .chain(extra_observations.iter().map(|observation| {
                crate::value_flow::ValueFlowCarrier::from(&observation.carrier)
            }));
        let dependencies = crate::value_flow::snapshot_data_dependencies(snapshot, roots);
        for obligation in &value_obligations {
            if let brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::Value(value) =
                obligation.subject()
                && !direct_awaits.delivers(value)
                && handle.value_handle(value).is_some_and(|value| {
                    dependencies.contains(&crate::value_flow::ValueFlowCarrier::for_value(value))
                })
            {
                completeness =
                    content_incomplete("requested data depends on a withheld value producer")
                        .preserving_operational_cause(&completeness);
            }
        }
        if has_interference {
            let ownership =
                brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(
                    &handle,
                );
            let affected =
                brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::memory_interference_successors(
                    handle.semantics(),
                );
            let prefix = |point: ProgramPointId| {
                handle.semantics().point(point).is_some_and(|point| {
                    point.events.first().is_some_and(|event| {
                        event.effect
                            == brokk_bifrost_analysis::analyzer::semantic::SemanticEffect::MemoryInterference
                    })
                })
            };
            let unknown_read =
                crate::value_flow::snapshot_has_unknown_memory_dependency(snapshot, &dependencies)
                    || extra_observations.iter().any(|observation| {
                        let ValueFlowEndpoint::Location(location) = &observation.carrier else {
                            return false;
                        };
                        (affected.contains(&observation.point)
                            || (observation.phase == ExtraPhase::AfterEffects
                                && prefix(observation.point)))
                            && ownership.may_modify(location)
                    });
            if unknown_read {
                completeness =
                    content_incomplete("MemoryInterference leaves requested shared memory unknown")
                        .preserving_operational_cause(&completeness);
            }
        }
        let keys = value_obligations
            .iter()
            .map(|gap| gap.key())
            .collect::<Vec<_>>();
        client.record_value_obligation_accounting(&handle, &keys, request);
    }
    let mut fixpoint_request = request.staged_with_execution_budget(execution_budget);
    let ExtendedPartialFlows { partial, flows } = if snapshot_origin == PartialFlowOrigin::FileLocal
        && edge_kills.is_empty()
        && client.stored_producer_exceeded_budget(&handle, &mut fixpoint_request)?
    {
        ExtendedPartialFlows {
            partial: ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget),
            flows: Vec::new(),
        }
    } else {
        client.run_interior_fixpoint(
            &handle,
            snapshot,
            &extra_seeds,
            &extra_observations,
            witnesses,
            &implicit_reads,
            edge_kills,
            &mut fixpoint_request,
        )?
    };
    if partial.outcome != PartialFlowOutcome::Complete {
        let reason = format!("the procedure's relations are {:?}", partial.outcome);
        completeness = match partial.outcome {
            PartialFlowOutcome::ExceededBudget | PartialFlowOutcome::Truncated => {
                Completeness::operational(OperationalCause::Budget(BudgetLane::Semantic), reason)
            }
            PartialFlowOutcome::Error => {
                Completeness::operational(OperationalCause::Provider, reason)
            }
            PartialFlowOutcome::Complete => unreachable!("checked incomplete partial flows"),
        }
        .preserving_operational_cause(&completeness);
    }
    if !partial.relations_proven() {
        completeness =
            content_incomplete("the procedure's relations or boundary member ports are incomplete")
                .preserving_operational_cause(&completeness);
    }
    let mut result_contents = handle
        .semantics()
        .call_sites()
        .iter()
        .flat_map(|call| {
            call.result
                .into_iter()
                .chain(call.normal_results.iter().copied())
        })
        .collect::<HashSet<_>>();
    loop {
        let mut changed = false;
        for relation in snapshot.relations() {
            if relation
                .transfer
                .is_some_and(|transfer| !transfer.preserves_member_contents())
            {
                continue;
            }
            if let (ValueFlowEndpoint::Value(source), ValueFlowEndpoint::Value(target)) =
                (&relation.source, &relation.target)
                && result_contents.contains(&source.id())
            {
                changed |= result_contents.insert(target.id());
            }
        }
        if !changed {
            break;
        }
    }
    if !partial.ports.iter().any(|port| {
        matches!(port, PartialFlowPort::Heap { root, .. }
        if matches!(root.as_ref(), PartialFlowPort::CallResult { .. }))
    }) && handle
        .semantics()
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .any(|event| {
            if let brokk_bifrost_analysis::analyzer::semantic::SemanticEffect::MemoryLoad { location, .. } =
                event.effect
            {
                return handle
                    .semantics()
                    .memory_location(location)
                    .is_some_and(|row| match &row.kind {
                        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Field { base, .. }
                        | brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Property {
                            base, ..
                        }
                        | brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Index { base, .. } => {
                            result_contents.contains(base)
                        }
                        _ => false,
                    });
            }
            false
        })
    {
        completeness =
            content_incomplete("a call-result member read has no returned-member binding")
                .preserving_operational_cause(&completeness);
    }
    // One flow per seed and target. When two carriers of one observation
    // both carry a seed, the uncertain derivation is kept and the crossed
    // calls of both are joined, as the fixpoint does for one carrier. A carrier
    // that only may be the member never weakens a flow through the member.
    let mut mapped: Vec<InteriorFlow> = Vec::with_capacity(flows.len());
    let mut index_of = HashMap::new();
    for flow in flows {
        let (target, uncertain, found) = match flow.target {
            ExtraTarget::Observation(extra) => {
                let (index, uncertain, found) = observation_of_extra[extra];
                (
                    InteriorTarget::Observation(index),
                    flow.uncertain || uncertain,
                    found,
                )
            }
            ExtraTarget::Port(port) => (
                InteriorTarget::Port(partial.ports[port.index()].clone()),
                flow.uncertain,
                FieldMatch::Same,
            ),
        };
        let owner = found.max(owner_of_extra[flow.seed]);
        // Only a proven flow answers a pending read. One that may belong to
        // another struct's field leaves the read without a bound carrier.
        if let ExtraTarget::Observation(extra) = flow.target
            && owner == FieldMatch::Same
        {
            pending_member_reads.remove(&extra);
        }
        let interior = InteriorFlow {
            seed: request_of_extra[flow.seed],
            target,
            uncertain: uncertain || owner != FieldMatch::Same,
            crossed: flow.crossed,
            witness: flow.witness.map(|steps| {
                steps
                    .iter()
                    .map(|step| InteriorWitnessStep {
                        point: step.point,
                        event: step.event,
                        source: step.source,
                        target: step.target,
                        phase: step.phase,
                    })
                    .collect()
            }),
        };
        match index_of.entry((interior.seed, interior.target.clone())) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((mapped.len(), owner));
                mapped.push(interior);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let (index, kept_owner) = entry.get_mut();
                let kept = &mut mapped[*index];
                match owner.cmp(kept_owner) {
                    std::cmp::Ordering::Greater => {}
                    std::cmp::Ordering::Less => {
                        *kept = interior;
                        *kept_owner = owner;
                    }
                    std::cmp::Ordering::Equal => {
                        let crossed = join_crossed(&kept.crossed, &interior.crossed);
                        if interior.uncertain && !kept.uncertain {
                            *kept = interior;
                        }
                        kept.crossed = crossed;
                    }
                }
            }
        }
    }
    let flows = mapped;
    if !pending_member_reads.is_empty() {
        completeness = content_incomplete("a caller-side member input has no bound carrier")
            .preserving_operational_cause(&completeness);
    }
    Ok(InteriorFlows {
        procedure: handle,
        flows,
        completeness,
    })
}

/// Decide whether local gaps leave this procedure open after call refinement.
pub fn decide_openness<D, C>(
    discovery: &D,
    client: &C,
    procedure: &DurableProcedureKey,
    request: &mut SemanticRequest<'_>,
) -> Result<Openness, D::Error>
where
    D: LocalTransferDiscovery,
    C: LocalOpennessClient<D>,
{
    decide_openness_for_calls(discovery, client, procedure, None, request)
}

/// Decide openness for a demanded result whose selected callee has no binding.
pub fn missing_return_openness<D, C>(
    discovery: &D,
    client: &C,
    procedure: &DurableProcedureKey,
    request: &mut SemanticRequest<'_>,
) -> Result<Openness, D::Error>
where
    D: LocalTransferDiscovery,
    C: LocalOpennessClient<D>,
{
    let handle = discovery.selected_procedure(procedure, request)?;
    let head = client.relations_head(procedure, request)?;
    if !head.relations_proven() {
        return decide_openness_for_calls(
            discovery,
            client,
            procedure,
            Some(&HashSet::new()),
            request,
        );
    }
    // A proven head can be opened here only by its recorded return-flow gap;
    // unrelated gaps must not change a complete missing-return answer.
    let sweep = client.openness_sweep(&handle, request)?;
    for gap_id in &sweep.relevant_gaps {
        let Some(gap) = handle.semantics().logical_gap(*gap_id) else {
            return decide_openness_for_calls(
                discovery,
                client,
                procedure,
                Some(&HashSet::new()),
                request,
            );
        };
        if gap.base.capability == SemanticCapability::ReturnFlow
            && !(gap.base.discharge
                == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
                && client.value_obligation_accounted(&handle, *gap_id))
        {
            let status = snapshot_status(discovery, &handle, request)?;
            return Ok(Openness::Open {
                residual: Box::default(),
                residual_causes: Box::default(),
                relation_cause: None,
                cause: status_cause(status),
                blocked: Some(BlockedGap {
                    gap: handle
                        .logical_gap_handle(*gap_id)
                        .expect("a return gap belongs to its procedure"),
                    capability: SemanticCapability::ReturnFlow,
                }),
                status,
                reason: "a demanded return has an unproven return-flow gap".into(),
            });
        }
    }
    Ok(Openness::Closed)
}

pub fn decide_openness_for_calls<D, C>(
    discovery: &D,
    client: &C,
    procedure: &DurableProcedureKey,
    reached: Option<&HashSet<CallSiteId>>,
    request: &mut SemanticRequest<'_>,
) -> Result<Openness, D::Error>
where
    D: LocalTransferDiscovery,
    C: LocalOpennessClient<D>,
{
    let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.openness");
    let handle = discovery.selected_procedure(procedure, request)?;
    let procedure = &handle.durable_key();
    // The ICFG engine blocks a snapshot with an unproven relation before
    // it classifies any gap (`classify_snapshot_openness`), and a gap sweep
    // cannot see the relation. The head's fact answers it from the
    // memoized partial-flow read the search already made. The head keeps
    // only the projection's status label, which does not determine a
    // `SemanticInputStatus` (an unsupported capability or an exceeded
    // budget carry data), so the status comes from the head's own
    // derivation, the file-local projection `project_partial_flows` runs,
    // on this path only. The workspace snapshot reads cross-file hooks and
    // describes a different derivation from the one that opened the
    // procedure (#10400).
    let head = client.relations_head(&handle.durable_key(), request)?;
    let relation = if !head.relations_proven() {
        let bypass = discovery.bypasses_stored_flows(&handle, request)?;
        discovery.require_outcome(&bypass, "openness projection bypass")?;
        let outcome = if bypass.available_value().copied().unwrap_or(false) {
            discovery.procedure_snapshot(&handle, &OracleCallContext::empty(), request)?
        } else {
            file_local_procedure_relations(&handle, &OracleCallContext::empty(), request)
                .map_err(|error| discovery.provider_error(error.to_string()))?
        };
        let status = SemanticInputStatus::from_outcome(&outcome);
        // A gap that lowering left because it ran out of budget reads as
        // Unproven with open coverage, and the projection's execution marker
        // cannot tell it from a member call's content gap. A larger lowering
        // budget can close it, so it is a budget stop, as ICFG
        // (`semantic_gap_quality`) and the composition provider's invocation
        // inventory already treat it.
        let budget_limited = handle
            .semantics()
            .gaps()
            .iter()
            .any(|gap| gap.kind == SemanticGapKind::ExceededBudget)
            || outcome
                .available_value()
                .is_some_and(|snapshot| snapshot.coverage() == CandidateCoverage::Truncated);
        Some((
            status,
            file_local_promotion_cause(head.outcome, status, budget_limited),
        ))
    } else {
        None
    };
    let sweep = client.openness_sweep(&handle, request)?;
    if !sweep.open && relation.is_none() {
        return Ok(Openness::Closed);
    }
    if sweep.relevant_gaps.is_empty() {
        // Preserve an unproven relation independently of gaps the workspace
        // can refine. Otherwise this is the existing capability/builtin gap.
        let status = match relation {
            Some((status, _)) => status,
            None => snapshot_status(discovery, &handle, request)?,
        };
        return Ok(Openness::Open {
            residual: Box::default(),
            residual_causes: Box::default(),
            relation_cause: relation.map(|(_, cause)| cause),
            cause: relation.map_or_else(|| status_cause(status), |(_, cause)| cause),
            blocked: None,
            status,
            reason: "a local relation, value-flow capability or builtin assumption keeps the procedure open".into(),
        });
    }
    let abort_user_code = abort_paths_run_user_code(handle.semantics());
    let mut answered: HashMap<CallSiteId, Option<IncompleteCause>> = HashMap::new();
    let mut residual: Vec<DurableCallSiteKey> = Vec::new();
    let mut residual_causes = Vec::new();
    let mut blocked: Vec<(
        brokk_bifrost_analysis::analyzer::semantic::GapKey,
        SemanticCapability,
    )> = Vec::new();
    // Whether the sweep named a gap this handle's procedure does not have.
    // Then the sweep read another interpretation of the procedure (#11842):
    // no gap can be named, and the sweep's answer cannot be trusted to be
    // closed, so the procedure stays open (#11826). The other gaps are still
    // classified, so their residual calls and causes are reported as usual.
    let mut foreign_gap = false;
    for gap_id in &sweep.relevant_gaps {
        let Some(gap) = handle.semantics().logical_gap(*gap_id) else {
            foreign_gap = true;
            continue;
        };
        if gap.base.discharge
            == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
            && client.value_obligation_accounted(&handle, *gap_id)
        {
            continue;
        }
        match classify_gap_openness(handle.semantics(), gap, abort_user_code) {
            GapOpenness::RefinementCall(call) => {
                // The frontier joins every reached certified call's cached
                // decision; unrelated sites do not affect this query. Never
                // redispatch either kind from the procedure-wide sweep.
                if reached.is_some() && handle.semantics().certified_call(call).is_some() {
                    continue;
                }
                let cause = match answered.get(&call) {
                    Some(cause) => *cause,
                    None => {
                        let completeness =
                            client.dispatch_completeness(&(procedure.clone(), call), request)?;
                        let cause = match completeness {
                            Completeness::Complete => None,
                            Completeness::Incomplete { cause, .. } => Some(cause),
                        };
                        answered.insert(call, cause);
                        cause
                    }
                };
                let key = (procedure.clone(), call);
                if let Some(cause) = cause
                    && !residual.contains(&key)
                {
                    residual.push(key);
                    residual_causes.push(cause);
                }
            }
            // The sweep is the workspace host's answer (memoized, possibly
            // under another handle of the procedure) and kept this gap open;
            // the local classification here reads only the procedure's own
            // semantics. Both apply the same value-flow test, so they agree
            // when they read the same semantics. A real run disagreed on the
            // Rust lowering's unmodeled-Drop `Calls` gap and crashed the
            // whole analysis here (#11826); why the sweep read other
            // semantics is #11842. A gap that no complete dispatch answers is
            // an unanswered gap: fail closed and name it, as a Blocked gap is
            // named.
            GapOpenness::Blocked | GapOpenness::Irrelevant | GapOpenness::Discharged => {
                blocked.push((*gap_id, gap.base.capability))
            }
        }
    }
    if residual.is_empty() && blocked.is_empty() && relation.is_none() && !foreign_gap {
        return Ok(Openness::Closed);
    }
    // Durable call keys include workspace identity. Keep the explanatory text
    // independent of the mount while the typed fields retain the exact sites.
    let reason = if foreign_gap {
        "the workspace gap sweep named a gap this procedure interpretation lacks"
    } else {
        "unproven local relations, residual calls or blocked gaps keep the procedure open"
    };
    // A blocked gap decides the diagnostic even when residual calls
    // remain: the ICFG engine's plan returns its blocked gap whenever one
    // exists in the procedure (`classify_snapshot_openness`).
    let blocked = blocked.first().map(|(gap, capability)| BlockedGap {
        gap: handle
            .logical_gap_handle(*gap)
            .expect("a blocked gap is a gap of its procedure"),
        capability: *capability,
    });
    let status = match relation {
        Some((status, _)) => status,
        None => snapshot_status(discovery, &handle, request)?,
    };
    let relation_cause = relation.map(|(_, cause)| cause);
    let cause = if relation_cause
        .iter()
        .chain(residual_causes.iter())
        .any(|cause| matches!(cause, IncompleteCause::Operational(_)))
    {
        relation_cause
            .iter()
            .chain(residual_causes.iter())
            .copied()
            .find(|cause| matches!(cause, IncompleteCause::Operational(_)))
            .expect("checked operational residual")
    } else {
        status_cause(status)
    };
    Ok(Openness::Open {
        residual: residual.into_boxed_slice(),
        residual_causes: residual_causes.into_boxed_slice(),
        relation_cause,
        cause,
        blocked,
        status,
        reason: reason.into(),
    })
}

/// The cause of an incomplete-relation promotion. Both the relations and the
/// status come from the file-local derivation of the head, which has constant
/// hooks and no nested queries, so a budget stop is the only operational
/// cause besides a cancellation or a provider error: the less stable of the
/// head's and the projection's causes wins (a cancellation, then a provider
/// error, then a budget stop, a truncated candidate set or a lowering budget
/// gap), and anything else is the procedure's content. Neither execution
/// marker is an input: the projection sets its own for a content reason on
/// every procedure with a member call.
fn file_local_promotion_cause(
    head: PartialFlowOutcome,
    status: SemanticInputStatus,
    budget_limited: bool,
) -> IncompleteCause {
    let budget = IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic));
    let projection = match status {
        SemanticInputStatus::ExceededBudget { .. } => budget,
        SemanticInputStatus::Cancelled => IncompleteCause::Operational(OperationalCause::Cancelled),
        _ if budget_limited => budget,
        _ => IncompleteCause::Content,
    };
    let head = match head {
        PartialFlowOutcome::ExceededBudget | PartialFlowOutcome::Truncated => Some(budget),
        PartialFlowOutcome::Error => Some(IncompleteCause::Operational(OperationalCause::Provider)),
        PartialFlowOutcome::Complete => None,
    };
    let causes = head.into_iter().chain([projection]);
    // Whether the promotion depends on execution is the reuse-verdict join.
    // Its two execution causes do not yet rank provider errors above budget
    // stops, so the less stable operational stop is chosen here.
    let verdict = causes
        .clone()
        .fold(ReuseVerdict::Content, |verdict, cause| {
            verdict.join(cause.reuse_verdict())
        });
    if verdict.is_content() {
        return IncompleteCause::Content;
    }
    let instability = |stop: &OperationalCause| match stop {
        OperationalCause::Budget(_) => 0,
        OperationalCause::Provider => 1,
        OperationalCause::Cancelled => 2,
    };
    causes
        .filter_map(|cause| match cause {
            IncompleteCause::Operational(stop) => Some(stop),
            IncompleteCause::Content => None,
        })
        .max_by_key(instability)
        .map(IncompleteCause::Operational)
        .expect("an execution-dependent verdict has an operational cause")
}

// Preserve the existing classification outside incomplete-relation promotion.
fn status_cause(status: SemanticInputStatus) -> IncompleteCause {
    match status {
        SemanticInputStatus::ExceededBudget { .. } => {
            IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic))
        }
        SemanticInputStatus::Cancelled => IncompleteCause::Operational(OperationalCause::Cancelled),
        _ => IncompleteCause::Content,
    }
}

/// Whether the procedure's lowering gaps or the snapshot coverage prove the
/// answer budget-limited, independent of the provider status.
pub fn snapshot_is_budget_limited(
    handle: &ProcedureHandle,
    snapshot: Option<&ValueFlowSnapshot>,
) -> bool {
    handle
        .semantics()
        .gaps()
        .iter()
        .any(|gap| gap.kind == SemanticGapKind::ExceededBudget)
        || snapshot.is_some_and(|snapshot| snapshot.coverage() == CandidateCoverage::Truncated)
}

fn classify_snapshot_status_cause(
    status: SemanticInputStatus,
    budget_limited: bool,
) -> IncompleteCause {
    let budget = IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic));
    match status {
        SemanticInputStatus::ExceededBudget { .. } => budget,
        SemanticInputStatus::Cancelled => IncompleteCause::Operational(OperationalCause::Cancelled),
        SemanticInputStatus::Complete
        | SemanticInputStatus::Ambiguous
        | SemanticInputStatus::Unknown
        | SemanticInputStatus::Unsupported { .. }
        | SemanticInputStatus::Unproven => {
            if budget_limited {
                budget
            } else {
                IncompleteCause::Content
            }
        }
    }
}

/// Exhaustive cause classification shared by flow openness and policy guard
/// discharge/memoization. Returns `None` only when `status` is `Complete` and
/// neither lowering budget gaps nor truncated coverage are present.
pub fn snapshot_incomplete_cause(
    handle: &ProcedureHandle,
    status: SemanticInputStatus,
    snapshot: Option<&ValueFlowSnapshot>,
) -> Option<IncompleteCause> {
    let budget_limited = snapshot_is_budget_limited(handle, snapshot);
    match status {
        SemanticInputStatus::Complete if !budget_limited => None,
        _ => Some(classify_snapshot_status_cause(status, budget_limited)),
    }
}

/// Read the same cached snapshot that discovery uses for local flows.
pub fn snapshot_status<D: LocalTransferDiscovery>(
    discovery: &D,
    handle: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticInputStatus, D::Error> {
    let outcome = discovery.procedure_snapshot(handle, &OracleCallContext::empty(), request)?;
    Ok(SemanticInputStatus::from_outcome(&outcome))
}

/// The workspace gap sweep, memoized only for this composition query.
pub fn openness_sweep<D: LocalTransferDiscovery>(
    discovery: &D,
    handle: &ProcedureHandle,
    execution_budget: &SemanticExecutionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ProcedureOpenness, D::Error> {
    let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.openness.sweep");
    let outcome = discovery.procedure_openness(
        handle,
        &OracleCallContext::empty(),
        &mut request.staged_with_execution_budget(execution_budget),
    )?;
    discovery.require_outcome(&outcome, "composition openness")?;
    outcome.available_value().cloned().ok_or_else(|| {
        discovery.unavailable("composition could not decide the procedure's openness".to_owned())
    })
}

/// The refinement calls that should be prefetched before dispatch.
pub fn refinement_calls(
    handle: &ProcedureHandle,
    sweep: &ProcedureOpenness,
    mut is_memoized: impl FnMut(CallSiteId) -> bool,
) -> Vec<CallSiteHandle> {
    if !sweep.open {
        return Vec::new();
    }
    let abort_user_code = abort_paths_run_user_code(handle.semantics());
    let mut calls = Vec::new();
    let mut seen = HashSet::new();
    for gap_id in &sweep.relevant_gaps {
        // A gap this handle lacks is reported by `decide_openness`, which
        // reads the same sweep; there is no call to prefetch for it.
        let Some(gap) = handle.semantics().logical_gap(*gap_id) else {
            continue;
        };
        let GapOpenness::RefinementCall(call) =
            classify_gap_openness(handle.semantics(), gap, abort_user_code)
        else {
            continue;
        };
        if seen.insert(call)
            && !is_memoized(call)
            && let Some(call) = handle.call_site_handle(call)
        {
            calls.push(call);
        }
    }
    calls
}

/// Project one raw workspace call answer into value ports and model decisions.
/// The raw answer remains available to the client for arm-level evidence.
pub fn dispatch_from_structure<D, M>(
    discovery: &D,
    models: &M,
    raw: CallStructureDispatch,
    request: &mut SemanticRequest<'_>,
) -> Result<LocalDispatch<M::Function>, D::Error>
where
    D: LocalTransferDiscovery,
    M: CallModelSource<Error = D::Error>,
{
    let CallStructureDispatch {
        handle: call_handle,
        answer,
    } = raw;
    let call = call_handle.durable_key();
    discovery.locator_procedure(&call.0, request)?;
    // Keep the exact selected caller that owns the raw dispatch's oracle arena.
    let handle = call_handle.procedure().clone();
    let direct_await =
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(
            &handle, call.1,
        );
    let result = answer.available_value();
    let status = SemanticInputStatus::from_outcome(&answer);
    let mut coverage = result.map_or_else(
        || CallSiteCoverage::unavailable(status),
        |result| CallSiteCoverage::from_dispatch(status, result),
    );
    let boundaries = result
        .map(|result| result.boundaries().into())
        .unwrap_or_default();
    let conversion = discovery.call_conversion_may_run_user_code(&call_handle, &answer, request)?;
    discovery.require_outcome(&conversion, "argument conversion effects")?;
    let conversion_open = conversion.available_value().copied().unwrap_or(true);
    let output = discovery.payload_constructor_output(&call_handle, request)?;
    let absent_variants = output
        .available_value()
        .and_then(Option::as_ref)
        .and_then(|output| {
            output
                .absent_variants
                .iter()
                .map(brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::port_of_endpoint)
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or_default();
    let mut decision = models.dispatch_model(&call_handle, &answer, &absent_variants)?;
    if let Some(Some(constructor)) = output.available_value()
        && let Some(endpoint) = &constructor.payload
        && let Some(model) = decision.model.as_mut()
    {
        let output =
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::port_of_endpoint(
                endpoint,
            )
            .expect("a constructor payload is a call-result member");
        model.endpoint_projections = true;
        for transfer in &mut model.transfers {
            transfer.output = output.clone();
            transfer.preserves_member_contents = true;
        }
    }
    if let Some(direct) = direct_await
        && awaited_output_is_withheld(&handle, direct.result)
        && let Some(model) = decision.model.as_mut()
    {
        // A model's result transfer would land at the await's resume, but no
        // model establishes what polling the returned future produces, with
        // or without a result transfer.
        model.absent_returned_variants = Box::default();
        let awaited_result = PartialFlowPort::CallResult {
            call: call.1,
            ordinal: None,
        };
        model.transfers.retain(|transfer| {
            let output = match &transfer.output {
                PartialFlowPort::Heap { root, .. } => root.as_ref(),
                output => output,
            };
            output != &awaited_result
        });
        model.completeness = Completeness::content(
            "a model does not establish the output of a directly awaited call",
        )
        .preserving_operational_cause(&model.completeness);
    }
    let continuation = if conversion_open {
        HopQuality::new(decision.continuation.proven, false)
    } else {
        decision.continuation
    };
    let mut retained_model = None;
    if let Some(mut model) = decision.model {
        assert!(!model.retains_dispatch || model.absent_returned_variants.is_empty());
        if conversion_open {
            model.completeness = Completeness::content("an argument conversion or receiver deref without a selected complete Identity summary may run user code")
                .preserving_operational_cause(&model.completeness);
        }
        if model.transfers.iter().any(|transfer| {
            matches!(
                transfer.output,
                PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. }
            ) || matches!(transfer.actual, PartialFlowPort::CallReceiver { .. })
                || (model.endpoint_projections && [&transfer.actual, &transfer.output].iter().any(|port|
                    matches!(port, PartialFlowPort::Heap { root, .. } if matches!(root.as_ref(),
                        PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. }))))
        }) {
            let snapshot =
                discovery.procedure_snapshot(&handle, &OracleCallContext::empty(), request)?;
            let index = snapshot
                .available_value()
                .map(CallStorageRelationIndex::new);
            let row = handle
                .semantics()
                .call_site(call.1)
                .expect("a modeled call belongs to its procedure");
            let mut writeback = Vec::new();
            for output in model.transfers.iter().map(|transfer| &transfer.output) {
                let output = match output {
                    PartialFlowPort::Heap { root, .. } if model.endpoint_projections => root.as_ref(),
                    output => output,
                };
                if writeback
                    .iter()
                    .any(|binding: &WritebackBinding| &binding.actual == output)
                {
                    continue;
                }
                let value = match output {
                    PartialFlowPort::CallReceiver { .. } => row.receiver,
                    PartialFlowPort::CallArgument { ordinal, .. } => row
                        .arguments
                        .get(*ordinal as usize)
                        .map(|argument| argument.value),
                    _ => continue,
                };
                let Some(actual) = value.and_then(|value| handle.value_handle(value)) else {
                    model.completeness =
                        Completeness::content("a model output has no caller storage value")
                            .preserving_operational_cause(&model.completeness);
                    continue;
                };
                let actual = CallArgumentEndpoint::Value(actual);
                let mode = match output {
                    PartialFlowPort::CallReceiver { .. } => {
                        brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::MutableReference
                    }
                    PartialFlowPort::CallArgument { .. } => {
                        brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value
                    }
                    _ => unreachable!("only receiver and argument outputs have storage"),
                };
                let sharing = snapshot.available_value().zip(index.as_ref()).map_or(
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                    |(snapshot, index)| {
                        brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                            &actual,
                            mode,
                            brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent,
                            snapshot,
                            index,
                        )
                    },
                );
                let storage = snapshot.available_value().map(|snapshot| {
                    caller_storage_locations(&actual, snapshot, ValueFlowPlanLimits::default())
                });
                let mut complete = storage.as_ref().is_some_and(|storage| storage.complete);
                let locations = storage
                    .into_iter()
                    .flat_map(|storage| storage.locations)
                    .filter(|location| location.proven_complete)
                    .map(|location| location.location)
                    .collect::<Vec<_>>();
                complete &= sharing == brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated
                    || !locations.is_empty();
                if sharing == brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown || !complete {
                    model.completeness = completeness_from_outcome(
                        &snapshot,
                        "a model output's target storage is not proven",
                    )
                    .preserving_operational_cause(&model.completeness);
                }
                writeback.push(WritebackBinding {
                    actual: output.clone(),
                    formal: output.clone(),
                    shares_storage: sharing,
                    direct_field_sharing: sharing,
                    direct_fields: Box::default(),
                    // The output is the caller's actual storage; this makes no
                    // claim that the model transfer preserves object identity.
                    conversion_preserves_identity: true,
                    proven: true,
                    complete,
                    storage: locations.into_boxed_slice(),
                });
            }
            model.writeback = writeback.into_boxed_slice();
            let mut read_ports = Vec::new();
            for transfer in &model.transfers {
                let port = match &transfer.actual {
                    port @ PartialFlowPort::CallReceiver { .. } => Some(port),
                    PartialFlowPort::Heap { root, .. }
                        if model.endpoint_projections
                            && matches!(
                                root.as_ref(),
                                PartialFlowPort::CallReceiver { .. }
                                    | PartialFlowPort::CallArgument { .. }
                            ) =>
                    {
                        Some(root.as_ref())
                    }
                    _ => None,
                };
                if let Some(port) = port
                    && !read_ports.contains(port)
                {
                    read_ports.push(port.clone());
                }
            }
            let mut receiver_reads = Vec::new();
            for port in read_ports {
                let actual =
                    call_input_value(row, &port).and_then(|value| handle.value_handle(value));
                if let Some(actual) = actual {
                    let actual = CallArgumentEndpoint::Value(actual);
                    let sharing = snapshot.available_value().zip(index.as_ref()).map_or(
                        brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                        |(snapshot, index)| {
                            brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                                &actual,
                                brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::MutableReference,
                                brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent,
                                snapshot,
                                index,
                            )
                        },
                    );
                    let storage = snapshot.available_value().map(|snapshot| {
                        if model.endpoint_projections {
                            caller_content_locations(actual.value(), snapshot, ValueFlowPlanLimits::default())
                        } else {
                            caller_storage_locations(&actual, snapshot, ValueFlowPlanLimits::default())
                        }
                    });
                    let complete = storage.as_ref().is_some_and(|storage| storage.complete);
                    let locations = storage
                        .into_iter()
                        .flat_map(|storage| storage.locations)
                        .filter(|location| location.proven_complete)
                        .map(|location| location.location)
                        .collect::<Vec<_>>();
                    if sharing == brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown
                        || !complete
                        || locations.is_empty()
                    {
                        model.completeness = completeness_from_outcome(
                            &snapshot,
                            "a model receiver input's storage is not proven",
                        )
                        .preserving_operational_cause(&model.completeness);
                    }
                    receiver_reads.push(WritebackBinding {
                        actual: port.clone(),
                        formal: port,
                        shares_storage: sharing,
                        direct_field_sharing: sharing,
                        direct_fields: Box::default(),
                        conversion_preserves_identity: true,
                        proven: true,
                        complete,
                        storage: locations.into_boxed_slice(),
                    });
                } else {
                    model.completeness =
                        Completeness::content("a model receiver input has no caller storage value")
                            .preserving_operational_cause(&model.completeness);
                }
            }
            model.receiver_reads = receiver_reads.into_boxed_slice();
        }
        if model.retains_dispatch {
            retained_model = Some(model);
        } else {
            return Ok(LocalDispatch {
                dispatch: Dispatch {
                    candidates: Vec::new(),
                    completeness: if conversion_open {
                        Completeness::content(
                            "an argument conversion or receiver deref without a selected complete Identity summary may run user code",
                        )
                    } else {
                        Completeness::Complete
                    },
                    continuation,
                    external_body_unavailable: None,
                },
                model: Some(model),
                handle: call_handle,
                status,
                coverage,
                boundaries,
            });
        }
    }
    let Some(result) = result else {
        return Ok(LocalDispatch {
            dispatch: Dispatch {
                candidates: Vec::new(),
                completeness: match answer {
                    SemanticOutcome::ExceededBudget { .. } => Completeness::operational(
                        OperationalCause::Budget(BudgetLane::Semantic),
                        "the dispatch of the call has no answer",
                    ),
                    SemanticOutcome::Cancelled { .. } => Completeness::operational(
                        OperationalCause::Cancelled,
                        "the dispatch of the call has no answer",
                    ),
                    _ => Completeness::content("the dispatch of the call has no answer"),
                },
                continuation,
                external_body_unavailable: None,
            },
            model: retained_model,
            handle: call_handle,
            status,
            coverage,
            boundaries,
        });
    };
    let mut admitted_empty_open_group = false;
    let mut completeness = dispatch_completeness(&answer, result);
    if conversion_open {
        completeness = Completeness::content("an argument conversion or receiver deref without a selected complete Identity summary may run user code")
            .preserving_operational_cause(&completeness);
    }
    let external_body_unavailable = match result.boundaries() {
        [boundary]
            if answer.is_complete()
                && result.coverage() == CandidateCoverage::Exhaustive
                && result.candidates().is_empty()
                && boundary.proof == ProofStatus::Proven
                && matches!(boundary.completeness, EvidenceCompleteness::Partial(_))
                && boundary.partial_cause
                    == Some(brokk_bifrost_analysis::analyzer::semantic::DispatchBoundaryPartialCause::ExternalBodyUnavailable) =>
        {
            boundary.unmaterialized_external_target().cloned().map(|target| {
                ExternalBodyUnavailableGap {
                    target,
                    raw_coverage: result.coverage(),
                }
            })
        }
        _ => None,
    };
    let external_body_unavailable = external_body_unavailable.filter(|_| !conversion_open);
    let mut candidates = Vec::new();
    let mut entered = Vec::new();
    let mut bindings = Vec::new();
    let snapshot_outcome =
        discovery.procedure_snapshot(&handle, &OracleCallContext::empty(), request)?;
    let snapshot_index = snapshot_outcome
        .available_value()
        .map(CallStorageRelationIndex::new);
    for candidate in result.candidates() {
        let selected = discovery.selected_procedure_handle(candidate.target(), request)?;
        let candidate =
            brokk_bifrost_analysis::analyzer::semantic::service::reseal_selected_candidate(
                candidate,
                &call_handle,
                &selected,
                brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
            )
            .map_err(|error| discovery.unavailable(error.to_string()))?;
        let candidate = &candidate;
        let callee_snapshot = discovery.procedure_snapshot(
            candidate.target(),
            &OracleCallContext::empty(),
            request,
        )?;
        let written_heap_ports = written_heap_ports(&callee_snapshot);
        let outcome = discovery.call_bindings(
            &call_handle,
            candidate,
            &OracleCallContext::empty(),
            request,
        )?;
        bindings.push(BindingCoverage::Answered {
            status: SemanticInputStatus::from_outcome(&outcome),
        });
        if candidate.target().semantics().properties().invocation
            == brokk_bifrost_analysis::analyzer::semantic::ProcedureInvocationKind::DeferredBody
            && direct_await.is_none()
        {
            // Construction names the body but cannot enter its formal, heap,
            // or return ports without an activation certificate: a direct
            // await. Keep the native binding refusal visible even when it has
            // no retained rows.
            completeness = completeness_from_outcome(
                &outcome,
                "async body caller effects remain deferred until activation",
            )
            .preserving_operational_cause(&completeness);
            continue;
        }
        // The mapping-quality check is intentionally unreachable for DeferredBody.
        // Each retained mapping becomes an actual/formal dependence edge.
        // Partial mapping or conversion evidence must travel with those
        // edges. The search checks port-level binding openness at each
        // reached call boundary.
        if outcome.available_value().is_some_and(|bindings| {
            bindings.bindings().iter().any(|binding| match binding {
                CallBinding::ArgumentGroup(group) => group.mappings().iter().any(|mapping| {
                    mapping.completeness() != &EvidenceCompleteness::Complete
                        || matches!(mapping.value().conversion(), Some(Err(_)))
                }),
                _ => false,
            })
        }) {
            completeness = completeness_from_outcome(
                &outcome,
                "a selected argument mapping has incomplete conversion or binding evidence",
            )
            .preserving_operational_cause(&completeness);
        }
        let composed = outcome
            .available_value()
            .ok_or_else(|| "the call bindings have no answer".to_owned())
            .and_then(|bindings| {
                composition_candidate(
                    &call_handle,
                    candidate.target().durable_key(),
                    bindings,
                    status_cause(SemanticInputStatus::from_outcome(&outcome)),
                    snapshot_outcome.available_value(),
                    snapshot_index.as_ref(),
                    written_heap_ports,
                )
            });
        match composed {
            Ok(mut composed) => {
                if let Some(direct) = direct_await {
                    let awaited_result = PartialFlowPort::CallResult {
                        call: call.1,
                        ordinal: None,
                    };
                    let mut ports = composed.incomplete_ports.into_vec();
                    let mut returns = composed.returns.into_vec();
                    if candidate.target().semantics().properties().invocation
                        == brokk_bifrost_analysis::analyzer::semantic::ProcedureInvocationKind::DeferredBody
                    {
                        // The awaited body returns at the resume, where this
                        // procedure's partial flow delivers its result port.
                        ports.retain(|(port, reason)| {
                            !(port == &awaited_result
                                && *reason == brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete::AwaitResumeDelivery)
                        });
                        returns.push((PartialFlowPort::NormalReturn, awaited_result));
                    } else if awaited_output_is_withheld(&handle, direct.result) {
                        // The callee returns an object whose poll the
                        // composition does not model, so its return is not
                        // the awaited output.
                        returns.retain(|(_, caller)| caller != &awaited_result);
                        ports.push((
                            awaited_result,
                            brokk_bifrost_analysis::analyzer::semantic::CallBindingPortIncomplete::OpenBinding,
                        ));
                    }
                    composed.incomplete_ports = ports.into_boxed_slice();
                    composed.returns = returns.into_boxed_slice();
                }
                admitted_empty_open_group |= brokk_bifrost_core::profiling::counters_enabled() && outcome.available_value().is_some_and(|bindings| {
                    bindings.bindings().iter().any(|binding| matches!(binding,
                        CallBinding::ArgumentGroup(group)
                            if group.coverage() == CandidateCoverage::Open && group.mappings().is_empty()))
                });
                // Boundary-member coverage only: the search asks `openness` for every visited
                // procedure afterwards, which decides the callee's undischarged gaps.
                let callee_rows = models.boundary_member_rows(&composed.procedure, request)?;
                let caller_rows =
                    models.boundary_member_rows(&call_handle.procedure().durable_key(), request)?;
                completeness = apply_boundary_member_completeness(
                    completeness,
                    callee_rows.as_deref(),
                    caller_rows.as_deref(),
                    &composed.returns,
                    |field| models.returns_field_owner(&composed.procedure, field, request),
                );
                entered.push(candidate.target().clone());
                candidates.push(composed);
            }
            Err(reason) => {
                completeness = completeness_from_outcome(&outcome, reason)
                    .preserving_operational_cause(&completeness)
            }
        }
    }
    if admitted_empty_open_group && brokk_bifrost_core::profiling::counters_enabled() {
        let semantics = call_handle.procedure().semantics();
        let call = semantics
            .call_site(call_handle.id())
            .expect("valid call handle");
        let relevant_gap = semantics.gaps().iter().any(|gap| {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::gap_impacts_value_flow(gap)
                && (gap.point == call.point
                    || matches!(gap.subject, brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::CallSite(id) if id == call.id)
                    || matches!(gap.subject, brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::Value(id) if id == call.callee || call.arguments.iter().any(|argument| argument.value == id)))
        });
        if !relevant_gap {
            brokk_bifrost_core::profile_count!(
                "taint.compose.admitted_empty_open_argument_group",
                1
            );
        }
    }
    coverage.entered = entered;
    coverage.bindings = bindings;
    Ok(LocalDispatch {
        dispatch: Dispatch {
            candidates,
            completeness,
            continuation,
            external_body_unavailable,
        },
        model: retained_model,
        handle: call_handle,
        status,
        coverage,
        boundaries,
    })
}

fn partial_flow_outcome_completeness(
    outcome: PartialFlowOutcome,
    role: &str,
) -> Option<Completeness> {
    match outcome {
        PartialFlowOutcome::ExceededBudget | PartialFlowOutcome::Truncated => {
            Some(Completeness::operational(
                OperationalCause::Budget(BudgetLane::Semantic),
                format!("{role}'s boundary-member partial flows are {outcome:?}"),
            ))
        }
        PartialFlowOutcome::Error => Some(Completeness::operational(
            OperationalCause::Provider,
            format!("{role}'s boundary-member partial flows are {outcome:?}"),
        )),
        PartialFlowOutcome::Complete => None,
    }
}

fn merge_operational_completeness(previous: Completeness, next: Completeness) -> Completeness {
    if matches!(
        previous,
        Completeness::Incomplete {
            cause: IncompleteCause::Operational(OperationalCause::Cancelled),
            ..
        }
    ) {
        previous
    } else {
        next.preserving_operational_cause(&previous)
    }
}

fn apply_boundary_member_completeness(
    mut completeness: Completeness,
    callee_rows: Option<&ProcedurePartialFlows>,
    caller_rows: Option<&ProcedurePartialFlows>,
    returns: &[(PartialFlowPort, PartialFlowPort)],
    returns_owner: impl FnMut(&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator) -> bool,
) -> Completeness {
    if let Some(operational) =
        callee_rows.and_then(|rows| partial_flow_outcome_completeness(rows.outcome, "a callee"))
    {
        completeness = merge_operational_completeness(completeness, operational);
    }
    if let Some(operational) =
        caller_rows.and_then(|rows| partial_flow_outcome_completeness(rows.outcome, "the caller"))
    {
        completeness = merge_operational_completeness(completeness, operational);
    }
    if let (Some(callee_rows), Some(caller_rows)) = (callee_rows, caller_rows)
        && (!callee_rows.relations_proven()
            || !returned_members_bound(&callee_rows.ports, caller_rows, returns, returns_owner))
    {
        completeness = Completeness::content("a callee's boundary-member coverage is incomplete")
            .preserving_operational_cause(&completeness);
    }
    completeness
}

/// Every member a callee publishes on a return must be reachable from each
/// caller use of the call result. Composition's whole-result crossing opens
/// every returned member (`returned_member_callee_ports`, #12777), so a whole
/// use of the result, through any boundary relation, reads them. Member-only
/// reads are matched path by path. Unproven caller relations may hide member
/// reads, so they need a matching caller member port; a caller member port
/// must match a member the callee publishes.
fn returned_members_bound(
    callee_ports: &[PartialFlowPort],
    caller: &ProcedurePartialFlows,
    returns: &[(PartialFlowPort, PartialFlowPort)],
    mut returns_owner: impl FnMut(&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator) -> bool,
) -> bool {
    let caller_ports = &caller.ports;
    let callee_covered = callee_ports.iter().all(|port| {
        let PartialFlowPort::Heap { root, .. } = port else {
            return true;
        };
        if !is_returned_member(port, root) {
            return true;
        }
        returns.iter().any(|(returned, result)| {
            returned == root.as_ref()
                && (caller.relations_proven()
                    || caller_ports.iter().any(|caller| {
                        bound_return_member_match(
                            caller,
                            port,
                            result,
                            returned,
                            &mut returns_owner,
                        ) == FieldMatch::Same
                    }))
        })
    });
    callee_covered
        && caller_ports.iter().all(|port| {
            let PartialFlowPort::Heap { root, .. } = port else {
                return true;
            };
            if !matches!(root.as_ref(), PartialFlowPort::CallResult { .. })
                || !returns.iter().any(|(_, result)| result == root.as_ref())
            {
                return true;
            }
            returns
                .iter()
                .filter(|(_, result)| result == root.as_ref())
                .all(|(returned, result)| {
                    callee_ports.iter().any(|callee_port| {
                        bound_return_member_match(
                            port,
                            callee_port,
                            result,
                            returned,
                            &mut returns_owner,
                        ) == FieldMatch::Same
                    })
                })
        })
}

/// Read the published local flows for one canonical procedure.
pub fn stored_partial_flows<D: LocalTransferDiscovery>(
    discovery: &D,
    handle: &ProcedureHandle,
) -> Result<Option<ProcedurePartialFlows>, D::Error> {
    discovery
        .workspace()
        .stored_partial_flows(handle)
        .map_err(|error| discovery.provider_error(error.to_string()))
}

/// Reproject one procedure when its published rows cannot answer the query.
pub fn project_partial_flows<D: LocalTransferDiscovery>(
    discovery: &D,
    handle: &ProcedureHandle,
    execution_budget: &SemanticExecutionBudget,
    request: &mut SemanticRequest<'_>,
) -> Result<ProcedurePartialFlows, D::Error> {
    let mut fixpoint_request = request.staged_with_execution_budget(execution_budget);
    let outcome =
        file_local_procedure_relations(handle, &OracleCallContext::empty(), &mut fixpoint_request)
            .map_err(|error| discovery.provider_error(error.to_string()))?;
    discovery.require_outcome(&outcome, "composition partial flows")?;
    let snapshot = outcome.available_value().ok_or_else(|| {
        discovery.unavailable("composition could not project the procedure's relations".to_owned())
    })?;
    Ok(compute_partial_flows(
        handle,
        snapshot,
        &mut fixpoint_request,
    ))
}

/// The semantic calls at one source range. One range can name several calls.
pub fn matching_calls<D: LocalTransferDiscovery>(
    discovery: &D,
    caller: &Arc<SemanticArtifact>,
    range: (usize, usize),
    request: &mut SemanticRequest<'_>,
) -> Result<Vec<(ProcedureHandle, CallSiteHandle)>, D::Error> {
    let mut matched = Vec::new();
    for procedure in caller.procedures() {
        // Enumerate structural procedure IDs, then inspect only the selected body.
        let base = caller
            .procedure_handle(procedure.id())
            .expect("enumerated procedure");
        let handle = discovery.selected_procedure_handle(&base, request)?;
        let procedure = handle.semantics();
        for row in procedure.call_sites() {
            let Some(mapping) = procedure.source_mapping(row.source) else {
                continue;
            };
            let span = mapping.locator.anchor().span();
            if (span.start_byte() as usize, span.end_byte() as usize) != range {
                continue;
            }
            if let Some(call) = handle.call_site_handle(row.id) {
                matched.push((handle.clone(), call));
            }
        }
    }
    Ok(matched)
}

/// Call inputs and the singular result and thrown output used by the ICFG fallback.
pub fn fallback_ports(row: &SemanticCallSite) -> FallbackPorts {
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    for (port, _) in call_port_values(row) {
        match port {
            PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. } => {
                inputs.push(port);
            }
            PartialFlowPort::CallResult { ordinal: None, .. }
            | PartialFlowPort::CallThrown { .. } => outputs.push(port),
            PartialFlowPort::CallResult {
                ordinal: Some(_), ..
            } => {}
            _ => unreachable!("call_port_values yields only call ports"),
        }
    }
    FallbackPorts {
        inputs: inputs.into_boxed_slice(),
        outputs: outputs.into_boxed_slice(),
    }
}

/// One dispatch candidate as the composition reads it: each binding of the
/// candidate, mapped from the call's value to its call port and from the
/// callee's formal or return to its port. A binding whose value is not a
/// port of the call, or that binds a location rather than a value, has no
/// port and makes the candidate unusable; the error names why.
pub fn composition_candidate(
    call: &CallSiteHandle,
    callee: DurableProcedureKey,
    bindings: &CallBindings,
    binding_cause: IncompleteCause,
    snapshot: Option<&brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot>,
    snapshot_index: Option<&CallStorageRelationIndex>,
    written_heap_ports: Option<Box<[PartialFlowPort]>>,
) -> Result<ComposeCandidate, String> {
    let call_id = call.id();
    let row = call
        .procedure()
        .semantics()
        .call_site(call_id)
        .ok_or("the call is not a call of its procedure")?;
    let mut arguments = Vec::new();
    let mut implicit_receiver = false;
    let mut writeback = Vec::new();
    let mut returns = Vec::new();
    let mut incomplete_ports = Vec::new();
    use brokk_bifrost_analysis::analyzer::semantic::CallBindingPort;
    // Each inventory is already validated by its owning procedure. Project all
    // call and formal ports through the same disposition accessor.
    enum BoundaryPort {
        Formal(ProcedurePortHandle),
        Call(PartialFlowPort, ValueId),
    }
    let ports = ProcedurePortHandle::inputs(bindings.callee())
        .map(BoundaryPort::Formal)
        .chain(
            call_port_values(row)
                .into_iter()
                .map(|(port, value)| BoundaryPort::Call(port, value)),
        );
    for port in ports {
        let (port, reason) = match port {
            BoundaryPort::Formal(formal) => {
                let reason = bindings.port_incomplete(CallBindingPort::Formal(&formal));
                (formal_port(&formal)?, reason)
            }
            BoundaryPort::Call(port, value) => {
                let handle = call
                    .procedure()
                    .value_handle(value)
                    .ok_or("the call port is not a value of its procedure")?;
                let boundary = match port {
                    PartialFlowPort::CallReceiver { .. } | PartialFlowPort::CallArgument { .. } => {
                        CallBindingPort::Actual(&handle)
                    }
                    PartialFlowPort::CallResult { .. } | PartialFlowPort::CallThrown { .. } => {
                        CallBindingPort::Result(&handle)
                    }
                    _ => unreachable!("call_port_values yields only call ports"),
                };
                (port, bindings.port_incomplete(boundary))
            }
        };
        if let Some(reason) = reason {
            incomplete_ports.push((port, reason));
        }
    }
    let mut direct_fields_by_formal = HashMap::new();
    for binding in bindings.bindings() {
        match binding {
            CallBinding::Receiver { actual, formal, .. } => {
                let actual_port = PartialFlowPort::CallReceiver { call: call_id };
                implicit_receiver = row.receiver != Some(actual.id());
                let formal_port = formal_port(formal)?;
                let receiver = CallArgumentEndpoint::Value(actual.clone());
                let preparation = bindings.candidate().member_receiver_preparation();
                // Direct calls can lack a member-selection preparation row.
                // An exact aggregate copy still supplies the receiver's
                // contents while isolating its storage from the caller.
                let copied_receiver = snapshot.is_some_and(|snapshot| {
                    let actual_endpoint = ValueFlowEndpoint::for_value(actual.clone());
                    snapshot.relations().iter().any(|relation| {
                        relation.target == actual_endpoint
                            && relation.transfer.is_some_and(|transfer| {
                                transfer.kind
                                    == brokk_bifrost_analysis::analyzer::semantic::TransferKind::AggregateCopy
                            })
                            && relation.proof == ProofStatus::Proven
                            && relation.completeness == EvidenceCompleteness::Complete
                    })
                });
                let preserves_identity = !copied_receiver
                    && !matches!(
                        preparation,
                        Some(
                            brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyValue
                                | brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyPointee
                        )
                    );
                let mode =
                    brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::MutableReference;
                let sharing = if preserves_identity {
                    snapshot.zip(snapshot_index).map_or(
                        brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                        |(snapshot, index)| {
                            brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                                &receiver,
                                mode,
                                brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent,
                                snapshot,
                                index,
                            )
                        },
                    )
                } else {
                    brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Isolated
                };
                let storage = snapshot.map(|snapshot| {
                    if copied_receiver
                        || preparation
                            == Some(brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyValue)
                    {
                        // A copied receiver reads the caller's fields, but its
                        // writes remain isolated by `sharing` below.
                        caller_content_locations(actual, snapshot, ValueFlowPlanLimits::default())
                    } else {
                        caller_storage_locations(
                            &receiver,
                            snapshot,
                            ValueFlowPlanLimits::default(),
                        )
                    }
                });
                let storage_complete = storage.as_ref().is_some_and(|storage| storage.complete);
                let storage_locations = storage
                    .into_iter()
                    .flat_map(|storage| storage.locations)
                    .filter(|location| location.proven_complete)
                    .map(|location| location.location)
                    .collect::<Vec<_>>();
                writeback.push(WritebackBinding {
                    actual: actual_port.clone(),
                    formal: formal_port.clone(),
                    shares_storage: sharing,
                    direct_field_sharing: sharing,
                    direct_fields:
                        brokk_bifrost_analysis::analyzer::semantic::direct_formal_store_fields(
                            bindings.callee(),
                            &formal_port,
                        ),
                    conversion_preserves_identity: preserves_identity,
                    proven: *bindings.candidate().proof() == ProofStatus::Proven
                        && bindings.coverage() == CandidateCoverage::Exhaustive
                        && !bindings.context().was_truncated(),
                    complete: *bindings.candidate().completeness()
                        == EvidenceCompleteness::Complete
                        && bindings.coverage() == CandidateCoverage::Exhaustive
                        && storage_complete
                        && !bindings.context().was_truncated(),
                    storage: storage_locations.into_boxed_slice(),
                });
                arguments.push((actual_port, formal_port));
            }
            CallBinding::ArgumentGroup(group) => {
                for mapping in group.mappings() {
                    let proof = mapping.proof() == &ProofStatus::Proven;
                    let complete = group.coverage() == CandidateCoverage::Exhaustive
                        && mapping.completeness() == &EvidenceCompleteness::Complete;
                    let mapping = mapping.value();
                    let actual = match mapping.actual() {
                        CallArgumentEndpoint::Value(value) => value.id(),
                        CallArgumentEndpoint::Location { .. } => {
                            return Err("an argument binds a location, not a value".to_owned());
                        }
                    };
                    let actual_port = actual_port(row, call_id, actual)?;
                    let formal_port = formal_port(mapping.formal())?;
                    let storage = snapshot.map(|snapshot| {
                        caller_storage_locations(
                            mapping.actual(),
                            snapshot,
                            ValueFlowPlanLimits::default(),
                        )
                    });
                    let storage_complete = storage.as_ref().is_some_and(|storage| storage.complete);
                    let storage_locations = storage
                        .into_iter()
                        .flat_map(|storage| storage.locations)
                        .filter(|location| location.proven_complete)
                        .map(|location| location.location)
                        .collect::<Vec<_>>();
                    writeback.push(WritebackBinding {
                        actual: actual_port.clone(),
                        formal: formal_port.clone(),
                        shares_storage: snapshot.zip(snapshot_index).map_or(
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                            |(snapshot, index)| {
                            brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                                mapping.actual(), mapping.mode(), brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::MayTraverseReferent, snapshot, index,
                            )
                        }),
                        direct_field_sharing: snapshot.zip(snapshot_index).map_or(
                            brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Unknown,
                            |(snapshot, index)| {
                                brokk_bifrost_analysis::analyzer::semantic::argument_shares_storage_with_formal(
                                    mapping.actual(), mapping.mode(), brokk_bifrost_analysis::analyzer::semantic::CallWrittenMember::DirectField, snapshot, index,
                                )
                            },
                        ),
                        direct_fields: direct_fields_by_formal
                            .entry(formal_port.clone())
                            .or_insert_with(|| brokk_bifrost_analysis::analyzer::semantic::direct_formal_store_fields(bindings.callee(), &formal_port))
                            .clone(),
                        conversion_preserves_identity: mapping.preserves_reference_identity(),
                        proven: proof,
                        complete: complete && storage_complete,
                        storage: storage_locations.into_boxed_slice(),
                    });
                    arguments.push((actual_port, formal_port));
                }
            }
            CallBinding::ImplicitArgument { .. } => {
                return Err("an implicit argument has no call port".to_owned());
            }
            CallBinding::NormalReturn { formal, result, .. } => returns.push((
                return_port(formal)?,
                result_port(row, call_id, result.id())?,
            )),
            CallBinding::ExceptionalReturn { formal, result, .. } => returns.push((
                return_port(formal)?,
                thrown_port(row, call_id, result.id())?,
            )),
        }
    }
    Ok(ComposeCandidate {
        procedure: callee,
        binding_cause,
        incomplete_ports: incomplete_ports.into_boxed_slice(),
        written_heap_ports,
        arguments: arguments.into_boxed_slice(),
        implicit_receiver,
        writeback: writeback.into_boxed_slice(),
        returns: returns.into_boxed_slice(),
    })
}

/// The ownership-transfer proof shared by call handoffs and object bypasses.
#[doc(hidden)]
pub fn moved_into_call(
    procedure: &ProcedureHandle,
    call: &SemanticCallSite,
    value: ValueId,
) -> bool {
    procedure.semantics().move_outs().iter().any(|moved| {
        moved.point == call.point
            && moved.target_value == value
            && moved.state_after
                == brokk_bifrost_analysis::analyzer::semantic::MoveOutState::Uninitialized
    })
}

/// Project object-continuity evidence for a selected candidate only when a
/// stateful client asks. Each handoff indexes `candidate.arguments`, so the
/// taint candidate and its writeback path keep their existing shape.
pub fn project_call_handoffs(
    call: &CallSiteHandle,
    bindings: &CallBindings,
    candidate: &ComposeCandidate,
    reference_certified: &HashSet<ValueId>,
    receiver_continuity_certified: CallObjectContinuity,
) -> Result<Box<[CallHandoffBinding]>, String> {
    let CandidateLocalCallHandoffs { mut handoffs } = project_candidate_local_call_handoffs(
        call,
        bindings,
        candidate,
        reference_certified,
        receiver_continuity_certified,
    )?;
    let selection = HopQuality::new(
        matches!(bindings.candidate().proof(), ProofStatus::Proven),
        matches!(
            bindings.candidate().completeness(),
            EvidenceCompleteness::Complete
        ),
    );
    for handoff in &mut handoffs {
        handoff.quality = handoff.quality.conjoin(selection);
    }
    Ok(handoffs)
}

/// Project one arm of a sealed dispatch family whose every arm the caller
/// composes for the same subject (#11296). The arm keeps its own Unproven
/// selection proof, so a violation through it stays a possible witness; the
/// family accounts for the selection-induced incompleteness of the arm.
pub fn project_family_arm_handoffs(
    call: &CallSiteHandle,
    bindings: &CallBindings,
    candidate: &ComposeCandidate,
    reference_certified: &HashSet<ValueId>,
    receiver_continuity_certified: CallObjectContinuity,
    family: &brokk_bifrost_analysis::analyzer::semantic::DispatchFamilyEvidence,
) -> Result<Box<[CallHandoffBinding]>, String> {
    assert!(
        family.inputs().iter().any(|input| matches!(
            input.body(),
            brokk_bifrost_analysis::analyzer::semantic::DispatchFamilyMemberBody::Materialized(body)
                if body == bindings.candidate().target()
        )),
        "a family arm handoff names a materialized member of its family"
    );
    let CandidateLocalCallHandoffs { mut handoffs } = project_candidate_local_call_handoffs(
        call,
        bindings,
        candidate,
        reference_certified,
        receiver_continuity_certified,
    )?;
    let selection = HopQuality::new(
        matches!(bindings.candidate().proof(), ProofStatus::Proven),
        true,
    );
    for handoff in &mut handoffs {
        handoff.quality = handoff.quality.conjoin(selection);
    }
    Ok(handoffs)
}

/// Conditional actual/formal transport, before runtime selection evidence.
/// This private carrier is not authority that its candidate executes.
struct CandidateLocalCallHandoffs {
    handoffs: Box<[CallHandoffBinding]>,
}

fn project_candidate_local_call_handoffs(
    call: &CallSiteHandle,
    bindings: &CallBindings,
    candidate: &ComposeCandidate,
    reference_certified: &HashSet<ValueId>,
    receiver_continuity_certified: CallObjectContinuity,
) -> Result<CandidateLocalCallHandoffs, String> {
    let row = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .ok_or("the call is not a call of its procedure")?;
    if bindings.call() != call || candidate.procedure != bindings.callee().durable_key() {
        return Err("handoff candidate does not match its call binding".into());
    }
    let moved_into_call = |value: ValueId| moved_into_call(call.procedure(), row, value);
    let mut handoffs = Vec::new();
    let mut index = 0;
    for binding in bindings.bindings() {
        let entries: Vec<_> = match binding {
            CallBinding::Receiver {
                relation,
                actual,
                formal,
            } => {
                let continuity = if matches!(
                    bindings.candidate().receiver_owner_relation(),
                    brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Promoted
                        | brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::Unknown
                ) {
                    CallObjectContinuity::Unknown
                } else if receiver_continuity_certified.is_exact() {
                    receiver_continuity_certified
                } else if bindings.candidate().receiver_owner_relation()
                    == brokk_bifrost_analysis::analyzer::semantic::ReceiverOwnerRelation::NotApplicable
                    && call
                        .procedure()
                        .semantics()
                        .value(actual.id())
                        .is_some_and(|value| {
                            value.kind == brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Address
                        })
                {
                    CallObjectContinuity::Reference
                } else if !brokk_bifrost_analysis::analyzer::languages::language_support(
                    call.procedure().artifact().key().language().language(),
                )
                .is_some_and(|support| support.requires_selected_receiver_witness())
                    && moved_into_call(actual.id())
                {
                    CallObjectContinuity::Move
                } else {
                    CallObjectContinuity::Unknown
                };
                vec![(
                    PartialFlowPort::CallReceiver { call: call.id() },
                    formal_port(formal)?,
                    continuity,
                    HopQuality::new(
                        relation.record().is_proven(),
                        relation.record().is_complete(),
                    ),
                )]
            }
            CallBinding::ArgumentGroup(group) => group
                .mappings()
                .iter()
                .map(|mapping| {
                    let value = mapping.value();
                    let actual = value.actual().value().id();
                    let continuity =
                        match value.mode() {
                            brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::SharedReference
                            | brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::MutableReference
                            | brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::InputOutputReference => {
                                CallObjectContinuity::Reference
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value
                                if reference_certified.contains(&actual) =>
                            {
                                CallObjectContinuity::Reference
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value
                                if moved_into_call(actual) =>
                            {
                                CallObjectContinuity::Move
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value
                                if candidate.writeback.iter().any(|writeback| {
                                    writeback.actual
                                        == actual_port(row, call.id(), actual)
                                            .expect("a bound actual has a call port")
                                        && writeback.formal
                                            == formal_port(value.formal())
                                                .expect("a bound formal has a port")
                                        && writeback.shares_storage
                                            == brokk_bifrost_analysis::analyzer::semantic::CallStorageSharing::Shares
                                        && writeback.conversion_preserves_identity
                                        && writeback.proven
                                        && writeback.complete
                                }) =>
                            {
                                CallObjectContinuity::Reference
                            }
                            brokk_bifrost_analysis::analyzer::semantic::CallPassingMode::Value
                                if call.procedure().semantics().value(actual).is_some_and(
                                    |row| {
                                        row.kind
                                            == brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Address
                                    },
                                ) =>
                            {
                                CallObjectContinuity::Reference
                            }
                            _ => CallObjectContinuity::Unknown,
                        };
                    Ok((
                        actual_port(row, call.id(), actual)?,
                        formal_port(value.formal())?,
                        continuity,
                        HopQuality::new(
                            group.closure_relation().record().is_proven()
                                && mapping.proof() == &ProofStatus::Proven
                                && value.preserves_reference_identity(),
                            group.coverage().is_exhaustive()
                                && group.closure_relation().record().is_complete()
                                && mapping.completeness() == &EvidenceCompleteness::Complete,
                        ),
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?,
            _ => Vec::new(),
        };
        for (actual, formal, continuity, quality) in entries {
            if candidate
                .arguments
                .get(index)
                .is_none_or(|(bound_actual, bound_formal)| {
                    bound_actual != &actual || bound_formal != &formal
                })
            {
                return Err("handoff binding differs from the selected candidate".into());
            }
            let quality = quality.conjoin(HopQuality::from_uncertain(
                !bindings.coverage().is_exhaustive()
                    || bindings.context().was_truncated()
                    || candidate
                        .arguments
                        .iter()
                        .filter(|(_, bound)| bound == &formal)
                        .count()
                        != 1,
            ));
            for (exit, continuation) in [
                (CallHandoffExit::Normal, row.normal_continuation),
                (CallHandoffExit::Exceptional, row.exceptional_continuation),
            ] {
                if continuation.target().is_some() {
                    handoffs.push(CallHandoffBinding {
                        argument_index: index,
                        exit,
                        continuity,
                        quality,
                    });
                }
            }
            index += 1;
        }
    }
    if index != candidate.arguments.len() {
        return Err("handoff binding does not cover candidate arguments".into());
    }
    Ok(CandidateLocalCallHandoffs {
        handoffs: handoffs.into_boxed_slice(),
    })
}

fn actual_port(
    row: &SemanticCallSite,
    call: brokk_bifrost_analysis::analyzer::semantic::CallSiteId,
    value: ValueId,
) -> Result<PartialFlowPort, String> {
    if row.receiver == Some(value) {
        return Ok(PartialFlowPort::CallReceiver { call });
    }
    row.arguments
        .iter()
        .position(|argument| argument.value == value)
        .map(|ordinal| PartialFlowPort::CallArgument {
            call,
            ordinal: u32::try_from(ordinal).expect("a call's argument count fits u32"),
        })
        .ok_or_else(|| "a bound actual is not a receiver or argument of the call".to_owned())
}

/// Whether the lowering withholds the value an await resumes with until a
/// certified activation produces it. Only a lazy body entered through a
/// direct await is that activation.
fn awaited_output_is_withheld(handle: &ProcedureHandle, result: ValueId) -> bool {
    handle.semantics().logical_gaps().any(|gap| {
        gap.base.discharge
            == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
            && gap.subject()
                == brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::Value(result)
    })
}

pub fn result_port(
    row: &SemanticCallSite,
    call: brokk_bifrost_analysis::analyzer::semantic::CallSiteId,
    value: ValueId,
) -> Result<PartialFlowPort, String> {
    if row.result == Some(value) {
        return Ok(PartialFlowPort::CallResult {
            call,
            ordinal: None,
        });
    }
    row.normal_results
        .iter()
        .position(|&result| result == value)
        .map(|ordinal| PartialFlowPort::CallResult {
            call,
            ordinal: Some(u32::try_from(ordinal).expect("a call's result count fits u32")),
        })
        .ok_or_else(|| "a bound result is not a result of the call".to_owned())
}

fn thrown_port(
    row: &SemanticCallSite,
    call: brokk_bifrost_analysis::analyzer::semantic::CallSiteId,
    value: ValueId,
) -> Result<PartialFlowPort, String> {
    if row.thrown == Some(value) {
        return Ok(PartialFlowPort::CallThrown { call });
    }
    Err("a bound thrown value is not the thrown value of the call".to_owned())
}

/// The callee's input port (receiver or parameter) of a formal.
fn formal_port(formal: &ProcedurePortHandle) -> Result<PartialFlowPort, String> {
    match formal.kind() {
        ProcedurePortKind::Receiver => Ok(PartialFlowPort::Receiver),
        ProcedurePortKind::Parameter { ordinal } => Ok(PartialFlowPort::Parameter { ordinal }),
        _ => Err("a formal is not an input port".to_owned()),
    }
}

/// The callee's return port of a formal.
fn return_port(formal: &ProcedurePortHandle) -> Result<PartialFlowPort, String> {
    match formal.kind() {
        ProcedurePortKind::NormalReturn => Ok(PartialFlowPort::NormalReturn),
        ProcedurePortKind::IndexedNormalReturn { ordinal } => {
            Ok(PartialFlowPort::IndexedNormalReturn { ordinal })
        }
        ProcedurePortKind::ExceptionalReturn => Ok(PartialFlowPort::ExceptionalReturn),
        _ => Err("a return formal is not a return port".to_owned()),
    }
}

/// Whether a dispatch answer covers every candidate and all boundaries are certain.
pub fn dispatch_completeness(
    answer: &SemanticOutcome<DispatchResult>,
    result: &DispatchResult,
) -> Completeness {
    match answer {
        SemanticOutcome::ExceededBudget { .. } => {
            return Completeness::operational(
                OperationalCause::Budget(BudgetLane::Semantic),
                "the dispatch answer is not complete",
            );
        }
        SemanticOutcome::Cancelled { .. } => {
            return Completeness::operational(
                OperationalCause::Cancelled,
                "the dispatch answer is not complete",
            );
        }
        SemanticOutcome::Complete { .. } => {}
        _ => {
            use brokk_bifrost_analysis::analyzer::semantic::{
                DispatchBoundaryKind, DispatchBoundaryPartialCause,
            };
            // A target whose file could not be lowered names that file.
            let provider_stop = result.boundaries().iter().find_map(|boundary| {
                match (&boundary.kind, boundary.partial_cause, &boundary.completeness) {
                    (
                        DispatchBoundaryKind::Unmaterialized(_),
                        Some(DispatchBoundaryPartialCause::Execution(
                            brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider,
                        )),
                        EvidenceCompleteness::Partial(reason),
                    ) => Some(reason.clone()),
                    _ => None,
                }
            });
            return match provider_stop {
                Some(reason) => Completeness::operational(OperationalCause::Provider, reason),
                None => content_incomplete("the dispatch answer is not complete".to_owned()),
            };
        }
    }
    match result.coverage() {
        CandidateCoverage::Exhaustive => {}
        // The provider reached a finite bound and omitted candidates: a larger
        // bound can change the answer, so this is a budget stop, not content.
        CandidateCoverage::Truncated => {
            return Completeness::operational(
                OperationalCause::Budget(BudgetLane::Semantic),
                "the dispatch candidates were truncated at a bound",
            );
        }
        CandidateCoverage::Open => {
            return content_incomplete("the dispatch coverage is Open".to_owned());
        }
    }
    if result.boundaries().iter().any(|boundary| {
        boundary.proof != ProofStatus::Proven
            || boundary.completeness != EvidenceCompleteness::Complete
    }) {
        return content_incomplete(
            "the dispatch leaves a boundary that is not proven and complete".to_owned(),
        );
    }
    Completeness::Complete
}

fn content_incomplete(reason: impl Into<Box<str>>) -> Completeness {
    Completeness::content(reason)
}

fn completeness_from_outcome<T>(
    answer: &SemanticOutcome<T>,
    reason: impl Into<Box<str>>,
) -> Completeness {
    match answer {
        SemanticOutcome::ExceededBudget { .. } => {
            Completeness::operational(OperationalCause::Budget(BudgetLane::Semantic), reason)
        }
        SemanticOutcome::Cancelled { .. } => {
            Completeness::operational(OperationalCause::Cancelled, reason)
        }
        _ => Completeness::content(reason),
    }
}

/// Isolation may use a producer's value only when its entire outcome is complete.
fn isolation_complete_value<T>(outcome: &SemanticOutcome<T>) -> Option<&T> {
    match outcome {
        SemanticOutcome::Complete { value, .. } => Some(value),
        _ => None,
    }
}

pub fn callers<D, M>(
    discovery: &D,
    models: &M,
    procedure: &DurableProcedureKey,
    max_callers_per_procedure: usize,
    execution_budget: &SemanticExecutionBudget,
    excluded_callers: &std::cell::RefCell<
        Vec<(
            brokk_bifrost_analysis::analyzer::ProjectFile,
            brokk_bifrost_analysis::analyzer::Range,
        )>,
    >,
    request: &mut SemanticRequest<'_>,
) -> Result<crate::taint::compose::Callers, D::Error>
where
    D: LocalTransferDiscovery,
    M: CallModelSource<Error = D::Error>,
{
    callers_with_coverage(
        discovery,
        |call, answer| CallModelSource::covers_caller_candidate(models, call, answer),
        procedure,
        max_callers_per_procedure,
        execution_budget,
        excluded_callers,
        request,
    )
}

/// Request-local exact callable declarations for one selected file. A match is
/// unique only after every placed callable declaration has been examined.
#[doc(hidden)]
pub struct CallerDeclarationLookup<'a> {
    workspace: &'a WorkspaceAnalyzer,
    file: brokk_bifrost_analysis::analyzer::ProjectFile,
    entries: HashMap<(usize, usize), CallerDeclarationMatch>,
    procedures: HashMap<DurableProcedureKey, (usize, usize)>,
    _reservation: brokk_bifrost_core::execution_memory_budget::MemoryReservation,
}

#[derive(Clone)]
enum CallerDeclarationMatch {
    Missing,
    Unique(brokk_bifrost_analysis::analyzer::CodeUnit),
    Ambiguous,
}

fn record_caller_declaration_match(
    entry: &mut CallerDeclarationMatch,
    declaration: &brokk_bifrost_analysis::analyzer::CodeUnit,
    reservation: &mut brokk_bifrost_core::execution_memory_budget::MemoryReservation,
) -> Result<(), CallerDeclarationLookupStop> {
    match entry {
        CallerDeclarationMatch::Missing => {
            reservation
                .reserve(declaration.allocated_bytes())
                .map_err(|_| CallerDeclarationLookupStop::Budget)?;
            *entry = CallerDeclarationMatch::Unique(declaration.clone());
        }
        CallerDeclarationMatch::Unique(previous) if previous != declaration => {
            *entry = CallerDeclarationMatch::Ambiguous;
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum CallerDeclarationLookupStop {
    Budget,
    Cancelled,
}

impl<'a> CallerDeclarationLookup<'a> {
    /// Scan the analyzer's existing `declarations(file)` producer once. The
    /// producer's file-set temporary and each callable's range temporary
    /// predate this lookup; retained matches and newly traversed rows are
    /// charged here. The original range producer preserves snapshot precedence.
    pub fn build(
        workspace: &'a WorkspaceAnalyzer,
        file: brokk_bifrost_analysis::analyzer::ProjectFile,
        procedures: &[(DurableProcedureKey, (usize, usize))],
        memory: &Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
        execution: &SemanticExecutionBudget,
        cancellation: &brokk_bifrost_analysis::CancellationToken,
    ) -> Result<Self, CallerDeclarationLookupStop> {
        use brokk_bifrost_core::allocation_size::{conservative_heap_bytes, hash_table_heap_bytes};
        // A declaration with more ranges than this cannot be certified by this
        // optional proof; the answer remains Unknown.
        const MAX_RANGES: usize = 4096;
        let capacity = procedures
            .len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(3))
            .ok_or(CallerDeclarationLookupStop::Budget)?;
        let bytes = hash_table_heap_bytes(
            capacity,
            std::mem::size_of::<((usize, usize), CallerDeclarationMatch)>(),
        )
        .saturating_add(hash_table_heap_bytes(
            capacity,
            std::mem::size_of::<(DurableProcedureKey, (usize, usize))>(),
        ))
        .saturating_add(procedures.iter().fold(0usize, |bytes, (key, _)| {
            bytes
                .saturating_add(conservative_heap_bytes(key.0.path().as_str().len()))
                .saturating_add(conservative_heap_bytes(key.0.adapter().name().len()))
        }));
        let mut reservation = memory
            .try_reserve(bytes)
            .map_err(|_| CallerDeclarationLookupStop::Budget)?;
        let mut entries = HashMap::with_capacity(procedures.len());
        let mut allowed = HashMap::with_capacity(procedures.len());
        for (key, span) in procedures {
            if !execution.charge_traversal(1) {
                return Err(CallerDeclarationLookupStop::Budget);
            }
            entries.insert(*span, CallerDeclarationMatch::Missing);
            allowed.insert(key.clone(), *span);
        }
        let analyzer = workspace.analyzer();
        if cancellation.is_cancelled() {
            return Err(CallerDeclarationLookupStop::Cancelled);
        }
        for declaration in analyzer.declarations(&file) {
            if cancellation.is_cancelled() {
                return Err(CallerDeclarationLookupStop::Cancelled);
            }
            if !execution.charge_traversal(1) {
                return Err(CallerDeclarationLookupStop::Budget);
            }
            if !declaration.is_callable() {
                continue;
            }
            let ranges = analyzer.ranges(&declaration);
            if cancellation.is_cancelled() {
                return Err(CallerDeclarationLookupStop::Cancelled);
            }
            if ranges.len() > MAX_RANGES || !execution.charge_traversal(ranges.len()) {
                return Err(CallerDeclarationLookupStop::Budget);
            }
            for range in ranges {
                let Some(entry) = entries.get_mut(&(range.start_byte, range.end_byte)) else {
                    continue;
                };
                record_caller_declaration_match(entry, &declaration, &mut reservation)?;
            }
        }
        if cancellation.is_cancelled() {
            return Err(CallerDeclarationLookupStop::Cancelled);
        }
        Ok(Self {
            workspace,
            file,
            entries,
            procedures: allowed,
            _reservation: reservation,
        })
    }

    fn unique(&self, span: (usize, usize)) -> Option<brokk_bifrost_analysis::analyzer::CodeUnit> {
        match self.entries.get(&span) {
            Some(CallerDeclarationMatch::Unique(unit)) => Some(unit.clone()),
            _ => None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn callers_with_coverage<D, F>(
    discovery: &D,
    covers_candidate: F,
    procedure: &DurableProcedureKey,
    max_callers_per_procedure: usize,
    execution_budget: &SemanticExecutionBudget,
    excluded_callers: &std::cell::RefCell<
        Vec<(
            brokk_bifrost_analysis::analyzer::ProjectFile,
            brokk_bifrost_analysis::analyzer::Range,
        )>,
    >,
    request: &mut SemanticRequest<'_>,
) -> Result<crate::taint::compose::Callers, D::Error>
where
    D: LocalTransferDiscovery,
    F: FnMut(&CallSiteHandle, &SemanticOutcome<DispatchResult>) -> Result<bool, D::Error>,
{
    callers_with_coverage_impl(
        discovery,
        covers_candidate,
        procedure,
        max_callers_per_procedure,
        execution_budget,
        excluded_callers,
        None,
        request,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn callers_with_prepared_declarations<D, F>(
    discovery: &D,
    covers_candidate: F,
    procedure: &DurableProcedureKey,
    max_callers_per_procedure: usize,
    execution_budget: &SemanticExecutionBudget,
    excluded_callers: &std::cell::RefCell<
        Vec<(
            brokk_bifrost_analysis::analyzer::ProjectFile,
            brokk_bifrost_analysis::analyzer::Range,
        )>,
    >,
    lookup: &CallerDeclarationLookup<'_>,
    request: &mut SemanticRequest<'_>,
) -> Result<crate::taint::compose::Callers, D::Error>
where
    D: LocalTransferDiscovery,
    F: FnMut(&CallSiteHandle, &SemanticOutcome<DispatchResult>) -> Result<bool, D::Error>,
{
    callers_with_coverage_impl(
        discovery,
        covers_candidate,
        procedure,
        max_callers_per_procedure,
        execution_budget,
        excluded_callers,
        Some(lookup),
        request,
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
fn callers_with_coverage_impl<D, F>(
    discovery: &D,
    mut covers_candidate: F,
    procedure: &DurableProcedureKey,
    max_callers_per_procedure: usize,
    execution_budget: &SemanticExecutionBudget,
    excluded_callers: &std::cell::RefCell<
        Vec<(
            brokk_bifrost_analysis::analyzer::ProjectFile,
            brokk_bifrost_analysis::analyzer::Range,
        )>,
    >,
    lookup: Option<&CallerDeclarationLookup<'_>>,
    request: &mut SemanticRequest<'_>,
) -> Result<crate::taint::compose::Callers, D::Error>
where
    D: LocalTransferDiscovery,
    F: FnMut(&CallSiteHandle, &SemanticOutcome<DispatchResult>) -> Result<bool, D::Error>,
{
    let _timing = brokk_bifrost_analysis::profiling::scope("taint.compose.callers");
    let workspace = discovery.workspace();
    let handle = if let Some(lookup) = lookup {
        // A partial target or executable selection cannot prove absence, even
        // when the producer retained a usable handle inside that outcome.
        if !std::ptr::eq(lookup.workspace, workspace) || !lookup.procedures.contains_key(procedure)
        {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: content_incomplete("caller lookup belongs to another target"),
            });
        }
        let artifact = workspace
            .materialize_program_semantics(&lookup.file, request)
            .map_err(|error| discovery.provider_error(error.to_string()))?;
        let Some(artifact_value) = isolation_complete_value(&artifact) else {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: completeness_from_outcome(&artifact, "target artifact is incomplete"),
            });
        };
        if artifact_value.key() != &procedure.0 {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: content_incomplete("target artifact identity changed"),
            });
        }
        let Some(base) = artifact_value.procedure_handle(procedure.1) else {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: content_incomplete("target procedure is unavailable"),
            });
        };
        let selection = workspace
            .executable_procedure_handle(&base, request)
            .map_err(|error| discovery.provider_error(error.to_string()))?;
        let Some(selected) = isolation_complete_value(&selection) else {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: completeness_from_outcome(
                    &selection,
                    "target selection is incomplete",
                ),
            });
        };
        if selected.handle.validate_durable_locator(procedure).is_err() {
            return Ok(Callers {
                calls: Vec::new(),
                completeness: content_incomplete("target selection identity changed"),
            });
        }
        selected.handle.clone()
    } else {
        discovery.selected_procedure(procedure, request)?
    };
    let analyzer = workspace.analyzer();
    let Some(file) = file_for_locator(workspace, handle.semantics().locator()) else {
        return Ok(Callers {
            calls: Vec::new(),
            completeness: content_incomplete("the procedure's file is not known"),
        });
    };
    let span = handle.semantics().locator().anchor().span();
    let (start, end) = (span.start_byte() as usize, span.end_byte() as usize);
    let matching = if let Some(lookup) = lookup {
        if !std::ptr::eq(lookup.workspace, workspace)
            || lookup.file != file
            || lookup.procedures.get(procedure) != Some(&(start, end))
        {
            None
        } else {
            lookup.unique((start, end))
        }
    } else {
        let mut matching = Vec::new();
        for declaration in analyzer.declarations(&file).iter() {
            if declaration.is_callable()
                && analyzer
                    .ranges(declaration)
                    .iter()
                    .any(|range| range.start_byte == start && range.end_byte == end)
            {
                matching.push(declaration.clone());
            }
        }
        match matching.as_slice() {
            [target] => Some(target.clone()),
            _ => None,
        }
    };
    let Some(target) = matching else {
        return Ok(Callers {
            calls: Vec::new(),
            completeness: content_incomplete(
                "the procedure's span does not identify one callable declaration",
            ),
        });
    };
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, request.cancellation);
    // The enumeration stops at the caller lane. Its truncation is reported
    // as incomplete, the same as the composition's own truncation below.
    let limits = CallRelationLimits {
        receiver_budget: Default::default(),
        max_files: usize::MAX,
        max_source_bytes: usize::MAX,
        max_candidates: max_callers_per_procedure,
    };
    let mut sites = CallRelationService::incoming_bounded(
        analyzer,
        scope.token(),
        &target,
        limits,
        Some(request.cancellation),
    );
    let mut completeness = Completeness::Complete;
    if sites.cancelled {
        completeness = Completeness::operational(
            OperationalCause::Cancelled,
            "the incoming-call enumeration was truncated or cancelled",
        );
    } else if sites.truncated {
        completeness = Completeness::operational(
            OperationalCause::Budget(BudgetLane::CallersPerProcedure),
            "the incoming-call enumeration was truncated or cancelled",
        );
    }
    // The reverse inventory is a name-based candidate list, and a site's
    // `UsageProof` says only whether the reverse resolver could prove that
    // the site calls the target. The ICFG never enumerates callers: its
    // region is a forward closure from the root, so it sees only forward
    // dispatch answers. Each retained site is therefore dispatched forward
    // and that dispatch decides. The target among the candidates makes the
    // site a caller. Otherwise a complete dispatch (a model-covered call
    // and an exact external boundary included) refutes the site, and an
    // incomplete one leaves the enumeration incomplete, because the site
    // might still call the target. The dispatch's own uncertainty reaches
    // the search on the hop (`Hop::Caller { uncertain }`), so the reverse
    // proof is not read here. A truncated or cancelled enumeration also
    // leaves the inventory uncertified; its reason above is the more
    // specific one, so it is kept.
    if matches!(completeness, Completeness::Complete)
        && sites.caller_inventory != CallerInventoryCoverage::Complete
    {
        completeness = if sites.inventory_incomplete_only_by_content_refusals {
            content_incomplete("selected sources were refused admission")
        } else {
            Completeness::operational(OperationalCause::Provider, "no certified reverse inventory")
        };
    }
    if lookup.is_some() {
        // Isolation only needs an empty inventory. Any reverse candidate
        // vetoes it, before partial caller artifacts or alternate lowerings
        // could be mistaken for a proof that the candidate is unrelated.
        if !sites.sites.is_empty() {
            completeness = content_incomplete("the incoming inventory contains a candidate")
                .preserving_operational_cause(&completeness);
        }
        return Ok(Callers {
            calls: Vec::new(),
            completeness,
        });
    }
    let compiled = workspace
        .semantic_oracle_provider()
        .caller_sites_compiled(&sites.sites, request.cancellation)
        .map_err(|error| discovery.provider_error(error.to_string()))?;
    assert_eq!(compiled.len(), sites.sites.len());
    let mut compiled = compiled.into_iter();
    sites.sites.retain(|site| {
        if compiled
            .next()
            .expect("one activity answer per caller site")
        {
            true
        } else {
            excluded_callers
                .borrow_mut()
                .push((site.file.clone(), site.range));
            false
        }
    });
    discovery.prefetch_callers(&sites.sites, request)?;
    let target_key = handle.durable_key();
    let mut calls = Vec::new();
    let mut seen = HashSet::new();
    // Kept apart so that no later caller's reason replaces the file's name.
    let mut not_lowered = None;
    let mut files_without_artifact = HashSet::new();
    for site in &sites.sites {
        if files_without_artifact.contains(&site.file) {
            continue;
        }
        let outcome = match workspace.materialize_program_semantics(
            &site.file,
            &mut request.staged_with_execution_budget(execution_budget),
        ) {
            Err(error) if error.is_file_scoped() => {
                not_lowered.get_or_insert_with(|| {
                    format!(
                        "the caller's file {} could not be lowered: {error}",
                        brokk_bifrost_analysis::path_utils::rel_path_string(&site.file)
                    )
                });
                files_without_artifact.insert(&site.file);
                continue;
            }
            outcome => outcome.map_err(|error| discovery.provider_error(error.to_string()))?,
        };
        discovery.require_outcome(&outcome, "composition callers")?;
        let Some(caller) = outcome.available_value().cloned() else {
            completeness =
                completeness_from_outcome(&outcome, "the caller's file has no semantic artifact")
                    .preserving_operational_cause(&completeness);
            files_without_artifact.insert(&site.file);
            continue;
        };
        let matched = matching_calls(
            discovery,
            &caller,
            (site.range.start_byte, site.range.end_byte),
            request,
        )?;
        if matched.is_empty() {
            completeness = content_incomplete("an incoming call site has no semantic call")
                .preserving_operational_cause(&completeness);
        }
        for (caller_handle, call_handle) in matched {
            let answer = discovery.resolve_call(&call_handle, request)?;
            let Some(result) = answer.available_value() else {
                completeness = completeness_from_outcome(
                    &answer,
                    "the dispatch of an incoming call has no answer",
                )
                .preserving_operational_cause(&completeness);
                continue;
            };
            let mut confirmed = false;
            for candidate in result.candidates() {
                let selected = discovery.selected_procedure_handle(candidate.target(), request)?;
                confirmed |= selected.durable_key() == target_key;
            }
            if confirmed {
                let key = (caller_handle.durable_key(), call_handle.id());
                if seen.insert(key.clone()) {
                    calls.push(key);
                }
            } else {
                if !covers_candidate(&call_handle, &answer)?
                    && !dispatch_completeness(&answer, result).is_complete()
                {
                    completeness = dispatch_completeness(&answer, result)
                        .preserving_operational_cause(&completeness);
                }
            }
        }
    }
    if let Some(reason) = not_lowered {
        completeness = Completeness::operational(OperationalCause::Provider, reason)
            .preserving_operational_cause(&completeness);
    }
    Ok(Callers {
        calls,
        completeness,
    })
}

pub fn incomplete_interior(procedure: ProcedureHandle, reason: &str) -> InteriorFlows {
    InteriorFlows {
        procedure,
        flows: Vec::new(),
        completeness: Completeness::operational(OperationalCause::Provider, reason.to_owned()),
    }
}

/// An interior run whose value-flow snapshot has no value. An exceeded budget
/// and a cancellation keep their cause, so the Output slice fallback sees a
/// budget stop as one (#9947). Any other missing snapshot is a provider failure.
pub fn unavailable_snapshot_interior(
    procedure: ProcedureHandle,
    status: SemanticInputStatus,
    reason: &str,
) -> InteriorFlows {
    let cause = match status_cause(status) {
        IncompleteCause::Operational(cause) => cause,
        IncompleteCause::Content => OperationalCause::Provider,
    };
    InteriorFlows {
        procedure,
        flows: Vec::new(),
        completeness: Completeness::operational(cause, reason.to_owned()),
    }
}

fn extra_phase(phase: &ValueFlowObservationPhase) -> ExtraPhase {
    match phase {
        ValueFlowObservationPhase::BeforeEffects => ExtraPhase::BeforeEffects,
        ValueFlowObservationPhase::AfterEffects => ExtraPhase::AfterEffects,
    }
}

fn endpoint_of(carrier: &ValueFlowCarrier) -> ValueFlowEndpoint {
    match carrier {
        ValueFlowCarrier::Value(value) => ValueFlowEndpoint::Value(value.clone()),
        ValueFlowCarrier::Port(port) => ValueFlowEndpoint::Port(port.clone()),
        ValueFlowCarrier::Location(location) => ValueFlowEndpoint::Location(location.clone()),
    }
}

#[cfg(test)]
mod memo_receipt_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
    use brokk_bifrost_analysis::analyzer::semantic::service::CandidateProcedureOutcome;
    use brokk_bifrost_analysis::analyzer::workspace_authority::workspace_memo_attribution;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerConfig, Language, ReadKey, capture_query_reads,
    };

    struct ForcedBypassDiscovery<'a>(
        WorkspaceCompositionDiscovery<'a>,
        bool,
        Option<StableDigest>,
    );
    impl ValueFlowProvider for ForcedBypassDiscovery<'_> {
        type Error = SemanticProviderError;
        fn payload_projection_identity(
            &self,
            procedure: &ProcedureHandle,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<Option<StableDigest>>, Self::Error> {
            match self.2 {
                Some(identity) => Ok(SemanticOutcome::Complete {
                    value: Some(identity),
                    work: brokk_bifrost_analysis::analyzer::semantic::SemanticWork::default(),
                }),
                None => self.0.payload_projection_identity(procedure, request),
            }
        }
        fn payload_constructor_output(
            &self,
            call: &CallSiteHandle,
            request: &mut SemanticRequest<'_>,
        ) -> Result<
            SemanticOutcome<
                Option<brokk_bifrost_analysis::analyzer::semantic::PayloadConstructorOutput>,
            >,
            Self::Error,
        > {
            self.0.payload_constructor_output(call, request)
        }
        fn selected_executable_procedure(
            &self,
            procedure: &ProcedureHandle,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<ProcedureHandle>, Self::Error> {
            self.0.selected_executable_procedure(procedure, request)
        }
        fn procedure_snapshot(
            &self,
            procedure: &ProcedureHandle,
            context: &OracleCallContext,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<ValueFlowSnapshot>, Self::Error> {
            self.0.procedure_snapshot(procedure, context, request)
        }
        fn resolve_call(
            &self,
            call: &CallSiteHandle,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<DispatchResult>, Self::Error> {
            self.0.resolve_call(call, request)
        }
        fn call_bindings(
            &self,
            call: &CallSiteHandle,
            candidate: &brokk_bifrost_analysis::analyzer::semantic::DispatchCandidate,
            context: &OracleCallContext,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<CallBindings>, Self::Error> {
            self.0.call_bindings(call, candidate, context, request)
        }
    }
    impl LocalTransferDiscovery for ForcedBypassDiscovery<'_> {
        fn skip_stored_partial_flows_for_test(&self) -> bool {
            self.1
        }
        fn call_conversion_may_run_user_code(
            &self,
            call: &CallSiteHandle,
            dispatch: &SemanticOutcome<DispatchResult>,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<bool>, Self::Error> {
            self.0
                .call_conversion_may_run_user_code(call, dispatch, request)
        }
        fn workspace(&self) -> &WorkspaceAnalyzer {
            self.0.workspace()
        }
        fn refuse_locator(
            &self,
            refusal: brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal,
        ) -> Self::Error {
            self.0.refuse_locator(refusal)
        }
        fn locator_refusal(
            &self,
            error: &Self::Error,
        ) -> Option<brokk_bifrost_analysis::analyzer::semantic::CandidateLocatorRefusal> {
            self.0.locator_refusal(error)
        }
        fn procedure(
            &self,
            key: &DurableProcedureKey,
            request: &mut SemanticRequest<'_>,
        ) -> Result<ProcedureHandle, Self::Error> {
            self.0.procedure(key, request)
        }
        fn require_outcome<T>(
            &self,
            outcome: &SemanticOutcome<T>,
            operation: &str,
        ) -> Result<(), Self::Error> {
            self.0.require_outcome(outcome, operation)
        }
        fn prefetch_callers(
            &self,
            sites: &[CallSite],
            request: &SemanticRequest<'_>,
        ) -> Result<(), Self::Error> {
            self.0.prefetch_callers(sites, request)
        }
        fn expect_calls(&self, calls: &[CallSiteHandle]) {
            self.0.expect_calls(calls)
        }
        fn provider_error(&self, message: String) -> Self::Error {
            self.0.provider_error(message)
        }
        fn unavailable(&self, message: String) -> Self::Error {
            self.0.unavailable(message)
        }
    }

    #[test]
    fn dispatch_from_structure_preserves_operational_cause_for_stopped_boundary_rows() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};

        struct StoppedBoundaryModel {
            stopped_procedure: DurableProcedureKey,
            stopped_outcome: PartialFlowOutcome,
        }

        impl CallModelSource for StoppedBoundaryModel {
            type Error = SemanticProviderError;
            type Function = ();

            fn dispatch_model(
                &self,
                _call: &CallSiteHandle,
                _answer: &SemanticOutcome<DispatchResult>,
                _absent_variants: &[PartialFlowPort],
            ) -> Result<CallModelDecision<()>, Self::Error> {
                Ok(CallModelDecision {
                    model: None,
                    continuation: HopQuality::CERTAIN,
                })
            }

            fn covers_caller_candidate(
                &self,
                _call: &CallSiteHandle,
                _answer: &SemanticOutcome<DispatchResult>,
            ) -> Result<bool, Self::Error> {
                Ok(false)
            }

            fn boundary_member_rows(
                &self,
                procedure: &DurableProcedureKey,
                _request: &mut SemanticRequest<'_>,
            ) -> Result<Option<Arc<ProcedurePartialFlows>>, Self::Error> {
                let rows = if procedure == &self.stopped_procedure {
                    ProcedurePartialFlows::new(
                        self.stopped_outcome,
                        None,
                        Vec::new(),
                        Vec::new(),
                        false,
                        false,
                        Vec::new(),
                    )
                } else {
                    ProcedurePartialFlows::new(
                        PartialFlowOutcome::Complete,
                        None,
                        Vec::new(),
                        Vec::new(),
                        false,
                        true,
                        Vec::new(),
                    )
                };
                Ok(Some(Arc::new(rows)))
            }
        }

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"boundary-op-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "fn callee(x: u64) -> u64 { x } fn caller(v: u64) -> u64 { callee(v) }",
            )
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &live);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let find_proc = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .unwrap()
        };
        let callee = find_proc("callee");
        let caller = find_proc("caller");
        let call = caller
            .call_site_handle(caller.semantics().call_sites()[0].id)
            .unwrap();
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        for (stopped_procedure, stopped_outcome, expected_cause) in [
            (
                callee.durable_key(),
                PartialFlowOutcome::ExceededBudget,
                IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
            ),
            (
                caller.durable_key(),
                PartialFlowOutcome::ExceededBudget,
                IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
            ),
            (
                callee.durable_key(),
                PartialFlowOutcome::Truncated,
                IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic)),
            ),
            (
                caller.durable_key(),
                PartialFlowOutcome::Error,
                IncompleteCause::Operational(OperationalCause::Provider),
            ),
        ] {
            let raw = call_structure::resolve_call_structure(
                &discovery,
                &call.durable_key(),
                &mut request,
            )
            .unwrap();
            let model = StoppedBoundaryModel {
                stopped_procedure,
                stopped_outcome,
            };
            let projected = dispatch_from_structure(&discovery, &model, raw, &mut request).unwrap();
            match &projected.dispatch.completeness {
                Completeness::Incomplete { cause, .. } => assert_eq!(
                    *cause, expected_cause,
                    "expected {expected_cause:?} for {stopped_outcome:?}, got {:?}",
                    projected.dispatch.completeness
                ),
                Completeness::Complete => panic!(
                    "stopped boundary partial flows ({stopped_outcome:?}) must stay operational incomplete"
                ),
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21453: a touched source lost the stored producer stop and reran the fixpoint"
    )]
    fn stored_stop_stays_on_hydrated_base_after_mtime_change() {
        use crate::value_flow::{
            ValueFlowCache, ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput,
            ValueFlowSinkSpec, ValueFlowSourceSpec,
        };
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_fixpoint_test_metrics;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, OracleLimits, SemanticBudget, ValueFlowOracle,
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"stored-stop-touch\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", "pub fn stopped(x: u8) -> u8 { x }")
            .build();
        let setup =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        crate::test_support::ensure_test_semantic_ir(&setup);
        let stopped_index = {
            use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::{
                parse_time_partial_flows_with_limits_and_state_budget,
                produce_parse_time_partial_flows, with_producer_state_budget_for_test,
            };
            let _scope = AnalyzerQueryScope::new(setup.analyzer());
            let file = project.file("src/lib.rs");
            let source = std::fs::read_to_string(file.abs_path()).unwrap();
            let cancellation = CancellationToken::new();
            let artifact = setup
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let tree =
                brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
                    &file,
                    Language::Rust,
                    &source,
                )
                .unwrap();
            let syntax = brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree::new(
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Exact(
                    Arc::from(source.as_str()),
                ),
                tree,
                brokk_bifrost_core::text_utils::compute_line_starts(&source),
                brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(Language::Rust),
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin::Disk,
            );
            let (unbounded, metrics) = with_fixpoint_test_metrics(|| {
                parse_time_partial_flows_with_limits_and_state_budget(
                    &artifact,
                    &syntax,
                    &cancellation,
                    OracleLimits::default(),
                    true,
                    usize::MAX,
                )
                .unwrap()
            });
            assert_eq!(unbounded[0].outcome, PartialFlowOutcome::Complete);
            let producer_limit = metrics.peak_state_bytes.checked_sub(1).unwrap();
            assert!(producer_limit > 0);
            let produced = with_producer_state_budget_for_test(producer_limit, || {
                produce_parse_time_partial_flows(&artifact, &syntax, &cancellation).unwrap()
            });
            assert_eq!(
                produced.flows[0].outcome,
                PartialFlowOutcome::ExceededBudget
            );
            assert_eq!(&*produced.fixed_limit_exceeded, &[0]);
            let query = parse_time_partial_flows_with_limits_and_state_budget(
                &artifact,
                &syntax,
                &cancellation,
                OracleLimits::default(),
                false,
                producer_limit.checked_mul(4).unwrap(),
            )
            .unwrap();
            assert_eq!(query[0].outcome, PartialFlowOutcome::Complete);
            produced.fixed_limit_exceeded[0]
        };
        let make_workspace = || {
            let project_ref = project.project_dyn();
            let mut context = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(project_ref.as_ref(), Arc::clone(setup.store().unwrap()), false);
            context.live_paths = Arc::new(brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap::revalidate_delegates_for_test());
            WorkspaceAnalyzer::build_with_store_context_for_test(
                project_ref,
                AnalyzerConfig::default(),
                context,
            )
            .unwrap()
        };
        let workspace = make_workspace();
        let fresh_workspace = make_workspace();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        brokk_bifrost_analysis::analyzer::store::semantic_ir::mark_procedure_exceeded_partial_flow_at_path_for_test(&workspace.persisted_store_path().unwrap(), stopped_index, true).unwrap();
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let file = project.file("src/lib.rs");
        let (cold, cold_reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .materialize_program_semantics(&file, &mut request)
                .unwrap()
        });
        let artifact = cold.available_value().cloned().unwrap();
        use brokk_bifrost_analysis::analyzer::read_ledger::LookupKind;
        use brokk_bifrost_analysis::analyzer::read_verification::{
            LookupReplayLimits, NoSummaryAnswers, replay_lookup,
        };
        let publication_receipts = |reads: &brokk_bifrost_analysis::analyzer::ReadLedger| {
            reads
                .keys()
                .into_iter()
                .filter(|key| {
                    matches!(
                        key,
                        ReadKey::Lookup {
                            kind: LookupKind::StoredSemanticIrPublication,
                            ..
                        }
                    )
                })
                .collect::<Vec<_>>()
        };
        let receipts = publication_receipts(&cold_reads);
        assert_eq!(receipts.len(), 1);
        let ReadKey::Lookup {
            question, digest, ..
        } = &receipts[0]
        else {
            unreachable!()
        };
        assert_eq!(
            replay_lookup(
                &workspace,
                LookupKind::StoredSemanticIrPublication,
                question,
                LookupReplayLimits::default(),
                &NoSummaryAnswers
            ),
            Some(*digest)
        );
        let (warm, warm_reads) = capture_query_reads(workspace.analyzer(), || {
            workspace
                .materialize_program_semantics(&file, &mut request)
                .unwrap()
        });
        assert!(Arc::ptr_eq(&artifact, warm.available_value().unwrap()));
        assert_eq!(publication_receipts(&warm_reads), receipts);
        let procedure = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        assert!(artifact.base_exceeded_partial_flow_procedure(0));
        let check_direct = |owner: &WorkspaceAnalyzer,
                            handle: &ProcedureHandle,
                            request: &mut SemanticRequest<'_>| {
            let (outcome, metrics) = with_fixpoint_test_metrics(|| {
                owner.selected_procedure_and_flows(handle, request).unwrap()
            });
            let CandidateProcedureOutcome::Selected(selected) = outcome else {
                panic!("expected selected base")
            };
            assert_eq!(selected.flows.outcome, PartialFlowOutcome::ExceededBudget);
            assert_eq!(
                selected.flows.semantic_work(),
                brokk_bifrost_analysis::analyzer::semantic::SemanticWork::default()
            );
            assert_eq!(metrics.fact_visits, 0);
        };
        check_direct(&workspace, &procedure, &mut request);
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        assert!(discovery.stored_producer_exceeded_budget(&procedure));
        let bypass = ForcedBypassDiscovery(
            WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            ),
            false,
            Some(StableDigest::sha256(b"forced-bypass")),
        );
        let (selected_bypass, bypass_metrics) = with_fixpoint_test_metrics(|| {
            bypass
                .selected_procedure_and_flows_handle(&procedure, &mut request)
                .unwrap()
        });
        assert_eq!(selected_bypass.flows.outcome, PartialFlowOutcome::Complete);
        assert_eq!(
            selected_bypass.origin,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace
        );
        assert!(bypass_metrics.fact_visits > 0);
        assert!(
            !bypass
                .stored_producer_exceeded_without_bypass(&procedure, &mut request)
                .unwrap()
        );
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(&procedure, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome.available_value().cloned().unwrap();
        let relation = snapshot.relations().last().unwrap();
        let point = relation.point.clone();
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowCarrier::from(&relation.source),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
            point,
            ValueFlowObservationPhase::AfterEffects,
            ValueFlowCarrier::from(&relation.target),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let plan = ValueFlowPlan::try_new(
            procedure.clone(),
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            vec![source],
            vec![sink],
        )
        .unwrap();
        let unit = UnitCompositionProvider::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            &plan,
            SemanticExecutionBudget::new(64),
            128,
            usize::MAX,
        );
        let unmasked = UnitMaskedInterior {
            provider: &unit,
            masks: CallProjectionMasks::default(),
        };
        assert!(
            unmasked
                .stored_producer_exceeded_budget(&procedure, &mut request)
                .unwrap()
        );
        let ordinary = HashSet::from([CallSiteId::new(0)]);
        let masked = UnitMaskedInterior {
            provider: &unit,
            masks: CallProjectionMasks {
                ordinary: Some(&ordinary),
            },
        };
        assert!(
            !masked
                .stored_producer_exceeded_budget(&procedure, &mut request)
                .unwrap()
        );
        let path = file.abs_path();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(modified + std::time::Duration::from_secs(10)),
            )
            .unwrap();
        assert!(discovery.stored_producer_exceeded_budget(&procedure));
        check_direct(&workspace, &procedure, &mut request);
        let subject = *artifact.key().revision().content().as_bytes();
        assert!(matches!(
            fresh_workspace
                .stored_semantic_ir_publication_read(&file, subject, None, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::semantic::StoredSemanticIrRead::Refused
        ));
        let (fresh, reads) = capture_query_reads(fresh_workspace.analyzer(), || {
            fresh_workspace
                .materialize_program_semantics(&file, &mut request)
                .unwrap()
        });
        assert!(reads.reuse_refused());
        assert!(publication_receipts(&reads).is_empty());
        let fresh = fresh.available_value().cloned().unwrap();
        assert!(!Arc::ptr_eq(&artifact, &fresh));
        assert!(fresh.base_publication().is_some());
        assert!(fresh.base_exceeded_partial_flow_procedure(0));
        let fresh_handle = fresh.procedure_handle(fresh.procedures()[0].id()).unwrap();
        check_direct(&fresh_workspace, &fresh_handle, &mut request);
        let fresh_discovery = WorkspaceCompositionDiscovery::new(
            &fresh_workspace,
            WorkspaceValueFlowProvider::new(&fresh_workspace, ValueFlowCache::default()),
        );
        let (fresh_selected, fresh_metrics) = with_fixpoint_test_metrics(|| {
            fresh_discovery
                .selected_procedure_and_flows_handle(&fresh_handle, &mut request)
                .unwrap()
        });
        assert_eq!(
            fresh_selected.flows.outcome,
            PartialFlowOutcome::ExceededBudget
        );
        assert_eq!(fresh_metrics.fact_visits, 0);
        let alternate = artifact.candidate_alternate_handle(procedure.id()).unwrap();
        assert!(!discovery.stored_producer_exceeded_budget(&alternate));
        let (selected, metrics) = with_fixpoint_test_metrics(|| {
            discovery
                .selected_procedure_and_flows_handle(&procedure, &mut request)
                .unwrap()
        });
        assert_eq!(selected.flows.outcome, PartialFlowOutcome::ExceededBudget);
        assert_eq!(metrics.fact_visits, 0);
        std::fs::write(&path, "pub fn stopped(x: u8) -> u8 { x + 1 }").unwrap();
        // #22364: the published generation observes edits only after update.
        let fresh_workspace =
            fresh_workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let lowered = fresh_workspace
            .materialize_program_semantics(&file, &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        assert!(lowered.base_publication().is_none());
        assert!(!lowered.base_exceeded_partial_flow_procedure(0));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21453: an unlisted producer refusal must be solved under the current query budget"
    )]
    fn unlisted_stored_stop_is_recomputed_before_and_after_mtime_change() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_fixpoint_test_metrics;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticWork,
        };

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"unlisted-stop\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub async fn stopped(x: u8) -> u8 { std::future::ready(()).await; x }",
            )
            .build();
        let setup =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        crate::test_support::ensure_test_semantic_ir(&setup);
        let make_workspace = || {
            let project_ref = project.project_dyn();
            let mut context = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(project_ref.as_ref(), Arc::clone(setup.store().unwrap()), false);
            context.live_paths = Arc::new(brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap::revalidate_delegates_for_test());
            WorkspaceAnalyzer::build_with_store_context_for_test(
                project_ref,
                AnalyzerConfig::default(),
                context,
            )
            .unwrap()
        };
        let live = make_workspace();
        let touched = make_workspace();
        brokk_bifrost_analysis::analyzer::store::semantic_ir::mark_procedure_exceeded_partial_flow_at_path_for_test(&live.persisted_store_path().unwrap(), 0, false).unwrap();
        let cancellation = CancellationToken::new();
        let file = project.file("src/lib.rs");
        let check = |workspace: &WorkspaceAnalyzer| {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let artifact = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            assert!(artifact.base_publication().is_some());
            assert!(!artifact.base_exceeded_partial_flow_procedure(0));
            let source = std::fs::read_to_string(file.abs_path()).unwrap();
            let tree =
                brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language(
                    &file,
                    Language::Rust,
                    &source,
                )
                .unwrap();
            let syntax = brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree::new(
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource::Exact(
                    Arc::from(source.as_str()),
                ),
                tree,
                brokk_bifrost_core::text_utils::compute_line_starts(&source),
                brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(Language::Rust),
                brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin::Disk,
            );
            let produced = brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_fixed_limit_for_test(1, || {
                brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::produce_parse_time_partial_flows(&artifact, &syntax, &cancellation).unwrap()
            });
            assert_eq!(
                produced.flows[0].outcome,
                PartialFlowOutcome::ExceededBudget
            );
            assert!(produced.fixed_limit_exceeded.binary_search(&0).is_ok());
            let state_produced = brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_producer_state_budget_for_test(1, || {
                brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::produce_parse_time_partial_flows(&artifact, &syntax, &cancellation).unwrap()
            });
            assert_eq!(
                state_produced.flows[0].outcome,
                PartialFlowOutcome::ExceededBudget
            );
            assert!(
                state_produced
                    .fixed_limit_exceeded
                    .binary_search(&0)
                    .is_ok()
            );
            let procedure = artifact
                .procedure_handle(artifact.procedures()[0].id())
                .unwrap();
            let discovery = WorkspaceCompositionDiscovery::new(
                workspace,
                WorkspaceValueFlowProvider::new(workspace, ValueFlowCache::default()),
            );
            let mut high = SemanticBudget::producer();
            let (selected, metrics) = with_fixpoint_test_metrics(|| {
                discovery
                    .selected_procedure_and_flows_handle(
                        &procedure,
                        &mut SemanticRequest::new(&mut high, &cancellation),
                    )
                    .unwrap()
            });
            assert_eq!(selected.flows.outcome, PartialFlowOutcome::Complete);
            assert!(metrics.fact_visits > 0);
            let (direct, direct_metrics) = with_fixpoint_test_metrics(|| {
                workspace
                    .selected_procedure_and_flows(
                        &procedure,
                        &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
                    )
                    .unwrap()
            });
            let CandidateProcedureOutcome::Selected(direct) = direct else {
                panic!("expected selected base")
            };
            assert_eq!(direct.flows.outcome, PartialFlowOutcome::Complete);
            assert!(direct_metrics.fact_visits > 0);
            let mut limits = SemanticWork::default_limits();
            limits.events = 27;
            let mut low = SemanticBudget::new(limits).unwrap();
            let selected = discovery
                .selected_procedure_and_flows_handle(
                    &procedure,
                    &mut SemanticRequest::new(&mut low, &cancellation),
                )
                .unwrap();
            assert_eq!(selected.flows.outcome, PartialFlowOutcome::ExceededBudget);
            assert!(low.refusal_count() > 0);
        };
        check(&live);
        let path = file.abs_path();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(modified + std::time::Duration::from_secs(10)),
            )
            .unwrap();
        check(&touched);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21453: a callee refusal must not be persisted as a fixed producer stop"
    )]
    fn callee_budget_stop_prevents_fixed_limit_attribution() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::file_local_procedure_relations;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::{
            project_partial_flows_with_stop_cause_for_test, with_fixed_limit_for_test,
            with_fixpoint_test_metrics, with_producer_state_budget_for_test,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticWork,
        };
        let body = "*x += 1; ".repeat(120);
        let source = format!(
            "fn callee(x: &mut u64) {{ {body} }}\npub fn caller(x: &mut u64) -> u64 {{ callee(x); *x }}\n"
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"callee-stop\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::new();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let callee_id = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("callee")
            })
            .unwrap()
            .id();
        let caller_id = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("caller")
            })
            .unwrap()
            .id();
        let file = project.file("src/lib.rs");
        let oid = brokk_bifrost_core::gitblob::working_tree_file_oid(&file.abs_path())
            .unwrap()
            .unwrap();
        let blob = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
        let fields = brokk_bifrost_analysis::analyzer::store::semantic_ir::SemanticIrMountFields {
            mount: artifact.key().mount(),
            path: artifact.key().path().clone(),
            language: artifact.key().language(),
        };
        let (_, rows) = workspace
            .store()
            .unwrap()
            .read_semantic_ir_with_peak_admitted(&blob, &fields, &mut |_| Ok(()))
            .unwrap();
        let (mut parts, _, _) = rows.unwrap().unwrap();
        parts[caller_id.index()].call_sites[0].declared_targets =
            brokk_bifrost_analysis::analyzer::semantic::CallableTargetResolution::Proven(
                brokk_bifrost_analysis::analyzer::semantic::CallableTarget::Local(callee_id),
            );
        for gap in &mut parts[caller_id.index()].gaps {
            if gap.capability
                == brokk_bifrost_analysis::analyzer::semantic::SemanticCapability::Calls
                && matches!(
                    gap.subject,
                    brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::CallSite(_)
                )
            {
                gap.capability =
                    brokk_bifrost_analysis::analyzer::semantic::SemanticCapability::Values;
                gap.dispatch =
                    brokk_bifrost_analysis::analyzer::semantic::CallTargetDispatch::Unspecified;
            }
        }
        let artifact = Arc::new(
            brokk_bifrost_analysis::analyzer::semantic::ir::SemanticArtifact::try_new(
                artifact.key().clone(),
                artifact.capabilities().clone(),
                parts,
            )
            .unwrap(),
        );
        let caller = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("caller")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let projected = file_local_procedure_relations(
            &caller,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
        )
        .unwrap();
        assert!(projected.available_value().is_some());
        let mut budget = SemanticBudget::new(SemanticWork::uniform(10)).unwrap();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let ((flows, fixed), metrics) = with_fixed_limit_for_test(40, || {
            with_fixpoint_test_metrics(|| {
                project_partial_flows_with_stop_cause_for_test(
                    &caller,
                    Ok(projected.clone()),
                    &mut request,
                )
                .unwrap()
            })
        });
        assert!(metrics.callee_budget_stops > 0);
        assert_eq!(metrics.fixed_limit_after_callee_stop, 1);
        assert_eq!(flows.outcome, PartialFlowOutcome::ExceededBudget);
        assert!(!fixed);
        assert!(budget.refusal_count() > 0);
        let mut found = false;
        for state_limit in (1024..=262144).step_by(256) {
            let mut budget = SemanticBudget::new(SemanticWork::uniform(10)).unwrap();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let ((flows, fixed), metrics) =
                with_producer_state_budget_for_test(state_limit, || {
                    with_fixpoint_test_metrics(|| {
                        project_partial_flows_with_stop_cause_for_test(
                            &caller,
                            Ok(projected.clone()),
                            &mut request,
                        )
                        .unwrap()
                    })
                });
            if metrics.callee_budget_stops > 0 && metrics.fixed_limit_after_callee_stop > 0 {
                assert_eq!(flows.outcome, PartialFlowOutcome::ExceededBudget);
                assert!(!fixed);
                found = true;
                break;
            }
        }
        assert!(found, "callee refusal must precede a state-byte stop");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21702: direct non-candidate owners lost the hydrated producer stop"
    )]
    fn direct_go_stored_stop_and_unlisted_row_survive_mtime_change() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::with_fixpoint_test_metrics;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        for listed in [true, false] {
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/storedstop\n\ngo 1.22\n")
                .file("p.go", "package p\nfunc Stopped(x int) int { return x }\n")
                .build();
            let setup = WorkspaceAnalyzer::build_persisted(
                project.project_dyn(),
                AnalyzerConfig::default(),
            )
            .unwrap();
            crate::test_support::ensure_test_semantic_ir(&setup);
            let make_workspace = || {
                let project_ref = project.project_dyn();
                let mut context = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(project_ref.as_ref(), Arc::clone(setup.store().unwrap()), false);
                context.live_paths = Arc::new(brokk_bifrost_analysis::analyzer::store::liveness::LivePathMap::revalidate_delegates_for_test());
                WorkspaceAnalyzer::build_with_store_context_for_test(
                    project_ref,
                    AnalyzerConfig::default(),
                    context,
                )
                .unwrap()
            };
            let live = make_workspace();
            let touched = make_workspace();
            brokk_bifrost_analysis::analyzer::store::semantic_ir::mark_procedure_exceeded_partial_flow_at_path_for_test(&live.persisted_store_path().unwrap(), 0, listed).unwrap();
            let file = project.file("p.go");
            let cancellation = CancellationToken::new();
            let check = |workspace: &WorkspaceAnalyzer| {
                let _scope = AnalyzerQueryScope::new(workspace.analyzer());
                let artifact = workspace
                    .materialize_program_semantics(
                        &file,
                        &mut SemanticRequest::new(&mut SemanticBudget::producer(), &cancellation),
                    )
                    .unwrap()
                    .available_value()
                    .cloned()
                    .unwrap();
                assert_eq!(artifact.base_exceeded_partial_flow_procedure(0), listed);
                let handle = artifact
                    .procedure_handle(artifact.procedures()[0].id())
                    .unwrap();
                let (outcome, metrics) = with_fixpoint_test_metrics(|| {
                    workspace
                        .selected_procedure_and_flows(
                            &handle,
                            &mut SemanticRequest::new(
                                &mut SemanticBudget::producer(),
                                &cancellation,
                            ),
                        )
                        .unwrap()
                });
                let CandidateProcedureOutcome::Selected(selected) = outcome else {
                    panic!("expected selected Go base")
                };
                if listed {
                    assert_eq!(selected.flows.outcome, PartialFlowOutcome::ExceededBudget);
                    assert_eq!(metrics.fact_visits, 0);
                } else {
                    assert_eq!(selected.flows.outcome, PartialFlowOutcome::Complete);
                    assert!(metrics.fact_visits > 0);
                }
            };
            check(&live);
            let path = file.abs_path();
            let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(
                    std::fs::FileTimes::new()
                        .set_modified(modified + std::time::Duration::from_secs(10)),
                )
                .unwrap();
            check(&touched);
        }
    }

    #[test]
    fn direct_await_withheld_output_clears_absent_variant_witness() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::AccessPathTail;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::HeapSelector;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};

        struct WitnessModel;
        impl CallModelSource for WitnessModel {
            type Error = SemanticProviderError;
            type Function = ();
            fn dispatch_model(
                &self,
                call: &CallSiteHandle,
                _answer: &SemanticOutcome<DispatchResult>,
                _absent_variants: &[PartialFlowPort],
            ) -> Result<CallModelDecision<()>, Self::Error> {
                Ok(CallModelDecision {
                    model: Some(CallModel {
                        absent_returned_variants: vec![PartialFlowPort::Heap {
                            root: Box::new(PartialFlowPort::CallResult {
                                call: call.id(),
                                ordinal: None,
                            }),
                            selectors: vec![HeapSelector::Property("absent".into())]
                                .into_boxed_slice(),
                            tail: AccessPathTail::Exact,
                        }]
                        .into_boxed_slice(),
                        transfers: Vec::new(),
                        endpoint_projections: true,
                        summary: None,
                        summary_target: None,
                        retains_dispatch: false,
                        writeback: Box::default(),
                        receiver_reads: Box::default(),
                        proven: true,
                        completeness: Completeness::Complete,
                        authored: None,
                    }),
                    continuation: HopQuality::CERTAIN,
                })
            }
            fn covers_caller_candidate(
                &self,
                _call: &CallSiteHandle,
                _answer: &SemanticOutcome<DispatchResult>,
            ) -> Result<bool, Self::Error> {
                Ok(false)
            }
        }

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"await-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "async fn source() -> u64 { 1 } async fn caller() { let _ = source().await; }",
            )
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &live);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("caller")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let row = caller.semantics().call_sites().iter().find(|row| {
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(&caller, row.id).is_some()
        }).unwrap();
        let direct = brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(&caller, row.id).unwrap();
        assert!(awaited_output_is_withheld(&caller, direct.result));
        let call = caller.call_site_handle(row.id).unwrap();
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let raw =
            call_structure::resolve_call_structure(&discovery, &call.durable_key(), &mut request)
                .unwrap();
        let projected =
            dispatch_from_structure(&discovery, &WitnessModel, raw, &mut request).unwrap();
        assert!(projected.model.unwrap().absent_returned_variants.is_empty());
    }

    #[test]
    fn frontier_reservation_shares_and_refunds_the_memo_budget() {
        let budget = Arc::new(CompositionMemoBudget::new(100));
        assert!(budget.try_charge(30));
        assert!(budget.try_charge(50));
        let reservation = UnitFrontierReservation {
            budget: Arc::clone(&budget),
            bytes: 50,
        };
        assert!(!budget.try_charge(21));
        drop(reservation);
        assert!(budget.try_charge(70));
        assert!(!budget.try_charge(1));

        let guard_bytes =
            brokk_bifrost_core::allocation_size::allocation_size(std::mem::size_of::<
                UnitFrontierReservation,
            >());
        let budget = Arc::new(CompositionMemoBudget::new(guard_bytes + 10));
        assert!(UnitFrontierReservation::reserve(&budget, 11).is_none());
        let reservation =
            UnitFrontierReservation::reserve(&budget, 10).expect("payload and guard fit together");
        assert!(!budget.try_charge(1));
        drop(reservation);
        assert!(
            budget.try_charge(guard_bytes + 10),
            "drop refunds payload and guard"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11234: composition memo hits lost typed incompleteness of an incomplete head"
    )]
    fn unit_partial_flow_memo_completion_conformance() {
        use crate::value_flow::{
            ValueFlowCache, ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput,
            ValueFlowSinkSpec, ValueFlowSourceSpec,
        };
        use brokk_bifrost_analysis::analyzer::semantic::ValueFlowOracle;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, assert_memo_owner_conformance_for_test,
        };
        for (source, incomplete) in [
            ("pub fn subject(input: u8) -> u8 { input }", false),
            (
                "pub unsafe fn subject(ptr: *mut u8, input: u8) -> u8 { unsafe { *ptr = input; } input }",
                true,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname=\"memo-head\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .file(
                    "src/lib.rs",
                    format!("{source}\npub fn plan_root(input: u8) -> u8 {{ input }}"),
                )
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let cancellation = CancellationToken::new();
            let mut budget = SemanticBudget::default();
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("src/lib.rs"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let procedure = |name| {
                artifact
                    .procedures()
                    .iter()
                    .find(|procedure| {
                        procedure
                            .locator()
                            .declaration()
                            .segments()
                            .last()
                            .and_then(|segment| segment.name())
                            == Some(name)
                    })
                    .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                    .unwrap()
            };
            // Keep the endpoint plan representable while acquiring each head.
            let root = procedure("plan_root");
            let key = procedure("subject").durable_key();
            let outcome = workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &root,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let status = SemanticInputStatus::from_outcome(&outcome);
            let snapshot = outcome.available_value().cloned().unwrap();
            let relation = snapshot.relations().last().expect("return relation");
            let point = relation.point.clone();
            let source = ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                ValueFlowCarrier::from(&relation.source),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let sink = ValueFlowSinkSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
                point,
                ValueFlowObservationPhase::AfterEffects,
                ValueFlowCarrier::from(&relation.target),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let plan = ValueFlowPlan::try_new(
                root.clone(),
                vec![ValueFlowInput::new(snapshot, status)],
                Vec::new(),
                vec![source],
                vec![sink],
            )
            .unwrap();
            let make = |bytes| {
                UnitCompositionProvider::new(
                    &workspace,
                    WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
                    &plan,
                    SemanticExecutionBudget::new(8),
                    128,
                    bytes,
                )
            };
            // An empty inventory is usable only with the very same selected
            // body as the memoized head, including its interpretation.
            let paired = make(usize::MAX);
            let inventory = <UnitCompositionProvider<'_> as crate::taint::compose::CompositionProvider>::closed_call_candidates(
                &paired, &key, &mut SemanticRequest::new(&mut budget, &cancellation),
            ).unwrap();
            let crate::taint::compose::ClosedCallCandidates::SelectedEmpty(identity) = inventory
            else {
                panic!("subject must have an authoritative empty inventory")
            };
            let alternate = artifact
                .candidate_alternate_handle(procedure("subject").id())
                .unwrap();
            assert_ne!(identity, alternate.exact_identity());
            assert!(<UnitCompositionProvider<'_> as crate::taint::compose::CompositionProvider>::selected_empty_partial_flows(
                &paired, &key, alternate.exact_identity(), &mut SemanticRequest::new(&mut budget, &cancellation),
            ).unwrap().is_none());
            let (head, partitions) = <UnitCompositionProvider<'_> as crate::taint::compose::CompositionProvider>::selected_empty_partial_flows(
                &paired, &key, identity, &mut SemanticRequest::new(&mut budget, &cancellation),
            ).unwrap().expect("matching selected body");
            assert_eq!(partitions.len(), 1);
            assert!(Arc::ptr_eq(&head, &partitions[0].1));
            let query = |provider: &mut UnitCompositionProvider<'_>| {
                let cancellation = CancellationToken::new();
                let mut budget = SemanticBudget::default();
                let head = <UnitCompositionProvider<'_> as crate::taint::compose::CompositionProvider>::partial_flows(
                    provider, &key, &mut SemanticRequest::new(&mut budget, &cancellation),
                ).unwrap();
                assert_eq!(head.may_omit_flows(), incomplete, "{head:?}");
                assert_eq!(head.outcome, PartialFlowOutcome::Complete, "{head:?}");
                head
            };
            let retained = |provider: &UnitCompositionProvider<'_>| {
                let retained = provider
                    .partial
                    .account(|entries| usize::from(!entries.borrow().is_empty()))
                    != 0;
                if !retained {
                    assert!(
                        provider
                            .discovery
                            .artifacts
                            .account(|artifacts| artifacts.borrow().len())
                            == 0,
                        "rejected fill retained local artifact refs"
                    );
                    assert_eq!(
                        provider.memo_budget.remaining.load(Ordering::Relaxed),
                        usize::MAX
                    );
                }
                retained
            };
            assert_memo_owner_conformance_for_test(
                QueryMemoOwner::CompositionPartialFlow,
                workspace.analyzer(),
                || make(usize::MAX),
                query,
                retained,
            );
            let mut zero = make(0);
            let first = query(&mut zero);
            let second = query(&mut zero);
            assert!(
                !Arc::ptr_eq(&first, &second),
                "zero-quota retry must rebuild"
            );
            assert_eq!(*first, *second);
            assert_eq!(zero.partial.account(|entries| entries.borrow().len()), 0);
            assert_eq!(zero.memo_budget.remaining.load(Ordering::Relaxed), 0);

            // A real selected head can remain usable when optional witness
            // retention is refused. The next query gets its own larger budget.
            use crate::taint::compose::{
                CompositionProvider, HeadReplayFailure, HeadReplayReceipt,
            };
            let low = make(0);
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let (_, low_products) = low
                .selected_empty_partial_flows(&key, identity, &mut request)
                .unwrap()
                .expect("the selected body still supplies its head");
            assert_eq!(low_products[0].3, HeadReplayReceipt::BUDGET_REFUSED);
            assert_eq!(
                low.head_replay_failure(low_products[0].3),
                Some(HeadReplayFailure::Budget)
            );
            let low_edge = low_products[0]
                .1
                .flows
                .first()
                .expect("subject has a port relation");
            let low_seed =
                InteriorSeed::Port(low_products[0].1.ports[low_edge.from.index()].clone());
            assert!(
                low.projected_head_witness_flows(
                    &key,
                    &[low_seed],
                    &[],
                    low_products[0].2,
                    low_products[0].3,
                    0,
                    None,
                    None,
                    &mut request
                )
                .unwrap()
                .expect("receipt budget refusal remains typed")
                .refused
            );

            // Reconstruct the actual selected head's port relation under its
            // own identity and domain in a subsequent, funded query.
            let provider = make(usize::MAX);
            let mut request = SemanticRequest::new(&mut budget, &cancellation);
            let products = provider
                .projected_partial_flows(&key, &mut request)
                .unwrap();
            let (_, head, origin, receipt) = &products[0];
            let edge = head.flows.first().expect("subject has a port relation");
            let seed = InteriorSeed::Port(head.ports[edge.from.index()].clone());
            let target = InteriorTarget::Port(head.ports[edge.to.index()].clone());
            let replay = provider
                .projected_head_witness_flows(
                    &key,
                    std::slice::from_ref(&seed),
                    &[],
                    *origin,
                    *receipt,
                    0,
                    None,
                    None,
                    &mut request,
                )
                .unwrap()
                .expect("selected head recipe is retained");
            assert!(!replay.refused);
            assert!(
                replay.partitions[0]
                    .1
                    .flows
                    .iter()
                    .any(|flow| flow.seed == 0 && flow.target == target)
            );
            assert!(
                provider
                    .projected_head_witness_flows(
                        &key,
                        &[seed],
                        &[],
                        *origin,
                        HeadReplayReceipt::UNAVAILABLE,
                        0,
                        None,
                        None,
                        &mut request
                    )
                    .unwrap()
                    .is_none()
            );

            // Required frontier allocation can reclaim only optional receipt
            // ownership. Old IDs stay refused and cannot alias a new recipe.
            let pressured = make(4096);
            let old = pressured.replay_receipt(identity, *origin, None);
            assert!(old.index().is_some());
            let remaining = pressured.memo_budget.remaining.load(Ordering::Relaxed);
            let lease = pressured
                .reserve_call_frontier(remaining)
                .expect("required frontier retries after receipt reclaim");
            assert_eq!(
                pressured.head_replay_failure(old),
                Some(HeadReplayFailure::Budget)
            );
            drop(lease);
            let next = pressured.replay_receipt(identity, *origin, None);
            assert!(next.index().is_some());
            assert_ne!(old, next, "evicted receipt IDs must never be reused");
            assert_eq!(pressured.head_replay_failure(next), None);
            assert_eq!(
                pressured.head_replay_failure(HeadReplayReceipt::UNAVAILABLE),
                Some(HeadReplayFailure::Content)
            );
        }
    }

    #[test]
    fn static_inventory_uses_selected_executable_body() {
        use crate::taint::compose::CompositionProvider;
        use crate::value_flow::{
            ValueFlowCache, ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput,
            ValueFlowSinkSpec, ValueFlowSourceSpec,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, ValueFlowOracle,
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"static-selection\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "static GLOBAL: u32 = 3; fn emit(){log::info!(\"{}\", GLOBAL);} fn plan_root(x:u32)->u32{x}")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &live);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let base = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("emit")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let selected = discovery
            .selected_procedure(&base.durable_key(), &mut request)
            .unwrap();
        assert!(selected.is_candidate_alternate());
        let base_inventory = static_load_inventory(&base, &discovery, &mut request).unwrap();
        let selected_inventory =
            static_load_inventory(&selected, &discovery, &mut request).unwrap();
        assert_ne!(
            base_inventory.locations, selected_inventory.locations,
            "the fixture must distinguish interpretations"
        );
        assert!(
            !selected_inventory.locations.is_empty(),
            "the alternate reads GLOBAL"
        );
        let root = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("plan_root")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(&root, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome.available_value().cloned().unwrap();
        let relation = snapshot.relations().last().unwrap();
        let point = relation.point.clone();
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowCarrier::from(&relation.source),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
            point,
            ValueFlowObservationPhase::AfterEffects,
            ValueFlowCarrier::from(&relation.target),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let plan = ValueFlowPlan::try_new(
            root,
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            vec![source],
            vec![sink],
        )
        .unwrap();
        let provider = UnitCompositionProvider::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            &plan,
            SemanticExecutionBudget::new(1024),
            1024,
            64 * 1024 * 1024,
        );
        let (inventory, selections) =
            brokk_bifrost_analysis::analyzer::semantic::service::measure_candidate_selections(
                || provider.static_loads(&base.durable_key(), &mut request),
            );
        let inventory = inventory.unwrap();
        assert_eq!(selections, 1, "inventory selects only once");
        assert_eq!(inventory.locations, selected_inventory.locations);
    }

    #[test]
    fn durable_candidate_call_locators_refuse_cross_interpretation() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"locator-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "fn sink(x:u32)->u32{x} fn emit(value:u32){log::info!(\"{}\",sink(value));} fn caller(){emit(1);}")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &live);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let base = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("emit")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let selected = discovery
            .selected_procedure(&base.durable_key(), &mut request)
            .unwrap();
        assert!(selected.is_candidate_alternate());
        let base_call = base
            .call_site_handle(base.semantics().call_sites()[0].id)
            .unwrap();
        let alternate_call = selected
            .call_site_handle(selected.semantics().call_sites()[0].id)
            .unwrap();
        for refusal in [
            alternate_call
                .durable_locator()
                .validate_owner(&base)
                .unwrap_err(),
            base_call
                .durable_locator()
                .validate_owner(&selected)
                .unwrap_err(),
        ] {
            assert!(matches!(refusal, brokk_bifrost_analysis::analyzer::semantic::ProcedureLocalLocatorError::CandidateAlternateLocatorUntranslated { .. }));
        }
        for refusal in [
            base.resolve_durable_call(&alternate_call.durable_key())
                .unwrap_err(),
            selected
                .resolve_durable_call(&base_call.durable_key())
                .unwrap_err(),
        ] {
            assert_eq!(refusal.label(), "candidate_alternate_locator_untranslated");
        }
        assert!(
            base.resolve_durable_call(&base_call.durable_key())
                .unwrap()
                .is_some()
        );
        assert!(
            selected
                .resolve_durable_call(&alternate_call.durable_key())
                .unwrap()
                .is_some()
        );
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("caller")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let call = caller
            .call_site_handle(caller.semantics().call_sites()[0].id)
            .unwrap();
        let dispatch = discovery.resolve_call(&call, &mut request).unwrap();
        let candidate = &dispatch.available_value().unwrap().candidates()[0];
        let resealed =
            brokk_bifrost_analysis::analyzer::semantic::service::reseal_selected_candidate(
                candidate,
                &call,
                &selected,
                brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
            )
            .unwrap();
        let bindings = discovery
            .call_bindings(&call, &resealed, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let bindings = bindings.available_value().unwrap();
        assert_eq!(bindings.callee(), &selected);
        assert!(bindings.callee().is_candidate_alternate());
        assert!(!bindings.bindings().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4967: composition selected an ordinary Rust candidate twice before pairing its flows"
    )]
    fn selected_caller_and_callee_keep_executable_identities() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"locator-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "fn sink(x:u32)->u32{x} fn emit(value:u32){log::info!(\"{}\",sink(value));} fn caller(){log::info!(\"{}\",{emit(1);1});}")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &live);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let base = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("emit")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let selected = discovery
            .selected_procedure(&base.durable_key(), &mut request)
            .unwrap();
        assert!(selected.is_candidate_alternate());
        let (paired, selection_calls) =
            brokk_bifrost_analysis::analyzer::semantic::service::measure_candidate_selections(
                || discovery.selected_procedure_and_flows_handle(&base, &mut request),
            );
        let paired = paired.expect("selected composition body and flows");
        assert_eq!(paired.procedure, selected);
        assert_eq!(
            selection_calls, 1,
            "one composition acquisition must select only once"
        );
        let selected_handle = workspace
            .selected_procedure_handle(&base, &mut request)
            .unwrap();
        let selected_handle = selected_handle.available_value().unwrap();
        let (stored, selection_calls) =
            brokk_bifrost_analysis::analyzer::semantic::service::measure_candidate_selections(
                || workspace.stored_flows_for_selected_procedure(selected_handle, &mut request),
            );
        assert_eq!(selection_calls, 0, "flow lookup never reselects");
        let brokk_bifrost_analysis::analyzer::semantic::service::CandidateProcedureOutcome::Selected(reselected) =
            workspace
                .selected_procedure_and_flows(&base, &mut request)
                .unwrap()
        else {
            panic!("the selecting path stopped");
        };
        assert_eq!(reselected.procedure, selected);
        assert_eq!(
            stored.unwrap().available_value().unwrap().as_ref(),
            Some(&reselected.flows),
            "the exact selected alternate keeps the selecting path's flows",
        );
        let base_call = base
            .call_site_handle(base.semantics().call_sites()[0].id)
            .unwrap();
        let alternate_call = selected
            .call_site_handle(selected.semantics().call_sites()[0].id)
            .unwrap();
        for refusal in [
            alternate_call
                .durable_locator()
                .validate_owner(&base)
                .unwrap_err(),
            base_call
                .durable_locator()
                .validate_owner(&selected)
                .unwrap_err(),
        ] {
            assert!(matches!(refusal, brokk_bifrost_analysis::analyzer::semantic::ProcedureLocalLocatorError::CandidateAlternateLocatorUntranslated { .. }));
        }
        for refusal in [
            base.resolve_durable_call(&alternate_call.durable_key())
                .unwrap_err(),
            selected
                .resolve_durable_call(&base_call.durable_key())
                .unwrap_err(),
        ] {
            assert_eq!(refusal.label(), "candidate_alternate_locator_untranslated");
        }
        assert!(
            base.resolve_durable_call(&base_call.durable_key())
                .unwrap()
                .is_some()
        );
        assert!(
            selected
                .resolve_durable_call(&alternate_call.durable_key())
                .unwrap()
                .is_some()
        );
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("caller")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let selected_caller = discovery
            .selected_procedure(&caller.durable_key(), &mut request)
            .unwrap();
        assert!(selected_caller.is_candidate_alternate());
        let row = selected_caller
            .semantics()
            .call_sites()
            .iter()
            .find(|row| {
                let call = selected_caller.call_site_handle(row.id).unwrap();
                let outcome = discovery.resolve_call(&call, &mut request).unwrap();
                outcome.available_value().is_some_and(|dispatch| {
                    dispatch
                        .candidates()
                        .iter()
                        .any(|candidate| candidate.target().id() == base.id())
                })
            })
            .unwrap();
        let span = selected_caller
            .semantics()
            .source_mapping(row.source)
            .unwrap()
            .locator
            .anchor()
            .span();
        let matched = matching_calls(
            &discovery,
            &artifact,
            (span.start_byte() as usize, span.end_byte() as usize),
            &mut request,
        )
        .unwrap();
        let (matched_owner, call) = matched
            .into_iter()
            .find(|(_, call)| call.id() == row.id)
            .unwrap();
        assert_eq!(matched_owner.durable_key(), selected_caller.durable_key());
        assert!(call.procedure().is_candidate_alternate());
        let refusal = call_structure::resolve_call_structure(
            &discovery,
            &caller
                .call_site_handle(caller.semantics().call_sites()[0].id)
                .unwrap()
                .durable_key(),
            &mut request,
        )
        .err()
        .unwrap();
        assert!(
            refusal
                .to_string()
                .contains("candidate_alternate_locator_untranslated")
        );
        let raw =
            call_structure::resolve_call_structure(&discovery, &call.durable_key(), &mut request)
                .unwrap();
        let projected = dispatch_from_structure(
            &discovery,
            &UnitCallModels::new(&workspace),
            raw,
            &mut request,
        )
        .unwrap();
        assert!(projected.handle.procedure().is_candidate_alternate());
        assert!(
            projected
                .dispatch
                .candidates
                .iter()
                .any(|candidate| candidate.procedure == selected.durable_key())
        );
        let dispatch = discovery.resolve_call(&call, &mut request).unwrap();
        let candidate = &dispatch.available_value().unwrap().candidates()[0];
        let resealed =
            brokk_bifrost_analysis::analyzer::semantic::service::reseal_selected_candidate(
                candidate,
                &call,
                &selected,
                brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
            )
            .unwrap();
        let bindings = discovery
            .call_bindings(&call, &resealed, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let bindings = bindings.available_value().unwrap();
        assert_eq!(bindings.callee(), &selected);
        assert!(bindings.callee().is_candidate_alternate());
        assert!(!bindings.bindings().is_empty());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10972+#11826+#11842: composition paired base flows or memoized gaps with another interpretation"
    )]
    fn composition_candidate_pair_and_receipt() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticEffect,
        };
        for (prefix, dependency, alternate, handle_first) in [
            ("", "log=\"0.4\"", true, true),
            ("", "log=\"0.4\"", true, false),
            ("", "log={package=\"other\",version=\"0.4\"}", false, true),
            ("mod fake {}", "log=\"0.4\"", false, true),
        ] {
            let source = format!(
                "{prefix}\nfn sink(x:u32)->u32 {{x}}\nfn emit(mut target:u32, value:u32) {{ log::info!(\"{{}}\", sink(log::debug!(\"{{}}\", {{target=value;value}}))); }}"
            );
            let source = if prefix.is_empty() {
                source
            } else {
                format!(
                    "{prefix}\nfn sink(x:u32)->u32 {{x}}\nfn emit(mut target:u32, value:u32) {{ use crate::fake as log; log::info!(\"{{}}\", sink({{ log::debug!(\"{{}}\", {{target=value;value}}) }})); }}"
                )
            };
            let project = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", format!("[package]\nname=\"pair-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\n{dependency}\n"))
                .file("src/lib.rs", &source).build();
            let filesystem =
                brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
            let workspace =
                WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                    .unwrap();
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            let live = CancellationToken::default();
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("src/lib.rs"),
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let id = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("emit")
                })
                .unwrap()
                .id();
            let base = artifact.procedure_handle(id).unwrap();
            let discovery = WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            );
            let base_flows = workspace.stored_partial_flows(&base).unwrap().unwrap();
            let assignment_count = |handle: &ProcedureHandle| {
                handle
                    .semantics()
                    .points()
                    .iter()
                    .flat_map(|point| &point.events)
                    .filter(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
                    .count()
            };
            let acquire_handle = || {
                workspace
                    .selected_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                    )
                    .unwrap()
                    .available_value()
                    .cloned()
                    .unwrap()
            };
            let mut handle = handle_first.then(acquire_handle);
            let mut first = None;
            for alternate_entry in [false, true] {
                let entry = if alternate_entry {
                    handle
                        .as_ref()
                        .expect("the first pair selected a handle")
                        .handle
                        .clone()
                } else {
                    base.clone()
                };
                let (pair, reads) = QueryReadReceipt::capture(workspace.analyzer(), || {
                    discovery
                        .selected_procedure_and_flows(
                            &entry.durable_key(),
                            &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                        )
                        .unwrap()
                });
                let handle = handle.get_or_insert_with(acquire_handle);
                assert_eq!(handle.handle, pair.procedure);
                assert_eq!(handle.side, pair.side);
                if !alternate
                    && !discovery
                        .bypasses_stored_flows(
                            &pair.procedure,
                            &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                        )
                        .unwrap()
                        .available_value()
                        .copied()
                        .unwrap_or(false)
                {
                    assert_eq!(pair.origin, brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::FileLocal, "published head must replay file-local relations");
                }
                assert_eq!(
                    pair.procedure.is_candidate_alternate(),
                    alternate,
                    "{prefix} {dependency}"
                );
                assert_eq!(
                    pair.procedure.semantics().call_sites().len()
                        > base.semantics().call_sites().len(),
                    alternate
                );
                assert_eq!(
                    assignment_count(&pair.procedure) > assignment_count(&base),
                    alternate
                );
                if alternate {
                    assert!(pair.flows.ports.len() > base_flows.ports.len());
                } else {
                    assert_eq!(pair.flows, base_flows);
                }
                // Dense call IDs in flow ports must belong to this interpretation.
                for port in &pair.flows.ports {
                    if let PartialFlowPort::CallReceiver { call }
                    | PartialFlowPort::CallArgument { call, .. }
                    | PartialFlowPort::CallResult { call, .. }
                    | PartialFlowPort::CallThrown { call } = port
                    {
                        assert!(pair.procedure.semantics().call_site(*call).is_some());
                    }
                }
                let (_, replay) = QueryReadReceipt::capture(workspace.analyzer(), || {
                    pair.admissions.replay(workspace.analyzer())
                });
                assert_eq!(reads.digest(), replay.digest());
                if alternate {
                    let execution = SemanticExecutionBudget::new(8);
                    let sweep = |h: &ProcedureHandle| {
                        openness_sweep(
                            &discovery,
                            h,
                            &execution,
                            &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                        )
                        .unwrap()
                    };
                    let expected = [sweep(&base), sweep(&pair.procedure)];
                    assert_ne!(expected[0], expected[1]);
                    assert_ne!(base.durable_key(), pair.procedure.durable_key());
                    let plan = ValueFlowPlan::try_new(
                        base.clone(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    )
                    .unwrap();
                    let mut classifications = None;
                    for order in [[0, 1], [1, 0]] {
                        // Prefetch each interpretation before classification through either alias.
                        let unit = next_unit_scope_id();
                        let provider = UnitCompositionProvider {
                            memo_owner: unit,
                            reader_unit: unit,
                            discovery: WorkspaceCompositionDiscovery::new(
                                &workspace,
                                WorkspaceValueFlowProvider::new(
                                    &workspace,
                                    ValueFlowCache::default(),
                                ),
                            ),
                            models: UnitCallModels::new(&workspace),
                            plan: &plan,
                            execution_budget: SemanticExecutionBudget::new(8),
                            max_callers: 128,
                            test_refused_call: None,
                            #[cfg(any(test, feature = "test-support"))]
                            test_budget_call: None,
                            #[cfg(any(test, feature = "test-support"))]
                            test_writeback_call: None,
                            #[cfg(any(test, feature = "test-support"))]
                            test_resolutions: RefCell::new(HashMap::new()),
                            #[cfg(any(test, feature = "test-support"))]
                            test_writeback_bindings: Cell::new(0),
                            attribution: workspace_memo_attribution(&workspace),
                            memo_budget: Arc::new(CompositionMemoBudget::new(usize::MAX)),
                            replay_owner: RefCell::new(UnitReplayOwner::default()),
                            partial: ReplayingMemo::new(RefCell::new(HashMap::new())),
                            dispatches: ReplayingMemo::new(RefCell::new(HashMap::new())),
                            sweeps: ReplayingMemo::new(RefCell::new(HashMap::new())),
                            openness: ReplayingMemo::new(RefCell::new(HashMap::new())),
                            excluded_callers: RefCell::new(Vec::new()),
                        };
                        for index in order {
                            let handle = [&base, &pair.procedure][index];
                            assert_eq!(
                                provider
                                    .openness_sweep(
                                        handle,
                                        &mut SemanticRequest::new(
                                            &mut SemanticBudget::default(),
                                            &live
                                        )
                                    )
                                    .unwrap(),
                                expected[index]
                            );
                        }
                        let answers = [&base, &pair.procedure].map(|entry| {
                            let (answer, receipt) =
                                QueryReadReceipt::capture(workspace.analyzer(), || {
                                    decide_openness(
                                        &provider.discovery,
                                        &provider,
                                        &entry.durable_key(),
                                        &mut SemanticRequest::new(
                                            &mut SemanticBudget::default(),
                                            &live,
                                        ),
                                    )
                                    .unwrap()
                                });
                            (format!("{answer:?}"), receipt.digest())
                        });
                        assert_eq!(answers[0], answers[1]);
                        if let Some(previous) = &classifications {
                            assert_eq!(previous, &answers);
                        }
                        classifications = Some(answers);
                        let stopped = CancellationToken::default();
                        stopped.cancel();
                        assert!(
                            decide_openness(
                                &provider.discovery,
                                &provider,
                                &entry.durable_key(),
                                &mut SemanticRequest::new(&mut SemanticBudget::default(), &stopped)
                            )
                            .is_err()
                        );
                    }
                }
                let signature = (
                    pair.procedure.is_candidate_alternate(),
                    pair.flows,
                    pair.admissions.digest(),
                );
                if let Some(first) = &first {
                    assert_eq!(first, &signature);
                }
                first = Some(signature);
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11935: a cancelled admission left a stale Complete(Base) for a later live request"
    )]
    fn cancelled_candidate_admission_is_not_retained_in_root_query() {
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"pair-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "fn sink(x:u32)->u32 {x}\nfn emit(mut target:u32, value:u32) { log::info!(\"{}\", sink(log::debug!(\"{}\", {target=value;value}))); }\n")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let base = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("emit")
            })
            .map(|p| artifact.procedure_handle(p.id()).unwrap())
            .unwrap();
        // Warm the retained arena in a separate root; admission must still run
        // in the fresh root below.
        workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap();
        drop(_scope);
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        // Wrapper entry and the two publication checks pass, then the
        // selection entry check passes; the first candidate check cancels.
        let cancelled = CancellationToken::cancel_after_checks_for_test(5);
        let result = workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancelled),
            )
            .unwrap();
        assert!(matches!(
            result,
            brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome::Cancelled { .. }
        ));
        let _live_answer = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &live);
        let outcome = workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap();
        let selected = outcome.available_value().unwrap();
        assert!(selected.handle.is_candidate_alternate());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4967: composition discarded an incomplete snapshot status when selected flows were not stored"
    )]
    fn selected_unstored_flows_preserve_incomplete_snapshot_status() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"unstored-flow\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", "pub fn subject(input: u8) -> u8 { input }\n")
            .build();
        let edited_source = "pub unsafe fn subject(ptr: *mut u8, input: u8) -> u8 { unsafe { *ptr = input; } input }\n";
        let edited_path = project.file("src/lib.rs").abs_path();
        let edited_project =
            brokk_bifrost_analysis::revision_input::tree_builder::revision_project_with_edits(
                project.root(),
                &[(&edited_path, edited_source)],
            );
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(edited_project, AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("subject")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        // A published generation can no longer pair stored rows with unpublished
        // buffer bytes (#22364), so force the unstored composition branch.
        assert!(
            workspace
                .stored_partial_flows(&procedure)
                .unwrap()
                .is_some()
        );
        let discovery = ForcedBypassDiscovery(
            WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            ),
            true,
            None,
        );
        let snapshot = discovery
            .procedure_snapshot(&procedure, &OracleCallContext::empty(), &mut request)
            .unwrap();
        assert!(
            !snapshot.is_complete(),
            "fixture must expose an incomplete provider outcome"
        );
        assert!(
            snapshot.available_value().is_some(),
            "fixture retains its represented relations"
        );
        let expected_label = snapshot.label().to_owned();
        let selected = discovery
            .selected_procedure_and_flows_handle(&procedure, &mut request)
            .unwrap();
        assert_eq!(
            selected.origin,
            brokk_bifrost_analysis::analyzer::semantic::service::PartialFlowOrigin::Workspace
        );
        assert!(
            selected.flows.has_undischarged_gap(),
            "{:#?}",
            selected.flows
        );
        assert!(!selected.flows.relations_proven(), "{:#?}", selected.flows);
        assert_eq!(
            selected.flows.detail.as_deref(),
            Some(expected_label.as_str())
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11910: a selected alternate handle passed back in missed its base's pinned selection"
    )]
    fn selected_alternate_handle_finds_its_pinned_selection() {
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"pair-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "fn sink(x:u32)->u32 {x}\nfn emit(mut target:u32, value:u32) { log::info!(\"{}\", sink(log::debug!(\"{}\", {target=value;value}))); }\n")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let live = CancellationToken::default();
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let base = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("emit")
            })
            .map(|p| artifact.procedure_handle(p.id()).unwrap())
            .unwrap();
        let first = workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap();
        let alternate = first.available_value().unwrap().handle.clone();
        assert!(alternate.is_candidate_alternate());
        // Wrapper entry, publication and selection entry checks pass; a rerun
        // of admission would cancel at its first candidate check. The pinned
        // selection must be found instead.
        let _answer = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &live);
        let cancelling = CancellationToken::cancel_after_checks_for_test(5);
        let again = workspace
            .selected_procedure_handle(
                &alternate,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancelling),
            )
            .unwrap();
        let again = again.available_value().expect("the pinned selection");
        assert_eq!(again.handle, alternate);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11910: a budget-stopped selection was retained for the rest of the root query"
    )]
    fn budget_stopped_candidate_selection_is_not_retained_in_root_query() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticWork,
        };

        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"pair-test\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nlog=\"0.4\"\n")
            .file("src/lib.rs", "fn sink(x:u32)->u32 {x}\nfn emit(mut target:u32, value:u32) { log::info!(\"{}\", sink(log::debug!(\"{}\", {target=value;value}))); }\n")
            .build();
        let filesystem =
            brokk_bifrost_analysis::analyzer::FilesystemProject::new(project.root()).unwrap();
        let workspace =
            WorkspaceAnalyzer::build_persisted(Arc::new(filesystem), AnalyzerConfig::default())
                .unwrap();
        let live = CancellationToken::default();
        let base = {
            let _scope = AnalyzerQueryScope::new(workspace.analyzer());
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("src/lib.rs"),
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("emit")
                })
                .map(|p| artifact.procedure_handle(p.id()).unwrap())
                .unwrap()
        };
        let starved = |call_sites: usize| {
            SemanticBudget::new(SemanticWork {
                call_sites,
                ..SemanticWork::default_limits()
            })
            .unwrap()
        };
        // The largest call-site limit that still stops the acquisition is the
        // last budget check before a selection exists: candidate admission.
        // Each probe runs in its own root, so no probe sees another's table.
        let stops = |call_sites: usize| {
            let _probe = AnalyzerQueryScope::new(workspace.analyzer());
            matches!(
                workspace
                    .selected_procedure_handle(
                        &base,
                        &mut SemanticRequest::new(&mut starved(call_sites), &live),
                    )
                    .unwrap(),
                brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome::ExceededBudget { .. }
            )
        };
        let (mut stopping, mut selecting) = (1, SemanticWork::default_limits().call_sites);
        assert!(stops(stopping) && !stops(selecting));
        while selecting - stopping > 1 {
            let middle = stopping + (selecting - stopping) / 2;
            if stops(middle) {
                stopping = middle;
            } else {
                selecting = middle;
            }
        }
        // One root query: the admission-stopped acquisition, then a
        // default-budget one, which must run admission and select.
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut starved = starved(stopping);
        let stopped = workspace
            .selected_procedure_handle(&base, &mut SemanticRequest::new(&mut starved, &live))
            .unwrap();
        assert!(
            matches!(
                stopped,
                brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome::ExceededBudget { .. }
            ),
            "{stopped:?}"
        );
        let _answer = AnalyzerQueryScope::with_cancellation(workspace.analyzer(), &live);
        let outcome = workspace
            .selected_procedure_handle(
                &base,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
            )
            .unwrap();
        let selected = outcome.available_value().unwrap();
        assert!(selected.handle.is_candidate_alternate());
    }

    #[test]
    fn composition_memo_hits_replay_reads_for_each_answer_shape() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn caller() { leaf(); } fn leaf() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let attribution = workspace_memo_attribution(&workspace);
        // The answer shapes include an empty result and an ordered result.
        for (class, answer) in [
            ("summary", vec![1]),
            ("local", vec![2]),
            ("dispatch", vec![3]),
            ("openness", vec![4]),
            ("sweep", Vec::new()),
            ("ordered", vec![5, 6]),
        ] {
            let memo = ReplayingMemo::new(RefCell::new(HashMap::new()));
            let key = ReadKey::Models(StableDigest::sha256(class.as_bytes()));
            let mut built = 0;
            let mut access = || {
                memo.read(&attribution.capability(), |entries, capture| {
                    if let Some(entry) = entries.borrow().get(&0).cloned() {
                        return Ok::<_, ()>(entry);
                    }
                    built += 1;
                    let entry = Arc::new(capture.build(|| {
                        workspace.analyzer().record_read(key.clone());
                        answer.clone()
                    }));
                    entries.borrow_mut().insert(0, Arc::clone(&entry));
                    Ok(entry)
                })
                .expect("memo access")
                .to_vec()
            };
            let (first, first_reads) = capture_query_reads(workspace.analyzer(), &mut access);
            let (second, second_reads) = capture_query_reads(workspace.analyzer(), &mut access);
            assert_eq!(first, second, "{class}");
            assert_eq!(built, 1, "{class} must hit");
            assert_eq!(first_reads.keys(), second_reads.keys(), "{class}");
            assert!(second_reads.keys().contains(&key), "{class}");
        }
    }

    #[test]
    fn composition_retains_only_run_constant_captures() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "fn main() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let attribution = workspace_memo_attribution(&workspace);
        for (cause, expected_builds) in [
            (ExecutionCause::BudgetRefusal, 2),
            (ExecutionCause::ConfiguredCap, 1),
        ] {
            let memo = ReplayingMemo::new(RefCell::new(HashMap::new()));
            let budget = CompositionMemoBudget::new(usize::MAX);
            let mut builds = 0;
            for _ in 0..2 {
                let value = memo
                    .read(&attribution.capability(), |entries, capture| {
                        if let Some(entry) = entries.borrow().get(&0).cloned() {
                            return Ok::<_, ()>(entry);
                        }
                        builds += 1;
                        let entry = capture.build(|| {
                            workspace
                                .analyzer()
                                .join_reuse_verdict(ReuseVerdict::ExecutionDependent(cause));
                            17
                        });
                        Ok(admit_composition_entry(entries, &0, entry, &budget, false))
                    })
                    .unwrap();
                assert_eq!(*value, 17);
            }
            assert_eq!(builds, expected_builds);
        }
    }

    #[test]
    fn zero_composition_budget_never_retains_an_answer_or_loses_its_reads() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn caller() { leaf(); } fn leaf() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let attribution = workspace_memo_attribution(&workspace);
        let memo = ReplayingMemo::new(RefCell::new(HashMap::new()));
        let budget = CompositionMemoBudget::new(0);
        let key = ReadKey::Models(StableDigest::sha256(b"zero budget"));
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                memo.read(&attribution.capability(), |entries, capture| {
                    assert!(entries.borrow().is_empty());
                    let entry = capture.build_weighted(|| {
                        workspace.analyzer().record_read(key.clone());
                        ((), 1)
                    });
                    Ok::<_, ()>(admit_composition_entry(entries, &0, entry, &budget, false))
                })
                .expect("zero budget access");
            });
            assert!(reads.keys().contains(&key));
        }
        assert_eq!(memo.account(|entries| entries.borrow().len()), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9746: review found the ordered memo charged only outer vectors of retained procedure rows"
    )]
    fn ordered_parts_nested_rows_exceed_memo_budget() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallReceiverTypeFact, CallSiteId, EvidenceId, ProcedureId, ProcedureKind,
            ProcedureSemanticsParts, SourceMappingId, SourcePosition, SourceSpan,
            procedure_parts_retained_bytes,
        };
        let position = SourcePosition::new(0, 0, 0);
        let span = SourceSpan::new(position, position).unwrap();
        let locator = crate::test_support::function_locator(
            "memo",
            "main.rs",
            Language::Rust,
            brokk_bifrost_analysis::analyzer::semantic::SemanticRole::Procedure,
            "caller",
            span,
        );
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.receiver_type_facts.push(CallReceiverTypeFact {
            call_site: CallSiteId::new(0),
            receiver_type: vec!["segment".into(); 2_000].into_boxed_slice(),
            member: "call".into(),
        });
        let outer_bytes = std::mem::size_of::<Option<ProcedureSemanticsParts>>()
            + parts.receiver_type_facts.capacity() * std::mem::size_of::<CallReceiverTypeFact>();
        let retained_bytes = std::mem::size_of::<Option<ProcedureSemanticsParts>>()
            + procedure_parts_retained_bytes(&parts);
        assert!(retained_bytes > outer_bytes);
        let budget = CompositionMemoBudget::new(outer_bytes + 1);
        let memo = RefCell::new(HashMap::new());
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn caller() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let attribution = workspace_memo_attribution(&workspace);
        let memo = ReplayingMemo::new(memo);
        memo.read(&attribution.capability(), |entries, capture| {
            let entry = capture.build_weighted(|| (parts, retained_bytes));
            Ok::<_, ()>(admit_composition_entry(entries, &0, entry, &budget, false))
        })
        .unwrap();
        assert_eq!(memo.account(|entries| entries.borrow().len()), 0);
    }

    #[test]
    fn retained_composition_memo_hit_replays_refusal() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn caller() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let attribution = workspace_memo_attribution(&workspace);
        let memo = ReplayingMemo::new(RefCell::new(HashMap::new()));
        let access = || {
            memo.read(&attribution.capability(), |entries, capture| {
                if let Some(entry) = entries.borrow().get(&0).cloned() {
                    return Ok::<_, ()>(entry);
                }
                let entry = Arc::new(capture.build(|| {
                    workspace.analyzer().refuse_read_reuse();
                    7
                }));
                entries.borrow_mut().insert(0, Arc::clone(&entry));
                Ok(entry)
            })
            .expect("refused memo access")
            .to_owned()
        };
        let (first, first_reads) = capture_query_reads(workspace.analyzer(), access);
        let (second, second_reads) = capture_query_reads(workspace.analyzer(), access);
        assert_eq!((first, second), (7, 7));
        assert!(first_reads.reuse_refused());
        assert!(second_reads.reuse_refused());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11953: a warm composition artifact hit dropped its fill's semantic-model read"
    )]
    fn warm_procedure_lookup_keeps_the_artifact_fill_reads() {
        use crate::value_flow::ValueFlowCache;
        use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, SemanticBudget};
        use brokk_bifrost_analysis::analyzer::{
            ChangedFacts, HeadInputs, LookupMemo, LookupReplayLimits, NoSummaryAnswers,
            verify_read_set,
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn caller() { leaf(); } fn leaf() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let live = CancellationToken::default();
        let key = {
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("main.rs"),
                    &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let caller = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("caller")
                })
                .unwrap()
                .id();
            artifact.procedure_handle(caller).unwrap().durable_key()
        };
        // Both lookups run in one root query, so the second hits the memo.
        let _scope = AnalyzerQueryScope::new(workspace.analyzer());
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let lookup = || {
            capture_query_reads(workspace.analyzer(), || {
                discovery
                    .procedure(
                        &key,
                        &mut SemanticRequest::new(&mut SemanticBudget::default(), &live),
                    )
                    .unwrap()
            })
            .1
            .keys()
        };
        let cold = lookup();
        let warm = lookup();
        assert_eq!(discovery.artifacts.account(|memo| memo.borrow().len()), 1);
        let models = cold
            .iter()
            .find_map(|key| match key {
                ReadKey::Models(models) => Some(*models),
                _ => None,
            })
            .unwrap_or_else(|| panic!("the fill reads the active model set: {cold:#?}"));
        assert_eq!(cold, warm);

        // A product validated from the warm receipt sees a model-set change.
        let placeholder = StableDigest::sha256(b"inputs this lookup does not read");
        let verify = |models| {
            verify_read_set(
                &workspace,
                &ChangedFacts::between(&workspace, &workspace),
                &HeadInputs {
                    models,
                    policy_semantic_hash: placeholder,
                    policy_source: placeholder,
                    configuration: placeholder,
                    epoch: placeholder,
                },
                &warm,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        assert!(verify(models).is_unchanged(), "{:?}", verify(models));
        let activated = verify(StableDigest::sha256(b"a pack was activated"));
        assert_eq!(
            activated.changed().map(|changed| &changed.key),
            Some(&ReadKey::Models(models)),
            "{activated:?}"
        );
    }
}

#[cfg(test)]
mod promotion_cause_tests {
    use super::*;

    #[test]
    fn only_a_request_stop_or_truncation_keeps_the_promotion_operational() {
        let budget = IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic));
        let exceeded = SemanticInputStatus::ExceededBudget {
            exceeded: brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetExceeded::new(
                brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetDimension::Procedures,
                1,
                2,
            ),
        };
        let cause = file_local_promotion_cause;
        // The head's own derivation is content whatever its status reads.
        for status in [
            SemanticInputStatus::Complete,
            SemanticInputStatus::Ambiguous,
            SemanticInputStatus::Unknown,
            SemanticInputStatus::Unproven,
            SemanticInputStatus::Unsupported {
                capability: SemanticCapability::Values,
            },
        ] {
            assert_eq!(
                cause(PartialFlowOutcome::Complete, status, false),
                IncompleteCause::Content
            );
        }
        assert_eq!(cause(PartialFlowOutcome::Complete, exceeded, false), budget);
        // A truncated candidate set or a lowering budget gap.
        assert_eq!(
            cause(
                PartialFlowOutcome::Complete,
                SemanticInputStatus::Unproven,
                true
            ),
            budget
        );
        assert_eq!(
            cause(
                PartialFlowOutcome::Complete,
                SemanticInputStatus::Cancelled,
                false
            ),
            IncompleteCause::Operational(OperationalCause::Cancelled)
        );
        // The less stable of the head and the projection wins.
        assert_eq!(
            cause(
                PartialFlowOutcome::ExceededBudget,
                SemanticInputStatus::Unknown,
                false
            ),
            budget
        );
        assert_eq!(
            cause(
                PartialFlowOutcome::Truncated,
                SemanticInputStatus::Unknown,
                false
            ),
            budget
        );
        assert_eq!(
            cause(PartialFlowOutcome::Error, exceeded, false),
            IncompleteCause::Operational(OperationalCause::Provider)
        );
        assert_eq!(
            cause(
                PartialFlowOutcome::Error,
                SemanticInputStatus::Cancelled,
                false
            ),
            IncompleteCause::Operational(OperationalCause::Cancelled)
        );
    }
}

#[cfg(test)]
mod return_demand_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::AccessPathTail;
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::{HeapSelector, PortId};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
        PartialFlow, PartialFlowOutcome,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#11268: unused callee tuple members incorrectly opened caller coverage")]
    fn returned_members_follow_caller_consumption() {
        let result = PartialFlowPort::CallResult {
            call: CallSiteId::new(0),
            ordinal: None,
        };
        let member = |root: PartialFlowPort, name: &str| PartialFlowPort::Heap {
            root: Box::new(root),
            selectors: vec![HeapSelector::Property(name.into())].into_boxed_slice(),
            tail: AccessPathTail::Exact,
        };
        let callee = vec![
            member(PartialFlowPort::NormalReturn, "a"),
            member(PartialFlowPort::NormalReturn, "b"),
        ];
        let returns = vec![(PartialFlowPort::NormalReturn, result.clone())];
        let make_rows = |ports, flows| {
            ProcedurePartialFlows::new(
                PartialFlowOutcome::Complete,
                None,
                ports,
                flows,
                false,
                true,
                Vec::new(),
            )
        };
        let mut caller = make_rows(vec![result.clone(), member(result.clone(), "a")], vec![]);
        assert!(returned_members_bound(&callee, &caller, &returns, |_| {
            false
        }));
        // #12777: a whole use of the result reaches every returned member,
        // because composition's whole-result crossing opens them all. A proven
        // caller is therefore covered whatever boundary consumes the whole
        // value, without a matching member port and without a destination
        // allowlist.
        for destination in [
            PartialFlowPort::CallArgument {
                call: CallSiteId::new(1),
                ordinal: 0,
            },
            member(PartialFlowPort::Parameter { ordinal: 0 }, "stored"),
            PartialFlowPort::NormalReturn,
            PartialFlowPort::Capture {
                slot: brokk_bifrost_analysis::analyzer::semantic::MemoryLocationId::new(0),
            },
        ] {
            caller.ports.push(destination);
            caller.flows.push(PartialFlow {
                from: PortId::new(0),
                to: PortId::new(2),
                uncertain: false,
                crossed: vec![Box::default()].into_boxed_slice(),
            });
            assert!(returned_members_bound(&callee, &caller, &returns, |_| {
                false
            }));
            caller.ports.truncate(2);
            caller.flows.clear();
        }
        // Unproven caller relations may hide member reads: every returned
        // member then needs a matching caller member port.
        let unproven = |ports| {
            ProcedurePartialFlows::new(
                PartialFlowOutcome::Complete,
                None,
                ports,
                Vec::new(),
                false,
                false,
                Vec::new(),
            )
        };
        let only_a = unproven(vec![result.clone(), member(result.clone(), "a")]);
        assert!(!only_a.relations_proven());
        assert!(!returned_members_bound(&callee, &only_a, &returns, |_| {
            false
        }));
        let both = unproven(vec![
            result.clone(),
            member(result.clone(), "a"),
            member(result.clone(), "b"),
        ]);
        assert!(returned_members_bound(&callee, &both, &returns, |_| false));
        caller.ports.push(member(result, "unmatched"));
        assert!(!returned_members_bound(&callee, &caller, &returns, |_| {
            false
        }));
    }
    #[test]
    fn boundary_member_completeness_preserves_operational_outcomes_on_callee_and_caller() {
        let complete_rows = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            None,
            Vec::new(),
            Vec::new(),
            false,
            true,
            Vec::new(),
        );
        let stopped = |outcome: PartialFlowOutcome| {
            ProcedurePartialFlows::new(
                outcome,
                None,
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
            )
        };
        let budget = IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic));
        let provider = IncompleteCause::Operational(OperationalCause::Provider);
        let cancelled = IncompleteCause::Operational(OperationalCause::Cancelled);

        let cause_of = |c: Completeness| match c {
            Completeness::Incomplete { cause, .. } => cause,
            Completeness::Complete => panic!("expected incomplete completeness"),
        };

        // Callee operational outcomes survive the subsequent `!callee_rows.relations_proven()` check.
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&stopped(PartialFlowOutcome::ExceededBudget)),
                Some(&complete_rows),
                &[],
                |_| false,
            )),
            budget
        );
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&stopped(PartialFlowOutcome::Truncated)),
                Some(&complete_rows),
                &[],
                |_| false,
            )),
            budget
        );
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&stopped(PartialFlowOutcome::Error)),
                Some(&complete_rows),
                &[],
                |_| false,
            )),
            provider
        );

        // Caller operational outcomes are preserved even when callee is Complete and returns are empty.
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&complete_rows),
                Some(&stopped(PartialFlowOutcome::ExceededBudget)),
                &[],
                |_| false,
            )),
            budget
        );
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&complete_rows),
                Some(&stopped(PartialFlowOutcome::Error)),
                &[],
                |_| false,
            )),
            provider
        );

        // Earlier Cancelled is never downgraded by Budget or Provider.
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::operational(OperationalCause::Cancelled, "cancelled"),
                Some(&stopped(PartialFlowOutcome::ExceededBudget)),
                Some(&stopped(PartialFlowOutcome::Error)),
                &[],
                |_| false,
            )),
            cancelled
        );

        // Content incompleteness stays Content when both rows are Complete with unproven callee relations.
        let unproven_complete = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            None,
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        assert_eq!(
            cause_of(apply_boundary_member_completeness(
                Completeness::Complete,
                Some(&unproven_complete),
                Some(&complete_rows),
                &[],
                |_| false,
            )),
            IncompleteCause::Content
        );
    }
}

#[cfg(test)]
#[path = "caller_lookup_tests.rs"]
mod caller_lookup_tests;
