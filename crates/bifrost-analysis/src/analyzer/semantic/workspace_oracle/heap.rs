//! Bounded point-sensitive heap, alias, and update-oracle materialization.
//!
//! The implementation follows semantic IR edges and effects only. It does not
//! reparse source or infer identities from names. Singleton population requires
//! the shared bounded SCC, activation and capture proof.

use crate::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle;

use crate::analyzer::semantic::workspace_oracle::common::Interruption;
use crate::analyzer::semantic::workspace_oracle::common::WorkStager;
use crate::analyzer::semantic::workspace_oracle::common::dedup_evidence;
use crate::analyzer::semantic::workspace_oracle::common::evidence_handle;
use crate::analyzer::semantic::workspace_oracle::common::evidence_quality;
use crate::analyzer::semantic::workspace_oracle::common::internal_contract;
use crate::analyzer::semantic::workspace_oracle::common::value_handle;

use crate::analyzer::semantic::workspace_oracle::value_flow::call_target_refinement_call;
use crate::analyzer::semantic::workspace_oracle::value_flow::constructor_allocation_identity_discharges_gap;
use crate::analyzer::semantic::workspace_oracle::value_flow::is_call_target_refinement_gap;

use crate::analyzer::semantic::AbstractLocation;
use crate::analyzer::semantic::AbstractObject;
use crate::analyzer::semantic::AbstractObjectIdentity;
use crate::analyzer::semantic::AccessPath;
use crate::analyzer::semantic::AccessPathAtPoint;
use crate::analyzer::semantic::AccessPathRoot;
use crate::analyzer::semantic::AliasQuery;
use crate::analyzer::semantic::AliasResult;
use crate::analyzer::semantic::CallBinding;
use crate::analyzer::semantic::CallResultHandle;
use crate::analyzer::semantic::CallSiteHandle;
use crate::analyzer::semantic::CandidateCoverage;
use crate::analyzer::semantic::CaptureSource;
use crate::analyzer::semantic::ClosedOriginEdge;
use crate::analyzer::semantic::DispatchBoundaryKind;
use crate::analyzer::semantic::DispatchOracle;
use crate::analyzer::semantic::DispatchResult;
use crate::analyzer::semantic::EscapeStatus;
use crate::analyzer::semantic::EvidenceCompleteness;
use crate::analyzer::semantic::EvidenceHandle;
use crate::analyzer::semantic::FreshObjectPublicationQuery;
use crate::analyzer::semantic::FreshObjectPublicationResult;
use crate::analyzer::semantic::HeapOracle;
use crate::analyzer::semantic::LocationResult;
use crate::analyzer::semantic::MemoryLocationKind;
use crate::analyzer::semantic::ObjectCardinality;
use crate::analyzer::semantic::ObservationPhase;
use crate::analyzer::semantic::OracleContractError;
use crate::analyzer::semantic::PointsToResult;
use crate::analyzer::semantic::ProcedureHandle;
use crate::analyzer::semantic::ProcedurePortHandle;
use crate::analyzer::semantic::ProcedurePortKind;
use crate::analyzer::semantic::ProofStatus;
use crate::analyzer::semantic::SemanticArtifact;
use crate::analyzer::semantic::SemanticCallSite;
use crate::analyzer::semantic::SemanticEffect;
use crate::analyzer::semantic::SemanticGap;
use crate::analyzer::semantic::SemanticGapImpact;
use crate::analyzer::semantic::SemanticGapSubject;
use crate::analyzer::semantic::SemanticOutcome;
use crate::analyzer::semantic::SemanticPlace;
use crate::analyzer::semantic::SemanticProviderError;
use crate::analyzer::semantic::SemanticRequest;
use crate::analyzer::semantic::SemanticValueKind;
use crate::analyzer::semantic::SemanticWork;
use crate::analyzer::semantic::StoreAtPoint;
use crate::analyzer::semantic::UpdateEligibility;
use crate::analyzer::semantic::ValueAtPoint;
use crate::analyzer::semantic::ValueFlowEndpoint;
use crate::analyzer::semantic::ValueFlowKind;
use crate::analyzer::semantic::ValueFlowOracle;
use crate::analyzer::semantic::ValueFlowRelationKind;
use crate::analyzer::semantic::ValueHandle;
use crate::analyzer::semantic::WeakUpdateReason;
use crate::analyzer::semantic::assignment_transfer;
use crate::analyzer::semantic::closed_value_origin;

use crate::analyzer::semantic_model::CompiledProcedureSummary;
use crate::analyzer::semantic_model::CompiledSummaryEffect;
use crate::analyzer::semantic_model::CompiledSummaryExitKind;
use crate::analyzer::semantic_model::CompiledSummaryInput;
use crate::analyzer::semantic_model::CompiledSummaryOutput;
use crate::analyzer::semantic_model::CompiledSummaryValuePreservation;
use crate::analyzer::semantic_model::CompiledSummaryValueTransferKind;
use crate::analyzer::semantic_model::Completeness;
use crate::analyzer::semantic_model::SemanticModelMatchDisposition;
use crate::analyzer::semantic_model::compiled_flow_claims_agree;
use crate::analyzer::semantic_model::target_needs_override_claim;

use crate::analyzer::usages::CallRelationLimits;
use crate::analyzer::usages::CallRelationService;
use crate::analyzer::usages::UsageProof;
use crate::analyzer::usages::UsageProofAuthority;

use crate::analyzer::AnalyzerQueryScope;
use crate::analyzer::QueryScope;

use crate::hash::{HashMap, HashSet};

pub use brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::heap::*;

use std::sync::Arc;

/// The heap's selected modeled-result classification before it erases its
/// provider, output, and external-target provenance.
#[derive(Debug, Clone)]
pub(crate) struct ModeledExternalCallResultSelection {
    pub disposition: ModeledExternalCallResult,
    pub target: crate::analyzer::store::active_models::UnmaterializedExternalTarget,
    pub summary: crate::analyzer::store::active_models::ActivatedProcedureSummary,
    pub summary_disposition: SemanticModelMatchDisposition,
    pub selected_allocation: Option<usize>,
}

/// Exact caller-local Fresh origin, with no fabricated local callee or Return.
#[derive(Debug, Clone)]
pub struct ModeledFreshCallResultOrigin {
    pub call: CallSiteHandle,
    pub result: ValueHandle,
    pub ordinal: u32,
    pub caller_context: crate::analyzer::semantic::OracleCallContext,
    pub target: crate::analyzer::store::active_models::UnmaterializedExternalTarget,
    pub summary: crate::analyzer::store::active_models::ActivatedProcedureSummary,
    pub disposition: ModeledExternalCallResult,
    pub summary_disposition: SemanticModelMatchDisposition,
    pub selected_allocation: usize,
    pub dispatch: SemanticOutcome<DispatchResult>,
}

impl ModeledFreshCallResultOrigin {
    /// Recheck the heap's exact selected Fresh effect against this materialized
    /// normal result before carrying its call-target question to a language proof.
    pub fn proves_complete_fresh_result(&self) -> bool {
        let Some(call) = self.call.procedure().semantics().call_site(self.call.id()) else {
            return false;
        };
        if !matches!(self.disposition, ModeledExternalCallResult::Fresh)
            || self.summary_disposition != SemanticModelMatchDisposition::Unique
            || self.summary.record.completeness != Completeness::Complete
            || self
                .summary
                .bind_unmaterialized_call_shape(&self.target)
                .is_none()
            || call.normal_result_values().nth(self.ordinal as usize) != Some(self.result.id())
        {
            return false;
        }
        matches!(self.summary.record.effects.get(self.selected_allocation),
        Some(CompiledSummaryEffect::Allocation { output, .. }) if match output {
            CompiledSummaryOutput::NormalReturn { path: None } => self.ordinal == 0,
            CompiledSummaryOutput::IndexedNormalReturn { ordinal, path: None } => *ordinal == self.ordinal,
            _ => false,
        })
    }
}

/// Producer-owned origin of an exact complete modeled normal result.
#[derive(Debug, Clone)]
pub enum ModeledCallResultOrigin {
    Fresh(Box<ModeledFreshCallResultOrigin>),
    ReceiverIdentity(ModeledReceiverIdentityOrigin),
}

/// A complete selected receiver-to-result identity. Construction stays in the
/// producer so consumers cannot re-derive a certificate from names or shape.
#[derive(Debug, Clone)]
pub struct ModeledReceiverIdentityOrigin {
    call: CallSiteHandle,
    result: ValueHandle,
    ordinal: u32,
    caller_context: Arc<crate::analyzer::semantic::OracleCallContext>,
    receiver: ValueHandle,
    _resident_rows: Arc<()>,
}

impl ModeledReceiverIdentityOrigin {
    pub fn call(&self) -> &CallSiteHandle {
        &self.call
    }
    pub fn result(&self) -> &ValueHandle {
        &self.result
    }
    pub fn ordinal(&self) -> u32 {
        self.ordinal
    }
    pub fn caller_context(&self) -> &crate::analyzer::semantic::OracleCallContext {
        &self.caller_context
    }
    pub fn receiver(&self) -> &ValueHandle {
        &self.receiver
    }
}

/// Optional exact modeled-origin projection for a heap oracle.
pub trait ModeledFreshResultOracle: HeapOracle {
    /// Return a typed selected origin, retaining the Fresh-only API as the
    /// compatible projection for providers that have not implemented Receiver.
    fn modeled_call_result_origin(
        &self,
        call: &CallSiteHandle,
        result: &ValueHandle,
        context: &crate::analyzer::semantic::OracleCallContext,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ModeledCallResultOrigin>, SemanticProviderError> {
        self.modeled_fresh_call_result_origin(call, result, context, dispatch, request)
            .map(|origin| origin.map(|origin| ModeledCallResultOrigin::Fresh(Box::new(origin))))
    }

    fn modeled_fresh_call_result_origin(
        &self,
        _call: &CallSiteHandle,
        _result: &ValueHandle,
        _context: &crate::analyzer::semantic::OracleCallContext,
        _dispatch: &SemanticOutcome<DispatchResult>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ModeledFreshCallResultOrigin>, SemanticProviderError> {
        Ok(None)
    }
}

/// Return the one complete, override-covering summary for a proven external
/// boundary. A summary that declares an input escape also closes the caller's
/// argument-evaluation gap: the external body is absent, but the reviewed
/// summary accounts for the value crossing that boundary.
fn summary_bindings_agree(
    first: &CompiledProcedureSummary,
    first_mapping: Option<&[u32]>,
    other: &CompiledProcedureSummary,
    other_mapping: Option<&[u32]>,
) -> bool {
    compiled_flow_claims_agree(first, other) && first_mapping == other_mapping
}

fn complete_external_summary_selection(
    oracle: &WorkspaceSemanticOracle<'_>,
    dispatch: &DispatchResult,
) -> Option<(
    crate::analyzer::store::active_models::ActivatedProcedureSummary,
    SemanticModelMatchDisposition,
)> {
    let [boundary] = dispatch.boundaries() else {
        return None;
    };
    let (DispatchBoundaryKind::External(Some(locator)), Some(target)) =
        (&boundary.kind, boundary.unmaterialized_external_target())
    else {
        return None;
    };
    if locator != target.locator() || !matches!(boundary.proof, ProofStatus::Proven) {
        return None;
    }
    let matched = oracle.admitted_external_procedure_summaries(target)?;
    let summary = match matched.disposition {
        SemanticModelMatchDisposition::Unique => {
            let [selected] = matched.records.as_slice() else {
                return None;
            };
            selected.clone()
        }
        SemanticModelMatchDisposition::Conflict => {
            let (first, rest) = matched.records.split_first()?;
            (!rest.is_empty()
                && rest.iter().all(|other| {
                    summary_bindings_agree(
                        &first.record,
                        first.actual_to_formal.as_deref(),
                        &other.record,
                        other.actual_to_formal.as_deref(),
                    )
                }))
            .then(|| first.clone())?
        }
        SemanticModelMatchDisposition::Empty | SemanticModelMatchDisposition::Open(_) => {
            return None;
        }
    };
    (summary.record.completeness == Completeness::Complete
        && (!target_needs_override_claim(target.has_receiver(), false)
            || summary.record.covers_overrides))
        .then_some((summary, matched.disposition))
}

// Heap identity and update proofs must retire the same cleanup obligations
// as value-flow projection. Run the shared proof in this consumer's receipt.
pub(super) fn discharged_inert_drop_gaps(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<super::dispatch::gap_sweep::DischargedGaps, InterruptionOrProvider> {
    if procedure.semantics().gaps().is_empty() {
        return Ok(super::dispatch::gap_sweep::DischargedGaps::empty());
    }
    let cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
    let note = || {
        if let Some(cpu) = cpu {
            crate::profiling::note_with(|| {
                format!(
                    "heap.inert_drop calls=1 gaps={} cpu_ns={}",
                    procedure.semantics().gaps().len(),
                    crate::profiling::thread_cpu_time()
                        .saturating_sub(cpu)
                        .as_nanos()
                )
            });
        }
    };
    let mut sweep = super::dispatch::GapSweep::new(oracle.workspace, procedure);
    let before = staged.budget.used();
    if let Some(discharged) = sweep.replay(&mut staged.request(cancellation)) {
        staged.work = staged
            .work
            .conservative_add(staged.budget.used().saturating_sub(before));
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        note();
        return Ok(discharged);
    }
    sweep.start();
    let mut discharged = HashSet::default();
    let mut memo = None;
    for logical in procedure.semantics().logical_gaps() {
        let before = staged.budget.used();
        let verdict = super::value_flow::logical_gap_is_discharged(
            oracle,
            logical,
            procedure,
            &mut staged.request(cancellation),
            &mut memo,
        )
        .map_err(InterruptionOrProvider::Provider)?;
        sweep.observe_verdict(verdict);
        staged.work = staged
            .work
            .conservative_add(staged.budget.used().saturating_sub(before));
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        if let super::value_flow::GapDischargeVerdict::RefusedByRequestBudget(exceeded) = verdict {
            return Err(InterruptionOrProvider::Interruption(Interruption::Budget(
                exceeded,
            )));
        }
        if verdict == super::value_flow::GapDischargeVerdict::Discharged {
            discharged.insert(logical.key());
        }
    }
    note();
    let discharged = std::sync::Arc::new(discharged);
    let discharged = sweep.finish(discharged, &staged.request(cancellation));
    Ok(discharged)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn call_gap_discharges_value(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    gap: &SemanticGap,
    value: crate::analyzer::semantic::ValueId,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<bool, InterruptionOrProvider> {
    let Some(call_id) = call_target_refinement_call(procedure.semantics(), gap) else {
        return Ok(false);
    };
    let call_row = procedure
        .semantics()
        .call_site(call_id)
        .expect("call-target refinement gap has a validated call site");
    if !call_row
        .receiver
        .into_iter()
        .chain(call_row.arguments.iter().map(|argument| argument.value))
        .any(|actual| actual == value)
    {
        return Ok(false);
    }
    let call = procedure
        .call_site_handle(call_id)
        .expect("validated call site");
    let dispatch_outcome = {
        let mut request = staged.request(cancellation);
        oracle
            .resolve_call(&call, &mut request)
            .map_err(InterruptionOrProvider::Provider)?
    };
    staged.work = staged.work.conservative_add(dispatch_outcome.work());
    if let Some(interruption) = outcome_interruption(&dispatch_outcome) {
        return Err(InterruptionOrProvider::Interruption(interruption));
    }
    let Some(dispatch) = dispatch_outcome.available_value() else {
        return Ok(false);
    };
    // Reference preparation passes the evaluated pointer value, not its
    // variable's place. Target/body uncertainty can still open pointee
    // contents, but cannot replace this already-evaluated value's identity.
    if call_row.receiver == Some(value)
        && dispatch.member_receiver_preparation()
            == Some(crate::analyzer::semantic::MemberReceiverPreparation::Reference)
    {
        return Ok(true);
    }
    let Some((selected, _)) = complete_external_summary_selection(oracle, dispatch) else {
        return Ok(false);
    };
    let [boundary] = dispatch.boundaries() else {
        return Ok(false);
    };
    let Some(target) = boundary.unmaterialized_external_target() else {
        return Ok(false);
    };
    let summary: &CompiledProcedureSummary = &selected.record;
    let preserves = complete_external_summary_preserves_receiver(summary, call_row, value);
    use crate::analyzer::semantic::workspace_oracle::heap::ExternalSummaryReceiverMode;
    let receiver_mode = if target.receiver_is_first_argument() {
        ExternalSummaryReceiverMode::FirstFormalExtension
    } else if !target.has_receiver() {
        ExternalSummaryReceiverMode::Receiverless
    } else if target.implicit_receiver {
        ExternalSummaryReceiverMode::ProvenImplicitInstance
    } else {
        ExternalSummaryReceiverMode::Instance
    };
    let escapes = complete_external_summary_escapes_value(
        summary,
        &call,
        receiver_mode,
        selected.actual_to_formal.as_deref(),
        value,
    );
    Ok(preserves || escapes)
}

mod private_cells;
use private_cells::mirrored_private_cell_binding;

/// Return the object identity an activated complete summary assigns to one
/// exact external call result. The ordinary heap trace cannot materialize a
/// body outside the workspace, so it would otherwise retain a symbolic value
/// with open coverage even when the summary proves either a fresh normal result
/// or a receiver-to-return identity.
pub(crate) fn modeled_external_call_result(
    oracle: &WorkspaceSemanticOracle<'_>,
    dispatch: &DispatchResult,
    call_row: &SemanticCallSite,
    procedure: &ProcedureHandle,
    result: crate::analyzer::semantic::ValueId,
) -> Option<ModeledExternalCallResultSelection> {
    let (summary, summary_disposition) = complete_external_summary_selection(oracle, dispatch)?;
    // Agreeing but conflicting suppliers do not establish one exact allocation
    // origin. Preserve the unresolved boundary instead of minting a singleton.
    if summary_disposition != SemanticModelMatchDisposition::Unique {
        return None;
    }
    let [boundary] = dispatch.boundaries() else {
        return None;
    };
    let target = boundary.unmaterialized_external_target()?.clone();
    let selected_output = |output: &CompiledSummaryOutput| match output {
        CompiledSummaryOutput::NormalReturn { path: None } => {
            call_row.normal_result(0) == Some(result)
        }
        CompiledSummaryOutput::IndexedNormalReturn {
            ordinal,
            path: None,
        } => {
            usize::try_from(*ordinal)
                .ok()
                .and_then(|index| call_row.normal_result(index))
                == Some(result)
        }
        _ => false,
    };

    let receiver_identity = summary.record.transfers.iter().any(|transfer| {
        transfer.exit_kind == CompiledSummaryExitKind::Normal
            && matches!(
                transfer.input,
                CompiledSummaryInput::Receiver { path: None }
            )
            && selected_output(&transfer.output)
            && matches!(
                transfer.value_transfer.as_ref().map(|value| &value.kind),
                Some(CompiledSummaryValueTransferKind::Conversion {
                    preservation: CompiledSummaryValuePreservation::Identity,
                })
            )
    });
    let selected_allocation = summary.record.effects.iter().position(|effect| {
        matches!(effect, CompiledSummaryEffect::Allocation { output, .. } if selected_output(output))
    });
    let fresh_result = selected_allocation.is_some();
    // Both readers use this classification. A contradictory summary cannot
    // establish either receiver identity or fresh-result identity.
    if receiver_identity {
        if fresh_result {
            return None;
        }
        let receiver = procedure.value_handle(call_row.receiver?)?;
        return Some(ModeledExternalCallResultSelection {
            disposition: ModeledExternalCallResult::Receiver(receiver),
            target,
            summary,
            summary_disposition,
            selected_allocation,
        });
    }
    fresh_result.then_some(ModeledExternalCallResultSelection {
        disposition: ModeledExternalCallResult::Fresh,
        target,
        summary,
        summary_disposition,
        selected_allocation,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_call_result(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    state: &TraceState,
    inherited_evidence: &EvidenceTrail,
    drafts: &mut Vec<ObjectDraft>,
    cyclic: &mut Option<Option<CyclicRegions>>,
    continuations: &mut Vec<(TraceState, EvidenceTrail)>,
    receiver_residency: &mut Vec<std::sync::Arc<()>>,
    expansion_depth: usize,
    boundary: usize,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<Option<CallResultResolution>, InterruptionOrProvider> {
    let procedure = query.point().procedure();
    if cancellation.is_cancelled() {
        return Err(InterruptionOrProvider::Interruption(
            Interruption::Cancelled,
        ));
    }
    let Some(call_ids) = procedure
        .semantics()
        .call_result_site_ids(state.value, state.point)
    else {
        return Ok(None);
    };
    let mut resolution = CallResultResolution {
        ambiguous: call_ids.len() > 1,
        ..CallResultResolution::default()
    };
    for call_id in call_ids {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        let call_row = procedure.semantics().call_site(*call_id).ok_or_else(|| {
            InterruptionOrProvider::Provider(SemanticProviderError::internal(
                "call-result index reached a stale call site",
            ))
        })?;
        let call_resolution = materialize_one_call_result(
            oracle,
            query,
            state,
            call_row,
            inherited_evidence,
            drafts,
            cyclic,
            continuations,
            receiver_residency,
            expansion_depth,
            boundary,
            limits,
            staged,
            cancellation,
        )?;
        resolution.open |= call_resolution.open;
        resolution.truncated |= call_resolution.truncated;
        resolution.ambiguous |= call_resolution.ambiguous;
    }
    Ok(Some(resolution))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_one_call_result(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    state: &TraceState,
    call_row: &SemanticCallSite,
    inherited_evidence: &EvidenceTrail,
    drafts: &mut Vec<ObjectDraft>,
    cyclic: &mut Option<Option<CyclicRegions>>,
    continuations: &mut Vec<(TraceState, EvidenceTrail)>,
    receiver_residency: &mut Vec<std::sync::Arc<()>>,
    expansion_depth: usize,
    boundary: usize,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<CallResultResolution, InterruptionOrProvider> {
    let procedure = query.point().procedure();
    let call = procedure.call_site_handle(call_row.id).ok_or_else(|| {
        InterruptionOrProvider::Provider(SemanticProviderError::internal(
            "call-result trace reached a stale call site",
        ))
    })?;
    let result = value_handle(procedure, state.value).map_err(InterruptionOrProvider::Provider)?;
    let result_row = procedure
        .semantics()
        .value(state.value)
        .expect("value handles are validated at construction");
    let caller_evidence = dedup_evidence(
        inherited_evidence.to_vec().into_iter().chain([
            evidence_handle(procedure, call_row.evidence)
                .map_err(InterruptionOrProvider::Provider)?,
            evidence_handle(procedure, result_row.evidence)
                .map_err(InterruptionOrProvider::Provider)?,
        ]),
    );
    let initial_candidates = drafts.len();
    let mut resolution = CallResultResolution::default();

    let dispatch_outcome = {
        let mut request = staged.request(cancellation);
        oracle
            .resolve_call(&call, &mut request)
            .map_err(InterruptionOrProvider::Provider)?
    };
    staged.work = staged.work.conservative_add(dispatch_outcome.work());
    if let Some(interruption) = outcome_interruption(&dispatch_outcome) {
        return Err(InterruptionOrProvider::Interruption(interruption));
    }
    resolution.open |= outcome_is_open(&dispatch_outcome);
    resolution.ambiguous |= outcome_is_ambiguous(&dispatch_outcome);
    let Some(dispatch) = dispatch_outcome.available_value() else {
        let draft = symbolic_object(procedure, result, caller_evidence)
            .map_err(InterruptionOrProvider::Provider)?;
        push_trace_object(
            &mut *drafts,
            draft.object,
            draft.evidence,
            &state.alternative_quality,
        );
        resolution.open = true;
        return Ok(resolution);
    };
    let modeled_external_result = dispatch_outcome
        .is_complete()
        .then(|| modeled_external_call_result(oracle, dispatch, call_row, procedure, result.id()))
        .flatten();
    resolution.absorb_coverage(dispatch.coverage());
    resolution.open |= !dispatch.boundaries().is_empty();

    if let Some(modeled_external_result) = modeled_external_result {
        match modeled_external_result.disposition {
            ModeledExternalCallResult::Fresh => {
                let draft = allocation_site_object_draft(
                    procedure,
                    query,
                    AbstractObjectIdentity::Value(result.clone()),
                    call_row.point,
                    result.id(),
                    None,
                    &caller_evidence,
                    &[],
                    cyclic,
                    staged,
                    cancellation,
                )?;
                push_trace_object(
                    drafts,
                    draft.object,
                    draft.evidence,
                    &state.alternative_quality,
                );
            }
            ModeledExternalCallResult::Receiver(receiver) => {
                // Continue before the call through the actual receiver producer.
                // Reusing this bounded trace preserves allocation identity and
                // its population instead of minting a symbolic result wrapper.
                if state.summary_depth >= limits.summary_depth() {
                    resolution.truncated = true;
                } else {
                    // One pending entry, one visited entry, lease-vector slot,
                    // and copied trail nodes. The query retains this admission
                    // until its trace containers are destroyed.
                    let rows = caller_evidence.len().saturating_mul(2).saturating_add(3);
                    receiver_residency.push(private_cells::retain_index_rows(staged, rows)?);
                    let trail = caller_evidence
                        .iter()
                        .cloned()
                        .fold(EvidenceTrail::default(), |trail, evidence| {
                            trail.with(evidence)
                        });
                    continuations.push((
                        TraceState {
                            value: receiver.id(),
                            point: call_row.point,
                            event_limit: 0,
                            summary_depth: state.summary_depth + 1,
                            alternative_quality: state.alternative_quality.clone(),
                        },
                        trail,
                    ));
                }
            }
        }
        // The summary is selected for the exact resolver-owned target and is
        // complete, so its return identity closes the external boundary for
        // this points-to query.
        resolution.open = false;
        return Ok(resolution);
    }

    for candidate in dispatch.candidates() {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        let bindings_outcome = {
            let mut request = staged.request(cancellation);
            oracle
                .call_bindings(&call, candidate, query.context(), &mut request)
                .map_err(InterruptionOrProvider::Provider)?
        };
        staged.work = staged.work.conservative_add(bindings_outcome.work());
        if let Some(interruption) = outcome_interruption(&bindings_outcome) {
            return Err(InterruptionOrProvider::Interruption(interruption));
        }
        resolution.open |= outcome_is_open(&bindings_outcome);
        resolution.ambiguous |= outcome_is_ambiguous(&bindings_outcome);
        let Some(bindings) = bindings_outcome.available_value() else {
            resolution.open = true;
            continue;
        };
        resolution.absorb_coverage(bindings.coverage());

        let callee_context = query.context().extended(call.clone(), limits);
        resolution.open |= oracle.call_context_truncated(&callee_context);
        let flow_outcome = {
            let mut request = staged.request(cancellation);
            oracle
                .procedure_relations(candidate.target(), &callee_context, &mut request)
                .map_err(InterruptionOrProvider::Provider)?
        };
        staged.work = staged.work.conservative_add(flow_outcome.work());
        if let Some(interruption) = outcome_interruption(&flow_outcome) {
            return Err(InterruptionOrProvider::Interruption(interruption));
        }
        resolution.ambiguous |= outcome_is_ambiguous(&flow_outcome);
        let Some(flow) = flow_outcome.available_value() else {
            resolution.open = true;
            continue;
        };

        let handle = match CallResultHandle::new(bindings, flow, &result, limits) {
            Ok(handle) => handle,
            Err(OracleContractError::LimitExceeded { .. }) => {
                resolution.truncated = true;
                continue;
            }
            Err(OracleContractError::InvalidAccessRoot(_)) => {
                resolution.open = true;
                continue;
            }
            Err(error) => {
                return Err(InterruptionOrProvider::Provider(internal_contract(
                    "invalid call-result object",
                    error,
                )));
            }
        };
        let mut quality = (candidate.proof().clone(), candidate.completeness().clone());
        for relation in handle.return_relations() {
            quality = merge_quality(
                &quality,
                &(relation.proof.clone(), relation.completeness.clone()),
            );
        }
        let (coverage, object, object_evidence) = call_result_pointee_coverage(
            oracle,
            query,
            call_row,
            &handle,
            flow.coverage(),
            outcome_is_open(&flow_outcome),
            !resolution.open
                && !resolution.ambiguous
                && !resolution.truncated
                && dispatch.candidates().len() == 1
                && quality.0.establishes_complete_evidence(&quality.1),
            &caller_evidence,
            cyclic,
            expansion_depth,
            boundary,
            limits,
            staged,
            cancellation,
        )?;
        resolution.absorb_coverage(coverage);
        let quality = state
            .alternative_quality
            .as_ref()
            .map_or(quality.clone(), |alternative| {
                merge_quality(alternative, &quality)
            });
        push_object_with_quality(drafts, object, object_evidence, quality);
    }

    if drafts.len() == initial_candidates {
        let draft = symbolic_object(procedure, result, caller_evidence)
            .map_err(InterruptionOrProvider::Provider)?;
        push_trace_object(
            drafts,
            draft.object,
            draft.evidence,
            &state.alternative_quality,
        );
        resolution.open = true;
    }
    Ok(resolution)
}

/// One owner decides an opaque CallResult's pointee coverage. The stronger
/// branch closes WHICH object only; the ValueFlow snapshot remains unchanged.
/// Failure returns exactly the whole-flow coverage and an unknown population.
#[allow(clippy::too_many_arguments)]
fn call_result_pointee_coverage(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    call: &SemanticCallSite,
    root: &CallResultHandle,
    flow_coverage: CandidateCoverage,
    flow_open: bool,
    binding_closed: bool,
    evidence: &[EvidenceHandle],
    cyclic: &mut Option<Option<CyclicRegions>>,
    expansion_depth: usize,
    boundary: usize,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<(CandidateCoverage, AbstractObject, Vec<EvidenceHandle>), InterruptionOrProvider> {
    let fallback_coverage = if flow_coverage == CandidateCoverage::Truncated {
        CandidateCoverage::Truncated
    } else if flow_open {
        CandidateCoverage::Open
    } else {
        flow_coverage
    };
    let fallback = || {
        AbstractObject::new(
            AbstractObjectIdentity::CallResult(root.clone()),
            ObjectCardinality::Unknown,
        )
        .map(|object| (fallback_coverage, object, evidence.to_vec()))
        .map_err(|error| {
            InterruptionOrProvider::Provider(internal_contract("invalid opaque call result", error))
        })
    };
    if !binding_closed
        || flow_coverage == CandidateCoverage::Truncated
        || expansion_depth >= limits.summary_depth()
        || root.return_relations().len() != 1
        || !root.binding_relation().record().is_proven_complete()
        || oracle.call_context_truncated(root.callee_context())
    {
        return fallback();
    }
    let scratch = staged.budget.scratch_mark();
    let owned = owned_normal_return_is_fresh(
        oracle,
        root,
        limits,
        staged,
        cancellation,
        expansion_depth,
        boundary,
    );
    // The callee proof is a flag, not retained caller-arena data.
    staged.budget.release_scratch_since(&scratch);
    if !owned? {
        return fallback();
    }
    let site = allocation_site_object_draft(
        query.point().procedure(),
        query,
        AbstractObjectIdentity::CallResult(root.clone()),
        call.point,
        root.result().id(),
        None,
        evidence,
        // Callee evidence is retained in the query's reads and CallResult
        // return relations. Candidate evidence belongs to the caller arena;
        // importing a callee handle here violates the arena's scope contract.
        &[],
        cyclic,
        staged,
        cancellation,
    )?;
    if site.object.cardinality() != ObjectCardinality::Singleton {
        return fallback();
    }
    Ok((CandidateCoverage::Exhaustive, site.object, site.evidence))
}

/// One owned-return freshness proof; neither consumer infers freshness from
/// a CallResult shape or Singleton qualifier. All proof data stays query-local.
#[allow(clippy::too_many_arguments)]
fn owned_normal_return_is_fresh(
    oracle: &WorkspaceSemanticOracle<'_>,
    root: &CallResultHandle,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
    expansion_depth: usize,
    boundary: usize,
) -> Result<bool, InterruptionOrProvider> {
    if expansion_depth >= limits.summary_depth()
        || root.return_relations().len() != 1
        || !root.binding_relation().record().is_proven_complete()
        || oracle.call_context_truncated(root.callee_context())
    {
        return Ok(false);
    }
    let semantics = root.callee().semantics();
    let returned = &root.return_relations()[0];
    if crate::analyzer::semantic::lowering::certify_normal_return_domain(
        root.callee(),
        returned,
        staged,
        cancellation,
    )
    .map_err(InterruptionOrProvider::Interruption)?
    .is_none()
        || !semantics.pointer_aliases().is_empty()
        || !semantics.captures().is_empty()
    {
        return Ok(false);
    }
    for value in semantics.values() {
        if cancellation.is_cancelled() {
            return Err(Interruption::Cancelled.into());
        }
        staged.charge_work(SemanticWork {
            values: 1,
            ..SemanticWork::default()
        });
        if value.kind == SemanticValueKind::Address {
            return Ok(false);
        }
    }
    let ValueFlowEndpoint::Value(source) = &returned.source else {
        return Ok(false);
    };
    // Conservatively refuse every unmodeled call. Together with the address
    // and capture checks this excludes an open &mut/captured binding rebind.
    let mut dispatch_session = oracle
        .prepare_call_dispatch_session_retained_across_calls(root.callee().artifact().clone());
    for row in semantics.call_sites() {
        if cancellation.is_cancelled() {
            return Err(Interruption::Cancelled.into());
        }
        staged.charge_work(SemanticWork {
            call_sites: 1,
            ..SemanticWork::default()
        });
        let Some(result) = row.normal_result_values().next() else {
            return Ok(false);
        };
        if row.normal_result_values().count() != 1 {
            return Ok(false);
        }
        let Some(handle) = root.callee().call_site_handle(row.id) else {
            return Ok(false);
        };
        let value =
            value_handle(root.callee(), result).map_err(InterruptionOrProvider::Provider)?;
        let dispatch = dispatch_session
            .resolve_call(&handle, &mut staged.request(cancellation))
            .map_err(InterruptionOrProvider::Provider)?;
        staged.work = staged.work.conservative_add(dispatch.work());
        if let Some(stop) = outcome_interruption(&dispatch) {
            return Err(InterruptionOrProvider::Interruption(stop));
        }
        if oracle
            .modeled_call_result_origin(
                &handle,
                &value,
                root.callee_context(),
                &dispatch,
                &mut staged.request(cancellation),
            )
            .map_err(InterruptionOrProvider::Provider)?
            .is_none()
        {
            return Ok(false);
        }
    }
    let _source_context_rows =
        private_cells::retain_index_rows(staged, root.callee_context().calls().len())?;
    let source_query = ValueAtPoint::new(
        source.clone(),
        returned.point.clone(),
        ObservationPhase::AfterEffects,
        root.callee_context().clone(),
    )
    .map_err(|error| {
        InterruptionOrProvider::Provider(internal_contract("invalid returned object query", error))
    })?;
    let actual = resolve_objects_with_active_query(
        oracle,
        &source_query,
        limits,
        staged,
        cancellation,
        expansion_depth + 1,
        boundary,
    )?;
    if actual.coverage != CandidateCoverage::Exhaustive || actual.ambiguous {
        return Ok(false);
    }
    let [actual] = actual.candidates.as_slice() else {
        return Ok(false);
    };
    if actual.object.cardinality() != ObjectCardinality::Singleton
        || !actual
            .proof
            .establishes_complete_evidence(&actual.completeness)
    {
        return Ok(false);
    }
    let seed = match actual.object.identity() {
        AbstractObjectIdentity::Allocation(allocation)
            if allocation.procedure() == root.callee() =>
        {
            semantics.allocation(allocation.id()).map(|row| row.result)
        }
        AbstractObjectIdentity::Value(value) if value.procedure() == root.callee() => {
            modeled_value_fresh_origin(oracle, value, root.callee_context(), staged, cancellation)?
                .map(|origin| origin.result.id())
        }
        _ => None,
    };
    let Some(seed) = seed else {
        return Ok(false);
    };
    // Return storage must be a direct/local alias of this owned origin, not
    // a mutable field, global, returned parameter, or unknown memory read.
    if !allocation_site_names(root.callee(), seed, staged, cancellation)
        .map_err(InterruptionOrProvider::Interruption)?
        .contains(&source.id())
    {
        return Ok(false);
    }
    Ok(true)
}

/// Project the producer's one typed Fresh origin from an actual result
/// value. This is shared by population inheritance and escape; it does not
/// infer an origin from a name, a Value-root shape, or a consumer-side model.
fn modeled_value_fresh_origin(
    oracle: &WorkspaceSemanticOracle<'_>,
    value: &ValueHandle,
    context: &crate::analyzer::semantic::OracleCallContext,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<Option<ModeledFreshCallResultOrigin>, InterruptionOrProvider> {
    let semantics = value.procedure().semantics();
    staged.charge_work(SemanticWork {
        call_sites: semantics.call_sites().len(),
        ..SemanticWork::default()
    });
    let mut producers = semantics.call_sites().iter().filter(|call| {
        call.normal_result_values()
            .any(|result| result == value.id())
    });
    let Some(row) = producers.next() else {
        return Ok(None);
    };
    if producers.next().is_some() {
        return Ok(None);
    }
    let Some(call) = value.procedure().call_site_handle(row.id) else {
        return Ok(None);
    };
    let dispatch = oracle
        .resolve_call(&call, &mut staged.request(cancellation))
        .map_err(InterruptionOrProvider::Provider)?;
    staged.work = staged.work.conservative_add(dispatch.work());
    if let Some(stop) = outcome_interruption(&dispatch) {
        return Err(InterruptionOrProvider::Interruption(stop));
    }
    let origin = oracle
        .modeled_call_result_origin(
            &call,
            value,
            context,
            &dispatch,
            &mut staged.request(cancellation),
        )
        .map_err(InterruptionOrProvider::Provider)?;
    Ok(match origin {
        Some(ModeledCallResultOrigin::Fresh(origin)) => Some(*origin),
        _ => None,
    })
}

/// Certify that every return on one selected call-result arm reaches a
/// language-owned fresh logical instance endpoint in that invocation.
/// Nothing here changes the stored CallResult identity or the generic
/// access-path origin walk.
fn fresh_return_origin(
    oracle: &WorkspaceSemanticOracle<'_>,
    root: &CallResultHandle,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<bool, InterruptionOrProvider> {
    use crate::analyzer::semantic::{
        AllocationKind, MoveInvalidation, SourceMappingKind, TransferKind, TransferOperation,
    };
    let Some(call_row) = root
        .call()
        .procedure()
        .semantics()
        .call_site(root.call().id())
    else {
        return Ok(false);
    };
    if root.result().procedure() != root.call().procedure()
        || !call_row
            .normal_result_values()
            .any(|value| value == root.result().id())
        || oracle.call_context_truncated(root.callee_context())
        || !root.binding_relation().record().is_proven_complete()
    {
        return Ok(false);
    }
    let dispatch_outcome = {
        let mut request = staged.request(cancellation);
        oracle
            .resolve_call(root.call(), &mut request)
            .map_err(InterruptionOrProvider::Provider)?
    };
    staged.work = staged.work.conservative_add(dispatch_outcome.work());
    if let Some(stop) = outcome_interruption(&dispatch_outcome) {
        return Err(InterruptionOrProvider::Interruption(stop));
    }
    let SemanticOutcome::Complete {
        value: dispatch, ..
    } = &dispatch_outcome
    else {
        return Ok(false);
    };
    let [candidate] = dispatch.candidates() else {
        return Ok(false);
    };
    if dispatch.coverage() != CandidateCoverage::Exhaustive
        || !dispatch.boundaries().is_empty()
        || candidate.target() != root.callee()
        || !candidate
            .proof()
            .establishes_complete_evidence(candidate.completeness())
    {
        return Ok(false);
    }
    let bindings_outcome = {
        let mut request = staged.request(cancellation);
        oracle
            .call_bindings(root.call(), candidate, root.caller_context(), &mut request)
            .map_err(InterruptionOrProvider::Provider)?
    };
    staged.work = staged.work.conservative_add(bindings_outcome.work());
    if let Some(stop) = outcome_interruption(&bindings_outcome) {
        return Err(InterruptionOrProvider::Interruption(stop));
    }
    let SemanticOutcome::Complete {
        value: bindings, ..
    } = &bindings_outcome
    else {
        return Ok(false);
    };
    if bindings.coverage() != CandidateCoverage::Exhaustive
        || bindings.call() != root.call()
        || bindings.context() != root.caller_context()
        || bindings.callee() != root.callee()
        || bindings
            .port_step(crate::analyzer::semantic::CallBindingPort::Result(
                root.result(),
            ))
            .incomplete
            .is_some()
    {
        return Ok(false);
    }
    let mut selected = bindings
        .bindings()
        .iter()
        .filter_map(|binding| match binding {
            CallBinding::NormalReturn {
                relation,
                formal,
                result,
            } if result == root.result() && relation.record().is_proven_complete() => Some(formal),
            _ => None,
        });
    let Some(formal) = selected.next() else {
        return Ok(false);
    };
    if selected.next().is_some() {
        return Ok(false);
    }
    let flow_outcome = {
        let mut request = staged.request(cancellation);
        oracle
            .procedure_relations(root.callee(), root.callee_context(), &mut request)
            .map_err(InterruptionOrProvider::Provider)?
    };
    staged.work = staged.work.conservative_add(flow_outcome.work());
    if let Some(stop) = outcome_interruption(&flow_outcome) {
        return Err(InterruptionOrProvider::Interruption(stop));
    }
    let boundary = staged.heap_ancestry().depth();
    if flow_outcome.available_value().is_some_and(|flow| {
        flow.coverage() != CandidateCoverage::Truncated
            && flow.procedure() == root.callee()
            && flow.context() == root.callee_context()
    }) && owned_normal_return_is_fresh(
        oracle,
        root,
        *oracle.limits(),
        staged,
        cancellation,
        0,
        boundary,
    )? {
        return Ok(true);
    }
    let SemanticOutcome::Complete { value: flow, .. } = &flow_outcome else {
        return Ok(false);
    };
    if flow.coverage() != CandidateCoverage::Exhaustive
        || flow.procedure() != root.callee()
        || flow.context() != root.callee_context()
    {
        return Ok(false);
    }
    let returns = flow
        .relations()
        .iter()
        .filter(|relation| {
            relation.kind == ValueFlowRelationKind::NormalReturn
                && matches!(&relation.target, ValueFlowEndpoint::Port(port) if port == formal)
        })
        .collect::<Vec<_>>();
    if returns.is_empty()
        || returns.len() != root.return_relations().len()
        || returns.iter().any(|relation| {
            !matches!(relation.source, ValueFlowEndpoint::Value(_))
                || !relation
                    .proof
                    .establishes_complete_evidence(&relation.completeness)
                || !root.return_relations().iter().any(|retained| {
                    retained.point == relation.point
                        && retained.event_index == relation.event_index
                        && retained.kind == relation.kind
                        && retained.source == relation.source
                        && retained.target == relation.target
                        && retained.proof == relation.proof
                        && retained.completeness == relation.completeness
                })
        })
    {
        return Ok(false);
    }
    let semantics = root.callee().semantics();
    if semantics.logical_incomplete_facts().next().is_some()
        || semantics.logical_gaps().any(|logical| {
            let gap = logical.base;
            !flow.gap_is_discharged(logical.key())
                && (gap.impacts.contains(SemanticGapImpact::ValueFlow)
                    || gap.impacts.contains(SemanticGapImpact::ReturnTransfer)
                    || gap.impacts.contains(SemanticGapImpact::CallEvaluation))
        })
    {
        return Ok(false);
    }
    let mut checked_allocation_nodes = HashSet::default();
    for relation in returns {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        let ValueFlowEndpoint::Value(source) = &relation.source else {
            return Ok(false);
        };
        let origin = closed_value_origin(
            root.callee(),
            source.id(),
            |value| {
                semantics
                    .allocations()
                    .iter()
                    .any(|allocation| allocation.result == value)
            },
            |kind| match kind {
                ValueFlowKind::Local | ValueFlowKind::AddressOf => ClosedOriginEdge::Follow,
                ValueFlowKind::OwnershipUnknown => ClosedOriginEdge::Refuse,
                ValueFlowKind::Transfer(transfer)
                    if matches!(
                        transfer.kind,
                        TransferKind::Move {
                            invalidation: MoveInvalidation::Invalidated
                        }
                    ) && transfer.operation == TransferOperation::None =>
                {
                    ClosedOriginEdge::Follow
                }
                ValueFlowKind::Transfer(_)
                | ValueFlowKind::BackingStore { .. }
                | ValueFlowKind::IntegerOffset { .. }
                | ValueFlowKind::BackingStoreAlternative { .. }
                | ValueFlowKind::Parameter
                | ValueFlowKind::Receiver
                | ValueFlowKind::Return
                | ValueFlowKind::IndexedReturn { .. }
                | ValueFlowKind::ReferenceBoxing
                | ValueFlowKind::ReferenceUnboxing
                | ValueFlowKind::MemoryLoad { .. }
                | ValueFlowKind::LanguageDefined
                | ValueFlowKind::ByValueCapture => ClosedOriginEdge::Refuse,
            },
            |gap| flow.gap_is_discharged(gap),
            cancellation,
            |work| staged.admit(work),
        )
        .map_err(InterruptionOrProvider::Interruption)?;
        let Some(origin) = origin else {
            return Ok(false);
        };
        let mut allocations = semantics
            .allocations()
            .iter()
            .filter(|allocation| allocation.result == origin);
        let Some(allocation) = allocations.next() else {
            return Ok(false);
        };
        if allocations.next().is_some()
            || allocation.kind != AllocationKind::Object
            || !semantics.evidence_row(allocation.evidence).is_some_and(|row| row.proof.establishes_complete_evidence(&row.completeness))
            || !semantics.point(allocation.point).is_some_and(|point| point.events.iter().any(|event| {
                matches!(event.effect, SemanticEffect::Allocation { allocation: id } if id == allocation.id)
                    && event.source == allocation.source
                    && semantics.evidence_row(event.evidence).is_some_and(|row| row.proof.establishes_complete_evidence(&row.completeness))
            }))
        {
            return Ok(false);
        }
        let Some(mapping) = semantics.source_mapping(allocation.source) else {
            return Ok(false);
        };
        if checked_allocation_nodes.insert(allocation.source) {
            let mut object_rows_at_node = 0;
            for row in semantics.allocations() {
                if cancellation.is_cancelled() {
                    return Err(InterruptionOrProvider::Interruption(
                        Interruption::Cancelled,
                    ));
                }
                staged
                    .admit(SemanticWork {
                        allocations: 1,
                        source_mappings: 1,
                        ..Default::default()
                    })
                    .map_err(InterruptionOrProvider::Interruption)?;
                if row.kind == AllocationKind::Object
                    && semantics
                        .source_mapping(row.source)
                        .is_some_and(|candidate| {
                            candidate.kind == SourceMappingKind::Exact
                                && candidate.locator == mapping.locator
                        })
                {
                    object_rows_at_node += 1;
                    if object_rows_at_node > 1 {
                        break;
                    }
                }
            }
            if object_rows_at_node != 1 {
                return Ok(false);
            }
        }
        if mapping.kind != SourceMappingKind::Exact
            || mapping.locator.path() != root.callee().artifact().key().path()
            || !matches!(
                semantics.value(origin).map(|value| &value.kind),
                Some(SemanticValueKind::Temporary)
            )
        {
            return Ok(false);
        }
        let (file, source) = super::dispatch::exact_source_for_procedure(
            oracle.workspace(),
            root.callee(),
            staged.budget.limits().source_bytes,
        )
        .and_then(|source| source.on_budget(&staged.budget))
        .map_err(InterruptionOrProvider::Provider)?
        .map_err(|exceeded| InterruptionOrProvider::Interruption(Interruption::Budget(exceeded)))?;
        staged
            .admit(SemanticWork {
                source_bytes: source.len(),
                source_mappings: 1,
                ..Default::default()
            })
            .map_err(InterruptionOrProvider::Interruption)?;
        let Some(tree) = crate::analyzer::usages::get_definition::parse_tree_for_language(
            &file,
            root.callee().artifact().key().language().language(),
            &source,
        ) else {
            return Ok(false);
        };
        let span = mapping.locator.anchor().span();
        let start = span.start_byte() as usize;
        let end = span.end_byte() as usize;
        let Some(node) = tree.root_node().named_descendant_for_byte_range(start, end) else {
            return Ok(false);
        };
        if node.start_byte() != start
            || node.end_byte() != end
            || !matches!(
                crate::analyzer::languages::language_support(
                    root.callee().artifact().key().language().language()
                )
                .map(|support| support.fresh_logical_instance(
                    node,
                    allocation,
                    root.callee().artifact(),
                    &source
                )),
                Some(crate::analyzer::languages::FreshEndpoint::Proven)
            )
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// All pairs must certify the exact top-level locations at this one query
/// point. A fresh value is an instance claim, not an address or interior claim.
fn fresh_call_results_disjoint(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &AliasQuery,
    left: &DraftSet<LocationDraft>,
    right: &DraftSet<LocationDraft>,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<bool, InterruptionOrProvider> {
    if query.left().point() != query.right().point()
        || query.left().phase() != ObservationPhase::BeforeEffects
        || query.right().phase() != ObservationPhase::BeforeEffects
        || query.left().context() != query.right().context()
        || left.coverage != CandidateCoverage::Exhaustive
        || right.coverage != CandidateCoverage::Exhaustive
        || left.candidates.is_empty()
        || right.candidates.is_empty()
        || left
            .candidates
            .iter()
            .chain(&right.candidates)
            .any(|candidate| {
                !candidate
                    .proof
                    .establishes_complete_evidence(&candidate.completeness)
            })
    {
        return Ok(false);
    }
    let mut certificates = HashSet::<CallResultHandle>::default();
    for lhs in &left.candidates {
        for rhs in &right.candidates {
            let a = &lhs.location;
            let b = &rhs.location;
            if !a.path().is_exact()
                || !b.path().is_exact()
                || !a.path().selectors().is_empty()
                || !b.path().selectors().is_empty()
            {
                return Ok(false);
            }
            let (
                AbstractObjectIdentity::CallResult(first),
                AbstractObjectIdentity::CallResult(second),
            ) = (a.object().identity(), b.object().identity())
            else {
                return Ok(false);
            };
            if first.call() == second.call()
                || first.call().procedure() != query.left().point().procedure()
                || second.call().procedure() != query.left().point().procedure()
                || first.caller_context() != query.left().context()
                || second.caller_context() != query.left().context()
            {
                return Ok(false);
            }
            for root in [first, second] {
                if !certificates.contains(root) {
                    // The walk certifies a flag. The returns it scans and the
                    // source it parses are gone when it returns, so they are
                    // scratch and must not stay on the ledger (#10530).
                    let mark = staged.budget.scratch_mark();
                    let certified = fresh_return_origin(oracle, root, staged, cancellation);
                    staged.budget.release_scratch_since(&mark);
                    if !certified? {
                        return Ok(false);
                    }
                    certificates.insert(root.clone());
                }
            }
        }
    }
    Ok(true)
}

/// Find semantic call handles for one already-proven source caller and call
/// range. The source-level call relation has selected the caller, so scan only
/// that procedure's call rows instead of rediscovering the call by walking all
/// call sites in the caller artifact for every incoming actual.
pub(crate) fn incoming_semantic_call_handles(
    artifact: &Arc<SemanticArtifact>,
    caller: &crate::analyzer::CodeUnit,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    range: crate::analyzer::Range,
    max_observations: usize,
    staged: &mut WorkStager,
) -> Result<(Vec<CallSiteHandle>, bool), InterruptionOrProvider> {
    let ranges = analyzer.ranges(caller);
    staged.charge_work(SemanticWork {
        source_mappings: ranges.len(),
        nested_entries: ranges.len(),
        ..SemanticWork::default()
    });
    let mut procedures = Vec::new();
    for procedure in artifact.procedures() {
        staged.charge_work(SemanticWork {
            procedures: 1,
            ..SemanticWork::default()
        });
        let span = procedure.locator().anchor().span();
        if ranges.iter().any(|candidate| {
            candidate.start_byte == span.start_byte() as usize
                && candidate.end_byte == span.end_byte() as usize
        }) {
            procedures.push(procedure);
        }
    }
    if procedures.is_empty() {
        return Ok((Vec::new(), false));
    }

    let mut best_width = None;
    let mut calls = Vec::new();
    for procedure in procedures {
        let procedure_handle = artifact
            .procedure_handle(procedure.id())
            .expect("semantic artifact procedure has a scoped handle");
        for semantic_call in procedure.call_sites() {
            staged.charge_work(SemanticWork {
                call_sites: 1,
                source_mappings: 1,
                ..SemanticWork::default()
            });
            let Some(mapping) = procedure.source_mapping(semantic_call.source) else {
                continue;
            };
            let span = mapping.locator.anchor().span();
            let start = span.start_byte() as usize;
            let end = span.end_byte() as usize;
            if start > range.start_byte || range.end_byte > end {
                continue;
            }
            let width = end - start;
            if best_width.is_some_and(|best| width > best) {
                continue;
            }
            if best_width.is_none_or(|best| width < best) {
                best_width = Some(width);
                calls.clear();
            }
            let handle = procedure_handle
                .call_site_handle(semantic_call.id)
                .ok_or_else(|| {
                    InterruptionOrProvider::Provider(SemanticProviderError::internal(
                        "incoming source call has a stale semantic call-site ID",
                    ))
                })?;
            staged
                .admit(SemanticWork {
                    nested_entries: 1,
                    ..SemanticWork::default()
                })
                .map_err(InterruptionOrProvider::Interruption)?;
            calls.push(handle);
        }
    }
    let truncated = calls.len() > max_observations;
    calls.truncate(max_observations);
    Ok((calls, truncated))
}

pub(crate) fn incoming_call_actual_queries(
    oracle: &WorkspaceSemanticOracle<'_>,
    call: &CallSiteHandle,
    target: &ProcedureHandle,
    formal_kind: ProcedurePortKind,
    context: IncomingActualContext<'_>,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<IncomingActualSet, InterruptionOrProvider> {
    let mut result = IncomingActualSet {
        candidates: Vec::new(),
        open: false,
    };
    let candidates = if context.proven_incoming_relation {
        vec![
            super::dispatch::candidate_for_proven_incoming_relation(call, target, *oracle.limits())
                .map_err(InterruptionOrProvider::Provider)?,
        ]
    } else {
        let dispatch_outcome = oracle
            .resolve_call(call, &mut staged.request(cancellation))
            .map_err(InterruptionOrProvider::Provider)?;
        let dispatch_work = dispatch_outcome.work();
        staged.work = staged.work.conservative_add(dispatch_work);
        if let Some(exceeded) = dispatch_outcome.budget_exceeded() {
            return Err(InterruptionOrProvider::Interruption(Interruption::Budget(
                exceeded,
            )));
        }
        if matches!(dispatch_outcome, SemanticOutcome::Cancelled { .. }) {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        result.open |= !dispatch_outcome.is_complete();
        let Some(dispatch) = dispatch_outcome.available_value() else {
            result.open = true;
            return Ok(result);
        };
        result.open |= dispatch.coverage() != CandidateCoverage::Exhaustive;
        dispatch.candidates().to_vec()
    };
    let caller = call.procedure();
    let call_row = caller
        .semantics()
        .call_site(call.id())
        .expect("incoming dispatch retains a live call handle");
    let point = caller.point_handle(call_row.point).ok_or_else(|| {
        InterruptionOrProvider::Provider(SemanticProviderError::internal(
            "incoming call binding has a stale program point",
        ))
    })?;
    let call_context = crate::analyzer::semantic::OracleCallContext::empty();
    let mut matched_callee = false;
    for candidate in &candidates {
        if candidate.target().semantics().locator() != target.semantics().locator() {
            continue;
        }
        let expected_formal = ProcedurePortHandle::new(candidate.target().clone(), formal_kind)
            .map_err(|error| {
                InterruptionOrProvider::Provider(internal_contract(
                    "invalid incoming callee formal port",
                    error,
                ))
            })?;
        matched_callee = true;
        let callee_context = if context.query.calls().last() == Some(call) {
            context.query.clone()
        } else {
            context.query.extended(call.clone(), context.limits)
        };
        result.open |= oracle.call_context_truncated(&callee_context);
        result.open |= !matches!(candidate.proof(), ProofStatus::Proven)
            || !matches!(candidate.completeness(), EvidenceCompleteness::Complete);
        let bindings_outcome = oracle
            .call_bindings(
                call,
                candidate,
                &call_context,
                &mut staged.request(cancellation),
            )
            .map_err(InterruptionOrProvider::Provider)?;
        let bindings_work = bindings_outcome.work();
        staged.work = staged.work.conservative_add(bindings_work);
        if let Some(exceeded) = bindings_outcome.budget_exceeded() {
            return Err(InterruptionOrProvider::Interruption(Interruption::Budget(
                exceeded,
            )));
        }
        if matches!(bindings_outcome, SemanticOutcome::Cancelled { .. }) {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        let Some(bindings) = bindings_outcome.available_value() else {
            result.open = true;
            continue;
        };
        let mut candidate_has_actual = false;
        let mut candidate_has_receiver_relation = false;
        let mut open_argument_group_without_selected_mapping = false;
        for binding in bindings.bindings() {
            let mut actuals = Vec::new();
            match binding {
                CallBinding::Receiver {
                    relation: _,
                    actual,
                    formal,
                } if formal == &expected_formal => {
                    candidate_has_actual = true;
                    candidate_has_receiver_relation = true;
                    let addressed_root = match candidate.member_receiver_preparation() {
                        Some(
                            crate::analyzer::semantic::MemberReceiverPreparation::CopyValue
                            | crate::analyzer::semantic::MemberReceiverPreparation::CopyPointee,
                        ) => {
                            result.open = true;
                            continue;
                        }
                        Some(
                            crate::analyzer::semantic::MemberReceiverPreparation::AddressOfPlace,
                        ) => {
                            staged.charge_work(SemanticWork {
                                values: caller.semantics().values().len(),
                                ..SemanticWork::default()
                            });
                            let root = call_row
                                .member_selection
                                .as_ref()
                                .and_then(|selection| selection.receiver_place.as_ref())
                                .and_then(|place| addressed_place_root(caller, place));
                            if root.is_none() {
                                result.open = true;
                                continue;
                            }
                            root
                        }
                        _ => None,
                    };
                    actuals.push((
                        actual.clone(),
                        candidate.proof().clone(),
                        candidate.completeness().clone(),
                        addressed_root,
                    ));
                }
                CallBinding::ArgumentGroup(group) => {
                    let mut selected_mapping = false;
                    for mapping_candidate in group.mappings() {
                        let mapping = mapping_candidate.value();
                        if mapping.formal() != &expected_formal {
                            continue;
                        }
                        selected_mapping = true;
                        candidate_has_actual = true;
                        candidate_has_receiver_relation |=
                            formal_kind == ProcedurePortKind::Receiver;
                        result.open |= group.coverage() != CandidateCoverage::Exhaustive
                            || !matches!(mapping_candidate.proof(), ProofStatus::Proven)
                            || !matches!(
                                mapping_candidate.completeness(),
                                EvidenceCompleteness::Complete
                            );
                        if !mapping.preserves_reference_identity() {
                            result.open = true;
                            continue;
                        }
                        actuals.push((
                            mapping.actual().value().clone(),
                            mapping_candidate.proof().clone(),
                            mapping_candidate.completeness().clone(),
                            None,
                        ));
                    }
                    // An open group can omit a mapping for this port even when
                    // its retained rows do not name the selected formal.
                    open_argument_group_without_selected_mapping |=
                        !group.coverage().is_exhaustive() && !selected_mapping;
                }
                CallBinding::ImplicitArgument {
                    relation: _,
                    source,
                    formal,
                    ..
                } if formal == &expected_formal => {
                    candidate_has_actual = true;
                    actuals.push((
                        source.clone(),
                        candidate.proof().clone(),
                        candidate.completeness().clone(),
                        None,
                    ));
                }
                _ => {}
            }
            for (value, proof, completeness, addressed_root) in actuals {
                let observation = ValueAtPoint::new(
                    value,
                    point.clone(),
                    ObservationPhase::BeforeEffects,
                    call_context.clone(),
                )
                .map_err(|error| {
                    InterruptionOrProvider::Provider(internal_contract(
                        "invalid incoming actual observation",
                        error,
                    ))
                })?;
                result.candidates.push(IncomingActualQuery {
                    addressed_root,
                    observation,
                    proof,
                    completeness,
                    // Keep the context of the formal query in the durable
                    // identity. Incoming edges select possible actuals for
                    // this context-insensitive result, not new object roots.
                    identity_context: context.query.clone(),
                });
            }
        }
        // Whole-call binding coverage also accounts for return, exception,
        // and unrelated formal ports. The selected-port mapping above is the
        // proof needed for this incoming identity query.
        result.open |= !candidate_has_actual;
        result.open |= match formal_kind {
            ProcedurePortKind::Receiver => {
                open_argument_group_without_selected_mapping && !candidate_has_receiver_relation
            }
            ProcedurePortKind::Parameter { .. } => open_argument_group_without_selected_mapping,
            _ => false,
        };
    }
    result.open |= !matched_callee;
    Ok(result)
}

/// Compose a formal parameter/receiver back to its exact incoming actuals
/// through the existing bounded call-relation, dispatch, and call-binding
/// services. This is query-local: every retained site and actual is charged
/// to the semantic budget on the first enumeration; completed bindings are
/// reused without another charge for the lifetime of this query provider.
#[doc(hidden)]
pub fn incoming_actual_queries(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    formal_value: crate::analyzer::semantic::ValueId,
    context: &crate::analyzer::semantic::OracleCallContext,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<IncomingActualSet, InterruptionOrProvider> {
    let key = (procedure.durable_key(), formal_value, context.clone());
    let attribution =
        crate::analyzer::workspace_authority::memo_attribution(oracle.workspace.analyzer());
    let answer = oracle
        .incoming_actuals
        .actuals
        .read(&attribution, |actuals, capture| {
            {
                let mut entries = actuals.lock().expect("incoming actual memo poisoned");
                if let Some(entry) = entries.get(&key)
                    && staged.budget.admit_memo_hit(&entry.admission).is_ok()
                {
                    return Ok(entry.replay_entry());
                }
                entries.remove(&key);
            }
            let before = staged.budget.replay_snapshot();
            let mut accounted = None;
            let entry = std::sync::Arc::new(capture.try_build(|| {
                let answer = std::sync::Arc::new(compute_incoming_actual_queries(
                    oracle,
                    procedure,
                    formal_value,
                    context,
                    limits,
                    staged,
                    cancellation,
                )?);
                accounted = Some(std::sync::Arc::clone(&answer));
                Ok::<_, InterruptionOrProvider>(answer)
            })?);
            // Provider clones can have different work budgets within one query.
            if !entry
                .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run)
            {
                brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
                return Ok(entry);
            }
            // Only successful enumeration is reusable. Its captured inputs must
            // accompany later hits, even when they belong to another root capture.
            let mut actuals = actuals.lock().expect("incoming actual memo poisoned");
            let retained = actuals.entry(key).or_insert_with(|| {
                crate::analyzer::semantic::workspace_oracle::IncomingActualMemoEntry::new(
                    std::sync::Arc::clone(&entry),
                    accounted.expect("a successful memo build returned its accounting owner"),
                    staged.budget.memo_admission_since(&before, &entry),
                )
            });
            Ok::<_, InterruptionOrProvider>(retained.replay_entry())
        })?;
    Ok(answer.as_ref().clone())
}

brokk_bifrost_core::domain_memo_set! {
    /// The callers of each callee the active requests asked about (#15179).
    ///
    /// A formal's incoming actuals start from the callers of its procedure.
    /// Who calls it depends on the callee and the candidate limit only, not on
    /// the formal, the call context or the oracle that asks, and a language
    /// without a native call-relation provider parses and scans every
    /// candidate file to answer. A typestate compile asks once per formal and
    /// per lowering of a close site, with a new oracle each time, so the memo
    /// belongs to the request and not to an oracle. Its region is charged to
    /// the analyzer's retention budget and dies with the query read cache.
    struct IncomingCallerMemo {
        entries: brokk_bifrost_core::domain_memo::ReplayingRegion<
            IncomingCallersKey,
            IncomingCallers,
        >,
        // How many enumerations ran under the memo; no answer depends on it.
        enumerations: brokk_bifrost_core::domain_memo::Counter<std::sync::atomic::AtomicUsize>,
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn incoming_caller_enumerations_for_test(analyzer: &dyn crate::analyzer::IAnalyzer) -> usize {
    analyzer
        .owned_lookup_memo()
        .and_then(|registry| registry.memo::<IncomingCallerMemo>())
        .map_or(0, |memo| {
            memo.enumerations
                .0
                .load(std::sync::atomic::Ordering::Relaxed)
        })
}

/// A callee's enumeration within the outer request that ran it. Overlapping
/// requests on one analyzer share the memo registry, and an enumeration may
/// read request-pinned inputs, so another request never reuses it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct IncomingCallersKey {
    request: u64,
    target: crate::analyzer::CodeUnit,
    max_candidates: usize,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for IncomingCallersKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.target.retained_bytes()
    }
}

/// What an incoming-actual query reads of a callee's incoming call relation,
/// with the read receipt of the scan that made it. The relation's diagnostics
/// are reduced to the one fact the query takes from them, so the entry holds
/// only storage it can measure.
struct IncomingCallers {
    sites: Vec<crate::analyzer::usages::CallSite>,
    work: crate::analyzer::usages::call_relations::CallRelationWork,
    proof_authority: UsageProofAuthority,
    truncated: bool,
    cancelled: bool,
    /// A diagnostic other than incomplete native call resolution. Those
    /// report whole-call target resolution, not the native reverse
    /// inventory: exact incoming dispatch and selected formal binding decide
    /// whether that uncertainty affects an identity.
    open_diagnostic: bool,
    receipt: crate::analyzer::common::QueryCacheBuildReceipt,
}

// A hit replays the receipt (see `incoming_callers`).
impl brokk_bifrost_core::domain_memo::ReplayEntry for IncomingCallers {}

/// Every site at the vector's capacity, with its file, both declarations and
/// its arguments. The inline part of a file or declaration is counted twice,
/// so the estimate errs high.
impl brokk_bifrost_core::retention_budget::RetainedBytes for IncomingCallers {
    fn retained_bytes(&self) -> usize {
        use crate::analyzer::usages::call_relations::{CallArgument, CallSite};
        use std::mem::size_of;
        let sites = self
            .sites
            .iter()
            .map(|site| {
                site.file.retained_bytes()
                    + site.caller.retained_bytes()
                    + site.callee.retained_bytes()
                    + site.arguments.capacity() * size_of::<CallArgument>()
                    + site
                        .arguments
                        .iter()
                        .flat_map(|argument| [&argument.name, &argument.formal_name])
                        .flatten()
                        .map(String::capacity)
                        .sum::<usize>()
            })
            .sum::<usize>();
        size_of::<Self>()
            + self.sites.capacity() * size_of::<CallSite>()
            + sites
            + self.receipt.allocated_bytes()
    }
}

/// The incoming call relation of `target`, enumerated once per outer request.
///
/// A hit replays the reads and the stable incompleteness of the scan that
/// filled it into the caller's capture. A scan that was cancelled, depended on
/// budget or a store failure, or made reads it could not attribute is used
/// once and not published. Outside a request every call enumerates.
///
/// The caller reads the sites through the returned handle and keeps it until
/// it is done: an entry evicted meanwhile stays charged to the budget until
/// that handle drops.
fn incoming_callers(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    token: crate::analyzer::QueryToken<'_>,
    target: &crate::analyzer::CodeUnit,
    max_candidates: usize,
    cancellation: &crate::cancellation::CancellationToken,
) -> brokk_bifrost_core::retention_budget::BudgetedValue<IncomingCallers> {
    use brokk_bifrost_core::retention_budget::BudgetedValue;
    let memo = crate::analyzer::i_analyzer::current_outer_request()
        .zip(
            analyzer
                .owned_lookup_memo()
                .and_then(|registry| registry.memo::<IncomingCallerMemo>()),
        )
        .map(|(request, memo)| {
            let key = IncomingCallersKey {
                request: request.id(),
                target: target.clone(),
                max_candidates,
            };
            (memo, key)
        });
    if let Some((memo, key)) = &memo {
        if let Some(published) = memo
            .entries
            .get(key, |published| published.receipt.replay())
        {
            return BudgetedValue::Retained(published);
        }
        memo.enumerations
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let (relation, receipt) = crate::analyzer::common::capture_query_cache_build(analyzer, || {
        CallRelationService::incoming_bounded(
            analyzer,
            token,
            target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: usize::MAX,
                max_source_bytes: usize::MAX,
                max_candidates,
            },
            Some(cancellation),
        )
    });
    let publish = !relation.cancelled
        && receipt.request_memo_admissible()
        && receipt.unattributed_reads() == 0;
    let callers = IncomingCallers {
        open_diagnostic: relation.diagnostics.iter().any(|diagnostic| {
            diagnostic.reason_kind.as_deref() != Some("native_call_resolution_incomplete")
        }),
        sites: relation.sites,
        work: relation.work,
        proof_authority: relation.proof_authority,
        truncated: relation.truncated,
        cancelled: relation.cancelled,
        receipt,
    };
    match memo {
        // A refused or closed region hands the entry back request-owned.
        Some((memo, key)) if publish => memo.entries.insert(key, callers),
        _ => BudgetedValue::request_only(callers),
    }
}

pub(crate) fn compute_incoming_actual_queries(
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    formal_value: crate::analyzer::semantic::ValueId,
    context: &crate::analyzer::semantic::OracleCallContext,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<IncomingActualSet, InterruptionOrProvider> {
    let mut result = IncomingActualSet {
        candidates: Vec::new(),
        open: !context.calls().is_empty() || oracle.call_context_truncated(context),
    };
    let Some(file) = crate::analyzer::semantic::type_flow::file_for_locator(
        oracle.workspace,
        procedure.semantics().locator(),
    ) else {
        result.open = true;
        return Ok(result);
    };
    let analyzer = oracle.workspace.analyzer();
    let span = procedure.semantics().locator().anchor().span();
    let target_start = span.start_byte() as usize;
    let target_end = span.end_byte() as usize;
    let declarations = analyzer.declarations(&file);
    staged.charge_work(SemanticWork {
        procedures: declarations.len(),
        nested_entries: declarations.len(),
        ..SemanticWork::default()
    });
    let mut matching = Vec::new();
    for declaration in declarations {
        if !declaration.is_callable() {
            continue;
        }
        let ranges = analyzer.ranges(&declaration);
        staged.charge_work(SemanticWork {
            source_mappings: ranges.len(),
            nested_entries: ranges.len(),
            ..SemanticWork::default()
        });
        if ranges
            .iter()
            .any(|range| range.start_byte == target_start && range.end_byte == target_end)
        {
            matching.push(declaration);
        }
    }
    if matching.len() != 1 {
        result.open = true;
        return Ok(result);
    }
    let target = matching
        .pop()
        .expect("one matching callable was checked above");
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let sites = incoming_callers(
        analyzer,
        scope.token(),
        &target,
        limits.call_binding_entries(),
        cancellation,
    );
    // Taken from the answer, so a query that reuses another query's
    // enumeration is charged the same work as the one that ran it.
    staged.charge_work(SemanticWork {
        source_bytes: sites.work.scanned_source_bytes,
        call_sites: sites.sites.len(),
        nested_entries: sites
            .work
            .scanned_files
            .saturating_add(sites.work.examined_candidates),
        ..SemanticWork::default()
    });
    if sites.proof_authority != UsageProofAuthority::Native && sites.sites.is_empty() {
        // Cross-procedure substitution requires exact reverse-call and binding
        // facts. Without a reverse-call row, keep other language adapters'
        // established symbolic formal roots; Rust requires native coverage to
        // make a composed claim.
        let rust_semantics = matches!(
            procedure.artifact().key().language(),
            crate::analyzer::semantic::SemanticLanguage::Standard(crate::analyzer::Language::Rust)
        );
        result.open = rust_semantics;
        return Ok(result);
    }
    result.open |= sites.truncated
        || sites.cancelled
        || sites
            .sites
            .iter()
            .any(|site| site.proof != UsageProof::Proven);
    result.open |= sites.open_diagnostic;
    if sites.cancelled || cancellation.is_cancelled() {
        return Err(InterruptionOrProvider::Interruption(
            Interruption::Cancelled,
        ));
    }

    let value_row = procedure
        .semantics()
        .value(formal_value)
        .expect("the formal value belongs to its procedure");
    let formal_kind = match value_row.kind {
        SemanticValueKind::Parameter { ordinal, .. } => ProcedurePortKind::Parameter { ordinal },
        SemanticValueKind::Receiver { .. } => ProcedurePortKind::Receiver,
        _ => return Ok(result),
    };
    // `None` is a file that gave no artifact, which already left `result` open.
    let mut caller_artifacts: Vec<(_, Option<Arc<SemanticArtifact>>)> = Vec::new();
    for site in &sites.sites {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        let artifact = if let Some((_, artifact)) =
            caller_artifacts.iter().find(|(file, _)| file == &site.file)
        {
            let Some(artifact) = artifact else {
                continue;
            };
            Arc::clone(artifact)
        } else {
            let materialized = match oracle
                .workspace
                .materialize_program_semantics(&site.file, &mut staged.request(cancellation))
            {
                Err(error) if error.is_file_scoped() => {
                    result.open = true;
                    caller_artifacts.push((site.file.clone(), None));
                    continue;
                }
                materialized => materialized.map_err(InterruptionOrProvider::Provider)?,
            };
            staged.work = staged.work.conservative_add(materialized.work());
            if let Some(exceeded) = materialized.budget_exceeded() {
                return Err(InterruptionOrProvider::Interruption(Interruption::Budget(
                    exceeded,
                )));
            }
            if matches!(materialized, SemanticOutcome::Cancelled { .. }) {
                return Err(InterruptionOrProvider::Interruption(
                    Interruption::Cancelled,
                ));
            }
            let Some(artifact) = materialized.available_value().cloned() else {
                result.open = true;
                caller_artifacts.push((site.file.clone(), None));
                continue;
            };
            // Artifact completeness is file-wide. Exact call handles, dispatch
            // quality, and selected-port binding quality below carry the
            // relevant proof for this incoming edge.
            caller_artifacts.push((site.file.clone(), Some(Arc::clone(&artifact))));
            artifact
        };
        let (calls, calls_truncated) = incoming_semantic_call_handles(
            &artifact,
            &site.caller,
            oracle.workspace.analyzer(),
            site.range,
            limits.source_observations(),
            staged,
        )?;
        result.open |= calls_truncated || calls.is_empty();
        let proven_incoming_relation = !calls_truncated
            && calls.len() == 1
            && site.proof == UsageProof::Proven
            && site.callee == target;
        for call in calls {
            let actuals = incoming_call_actual_queries(
                oracle,
                &call,
                procedure,
                formal_kind,
                IncomingActualContext {
                    query: context,
                    limits,
                    proven_incoming_relation,
                },
                staged,
                cancellation,
            )?;
            result.open |= actuals.open;
            result.candidates.extend(actuals.candidates);
        }
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        /*
         * Keep every failure to locate a semantic call open. A proven source
         * call-relation row is not by itself a semantic dispatch result.
         */
    }
    Ok(result)
}

// Re-entries of the heap oracle through dispatch nest one Rust frame chain
// each, and every heap entry adds frames of its own. Measured in the measure
// profile on the Go visitor shape of #18681: about 0.33 MB of stack is in use
// at the first heap entry, a direct nested entry adds about 6.8 KB, and a
// re-entry through dispatch about 57 KB. The smallest thread that runs policy
// evaluation is a 2 MiB scoped policy worker. With at most 8 open re-entries
// and 64 open entries in all, the worst case is about
// 0.33 MB + 8 * 57 KB + 64 * 6.8 KB = 1.2 MB. The entry cap matches the
// default `summary_depth`, which already bounded nesting inside one entry.
const HEAP_REENTRY_CAP: usize = 8;
const HEAP_ENTRY_CAP: usize = 64;

pub(crate) fn resolve_objects(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
    expansion_depth: usize,
) -> Result<DraftSet<ObjectDraft>, InterruptionOrProvider> {
    let boundary = staged.heap_ancestry().depth();
    resolve_objects_with_active_query(
        oracle,
        query,
        limits,
        staged,
        cancellation,
        expansion_depth,
        boundary,
    )
}

pub(crate) fn resolve_objects_with_active_query(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
    expansion_depth: usize,
    boundary: usize,
) -> Result<DraftSet<ObjectDraft>, InterruptionOrProvider> {
    let _active_rows =
        private_cells::retain_index_rows(staged, query.context().calls().len().saturating_add(1))?;
    let ancestry = staged.heap_ancestry().clone();
    let entry = ancestry.enter(query, HEAP_REENTRY_CAP, HEAP_ENTRY_CAP, boundary);
    if boundary > 0 || matches!(entry, Err(crate::analyzer::semantic::HeapAncestryCut::Cap)) {
        brokk_bifrost_resolution_api::resolution::seam_profile::record_heap_reentry(
            || ancestry.statistics().0,
            matches!(entry, Err(crate::analyzer::semantic::HeapAncestryCut::Cap)),
            matches!(
                entry,
                Err(crate::analyzer::semantic::HeapAncestryCut::Repeated {
                    cross_boundary: true
                })
            ),
        );
    }
    let _guard = match entry {
        Ok(guard) => guard,
        Err(cut) => {
            use crate::analyzer::semantic::HeapAncestryCut;
            use brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;
            let (coverage, stop) = match cut {
                HeapAncestryCut::Repeated {
                    cross_boundary: false,
                } => (CandidateCoverage::Open, None),
                HeapAncestryCut::Repeated {
                    cross_boundary: true,
                } => (
                    CandidateCoverage::Open,
                    Some(ProviderProofStop::HeapRecursionCut),
                ),
                // The cap answers like a cross-boundary repeat: Open, marked
                // execution-dependent, with its own typed stop.
                HeapAncestryCut::Cap => (
                    CandidateCoverage::Open,
                    Some(ProviderProofStop::HeapNestingCap),
                ),
            };
            if let Some(stop) = stop {
                crate::analyzer::i_analyzer::join_execution_dependence(oracle.workspace.analyzer());
                crate::analyzer::i_analyzer::record_proof_incomplete_on_current_contexts(
                    crate::analyzer::QueryReadIncomplete::ProofStopped {
                        stop:
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(
                                stop,
                            ),
                        scope: crate::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    },
                );
            }
            return Ok(DraftSet {
                candidates: Vec::new(),
                coverage,
                ambiguous: false,
            });
        }
    };
    resolve_objects_inner(
        oracle,
        query,
        limits,
        staged,
        cancellation,
        expansion_depth,
        boundary,
    )
}

pub(crate) fn resolve_objects_inner(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &ValueAtPoint,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
    expansion_depth: usize,
    boundary: usize,
) -> Result<DraftSet<ObjectDraft>, InterruptionOrProvider> {
    let procedure = query.point().procedure();
    staged.charge_work(SemanticWork {
        procedures: 1,
        values: 1,
        ..SemanticWork::default()
    });
    let runtime_outcome = oracle
        .runtime_refinements_for_procedure(procedure, &mut staged.request(cancellation))
        .map_err(InterruptionOrProvider::Provider)?;
    staged.work = staged.work.conservative_add(runtime_outcome.work());
    match &runtime_outcome {
        SemanticOutcome::Cancelled { .. } => {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        SemanticOutcome::ExceededBudget { exceeded, .. } => {
            return Err(InterruptionOrProvider::Interruption(Interruption::Budget(
                *exceeded,
            )));
        }
        _ => {}
    }
    let runtime_reads = runtime_outcome.available_value();
    let discharged = discharged_inert_drop_gaps(oracle, procedure, staged, cancellation)?;
    let gaps_open = heap_gaps_are_open(procedure, staged, cancellation, |gap| {
        gap.subject == SemanticGapSubject::Procedure
            && !procedure.semantics().logical_gaps_of(gap).all(|logical| {
                logical
                    .key()
                    .is_discharged_by(|key| discharged.contains(&key))
            })
    })
    .map_err(InterruptionOrProvider::Interruption)?;
    let mut open = points_to_capabilities_are_open(procedure) || gaps_open;
    open |= oracle.call_context_truncated(query.context());
    let point_row = procedure
        .semantics()
        .point(query.point().id())
        .ok_or_else(|| {
            InterruptionOrProvider::Provider(SemanticProviderError::internal(
                "program-point handle is stale",
            ))
        })?;
    let initial_limit = match query.phase() {
        ObservationPhase::BeforeEffects => 0,
        ObservationPhase::AfterEffects => point_row.events.len(),
    };
    let has_interference = procedure.semantics().points().iter().any(|point| {
        point
            .events
            .iter()
            .any(|event| event.effect == SemanticEffect::MemoryInterference)
    });
    let interference_successors = if has_interference {
        staged.charge_work(SemanticWork {
            program_points: procedure.semantics().points().len(),
            control_edges: procedure.semantics().control_edges().len(),
            events: procedure
                .semantics()
                .points()
                .iter()
                .map(|point| point.events.len())
                .sum(),
            values: procedure.semantics().values().len(),
            nested_entries: procedure.semantics().values().len().saturating_mul(10),
            ..SemanticWork::default()
        });
        brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::memory_interference_successors(
            procedure.semantics(),
        )
    } else {
        std::collections::HashSet::new()
    };
    let mut receiver_residency = Vec::new();
    let mut stack = vec![(
        TraceState {
            value: query.value().id(),
            point: query.point().id(),
            event_limit: initial_limit,
            summary_depth: 0,
            alternative_quality: None,
        },
        EvidenceTrail::default(),
    )];
    let mut visited = HashSet::default();
    let mut drafts = Vec::new();
    let mut truncated = false;
    let mut ambiguous = false;
    let mut abort_user_code = None;
    let _binding_rows = private_cells::retain_index_rows(
        staged,
        procedure
            .semantics()
            .memory_locations()
            .len()
            .saturating_mul(2),
    )?;
    let mut private_cell_bindings = HashMap::default();
    let mut private_cell_facts = None;
    let interference_ownership = brokk_bifrost_semantic::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(procedure);
    // Loop membership is a property of the procedure, so the derivation runs at
    // most once per query no matter how many allocations the trace reaches.
    let mut cyclic: Option<Option<CyclicRegions>> = None;

    while let Some((mut state, inherited_evidence)) = stack.pop() {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        if !visited.insert(state.clone()) {
            continue;
        }
        staged.charge_work(SemanticWork {
            program_points: 1,
            values: 1,
            nested_entries: 1,
            ..SemanticWork::default()
        });
        let point = procedure.semantics().point(state.point).ok_or_else(|| {
            InterruptionOrProvider::Provider(SemanticProviderError::internal(
                "trace reached a stale program point",
            ))
        })?;
        if procedure
            .semantics()
            .value(state.value)
            .is_some_and(|value| value.kind == SemanticValueKind::Address)
            // Ordinary borrows retain their preexisting value/object semantics.
            // Their new pointer aliases describe storage for pointer queries.
            && !point.events.iter().any(|event| matches!(event.effect,
                SemanticEffect::ValueFlow { kind: ValueFlowKind::AddressOf, target, .. }
                    if target == state.value))
            && state.event_limit == point.events.len()
            && (state.point != query.point().id()
                || query.phase() == ObservationPhase::AfterEffects)
        {
            let mut represented = false;
            let mut uncertain = false;
            staged.charge_work(SemanticWork {
                nested_entries: procedure.semantics().pointer_aliases().len(),
                ..SemanticWork::default()
            });
            for alias in procedure
                .semantics()
                .pointer_aliases()
                .iter()
                .filter(|alias| alias.pointer == state.value && alias.point == state.point)
            {
                staged.charge_work(SemanticWork {
                    values: procedure.semantics().values().len(),
                    ..SemanticWork::default()
                });
                let Some(root) =
                    crate::analyzer::semantic::workspace_oracle::heap::exact_addressed_pointer_root(
                        procedure, alias,
                    )
                else {
                    uncertain = true;
                    continue;
                };
                let evidence = inherited_evidence.to_vec_with(
                    evidence_handle(procedure, alias.evidence)
                        .map_err(InterruptionOrProvider::Provider)?,
                );
                let cardinality = if oracle.call_context_truncated(query.context()) {
                    ObjectCardinality::Unknown
                } else {
                    candidate_cardinality_for_root(&root)
                };
                let object = AbstractObject::new(root, cardinality).map_err(|error| {
                    InterruptionOrProvider::Provider(internal_contract(
                        "invalid stack address",
                        error,
                    ))
                })?;
                push_trace_object(&mut drafts, object, evidence, &state.alternative_quality);
                represented = true;
            }
            if represented {
                open |= uncertain;
                continue;
            }
        }
        let mut producer = None;
        let mut producer_alternative_quality = None;
        for (index, event) in point.events[..state.event_limit].iter().enumerate().rev() {
            staged.charge_work(SemanticWork {
                events: 1,
                ..SemanticWork::default()
            });
            if let SemanticEffect::Gap { gap } = event.effect {
                staged.charge_work(SemanticWork {
                    gaps: 1,
                    ..SemanticWork::default()
                });
                let gap = procedure.semantics().gap(gap).ok_or_else(|| {
                    InterruptionOrProvider::Provider(SemanticProviderError::internal(
                        "semantic gap event has a stale gap ID",
                    ))
                })?;
                // Member obligations cannot enter ordinary ID-based proofs. Keep
                // the exact traced owner's obligation open unless its key is proven.
                if matches!(gap.subject, SemanticGapSubject::CleanupOwners(_)) {
                    if let Some(logical) = procedure.semantics().logical_gap(
                        crate::analyzer::semantic::GapKey::Member(
                            crate::analyzer::semantic::GapMemberRef {
                                base_gap_id: gap.id,
                                owner: state.value,
                            },
                        ),
                    ) {
                        if cancellation.is_cancelled() {
                            return Err(InterruptionOrProvider::Interruption(
                                Interruption::Cancelled,
                            ));
                        }
                        open |= !logical
                            .key()
                            .is_discharged_by(|key| discharged.contains(&key))
                            && !runtime_reads.is_some_and(|reads| reads.discharges(logical.key()))
                            && gap_impacts_heap(logical.base);
                    }
                    continue;
                }
                if !procedure.semantics().logical_gaps_of(gap).all(|logical| {
                    logical
                        .key()
                        .is_discharged_by(|key| discharged.contains(&key))
                }) && !runtime_reads.is_some_and(|reads| {
                    reads.discharges(crate::analyzer::semantic::GapKey::Gap(gap.id))
                }) && gap_can_open_heap(procedure, gap, &mut abort_user_code)
                    && traced_gap_affects_value(procedure, gap, state.value, staged, cancellation)?
                    && !call_result_materialization_owns_gap(procedure, gap, state.value)
                    && !call_gap_discharges_value(
                        oracle,
                        procedure,
                        gap,
                        state.value,
                        staged,
                        cancellation,
                    )?
                    && !constructor_allocation_identity_discharges_gap(
                        procedure.semantics(),
                        gap,
                        state.value,
                    )
                    && !allocation_owns_modeled_read_partition(procedure, gap, state.value)
                {
                    open = true;
                }
                continue;
            }
            if transfer_stops_identity_trace(&event.effect, state.value) {
                // A producer emits Assignment plus a transfer marker for one
                // identity-separating by-value transfer (e.g. a Go array
                // assignment). The later marker overrides that generic
                // dependence for identity: stop before the reverse scan can
                // follow the duplicate Assignment into the source storage. A
                // move is also a boundary for the moved-from source: after the
                // event neither invalidation contract permits recovering its
                // old object identity through an earlier producer.
                open = true;
                let value = value_handle(procedure, state.value)
                    .map_err(InterruptionOrProvider::Provider)?;
                let evidence = inherited_evidence.to_vec_with(
                    evidence_handle(procedure, event.evidence)
                        .map_err(InterruptionOrProvider::Provider)?,
                );
                let draft = symbolic_object(procedure, value, evidence)
                    .map_err(InterruptionOrProvider::Provider)?;
                push_trace_object(
                    &mut drafts,
                    draft.object,
                    draft.evidence,
                    &state.alternative_quality,
                );
                producer = Some((state.value, index, ProducerEvidence::Fresh));
                break;
            }
            if let SemanticEffect::ValueFlow {
                kind:
                    ValueFlowKind::BackingStoreAlternative {
                        offset: _,
                        allocation,
                    },
                source,
                target,
            } = event.effect
                && target == state.value
            {
                let event_evidence = evidence_handle(procedure, event.evidence)
                    .map_err(InterruptionOrProvider::Provider)?;
                let draft = allocation_object_draft(
                    procedure,
                    query,
                    allocation,
                    &inherited_evidence.to_vec(),
                    event_evidence.clone(),
                    &mut cyclic,
                    staged,
                    cancellation,
                )?;
                let reason: Box<str> = "backing-store alternative arm was not selected".into();
                let quality = (
                    ProofStatus::Unproven(reason.clone()),
                    EvidenceCompleteness::Partial(reason),
                );
                push_object_with_quality(
                    &mut drafts,
                    draft.object,
                    draft.evidence,
                    quality.clone(),
                );
                producer_alternative_quality = Some(quality);
                producer = Some((source, index, ProducerEvidence::Extends(event_evidence)));
                break;
            }
            let source = match event.effect {
                SemanticEffect::Assignment { target, value } if target == state.value => {
                    Some(value)
                }
                SemanticEffect::ValueFlow { source, target, .. } if target == state.value => {
                    Some(source)
                }
                _ => None,
            };
            if let Some(source) = source {
                let evidence = evidence_handle(procedure, event.evidence)
                    .map_err(InterruptionOrProvider::Provider)?;
                producer = Some((source, index, ProducerEvidence::Extends(evidence)));
                break;
            }
            if let SemanticEffect::Allocation { allocation } = event.effect {
                let allocation_result = procedure
                    .semantics()
                    .allocation(allocation)
                    .ok_or_else(|| {
                        InterruptionOrProvider::Provider(SemanticProviderError::internal(
                            "allocation effect has a stale allocation ID",
                        ))
                    })?
                    .result;
                if allocation_result == state.value {
                    let draft = allocation_object_draft(
                        procedure,
                        query,
                        allocation,
                        &inherited_evidence.to_vec(),
                        evidence_handle(procedure, event.evidence)
                            .map_err(InterruptionOrProvider::Provider)?,
                        &mut cyclic,
                        staged,
                        cancellation,
                    )?;
                    push_trace_object(
                        &mut drafts,
                        draft.object,
                        draft.evidence,
                        &state.alternative_quality,
                    );
                    producer = Some((state.value, index, ProducerEvidence::Fresh));
                    break;
                }
            }
            if matches!(
                event.effect,
                SemanticEffect::MemoryLoad { result, .. } if result == state.value
            ) {
                if let SemanticEffect::MemoryLoad { location, .. } = event.effect
                    && procedure
                        .semantics()
                        .memory_location(location)
                        .is_some_and(|row| {
                            matches!(row.kind, MemoryLocationKind::LexicalCell { .. })
                        })
                {
                    let binding = if let Some(binding) = private_cell_bindings.get(&location) {
                        *binding
                    } else {
                        let binding = mirrored_private_cell_binding(
                            oracle,
                            procedure,
                            location,
                            &mut private_cell_facts,
                            staged,
                            cancellation,
                        )?;
                        private_cell_bindings.insert(location, binding);
                        binding
                    };
                    if let Some(binding) = binding {
                        let evidence = evidence_handle(procedure, event.evidence)
                            .map_err(InterruptionOrProvider::Provider)?;
                        producer = Some((binding, index, ProducerEvidence::Extends(evidence)));
                        break;
                    }
                }
                let interfered = interference_successors.contains(&state.point)
                    || point.events[..index]
                        .iter()
                        .any(|event| event.effect == SemanticEffect::MemoryInterference);
                let shared = interfered
                    && match event.effect {
                        SemanticEffect::MemoryLoad { location, .. } => procedure
                            .semantics()
                            .memory_location(location)
                            .is_none_or(|location| match location.kind {
                                MemoryLocationKind::Field { base, .. } => {
                                    interference_ownership.may_modify_value(base)
                                }
                                _ => true,
                            }),
                        _ => true,
                    };
                if shared {
                    open = true;
                    let reason: Box<str> =
                        "MemoryInterference leaves shared memory contents unknown".into();
                    state.alternative_quality = Some((
                        ProofStatus::Unproven(reason.clone()),
                        EvidenceCompleteness::Partial(reason),
                    ));
                }
                let endpoint = runtime_reads.and_then(|reads| {
                    reads.endpoints.iter().find(|endpoint| {
                        [&endpoint.observation, &endpoint.container_observation]
                            .into_iter()
                            .any(|observation| {
                                observation.value().id() == state.value
                                    && observation.point().id() == state.point
                            })
                    })
                });
                let value = value_handle(procedure, state.value)
                    .map_err(InterruptionOrProvider::Provider)?;
                let evidence = inherited_evidence.to_vec_with(
                    evidence_handle(procedure, event.evidence)
                        .map_err(InterruptionOrProvider::Provider)?,
                );
                let mut memory_path_resolved = false;
                if endpoint.is_none()
                    && let SemanticEffect::MemoryLoad { location, .. } = event.effect
                    && let Some(location) = procedure.semantics().memory_location(location)
                    && let MemoryLocationKind::Field { base, member } = &location.kind
                    && rust_field_identity_is_supported(procedure, member)
                {
                    memory_path_resolved = true;
                    if expansion_depth >= limits.summary_depth() {
                        open = true;
                        truncated = true;
                    } else {
                        let base_value = value_handle(procedure, *base)
                            .map_err(InterruptionOrProvider::Provider)?;
                        let base_point = procedure.point_handle(state.point).ok_or_else(|| {
                            InterruptionOrProvider::Provider(SemanticProviderError::internal(
                                "field load has a stale program point",
                            ))
                        })?;
                        let base_query = ValueAtPoint::new(
                            base_value,
                            base_point,
                            ObservationPhase::BeforeEffects,
                            query.context().clone(),
                        )
                        .map_err(|error| {
                            InterruptionOrProvider::Provider(internal_contract(
                                "invalid Rust field-base query",
                                error,
                            ))
                        })?;
                        let bases = resolve_objects_with_active_query(
                            oracle,
                            &base_query,
                            limits,
                            staged,
                            cancellation,
                            expansion_depth + 1,
                            boundary,
                        )?;
                        open |= bases.coverage != CandidateCoverage::Exhaustive;
                        truncated |= bases.coverage == CandidateCoverage::Truncated;
                        if bases.candidates.is_empty() {
                            open = true;
                        }
                        for base in bases.candidates {
                            let quality = state
                                .alternative_quality
                                .clone()
                                .unwrap_or_else(|| (base.proof.clone(), base.completeness.clone()));
                            // This field path assumes user Deref/DerefMut returns the same
                            // target for repeated projections from one base object. Per-call
                            // target changes are outside this identity contract.
                            let object = AbstractObject::new(
                                AbstractObjectIdentity::FieldPath {
                                    base: Box::new(base.object.identity().clone()),
                                    member: member.clone(),
                                },
                                base.object.cardinality(),
                            )
                            .map_err(|error| {
                                InterruptionOrProvider::Provider(internal_contract(
                                    "invalid Rust field-path object",
                                    error,
                                ))
                            })?;
                            push_object_with_quality(
                                &mut drafts,
                                object,
                                dedup_evidence(evidence.iter().cloned().chain(base.evidence)),
                                quality,
                            );
                        }
                    }
                }
                if endpoint.is_none()
                    && let SemanticEffect::MemoryLoad { location, .. } = event.effect
                    && let Some(location) = procedure.semantics().memory_location(location)
                    && let MemoryLocationKind::Static { member } = &location.kind
                {
                    memory_path_resolved = true;
                    let member = crate::analyzer::semantic::ScopedSemanticLocator::new(
                        Arc::clone(procedure.artifact()),
                        member.clone(),
                    )
                    .map_err(|error| {
                        InterruptionOrProvider::Provider(internal_contract(
                            "invalid static object identity",
                            error,
                        ))
                    })?;
                    let object = AbstractObject::new(
                        AbstractObjectIdentity::Static(member),
                        ObjectCardinality::Singleton,
                    )
                    .map_err(|error| {
                        InterruptionOrProvider::Provider(internal_contract(
                            "invalid static object",
                            error,
                        ))
                    })?;
                    push_trace_object(
                        &mut drafts,
                        object,
                        evidence.clone(),
                        &state.alternative_quality,
                    );
                }
                open |= endpoint.is_none() && !memory_path_resolved;
                let object = if let Some(endpoint) = endpoint.filter(|endpoint| {
                    endpoint.container_observation.value().id() == state.value
                        && endpoint.container_observation.point().id() == state.point
                }) {
                    AbstractObject::new(
                        AbstractObjectIdentity::RuntimeObject(endpoint.runtime_object.clone()),
                        ObjectCardinality::Singleton,
                    )
                    .map_err(|error| {
                        InterruptionOrProvider::Provider(internal_contract(
                            "invalid runtime object",
                            error,
                        ))
                    })?
                } else {
                    if memory_path_resolved {
                        // The structured static or field-path candidate was
                        // emitted above with its proven identity.
                        producer = Some((state.value, index, ProducerEvidence::Fresh));
                        break;
                    }
                    symbolic_object(procedure, value, evidence.clone())
                        .map_err(InterruptionOrProvider::Provider)?
                        .object
                };
                push_trace_object(
                    &mut drafts,
                    object.clone(),
                    evidence,
                    &state.alternative_quality,
                );
                if let Some(endpoint) = endpoint {
                    let draft = drafts
                        .iter_mut()
                        .find(|draft| draft.object == object)
                        .expect("inserted runtime value");
                    draft.runtime_read =
                        Some(crate::analyzer::semantic::RuntimeReadRelationEvidence {
                            refinement_identity: endpoint.refinement_identity,
                            active_model_set_hash: endpoint.active_model_set_hash.clone(),
                            runtime_profile_digest: endpoint.runtime_profile_digest.clone(),
                            manifest_digest: endpoint.manifest_digest.clone(),
                            shard_id: endpoint.shard_id.clone(),
                            exposure_id: endpoint.exposure_id.clone(),
                            behavior_id: endpoint.behavior_id.clone(),
                        });
                }
                producer = Some((state.value, index, ProducerEvidence::Fresh));
                break;
            }
        }
        if producer.is_none()
            && let Some(resolution) = materialize_call_result(
                oracle,
                query,
                &state,
                &inherited_evidence,
                &mut drafts,
                &mut cyclic,
                &mut stack,
                &mut receiver_residency,
                expansion_depth,
                boundary,
                limits,
                staged,
                cancellation,
            )?
        {
            open |= resolution.open;
            truncated |= resolution.truncated;
            ambiguous |= resolution.ambiguous;
            producer = Some((state.value, state.event_limit, ProducerEvidence::Fresh));
        }
        if let Some((source, event_limit, produced)) = producer {
            if source != state.value {
                if state.summary_depth >= limits.summary_depth() {
                    // Preserve candidates found along other paths but expose
                    // that this producer chain was not fully explored.
                    truncated = true;
                } else {
                    let alternative_quality =
                        producer_alternative_quality.or_else(|| state.alternative_quality.clone());
                    stack.push((
                        TraceState {
                            value: source,
                            point: state.point,
                            event_limit,
                            summary_depth: state.summary_depth + 1,
                            alternative_quality,
                        },
                        match produced {
                            ProducerEvidence::Fresh => EvidenceTrail::default(),
                            ProducerEvidence::Extends(handle) => inherited_evidence.with(handle),
                        },
                    ));
                }
            }
        } else {
            let predecessors = procedure
                .semantics()
                .cfg()
                .predecessor_edges(state.point)
                .map(|(_, edge)| (edge.source_point, edge.evidence))
                .collect::<Vec<_>>();
            staged.charge_work(SemanticWork {
                control_edges: predecessors.len(),
                ..SemanticWork::default()
            });
            if predecessors.is_empty() {
                let value = value_handle(procedure, state.value)
                    .map_err(InterruptionOrProvider::Provider)?;
                let value_row = procedure
                    .semantics()
                    .value(state.value)
                    .expect("value handle is validated");
                let evidence = inherited_evidence.to_vec_with(
                    evidence_handle(procedure, value_row.evidence)
                        .map_err(InterruptionOrProvider::Provider)?,
                );
                if matches!(
                    value_row.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                ) {
                    let incoming = incoming_actual_queries(
                        oracle,
                        procedure,
                        state.value,
                        query.context(),
                        limits,
                        staged,
                        cancellation,
                    )?;
                    open |= incoming.open;
                    if incoming.candidates.is_empty() {
                        // Keep the formal port as the symbolic object for
                        // callers outside this workspace. A complete reverse
                        // scan with no internal actuals does not make that
                        // boundary identity incomplete.
                        let draft = symbolic_object(procedure, value, evidence)
                            .map_err(InterruptionOrProvider::Provider)?;
                        push_trace_object(
                            &mut drafts,
                            draft.object,
                            draft.evidence,
                            &state.alternative_quality,
                        );
                    } else if expansion_depth >= limits.summary_depth() {
                        truncated = true;
                        open = true;
                    } else {
                        for actual in incoming.candidates {
                            let actual_points_to = if let Some(root) = actual.addressed_root {
                                let cardinality =
                                    if oracle.call_context_truncated(&actual.identity_context) {
                                        ObjectCardinality::Unknown
                                    } else {
                                        candidate_cardinality_for_root(&root)
                                    };
                                let object =
                                    AbstractObject::new(root, cardinality).map_err(|error| {
                                        InterruptionOrProvider::Provider(internal_contract(
                                            "invalid addressed receiver",
                                            error,
                                        ))
                                    })?;
                                DraftSet {
                                    candidates: vec![ObjectDraft {
                                        object,
                                        evidence: Vec::new(),
                                        proof: actual.proof.clone(),
                                        completeness: actual.completeness.clone(),
                                        runtime_read: None,
                                    }],
                                    coverage: CandidateCoverage::Exhaustive,
                                    ambiguous: false,
                                }
                            } else {
                                resolve_objects_with_active_query(
                                    oracle,
                                    &actual.observation,
                                    limits,
                                    staged,
                                    cancellation,
                                    expansion_depth + 1,
                                    boundary,
                                )?
                            };
                            open |= actual_points_to.coverage != CandidateCoverage::Exhaustive;
                            truncated |= actual_points_to.coverage == CandidateCoverage::Truncated;
                            ambiguous |= actual_points_to.ambiguous;
                            if actual_points_to.candidates.is_empty() {
                                open = true;
                            }
                            for candidate in actual_points_to.candidates {
                                let quality = merge_quality(
                                    &(actual.proof.clone(), actual.completeness.clone()),
                                    &(candidate.proof.clone(), candidate.completeness.clone()),
                                );
                                let quality = state
                                    .alternative_quality
                                    .as_ref()
                                    .map_or(quality.clone(), |alternative| {
                                        merge_quality(alternative, &quality)
                                    });
                                let object = substitute_object_into_callee(
                                    candidate.object,
                                    procedure,
                                    &actual.identity_context,
                                )
                                .map_err(InterruptionOrProvider::Provider)?;
                                push_object_with_quality(
                                    &mut drafts,
                                    object,
                                    // The points-to arena belongs to this formal's procedure.
                                    // Caller-side call-binding and actual evidence cannot be
                                    // retained here; their proof and completeness travel in
                                    // `actual` and `candidate` quality instead.
                                    evidence.clone(),
                                    quality,
                                );
                            }
                        }
                    }
                } else {
                    open = true;
                    let draft = symbolic_object(procedure, value, evidence)
                        .map_err(InterruptionOrProvider::Provider)?;
                    push_trace_object(
                        &mut drafts,
                        draft.object,
                        draft.evidence,
                        &state.alternative_quality,
                    );
                }
            } else {
                // A single predecessor is the common straight-line case: it takes
                // the trail over instead of copying it.
                let mut inherited_evidence = Some(inherited_evidence);
                let predecessor_count = predecessors.len();
                for (position, (predecessor, edge_evidence)) in predecessors.into_iter().enumerate()
                {
                    let trail = if position + 1 == predecessor_count {
                        inherited_evidence.take()
                    } else {
                        inherited_evidence.clone()
                    }
                    .expect("the trail is taken only by the last predecessor");
                    let event_limit = procedure
                        .semantics()
                        .point(predecessor)
                        .expect("control-flow edges target validated points")
                        .events
                        .len();
                    stack.push((
                        TraceState {
                            value: state.value,
                            point: predecessor,
                            event_limit,
                            summary_depth: state.summary_depth,
                            alternative_quality: state.alternative_quality.clone(),
                        },
                        trail.with(
                            evidence_handle(procedure, edge_evidence)
                                .map_err(InterruptionOrProvider::Provider)?,
                        ),
                    ));
                }
            }
        }
        if drafts.len() > limits.objects_per_value()
            || drafts.len() > limits.provenance_records()
            || drafts
                .iter()
                .map(|draft| draft.evidence.len())
                .sum::<usize>()
                > limits.evidence_handles()
        {
            truncate_object_drafts(&mut drafts, limits);
            truncated = true;
            break;
        }
    }

    Ok(DraftSet {
        candidates: drafts,
        coverage: if truncated {
            CandidateCoverage::Truncated
        } else if open {
            CandidateCoverage::Open
        } else {
            CandidateCoverage::Exhaustive
        },
        ambiguous,
    })
}

pub(crate) fn resolve_locations(
    oracle: &WorkspaceSemanticOracle<'_>,
    query: &AccessPathAtPoint,
    limits: crate::analyzer::semantic::OracleLimits,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<DraftSet<LocationDraft>, InterruptionOrProvider> {
    let procedure = query.point().procedure();
    let objects = if let Some(value) = match query.path().root() {
        AccessPathRoot::Value(value) => Some(value.clone()),
        AccessPathRoot::CallResult(result) => Some(result.result().clone()),
        AccessPathRoot::Allocation(allocation) => procedure
            .semantics()
            .allocation(allocation.id())
            .and_then(|row| procedure.value_handle(row.result)),
        AccessPathRoot::ProcedurePort(_)
        | AccessPathRoot::Static(_)
        | AccessPathRoot::LexicalCell(_)
        | AccessPathRoot::CaptureSlot(_)
        | AccessPathRoot::TypeSummary(_)
        | AccessPathRoot::ModuleObject(_)
        | AccessPathRoot::External(_)
        | AccessPathRoot::RuntimeObject(_)
        | AccessPathRoot::FieldPath { .. }
        | AccessPathRoot::CallSubstitution { .. } => None,
    } {
        let value = ValueAtPoint::new(
            value,
            query.point().clone(),
            query.phase(),
            query.context().clone(),
        )
        .map_err(|error| {
            InterruptionOrProvider::Provider(internal_contract("invalid value-root query", error))
        })?;
        let mut objects = resolve_objects(oracle, &value, limits, staged, cancellation, 0)?;
        if let AccessPathRoot::Allocation(expected) = query.path().root() {
            objects.candidates.retain(|candidate| {
                matches!(
                    candidate.object.identity(),
                    AbstractObjectIdentity::Allocation(actual) if actual == expected
                )
            });
            // An emptied exhaustive set is unknown; a truncated one stays truncated.
            if objects.candidates.is_empty() && objects.coverage == CandidateCoverage::Exhaustive {
                objects.coverage = CandidateCoverage::Open;
            }
        }
        if let AccessPathRoot::CallResult(expected) = query.path().root() {
            objects.candidates.retain(|candidate| {
                matches!(
                    candidate.object.identity(),
                    AbstractObjectIdentity::CallResult(actual) if actual == expected
                )
            });
            // An emptied exhaustive set is unknown; a truncated one stays truncated.
            if objects.candidates.is_empty() && objects.coverage == CandidateCoverage::Exhaustive {
                objects.coverage = CandidateCoverage::Open;
            }
        }
        objects
    } else {
        staged.charge_work(SemanticWork {
            procedures: 1,
            memory_locations: 1,
            ..SemanticWork::default()
        });
        let discharged = discharged_inert_drop_gaps(oracle, procedure, staged, cancellation)?;
        let gaps_open = heap_gaps_are_open(procedure, staged, cancellation, |gap| {
            !procedure.semantics().logical_gaps_of(gap).all(|logical| {
                logical
                    .key()
                    .is_discharged_by(|key| discharged.contains(&key))
            })
        })
        .map_err(InterruptionOrProvider::Interruption)?;
        let open = location_capabilities_are_open(query)
            || gaps_open
            || oracle.call_context_truncated(query.context());
        let evidence = root_evidence(procedure, query.path().root())
            .map_err(InterruptionOrProvider::Provider)?;
        let mut quality = evidence_quality(&evidence);
        if matches!(
            query.path().root(),
            AccessPathRoot::Static(_)
                | AccessPathRoot::CallResult(_)
                | AccessPathRoot::TypeSummary(_)
                | AccessPathRoot::ModuleObject(_)
                | AccessPathRoot::External(_)
                | AccessPathRoot::RuntimeObject(_)
                | AccessPathRoot::CallSubstitution { .. }
        ) {
            quality = (
                ProofStatus::Unproven(
                    "locator root is not backed by a procedure-local memory row".into(),
                ),
                EvidenceCompleteness::Partial(
                    "workspace locator resolution is not yet attached to heap roots".into(),
                ),
            );
        }
        let cardinality = if oracle.call_context_truncated(query.context())
            && matches!(query.path().root(), AccessPathRoot::LexicalCell(_))
        {
            ObjectCardinality::Unknown
        } else {
            candidate_cardinality_for_root(query.path().root())
        };
        let object =
            AbstractObject::new(query.path().root().clone(), cardinality).map_err(|error| {
                InterruptionOrProvider::Provider(internal_contract("invalid access root", error))
            })?;
        DraftSet {
            candidates: vec![ObjectDraft {
                object,
                evidence,
                proof: quality.0,
                completeness: quality.1,
                runtime_read: None,
            }],
            coverage: if open {
                CandidateCoverage::Open
            } else {
                CandidateCoverage::Exhaustive
            },
            ambiguous: false,
        }
    };
    let mut candidates = Vec::new();
    let mut truncated = objects.coverage == CandidateCoverage::Truncated;
    let ambiguous = objects.ambiguous;
    for draft in objects.candidates {
        if cancellation.is_cancelled() {
            return Err(InterruptionOrProvider::Interruption(
                Interruption::Cancelled,
            ));
        }
        staged
            .admit(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            })
            .map_err(InterruptionOrProvider::Interruption)?;
        let path = AccessPath::bounded(
            draft.object.identity().clone(),
            query.path().selectors().to_vec(),
            query.path().tail(),
            limits,
        )
        .map_err(|error| {
            InterruptionOrProvider::Provider(internal_contract(
                "invalid resolved access path",
                error,
            ))
        })?;
        let location = AbstractLocation::new(draft.object, path).map_err(|error| {
            InterruptionOrProvider::Provider(internal_contract("invalid resolved location", error))
        })?;
        candidates.push(LocationDraft {
            location,
            evidence: draft.evidence,
            proof: draft.proof,
            completeness: draft.completeness,
        });
        if candidates.len() > limits.alias_breadth()
            || candidates.len() > limits.provenance_records()
            || candidates
                .iter()
                .map(|candidate| candidate.evidence.len())
                .sum::<usize>()
                > limits.evidence_handles()
        {
            candidates.truncate(limits.alias_breadth().min(limits.provenance_records()));
            truncated = true;
            break;
        }
    }
    Ok(DraftSet {
        candidates,
        coverage: if truncated {
            CandidateCoverage::Truncated
        } else {
            objects.coverage
        },
        ambiguous,
    })
}

/// Call proofs share exact syntax only while their enclosing escape proof is
/// alive. Dropping this session also drops preparation whose staged charge
/// might later roll back; no unpaid source survives into another heap query.
pub(crate) struct EscapeCallSession<'a> {
    oracle: WorkspaceSemanticOracle<'a>,
    dispatch:
        crate::analyzer::semantic::workspace_oracle::dispatch::PreparedWorkspaceDispatchPool<'a>,
    active_calls: HashSet<crate::analyzer::semantic::CallSiteHandle>,
}

impl EscapeCallSession<'_> {
    fn callee_formal_is_nonpublishing(
        &mut self,
        procedure: &ProcedureHandle,
        formal: &ProcedurePortHandle,
        context: &crate::analyzer::semantic::OracleCallContext,
        staged: &mut WorkStager,
        cancellation: &crate::cancellation::CancellationToken,
    ) -> Result<bool, InterruptionOrProvider> {
        let Some(formal_value) = formal_value_id(procedure, formal.kind()) else {
            return Ok(false);
        };

        let mut copies = Vec::new();
        for point in procedure.semantics().points() {
            if cancellation.is_cancelled() {
                return Err(InterruptionOrProvider::Interruption(
                    Interruption::Cancelled,
                ));
            }
            staged.charge_work(SemanticWork {
                program_points: 1,
                events: point.events.len(),
                ..SemanticWork::default()
            });
            for (event_index, event) in point.events.iter().enumerate() {
                match event.effect {
                    SemanticEffect::Assignment { target, value }
                        if assignment_transfer(&point.events, event_index, value, target)
                            .is_none() =>
                    {
                        copies.push((value, target));
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Local
                            | ValueFlowKind::AddressOf
                            | ValueFlowKind::BackingStore { .. },
                        source,
                        target,
                    } => copies.push((source, target)),
                    _ => {}
                }
            }
        }

        let mut names = HashSet::default();
        names.insert(formal_value);
        let mut pending = vec![formal_value];
        while let Some(current) = pending.pop() {
            if cancellation.is_cancelled() {
                return Err(InterruptionOrProvider::Interruption(
                    Interruption::Cancelled,
                ));
            }
            staged.charge_work(SemanticWork {
                values: 1,
                ..SemanticWork::default()
            });
            for (source, target) in &copies {
                if *source == current && names.insert(*target) {
                    pending.push(*target);
                }
            }
        }

        for point in procedure.semantics().points() {
            if cancellation.is_cancelled() {
                return Err(InterruptionOrProvider::Interruption(
                    Interruption::Cancelled,
                ));
            }
            staged.charge_work(SemanticWork {
                events: point.events.len(),
                ..SemanticWork::default()
            });
            for event in &point.events {
                match event.effect {
                    SemanticEffect::AggregateInitializer {
                        aggregate, value, ..
                    } => {
                        // Unrefined aggregate operands cannot certify nonpublication.
                        if names.contains(&aggregate) || names.contains(&value) {
                            return Ok(false);
                        }
                    }
                    SemanticEffect::MemoryStore {
                        location, value, ..
                    } => {
                        if procedure
                            .semantics()
                            .is_formal_cell_initialization(point.id, &event.effect)
                        {
                            continue;
                        }
                        let location_uses_formal = procedure
                            .semantics()
                            .memory_location(location)
                            .is_some_and(|location| {
                                location
                                    .kind
                                    .used_values()
                                    .any(|value| names.contains(&value))
                            });
                        if names.contains(&value) || location_uses_formal {
                            return Ok(false);
                        }
                    }
                    SemanticEffect::MemoryLoad { location, .. } => {
                        if procedure
                            .semantics()
                            .memory_location(location)
                            .is_some_and(|location| location.kind.uses_value(formal_value))
                        {
                            // A load is the read-only callback case.
                        }
                    }
                    SemanticEffect::CaptureBind { capture } => {
                        let captures_formal = procedure
                            .semantics()
                            .captures()
                            .iter()
                            .find(|capture_row| capture_row.id == capture)
                            .is_some_and(|capture_row| match capture_row.captured {
                                CaptureSource::Value(value) => names.contains(&value),
                                CaptureSource::Location(location) => procedure
                                    .semantics()
                                    .memory_location(location)
                                    .is_some_and(|location| {
                                        location
                                            .kind
                                            .used_values()
                                            .any(|value| names.contains(&value))
                                    }),
                            });
                        if captures_formal {
                            return Ok(false);
                        }
                    }
                    SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value }
                        if value.is_some_and(|value| names.contains(&value)) =>
                    {
                        return Ok(false);
                    }
                    SemanticEffect::AsyncSuspend { awaited, .. }
                        if awaited.is_some_and(|value| names.contains(&value)) =>
                    {
                        return Ok(false);
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Parameter
                            | ValueFlowKind::Receiver
                            | ValueFlowKind::Return
                            | ValueFlowKind::IndexedReturn { .. }
                            | ValueFlowKind::MemoryLoad { .. }
                            | ValueFlowKind::LanguageDefined
                            | ValueFlowKind::ByValueCapture,
                        source,
                        ..
                    } if names.contains(&source) => return Ok(false),
                    SemanticEffect::CallableCreation { ref callable, .. }
                    | SemanticEffect::CallableReference { ref callable, .. }
                        if callable
                            .bound_receiver
                            .is_some_and(|receiver| names.contains(&receiver)) =>
                    {
                        return Ok(false);
                    }
                    SemanticEffect::Invoke { call_site } => {
                        let Some(call) = procedure.semantics().call_site(call_site) else {
                            return Ok(false);
                        };
                        if !call_names_any(procedure.semantics(), call, &names) {
                            continue;
                        }
                        let Some(call_handle) = procedure.call_site_handle(call_site) else {
                            return Ok(false);
                        };
                        if !self.call_is_nonpublishing(
                            &call_handle,
                            &names,
                            context,
                            staged,
                            cancellation,
                        )? {
                            return Ok(false);
                        }
                    }
                    SemanticEffect::Gap { gap } => {
                        let Some(gap) = procedure.semantics().gap(gap) else {
                            return Ok(false);
                        };
                        let unresolved_effect = gap_impacts_heap(gap)
                            || gap.impacts.contains(SemanticGapImpact::CallEvaluation)
                            || gap.impacts.contains(SemanticGapImpact::ValueFlow);
                        if unresolved_effect
                            && publication_gap_affects_names(procedure, gap, &names)
                        {
                            return Ok(false);
                        }
                    }
                    SemanticEffect::Entry
                    | SemanticEffect::NormalExit
                    | SemanticEffect::ExceptionalExit
                    | SemanticEffect::ProcedureReturn { .. }
                    | SemanticEffect::Throw { .. }
                    | SemanticEffect::MemoryInterference
                    | SemanticEffect::AsyncSuspend { .. }
                    | SemanticEffect::Assignment { .. }
                    | SemanticEffect::ValueFlow { .. }
                    | SemanticEffect::ValueUse { .. }
                    | SemanticEffect::Allocation { .. }
                    | SemanticEffect::CallableCreation { .. }
                    | SemanticEffect::CallableReference { .. }
                    | SemanticEffect::CallContinuation { .. }
                    | SemanticEffect::AsyncResume { .. }
                    | SemanticEffect::Synchronization { .. } => {}
                }
            }
        }
        Ok(true)
    }

    fn call_is_nonpublishing(
        &mut self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        names: &HashSet<crate::analyzer::semantic::ValueId>,
        context: &crate::analyzer::semantic::OracleCallContext,
        staged: &mut WorkStager,
        cancellation: &crate::cancellation::CancellationToken,
    ) -> Result<bool, InterruptionOrProvider> {
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return Ok(false);
        };
        // SameInvocation includes defer, which runs within the same synchronous activation.
        if row.invocation_mode == crate::analyzer::semantic::CallInvocationMode::Detached
            || !row.execution_timing.is_synchronous()
        {
            return Ok(false);
        }
        if !self.active_calls.insert(call.clone()) {
            return Ok(false);
        }
        let result = (|| {
            let dispatch_outcome = {
                let mut request = staged.request(cancellation);
                self.dispatch
                    .resolve_call(call, &mut request)
                    .map_err(InterruptionOrProvider::Provider)?
            };
            staged.work = staged.work.conservative_add(dispatch_outcome.work());
            if let Some(interruption) = outcome_interruption(&dispatch_outcome) {
                return Err(InterruptionOrProvider::Interruption(interruption));
            }
            let Some(dispatch) = dispatch_outcome.available_value() else {
                return Ok(false);
            };
            if dispatch.coverage() != CandidateCoverage::Exhaustive
                || !dispatch.boundaries().is_empty()
                || dispatch.candidates().len() != 1
            {
                return Ok(false);
            }
            let candidate = &dispatch.candidates()[0];
            if !matches!(candidate.proof(), ProofStatus::Proven)
                || !matches!(candidate.completeness(), EvidenceCompleteness::Complete)
            {
                return Ok(false);
            }
            let bindings_outcome = {
                let mut request = staged.request(cancellation);
                self.oracle
                    .call_bindings(call, candidate, context, &mut request)
                    .map_err(InterruptionOrProvider::Provider)?
            };
            staged.work = staged.work.conservative_add(bindings_outcome.work());
            if let Some(interruption) = outcome_interruption(&bindings_outcome) {
                return Err(InterruptionOrProvider::Interruption(interruption));
            }
            let Some(bindings) = bindings_outcome.available_value() else {
                return Ok(false);
            };
            if bindings.coverage() != CandidateCoverage::Exhaustive {
                return Ok(false);
            }

            let callee_context = context.extended(call.clone(), *self.oracle.limits());
            if self.oracle.call_context_truncated(&callee_context) {
                return Ok(false);
            }
            let flow_outcome = {
                let mut request = staged.request(cancellation);
                self.oracle
                    .procedure_relations(candidate.target(), &callee_context, &mut request)
                    .map_err(InterruptionOrProvider::Provider)?
            };
            staged.work = staged.work.conservative_add(flow_outcome.work());
            if let Some(interruption) = outcome_interruption(&flow_outcome) {
                return Err(InterruptionOrProvider::Interruption(interruption));
            }
            let Some(flow) = flow_outcome.available_value() else {
                return Ok(false);
            };
            if flow.coverage() != CandidateCoverage::Exhaustive {
                return Ok(false);
            }

            let call_row = call
                .procedure()
                .semantics()
                .call_site(call.id())
                .ok_or_else(|| {
                    InterruptionOrProvider::Provider(SemanticProviderError::internal(
                        "escape proof reached a stale call site",
                    ))
                })?;
            let touched = std::iter::once(call_row.callee)
                .chain(call_row.receiver)
                .chain(call_row.arguments.iter().map(|argument| argument.value))
                .filter(|value| names.contains(value))
                .collect::<HashSet<_>>();
            if touched.is_empty() {
                return Ok(true);
            }
            for actual in touched {
                let actual_handle = value_handle(call.procedure(), actual)
                    .map_err(InterruptionOrProvider::Provider)?;
                if bindings
                    .port_step(crate::analyzer::semantic::CallBindingPort::Actual(
                        &actual_handle,
                    ))
                    .incomplete
                    .is_some()
                {
                    return Ok(false);
                }
                let formals = mapped_formals_for_actual(bindings, actual);
                if formals.is_empty() {
                    return Ok(false);
                }
                for formal in formals {
                    if !self.callee_formal_is_nonpublishing(
                        candidate.target(),
                        &formal,
                        &callee_context,
                        staged,
                        cancellation,
                    )? {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        })();
        self.active_calls.remove(call);
        result
    }
}

/// Whether the object a resolved location names can be reached under a name
/// this procedure does not control.
///
/// The answer is a copy closure over the procedure's own value flow. An
/// allocation is fresh, so the only way another name can reach it is if this
/// procedure publishes it: by capturing it in a closure, passing it to a call
/// as callee, receiver or argument, storing it into memory, returning it, or
/// throwing it. Each of those hands the reference to code this query does not
/// analyse. A local copy (`alias = box`) is not a publication -- both names
/// stay inside the procedure, and the flow client already tracks them as
/// separate carriers. An invocation is the one exception that can be
/// discharged locally: only an exact dispatch, exact binding, and complete
/// structured callee proof of a read-only formal permits that call partition
/// to remain nonescaping.
///
/// Native allocations and typed modeled Fresh results share the same local
/// alias and nonpublication walk. A lexical cell does not escape while no
/// capture names it. Other identities retain MayEscape without that proof.
#[doc(hidden)]
pub fn object_escape_status(
    oracle: &WorkspaceSemanticOracle<'_>,
    identity: &AbstractObjectIdentity,
    context: &crate::analyzer::semantic::OracleCallContext,
    staged: &mut WorkStager,
    cancellation: &crate::cancellation::CancellationToken,
) -> Result<EscapeStatus, InterruptionOrProvider> {
    let (procedure, seed, allocation) = match identity {
        AbstractObjectIdentity::Allocation(allocation) => {
            let Some(row) = allocation
                .procedure()
                .semantics()
                .allocation(allocation.id())
            else {
                return Ok(EscapeStatus::MayEscape);
            };
            (allocation.procedure(), row.result, Some(allocation.id()))
        }
        AbstractObjectIdentity::Value(value) => {
            if modeled_value_fresh_origin(oracle, value, context, staged, cancellation)?.is_none() {
                return Ok(EscapeStatus::MayEscape);
            }
            (value.procedure(), value.id(), None)
        }
        AbstractObjectIdentity::LexicalCell(location) => {
            let captured = location.procedure().semantics().captures().iter().any(|capture|
                matches!(capture.captured, CaptureSource::Location(captured) if captured == location.id()));
            return Ok(if captured {
                EscapeStatus::MayEscape
            } else {
                EscapeStatus::DoesNotEscape
            });
        }
        _ => return Ok(EscapeStatus::MayEscape),
    };
    let semantics = procedure.semantics();
    if allocation_site_is_captured(procedure, allocation, seed, staged, cancellation)
        .map_err(InterruptionOrProvider::Interruption)?
    {
        return Ok(EscapeStatus::MayEscape);
    }
    let names = allocation_site_names(procedure, seed, staged, cancellation)
        .map_err(InterruptionOrProvider::Interruption)?;
    // The bound-callable pass runs in its own scope so its indexes and their
    // resident lease are released before the call proofs admit their rows.
    {
        // A callable bound to a tracked name holds the object. Count those
        // definitions first so their three query-local indexes are admitted before
        // they are built; a procedure without one admits nothing.
        let bound_definition = |effect: &SemanticEffect| match effect {
            SemanticEffect::CallableCreation { result, callable }
            | SemanticEffect::CallableReference { result, callable } => callable
                .bound_receiver
                .filter(|receiver| names.contains(receiver))
                .map(|receiver| (*result, receiver)),
            _ => None,
        };
        let mut bound_count = 0usize;
        for point in semantics.points() {
            staged.charge_work(SemanticWork {
                program_points: 1,
                events: point.events.len(),
                ..SemanticWork::default()
            });
            if cancellation.is_cancelled() {
                return Err(Interruption::Cancelled.into());
            }
            bound_count += point
                .events
                .iter()
                .filter(|event| bound_definition(&event.effect).is_some())
                .count();
        }
        let _bound_rows = private_cells::retain_index_rows(staged, bound_count.saturating_mul(3))?;
        // Each bound value maps to its receiver, or to None when its bound
        // definitions disagree. An unbound alternative definition of the same
        // value fails the allow-list below, which accepts only definitions
        // binding that receiver.
        let mut receivers: HashMap<_, Option<_>> = HashMap::default();
        if bound_count > 0 {
            for point in semantics.points() {
                staged.charge_work(SemanticWork {
                    program_points: 1,
                    events: point.events.len(),
                    ..SemanticWork::default()
                });
                if cancellation.is_cancelled() {
                    return Err(Interruption::Cancelled.into());
                }
                for (result, receiver) in point
                    .events
                    .iter()
                    .filter_map(|event| bound_definition(&event.effect))
                {
                    receivers
                        .entry(result)
                        .and_modify(|known| {
                            if *known != Some(receiver) {
                                *known = None;
                            }
                        })
                        .or_insert(Some(receiver));
                }
            }
        }
        let bound = receivers.keys().copied().collect::<HashSet<_>>();
        if !bound.is_empty() {
            for capture in semantics.captures() {
                staged.charge_work(SemanticWork {
                    events: 1,
                    ..SemanticWork::default()
                });
                if cancellation.is_cancelled() {
                    return Err(Interruption::Cancelled.into());
                }
                if bound.contains(&capture.callable)
                    || match capture.captured {
                        CaptureSource::Value(value) => bound.contains(&value),
                        CaptureSource::Location(location) => {
                            semantics.memory_location(location).is_none_or(|location| {
                                location.kind.used_values().any(|v| bound.contains(&v))
                            })
                        }
                    }
                {
                    return Ok(EscapeStatus::MayEscape);
                }
            }
            // The first call each bound callable is the callee of, so a
            // value-scoped refinement gap finds its call without a scan.
            let mut bound_calls = HashMap::default();
            staged.charge_work(SemanticWork {
                events: semantics.call_sites().len(),
                ..SemanticWork::default()
            });
            for call in semantics.call_sites() {
                if bound.contains(&call.callee) {
                    bound_calls.entry(call.callee).or_insert(call.id);
                }
            }
            // Whether a call operand other than its callee names a bound
            // callable. A LocalBinding receiver place only describes the
            // binding that holds the receiver value; when the call records
            // that value, the receiver slot is the exact operand, so the place
            // is not searched (`call_names_any` would scan all of `bound` for
            // it on every call). Without a receiver value, fall back to the
            // shared place match.
            let operands_name_bound = |call: &SemanticCallSite| {
                call.receiver.is_some_and(|value| bound.contains(&value))
                    || call
                        .arguments
                        .iter()
                        .any(|argument| bound.contains(&argument.value))
                    || call.member_selection.as_ref().is_some_and(|selection| {
                        if selection
                            .receiver_pointer_depth
                            .is_some_and(|depth| depth > 0)
                        {
                            return false;
                        }
                        match selection.receiver_place.as_ref() {
                            Some(SemanticPlace::MemoryLocation(location)) => {
                                semantics.memory_location(*location).is_some_and(|row| {
                                    row.kind.used_values().any(|value| bound.contains(&value))
                                })
                            }
                            Some(SemanticPlace::LocalBinding(_)) => {
                                call.receiver.is_none() && call_names_any(semantics, call, &bound)
                            }
                            None => false,
                        }
                    })
            };
            let call_names_bound =
                |call: &SemanticCallSite| bound.contains(&call.callee) || operands_name_bound(call);
            // A call is exempt when only its callee slot names a bound callable,
            // every bound definition agrees on that callable's receiver, and the
            // call's receiver is itself a tracked name, so the Invoke arm below
            // proves its formal. The receiver may be a local copy of the bound
            // one: a Go deferred call receives the registration-time receiver
            // through a Local flow.
            let exempt_call = |call: &SemanticCallSite| {
                receivers.get(&call.callee).copied().flatten().is_some()
                    && call
                        .receiver
                        .is_some_and(|receiver| names.contains(&receiver))
                    && !operands_name_bound(call)
            };
            for point in semantics.points() {
                staged.charge_work(SemanticWork {
                    program_points: 1,
                    events: point.events.len(),
                    ..SemanticWork::default()
                });
                if cancellation.is_cancelled() {
                    return Err(Interruption::Cancelled.into());
                }
                for event in &point.events {
                    if let SemanticEffect::Gap { gap } = event.effect {
                        let Some(gap) = semantics.gap(gap) else {
                            return Ok(EscapeStatus::MayEscape);
                        };
                        // A gap scoped to a bound callable may stand for an
                        // unsupported use of it. A call-target refinement gap is
                        // answered by the exact call proof of an exempt call.
                        // Point- and procedure-wide gaps can equally hide a
                        // publication of the object itself, which this walk does
                        // not check yet (#17713), so they are not special here.
                        let unresolved = gap_impacts_heap(gap)
                            || gap.impacts.contains(SemanticGapImpact::CallEvaluation)
                            || gap.impacts.contains(SemanticGapImpact::ValueFlow);
                        let callable_scoped = !matches!(
                            gap.subject,
                            SemanticGapSubject::Point
                                | SemanticGapSubject::Procedure
                                | SemanticGapSubject::FutureConstruction
                                | SemanticGapSubject::FutureActivation
                        );
                        let affects_bound = match gap.subject {
                            SemanticGapSubject::CallSite(call_site)
                            | SemanticGapSubject::CallContinuation { call_site, .. } => {
                                semantics.call_site(call_site).is_some_and(call_names_bound)
                            }
                            _ => publication_gap_affects_names(procedure, gap, &bound),
                        };
                        if unresolved
                            && callable_scoped
                            && affects_bound
                            && !(is_call_target_refinement_gap(gap)
                                && match gap.subject {
                                    SemanticGapSubject::CallSite(call) => Some(call),
                                    SemanticGapSubject::Value(value) => {
                                        bound_calls.get(&value).copied()
                                    }
                                    _ => None,
                                }
                                .and_then(|call| semantics.call_site(call))
                                .is_some_and(exempt_call))
                        {
                            return Ok(EscapeStatus::MayEscape);
                        }
                        continue;
                    }
                    let allowed = match &event.effect {
                        SemanticEffect::Invoke { call_site }
                        | SemanticEffect::CallContinuation { call_site, .. } => {
                            let Some(call) = semantics.call_site(*call_site) else {
                                continue;
                            };
                            if !call_names_bound(call) {
                                continue;
                            }
                            exempt_call(call)
                        }
                        effect if !effect_names_any(semantics, effect, &bound) => continue,
                        SemanticEffect::CallableCreation { result, callable }
                        | SemanticEffect::CallableReference { result, callable } => receivers
                            .get(result)
                            .copied()
                            .flatten()
                            .is_some_and(|r| callable.bound_receiver == Some(r)),
                        _ => false,
                    };
                    if !allowed {
                        return Ok(EscapeStatus::MayEscape);
                    }
                }
            }
        }
    }
    let mut calls = EscapeCallSession {
        oracle: oracle.clone(),
        dispatch: oracle.prepare_workspace_dispatch_pool(),
        active_calls: HashSet::default(),
    };
    let mut private_cell_facts = None;
    let _binding_rows = private_cells::retain_index_rows(
        staged,
        procedure
            .semantics()
            .memory_locations()
            .len()
            .saturating_mul(2),
    )?;
    let mut private_cell_bindings = HashMap::default();
    for point in semantics.points() {
        staged.charge_work(SemanticWork {
            events: point.events.len(),
            ..SemanticWork::default()
        });
        if cancellation.is_cancelled() {
            return Err(Interruption::Cancelled.into());
        }
        for event in &point.events {
            let published = match event.effect {
                SemanticEffect::MemoryStore {
                    location, value, ..
                } => {
                    if !names.contains(&value) {
                        false
                    } else {
                        let binding = if let Some(binding) = private_cell_bindings.get(&location) {
                            *binding
                        } else {
                            let binding = mirrored_private_cell_binding(
                                oracle,
                                procedure,
                                location,
                                &mut private_cell_facts,
                                staged,
                                cancellation,
                            )?;
                            private_cell_bindings.insert(location, binding);
                            binding
                        };
                        binding.is_none()
                    }
                }
                SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                    value.is_some_and(|value| names.contains(&value))
                }
                SemanticEffect::ValueFlow {
                    kind:
                        crate::analyzer::semantic::ValueFlowKind::Return
                        | crate::analyzer::semantic::ValueFlowKind::IndexedReturn { .. }
                        | crate::analyzer::semantic::ValueFlowKind::Parameter
                        | crate::analyzer::semantic::ValueFlowKind::Receiver,
                    source,
                    ..
                } => names.contains(&source),
                SemanticEffect::AsyncSuspend { awaited, .. } => {
                    awaited.is_some_and(|value| names.contains(&value))
                }
                SemanticEffect::Invoke { call_site } => {
                    let Some(call) = semantics.call_site(call_site) else {
                        return Ok(EscapeStatus::MayEscape);
                    };
                    if !call_names_any(procedure.semantics(), call, &names) {
                        false
                    } else {
                        let Some(call_handle) = procedure.call_site_handle(call_site) else {
                            return Ok(EscapeStatus::MayEscape);
                        };
                        !calls.call_is_nonpublishing(
                            &call_handle,
                            &names,
                            context,
                            staged,
                            cancellation,
                        )?
                    }
                }
                _ => false,
            };
            if published {
                return Ok(EscapeStatus::MayEscape);
            }
        }
    }
    Ok(EscapeStatus::DoesNotEscape)
}

impl ModeledFreshResultOracle for WorkspaceSemanticOracle<'_> {
    fn modeled_fresh_call_result_origin(
        &self,
        call: &CallSiteHandle,
        result: &ValueHandle,
        context: &crate::analyzer::semantic::OracleCallContext,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ModeledFreshCallResultOrigin>, SemanticProviderError> {
        self.modeled_call_result_origin(call, result, context, dispatch, request)
            .map(|origin| match origin {
                Some(ModeledCallResultOrigin::Fresh(origin)) => Some(*origin),
                _ => None,
            })
    }

    fn modeled_call_result_origin(
        &self,
        call: &CallSiteHandle,
        result: &ValueHandle,
        context: &crate::analyzer::semantic::OracleCallContext,
        dispatch: &SemanticOutcome<DispatchResult>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ModeledCallResultOrigin>, SemanticProviderError> {
        if request.cancellation.is_cancelled()
            || call.procedure() != result.procedure()
            || self.call_context_truncated(context)
            || request.stop_observed()
        {
            return Ok(None);
        }
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return Ok(None);
        };
        let Some(ordinal) = row
            .normal_result_values()
            .position(|value| value == result.id())
            .and_then(|index| u32::try_from(index).ok())
        else {
            return Ok(None);
        };
        if !dispatch.is_complete() {
            return Ok(None);
        }
        let Some(selected) = dispatch.available_value() else {
            return Ok(None);
        };
        if selected.validate_for_call(call).is_err()
            || selected.coverage() != CandidateCoverage::Exhaustive
            || !selected.candidates().is_empty()
            || selected.boundaries().len() != 1
        {
            return Ok(None);
        }
        let Some(selection) =
            modeled_external_call_result(self, selected, row, call.procedure(), result.id())
        else {
            return Ok(None);
        };
        if selection.summary_disposition != SemanticModelMatchDisposition::Unique
            || selection
                .summary
                .bind_unmaterialized_call_shape(&selection.target)
                .is_none()
            || request.stop_observed()
        {
            return Ok(None);
        }
        if let ModeledExternalCallResult::Receiver(receiver) = &selection.disposition {
            let census = SemanticWork {
                nested_entries: context.calls().len().saturating_add(1),
                ..SemanticWork::default()
            };
            if request.budget.admit(census).is_err() {
                return Ok(None);
            }
            let resident_rows = Arc::new(());
            request.budget.track_replay_holder(&resident_rows, census);
            return Ok(Some(ModeledCallResultOrigin::ReceiverIdentity(
                ModeledReceiverIdentityOrigin {
                    call: call.clone(),
                    result: result.clone(),
                    ordinal,
                    caller_context: Arc::new(context.clone()),
                    _resident_rows: resident_rows,
                    receiver: receiver.clone(),
                },
            )));
        }
        let Some(selected_allocation) = selection.selected_allocation else {
            return Ok(None);
        };
        Ok(Some(ModeledCallResultOrigin::Fresh(Box::new(
            ModeledFreshCallResultOrigin {
                call: call.clone(),
                result: result.clone(),
                ordinal,
                caller_context: context.clone(),
                target: selection.target,
                summary: selection.summary,
                disposition: selection.disposition,
                summary_disposition: selection.summary_disposition,
                selected_allocation,
                dispatch: dispatch.clone(),
            },
        ))))
    }
}

impl HeapOracle for WorkspaceSemanticOracle<'_> {
    fn pointees(
        &self,
        value: &ValueAtPoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<PointsToResult>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let mut staged = WorkStager::new(request);
        let drafts = match resolve_objects(
            self,
            value,
            *self.limits(),
            &mut staged,
            request.cancellation,
            0,
        ) {
            Ok(drafts) => drafts,
            Err(InterruptionOrProvider::Provider(error)) => {
                request.budget.retain_performed_work(&staged.budget);
                return Err(error);
            }
            Err(InterruptionOrProvider::Interruption(interruption)) => {
                let empty = DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                };
                let result = materialize_points_to(value, empty, *self.limits())?;
                request.budget.retain_performed_work(&staged.budget);
                return Ok(publish_set_outcome(
                    result,
                    CandidateCoverage::Open,
                    true,
                    false,
                    Some(interruption),
                    staged.work,
                ));
            }
        };
        let coverage = drafts.coverage;
        let ambiguous = drafts.ambiguous;
        let proven_complete = candidates_proven_complete(&drafts.candidates, |candidate| {
            matches!(candidate.proof, ProofStatus::Proven)
                && matches!(candidate.completeness, EvidenceCompleteness::Complete)
        });
        let publication = candidate_publication_work(
            drafts.candidates.len(),
            drafts
                .candidates
                .iter()
                .map(|candidate| candidate.evidence.len())
                .sum(),
        );
        if let Err(interruption) = staged.admit(publication) {
            let empty = DraftSet {
                candidates: Vec::new(),
                coverage: CandidateCoverage::Open,
                ambiguous: false,
            };
            let result = materialize_points_to(value, empty, *self.limits())?;
            request.budget.retain_performed_work(&staged.budget);
            return Ok(publish_set_outcome(
                result,
                CandidateCoverage::Open,
                true,
                false,
                Some(interruption),
                staged.work,
            ));
        }
        let result = materialize_points_to(value, drafts, *self.limits())?;
        *request.budget = staged.budget;
        Ok(publish_set_outcome(
            result,
            coverage,
            proven_complete,
            ambiguous,
            None,
            staged.work,
        ))
    }

    fn locations(
        &self,
        access: &AccessPathAtPoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<LocationResult>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let mut staged = WorkStager::new(request);
        let drafts = match resolve_locations(
            self,
            access,
            *self.limits(),
            &mut staged,
            request.cancellation,
        ) {
            Ok(drafts) => drafts,
            Err(InterruptionOrProvider::Provider(error)) => {
                request.budget.retain_performed_work(&staged.budget);
                return Err(error);
            }
            Err(InterruptionOrProvider::Interruption(interruption)) => {
                let empty = DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                };
                let result = materialize_locations(access, empty, *self.limits())?;
                request.budget.retain_performed_work(&staged.budget);
                return Ok(publish_set_outcome(
                    result,
                    CandidateCoverage::Open,
                    true,
                    false,
                    Some(interruption),
                    staged.work,
                ));
            }
        };
        let coverage = drafts.coverage;
        let ambiguous = drafts.ambiguous;
        let proven_complete = candidates_proven_complete(&drafts.candidates, |candidate| {
            matches!(candidate.proof, ProofStatus::Proven)
                && matches!(candidate.completeness, EvidenceCompleteness::Complete)
        });
        let publication = candidate_publication_work(
            drafts.candidates.len(),
            drafts
                .candidates
                .iter()
                .map(|candidate| candidate.evidence.len())
                .sum(),
        );
        if let Err(interruption) = staged.admit(publication) {
            let empty = DraftSet {
                candidates: Vec::new(),
                coverage: CandidateCoverage::Open,
                ambiguous: false,
            };
            let result = materialize_locations(access, empty, *self.limits())?;
            request.budget.retain_performed_work(&staged.budget);
            return Ok(publish_set_outcome(
                result,
                CandidateCoverage::Open,
                true,
                false,
                Some(interruption),
                staged.work,
            ));
        }
        let result = materialize_locations(access, drafts, *self.limits())?;
        *request.budget = staged.budget;
        Ok(publish_set_outcome(
            result,
            coverage,
            proven_complete,
            ambiguous,
            None,
            staged.work,
        ))
    }

    fn alias(
        &self,
        query: &AliasQuery,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<AliasResult>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let mut staged = WorkStager::new(request);
        let left = resolve_locations(
            self,
            query.left(),
            *self.limits(),
            &mut staged,
            request.cancellation,
        );
        let right = resolve_locations(
            self,
            query.right(),
            *self.limits(),
            &mut staged,
            request.cancellation,
        );
        let (left, right, interruption) = match (left, right) {
            (Ok(left), Ok(right)) => (left, right, None),
            (Err(InterruptionOrProvider::Provider(error)), _)
            | (_, Err(InterruptionOrProvider::Provider(error))) => return Err(error),
            (Err(InterruptionOrProvider::Interruption(interruption)), _) => (
                DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                },
                DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                },
                Some(interruption),
            ),
            (_, Err(InterruptionOrProvider::Interruption(interruption))) => (
                DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                },
                DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                },
                Some(interruption),
            ),
        };
        let mut relation = alias_relation(query, &left, &right);
        if relation == crate::analyzer::semantic::AliasRelation::MayAlias {
            match fresh_call_results_disjoint(
                self,
                query,
                &left,
                &right,
                &mut staged,
                request.cancellation,
            ) {
                Ok(true) => {
                    relation = crate::analyzer::semantic::AliasRelation::Disjoint;
                }
                Ok(false) => {}
                Err(InterruptionOrProvider::Provider(error)) => return Err(error),
                Err(InterruptionOrProvider::Interruption(Interruption::Budget(exceeded))) => {
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: staged.work,
                    });
                }
                Err(InterruptionOrProvider::Interruption(Interruption::Cancelled)) => {
                    return Ok(SemanticOutcome::Cancelled {
                        partial: None,
                        work: staged.work,
                    });
                }
            }
        }
        let evidence = dedup_evidence(
            left.candidates
                .iter()
                .chain(&right.candidates)
                .flat_map(|candidate| candidate.evidence.iter().cloned()),
        );
        let mut evidence = if evidence.is_empty() {
            root_evidence(query.left().point().procedure(), query.left().path().root())?
        } else {
            evidence
        };
        let evidence_truncated = evidence.len() > self.limits().evidence_handles();
        if evidence_truncated {
            evidence.truncate(self.limits().evidence_handles());
        }
        let mut quality = evidence_quality(&evidence);
        if left
            .candidates
            .iter()
            .chain(&right.candidates)
            .any(|candidate| {
                !matches!(candidate.proof, ProofStatus::Proven)
                    || !matches!(candidate.completeness, EvidenceCompleteness::Complete)
            })
        {
            quality = merge_quality(
                &quality,
                &(
                    ProofStatus::Unproven(
                        "alias candidates include an unresolved backing alternative".into(),
                    ),
                    EvidenceCompleteness::Partial(
                        "alias candidates include an unresolved backing alternative".into(),
                    ),
                ),
            );
        }
        if evidence_truncated {
            quality.1 = EvidenceCompleteness::Partial(
                "alias provenance was truncated by the oracle evidence limit".into(),
            );
        }
        let publication = candidate_publication_work(1, evidence.len());
        if let Err(interruption) = staged.admit(publication) {
            return Ok(match interruption {
                Interruption::Budget(exceeded) => SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work: staged.work,
                },
                Interruption::Cancelled => SemanticOutcome::Cancelled {
                    partial: None,
                    work: staged.work,
                },
            });
        }
        let result = materialize_alias(query, relation, evidence, quality.clone(), *self.limits())?;
        let coverage = if evidence_truncated
            || left.coverage == CandidateCoverage::Truncated
            || right.coverage == CandidateCoverage::Truncated
        {
            CandidateCoverage::Truncated
        } else if left.coverage == CandidateCoverage::Open
            || right.coverage == CandidateCoverage::Open
        {
            CandidateCoverage::Open
        } else {
            CandidateCoverage::Exhaustive
        };
        if interruption.is_none() {
            *request.budget = staged.budget;
        }
        Ok(publish_set_outcome(
            result,
            coverage,
            matches!(quality.0, ProofStatus::Proven)
                && matches!(quality.1, EvidenceCompleteness::Complete),
            left.ambiguous || right.ambiguous,
            interruption,
            staged.work,
        ))
    }

    fn fresh_object_publications(
        &self,
        query: &FreshObjectPublicationQuery,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<FreshObjectPublicationResult>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let mut staged = WorkStager::new(request);
        let mut private_cells = HashMap::default();
        let discharged = match discharged_inert_drop_gaps(
            self,
            query.observation().procedure(),
            &mut staged,
            request.cancellation,
        ) {
            Ok(discharged) => discharged,
            Err(InterruptionOrProvider::Provider(error)) => return Err(error),
            Err(InterruptionOrProvider::Interruption(stop)) => {
                request.budget.retain_performed_work(&staged.budget);
                return Ok(match stop {
                    Interruption::Cancelled => SemanticOutcome::Cancelled {
                        partial: None,
                        work: staged.work,
                    },
                    Interruption::Budget(exceeded) => SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: staged.work,
                    },
                });
            }
        };
        let mut private_cell_facts = None;
        let drafts = match resolve_fresh_object_publications(
            query,
            *self.limits(),
            &mut staged,
            request.cancellation,
            |gap| {
                query
                    .observation()
                    .procedure()
                    .semantics()
                    .logical_gaps_of(
                        query
                            .observation()
                            .procedure()
                            .semantics()
                            .gap(gap)
                            .expect("gap belongs to procedure"),
                    )
                    .all(|logical| {
                        logical
                            .key()
                            .is_discharged_by(|key| discharged.contains(&key))
                    })
            },
            |location, staged| {
                if let Some(binding) = private_cells.get(&location) {
                    return Ok(*binding);
                }
                let binding = mirrored_private_cell_binding(
                    self,
                    query.observation().procedure(),
                    location,
                    &mut private_cell_facts,
                    staged,
                    request.cancellation,
                )?;
                private_cells.insert(location, binding);
                Ok(binding)
            },
        ) {
            Ok(drafts) => drafts,
            Err(InterruptionOrProvider::Provider(error)) => {
                request.budget.retain_performed_work(&staged.budget);
                return Err(error);
            }
            Err(InterruptionOrProvider::Interruption(interruption)) => {
                let empty = DraftSet {
                    candidates: Vec::new(),
                    coverage: CandidateCoverage::Open,
                    ambiguous: false,
                };
                let result = materialize_fresh_object_publications(query, empty, *self.limits())?;
                request.budget.retain_performed_work(&staged.budget);
                return Ok(publish_set_outcome(
                    result,
                    CandidateCoverage::Open,
                    true,
                    false,
                    Some(interruption),
                    staged.work,
                ));
            }
        };
        let coverage = drafts.coverage;
        let proven_complete = candidates_proven_complete(&drafts.candidates, |candidate| {
            matches!(candidate.proof, ProofStatus::Proven)
                && matches!(candidate.completeness, EvidenceCompleteness::Complete)
        });
        let publication = candidate_publication_work(
            drafts.candidates.len(),
            drafts
                .candidates
                .iter()
                .map(|candidate| candidate.evidence.len())
                .sum(),
        );
        if let Err(interruption) = staged.admit(publication) {
            let result = materialize_fresh_object_publications(query, drafts, *self.limits())?;
            request.budget.retain_performed_work(&staged.budget);
            return Ok(publish_set_outcome(
                result,
                coverage,
                false,
                false,
                Some(interruption),
                staged.work,
            ));
        }
        let result = materialize_fresh_object_publications(query, drafts, *self.limits())?;
        *request.budget = staged.budget;
        Ok(publish_set_outcome(
            result,
            coverage,
            proven_complete,
            false,
            None,
            staged.work,
        ))
    }

    fn update_eligibility(
        &self,
        store: &StoreAtPoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<SemanticOutcome<UpdateEligibility>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: SemanticWork::default(),
            });
        }
        let mut staged = WorkStager::new(request);
        let drafts = match resolve_locations(
            self,
            store.target(),
            *self.limits(),
            &mut staged,
            request.cancellation,
        ) {
            Ok(drafts) => drafts,
            Err(InterruptionOrProvider::Provider(error)) => {
                request.budget.retain_performed_work(&staged.budget);
                return Err(error);
            }
            Err(InterruptionOrProvider::Interruption(interruption)) => {
                let partial = UpdateEligibility::Weak(
                    [
                        WeakUpdateReason::NonExhaustiveLocations,
                        WeakUpdateReason::NonExhaustiveObjects,
                    ]
                    .into(),
                );
                return Ok(match interruption {
                    Interruption::Budget(exceeded) => SemanticOutcome::ExceededBudget {
                        partial: Some(partial),
                        exceeded,
                        work: staged.work,
                    },
                    Interruption::Cancelled => SemanticOutcome::Cancelled {
                        partial: Some(partial),
                        work: staged.work,
                    },
                });
            }
        };
        let coverage = drafts.coverage;
        let retained_evidence = drafts
            .candidates
            .iter()
            .flat_map(|candidate| candidate.evidence.iter())
            .collect::<HashSet<_>>()
            .len();
        if drafts.candidates.len() == 1
            && (self.limits().provenance_records() < 4
                || retained_evidence.saturating_mul(4) > self.limits().evidence_handles())
        {
            *request.budget = staged.budget;
            return Ok(SemanticOutcome::Unproven {
                partial: UpdateEligibility::Weak(
                    [
                        WeakUpdateReason::TruncatedLocations,
                        WeakUpdateReason::TruncatedObjects,
                        WeakUpdateReason::IncompleteAliasEvidence,
                        WeakUpdateReason::IncompleteEscapeEvidence,
                    ]
                    .into(),
                ),
                work: staged.work,
            });
        }
        let publication = if drafts.candidates.len() == 1 {
            candidate_publication_work(4, retained_evidence.saturating_mul(4))
        } else {
            SemanticWork::default()
        };
        if let Err(interruption) = staged.admit(publication) {
            let partial = UpdateEligibility::Weak(
                [
                    WeakUpdateReason::NonExhaustiveLocations,
                    WeakUpdateReason::NonExhaustiveObjects,
                ]
                .into(),
            );
            return Ok(match interruption {
                Interruption::Budget(exceeded) => SemanticOutcome::ExceededBudget {
                    partial: Some(partial),
                    exceeded,
                    work: staged.work,
                },
                Interruption::Cancelled => SemanticOutcome::Cancelled {
                    partial: Some(partial),
                    work: staged.work,
                },
            });
        }
        // The escape proof is only reachable for a single resolved candidate,
        // and every other shape has already returned weak above, so the walk it
        // costs is never paid for a store that could not be strong anyway.
        let escape = match drafts
            .candidates
            .first()
            .map(|candidate| candidate.location.object().identity())
        {
            Some(identity) => {
                match object_escape_status(
                    self,
                    identity,
                    store.target().context(),
                    &mut staged,
                    request.cancellation,
                ) {
                    Ok(escape) => escape,
                    Err(InterruptionOrProvider::Provider(error)) => {
                        request.budget.retain_performed_work(&staged.budget);
                        return Err(error);
                    }
                    Err(InterruptionOrProvider::Interruption(interruption)) => {
                        let partial = UpdateEligibility::Weak(
                            [WeakUpdateReason::IncompleteEscapeEvidence].into(),
                        );
                        return Ok(match interruption {
                            Interruption::Budget(exceeded) => SemanticOutcome::ExceededBudget {
                                partial: Some(partial),
                                exceeded,
                                work: staged.work,
                            },
                            Interruption::Cancelled => SemanticOutcome::Cancelled {
                                partial: Some(partial),
                                work: staged.work,
                            },
                        });
                    }
                }
            }
            None => EscapeStatus::MayEscape,
        };
        let eligibility = materialize_update(store, drafts, escape, *self.limits())?;
        *request.budget = staged.budget;
        Ok(match coverage {
            CandidateCoverage::Exhaustive => SemanticOutcome::Complete {
                value: eligibility,
                work: staged.work,
            },
            CandidateCoverage::Open => SemanticOutcome::Unknown {
                partial: Some(eligibility),
                work: staged.work,
            },
            CandidateCoverage::Truncated => SemanticOutcome::Unproven {
                partial: eligibility,
                work: staged.work,
            },
        })
    }
}

impl crate::analyzer::semantic::workspace_oracle::WorkspaceSemanticOracle<'_> {
    #[doc(hidden)]
    pub fn incoming_actuals_artifact_bytes(&self) -> u64 {
        self.incoming_actuals.artifact_bytes()
    }
}

#[cfg(test)]
pub(crate) mod tests {

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticEffect;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ValueFlowKind;

    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::transfer_stops_identity_trace;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::MoveInvalidation;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::TransferKind;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::TransferOperation;

    use brokk_bifrost_analysis::analyzer::semantic::ir::model::ValueTransfer;

    #[test]
    fn moves_stop_identity_traces_on_both_sides() {
        let source = brokk_bifrost_analysis::analyzer::semantic::ValueId::new(0);
        let target = brokk_bifrost_analysis::analyzer::semantic::ValueId::new(1);
        for invalidation in [MoveInvalidation::Invalidated, MoveInvalidation::Unknown] {
            let effect = SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Transfer(ValueTransfer {
                    kind: TransferKind::Move { invalidation },
                    operation: TransferOperation::None,
                }),
                source,
                target,
            };
            assert!(transfer_stops_identity_trace(&effect, source));
            assert!(transfer_stops_identity_trace(&effect, target));
        }

        let copy = SemanticEffect::ValueFlow {
            kind: ValueFlowKind::Transfer(ValueTransfer {
                kind: TransferKind::Copy,
                operation: TransferOperation::None,
            }),
            source,
            target,
        };
        assert!(!transfer_stops_identity_trace(&copy, source));
        assert!(transfer_stops_identity_trace(&copy, target));
    }
}

#[cfg(test)]
mod memo_admission_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10893: incoming actual memo hits skipped their fill's transient admission"
    )]
    fn incoming_actual_memo_evicts_below_cold_peak() {
        use crate::analyzer::semantic::ir::go_extraction_support_26::{
            capabilities, key, minimal_procedure,
        };
        use crate::analyzer::semantic::{
            OracleCallContext, OracleLimits, ProcedureId, SemanticBudget, ValueId,
        };
        let fixture = crate::test_support::AnalyzerFixture::new(&[]);
        let key = key();
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[]),
                vec![minimal_procedure(&key, ProcedureId::new(0), "test", 1)],
            )
            .unwrap(),
        );
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let context = OracleCallContext::empty();
        let formal = ValueId::new(0);
        let cache_key = (procedure.durable_key(), formal, context.clone());
        let scratch = SemanticWork {
            evidence: 80,
            ..SemanticWork::default()
        };
        let mut fill = SemanticBudget::uniform(100).unwrap();
        let before = fill.replay_snapshot();
        fill.admit(scratch).unwrap();
        fill.release_admission(scratch);
        let admission = fill.memo_admission_since(&before, &Arc::new(()));
        let cancellation = crate::cancellation::CancellationToken::default();
        for limit in [79, 80] {
            let oracle = WorkspaceSemanticOracle::new(fixture.analyzer());
            let attribution = crate::analyzer::workspace_authority::memo_attribution(
                fixture.analyzer().analyzer(),
            );
            let cached = Arc::new(IncomingActualSet {
                candidates: Vec::new(),
                open: false,
            });
            let entry = Arc::new(
                brokk_bifrost_core::analyzer::memo_attribution::ReplayingMemoEntry::capture(
                    &attribution,
                    || Arc::clone(&cached),
                ),
            );
            oracle
                .incoming_actuals
                .actuals
                .read(&attribution, |actuals, _| {
                    actuals.lock().unwrap().insert(
                        cache_key.clone(),
                        crate::analyzer::semantic::workspace_oracle::IncomingActualMemoEntry::new(
                            Arc::clone(&entry),
                            Arc::clone(&cached),
                            admission.clone(),
                        ),
                    );
                    Ok::<_, std::convert::Infallible>(Arc::clone(&entry))
                })
                .unwrap();
            let mut budget = SemanticBudget::uniform(limit).unwrap();
            let mut staged = WorkStager::new(&SemanticRequest::new(&mut budget, &cancellation));
            let result = incoming_actual_queries(
                &oracle,
                &procedure,
                formal,
                &context,
                OracleLimits::default(),
                &mut staged,
                &cancellation,
            )
            .unwrap_or_else(|error| match error {
                InterruptionOrProvider::Provider(error) => {
                    panic!("incoming actual provider: {error}")
                }
                InterruptionOrProvider::Interruption(error) => {
                    panic!("incoming actual interruption: {error:?}")
                }
            });
            // With no fixture source, recomputation returns an open answer.
            // The admitted cache entry is closed, making the branch observable.
            assert_eq!(result.open, limit < 80);
            assert_eq!(staged.budget.refusal_count(), 0);
            let mut cold = SemanticBudget::uniform(limit).unwrap();
            assert_eq!(cold.admit(scratch).is_ok(), !result.open);
        }
    }
}

/// Exercise the real heap sweep without running an unrelated points-to query.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn gap_sweep_for_test(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    request: &mut SemanticRequest<'_>,
) -> Result<std::sync::Arc<HashSet<crate::analyzer::semantic::GapKey>>, String> {
    let _dependency_snapshot = request.budget.replay_snapshot();
    let oracle = WorkspaceSemanticOracle::new(workspace);
    let mut staged = WorkStager::new(request);
    let result = discharged_inert_drop_gaps(&oracle, procedure, &mut staged, request.cancellation)
        .map_err(|error| match error {
            InterruptionOrProvider::Interruption(reason) => format!("{reason:?}"),
            InterruptionOrProvider::Provider(error) => error.to_string(),
        });
    *request.budget = staged.budget;
    result.map(|set| std::sync::Arc::new((*set).clone()))
}

#[cfg(test)]
mod summary_binding_agreement_tests {
    use super::*;
    use crate::analyzer::semantic_model::{CompiledProcedureTarget, Completeness};

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22157: conflicting summary bindings must not collapse")]
    fn matching_claims_require_matching_actual_to_formal() {
        let summary = CompiledProcedureSummary {
            id: "test".into(),
            model_id: "test".into(),
            contract_version: 1,
            content_sha256: "a".repeat(64),
            target: CompiledProcedureTarget {
                path: "lib.py".into(),
                symbol: "f".into(),
                has_receiver: false,
                variadic: false,
                parameter_count: 3,
                formals: Vec::new(),
            },
            completeness: Completeness::Complete,
            ordinary_heap_unchanged: false,
            no_concurrency_effects: false,
            covers_overrides: false,
            normal_continuation_absent: false,
            normal_result_count: None,
            locations: Vec::new(),
            transfers: Vec::new(),
            transfer_partitions: Vec::new(),
            effects: Vec::new(),
            concurrency_effects: Vec::new(),
            returned_callables: Vec::new(),
            declared_effects: Vec::new(),
            subject_effects: Vec::new(),
            lifecycle_coverage: Vec::new(),
            preconditions: None,
            result_contracts: Vec::new(),
            result_use_obligations: Vec::new(),
            conditional_result_refinements: Vec::new(),
            conditional_indirect_writes: Vec::new(),
            normal_return_refinements: Vec::new(),
            normal_return_type_refinements: Vec::new(),
            class_decorator_identity: None,
        };
        assert!(summary_bindings_agree(
            &summary,
            Some(&[0, 2]),
            &summary,
            Some(&[0, 2])
        ));
        assert!(!summary_bindings_agree(
            &summary,
            Some(&[0, 2]),
            &summary,
            Some(&[0, 1])
        ));
        assert!(!summary_bindings_agree(
            &summary,
            Some(&[0, 2]),
            &summary,
            None
        ));
    }
}
