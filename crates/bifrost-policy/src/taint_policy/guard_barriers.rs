//! Shared Match/Taint policy guard binding, without a second solver contract.
use super::*;
use crate::definition::{
    TaintGuardBarrierSpec, TaintGuardOperand, TaintGuardOperandAssumption, TaintGuardPredicate,
    TaintGuardRelation,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::{
    CompiledGuardBinding, CompiledGuardBindings, GuardBinding, GuardBindingCandidate,
    GuardBindingDecline, GuardBindingProof, GuardBindingReason, GuardInteriorMutability,
    GuardRemovals, GuardSliceCallUse, GuardStorageExclusivity,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    BarrierObservation, CallSiteId, GapKey, GuardConditionDigest, GuardFact, GuardPredicate,
    IntegerComparison, SemanticRequest, SemanticValueKind, ValueTypeBarrierContext,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    CompiledProcedureSummary, CompiledSummaryExitKind, CompiledSummaryInput, CompiledSummaryOutput,
    CompiledSummaryValuePreservation, CompiledSummaryValueTransferKind,
    CompiledSummaryValueTransferOperation, Completeness, MemberFact, RustSelfForm,
    SemanticModelCallApplication, SemanticModelCallableKey, SemanticModelOverlay,
    SemanticModelSymbol, TypeRef, selected_model_callable,
};

fn select_member_declaration(
    active: &brokk_bifrost_analysis::analyzer::semantic_model::ResolvedActiveSemanticModels,
    symbol: &SemanticModelSymbol,
) -> Option<Arc<MemberFact>> {
    if symbol.provenance.ambiguous {
        return None;
    }
    let mut records = active.all_member_records_with_id(&symbol.id);
    if let Some(open) = records.open_for_language(&symbol.language) {
        let _cause = SemanticModelOverlay::record_open_proof(open, brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelMemberDeclaration);
        return None;
    }
    records
        .rows
        .find(|record| record.shard.manifest.semantic_sha256 == symbol.provenance.pack_digest)
        .map(|record| record.into_record())
}

pub(super) fn comparison_operands(
    guard: &GuardFact,
    definition: &TaintGuardBarrierSpec,
) -> Option<(Vec<ValueId>, bool)> {
    let TaintGuardPredicate::Comparison(comparison) = &definition.predicate else {
        return None;
    };
    let equality = |negated: bool| match comparison.relation {
        TaintGuardRelation::Equality => Some(negated),
        TaintGuardRelation::Inequality => Some(!negated),
        TaintGuardRelation::Ordering => None,
    };
    let ordered = |left, right, relation| {
        if comparison.relation != TaintGuardRelation::Ordering {
            return None;
        }
        let left_lesser = matches!(
            relation,
            IntegerComparison::LessThan | IntegerComparison::LessThanOrEqual
        );
        let choose_left = match comparison.operand {
            TaintGuardOperand::Lesser => left_lesser,
            TaintGuardOperand::Greater => !left_lesser,
            TaintGuardOperand::Either => return None,
        };
        Some((vec![if choose_left { left } else { right }], false))
    };
    match guard.predicate {
        GuardPredicate::ValueEquality {
            left,
            right,
            negated,
        } => equality(negated).map(|inverted| (vec![left, right], inverted)),
        GuardPredicate::ConstantEquality { negated, .. } => equality(negated)
            .and_then(|inverted| guard.subject.map(|subject| (vec![subject], inverted))),
        GuardPredicate::ValueOrdering {
            left,
            right,
            relation,
        } => ordered(left, right, relation),
        GuardPredicate::OrderedIntegerComparison { relation, .. }
            if comparison.relation == TaintGuardRelation::Ordering =>
        {
            let subject_lesser = matches!(
                relation,
                IntegerComparison::LessThan | IntegerComparison::LessThanOrEqual
            );
            (matches!(comparison.operand, TaintGuardOperand::Lesser) == subject_lesser)
                .then(|| guard.subject.map(|subject| (vec![subject], false)))
                .flatten()
        }
        _ => None,
    }
}

/// A proof step that failed because the run was cancelled or its budget was
/// spent is operational, not a content-level decline.
fn operational_or(
    request: &brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    content: GuardBindingReason,
) -> GuardBindingReason {
    if request.cancellation.is_cancelled() {
        GuardBindingReason::Cancelled
    } else if request.stop_observed() {
        GuardBindingReason::BudgetExceeded
    } else {
        content
    }
}

/// Extract a typed operational stop from a [`SemanticOutcome`] or its enclosing
/// [`SemanticRequest`] so cancellation and budget exhaustion (including
/// conversion-oracle budget stops) are never erased into content declines (#12805).
pub(super) fn outcome_operational_reason<T>(
    outcome: &brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<T>,
    request: &brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
) -> Option<GuardBindingReason> {
    use brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome;
    match outcome {
        SemanticOutcome::Cancelled { .. } => Some(GuardBindingReason::Cancelled),
        SemanticOutcome::ExceededBudget { .. } => Some(GuardBindingReason::BudgetExceeded),
        _ if request.cancellation.is_cancelled() => Some(GuardBindingReason::Cancelled),
        _ if request.stop_observed() => Some(GuardBindingReason::BudgetExceeded),
        _ => None,
    }
}

/// Result of checking a procedure snapshot for gap discharge evidence
/// admissible to owned-carrier guard proofs (#12805): `Values` gaps plus the
/// selected pattern certificate's opaque payload gap (#17795).
pub(crate) struct AdmittedValueGapDischarges {
    pub(crate) discharged: HashSet<GapKey>,
    #[cfg(test)]
    pub(crate) snapshot_complete: bool,
}

/// Canonical shared snapshot-status admission helper.
///
/// Cancelled, budget-exceeded, truncated (`CandidateCoverage::Truncated`),
/// lowering-budget-limited, or pattern-delta-limited snapshots yield an empty
/// set so callers never admit uncertified discharges or cache non-final
/// decisions. Structurally open snapshots (e.g. `Unknown` with `Open` coverage
/// from unrelated method-call `CallSite` gaps) still carry complete,
/// receipt-attested `Values`-gap discharges and the selected pattern
/// certificate's atomically paired opaque payload gap; the shared guard proof
/// independently verifies every remaining gap.
pub(crate) fn admit_complete_snapshot_value_gap_discharges(
    procedure: &ProcedureHandle,
    snapshot: Option<&brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot>,
    status: SemanticInputStatus,
) -> AdmittedValueGapDischarges {
    if matches!(
        status,
        SemanticInputStatus::Cancelled | SemanticInputStatus::ExceededBudget { .. }
    ) {
        return AdmittedValueGapDischarges {
            discharged: HashSet::new(),
            #[cfg(test)]
            snapshot_complete: false,
        };
    }
    let Some(snapshot) = snapshot else {
        return AdmittedValueGapDischarges {
            discharged: HashSet::new(),
            #[cfg(test)]
            snapshot_complete: false,
        };
    };
    if brokk_bifrost_flow_lib::composition::snapshot_is_budget_limited(procedure, Some(snapshot))
        || !snapshot.pattern_delta().limitations.is_empty()
    {
        return AdmittedValueGapDischarges {
            discharged: HashSet::new(),
            #[cfg(test)]
            snapshot_complete: false,
        };
    }
    let pattern_payload_gaps =
        brokk_bifrost_analysis::analyzer::semantic::pattern_payload_gaps(procedure)
            .collect::<HashSet<_>>();
    let discharged = procedure
        .semantics()
        .logical_gaps()
        .filter(|gap| {
            (gap.base.capability
                == brokk_bifrost_analysis::analyzer::semantic::SemanticCapability::Values
                || pattern_payload_gaps.contains(&gap.base.id))
                && snapshot.gap_is_discharged(gap.key())
        })
        .map(|gap| gap.key())
        .collect();
    AdmittedValueGapDischarges {
        discharged,
        #[cfg(test)]
        snapshot_complete: status == SemanticInputStatus::Complete,
    }
}

/// Canonical check for an external dispatch boundary that both
/// `dispatch_targets_are_complete` and `resolve_external_boundary` accept.
fn supported_external_boundary(
    boundary: &brokk_bifrost_analysis::analyzer::semantic::DispatchBoundary,
) -> Option<&brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget> {
    if !matches!(boundary.proof, ProofStatus::Proven) {
        return None;
    }
    boundary
        .unmaterialized_external_target()
        .filter(|target| target.admits_authored_summary() && !target.unadmitted_receiver_deref)
}

fn dispatch_targets_are_complete(
    dispatch: &brokk_bifrost_analysis::analyzer::semantic::DispatchResult,
) -> bool {
    if dispatch.coverage() != CandidateCoverage::Exhaustive {
        return false;
    }
    if dispatch.candidates().is_empty() && dispatch.boundaries().is_empty() {
        return false;
    }
    let candidates_ok = dispatch.candidates().iter().all(|candidate| {
        matches!(candidate.proof(), ProofStatus::Proven)
            && candidate.completeness() == &EvidenceCompleteness::Complete
    });
    let boundaries_ok = dispatch
        .boundaries()
        .iter()
        .all(|boundary| supported_external_boundary(boundary).is_some());
    candidates_ok && boundaries_ok
}

fn summary_has_no_hidden_effects(summary: &CompiledProcedureSummary) -> bool {
    summary.completeness == Completeness::Complete
        && summary.locations.is_empty()
        && summary.transfer_partitions.is_empty()
        && summary.returned_callables.is_empty()
        && summary.declared_effects.is_empty()
        && summary.subject_effects.is_empty()
        && summary.lifecycle_coverage.is_empty()
        && summary
            .preconditions
            .as_ref()
            .is_none_or(|conditions| conditions.is_empty())
        && summary.result_contracts.is_empty()
        && summary.result_use_obligations.is_empty()
        && summary.conditional_result_refinements.is_empty()
        && summary.conditional_indirect_writes.is_empty()
        && summary.normal_return_refinements.is_empty()
        && summary.normal_return_type_refinements.is_empty()
        && summary.class_decorator_identity.is_none()
        && summary.ordinary_heap_unchanged
        && summary.no_concurrency_effects
        && summary.concurrency_effects.is_empty()
        && summary.effects.is_empty()
}

/// Certify that an external call cannot publish a mutated copy of its guarded
/// operand through modeled heap, capture, receiver, parameter, indirect-write,
/// or exceptional-return effects (#12805).
fn summary_rules_out_effect_escape(summary: &CompiledProcedureSummary) -> bool {
    summary_has_no_hidden_effects(summary)
        && summary.transfers.iter().all(|transfer| {
            transfer.exit_kind == CompiledSummaryExitKind::Normal
                && matches!(
                    transfer.output,
                    CompiledSummaryOutput::NormalReturn { .. }
                        | CompiledSummaryOutput::IndexedNormalReturn { .. }
                )
        })
}

fn summary_has_pure_identity_transfer(
    summary: &CompiledProcedureSummary,
    expected_input: &CompiledSummaryInput,
) -> bool {
    if !summary_has_no_hidden_effects(summary)
        || summary.normal_continuation_absent
        || !summary.normal_result_count.is_none_or(|count| count == 1)
    {
        return false;
    }
    // Every transfer in the summary (including any exceptional-exit transfer)
    // must be a normal-exit identity transfer of `expected_input` onto
    // `NormalReturn`: a competing normal-return transfer or any
    // `ExceptionalReturn` output could observe or carry a different value.
    let mut saw_identity = false;
    for transfer in &summary.transfers {
        let is_exact_identity = transfer.exit_kind == CompiledSummaryExitKind::Normal
            && &transfer.input == expected_input
            && matches!(
                transfer.output,
                CompiledSummaryOutput::NormalReturn { path: None }
            )
            && transfer.value_transfer.as_ref().is_some_and(|vt| {
                matches!(vt.operation, CompiledSummaryValueTransferOperation::None {})
                    && matches!(
                        vt.kind,
                        CompiledSummaryValueTransferKind::Copy {}
                            | CompiledSummaryValueTransferKind::Conversion {
                                preservation: CompiledSummaryValuePreservation::Identity,
                            }
                    )
            });
        if !is_exact_identity {
            return false;
        }
        saw_identity = true;
    }
    saw_identity
}

fn certify_workspace_by_value_actual(
    context: &dyn ValueTypeBarrierContext,
    actual_obs: &BarrierObservation,
    language: Option<Language>,
    request: &mut SemanticRequest<'_>,
) -> Result<(), GuardBindingReason> {
    let is_copy_scalar = match context.guard_by_value_actual_isolated(actual_obs, request) {
        Some(Ok(isolated)) => isolated,
        Some(Err(reason)) => return Err(reason),
        None => {
            let observed_actual = context
                .observed_type(actual_obs, request)
                .map_err(|_| operational_or(request, GuardBindingReason::UnknownBorrow))?;
            match observed_actual {
                ObservedValueType::Named { ref canonical } => canonical != "&str"
                    && language.and_then(brokk_bifrost_analysis::analyzer::semantic::languages::language_knowledge)
                        .is_some_and(|k| k.declared_type_is_referent_immutable(canonical)),
                ObservedValueType::Undecided(brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason::Cancelled) => return Err(GuardBindingReason::Cancelled),
                ObservedValueType::Undecided(brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason::OperationalStop { cause }) => return Err(GuardBindingReason::GuardSelectorOperational(cause)),
                ObservedValueType::NonNamed(_) | ObservedValueType::Undecided(_) => false,
            }
        }
    };
    if is_copy_scalar {
        Ok(())
    } else {
        Err(GuardBindingReason::UnknownBorrow)
    }
}

struct ExternalByValueParameter<'a> {
    parameter: &'a brokk_bifrost_analysis::analyzer::semantic_model::Parameter,
    signature: Option<&'a brokk_bifrost_analysis::analyzer::semantic_model::Signature>,
    summary: Option<&'a CompiledProcedureSummary>,
    ordinal: usize,
    call_use: GuardSliceCallUse,
}

fn certify_external_by_value_parameter(
    input: ExternalByValueParameter<'_>,
    context: &dyn ValueTypeBarrierContext,
    actual_observation: impl FnOnce() -> BarrierObservation,
    request: &mut SemanticRequest<'_>,
) -> Result<(), GuardBindingReason> {
    let terminal_no_escape = input.call_use.is_terminal_sink
        && !input.call_use.result_propagates
        && input.summary.is_some_and(summary_rules_out_effect_escape);
    match &input.parameter.r#type {
        TypeRef::Pointer { .. } => Err(GuardBindingReason::RawAlias),
        TypeRef::ByRef { .. } | TypeRef::TypeParameter { .. } => {
            if terminal_no_escape {
                Ok(())
            } else {
                Err(GuardBindingReason::UnknownBorrow)
            }
        }
        other => {
            if terminal_no_escape {
                return Ok(());
            }
            if context.guard_allows_isolated_external_predicate_call()
                && input.call_use.is_selected_predicate_call
                && !input.call_use.result_propagates
                && !input.parameter.variadic
                && !matches!(input.parameter.passing_mode, brokk_bifrost_analysis::analyzer::semantic_model::ParameterPassingMode::NamedOnly)
                && input.summary.is_some_and(summary_rules_out_effect_escape)
            {
                match context.guard_by_value_actual_isolated(&actual_observation(), request) {
                    Some(Ok(true)) => return Ok(()),
                    Some(Err(reason)) => return Err(reason),
                    Some(Ok(false)) | None => {}
                }
            }
            let pure_identity = input.summary.is_some_and(|summary| {
                summary_has_pure_identity_transfer(
                    summary,
                    &CompiledSummaryInput::Parameter {
                        ordinal: input.ordinal as u32,
                        path: None,
                    },
                )
            });
            if !pure_identity {
                return Err(GuardBindingReason::UnknownBorrow);
            }
            match context.guard_type_ref_storage_exclusivity(other, request) {
                GuardStorageExclusivity::Exclusive => {}
                GuardStorageExclusivity::NotExclusive => {
                    return Err(operational_or(
                        request,
                        GuardBindingReason::StorageNotExclusive,
                    ));
                }
                GuardStorageExclusivity::Unknown => {
                    return Err(operational_or(request, GuardBindingReason::UnknownBorrow));
                }
            }
            match context.guard_type_ref_interior_mutability(other, request) {
                GuardInteriorMutability::Absent => {}
                GuardInteriorMutability::Present => {
                    return Err(operational_or(
                        request,
                        GuardBindingReason::InteriorMutabilityPresent,
                    ));
                }
                GuardInteriorMutability::Unknown => {
                    return Err(operational_or(
                        request,
                        GuardBindingReason::InteriorMutabilityUnknown,
                    ));
                }
            }
            certify_external_owned_return(input.signature, context, request)
        }
    }
}

/// Certify that a non-terminal external owned-value conversion (such as
/// `PathBuf::from(s: String) -> PathBuf`) returns an exclusive, interior-
/// immutable carrier rather than wrapping the guarded value in shared or
/// interior-mutable storage (`Rc<String>`, `RefCell<String>`, raw pointer, or
/// opaque reference).
fn certify_external_owned_return(
    signature: Option<&brokk_bifrost_analysis::analyzer::semantic_model::Signature>,
    context: &dyn ValueTypeBarrierContext,
    request: &mut SemanticRequest<'_>,
) -> Result<(), GuardBindingReason> {
    let Some(ret_ty) = signature.and_then(|sig| sig.returns.as_ref()) else {
        return Err(GuardBindingReason::UnknownBorrow);
    };
    match ret_ty {
        TypeRef::Pointer { .. } => Err(GuardBindingReason::RawAlias),
        TypeRef::ByRef { .. } | TypeRef::TypeParameter { .. } => {
            Err(GuardBindingReason::UnknownBorrow)
        }
        other => {
            match context.guard_type_ref_storage_exclusivity(other, request) {
                GuardStorageExclusivity::Exclusive => {}
                GuardStorageExclusivity::NotExclusive => {
                    return Err(operational_or(
                        request,
                        GuardBindingReason::StorageNotExclusive,
                    ));
                }
                GuardStorageExclusivity::Unknown => {
                    return Err(operational_or(request, GuardBindingReason::UnknownBorrow));
                }
            }
            match context.guard_type_ref_interior_mutability(other, request) {
                GuardInteriorMutability::Absent => Ok(()),
                GuardInteriorMutability::Present => Err(operational_or(
                    request,
                    GuardBindingReason::InteriorMutabilityPresent,
                )),
                GuardInteriorMutability::Unknown => Err(operational_or(
                    request,
                    GuardBindingReason::InteriorMutabilityUnknown,
                )),
            }
        }
    }
}

/// Certify that a non-terminal external shared-receiver / shared-argument
/// identity call returns an exclusive, interior-immutable owned value.
///
/// Rust model signatures encode both `&T` and `&mut T` as `TypeRef::ByRef`
/// without carrying borrow mutability. Therefore `TypeRef::ByRef` is rejected
/// unless `is_single_hop_view` is true — i.e. the call is the guard's own
/// single-hop `&self` identity view whose sole normal result is consumed
/// directly as the receiver of the guard's checked predicate call and has no
/// other IR use anywhere in the procedure (such as `file_name.as_str().contains("..")`).
fn certify_external_shared_return(
    signature: Option<&brokk_bifrost_analysis::analyzer::semantic_model::Signature>,
    is_single_hop_view: bool,
    context: &dyn ValueTypeBarrierContext,
    request: &mut SemanticRequest<'_>,
) -> Result<(), GuardBindingReason> {
    let Some(ret_ty) = signature.and_then(|sig| sig.returns.as_ref()) else {
        return Err(GuardBindingReason::UnknownBorrow);
    };
    match ret_ty {
        TypeRef::Pointer { .. } => Err(GuardBindingReason::RawAlias),
        TypeRef::TypeParameter { .. } => Err(GuardBindingReason::UnknownBorrow),
        TypeRef::ByRef { element, .. } => {
            if !is_single_hop_view {
                return Err(GuardBindingReason::UnknownBorrow);
            }
            match context.guard_type_ref_interior_mutability(element, request) {
                GuardInteriorMutability::Absent => Ok(()),
                GuardInteriorMutability::Present => Err(operational_or(
                    request,
                    GuardBindingReason::InteriorMutabilityPresent,
                )),
                GuardInteriorMutability::Unknown => Err(operational_or(
                    request,
                    GuardBindingReason::InteriorMutabilityUnknown,
                )),
            }
        }
        _ => certify_external_owned_return(signature, context, request),
    }
}

/// Certify the unique consumer call of a single-hop shared-borrow view (e.g.,
/// `str::contains` consuming the temporary `&str` produced by `String::as_str`):
/// complete external-only dispatch (no workspace callees), zero user-code
/// implicit conversions, shared receiver (`&self`), and a reviewed summary
/// ruling out heap writes, concurrency, indirect writes, and exceptional returns.
#[allow(clippy::too_many_arguments)]
fn certify_single_hop_view_consumer(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    active_semantic_models: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ResolvedActiveSemanticModels,
    >,
    active_snapshot: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    >,
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    consumer_call_id: CallSiteId,
    request: &mut SemanticRequest<'_>,
) -> Result<(), GuardBindingReason> {
    let Some(consumer_handle) = procedure.call_site_handle(consumer_call_id) else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let dispatch = oracle
        .resolve_call(&consumer_handle, request)
        .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
    if let Some(op) = outcome_operational_reason(&dispatch, request) {
        return Err(op);
    }
    let Some(targets) = dispatch
        .available_value()
        .filter(|_| dispatch.is_complete())
    else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    if !dispatch_targets_are_complete(targets)
        || !targets.candidates().is_empty()
        || targets.boundaries().is_empty()
    {
        return Err(GuardBindingReason::UnknownBorrow);
    }
    let conversion = oracle
        .call_conversion_may_run_user_code(&consumer_handle, &dispatch, request)
        .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
    if let Some(op) = outcome_operational_reason(&conversion, request) {
        return Err(op);
    }
    if !conversion.is_complete() || conversion.available_value().copied() != Some(false) {
        return Err(GuardBindingReason::MissingCapability);
    }
    for boundary in targets.boundaries() {
        let (member, summary) = resolve_external_boundary(
            workspace,
            active_semantic_models,
            active_snapshot,
            boundary,
        )?;
        if member.self_form != Some(RustSelfForm::Shared)
            || !summary
                .as_deref()
                .is_some_and(summary_rules_out_effect_escape)
        {
            return Err(GuardBindingReason::UnknownBorrow);
        }
    }
    Ok(())
}

/// Shared single-hop certified shared-borrow `Identity` view lookup (e.g.,
/// `String::as_str`) used by both `prove_guard_candidate` and conditional
/// sanitizer carrier observation so both sites enforce the exact same contract
/// and propagate operational stops identically (#12805).
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_single_hop_certified_view_receiver(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    active_semantic_models: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ResolvedActiveSemanticModels,
    >,
    active_snapshot: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    >,
    oracle: &WorkspaceSemanticOracle<'_>,
    procedure: &ProcedureHandle,
    view_call_id: CallSiteId,
    request: &mut SemanticRequest<'_>,
) -> Result<Option<ValueId>, GuardBindingReason> {
    let Some(view_site) = procedure.semantics().call_site(view_call_id) else {
        return Ok(None);
    };
    let Some(receiver) = view_site.receiver else {
        return Ok(None);
    };
    let Some(view_handle) = procedure.call_site_handle(view_call_id) else {
        return Ok(None);
    };
    let dispatch = oracle
        .resolve_call(&view_handle, request)
        .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
    if let Some(op) = outcome_operational_reason(&dispatch, request) {
        return Err(op);
    }
    let Some(targets) = dispatch
        .available_value()
        .filter(|_| dispatch.is_complete())
    else {
        return Ok(None);
    };
    if !dispatch_targets_are_complete(targets)
        || !targets.candidates().is_empty()
        || targets.boundaries().is_empty()
    {
        return Ok(None);
    }
    let conversion = oracle
        .call_conversion_may_run_user_code(&view_handle, &dispatch, request)
        .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
    if let Some(op) = outcome_operational_reason(&conversion, request) {
        return Err(op);
    }
    if !conversion.is_complete() || conversion.available_value().copied() != Some(false) {
        return Ok(None);
    }
    for boundary in targets.boundaries() {
        let Ok((member, Some(summary))) =
            resolve_external_boundary(workspace, active_semantic_models, active_snapshot, boundary)
        else {
            return Ok(None);
        };
        if member.self_form != Some(RustSelfForm::Shared)
            || !brokk_bifrost_analysis::analyzer::semantic_model::is_complete_receiver_identity_summary(
                &summary,
            )
            || !summary_has_pure_identity_transfer(
                &summary,
                &CompiledSummaryInput::Receiver { path: None },
            )
        {
            return Ok(None);
        }
    }
    Ok(Some(receiver))
}

/// Resolve the owning pack's [`MemberFact`] and optional admitted
/// [`CompiledProcedureSummary`] for a proven complete external dispatch
/// boundary.
fn resolve_external_boundary(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    active_semantic_models: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ResolvedActiveSemanticModels,
    >,
    active_snapshot: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    >,
    boundary: &brokk_bifrost_analysis::analyzer::semantic::DispatchBoundary,
) -> Result<(Arc<MemberFact>, Option<Arc<CompiledProcedureSummary>>), GuardBindingReason> {
    let Some(target) = supported_external_boundary(boundary) else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let analyzer = workspace.analyzer();
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let Some(active) = active_semantic_models else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let Some(selected) = selected_model_callable(
        analyzer,
        &overlay,
        SemanticModelCallableKey::new(
            target.language().language().config_label(),
            target.owner_fqn(),
            target.member(),
            target.has_receiver(),
            target.arity(),
        )
        .with_ruby_member_domain(target.ruby_is_static),
        target.selected_external_descriptor.as_ref(),
        &SemanticModelCallApplication::positional(target.arity()),
    ) else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let Some(symbol) = selected.matched.unique() else {
        return Err(GuardBindingReason::UnresolvedSelectedCall);
    };
    let member = select_member_declaration(active, &symbol)
        .ok_or(GuardBindingReason::UnresolvedSelectedCall)?;
    let raw_summary_match = active.procedure_summaries_for_external_target(target);
    let summary_match = match active_snapshot {
        Some(snapshot) => snapshot.admit_procedure_summary_match(raw_summary_match),
        None => brokk_bifrost_analysis::analyzer::semantic_model::endpoint_projections::refuse_unvalidated_summary_match(raw_summary_match),
    };
    let summary = match summary_match.disposition {
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition::Empty => {
            None
        }
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition::Unique => {
            select_unmaterialized_flow_summary(&summary_match)
                .ok()
                .flatten()
                .map(|activated| Arc::clone(&activated.record))
        }
        // Any conflicting or open summary match leaves guard-relevant effects
        // (heap writes, concurrency, conditional indirect writes, transfers)
        // ambiguous across competing summaries; fail closed.
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition::Conflict
        | brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelMatchDisposition::Open(
            _,
        ) => {
            return Err(GuardBindingReason::UnknownBorrow);
        }
    };
    Ok((member, summary))
}

impl TaintPolicyCompiler<'_> {
    /// The exact call target must be statically selected. A name-only selector
    /// is nomination, including CodeQL's intentionally broad `contains` rule.
    pub(super) fn guard_call_resolves(
        &mut self,
        call: &CallSiteHandle,
    ) -> Result<(), GuardBindingReason> {
        let oracle = WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            self.selectors.workspace(),
            self.semantic_model_input.clone(),
            DispatchHints::empty(),
        );
        let mut request = self.selectors.semantic_request();
        let dispatch = oracle
            .resolve_call(call, &mut request)
            .map_err(|_| operational_or(&request, GuardBindingReason::MissingCapability))?;
        if let Some(op) = outcome_operational_reason(&dispatch, &request) {
            return Err(op);
        }
        if !dispatch.is_complete()
            || !dispatch
                .available_value()
                .is_some_and(dispatch_targets_are_complete)
        {
            return Err(operational_or(
                &request,
                GuardBindingReason::UnresolvedSelectedCall,
            ));
        }
        let conversion = oracle
            .call_conversion_may_run_user_code(call, &dispatch, &mut request)
            .map_err(|_| operational_or(&request, GuardBindingReason::MissingCapability))?;
        if let Some(op) = outcome_operational_reason(&conversion, &request) {
            return Err(op);
        }
        if !conversion.is_complete() || conversion.available_value().copied() != Some(false) {
            return Err(GuardBindingReason::MissingCapability);
        }
        Ok(())
    }

    fn guard_call_requirements(
        &mut self,
        procedure: &ProcedureHandle,
        handle: &CallSiteHandle,
        row: Option<&crate::selector_compiler::PolicySelectedCallBinding>,
        requires: &[crate::definition::TaintSanitizerRequirement],
        selected_results: &[Vec<CallSiteHandle>],
    ) -> Result<bool, GuardBindingReason> {
        let call = procedure
            .semantics()
            .call_site(handle.id())
            .expect("selected guard call");
        for (index, requirement) in requires.iter().enumerate() {
            let operand = sanitizer_operand(
                &self.operand_width,
                procedure,
                handle,
                row,
                &requirement.operand,
            )
            .map_err(GuardBindingReason::UnknownOperandWidth)?
            .ok_or(GuardBindingReason::AmbiguousOperand)?;
            let mut request = self.selectors.semantic_request();
            let origin = sanitizer_requirement_origin(procedure, operand, call.point, &mut request)
                .map_err(|err| match err {
                    SanitizerRequirementError::Cancelled => GuardBindingReason::Cancelled,
                    SanitizerRequirementError::BudgetExceeded => GuardBindingReason::BudgetExceeded,
                    SanitizerRequirementError::Unproven(_) => {
                        operational_or(&request, GuardBindingReason::AmbiguousDefinition)
                    }
                })?;
            let kind = &procedure
                .semantics()
                .value(origin)
                .expect("proven requirement")
                .kind;
            let matched = match &requirement.condition {
                TaintSanitizerCondition::Constant => kind.is_constant(),
                TaintSanitizerCondition::Equals(literal) => {
                    sanitizer_constant_equals(kind, literal, procedure.artifact().key().language())
                        .map_err(|_| GuardBindingReason::MissingCapability)?
                        .ok_or(GuardBindingReason::MissingCapability)?
                }
                TaintSanitizerCondition::ResultOf(_) => {
                    selected_results[index].iter().any(|selected| {
                        selected.procedure().durable_key() == procedure.durable_key()
                            && procedure
                                .semantics()
                                .call_site(selected.id())
                                .is_some_and(|call| {
                                    call.normal_result_values().any(|value| value == origin)
                                })
                    })
                }
            };
            if !matched {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// One request-local procedure proof for both adapters. `observations`
    /// names the policy's before-effects reads; a final sink's invocation does
    /// not precede its own operand observation.
    pub(super) fn bind_guard_barriers_in(
        &mut self,
        definitions: &[crate::resolved::ResolvedTaintGuardBarrier],
        selectors: &HashMap<&PolicySelectorPath, &ResolvedPolicySelector>,
        procedure: &ProcedureHandle,
        observations: &[ProgramPointId],
        discharged_gaps: &HashSet<GapKey>,
    ) -> Result<CompiledGuardBindings, TaintPolicyCompileError> {
        let mut compiled = CompiledGuardBindings::default();
        // A guard needs a branch to hold on, so a procedure without guard facts
        // can neither carry a kill nor need a proof.
        if definitions.is_empty() || procedure.semantics().guard_facts().is_empty() {
            return Ok(compiled);
        }
        self.record_model_content_read();
        let proof = GuardBindingProof::new(procedure, &mut self.selectors.semantic_request());
        let proof = match proof {
            Ok(proof) => proof,
            Err(reason) => {
                compiled
                    .declines
                    .extend(definitions.iter().map(|guard| GuardBindingDecline {
                        id: guard.definition.id.as_str().into(),
                        procedure: procedure.clone(),
                        guard: None,
                        reason,
                    }));
                return Ok(compiled);
            }
        };
        let file = brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator(
            self.selectors.workspace(),
            procedure.semantics().locator(),
        );
        let files = self.selectors.workspace().analyzer().analyzed_files();
        let scope = file
            .as_ref()
            .map(|file| (file, files.as_slice(), procedure));
        let language = match procedure.artifact().key().language() {
            SemanticLanguage::Standard(language) => Some(language),
            _ => None,
        };
        let context = language
            .map(|language| {
                brokk_bifrost_analysis::analyzer::semantic::open_value_type_barrier_context(
                    language,
                    self.selectors.workspace().analyzer(),
                    self.selectors.cancellation(),
                )
            })
            .transpose()
            .map_err(|error| TaintPolicyCompileError::SemanticProvider(error.to_string()))?
            .flatten();
        let knowledge = language
            .and_then(brokk_bifrost_analysis::analyzer::semantic::languages::language_knowledge);
        let not_comparisons = knowledge
            .map(|knowledge| knowledge.conditions_without_comparison())
            .unwrap_or_default()
            .iter()
            .copied()
            .chain(knowledge.and_then(|knowledge| knowledge.opaque_call_condition()))
            .map(GuardConditionDigest::from_syntax_kind)
            .collect::<Vec<_>>();
        let call_condition = knowledge
            .and_then(|knowledge| knowledge.opaque_call_condition())
            .map(GuardConditionDigest::from_syntax_kind);
        for authored in definitions {
            let definition = &authored.definition;
            let operand_is_text = definition.assume_operand
                == Some(TaintGuardOperandAssumption::Text)
                && knowledge.is_some_and(|knowledge| knowledge.text_values_are_immutable());
            let mut candidates = Vec::new();
            match &definition.predicate {
                TaintGuardPredicate::Comparison(_) => {
                    for guard in procedure.semantics().guard_facts() {
                        if matches!(guard.predicate, GuardPredicate::Opaque { digest }
                            if !not_comparisons.contains(&digest))
                        {
                            compiled.declines.push(GuardBindingDecline {
                                id: definition.id.as_str().into(),
                                procedure: procedure.clone(),
                                guard: Some(guard.id),
                                reason: GuardBindingReason::OpaqueGuard,
                            });
                        }
                        let Some((operands, inverted)) = comparison_operands(guard, definition)
                        else {
                            continue;
                        };
                        // The author states that both compared values are
                        // text, and comparing text runs no user code.
                        let admission = if operand_is_text {
                            Ok(())
                        } else {
                            context
                                .as_deref()
                                .ok_or(GuardBindingReason::MissingCapability)
                                .and_then(|context| {
                                    context.guard_comparison_semantics(
                                        procedure,
                                        guard,
                                        &mut self.selectors.semantic_request(),
                                    )
                                })
                        };
                        if let Err(reason) = admission {
                            if inverted
                                && matches!(
                                    reason,
                                    GuardBindingReason::UnprovenComparisonSemantics
                                        | GuardBindingReason::MissingCapability
                                )
                            {
                                continue;
                            }
                            compiled.declines.push(GuardBindingDecline {
                                id: definition.id.as_str().into(),
                                procedure: procedure.clone(),
                                guard: Some(guard.id),
                                reason,
                            });
                            continue;
                        }
                        for operand in operands {
                            // A constant side carries no taint. Its absence of a
                            // binding is a definite nonmatch, not an open proof.
                            if procedure
                                .semantics()
                                .value(operand)
                                .is_some_and(|value| value.kind.is_constant())
                            {
                                continue;
                            }
                            candidates.push(GuardBindingCandidate {
                                guard: guard.id,
                                call: None,
                                operand,
                                read_point: guard.point,
                                accepts: definition.clean_when ^ inverted,
                            });
                        }
                    }
                }
                TaintGuardPredicate::Call {
                    operand, requires, ..
                } => {
                    let mut selected_results = Vec::new();
                    for (index, requirement) in requires.iter().enumerate() {
                        let mut calls = Vec::new();
                        if matches!(requirement.condition, TaintSanitizerCondition::ResultOf(_)) {
                            let path = crate::definition::sanitizer_requirement_selector_path(
                                authored.selector_path.as_str(),
                                index,
                            );
                            let selector = selectors
                                .iter()
                                .find(|(key, _)| key.as_str() == path)
                                .map(|(_, selector)| *selector)
                                .ok_or_else(|| {
                                    TaintPolicyCompileError::SemanticUnavailable(format!(
                                        "missing guard requirement selector {path}"
                                    ))
                                })?;
                            for selected in self.select_conditional(selector, scope)? {
                                match self.selected_semantic_calls(&selected)? {
                                    SelectedCallSites::One(sites) => {
                                        calls.extend(sites.into_iter().map(|(_, call)| call));
                                    }
                                    SelectedCallSites::Ambiguous { procedures, .. } => {
                                        if procedures.contains(&procedure.durable_key()) {
                                            compiled.declines.push(GuardBindingDecline {
                                                id: definition.id.as_str().into(),
                                                procedure: procedure.clone(),
                                                guard: None,
                                                reason: GuardBindingReason::UnresolvedSelectedCall,
                                            });
                                        }
                                    }
                                    SelectedCallSites::Missing
                                    | SelectedCallSites::FileNotLowered => {}
                                }
                            }
                        }
                        selected_results.push(calls);
                    }
                    let selector = required_selector(selectors, &authored.selector_path)?;
                    for selected in self.select_conditional(selector, scope)? {
                        let sites = match self.selected_semantic_calls(&selected)? {
                            SelectedCallSites::One(sites) => sites,
                            SelectedCallSites::Ambiguous { procedures, .. } => {
                                if procedures.contains(&procedure.durable_key()) {
                                    compiled.declines.push(GuardBindingDecline {
                                        id: definition.id.as_str().into(),
                                        procedure: procedure.clone(),
                                        guard: None,
                                        reason: GuardBindingReason::UnresolvedSelectedCall,
                                    });
                                }
                                continue;
                            }
                            SelectedCallSites::Missing | SelectedCallSites::FileNotLowered => {
                                continue;
                            }
                        };
                        for (owner, handle) in sites {
                            if owner.durable_key() != procedure.durable_key() {
                                continue;
                            }
                            let call = procedure
                                .semantics()
                                .call_site(handle.id())
                                .expect("selected guard call");
                            // A method of a text receiver is the language's own.
                            let resolves =
                                if operand_is_text && *operand == TaintSanitizerOperand::Receiver {
                                    Ok(())
                                } else {
                                    self.guard_call_resolves(&handle)
                                };
                            let admission = resolves.and_then(|()| {
                                self.guard_call_requirements(
                                    procedure,
                                    &handle,
                                    selected.call_binding.as_ref(),
                                    requires,
                                    &selected_results,
                                )
                            });
                            if let Err(reason) = admission {
                                compiled.declines.push(GuardBindingDecline {
                                    id: definition.id.as_str().into(),
                                    procedure: procedure.clone(),
                                    guard: None,
                                    reason,
                                });
                                continue;
                            }
                            if admission == Ok(false) {
                                continue;
                            }
                            let operand = match sanitizer_operand(
                                &self.operand_width,
                                procedure,
                                &handle,
                                selected.call_binding.as_ref(),
                                operand,
                            ) {
                                Ok(Some(operand)) => operand,
                                other => {
                                    let reason = match other {
                                        Err(reason) => {
                                            GuardBindingReason::UnknownOperandWidth(reason)
                                        }
                                        Ok(None) => GuardBindingReason::AmbiguousOperand,
                                        Ok(Some(_)) => unreachable!(),
                                    };
                                    compiled.declines.push(GuardBindingDecline {
                                        id: definition.id.as_str().into(),
                                        procedure: procedure.clone(),
                                        guard: None,
                                        reason,
                                    });
                                    continue;
                                }
                            };
                            for guard in procedure.semantics().guard_facts() {
                                let Some(subject) = guard.subject else {
                                    continue;
                                };
                                let matches_result = call
                                    .normal_result_values()
                                    .map(|result| {
                                        proof.tests_call_result(
                                            subject,
                                            guard.point,
                                            result,
                                            &mut self.selectors.semantic_request(),
                                        )
                                    })
                                    .collect::<Result<Vec<_>, _>>();
                                match matches_result {
                                    Err(reason) => compiled.declines.push(GuardBindingDecline {
                                        id: definition.id.as_str().into(),
                                        procedure: procedure.clone(),
                                        guard: Some(guard.id),
                                        reason,
                                    }),
                                    Ok(matches)
                                        if matches.iter().filter(|matched| **matched).count()
                                            == 1 =>
                                    {
                                        let tests_truth = match guard.predicate {
                                            GuardPredicate::Truthy { .. } => true,
                                            GuardPredicate::Opaque { digest } => {
                                                Some(digest) == call_condition
                                            }
                                            _ => false,
                                        };
                                        if tests_truth {
                                            candidates.push(GuardBindingCandidate {
                                                guard: guard.id,
                                                call: Some(call.id),
                                                operand,
                                                // Invocation admission anchor; the shared proof
                                                // recovers the operand's exact evaluation event.
                                                read_point: call.point,
                                                accepts: definition.clean_when,
                                            });
                                        } else {
                                            compiled.declines.push(GuardBindingDecline {
                                                id: definition.id.as_str().into(),
                                                procedure: procedure.clone(),
                                                guard: Some(guard.id),
                                                reason: GuardBindingReason::OpaqueGuard,
                                            });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            for candidate in candidates {
                let answer = if operand_is_text {
                    proof
                        .prove_immutable_referent(candidate, &mut self.selectors.semantic_request())
                } else {
                    self.prove_guard_candidate(
                        procedure,
                        &proof,
                        candidate,
                        observations,
                        discharged_gaps,
                        context.as_deref(),
                    )
                };
                match answer {
                    Ok(binding) => compiled.bindings.push(CompiledGuardBinding {
                        id: definition.id.as_str().into(),
                        removes: GuardRemovals::TaintLabels(
                            definition
                                .removes
                                .iter()
                                .map(|label| Box::<str>::from(label.as_str()))
                                .collect(),
                        ),
                        binding,
                    }),
                    Err(reason) => compiled.declines.push(GuardBindingDecline {
                        id: definition.id.as_str().into(),
                        procedure: procedure.clone(),
                        guard: Some(candidate.guard),
                        reason,
                    }),
                }
            }
        }
        Ok(compiled)
    }

    /// Prove one branch-guard candidate against the shared [`GuardBindingProof`],
    /// supporting inline owned storage, reviewed exclusive external types
    /// (`String`, `PathBuf`), destructured pattern binders (`Query(file_name)`),
    /// certified single-hop shared-borrow views (`s.as_str()`), and exhaustively
    /// resolved external stdlib calls (#12805).
    ///
    /// Strictly fail-closed:
    /// - `Values` gap discharges come ONLY from `discharged_gaps` (populated by
    ///   `admit_complete_snapshot_value_gap_discharges` from a complete,
    ///   non-budget-limited workspace snapshot); never fabricated locally. The
    ///   selected pattern certificate's atomically paired opaque payload gap
    ///   follows the same rule.
    /// - Workspace callees with an alias operand (receivers, references, or
    ///   non-scalar arguments) are refused; only non-propagating by-value
    ///   referent-immutable scalar formals pass through `guard_argument_nonmutating`.
    pub(super) fn prove_guard_candidate(
        &mut self,
        procedure: &ProcedureHandle,
        proof: &GuardBindingProof<'_>,
        candidate: GuardBindingCandidate,
        observations: &[ProgramPointId],
        discharged_gaps: &HashSet<GapKey>,
        context: Option<&dyn ValueTypeBarrierContext>,
    ) -> Result<GuardBinding, GuardBindingReason> {
        let workspace = self.selectors.workspace();
        let active_semantic_models = self.active_semantic_models.clone();
        let semantic_model_input = self.semantic_model_input.clone();
        let active_snapshot = semantic_model_input.snapshot().cloned();
        let _model_scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
                workspace.analyzer(),
                semantic_model_input.clone(),
            );
        let oracle = WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            workspace,
            semantic_model_input,
            DispatchHints::empty(),
        );
        let mut request = self.selectors.semantic_request();
        let origins = proof.origins();
        let language = match procedure.artifact().key().language() {
            SemanticLanguage::Standard(language) => Some(language),
            _ => None,
        };
        let mut drops_inert_memo: Option<bool> = None;
        let mut admitted_pattern_types: HashMap<ValueId, Option<TypeRef>> = HashMap::new();
        if !procedure
            .semantics()
            .guarded_pattern_projections()
            .is_empty()
            && let Some(support) =
                language.and_then(brokk_bifrost_analysis::analyzer::languages::language_support)
        {
            for pattern_cand in procedure.semantics().guarded_pattern_projections() {
                let tuple_binding = support
                    .admit_selected_tuple_binding(
                        workspace,
                        procedure,
                        pattern_cand,
                        active_snapshot.as_deref(),
                        &mut request,
                    )
                    .map_err(|_| {
                        operational_or(&request, GuardBindingReason::StorageExclusivityUnknown)
                    })?;
                match tuple_binding {
                    brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Admitted(
                        admitted,
                    ) => match admitted_pattern_types.entry(pattern_cand.binder) {
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(Some(admitted.field_type));
                        }
                        std::collections::hash_map::Entry::Occupied(mut slot) => {
                            slot.insert(None);
                        }
                    },
                    brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Unavailable(
                        brokk_bifrost_analysis::analyzer::languages::SelectedBindingUnavailable::Cancelled,
                    ) => return Err(GuardBindingReason::Cancelled),
                    brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Unavailable(
                        brokk_bifrost_analysis::analyzer::languages::SelectedBindingUnavailable::LimitExceeded(_)
                        | brokk_bifrost_analysis::analyzer::languages::SelectedBindingUnavailable::ExternalLimitExceeded(_),
                    ) => return Err(GuardBindingReason::BudgetExceeded),
                    brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Unavailable(
                        brokk_bifrost_analysis::analyzer::languages::SelectedBindingUnavailable::Operational(cause, _),
                    ) => return Err(GuardBindingReason::GuardSelectorOperational(cause)),
                    brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Rejected {
                        ..
                    }
                    | brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Unavailable(
                        brokk_bifrost_analysis::analyzer::languages::SelectedBindingUnavailable::ExternalRootUnproven,
                    )
                    | brokk_bifrost_analysis::analyzer::languages::SelectedTupleBinding::Observed(
                        _,
                    ) => {
                        admitted_pattern_types.insert(pattern_cand.binder, None);
                    }
                }
            }
        }
        let admitted_pattern_field_type = |binding: ValueId,
                                           request: &mut SemanticRequest<'_>|
         -> Result<Option<TypeRef>, GuardBindingReason> {
            let has_pattern_cand = procedure
                .semantics()
                .guarded_pattern_projections()
                .iter()
                .any(|cand| cand.binder == binding);
            if !has_pattern_cand {
                return Ok(None);
            }
            match admitted_pattern_types.get(&binding) {
                Some(Some(field_type)) => Ok(Some(field_type.clone())),
                _ => Err(operational_or(
                    request,
                    GuardBindingReason::StorageExclusivityUnknown,
                )),
            }
        };
        proof.prove_with_context(
            candidate,
            observations,
            discharged_gaps,
            &mut request,
            |binding, request| {
                let Some(context) = context else {
                    return Ok(GuardInteriorMutability::Unknown);
                };
                // If `binding` is a destructured guarded-pattern binder (e.g.
                // `Query(file_name): Query<String>`), prove its projected field
                // type via `admit_selected_tuple_binding` rather than reading
                // the outer wrapper's syntax type.
                if let Some(field_type) = admitted_pattern_field_type(binding, request)? {
                    match context.guard_type_ref_storage_exclusivity(&field_type, request) {
                        GuardStorageExclusivity::Exclusive => {}
                        GuardStorageExclusivity::NotExclusive => {
                            return Err(operational_or(
                                request,
                                GuardBindingReason::StorageNotExclusive,
                            ));
                        }
                        GuardStorageExclusivity::Unknown => {
                            return Err(operational_or(
                                request,
                                GuardBindingReason::StorageExclusivityUnknown,
                            ));
                        }
                    }
                    return match context.guard_type_ref_interior_mutability(&field_type, request) {
                        GuardInteriorMutability::Absent => Ok(GuardInteriorMutability::Absent),
                        GuardInteriorMutability::Present => Err(operational_or(
                            request,
                            GuardBindingReason::InteriorMutabilityPresent,
                        )),
                        GuardInteriorMutability::Unknown => Err(operational_or(
                            request,
                            GuardBindingReason::InteriorMutabilityUnknown,
                        )),
                    };
                }
                let observation = BarrierObservation::new(
                    procedure
                        .point_handle(candidate.read_point)
                        .expect("candidate read point"),
                    binding,
                    ObservationPhase::BeforeEffects,
                );
                match context.guard_storage_exclusivity(&observation, request) {
                    GuardStorageExclusivity::Exclusive => {}
                    GuardStorageExclusivity::NotExclusive => {
                        return Err(operational_or(
                            request,
                            GuardBindingReason::StorageNotExclusive,
                        ));
                    }
                    GuardStorageExclusivity::Unknown => {
                        return Err(operational_or(
                            request,
                            GuardBindingReason::StorageExclusivityUnknown,
                        ));
                    }
                }
                match context.guard_interior_mutability(&observation, request) {
                    GuardInteriorMutability::Absent => Ok(GuardInteriorMutability::Absent),
                    GuardInteriorMutability::Present => Err(operational_or(
                        request,
                        GuardBindingReason::InteriorMutabilityPresent,
                    )),
                    GuardInteriorMutability::Unknown => Err(operational_or(
                        request,
                        GuardBindingReason::InteriorMutabilityUnknown,
                    )),
                }
            },
            |view_call_id: CallSiteId, request| {
                resolve_single_hop_certified_view_receiver(
                    workspace,
                    active_semantic_models.as_deref(),
                    active_snapshot.as_deref(),
                    &oracle,
                    procedure,
                    view_call_id,
                    request,
                )
            },
            |call_id: CallSiteId, request| {
                // Discharge a parse-time `CallResolution` autoderef/autoref gap
                // only when query-time dispatch is complete and exhaustive AND
                // `call_conversion_may_run_user_code` affirmatively proves no
                // user `Deref`/`DerefMut` code can run at `call_id`.
                let Some(call_handle) = procedure.call_site_handle(call_id) else {
                    return Ok(false);
                };
                let dispatch = oracle
                    .resolve_call(&call_handle, request)
                    .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
                if let Some(op) = outcome_operational_reason(&dispatch, request) {
                    return Err(op);
                }
                let Some(targets) = dispatch.available_value().filter(|_| dispatch.is_complete())
                else {
                    return Ok(false);
                };
                if !dispatch_targets_are_complete(targets) {
                    return Ok(false);
                }
                let conversion = oracle
                    .call_conversion_may_run_user_code(&call_handle, &dispatch, request)
                    .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
                if let Some(op) = outcome_operational_reason(&conversion, request) {
                    return Err(op);
                }
                Ok(conversion.is_complete() && conversion.available_value().copied() == Some(false))
            },
            |request| {
                if let Some(proven) = drops_inert_memo {
                    return Ok(proven);
                }
                let proven = oracle
                    .procedure_drops_proven_inert(procedure, request)
                    .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if request.stop_observed() {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                drops_inert_memo = Some(proven);
                Ok(proven)
            },
            |call_id, target_value, call_use: GuardSliceCallUse, request| {
                let call = procedure.call_site_handle(call_id).expect("slice call");
                let dispatch = oracle
                    .resolve_call(&call, request)
                    .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
                if let Some(op) = outcome_operational_reason(&dispatch, request) {
                    return Err(op);
                }
                let Some(targets) = dispatch.available_value().filter(|_| dispatch.is_complete())
                else {
                    return Err(operational_or(
                        request,
                        GuardBindingReason::UnresolvedSelectedCall,
                    ));
                };
                if !dispatch_targets_are_complete(targets) {
                    return Err(GuardBindingReason::UnresolvedSelectedCall);
                }
                let conversion = oracle
                    .call_conversion_may_run_user_code(&call, &dispatch, request)
                    .map_err(|_| operational_or(request, GuardBindingReason::MissingCapability))?;
                if let Some(op) = outcome_operational_reason(&conversion, request) {
                    return Err(op);
                }
                if !conversion.is_complete() || conversion.available_value().copied() != Some(false)
                {
                    return Err(GuardBindingReason::MissingCapability);
                }
                let site = procedure.semantics().call_site(call.id()).expect("slice call");
                let matches_target = |actual: ValueId| {
                    actual == target_value
                        || origins.unique_binding_origin(actual) == Some(target_value)
                };
                let shared_payload = |actual, request: &mut SemanticRequest<'_>| {
                    let Some(context) = context else {
                        return Err(GuardBindingReason::InteriorMutabilityUnknown);
                    };
                    let pattern_binder = origins.unique_binding_origin(actual).unwrap_or(actual);
                    let interior =
                        if let Some(field_type) = admitted_pattern_field_type(pattern_binder, request)? {
                            context.guard_type_ref_interior_mutability(&field_type, request)
                        } else {
                            context.guard_interior_mutability(
                                &BarrierObservation::new(
                                    procedure
                                        .point_handle(site.point)
                                        .expect("related shared use point"),
                                    actual,
                                    ObservationPhase::BeforeEffects,
                                ),
                                request,
                            )
                        };
                    match interior {
                        GuardInteriorMutability::Absent => Ok(()),
                        GuardInteriorMutability::Present => Err(operational_or(
                            request,
                            GuardBindingReason::InteriorMutabilityPresent,
                        )),
                        GuardInteriorMutability::Unknown => Err(operational_or(
                            request,
                            GuardBindingReason::InteriorMutabilityUnknown,
                        )),
                    }
                };
                let mut external_targets = Vec::with_capacity(targets.boundaries().len());
                for boundary in targets.boundaries() {
                    external_targets.push(resolve_external_boundary(
                        workspace,
                        active_semantic_models.as_deref(),
                        active_snapshot.as_deref(),
                        boundary,
                    )?);
                }
                if let Some(receiver) = site.receiver.filter(|value| matches_target(*value)) {
                    // Workspace callees receiving an alias operand (method receiver)
                    // are conservatively refused: we do not run an ad-hoc callee body
                    // alias walk in place of a reviewed summary (#12805).
                    if !targets.candidates().is_empty() {
                        return Err(GuardBindingReason::UnknownBorrow);
                    }
                    for (member, summary) in &external_targets {
                        match member.self_form {
                            Some(RustSelfForm::Shared) => {
                                if call_use.result_propagates {
                                    let pure_identity =
                                        summary.as_deref().is_some_and(|summary| {
                                            summary_has_pure_identity_transfer(
                                                summary,
                                                &CompiledSummaryInput::Receiver { path: None },
                                            )
                                        });
                                    if !pure_identity {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                    if let Some(context) = context {
                                        certify_external_shared_return(
                                            member.signature.as_ref(),
                                            call_use.single_hop_view_consumer.is_some(),
                                            context,
                                            request,
                                        )?;
                                    } else {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                    if let Some(consumer_id) = call_use.single_hop_view_consumer {
                                        certify_single_hop_view_consumer(
                                            workspace,
                                            active_semantic_models.as_deref(),
                                            active_snapshot.as_deref(),
                                            &oracle,
                                            procedure,
                                            consumer_id,
                                            request,
                                        )?;
                                    }
                                } else if call_use.in_accepting_slice || call_use.is_terminal_sink {
                                    if !summary
                                        .as_deref()
                                        .is_some_and(summary_rules_out_effect_escape)
                                    {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                } else if let Some(summary) = summary.as_deref()
                                    && !summary_rules_out_effect_escape(summary)
                                {
                                    return Err(GuardBindingReason::UnknownBorrow);
                                }
                            }
                            Some(RustSelfForm::Value) => {
                                let terminal_no_escape = call_use.is_terminal_sink
                                    && !call_use.result_propagates
                                    && summary
                                        .as_deref()
                                        .is_some_and(summary_rules_out_effect_escape);
                                if !terminal_no_escape {
                                    let pure_identity = summary.as_deref().is_some_and(|summary| {
                                        summary_has_pure_identity_transfer(
                                            summary,
                                            &CompiledSummaryInput::Receiver { path: None },
                                        )
                                    });
                                    if !pure_identity {
                                        return Err(GuardBindingReason::MutableBorrow);
                                    }
                                    if let Some(context) = context {
                                        certify_external_owned_return(
                                            member.signature.as_ref(),
                                            context,
                                            request,
                                        )?;
                                    } else {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                }
                            }
                            Some(RustSelfForm::Mutable) => {
                                return Err(GuardBindingReason::MutableBorrow);
                            }
                            Some(RustSelfForm::Other { .. }) | None => {
                                return Err(GuardBindingReason::UnknownBorrow);
                            }
                        }
                    }
                    shared_payload(receiver, request)?;
                }
                let positional = site.arguments.iter().all(|argument| {
                    matches!(
                        argument.expansion,
                        brokk_bifrost_analysis::analyzer::semantic::CallArgumentExpansion::Direct(
                            brokk_bifrost_analysis::analyzer::semantic::ArgumentDomain::Positional
                                | brokk_bifrost_analysis::analyzer::semantic::ArgumentDomain::PositionalOrKeyword
                        )
                    )
                });
                for (index, argument) in site.arguments.iter().enumerate() {
                    if !matches_target(argument.value) {
                        continue;
                    }
                    let Some(value) = procedure.semantics().value(argument.value) else {
                        return Err(GuardBindingReason::UnknownBorrow);
                    };
                    if value.kind != SemanticValueKind::Address {
                        if !positional {
                            return Err(GuardBindingReason::UnknownBorrow);
                        }
                        let Some(context) = context else {
                            return Err(GuardBindingReason::UnknownBorrow);
                        };
                        if !targets.candidates().is_empty() {
                            if call_use.result_propagates {
                                return Err(GuardBindingReason::UnknownBorrow);
                            }
                            // Only a by-value referent-immutable Copy scalar (never a
                            // reference like `&str` and never an owned heap/nominal
                            // carrier like `String` or `PathBuf`) can cross a workspace
                            // callee without giving the callee any alias capability.
                            let actual_obs = BarrierObservation::new(
                                procedure
                                    .point_handle(site.point)
                                    .expect("slice call actual point"),
                                argument.value,
                                ObservationPhase::BeforeEffects,
                            );
                            certify_workspace_by_value_actual(context, &actual_obs, language, request)?;
                            for target in targets.candidates() {
                                let callee = target.target();
                                if request.cancellation.is_cancelled() {
                                    return Err(GuardBindingReason::Cancelled);
                                }
                                if !request
                                    .charge_execution_traversal(callee.semantics().values().len())
                                {
                                    return Err(GuardBindingReason::BudgetExceeded);
                                }
                                let formal = callee
                                    .semantics()
                                    .values()
                                    .iter()
                                    .find(|value| {
                                        matches!(
                                            value.kind,
                                            SemanticValueKind::Parameter { ordinal, .. }
                                                if ordinal as usize == index
                                        )
                                    })
                                    .ok_or(GuardBindingReason::UnknownBorrow)?;
                                let formal_obs = BarrierObservation::new(
                                    callee
                                        .point_handle(callee.semantics().entry_point())
                                        .expect("selected callee entry"),
                                    formal.id,
                                    ObservationPhase::BeforeEffects,
                                );
                                context
                                    .guard_argument_nonmutating(&formal_obs, request)
                                    .map_err(|reason| operational_or(request, reason))?;
                            }
                        }
                        for (member, summary) in &external_targets {
                            let param = member
                                .signature
                                .as_ref()
                                .and_then(|sig| sig.parameters.get(index))
                                .ok_or(GuardBindingReason::UnknownBorrow)?;
                            certify_external_by_value_parameter(
                                ExternalByValueParameter {
                                    parameter: param,
                                    signature: member.signature.as_ref(),
                                    summary: summary.as_deref(),
                                    ordinal: index,
                                    call_use,
                                },
                                context,
                                || BarrierObservation::new(
                                    procedure.point_handle(site.point).expect("slice call actual point"),
                                    argument.value,
                                    ObservationPhase::BeforeEffects,
                                ),
                                request,
                            )?;
                        }
                        continue;
                    }
                    match value.actual_borrow {
                        brokk_bifrost_analysis::analyzer::semantic::ActualBorrowKind::Shared => {
                            shared_payload(argument.value, request)?;
                            if !positional {
                                return Err(GuardBindingReason::UnknownBorrow);
                            }
                            // Workspace callees receiving an explicit shared borrow
                            // operand are conservatively refused (#12805).
                            if !targets.candidates().is_empty() {
                                return Err(GuardBindingReason::UnknownBorrow);
                            }
                            for (member, summary) in &external_targets {
                                let param = member
                                    .signature
                                    .as_ref()
                                    .and_then(|sig| sig.parameters.get(index))
                                    .ok_or(GuardBindingReason::UnknownBorrow)?;
                                if matches!(param.r#type, TypeRef::Pointer { .. }) {
                                    return Err(GuardBindingReason::RawAlias);
                                }
                                if call_use.result_propagates {
                                    let pure_identity =
                                        summary.as_deref().is_some_and(|summary| {
                                            summary_has_pure_identity_transfer(
                                                summary,
                                                &CompiledSummaryInput::Parameter {
                                                    ordinal: index as u32,
                                                    path: None,
                                                },
                                            )
                                        });
                                    if !pure_identity {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                    if let Some(context) = context {
                                        certify_external_shared_return(
                                            member.signature.as_ref(),
                                            false,
                                            context,
                                            request,
                                        )?;
                                    } else {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                } else if call_use.in_accepting_slice || call_use.is_terminal_sink {
                                    if !summary
                                        .as_deref()
                                        .is_some_and(summary_rules_out_effect_escape)
                                    {
                                        return Err(GuardBindingReason::UnknownBorrow);
                                    }
                                } else if let Some(summary) = summary.as_deref()
                                    && !summary_rules_out_effect_escape(summary)
                                {
                                    return Err(GuardBindingReason::UnknownBorrow);
                                }
                            }
                        }
                        brokk_bifrost_analysis::analyzer::semantic::ActualBorrowKind::Mutable => {
                            return Err(GuardBindingReason::MutableBorrow);
                        }
                        brokk_bifrost_analysis::analyzer::semantic::ActualBorrowKind::Raw => {
                            return Err(GuardBindingReason::RawAlias);
                        }
                        brokk_bifrost_analysis::analyzer::semantic::ActualBorrowKind::Unknown => {
                            return Err(GuardBindingReason::UnknownBorrow);
                        }
                    }
                }
                Ok(())
            },
        )
    }

    pub(super) fn record_guard_declines(
        &mut self,
        guards: &CompiledGuardBindings,
        effect: TaintSelectorEffect,
    ) {
        for decline in &guards.declines {
            let path = PolicySelectorPath::new(format!("/analysis/guard_barriers/{}", decline.id))
                .expect("authored guard path");
            let Some(incompleteness) = selector_incompleteness(decline.reason) else {
                continue;
            };
            self.selectors
                .extend_incomplete_taint_selectors(vec![IncompleteTaintSelector {
                    effect,
                    original_diagnostic_messages: Default::default(),
                    metadata_reservation: None,
                    gap_sites: None,
                    typed_causes: Default::default(),
                    path,
                    message: format!("guard `{}` is undecided: {:?}", decline.id, decline.reason),
                    discovery: Vec::new(),
                    refusal_subjects: Vec::new(),
                    has_non_utf8_refusal: false,
                    has_unattributed_withheld_rows: false,
                    refusal_reason: String::new(),
                    truncated: false,
                    incompleteness: vec![incompleteness],
                }]);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_match_guard_barriers_in(
    workspace: &WorkspaceAnalyzer,
    flow_state: &brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    query_limits: CodeQueryExecutionLimits,
    max_selector_results: usize,
    cancellation: &CancellationToken,
    match_guards: &[crate::resolved::ResolvedMatchGuardBarrier],
    resolved_selectors: &[ResolvedPolicySelector],
    procedure: &ProcedureHandle,
) -> Result<CompiledGuardBindings, String> {
    let active_guards = match_guards
        .iter()
        .filter(|guard| !guard.tokens.is_empty())
        .collect::<Vec<_>>();
    if active_guards.is_empty() {
        return Ok(CompiledGuardBindings::default());
    }
    let definitions = active_guards
        .iter()
        .map(|guard| guard.definition.clone())
        .collect::<Vec<_>>();
    let selectors = resolved_selectors
        .iter()
        .map(|selector| (&selector.path, selector))
        .collect::<HashMap<_, _>>();
    let mut compiler = TaintPolicyCompiler::new(
        workspace,
        flow_state.clone(),
        None,
        query_limits,
        max_selector_results,
        cancellation,
    )
    .with_semantic_model_input(SemanticModelInput::capture(workspace.analyzer()));
    let empty_gaps = HashSet::new();
    let mut compiled = compiler
        .bind_guard_barriers_in(&definitions, &selectors, procedure, &[], &empty_gaps)
        .map_err(|error| error.to_string())?;
    // This compiler is request-local and is discarded below. Preserve its
    // selector gaps rather than turning partial selection into complete empty.
    for gap in compiler.selectors.take_incomplete_taint_selectors() {
        let reasons = if gap.incompleteness.is_empty() {
            vec![GuardBindingReason::IncompleteGuardSelector]
        } else {
            gap.incompleteness
                .iter()
                .map(|cause| match cause {
                    brokk_bifrost_rql_api::structural::results::Incompleteness::Content => {
                        GuardBindingReason::IncompleteGuardSelector
                    }
                    brokk_bifrost_rql_api::structural::results::Incompleteness::ConfiguredCap => {
                        GuardBindingReason::GuardSelectorResultCap
                    }
                    brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                        cause,
                    ) => GuardBindingReason::GuardSelectorOperational(*cause),
                })
                .collect()
        };
        for authored in &definitions {
            let root = authored
                .selector_path
                .as_str()
                .split("/predicate/")
                .next()
                .unwrap_or(authored.selector_path.as_str());
            if gap.path.as_str().starts_with(&format!("{root}/")) {
                for &reason in &reasons {
                    compiled.declines.push(GuardBindingDecline {
                        id: authored.definition.id.as_str().into(),
                        procedure: procedure.clone(),
                        guard: None,
                        reason,
                    });
                }
            }
        }
    }
    for binding in &mut compiled.bindings {
        if let Some(matched) = active_guards
            .iter()
            .find(|guard| guard.definition.definition.id.as_str() == binding.id.as_ref())
        {
            binding.removes = GuardRemovals::ProducerKinds(matched.tokens.clone());
        }
    }
    Ok(compiled)
}

pub(super) fn edge_kills(
    guards: &CompiledGuardBindings,
    sources: brokk_bifrost_flow_lib::value_flow::ValueFlowSourceListId,
    universe: &TaintUniverse,
) -> Result<Vec<ValueFlowEdgeKillSpec>, TaintPolicyCompileError> {
    let mut specs = Vec::with_capacity(guards.bindings.len());
    for guard in &guards.bindings {
        let labels = guard
            .removes
            .taint_labels()
            .iter()
            .map(|label| {
                SourceClassId::new(label.as_ref())
                    .map_err(|error| TaintPolicyCompileError::Model(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let labels = universe
            .class_set(labels.iter())
            .map_err(|error| TaintPolicyCompileError::Model(error.to_string()))?;
        specs.extend(guard.binding.kills().map(|kill| {
            ValueFlowEdgeKillSpec {
                call_to_return: false,
                point: guard
                    .binding
                    .procedure
                    .point_handle(kill.point)
                    .expect("proven guard point"),
                target: kill.target_point,
                kind: kill.kind,
                carrier: ValueFlowCarrier::from(kill.carrier.clone()),
                sources,
                labels: Some(labels.clone()),
            }
        }));
    }
    Ok(specs)
}

/// Only discovery and execution stops open selector completeness. All other
/// reasons describe an unsuccessful proof about an already selected guard.
pub(crate) fn selector_incompleteness(
    reason: GuardBindingReason,
) -> Option<brokk_bifrost_rql_api::structural::results::Incompleteness> {
    use GuardBindingReason::*;
    use brokk_bifrost_rql_api::structural::results::Incompleteness;
    match reason {
        GuardSelectorOperational(_) | BudgetExceeded | Cancelled | IndexOverflow => Some(
            Incompleteness::Operational(reason.execution_cause().expect("execution stop")),
        ),
        GuardSelectorResultCap => Some(Incompleteness::ConfiguredCap),
        IncompleteGuardSelector | UnknownOperandWidth(_) => Some(Incompleteness::Content),
        OpaqueGuard
        | UnprovenComparisonSemantics
        | UnresolvedSelectedCall
        | AmbiguousOperand
        | MissingAcceptingEdge
        | AmbiguousDefinition
        | ChangedDefinition
        | UnknownBorrow
        | MutableBorrow
        | RawAlias
        | Capture
        | InteriorMutabilityPresent
        | InteriorMutabilityUnknown
        | StorageNotExclusive
        | StorageExclusivityUnknown
        | MissingCapability
        | IncompleteUses => None,
    }
}

pub(crate) fn taint_guard_decline(
    decline: &GuardBindingDecline,
    policy_id: Option<PolicyId>,
    removes: Vec<TaintLabel>,
) -> SanitizerDecline {
    let handle = &decline.procedure;
    let point = decline
        .guard
        .and_then(|id| {
            handle
                .semantics()
                .guard_facts()
                .iter()
                .find(|guard| guard.id == id)
                .map(|guard| guard.point)
        })
        .and_then(|point| handle.point_handle(point))
        .unwrap_or_else(|| {
            handle
                .point_handle(handle.semantics().entry_point())
                .expect("entry point")
        });
    SanitizerDecline {
        crossing: if selector_incompleteness(decline.reason).is_none() {
            SanitizerDeclineCrossing::Procedure
        } else {
            SanitizerDeclineCrossing::Point
        },
        policy_id,
        removes,
        sanitizer: decline.id.clone(),
        point,
        target: None,
        reason: format!("guard `{}` is undecided: {:?}", decline.id, decline.reason),
        // No GuardBindingReason proves that the predicate is false: even
        // known mutation/aliasing only invalidates the proof of stability.
        kind: brokk_bifrost_flow_api::taint::output_product::OutputSanitizerDeclineKind::Unproven,
    }
}

#[cfg(test)]
mod issue_16311_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{
        DispatchBoundary, DispatchBoundaryKind, EvidenceCompleteness, SemanticLanguage,
        UnmaterializedExternalTarget,
    };
    use brokk_bifrost_analysis::analyzer::store::active_models::RustExternalMemberApplicability;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18620: audit found guard-barrier unknown width declined silently"
    )]
    fn guard_width_decline_is_content_incompleteness() {
        use brokk_bifrost_rql_api::structural::results::Incompleteness;
        for reason in [
            crate::runtime_operand::UnknownWidthReason::EarlierExpandedOperand,
            crate::runtime_operand::UnknownWidthReason::SoleCallResult,
        ] {
            assert!(matches!(
                selector_incompleteness(GuardBindingReason::UnknownOperandWidth(reason)),
                Some(Incompleteness::Content)
            ));
        }
        assert!(selector_incompleteness(GuardBindingReason::AmbiguousOperand).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16311: guard binding must not certify an unjoined Rust trait impl member"
    )]
    fn issue_16311_guard_requires_rust_member_applicability() {
        let target = UnmaterializedExternalTarget::new_modeled(
            "test.Cell",
            "f",
            SemanticLanguage::Standard(Language::Rust),
            0,
            true,
        )
        .unwrap();
        let mut boundary = DispatchBoundary {
            kind: DispatchBoundaryKind::External(Some(target.locator().clone())),
            executed_external_target: None,
            from_import_boundary: false,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: Some(target),
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            partial_cause: None,
            provenance: Box::new([]),
        };
        assert!(supported_external_boundary(&boundary).is_none());
        boundary
            .unmaterialized_external_target
            .as_mut()
            .unwrap()
            .set_rust_member_applicability(RustExternalMemberApplicability::Applies);
        assert!(supported_external_boundary(&boundary).is_some());
    }
}

#[cfg(test)]
mod by_value_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, SemanticBudget, SemanticProviderError, SemanticWork,
        ValueTypeBarrierDecision, ValueTypePredicate,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{Parameter, ParameterPassingMode};
    use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;

    struct TestContext {
        opt_in: bool,
        isolation: Option<Result<bool, GuardBindingReason>>,
        observed: &'static str,
    }
    impl ValueTypeBarrierContext for TestContext {
        fn guard_allows_isolated_external_predicate_call(&self) -> bool {
            self.opt_in
        }
        fn guard_by_value_actual_isolated(
            &self,
            _: &BarrierObservation,
            _: &mut SemanticRequest<'_>,
        ) -> Option<Result<bool, GuardBindingReason>> {
            self.isolation
        }
        fn observed_type(
            &self,
            _: &BarrierObservation,
            _: &mut SemanticRequest<'_>,
        ) -> Result<ObservedValueType, SemanticProviderError> {
            Ok(ObservedValueType::Named {
                canonical: self.observed.into(),
            })
        }
        fn classify(
            &self,
            _: &BarrierObservation,
            _: ValueTypePredicate,
            _: &mut SemanticRequest<'_>,
        ) -> Result<ValueTypeBarrierDecision, SemanticProviderError> {
            unimplemented!()
        }
    }

    #[test]
    fn match_comparison_guard_uses_inverted_polarity() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::{
            GuardRemovalToken, GuardRemovalVocabulary,
        };
        struct Vocab;
        impl GuardRemovalVocabulary for Vocab {
            fn producer_id(&self) -> &'static str {
                "rust-pointer-findings"
            }
            fn resolve(&self, name: &str) -> Option<GuardRemovalToken> {
                (name == "alias").then(|| GuardRemovalToken::new(self.producer_id(), ()))
            }
            fn names(&self) -> Vec<&'static str> {
                vec!["alias"]
            }
        }
        let source = r#"(policy :id "test.match-inverted" :name "guard" :message "pointer" :severity warning
            :analysis (analysis :type match
                :selector (rql (rust-pointer-findings (procedure-of (language rust (function)))))
                :guard-barriers [(guard-barrier :id checked :predicate (comparison-guard :relation equality :operand either) :clean-when true :removes [alias])]))"#;
        let mut registry = crate::PolicyRegistry::new_without_workspace(
            Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
                Default::default(),
            )),
            Default::default(),
        )
        .with_guard_vocabulary(Arc::new(Vocab));
        let policy = registry
            .register_policy_bytes(
                crate::PolicySourceIdentity::new("test:match-inverted"),
                source.as_bytes(),
            )
            .unwrap();
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname=\"guard_fixture\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
            .file("src/lib.rs", "pub fn run(n: i32) { if n != 0 { return; } let _ = n; } pub fn pointer() { let p: *const usize; { let x: usize = 42; p = &x; } unsafe { *p; } }")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("run")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let bindings = bind_match_guard_barriers_in(
            &workspace,
            &(&flow).into(),
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
            policy.match_guards(),
            policy.resolved_selectors(),
            &procedure,
        )
        .unwrap();
        assert!(bindings.declines.is_empty(), "{:?}", bindings.declines);
        assert_eq!(bindings.bindings.len(), 1, "{bindings:?}");
        assert!(!bindings.bindings[0].binding.accepts, "{bindings:?}");
        let evaluated = crate::evaluator::evaluate_match_policy_candidates(
            policy,
            &flow,
            workspace.analyzer(),
            Some(&workspace),
            &crate::PolicyBudget::default(),
            None,
        );
        assert!(!evaluated.candidates.is_empty(), "{evaluated:#?}");
    }

    #[test]
    fn isolated_actual_and_selected_external_predicate_fail_closed() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "pub fn run(x: i32) { let _ = x; }")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let value = procedure.semantics().values()[0].id;
        let observation = BarrierObservation::new(
            procedure
                .point_handle(procedure.semantics().entry_point())
                .unwrap(),
            value,
            ObservationPhase::BeforeEffects,
        );
        let summary: CompiledProcedureSummary = serde_json::from_value(serde_json::json!({
            "id":"predicate", "model_id":"test", "contract_version":1, "content_sha256":"x",
            "target":{"path":"test", "symbol":"predicate", "has_receiver":false, "parameter_count":1},
            "completeness":"complete", "ordinary_heap_unchanged":true, "no_concurrency_effects":true,
            "locations":[], "transfers":[], "effects":[]
        })).unwrap();
        assert!(summary.transfers.is_empty() && summary_rules_out_effect_escape(&summary));
        let call_use = GuardSliceCallUse {
            is_selected_predicate_call: true,
            is_terminal_sink: false,
            result_propagates: false,
            in_accepting_slice: false,
            single_hop_view_consumer: None,
        };
        let param = Parameter {
            name: None,
            r#type: TypeRef::Unknown,
            optional: false,
            variadic: false,
            passing_mode: ParameterPassingMode::PositionalOnly,
            role: None,
        };
        let context = TestContext {
            opt_in: true,
            isolation: Some(Ok(true)),
            observed: "i32",
        };
        let run = |param: &Parameter,
                   summary: Option<&CompiledProcedureSummary>,
                   call_use,
                   context: &TestContext,
                   request: &mut SemanticRequest<'_>| {
            certify_external_by_value_parameter(
                ExternalByValueParameter {
                    parameter: param,
                    signature: None,
                    summary,
                    ordinal: 0,
                    call_use,
                },
                context,
                || observation.clone(),
                request,
            )
        };
        assert_eq!(
            run(&param, Some(&summary), call_use, &context, &mut request),
            Ok(())
        );
        let unknown = Err(GuardBindingReason::UnknownBorrow);
        let mut no_opt = TestContext {
            opt_in: false,
            ..context
        };
        assert_eq!(
            run(&param, Some(&summary), call_use, &no_opt, &mut request),
            unknown
        );
        no_opt.opt_in = true;
        for isolation in [Some(Ok(false)), None] {
            no_opt.isolation = isolation;
            assert_eq!(
                run(&param, Some(&summary), call_use, &no_opt, &mut request),
                unknown
            );
        }
        for call_use in [
            GuardSliceCallUse {
                is_selected_predicate_call: false,
                ..call_use
            },
            GuardSliceCallUse {
                result_propagates: true,
                ..call_use
            },
        ] {
            assert_eq!(
                run(&param, Some(&summary), call_use, &context, &mut request),
                unknown
            );
        }
        assert_eq!(run(&param, None, call_use, &context, &mut request), unknown);
        let mut effectful = summary.clone();
        effectful.ordinary_heap_unchanged = false;
        assert_eq!(
            run(&param, Some(&effectful), call_use, &context, &mut request),
            unknown
        );
        for (ty, expected) in [
            (
                TypeRef::ByRef {
                    element: Box::new(TypeRef::Unknown),
                    reference_kind: Default::default(),
                },
                GuardBindingReason::UnknownBorrow,
            ),
            (
                TypeRef::Pointer {
                    element: Box::new(TypeRef::Unknown),
                },
                GuardBindingReason::RawAlias,
            ),
            (
                TypeRef::TypeParameter { name: "T".into() },
                GuardBindingReason::UnknownBorrow,
            ),
        ] {
            let mut alternate = param.clone();
            alternate.r#type = ty;
            assert_eq!(
                run(&alternate, Some(&summary), call_use, &context, &mut request),
                Err(expected)
            );
        }
        for alternate in [
            Parameter {
                variadic: true,
                ..param.clone()
            },
            Parameter {
                passing_mode: ParameterPassingMode::NamedOnly,
                ..param.clone()
            },
        ] {
            assert_eq!(
                run(&alternate, Some(&summary), call_use, &context, &mut request),
                unknown
            );
        }
        assert_eq!(
            certify_workspace_by_value_actual(
                &context,
                &observation,
                Some(Language::Rust),
                &mut request
            ),
            Ok(())
        );
        let denied = TestContext {
            isolation: Some(Ok(false)),
            ..context
        };
        assert_eq!(
            certify_workspace_by_value_actual(
                &denied,
                &observation,
                Some(Language::Rust),
                &mut request
            ),
            unknown
        );
        let fallback = TestContext {
            isolation: None,
            ..context
        };
        assert_eq!(
            certify_workspace_by_value_actual(
                &fallback,
                &observation,
                Some(Language::Rust),
                &mut request
            ),
            Ok(())
        );
        let fallback_ref = TestContext {
            observed: "&str",
            ..fallback
        };
        assert_eq!(
            certify_workspace_by_value_actual(
                &fallback_ref,
                &observation,
                Some(Language::Rust),
                &mut request
            ),
            unknown
        );
        let mut stopped = SemanticBudget::uniform(1).unwrap();
        assert!(
            stopped
                .admit(SemanticWork {
                    program_points: 2,
                    ..Default::default()
                })
                .is_err()
        );
        let mut request = SemanticRequest::new(&mut stopped, &cancellation);
        assert!(request.stop_observed());
        for reason in [
            GuardBindingReason::GuardSelectorOperational(DerivationExecutionCause::Snapshot),
            GuardBindingReason::Cancelled,
        ] {
            let stopped_context = TestContext {
                isolation: Some(Err(reason)),
                ..context
            };
            assert_eq!(
                certify_workspace_by_value_actual(
                    &stopped_context,
                    &observation,
                    Some(Language::Rust),
                    &mut request
                ),
                Err(reason)
            );
            assert_eq!(
                run(
                    &param,
                    Some(&summary),
                    call_use,
                    &stopped_context,
                    &mut request
                ),
                Err(reason)
            );
        }
    }
}
