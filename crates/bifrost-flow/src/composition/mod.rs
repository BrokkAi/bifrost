//! Typestate composition client over the shared label-free composition layer.

pub use brokk_bifrost_flow_lib::composition::*;

use crate::analyzer::semantic::HeapOracle;
use crate::analyzer::semantic::partial_flow::{
    PartialFlowOutcome, PartialFlowPort, ProcedurePartialFlows, call_input_value,
};
use crate::analyzer::semantic::workspace_oracle::ProcedureOpenness;
use crate::analyzer::semantic::{
    AccessPath, AccessPathAtPoint, AccessPathRoot, AliasQuery, AliasRelation, CallBindings,
    CallSiteHandle, CallSiteId, CandidateCoverage, ControlContinuation, DispatchResult,
    ExactCallSiteKey, ExactProcedureIdentity, FreshObjectPublicationQuery, ObservationPhase,
    OracleCallContext, ProcedureHandle, ProofStatus, SemanticExecutionBudget, SemanticOutcome,
    SemanticProviderError, SemanticRequest, ValueAtPoint,
};
use crate::analyzer::workspace_authority::{
    CaptureScopedMemo, OwnedMemoCapability, ReplayingMemo, workspace_memo_attribution,
};
use crate::taint::compose::{
    CallHandoff, CallHandoffExit, CallHandoffInventory, CallModel, CallObjectContinuity, Callers,
    Completeness, Dispatch, DispatchCandidate as ComposeCandidate, ExecutionSource,
    ExternalBodyUnavailableGap, FallbackPorts, HopQuality, InteriorFlows, InteriorObservation,
    InteriorSeed, ObjectAnchor, ObjectAnchorRole, ObjectAnchorSite, ObjectPredecessor,
    ObjectRelation, Openness, ProcedureEndpoints,
};
use crate::value_flow::{DurableCallSiteKey, DurableProcedureKey, ValueFlowProvider};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;
use std::sync::Arc;

/// Protocol events and object continuity are the typestate client's call
/// semantics. A value-transfer intrinsic does not replace a callee body for
/// the tracked object, so this client leaves candidates visible to handoff.
pub struct TypestateCallModels;

fn typestate_object_role(role: crate::typestate::TypestateObjectRole) -> ObjectAnchorRole {
    use crate::typestate::TypestateObjectRole as R;
    match role {
        R::MatchedValue => ObjectAnchorRole::MatchedValue,
        R::AllocationResult => ObjectAnchorRole::AllocationResult,
        R::Receiver => ObjectAnchorRole::Receiver,
        R::Argument => ObjectAnchorRole::Argument,
        R::FormalReceiver => ObjectAnchorRole::FormalReceiver,
        R::FormalArgument { ordinal } => ObjectAnchorRole::FormalArgument(ordinal),
        R::NormalReturn => ObjectAnchorRole::NormalReturn,
        R::ExceptionalReturn => ObjectAnchorRole::ExceptionalReturn,
        R::FieldBase => ObjectAnchorRole::FieldBase,
        R::FieldValue => ObjectAnchorRole::FieldValue,
        R::FieldLocation => ObjectAnchorRole::FieldLocation,
        R::EscapedObject => ObjectAnchorRole::EscapedObject,
        R::CurrentObject => ObjectAnchorRole::CurrentObject,
    }
}

impl CallModelSource for TypestateCallModels {
    type Error = SemanticProviderError;
    type Function = crate::typestate::TypestateComposeFunction;

    fn dispatch_model(
        &self,
        _call: &CallSiteHandle,
        _answer: &SemanticOutcome<DispatchResult>,
        _absent_variants: &[PartialFlowPort],
    ) -> Result<CallModelDecision<Self::Function>, Self::Error> {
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
}

pub use brokk_bifrost_flow_lib::engine::CompositionExecutionObservation;

/// One selected subject's typed composition client. Value-flow discovery
/// supplies the label-free local graph, while this client owns dispatch,
/// ordered labels, and object handoff for the query lifetime.
pub struct TypestateCompositionProvider<'a> {
    discovery: Rc<WorkspaceCompositionDiscovery<'a>>,
    execution_budget: SemanticExecutionBudget,
    composition_budget: crate::taint::compose::CompositionBudget,
    max_callers: usize,
    attribution: OwnedMemoCapability,
    memo_budget: Rc<CompositionMemoBudget>,
    recursive_pending_used: Rc<Cell<bool>>,
    nested_execution_incomplete: Rc<Cell<bool>>,
    excluded_callers: Rc<RefCell<Vec<(crate::analyzer::ProjectFile, crate::analyzer::Range)>>>,
    ordered: CaptureScopedMemo<RefCell<crate::typestate::ordered::TypestateOrderedRelations<'a>>>,
    protocol: &'a crate::typestate::CompiledProtocol,
    subject: &'a crate::typestate::BoundTypestateSubject,
    bindings: &'a crate::typestate::TypestateBindingPlan,
    context: crate::typestate::TypestateBindingContext,
    local: CompositionMap<ExactProcedureIdentity, Arc<ProcedurePartialFlows>>,
    dispatches: CompositionMap<ExactCallSiteKey, Dispatch>,
    formal_entry: Option<(DurableProcedureKey, PartialFlowPort)>,
    summaries: Rc<CompositionMap<TypestateSummaryKey, TypestateSummary>>,
    pending_summaries: Rc<RefCell<HashSet<TypestateSummaryKey>>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct TypestateSummaryKey {
    callee: ExactProcedureIdentity,
    formal: PartialFlowPort,
    exit: CallHandoffExit,
}

#[derive(Clone)]
struct TypestateSummary {
    reaches: Vec<(crate::typestate::TypestateComposeFunction, HopQuality)>,
    complete: bool,
}

struct AliasGuardCall<'a> {
    guard: &'a crate::typestate::TypestateAliasGuard,
    site: &'a CallSiteHandle,
    candidate: &'a ComposeCandidate,
    exit: CallHandoffExit,
    dispatch: &'a SemanticOutcome<DispatchResult>,
    bindings_outcome: &'a SemanticOutcome<CallBindings>,
    bindings: &'a CallBindings,
}

struct FormalPairSeparation {
    call: DurableCallSiteKey,
    candidate: DurableProcedureKey,
    context: OracleCallContext,
    first: u32,
    second: u32,
    subject: crate::typestate::TypestateSubjectId,
    exits: [CallHandoffExit; 2],
}

enum PairDecision {
    Separated(Box<FormalPairSeparation>),
    Alias,
    MayAlias,
    Unresolved(Option<crate::typestate::TypestateSubjectId>),
}

fn contains_candidate<'a, T: PartialEq + 'a>(
    subject: &T,
    mut candidates: impl Iterator<Item = &'a T>,
) -> bool {
    candidates.any(|candidate| candidate == subject)
}

#[cfg(test)]
#[test]
fn guard_candidate_membership_requires_subject() {
    let subject = 7;
    assert!(contains_candidate(&subject, [3, 7, 9].iter()));
    assert!(!contains_candidate(&subject, [3, 8, 9].iter()));
    assert!(!contains_candidate(&subject, [].iter()));
}

impl<'a> TypestateCompositionProvider<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        discovery: WorkspaceCompositionDiscovery<'a>,
        execution_budget: SemanticExecutionBudget,
        composition_budget: crate::taint::compose::CompositionBudget,
        protocol: &'a crate::typestate::CompiledProtocol,
        bindings: &'a crate::typestate::TypestateBindingPlan,
        subject: &'a crate::typestate::BoundTypestateSubject,
        context: crate::typestate::TypestateBindingContext,
        max_retained_bytes: usize,
    ) -> Self {
        assert!(bindings.subject(subject.id()).is_some());
        let workspace = discovery.workspace();
        let discovery = Rc::new(discovery);
        let memo_budget = Rc::new(CompositionMemoBudget::new(max_retained_bytes));
        Self {
            discovery: Rc::clone(&discovery),
            execution_budget,
            composition_budget,
            max_callers: composition_budget.max_callers_per_procedure,
            attribution: workspace_memo_attribution(workspace),
            memo_budget: Rc::clone(&memo_budget),
            recursive_pending_used: Rc::new(Cell::new(false)),
            nested_execution_incomplete: Rc::new(Cell::new(false)),
            excluded_callers: Rc::new(RefCell::new(Vec::new())),
            ordered: CaptureScopedMemo::new(RefCell::new(
                crate::typestate::ordered::TypestateOrderedRelations::new(
                    workspace,
                    Rc::clone(&discovery),
                    protocol,
                    bindings,
                    subject.id(),
                    Rc::clone(&memo_budget),
                ),
            )),
            protocol,
            subject,
            bindings,
            context,
            local: ReplayingMemo::new(RefCell::new(HashMap::new())),
            dispatches: ReplayingMemo::new(RefCell::new(HashMap::new())),
            formal_entry: None,
            summaries: Rc::new(ReplayingMemo::new(RefCell::new(HashMap::new()))),
            pending_summaries: Rc::new(RefCell::new(HashSet::new())),
        }
    }

    fn transfer_subject(&self, subject: &'a crate::typestate::BoundTypestateSubject) -> Self {
        Self {
            discovery: Rc::clone(&self.discovery),
            execution_budget: self.execution_budget.clone(),
            composition_budget: self.composition_budget,
            max_callers: self.max_callers,
            attribution: self.attribution.clone(),
            memo_budget: Rc::clone(&self.memo_budget),
            recursive_pending_used: Rc::clone(&self.recursive_pending_used),
            nested_execution_incomplete: Rc::clone(&self.nested_execution_incomplete),
            excluded_callers: Rc::clone(&self.excluded_callers),
            ordered: CaptureScopedMemo::new(RefCell::new(
                crate::typestate::ordered::TypestateOrderedRelations::new(
                    self.discovery.workspace(),
                    Rc::clone(&self.discovery),
                    self.protocol,
                    self.bindings,
                    subject.id(),
                    Rc::clone(&self.memo_budget),
                ),
            )),
            protocol: self.protocol,
            subject,
            bindings: self.bindings,
            context: self.context.clone(),
            local: ReplayingMemo::new(RefCell::new(HashMap::new())),
            dispatches: ReplayingMemo::new(RefCell::new(HashMap::new())),
            formal_entry: None,
            // Subject-specific summaries cannot be shared across the copy edge.
            summaries: Rc::new(ReplayingMemo::new(RefCell::new(HashMap::new()))),
            pending_summaries: Rc::new(RefCell::new(HashSet::new())),
        }
    }

    pub fn recursive_pending_used(&self) -> bool {
        self.recursive_pending_used.get()
    }

    pub fn execution_observation<L: crate::taint::compose::ComposeLabels>(
        &self,
        outcome: &crate::taint::compose::SearchOutcome<L>,
    ) -> CompositionExecutionObservation {
        CompositionExecutionObservation {
            search_stopped: outcome.incomplete.iter().any(|reason| {
                matches!(
                    reason,
                    crate::taint::compose::Incompleteness::Cancelled
                        | crate::taint::compose::Incompleteness::Budget(_)
                )
            }),
            nested_summary_stopped: self.nested_execution_incomplete.get(),
            recursive_pending_used: self.recursive_pending_used(),
        }
    }

    fn callee_summary(
        &self,
        callee: &DurableProcedureKey,
        key: TypestateSummaryKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<TypestateSummary, SemanticProviderError> {
        let incomplete = || {
            vec![(
                crate::typestate::TypestateComposeFunction::incomplete(
                    crate::typestate::TypestateUncertainty::IncompleteAnalysis,
                ),
                HopQuality::UNCERTAIN,
            )]
        };
        if !self.pending_summaries.borrow_mut().insert(key.clone()) {
            self.recursive_pending_used.set(true);
            return Ok(TypestateSummary {
                reaches: incomplete(),
                complete: false,
            });
        }
        let result = self.summaries.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&key).cloned() {
                    return Ok(entry);
                }
                let operational_incomplete = Cell::new(false);
                let recursive_pending_before = Cell::new(false);
                let entry = capture.try_build_weighted(|| {
                    recursive_pending_before.set(self.recursive_pending_used.get());
                    let nested = Self {
                        discovery: Rc::clone(&self.discovery),
                        execution_budget: self.execution_budget.clone(),
                        composition_budget: self.composition_budget,
                        max_callers: self.max_callers,
                        attribution: self.attribution.clone(),
                        memo_budget: Rc::clone(&self.memo_budget),
                        recursive_pending_used: Rc::clone(&self.recursive_pending_used),
                        nested_execution_incomplete: Rc::clone(&self.nested_execution_incomplete),
                        excluded_callers: Rc::new(RefCell::new(Vec::new())),
                        ordered: CaptureScopedMemo::new(RefCell::new(
                            crate::typestate::ordered::TypestateOrderedRelations::new(
                                self.discovery.workspace(),
                                Rc::clone(&self.discovery),
                                self.protocol,
                                self.bindings,
                                self.subject.id(),
                                Rc::clone(&self.memo_budget),
                            ),
                        )),
                        protocol: self.protocol,
                        subject: self.subject,
                        bindings: self.bindings,
                        // A formal-entry summary describes its formal's referent, not
                        // a caller object. Never import caller-specific facts here;
                        // a nested step needing them stays Unknown at its handoff.
                        context: crate::typestate::TypestateBindingContext::root(),
                        local: ReplayingMemo::new(RefCell::new(HashMap::new())),
                        dispatches: ReplayingMemo::new(RefCell::new(HashMap::new())),
                        formal_entry: Some((callee.clone(), key.formal.clone())),
                        summaries: Rc::clone(&self.summaries),
                        pending_summaries: Rc::clone(&self.pending_summaries),
                    };
                    let site = match key.exit {
                        CallHandoffExit::Normal => ObjectAnchorSite::NormalExit,
                        CallHandoffExit::Exceptional => ObjectAnchorSite::ExceptionalExit,
                    };
                    let root = ObjectAnchor {
                        procedure: callee.clone(),
                        site,
                        role: ObjectAnchorRole::CurrentObject,
                        object: self.subject.object().clone(),
                    };
                    let outcome = crate::taint::compose::search_object_roots(
                        vec![root],
                        crate::typestate::TypestateComposeLabels::new(self.protocol, self.bindings),
                        &nested,
                        self.composition_budget,
                        request,
                    )
                    .map_err(|error| match error {
                        crate::taint::compose::ComposeError::SemanticProvider(error) => error,
                        other => SemanticProviderError::internal(other.to_string()),
                    })?;
                    let quality = HopQuality::from_uncertain(!outcome.incomplete.is_empty());
                    let mut reaches: Vec<_> = outcome
                        .object_reaches
                        .iter()
                        .filter(|reach| !outcome.functions.function(reach.function).is_absent())
                        .map(|reach| {
                            (
                                if quality.proven {
                                    outcome.functions.function(reach.function).clone()
                                } else {
                                    crate::typestate::TypestateComposeFunction::unproven_hop_loss()
                                        .then(outcome.functions.function(reach.function).clone())
                                },
                                reach.quality.conjoin(quality),
                            )
                        })
                        .collect();
                    let complete = outcome.incomplete.is_empty();
                    let stopped_incomplete = outcome.incomplete.iter().any(|reason| {
                        matches!(
                            reason,
                            crate::taint::compose::Incompleteness::Cancelled
                                | crate::taint::compose::Incompleteness::Budget(_)
                        )
                    });
                    operational_incomplete.set(stopped_incomplete);
                    if stopped_incomplete {
                        self.nested_execution_incomplete.set(true);
                    }
                    if reaches.is_empty() && !complete {
                        reaches = incomplete();
                    }
                    let summary = TypestateSummary { reaches, complete };
                    let weight = std::mem::size_of::<TypestateSummary>()
                        + summary.reaches.capacity()
                            * std::mem::size_of::<(
                                crate::typestate::TypestateComposeFunction,
                                HopQuality,
                            )>();
                    Ok::<_, SemanticProviderError>((summary, weight))
                })?;
                let operational_stop = request.stop_observed()
                    || operational_incomplete.get()
                    || self.recursive_pending_used.get()
                    || recursive_pending_before.get();
                if operational_stop {
                    self.nested_execution_incomplete.set(true);
                }
                Ok(admit_composition_entry(
                    memo,
                    &key,
                    entry,
                    &self.memo_budget,
                    operational_stop,
                ))
            },
        );
        self.pending_summaries.borrow_mut().remove(&key);
        Ok((*result?).clone())
    }

    fn resolve_alias_guard(
        &self,
        selected: AliasGuardCall<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::typestate::TypestateGuardResolution, SemanticProviderError> {
        use crate::typestate::TypestateGuardResolution as Resolution;
        let AliasGuardCall {
            guard,
            site: call,
            candidate,
            exit,
            dispatch,
            bindings_outcome,
            bindings,
        } = selected;
        let unresolved = || Resolution::Open(guard.clone());
        if guard.procedure() != &candidate.procedure
            || !crate::typestate::ordered::exact_selected_call_binding(
                dispatch,
                bindings_outcome,
                bindings,
                call,
            )
        {
            return Ok(unresolved());
        }
        let raw = project_call_handoffs(
            call,
            bindings,
            candidate,
            &HashSet::new(),
            CallObjectContinuity::Unknown,
        )
        .map_err(SemanticProviderError::internal)?;
        let actual_for = |formal: &PartialFlowPort| {
            let mut matches = candidate
                .arguments
                .iter()
                .enumerate()
                .filter(|(_, (_, bound))| bound == formal);
            let (index, (actual, _)) = matches.next()?;
            if matches.next().is_some()
                || !raw.iter().any(|handoff| {
                    handoff.argument_index == index
                        && handoff.exit == exit
                        && handoff.continuity == CallObjectContinuity::Reference
                        && handoff.quality.is_certain()
                })
            {
                return None;
            }
            Some(actual.clone())
        };
        let (Some(first), Some(second)) = (actual_for(guard.first()), actual_for(guard.second()))
        else {
            return Ok(unresolved());
        };
        let row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .expect("selected call has a semantic row");
        let (Some(first_value), Some(second_value)) = (
            call_input_value(row, &first),
            call_input_value(row, &second),
        ) else {
            return Ok(unresolved());
        };
        if self.formal_entry.is_some() {
            let (Some(first_ordinal), Some(second_ordinal)) = (
                crate::typestate::ordered::exact_parameter_origin(call.procedure(), first_value),
                crate::typestate::ordered::exact_parameter_origin(call.procedure(), second_value),
            ) else {
                return Ok(unresolved());
            };
            return Ok(if first_ordinal == second_ordinal {
                Resolution::Alias
            } else {
                Resolution::Keep(crate::typestate::TypestateAliasGuard::new(
                    call.procedure().durable_key(),
                    PartialFlowPort::Parameter {
                        ordinal: first_ordinal,
                    },
                    PartialFlowPort::Parameter {
                        ordinal: second_ordinal,
                    },
                ))
            });
        }
        Ok(
            match self.formal_pair_separation(
                AliasGuardCall {
                    guard,
                    site: call,
                    candidate,
                    exit,
                    dispatch,
                    bindings_outcome,
                    bindings,
                },
                request,
            )? {
                PairDecision::Separated(_) => Resolution::NoAlias,
                PairDecision::Alias => Resolution::Alias,
                PairDecision::MayAlias => Resolution::Keep(guard.clone()),
                PairDecision::Unresolved(Some(subject)) => {
                    let open = guard
                        .clone()
                        .with_candidate_member_subject(subject)
                        .with_selected_site(call.durable_key());
                    debug_assert_eq!(open.candidate_member_subject(), Some(self.subject.id()));
                    Resolution::Open(open)
                }
                PairDecision::Unresolved(None) => unresolved(),
            },
        )
    }

    fn formal_pair_separation(
        &self,
        selected: AliasGuardCall<'_>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<PairDecision, SemanticProviderError> {
        let AliasGuardCall {
            guard,
            site: call,
            candidate,
            exit,
            dispatch,
            bindings_outcome,
            bindings,
        } = selected;
        let unresolved = || PairDecision::Unresolved(None);
        if guard.procedure() != &candidate.procedure
            || !crate::typestate::ordered::exact_selected_call_binding(
                dispatch,
                bindings_outcome,
                bindings,
                call,
            )
        {
            return Ok(unresolved());
        }
        let raw = project_call_handoffs(
            call,
            bindings,
            candidate,
            &HashSet::new(),
            CallObjectContinuity::Unknown,
        )
        .map_err(SemanticProviderError::internal)?;
        let actual_for = |formal: &PartialFlowPort| {
            let mut matches = candidate
                .arguments
                .iter()
                .enumerate()
                .filter(|(_, (_, bound))| bound == formal);
            let (index, (actual, _)) = matches.next()?;
            if matches.next().is_some()
                || !raw.iter().any(|handoff| {
                    handoff.argument_index == index
                        && handoff.exit == exit
                        && handoff.continuity == CallObjectContinuity::Reference
                        && handoff.quality.is_certain()
                })
            {
                return None;
            }
            Some(actual.clone())
        };
        let (Some(first), Some(second)) = (actual_for(guard.first()), actual_for(guard.second()))
        else {
            return Ok(unresolved());
        };
        let row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .expect("selected call has a semantic row");
        let (Some(first_value), Some(second_value)) = (
            call_input_value(row, &first),
            call_input_value(row, &second),
        ) else {
            return Ok(unresolved());
        };
        let Some(point) = call.procedure().point_handle(row.point) else {
            return Ok(unresolved());
        };
        let oracle = self.discovery.workspace().semantic_oracle_provider();
        let observe = |value| {
            let value = call.procedure().value_handle(value)?;
            let at = ValueAtPoint::new(
                value.clone(),
                point.clone(),
                ObservationPhase::BeforeEffects,
                bindings.context().clone(),
            )
            .ok()?;
            let path =
                AccessPath::exact(AccessPathRoot::Value(value), Vec::new(), *oracle.limits())
                    .ok()?;
            let access = AccessPathAtPoint::new(
                path,
                point.clone(),
                ObservationPhase::BeforeEffects,
                bindings.context().clone(),
            )
            .ok()?;
            Some((at, access))
        };
        let (Some((first_value, first_path)), Some((second_value, second_path))) =
            (observe(first_value), observe(second_value))
        else {
            return Ok(unresolved());
        };
        let mut member = None;
        for (index, (value, path)) in [(&first_value, &first_path), (&second_value, &second_path)]
            .into_iter()
            .enumerate()
        {
            let pointees = oracle.pointees(value, request)?;
            let Some(objects) = pointees.available_value().map(|result| result.objects()) else {
                return Ok(PairDecision::Unresolved(member));
            };
            if index == 0
                && let Ok(Some(projected)) =
                    crate::analyzer::semantic::workspace_oracle::heap::rehome_object_at_point(
                        self.subject.object().clone(),
                        value,
                    )
                && contains_candidate(
                    &projected,
                    objects
                        .candidates()
                        .iter()
                        .map(|candidate| candidate.value()),
                )
            {
                member = Some(self.subject.id());
            }
            if !pointees.is_complete()
                || !objects.coverage().is_exhaustive()
                || objects.candidates().is_empty()
                || !objects
                    .candidates()
                    .iter()
                    .all(|candidate| candidate.is_proven_complete())
            {
                return Ok(PairDecision::Unresolved(member));
            }
            let locations_outcome = oracle.locations(path, request)?;
            let Some(locations) = locations_outcome
                .available_value()
                .map(|result| result.locations())
            else {
                return Ok(PairDecision::Unresolved(member));
            };
            if !locations_outcome.is_complete()
                || !locations.coverage().is_exhaustive()
                || locations.candidates().is_empty()
                || !locations
                    .candidates()
                    .iter()
                    .all(|candidate| candidate.is_proven_complete())
            {
                return Ok(PairDecision::Unresolved(member));
            }
        }
        let unresolved = || PairDecision::Unresolved(member);
        let alias_query = AliasQuery::new(first_path, second_path)
            .expect("both referent paths use the same call point and context");
        let alias = oracle.alias(&alias_query, request)?;
        let Some(answer) = alias.available_value().map(|result| result.answer()) else {
            return Ok(unresolved());
        };
        if !alias.is_complete() || !answer.is_proven_complete() {
            return Ok(unresolved());
        }
        if *answer.value() == AliasRelation::Disjoint {
            let (
                PartialFlowPort::Parameter {
                    ordinal: tracked_formal,
                },
                PartialFlowPort::Parameter {
                    ordinal: other_formal,
                },
            ) = (guard.first(), guard.second())
            else {
                return Ok(unresolved());
            };
            let mut saw_fresh_start = false;
            for seed in self.bindings.initial_seeds().iter().filter(|seed| {
                seed.subject() == self.subject.id() && seed.site().context() == &self.context
            }) {
                let start = match seed.site() {
                    crate::typestate::TypestateObservationSite::ProgramPoint { point, .. } => {
                        point.clone()
                    }
                    crate::typestate::TypestateObservationSite::CallSite {
                        call: seed_call,
                        ..
                    } => {
                        let Some(seed_row) =
                            seed_call.procedure().semantics().call_site(seed_call.id())
                        else {
                            return Ok(unresolved());
                        };
                        let Some(point) = seed_call.procedure().point_handle(seed_row.point) else {
                            return Ok(unresolved());
                        };
                        point
                    }
                };
                if start.procedure() != call.procedure() {
                    return Ok(unresolved());
                }
                saw_fresh_start = true;
                let Ok(publication_query) = FreshObjectPublicationQuery::new(
                    self.subject.object().clone(),
                    start,
                    point.clone(),
                    bindings.context().clone(),
                ) else {
                    return Ok(unresolved());
                };
                let publications = oracle.fresh_object_publications(&publication_query, request)?;
                let Some(result) = publications.available_value() else {
                    return Ok(unresolved());
                };
                if !publications.is_complete()
                    || result.publications().coverage() != CandidateCoverage::Exhaustive
                    || !result.publications().candidates().is_empty()
                {
                    return Ok(unresolved());
                }
            }
            if !saw_fresh_start {
                return Ok(unresolved());
            }
            let Some(targets) = dispatch.available_value() else {
                return Ok(unresolved());
            };
            let [target] = targets.candidates() else {
                return Ok(unresolved());
            };
            let certificate = oracle.formal_footprint_certificate(
                call,
                target.target(),
                bindings.context(),
                *tracked_formal as usize,
                *other_formal as usize,
                request,
            )?;
            return Ok(match certificate.verdict {
                crate::analyzer::semantic::workspace_oracle::FootprintVerdict::Proven => {
                    PairDecision::Separated(Box::new(FormalPairSeparation {
                        call: call.durable_key(),
                        candidate: candidate.procedure.clone(),
                        context: bindings.context().clone(),
                        first: *tracked_formal,
                        second: *other_formal,
                        subject: self.subject.id(),
                        exits: [CallHandoffExit::Normal, CallHandoffExit::Exceptional],
                    }))
                }
                crate::analyzer::semantic::workspace_oracle::FootprintVerdict::Unknown(_reason) => {
                    unresolved()
                }
            });
        }
        Ok(match answer.value() {
            AliasRelation::Disjoint => unreachable!("disjoint was handled above"),
            AliasRelation::MustAlias => PairDecision::Alias,
            AliasRelation::MayAlias => PairDecision::MayAlias,
        })
    }

    /// The tracked subject's terminal obligations, with no value carrier at
    /// a procedure exit. Keep binding IDs: two obligations may share an
    /// anchor while requiring different final states.
    pub fn terminal_roots(
        &self,
    ) -> Vec<(crate::typestate::TypestateTerminalBindingId, ObjectAnchor)> {
        let mut roots = Vec::new();
        for terminal in self.bindings.terminal_bindings().iter().filter(|terminal| {
            terminal.subject() == self.subject.id() && terminal.site().context() == &self.context
        }) {
            let expectation = self
                .protocol
                .terminal_expectation(terminal.expectation())
                .expect("terminal binding names a compiled expectation");
            let (procedure, site) = match terminal.site() {
                crate::typestate::TypestateObservationSite::ProgramPoint { point, .. } => {
                    let site = match expectation.on() {
                        crate::typestate::ProtocolTerminalObservationSpec::AnalysisRootExit {
                            kind: crate::typestate::ProtocolProcedureExitKind::Normal,
                        } => ObjectAnchorSite::NormalExit,
                        crate::typestate::ProtocolTerminalObservationSpec::AnalysisRootExit {
                            kind: crate::typestate::ProtocolProcedureExitKind::Exceptional,
                        } => ObjectAnchorSite::ExceptionalExit,
                        crate::typestate::ProtocolTerminalObservationSpec::Event { .. } => {
                            ObjectAnchorSite::ProgramPoint(point.id())
                        }
                    };
                    (point.procedure().durable_key(), site)
                }
                crate::typestate::TypestateObservationSite::CallSite { call, .. } => (
                    call.procedure().durable_key(),
                    ObjectAnchorSite::CallSite(call.id()),
                ),
            };
            let anchor = ObjectAnchor {
                procedure,
                site,
                role: typestate_object_role(terminal.role()),
                object: self.subject.object().clone(),
            };
            roots.push((terminal.id(), anchor));
        }
        roots
    }

    /// Project the search's retained object path into the witness format
    /// already used by policy findings. Event steps come from the path's
    /// label fold; call steps come from its retained handoff hops.
    pub fn witness_for_reach(
        &self,
        reach: &crate::taint::compose::ObjectReach<crate::typestate::TypestateComposeFact>,
        outcome: &crate::taint::compose::SearchOutcome<
            crate::typestate::TypestateComposeLabels<'_>,
        >,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::dataflow::SummaryWitness, SemanticProviderError> {
        use crate::analyzer::semantic::{ControlEdgeKind, IcfgEdgeKind};
        use crate::dataflow::{SummaryWitnessStepKind, WitnessReconstructionWork};
        let seed = reach
            .source
            .seed_point
            .clone()
            .expect("a typestate source has a seed point");
        let mut steps = vec![crate::taint::compose::composed_witness_step(
            SummaryWitnessStepKind::Seed,
            seed,
            None,
            crate::taint::compose::HopQuality::CERTAIN,
        )];
        for (hop, observation) in reach
            .hops
            .iter()
            .zip(crate::typestate::fold_object_reach(reach, outcome))
        {
            for event in observation.events {
                let binding = self
                    .bindings
                    .event_binding(event.binding)
                    .expect("retained label names a compiled event binding");
                let (point, origin) = match binding.site() {
                    crate::typestate::TypestateObservationSite::ProgramPoint { point, .. } => {
                        (point.clone(), None)
                    }
                    crate::typestate::TypestateObservationSite::CallSite { call, .. } => {
                        let site = call
                            .procedure()
                            .semantics()
                            .call_site(call.id())
                            .expect("a bound call belongs to its procedure");
                        (
                            call.procedure()
                                .point_handle(site.point)
                                .expect("a bound call point belongs to its procedure"),
                            Some(call.clone()),
                        )
                    }
                };
                steps.push(crate::taint::compose::composed_witness_step(
                    SummaryWitnessStepKind::Edge(IcfgEdgeKind::Intraprocedural(
                        ControlEdgeKind::Normal,
                    )),
                    point,
                    origin,
                    observation.quality,
                ));
            }
            if let crate::taint::compose::Hop::CallHandoff { call, exit, .. } = hop {
                let handle = self.discovery.locator_procedure(&call.0, request)?;
                let site = handle
                    .semantics()
                    .call_site(call.1)
                    .expect("a retained call belongs to its procedure");
                let point = handle
                    .point_handle(site.point)
                    .expect("a retained call point belongs to its procedure");
                let origin = handle
                    .resolve_durable_call(call)
                    .map_err(|error| self.discovery.refuse_locator(error))?
                    .expect("a retained call belongs to its procedure");
                let return_kind = match exit {
                    CallHandoffExit::Normal => IcfgEdgeKind::NormalReturn,
                    CallHandoffExit::Exceptional => IcfgEdgeKind::ExceptionalReturn,
                };
                for kind in [IcfgEdgeKind::Call, return_kind] {
                    steps.push(crate::taint::compose::composed_witness_step(
                        SummaryWitnessStepKind::Edge(kind),
                        point.clone(),
                        Some(origin.clone()),
                        hop.quality(),
                    ));
                }
            }
        }
        let emitted = steps.len();
        let retained_bytes = std::mem::size_of::<crate::dataflow::SummaryWitness>()
            .saturating_add(std::mem::size_of_val(steps.as_slice()));
        Ok(crate::dataflow::SummaryWitness::from_parts(
            steps,
            crate::taint::compose::composed_path_quality(reach.quality),
            None,
            0,
            false,
            retained_bytes,
            WitnessReconstructionWork::new(0, emitted),
            crate::analyzer::reuse_verdict::ReuseVerdict::Content,
        ))
    }

    fn locate_admitted_relations(
        &self,
        path: &mut crate::typestate::ComposedTerminalPath,
        subject: crate::typestate::TypestateSubjectId,
        definitive: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), SemanticProviderError> {
        if !path.admitted(subject, definitive) {
            return Ok(());
        }
        let mut sites = Vec::new();
        for event in path.first_unproven.iter() {
            let crate::typestate::FirstUnprovenEvent::Relation(relation) = event else {
                continue;
            };
            if relation.subject() != subject
                || sites
                    .iter()
                    .filter(|(kind, _)| kind == &relation.kind())
                    .count()
                    >= crate::typestate::MAX_TYPESTATE_WITNESSES_PER_FINDING
            {
                continue;
            }
            let key = relation.site();
            let procedure = self.discovery.locator_procedure(&key.0, request)?;
            let call = procedure
                .resolve_durable_call(key)
                .map_err(|error| self.discovery.refuse_locator(error))?
                .expect("retained relation names a call");
            let site = call
                .locator()
                .expect("retained relation call has source mapping")
                .clone();
            let entry = (relation.kind(), site);
            if !sites.contains(&entry) {
                sites.push(entry);
            }
        }
        path.relation_sites = sites.into_boxed_slice();
        Ok(())
    }

    /// Collect event and terminal findings from one selected subject's object search.
    pub fn composed_findings(
        &self,
        outcome: &crate::taint::compose::SearchOutcome<
            crate::typestate::TypestateComposeLabels<'_>,
        >,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Vec<crate::typestate::TypestateFinding>, bool), SemanticProviderError> {
        let mut findings = Vec::new();
        let mut admission_complete = true;
        for (binding_id, anchor) in self.terminal_roots() {
            let mut paths = Vec::new();
            let mut complete = outcome.incomplete.is_empty();
            for reach in outcome
                .object_reaches
                .iter()
                .filter(|reach| reach.root == anchor)
            {
                complete &= reach.quality.is_certain();
                let reached = outcome
                    .functions
                    .labels()
                    .apply_with_grouped_first_unproven(
                        outcome.functions.function(reach.function),
                        &reach.source.fact,
                    );
                let witness = self.witness_for_reach(reach, outcome, request)?;
                paths.extend(reached.into_iter().map(|(fact, first_unproven)| {
                    crate::typestate::ComposedTerminalPath {
                        fact,
                        first_unproven,
                        quality: reach.quality,
                        witness: witness.clone(),
                        relation_sites: Box::new([]),
                    }
                }));
            }
            let binding = self
                .bindings
                .terminal_binding(binding_id)
                .expect("compiled terminal");
            let binding_definitive = binding.quality().is_definitive()
                && self
                    .bindings
                    .subject(binding.subject())
                    .is_some_and(|subject| subject.quality().is_definitive());
            complete &= paths.iter().all(|path| {
                let state = path
                    .fact
                    .state_observation()
                    .map(|(_, state, _, _)| state)
                    .or_else(|| path.fact.terminal_observation().map(|(_, state)| state));
                let expectation = self
                    .protocol
                    .terminal_expectation(binding.expectation())
                    .expect("compiled expectation");
                state.is_none_or(|state| {
                    expectation.expected_states().binary_search(&state).is_ok()
                        || path.all_admitted(binding.subject(), binding_definitive)
                })
            });
            admission_complete &= complete;
            for path in &mut paths {
                self.locate_admitted_relations(
                    path,
                    binding.subject(),
                    binding_definitive,
                    request,
                )?;
            }
            if let Some(finding) = crate::typestate::composed_terminal_finding(
                self.protocol,
                self.bindings,
                binding_id,
                &paths,
                complete,
            ) {
                findings.push(finding);
            }
        }
        let mut violations: HashMap<
            crate::typestate::TypestateViolation,
            Vec<crate::typestate::ComposedTerminalPath>,
        > = HashMap::new();
        let mut non_violations = HashSet::new();
        for reach in &outcome.object_reaches {
            let reached = outcome
                .functions
                .labels()
                .apply_with_grouped_first_unproven(
                    outcome.functions.function(reach.function),
                    &reach.source.fact,
                );
            let witness = self.witness_for_reach(reach, outcome, request)?;
            for (fact, first_unproven) in reached {
                if let Some(violation) = fact.violation() {
                    violations.entry(violation).or_default().push(
                        crate::typestate::ComposedTerminalPath {
                            fact,
                            first_unproven,
                            quality: reach.quality,
                            witness: witness.clone(),
                            relation_sites: Box::new([]),
                        },
                    );
                }
                if let Some(binding) = fact.non_violation_binding() {
                    non_violations.insert(binding);
                }
            }
        }
        let competing_bindings = violations
            .keys()
            .map(|violation| violation.event_binding())
            .collect::<Vec<_>>();
        for (violation, mut paths) in violations {
            let binding = self
                .bindings
                .event_binding(violation.event_binding())
                .expect("compiled event");
            let definitive = binding.quality().is_definitive()
                && self
                    .bindings
                    .subject(binding.subject())
                    .is_some_and(|subject| subject.quality().is_definitive());
            for path in &mut paths {
                self.locate_admitted_relations(path, binding.subject(), definitive, request)?;
            }
            let has_competing = non_violations.contains(&violation.event_binding())
                || competing_bindings
                    .iter()
                    .filter(|binding| **binding == violation.event_binding())
                    .count()
                    > 1;
            let binding = self
                .bindings
                .event_binding(violation.event_binding())
                .expect("compiled event");
            let binding_definitive = binding.quality().is_definitive()
                && self
                    .bindings
                    .subject(binding.subject())
                    .is_some_and(|subject| subject.quality().is_definitive());
            let complete = outcome.incomplete.is_empty()
                && paths.iter().all(|path| {
                    path.quality.is_certain()
                        && path.all_admitted(binding.subject(), binding_definitive)
                });
            admission_complete &= complete;
            if let Some(finding) = crate::typestate::composed_error_finding(
                self.protocol,
                self.bindings,
                violation,
                &paths,
                complete,
                has_competing,
            ) {
                findings.push(finding);
            }
        }
        findings
            .sort_by(|left, right| (left.site(), left.kind()).cmp(&(right.site(), right.kind())));
        Ok((findings, admission_complete))
    }
}

impl CallModelSource for TypestateCompositionProvider<'_> {
    type Error = SemanticProviderError;
    type Function = crate::typestate::TypestateComposeFunction;

    fn dispatch_model(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
        _absent_variants: &[PartialFlowPort],
    ) -> Result<CallModelDecision<Self::Function>, Self::Error> {
        TypestateCallModels.dispatch_model(call, answer, _absent_variants)
    }

    fn covers_caller_candidate(
        &self,
        call: &CallSiteHandle,
        answer: &SemanticOutcome<DispatchResult>,
    ) -> Result<bool, Self::Error> {
        TypestateCallModels.covers_caller_candidate(call, answer)
    }
}

impl LocalOpennessClient<WorkspaceCompositionDiscovery<'_>> for TypestateCompositionProvider<'_> {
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
        openness_sweep(
            self.discovery.as_ref(),
            handle,
            &self.execution_budget,
            request,
        )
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

impl crate::taint::compose::CompositionProvider for TypestateCompositionProvider<'_> {
    fn semantic_provider_error(&self, error: &Self::Error) -> Option<SemanticProviderError> {
        Some(error.clone())
    }
    type Error = SemanticProviderError;
    type Fact = crate::typestate::TypestateComposeFact;
    type Function = crate::typestate::TypestateComposeFunction;

    fn static_loads(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<crate::taint::compose::StaticLoadInventory, Self::Error> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        static_load_inventory(&handle, self.discovery.as_ref(), request)
    }

    fn acquisition_refusal(
        &self,
        error: &Self::Error,
    ) -> Option<crate::analyzer::semantic::CandidateLocatorRefusal> {
        self.discovery.locator_refusal(error)
    }

    fn object_relation(
        &self,
        procedure: &DurableProcedureKey,
        at: &crate::taint::compose::Endpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<ObjectRelation<Self::Fact, Self::Function>, Self::Error> {
        let mut relation = ObjectRelation::none();
        if let crate::taint::compose::Endpoint::Object(anchor) = at {
            if &anchor.procedure != procedure {
                return Ok(relation);
            }
            if &anchor.object != self.subject.object() {
                let Some(subject) = self.bindings.subjects().iter().find(|subject| {
                    subject.object() == &anchor.object
                        && subject.key().class() == self.subject.key().class()
                }) else {
                    return Ok(relation);
                };
                // One delegation, not a graph walk: this provider has exactly
                // the requested object, so the delegated branch cannot recur.
                return self
                    .transfer_subject(subject)
                    .object_relation(procedure, at, request);
            }
        }
        if let (
            AccessPathRoot::CallResult(origin),
            crate::taint::compose::Endpoint::Port(PartialFlowPort::CallThrown { call }),
        ) = (self.subject.object().identity(), at)
            && origin.call().procedure().durable_key() == *procedure
            && origin.call().id() == *call
        {
            // The acquired object exists only on this call's normal arm.
            // Its exceptional arm has neither an object source nor a handoff.
            relation.cross_call = false;
            return Ok(relation);
        }
        let handle = self.discovery.selected_procedure(procedure, request)?;
        relation.complete = self
            .discovery
            .workspace()
            .has_complete_semantic_ir_rows(handle.artifact().key())?;
        if let Some((callee, formal)) = &self.formal_entry
            && callee == procedure
        {
            let predecessor = crate::taint::compose::Endpoint::Port(formal.clone());
            if &predecessor == at {
                relation.sources.push(ExecutionSource {
                    identity: self
                        .subject
                        .key()
                        .public_canonical_rendering()
                        .into_boxed_str(),
                    fact: crate::typestate::TypestateComposeFact::formal_entry(
                        self.bindings,
                        self.subject.id(),
                        self.protocol.initial_state(),
                    ),
                    provenance: format!("typestate formal entry {formal:?}").into(),
                    seed_point: Some(
                        handle
                            .point_handle(handle.semantics().entry_point())
                            .expect("a formal entry belongs to its procedure"),
                    ),
                });
            } else if let Some((function, quality)) =
                self.ordered.read(&self.attribution.capability(), |memo| {
                    memo.borrow_mut().object_segment(
                        &handle,
                        &self.context,
                        self.formal_entry.as_ref().map(|(_, port)| port),
                        (&predecessor, at),
                        None,
                        request,
                    )
                })?
            {
                relation.predecessors.push(ObjectPredecessor {
                    from: predecessor,
                    function,
                    quality,
                });
            }
        }
        for transfer in self
            .bindings
            .state_transfers_to(self.subject.id())
            .filter(|transfer| {
                self.formal_entry.is_none()
                    && transfer.source.is_some()
                    && transfer.source != Some(transfer.result)
                    && transfer.call.procedure().durable_key() == *procedure
            })
        {
            let call = handle
                .semantics()
                .call_site(transfer.call.id())
                .expect("transfer call exists");
            let Some(point) = call.normal_continuation.target() else {
                continue;
            };
            let predecessor = crate::taint::compose::Endpoint::Object(Box::new(ObjectAnchor {
                procedure: procedure.clone(),
                site: ObjectAnchorSite::ProgramPoint(point),
                role: ObjectAnchorRole::CurrentObject,
                object: self.subject.object().clone(),
            }));
            if &predecessor == at {
                if let Some(source) = transfer.source {
                    let source = self
                        .bindings
                        .subject(source)
                        .expect("transfer source exists");
                    let (function, quality) =
                        self.ordered.read(&self.attribution.capability(), |memo| {
                            memo.borrow().transfer_function(
                                source.id(),
                                &transfer.call,
                                &self.context,
                            )
                        });
                    relation.predecessors.push(ObjectPredecessor {
                        from: crate::taint::compose::Endpoint::Object(Box::new(ObjectAnchor {
                            procedure: procedure.clone(),
                            site: ObjectAnchorSite::ProgramPoint(call.point),
                            role: ObjectAnchorRole::CurrentObject,
                            object: source.object().clone(),
                        })),
                        function,
                        quality,
                    });
                }
                relation.cross_call = false;
            } else if let Some((function, quality)) =
                self.ordered.read(&self.attribution.capability(), |memo| {
                    memo.borrow_mut().object_segment_after_start(
                        &handle,
                        &self.context,
                        None,
                        (&predecessor, at),
                        None,
                        request,
                    )
                })?
            {
                relation.predecessors.push(ObjectPredecessor {
                    from: predecessor,
                    function,
                    quality,
                });
            }
        }
        for seed in self.bindings.initial_seeds().iter().filter(|seed| {
            self.formal_entry.is_none()
                && seed.subject() == self.subject.id()
                && seed.site().context() == &self.context
        }) {
            let (site, seed_procedure) = match seed.site() {
                crate::typestate::TypestateObservationSite::ProgramPoint { point, .. } => (
                    ObjectAnchorSite::ProgramPoint(point.id()),
                    point.procedure().durable_key(),
                ),
                crate::typestate::TypestateObservationSite::CallSite { call, .. } => (
                    ObjectAnchorSite::CallSite(call.id()),
                    call.procedure().durable_key(),
                ),
            };
            if &seed_procedure != procedure {
                continue;
            }
            // Conditional seeds are attached to the control edge's source;
            // the ordered relation enters only through that exact edge.
            let site = seed.activation_edge().map_or(site, |edge| {
                let row = edge
                    .procedure()
                    .semantics()
                    .control_edge(edge.id())
                    .expect("validated control-edge activation resolves");
                ObjectAnchorSite::ProgramPoint(row.source_point)
            });
            let predecessor = crate::taint::compose::Endpoint::Object(Box::new(ObjectAnchor {
                procedure: procedure.clone(),
                site,
                role: typestate_object_role(seed.role()),
                object: self.subject.object().clone(),
            }));
            if &predecessor == at {
                relation.sources.push(ExecutionSource {
                    identity: self
                        .subject
                        .key()
                        .public_canonical_rendering()
                        .into_boxed_str(),
                    fact: crate::typestate::TypestateComposeFact::from_initial_seed(
                        self.bindings,
                        seed,
                    ),
                    provenance: format!("typestate initial seed {:?}", seed.site().identity())
                        .into(),
                    // ICFG starts its typestate witness at the procedure's
                    // zero-fact seed, not at this bound initial state's site.
                    seed_point: Some(
                        handle
                            .point_handle(handle.semantics().entry_point())
                            .expect("a bound seed procedure has an entry point"),
                    ),
                });
            } else if let Some((function, quality)) =
                self.ordered.read(&self.attribution.capability(), |memo| {
                    memo.borrow_mut().object_segment(
                        &handle,
                        &self.context,
                        self.formal_entry.as_ref().map(|(_, port)| port),
                        (&predecessor, at),
                        seed.activation_edge(),
                        request,
                    )
                })?
            {
                // The initial seed reaches this continuation directly, so
                // the object starts here and has no pre-call state to follow.
                if matches!(
                    at,
                    crate::taint::compose::Endpoint::Port(
                        PartialFlowPort::CallResult { .. } | PartialFlowPort::CallThrown { .. }
                    )
                ) {
                    relation.cross_call = false;
                }
                relation.predecessors.push(ObjectPredecessor {
                    from: predecessor,
                    function,
                    quality,
                });
            }
        }
        for call in handle.semantics().call_sites() {
            for port in [
                (
                    call.normal_continuation.target(),
                    PartialFlowPort::CallResult {
                        call: call.id,
                        ordinal: None,
                    },
                ),
                (
                    call.exceptional_continuation.target(),
                    PartialFlowPort::CallThrown { call: call.id },
                ),
            ] {
                if port.0.is_none() {
                    continue;
                }
                // A seed at the continuation point already observes this
                // call's result. The reverse edge back into that same port
                // would form a zero-length cycle with the seed-to-port edge.
                if matches!(at, crate::taint::compose::Endpoint::Object(anchor)
                    if anchor.site == ObjectAnchorSite::CallSite(call.id)
                        || matches!(anchor.site, ObjectAnchorSite::ProgramPoint(point)
                            if Some(point) == port.0))
                {
                    continue;
                }
                let predecessor = crate::taint::compose::Endpoint::Port(port.1);
                if &predecessor == at {
                    continue;
                }
                if let Some((function, quality)) =
                    self.ordered.read(&self.attribution.capability(), |memo| {
                        memo.borrow_mut().object_segment(
                            &handle,
                            &self.context,
                            self.formal_entry.as_ref().map(|(_, port)| port),
                            (&predecessor, at),
                            None,
                            request,
                        )
                    })?
                {
                    relation.predecessors.push(ObjectPredecessor {
                        from: predecessor,
                        function,
                        quality,
                    });
                }
            }
        }
        Ok(relation)
    }

    fn partial_flows(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Arc<ProcedurePartialFlows>, Self::Error> {
        let memo_key = self
            .discovery
            .selected_procedure(procedure, request)?
            .exact_identity();
        let flows = self.local.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&memo_key).cloned() {
                    return Ok(entry);
                }
                let entry = capture.try_build_weighted(|| {
                let selected = self.discovery.selected_procedure_and_flows(procedure, request)?;
                let handle = selected.procedure;
                let mut flows = selected.flows;
                for exit in [
                    PartialFlowPort::NormalReturn,
                    PartialFlowPort::ExceptionalReturn,
                ] {
                    let has_exit = handle.semantics().points().iter().any(|point| {
                        point.events.iter().any(|event| match exit {
                            PartialFlowPort::NormalReturn => matches!(
                                event.effect,
                                crate::analyzer::semantic::SemanticEffect::NormalExit
                            ),
                            PartialFlowPort::ExceptionalReturn => matches!(
                                event.effect,
                                crate::analyzer::semantic::SemanticEffect::ExceptionalExit
                            ),
                            _ => unreachable!("the exit list contains only procedure exits"),
                        })
                    });
                    if has_exit && !flows.ports.contains(&exit) {
                        flows.ports.push(exit);
                    }
                }
                for call in handle.semantics().call_sites() {
                    for continuation in [
                        (
                            call.normal_continuation.target(),
                            PartialFlowPort::CallResult {
                                call: call.id,
                                ordinal: None,
                            },
                        ),
                        (
                            call.exceptional_continuation.target(),
                            PartialFlowPort::CallThrown { call: call.id },
                        ),
                    ] {
                        if continuation.0.is_none() {
                            continue;
                        }
                        let source = if let Some(index) =
                            flows.ports.iter().position(|port| port == &continuation.1)
                        {
                            crate::analyzer::semantic::partial_flow::ports::PortId::try_from_index(index)
                                .expect("a procedure's port count fits u32")
                        } else {
                            let id =
                                crate::analyzer::semantic::partial_flow::ports::PortId::try_from_index(
                                    flows.ports.len(),
                                )
                                .expect("a procedure's port count fits u32");
                            flows.ports.push(continuation.1.clone());
                            id
                        };
                        let targets: Vec<_> = flows
                            .ports
                            .iter()
                            .enumerate()
                            .filter(|(_, port)| {
                                matches!(
                                    port,
                                    PartialFlowPort::CallReceiver { .. }
                                        | PartialFlowPort::CallArgument { .. }
                                        | PartialFlowPort::NormalReturn
                                        | PartialFlowPort::ExceptionalReturn
                                )
                            })
                            .map(|(index, port)| (index, port.clone()))
                            .collect();
                        for (index, target) in targets {
                            if self.ordered.read(&self.attribution.capability(), |memo| {
                                memo.borrow_mut()
                                    .locally_reaches(&handle, &continuation.1, &target)
                            })? {
                                let target_exact = match &target {
                                    PartialFlowPort::CallReceiver { call }
                                    | PartialFlowPort::CallArgument { call, .. } => {
                                        let site = handle
                                            .semantics()
                                            .call_site(*call)
                                            .expect("a call port names its procedure's call");
                                        let value = call_input_value(site, &target)
                                            .expect("a call input has a value");
                                        let query = ValueAtPoint::new(
                                            handle
                                                .value_handle(value)
                                                .expect("a call value belongs to its procedure"),
                                            handle
                                                .point_handle(site.point)
                                                .expect("a call point belongs to its procedure"),
                                            ObservationPhase::BeforeEffects,
                                            self.context.runtime().clone(),
                                        )
                                        .map_err(|error| {
                                            SemanticProviderError::internal(error.to_string())
                                        })?;
                                        let outcome = self
                                            .discovery
                                            .workspace()
                                            .semantic_oracle_provider()
                                            .pointees(&query, request)?;
                                        outcome.is_complete() && outcome.available_value().is_some_and(|points| {
                                            points.objects().coverage().is_exhaustive()
                                                && matches!(points.objects().candidates(), [object]
                                                    if object.is_proven_complete() && object.value() == self.subject.object())
                                        }) && self.subject.quality().is_definitive()
                                    }
                                    PartialFlowPort::NormalReturn | PartialFlowPort::ExceptionalReturn => {
                                        true
                                    }
                                    _ => false,
                                };
                                let target =
                                    crate::analyzer::semantic::partial_flow::ports::PortId::try_from_index(
                                        index,
                                    )
                                    .expect("a procedure's port count fits u32");
                                flows
                                    .flows
                                    .push(crate::analyzer::semantic::partial_flow::PartialFlow {
                                        from: source,
                                        to: target,
                                        uncertain: !target_exact,
                                        crossed: vec![Vec::new().into_boxed_slice()].into_boxed_slice(),
                                    });
                            }
                        }
                    }
                }
                    let weight = partial_flows_weight(&flows);
                    Ok::<_, SemanticProviderError>((Arc::new(flows), weight))
                })?;
                let operational_stop = request.stop_observed()
                    || entry.value().outcome == PartialFlowOutcome::ExceededBudget;
                Ok(admit_composition_entry(
                    memo, &memo_key, entry, &self.memo_budget, operational_stop,
                ))
            },
        )?;
        Ok(Arc::clone(&flows))
    }

    fn interior_flows(
        &self,
        procedure: &DurableProcedureKey,
        _seeds: &[InteriorSeed],
        _observations: &[InteriorObservation],
        _witnesses: bool,
        request: &mut SemanticRequest<'_>,
    ) -> Result<InteriorFlows, Self::Error> {
        let handle = self.discovery.selected_procedure(procedure, request)?;
        Ok(incomplete_interior(
            handle,
            "object roots use ordered semantic IR, not value-flow interior",
        ))
    }

    fn dispatch(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Dispatch, Option<CallModel<Self::Function>>), Self::Error> {
        let memo_key = (
            self.discovery
                .locator_procedure(&call.0, request)?
                .exact_identity(),
            call.1,
        );
        let answer = self.dispatches.read(
            &self.attribution.capability(),
            |memo, capture| -> Result<_, SemanticProviderError> {
                if let Some(entry) = memo.borrow().get(&memo_key).cloned() {
                    return Ok(entry);
                }
                let entry = capture.try_build_weighted(|| {
                    let raw = self.discovery.dispatch(call, request)?;
                    let answer =
                        dispatch_from_structure(self.discovery.as_ref(), self, raw, request)?
                            .dispatch;
                    let weight = dispatch_weight(&answer);
                    Ok::<_, SemanticProviderError>((answer, weight))
                })?;
                Ok(admit_composition_entry(
                    memo,
                    &memo_key,
                    entry,
                    &self.memo_budget,
                    request.stop_observed(),
                ))
            },
        )?;
        // Typestate composition replaces no call with a model.
        Ok(((*answer).clone(), None))
    }

    fn callers(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Callers, Self::Error> {
        CallStructureProvider::callers(
            self.discovery.as_ref(),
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
        CallStructureProvider::lexical_parent(self.discovery.as_ref(), procedure, request)
    }

    fn certified_object_origin(
        &self,
        root: &ObjectAnchor,
        call: &DurableCallSiteKey,
        port: &PartialFlowPort,
        gap: &ExternalBodyUnavailableGap,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<()>, Self::Error> {
        use crate::analyzer::semantic::{
            AbstractObjectIdentity, EvidenceCompleteness, ObjectCardinality,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::CompiledSummaryOutput;

        let PartialFlowPort::CallResult {
            call: port_call,
            ordinal,
        } = port
        else {
            return Ok(None);
        };
        if *port_call != call.1
            || root.procedure != call.0
            || root.object != *self.subject.object()
            || root.object.cardinality() != ObjectCardinality::Unknown
            || self.context.runtime().was_truncated()
            || request.stop_observed()
        {
            return Ok(None);
        }
        let AbstractObjectIdentity::Value(object_value) = root.object.identity() else {
            return Ok(None);
        };
        let handle = self.discovery.locator_procedure(&call.0, request)?;
        let Some(call_handle) = handle
            .resolve_durable_call(call)
            .map_err(|error| self.discovery.refuse_locator(error))?
        else {
            return Ok(None);
        };
        let Some(row) = handle.semantics().call_site(call.1) else {
            return Ok(None);
        };
        let ControlContinuation::Target(normal_point) = row.normal_continuation else {
            return Ok(None);
        };
        // The source must be this call's actual normal continuation seed.
        if !self.bindings.initial_seeds().iter().any(|seed| {
            seed.subject() == self.subject.id()
                && seed.site().context() == &self.context
                && matches!(seed.site(), crate::typestate::TypestateObservationSite::ProgramPoint { point, .. }
                    if point.procedure().durable_key() == call.0 && point.id() == normal_point)
        }) {
            return Ok(None);
        }
        let Some(result_id) = row
            .normal_result_values()
            .nth(ordinal.unwrap_or(0) as usize)
        else {
            return Ok(None);
        };
        if object_value.procedure().durable_key() != call.0 || object_value.id() != result_id {
            return Ok(None);
        }
        let Some(result) = handle.value_handle(result_id) else {
            return Ok(None);
        };
        let Some(origin) = self.discovery.modeled_fresh_call_result_origin(
            &call_handle,
            &result,
            self.context.runtime(),
            request,
        )?
        else {
            return Ok(None);
        };
        if !origin.proves_complete_fresh_result()
            || origin.call != call_handle
            || origin.result != result
            || origin.caller_context != *self.context.runtime()
            || !gap.matches_origin_target(&origin.target)
            || ordinal.unwrap_or(0) != origin.ordinal
            || !origin.dispatch.is_complete()
        {
            return Ok(None);
        }
        let Some(raw) = origin.dispatch.available_value() else {
            return Ok(None);
        };
        if raw.coverage() != CandidateCoverage::Exhaustive {
            return Ok(None);
        }
        let [boundary] = raw.boundaries() else {
            return Ok(None);
        };
        if boundary.proof != ProofStatus::Proven
            || !matches!(boundary.completeness, EvidenceCompleteness::Partial(_))
            || boundary.partial_cause
                != Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::ExternalBodyUnavailable)
            || boundary.unmaterialized_external_target() != Some(&gap.target)
        {
            return Ok(None);
        }
        let summary = &origin.summary.record;
        if !summary.ordinary_heap_unchanged
            || !summary.no_concurrency_effects
            || summary.normal_continuation_absent
            || !summary.concurrency_effects.is_empty()
            || !summary.returned_callables.is_empty()
            || !summary.conditional_indirect_writes.is_empty()
            || summary
                .transfers
                .iter()
                .any(|transfer| match &transfer.output {
                    CompiledSummaryOutput::NormalReturn { .. } => origin.ordinal == 0,
                    CompiledSummaryOutput::IndexedNormalReturn { ordinal, .. } => {
                        *ordinal == origin.ordinal
                    }
                    CompiledSummaryOutput::Heap { .. }
                    | CompiledSummaryOutput::Capture { .. }
                    | CompiledSummaryOutput::Receiver { .. } => true,
                    CompiledSummaryOutput::ExceptionalReturn { .. } => false,
                })
        {
            return Ok(None);
        }
        Ok(Some(()))
    }

    fn unmodeled_call_behavior(&self) -> crate::dataflow::UnmodeledCallBehavior {
        crate::dataflow::UnmodeledCallBehavior::RequireModel
    }

    fn fallback_ports(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<FallbackPorts, Self::Error> {
        let handle = self.discovery.locator_procedure(&call.0, request)?;
        let site = handle
            .semantics()
            .call_site(call.1)
            .expect("a selected call belongs to its procedure");
        Ok(fallback_ports(site))
    }

    fn authored_models(&self) -> Vec<Box<[crate::value_flow::AuthoredArmClosure]>> {
        Vec::new()
    }

    fn missing_return_openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        brokk_bifrost_flow_lib::composition::missing_return_openness(
            self.discovery.as_ref(),
            self,
            procedure,
            request,
        )
    }

    fn openness(
        &self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Openness, Self::Error> {
        decide_openness(self.discovery.as_ref(), self, procedure, request)
    }

    fn endpoints(
        &self,
        _procedure: &DurableProcedureKey,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<ProcedureEndpoints<Self::Fact, Self::Function>, Self::Error> {
        Ok(ProcedureEndpoints::none())
    }

    fn source_evidence(
        &self,
        _source: &crate::taint::compose::BoundSource<Self::Fact>,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<HopQuality, Self::Error> {
        Ok(HopQuality::CERTAIN)
    }

    fn may_share_call_storage(
        &self,
        _procedure: &ProcedureHandle,
        _call: CallSiteId,
        _request: &mut SemanticRequest<'_>,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    fn local_function(
        &self,
        procedure: &DurableProcedureKey,
        from: &crate::taint::compose::Endpoint,
        to: &crate::taint::compose::Endpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(Self::Function, HopQuality)>, Self::Error> {
        let (
            crate::taint::compose::Endpoint::Port(from),
            crate::taint::compose::Endpoint::Port(to),
        ) = (from, to)
        else {
            return Ok(None);
        };
        let handle = self.discovery.selected_procedure(procedure, request)?;
        self.ordered
            .read(&self.attribution.capability(), |memo| {
                memo.borrow_mut()
                    .between_ports(&handle, &self.context, from, to, request)
            })
            .map(Some)
    }

    fn unproven_object_continuations(
        &self,
        call: &DurableCallSiteKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Vec<crate::taint::compose::ObjectPredecessor<Self::Function>>, Self::Error> {
        let procedure = self.discovery.locator_procedure(&call.0, request)?;
        let site = procedure
            .semantics()
            .call_sites()
            .iter()
            .find(|site| site.id == call.1)
            .expect("call belongs to procedure");
        let call_handle = procedure
            .resolve_durable_call(call)
            .map_err(|error| self.discovery.refuse_locator(error))?
            .expect("call belongs to procedure");
        let answer = self.discovery.resolve_call(&call_handle, request)?;
        let conversion =
            self.discovery
                .call_conversion_may_run_user_code(&call_handle, &answer, request)?;
        // The check charges discovery work even on memo hits, so an
        // interrupted check must stop the search, as the dispatch projection
        // does, rather than read as "no conversion" and drop this path.
        self.discovery
            .require_outcome(&conversion, "argument conversion effects")?;
        let conversion_open = conversion.available_value().copied().unwrap_or(true);
        let unresolved = answer
            .available_value()
            .is_none_or(|dispatch| dispatch.candidates().is_empty());
        if !conversion_open && !unresolved {
            return Ok(Vec::new());
        }
        let mut continuations = Vec::new();
        for (ordinal, argument) in site.arguments.iter().enumerate() {
            let continuity = crate::typestate::ordered::call_actual_continuity(
                self.discovery.workspace(),
                crate::typestate::ordered::MoveBindingQuery {
                    discovery: self.discovery.as_ref(),
                    procedure: &procedure,
                    call: site,
                    context: self.context.runtime(),
                    subject: self.subject,
                    tracked_formal: self.formal_entry.as_ref().map(|(_, port)| port),
                    actual: argument.value,
                },
                request,
            )?;
            if continuity == crate::typestate::ordered::CallActualContinuity::Exact {
                let port = PartialFlowPort::CallArgument {
                    call: call.1,
                    ordinal: u32::try_from(ordinal).expect("argument ordinal fits u32"),
                };
                let continuation = PartialFlowPort::CallResult {
                    call: call.1,
                    ordinal: None,
                };
                let relation = if conversion_open && !unresolved {
                    crate::typestate::FirstUnprovenRelation::UnprovenConversion {
                        call: Box::new(call.clone()),
                        argument: port.clone(),
                        continuation,
                        subject: self.subject.id(),
                    }
                } else {
                    crate::typestate::FirstUnprovenRelation::UnresolvedCall {
                        call: Box::new(call.clone()),
                        argument: port.clone(),
                        continuation,
                        subject: self.subject.id(),
                    }
                };
                continuations.push(crate::taint::compose::ObjectPredecessor {
                    from: crate::taint::compose::Endpoint::Port(port),
                    function: crate::typestate::TypestateComposeFunction::first_unproven(relation),
                    quality: HopQuality::UNCERTAIN,
                });
            }
        }
        Ok(continuations)
    }

    fn call_handoffs(
        &self,
        call: &DurableCallSiteKey,
        candidate: &ComposeCandidate,
        exit: CallHandoffExit,
        request: &mut SemanticRequest<'_>,
    ) -> Result<CallHandoffInventory<Self::Function>, Self::Error> {
        let handle = self.discovery.locator_procedure(&call.0, request)?;
        let site = handle
            .resolve_durable_call(call)
            .map_err(|error| self.discovery.refuse_locator(error))?
            .expect("a selected call belongs to its procedure");
        let answer = self.discovery.resolve_call(&site, request)?;
        let Some(target) = answer.available_value().and_then(|dispatch| {
            dispatch
                .candidates()
                .iter()
                .find(|target| target.target().durable_key() == candidate.procedure)
        }) else {
            return Ok(CallHandoffInventory {
                handoffs: Vec::new(),
                complete: false,
            });
        };
        let bindings_outcome =
            self.discovery
                .call_bindings(&site, target, self.context.runtime(), request)?;
        let Some(bindings) = bindings_outcome.available_value() else {
            return Ok(CallHandoffInventory {
                handoffs: Vec::new(),
                complete: false,
            });
        };
        let handoffs = self.ordered.read(&self.attribution.capability(), |memo| {
            memo.borrow_mut().handoffs(
                crate::typestate::ordered::OrderedHandoffQuery {
                    call: &site,
                    dispatch: &answer,
                    bindings,
                    candidate,
                    subject: self.subject,
                    exit,
                    tracked_formal: self.formal_entry.as_ref().map(|(key, port)| (key, port)),
                },
                request,
            )
        })?;
        let mut composed = Vec::new();
        let mut complete =
            bindings_outcome.is_complete() && bindings.coverage() == CandidateCoverage::Exhaustive;
        let mut separations = HashSet::new();
        if self.formal_entry.is_none() {
            for first in &handoffs {
                let crate::typestate::CallSubjectMapping::Associated(association) = &first.mapping
                else {
                    continue;
                };
                let first_formal = &candidate.arguments[first.handoff.binding.argument_index].1;
                let PartialFlowPort::Parameter {
                    ordinal: first_ordinal,
                } = first_formal
                else {
                    continue;
                };
                if !association.identifies(
                    call,
                    &candidate.procedure,
                    bindings.context(),
                    self.subject.id(),
                    first_formal,
                ) || first.handoff.binding.exit != exit
                {
                    continue;
                }
                for second in &handoffs {
                    let (crate::typestate::CallSubjectMapping::SubjectUnproven(port)
                    | crate::typestate::CallSubjectMapping::SeparationCandidate(port)) =
                        &second.mapping
                    else {
                        continue;
                    };
                    let second_formal =
                        &candidate.arguments[second.handoff.binding.argument_index].1;
                    let PartialFlowPort::Parameter {
                        ordinal: second_ordinal,
                    } = second_formal
                    else {
                        continue;
                    };
                    if first_ordinal == second_ordinal
                        || !second.discharge_eligible
                        || second.handoff.binding.exit != exit
                        || !port.identifies(
                            call,
                            &candidate.procedure,
                            bindings.context(),
                            second_formal,
                        )
                        || !port.same_observation(association)
                    {
                        continue;
                    }
                    let guard = crate::typestate::TypestateAliasGuard::new(
                        candidate.procedure.clone(),
                        first_formal.clone(),
                        second_formal.clone(),
                    );
                    let PairDecision::Separated(proof) = self.formal_pair_separation(
                        AliasGuardCall {
                            guard: &guard,
                            site: &site,
                            candidate,
                            exit,
                            dispatch: &answer,
                            bindings_outcome: &bindings_outcome,
                            bindings,
                        },
                        request,
                    )?
                    else {
                        continue;
                    };
                    if proof.call == *call
                        && proof.candidate == candidate.procedure
                        && proof.context == *bindings.context()
                        && proof.first == *first_ordinal
                        && proof.second == *second_ordinal
                        && proof.subject == self.subject.id()
                        && proof.exits.contains(&exit)
                    {
                        separations.insert(second.handoff.binding.argument_index);
                    }
                }
            }
        }
        for ordered in handoffs {
            // The tracked object is F1's exact referent; F1 and F2 are disjoint
            // before effects; it was never published; the footprint excludes
            // F2-rooted effects on F1. It cannot enter F2 at this exit.
            if matches!(
                ordered.mapping,
                crate::typestate::CallSubjectMapping::SubjectUnproven(_)
                    | crate::typestate::CallSubjectMapping::SeparationCandidate(_)
            ) && separations.contains(&ordered.handoff.binding.argument_index)
            {
                continue;
            }
            let conditional_guard = if let (
                Some((
                    procedure,
                    first @ PartialFlowPort::Parameter {
                        ordinal: first_ordinal,
                    },
                )),
                crate::typestate::CallSubjectMapping::SubjectUnproven(port)
                | crate::typestate::CallSubjectMapping::SeparationCandidate(port),
            ) = (&self.formal_entry, &ordered.mapping)
                && ordered.discharge_eligible
                && ordered.handoff.binding.exit == exit
                && port.subject() == self.subject.id()
            {
                let index = ordered.handoff.binding.argument_index;
                let formal = &candidate.arguments[index].1;
                let row = site
                    .procedure()
                    .semantics()
                    .call_site(site.id())
                    .expect("selected call has a semantic row");
                let second = if row.receiver.is_none()
                    && port.identifies(call, &candidate.procedure, bindings.context(), formal)
                    && let (Some(argument), Some(actual)) = (
                        row.arguments.get(index),
                        call_input_value(row, &candidate.arguments[index].0),
                    )
                    && argument.value == actual
                {
                    let language = site.procedure().artifact().key().language().language();
                    match crate::analyzer::languages::language_support_for_hook(
                        language,
                        "direct_formal_referent_at_call",
                    ) {
                        Some(support) => support.direct_formal_referent_at_call(
                            self.discovery.workspace(),
                            site.procedure(),
                            row,
                            u32::try_from(index).expect("argument index fits u32"),
                            request,
                        )?,
                        None => None,
                    }
                } else {
                    None
                };
                second
                    .filter(|second| second != first_ordinal)
                    .map(|second| {
                        // This formal-i summary is composed only after the caller's
                        // associated F1 handoff; the guard asks whether formal j
                        // reaches that same referent at this selected call.
                        crate::typestate::TypestateAliasGuard::new(
                            procedure.clone(),
                            first.clone(),
                            PartialFlowPort::Parameter { ordinal: second },
                        )
                    })
            } else {
                None
            };
            let handoff = ordered.handoff;
            let formal = &candidate.arguments[handoff.binding.argument_index].1;
            let key = TypestateSummaryKey {
                callee: self
                    .discovery
                    .selected_procedure(&candidate.procedure, request)?
                    .exact_identity(),
                formal: formal.clone(),
                exit,
            };
            let summary = self.callee_summary(&candidate.procedure, key, request)?;
            complete &= summary.complete;
            for (function, quality) in summary.reaches {
                let function = function.try_rewrite_guards(|guard| {
                    self.resolve_alias_guard(
                        AliasGuardCall {
                            guard,
                            site: &site,
                            candidate,
                            exit,
                            dispatch: &answer,
                            bindings_outcome: &bindings_outcome,
                            bindings,
                        },
                        request,
                    )
                })?;
                if function.is_absent() {
                    continue;
                }
                let mut binding = handoff.binding.clone();
                let mut function = if let Some(guard) = &conditional_guard {
                    // The raw binding was certain; only SubjectUnproven made
                    // the ordered mapping uncertain. Keep callee quality.
                    debug_assert!(ordered.discharge_eligible);
                    debug_assert_eq!(handoff.binding.quality, HopQuality::UNCERTAIN);
                    binding.quality = HopQuality::CERTAIN;
                    let alias_arm = match &ordered.mapping {
                        crate::typestate::CallSubjectMapping::SubjectUnproven(port) => {
                            crate::typestate::TypestateComposeFunction::first_unproven(
                                crate::typestate::FirstUnprovenRelation::handoff(port.clone()),
                            )
                            .then(function)
                        }
                        // No candidate membership: no relation. The evaluator
                        // marks this unresolved alias arm Lost; the facts stay
                        // those of the plain callee function, as before #9658.
                        crate::typestate::CallSubjectMapping::SeparationCandidate(_) => function,
                        _ => unreachable!("conditional guard requires a selected mapping"),
                    };
                    crate::typestate::TypestateComposeFunction::guarded(
                        guard.clone(),
                        crate::typestate::TypestateComposeFunction::absent(),
                        alias_arm,
                    )
                } else {
                    handoff.function.clone().then(function)
                };
                if !quality.proven {
                    function = function
                        .then(crate::typestate::TypestateComposeFunction::unproven_hop_loss());
                }
                if !bindings_outcome.is_complete() {
                    function = crate::typestate::TypestateComposeFunction::unproven_hop_loss()
                        .then(function);
                }
                binding.quality = binding.quality.conjoin(quality);
                if !bindings_outcome.is_complete() {
                    binding.quality = binding.quality.conjoin(HopQuality::UNCERTAIN);
                }
                composed.push(CallHandoff { binding, function });
            }
        }
        Ok(CallHandoffInventory {
            handoffs: composed,
            complete,
        })
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    use crate::analyzer::AnalyzerQueryScope;
    use crate::analyzer::semantic::{
        AbstractObject, CancellationToken, ObjectCardinality, SemanticBudget,
    };
    use crate::analyzer::semantic::{EvidenceCompleteness, SemanticCapability};
    use crate::taint::compose::{CompositionProvider, Endpoint};
    use crate::typestate::{
        BoundTypestateSubjectSpec, ProtocolSpec, ProtocolStateKey, TypestateBindingContext,
        TypestateBindingMultiplicity, TypestateBindingPlan, TypestateBindingQuality,
        TypestateInitialSeedSpec, TypestateObjectRole, TypestateObservationSite,
        TypestateSubjectClassKey,
    };
    use crate::value_flow::ValueFlowCache;
    use crate::value_flow::WorkspaceValueFlowProvider;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn a_fully_modeled_call_retains_the_user_deref_obligation() {
        struct CompleteModel;
        impl CallModelSource for CompleteModel {
            type Error = SemanticProviderError;
            type Function = ();
            fn dispatch_model(
                &self,
                _call: &CallSiteHandle,
                _answer: &SemanticOutcome<DispatchResult>,
                _absent_variants: &[PartialFlowPort],
            ) -> Result<CallModelDecision<()>, Self::Error> {
                Ok(CallModelDecision {
                    model: Some(CallModel {
                        absent_returned_variants: Box::default(),
                        endpoint_projections: false,
                        summary: None,
                        summary_target: None,
                        transfers: Vec::new(),
                        writeback: Box::default(),
                        receiver_reads: Box::default(),
                        proven: true,
                        completeness: Completeness::Complete,
                        retains_dispatch: false,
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
                Ok(true)
            }
        }
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::Language::Rust,
        )
        .file(
            "main.rs",
            r#"
struct W(String);
impl std::ops::Deref for W {
    type Target = str;
    fn deref(&self) -> &str { &self.0 }
}
fn sink(_text: &str) {}
pub fn run(w: &W) { sink(w); }
"#,
        )
        .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let file = crate::analyzer::ProjectFile::new(project.root(), "main.rs");
        let cancellation = CancellationToken::default();
        let artifact = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .expect("semantics")
            .available_value()
            .cloned()
            .expect("artifact");
        let run = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("run");
        let [row] = run.semantics().call_sites() else {
            panic!("one sink call");
        };
        let call = run.call_site_handle(row.id).expect("call handle");
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let answer = discovery
            .resolve_call(&call, &mut request)
            .expect("dispatch");
        let projected = dispatch_from_structure(
            &discovery,
            &CompleteModel,
            CallStructureDispatch {
                handle: call,
                answer,
            },
            &mut request,
        )
        .expect("modeled projection");
        assert!(!projected.dispatch.continuation.complete);
        assert!(!matches!(
            projected.dispatch.completeness,
            Completeness::Complete
        ));
        assert!(!matches!(
            projected
                .model
                .expect("the model shortcut was used")
                .completeness,
            Completeness::Complete
        ));
    }

    /// A client whose workspace sweep names these gaps as relevant, as the
    /// panicking runs' sweeps did, while the head's relations are proven.
    struct SweepNamesGap(Vec<crate::analyzer::semantic::GapKey>);
    impl LocalOpennessClient<WorkspaceCompositionDiscovery<'_>> for SweepNamesGap {
        fn relations_head(
            &self,
            _procedure: &DurableProcedureKey,
            _request: &mut SemanticRequest<'_>,
        ) -> Result<Arc<ProcedurePartialFlows>, SemanticProviderError> {
            Ok(Arc::new(ProcedurePartialFlows::new(
                PartialFlowOutcome::Complete,
                None,
                Vec::new(),
                Vec::new(),
                false,
                true,
                Vec::new(),
            )))
        }
        fn openness_sweep(
            &self,
            _handle: &ProcedureHandle,
            _request: &mut SemanticRequest<'_>,
        ) -> Result<ProcedureOpenness, SemanticProviderError> {
            Ok(ProcedureOpenness {
                open: true,
                relevant_gaps: self.0.clone(),
            })
        }
        fn dispatch_completeness(
            &self,
            _call: &DurableCallSiteKey,
            _request: &mut SemanticRequest<'_>,
        ) -> Result<Completeness, SemanticProviderError> {
            unimplemented!("a gap with no refinement call needs no dispatch")
        }
    }

    #[test]
    #[hardwon(
        "#11826+#11842: a swept implicit-Drop gap the handle discards, or a swept gap it lacks, panicked"
    )]
    fn a_swept_implicit_drop_gap_leaves_the_procedure_open_without_panicking() {
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::Language::Rust,
        )
        .file(
            "main.rs",
            r#"
struct Guard(u32);
impl Drop for Guard {
    fn drop(&mut self) {}
}
fn sink(_text: &str) {}
pub fn scoped(password: &str) {
    let _guard = Guard(1);
    sink(password);
}
"#,
        )
        .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let artifact = workspace
            .materialize_program_semantics(&project.file("main.rs"), &mut request)
            .expect("semantics")
            .available_value()
            .cloned()
            .expect("artifact");
        let scoped = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("scoped")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("scoped");
        let drop_gap = scoped
            .semantics()
            .logical_gaps()
            .find(|gap| {
                gap.base.capability == SemanticCapability::Calls
                    && gap
                        .base
                        .detail
                        .contains("implicit Drop::drop invocations are not emitted")
            })
            .expect("the lowering emits the unmodeled-Drop Calls gap");
        assert!(
            !crate::analyzer::semantic::workspace_oracle::gap_impacts_value_flow(drop_gap.base),
            "the gap has no value-flow impact, so local classification leaves it out"
        );
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        // The procedure has no gap with this id, as in the log-injection run
        // whose sweep named a gap the handle lacked.
        let foreign = crate::analyzer::semantic::GapKey::Gap(
            crate::analyzer::semantic::SemanticGapId::new(1_000_000),
        );
        assert!(scoped.semantics().logical_gap(foreign).is_none());
        let mut decide = |gaps: Vec<crate::analyzer::semantic::GapKey>| {
            decide_openness(
                &discovery,
                &SweepNamesGap(gaps),
                &scoped.durable_key(),
                &mut request,
            )
            .expect("a swept gap the handle discards or lacks is not an error")
        };

        for gaps in [vec![drop_gap.key()], vec![drop_gap.key(), foreign]] {
            let openness = decide(gaps.clone());
            let Openness::Open {
                blocked: Some(blocked),
                ..
            } = &openness
            else {
                panic!("the procedure stays open and names the gap for {gaps:?}: {openness:?}");
            };
            assert_eq!(blocked.capability, SemanticCapability::Calls);
            assert_eq!(blocked.gap.id(), drop_gap.key());
        }
        let openness = decide(vec![foreign]);
        assert!(
            matches!(
                &openness,
                Openness::Open { blocked: None, reason, .. } if reason.contains("lacks")
            ),
            "a gap the handle lacks keeps the procedure open: {openness:?}"
        );
    }

    #[test]
    #[hardwon("#9378: composition seeded a result-contract source past its error guard")]
    fn activation_edge_confines_source_and_retains_open_binding_quality() {
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::Language::Rust,
        )
        .file(
            "main.rs",
            "pub fn make() -> bool { true }\npub fn root() { let result = make(); if result { let _success = 1; } else { let _failure = 2; } }\n",
        )
        .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("main.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .expect("Rust fixture materializes")
            .available_value()
            .cloned()
            .expect("Rust semantic IR is available");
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
                    == Some("root")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("root procedure");
        let [guard] = root.semantics().guard_facts() else {
            panic!("one Boolean guard: {:#?}", root.semantics().guard_facts())
        };
        let success_edge = root
            .control_edge_handle(guard.true_edge.expect("true edge"))
            .expect("success edge handle");
        let failure_edge = root
            .control_edge_handle(guard.false_edge.expect("false edge"))
            .expect("failure edge handle");
        let success_row = root
            .semantics()
            .control_edge(success_edge.id())
            .expect("success row");
        let success_evidence = root
            .semantics()
            .evidence_row(success_row.evidence)
            .expect("success edge evidence");
        assert!(matches!(success_evidence.proof, ProofStatus::Proven));
        assert!(matches!(
            success_evidence.completeness,
            EvidenceCompleteness::Complete
        ));
        let failure_row = root
            .semantics()
            .control_edge(failure_edge.id())
            .expect("failure row");
        assert_ne!(success_row.target_point, failure_row.target_point);
        let [call] = root.semantics().call_sites() else {
            panic!("one make call: {:#?}", root.semantics().call_sites())
        };
        let value = call.result.expect("make has a result");
        let object = AbstractObject::new(
            AccessPathRoot::Value(root.value_handle(value).expect("call result handle")),
            ObjectCardinality::Singleton,
        )
        .expect("one result object");
        let protocol = ProtocolSpec::from_json(br#"{
            "schema_version": 1, "states": ["ready"], "initial_state": "ready",
            "accepting_states": ["ready"], "error_states": [], "events": [],
            "transitions": [], "terminal_expectations": [],
            "semantics": {"analysis_mode": "may", "unmatched_event": "preserve_state",
                "uncertainty": {"ambiguous_dispatch": "abstain", "unknown_call": "abstain",
                    "external_call": "abstain", "escape": "abstain", "incomplete_analysis": "abstain"}}
        }"#).expect("small protocol parses").compile().expect("small protocol compiles");
        let context = TypestateBindingContext::root();
        let site = TypestateObservationSite::program_point(
            root.point_handle(
                call.normal_continuation
                    .target()
                    .expect("normal continuation"),
            )
            .expect("continuation handle"),
            context.clone(),
        );
        let class = TypestateSubjectClassKey::new("resource").expect("subject class");
        let definite = TypestateBindingQuality::proven_unique();
        let possible = TypestateBindingQuality::new(
            ProofStatus::Unproven("candidate success edge".into()),
            EvidenceCompleteness::Partial("open success-edge identity".into()),
            TypestateBindingMultiplicity::new(CandidateCoverage::Exhaustive, 1)
                .expect("one candidate"),
        );
        // The control edge stays Proven/Complete; this loop varies binding quality.
        for quality in [definite, possible] {
            let subject =
                BoundTypestateSubjectSpec::new(class.clone(), object.clone(), quality.clone());
            let seed = TypestateInitialSeedSpec::new_on_control_edge(
                subject.key().clone(),
                ProtocolStateKey::new("ready").expect("state key"),
                site.clone(),
                success_edge.clone(),
                TypestateObjectRole::MatchedValue,
                quality.clone(),
            );
            let bindings =
                TypestateBindingPlan::try_new(&protocol, vec![subject], vec![seed], vec![], vec![])
                    .expect("conditional binding plan");
            let subject = &bindings.subjects()[0];
            let discovery = WorkspaceCompositionDiscovery::new(
                &workspace,
                WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
            );
            let provider = TypestateCompositionProvider::new(
                discovery,
                SemanticExecutionBudget::new(8),
                crate::taint::compose::CompositionBudget {
                    max_procedures: 8,
                    max_hops: 128,
                    max_callers_per_procedure: 8,
                },
                &protocol,
                &bindings,
                subject,
                context.clone(),
                usize::MAX,
            );
            let anchor = |point| {
                Endpoint::Object(Box::new(ObjectAnchor {
                    procedure: root.durable_key(),
                    site: ObjectAnchorSite::ProgramPoint(point),
                    role: ObjectAnchorRole::MatchedValue,
                    object: object.clone(),
                }))
            };
            let seed_anchor = anchor(success_row.source_point);
            let query = |at: &Endpoint| {
                provider
                    .object_relation(
                        &root.durable_key(),
                        at,
                        &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
                    )
                    .expect("production composition object relation")
            };
            let failure = query(&anchor(failure_row.target_point));
            assert!(
                failure
                    .predecessors
                    .iter()
                    .all(|edge| edge.from != seed_anchor),
                "the failure branch cannot receive the conditional seed: {failure:#?}"
            );
            let success = query(&anchor(success_row.target_point));
            assert!(
                success
                    .predecessors
                    .iter()
                    .any(|edge| edge.from == seed_anchor),
                "the success branch receives the selected edge: {success:#?}"
            );
            let source = query(&seed_anchor);
            let [source] = source.sources.as_slice() else {
                panic!("one initial source at the guard edge: {source:#?}")
            };
            assert_eq!(
                source
                    .fact
                    .proves_closed(&[protocol.initial_state()], HopQuality::CERTAIN, true),
                quality.is_definitive(),
                "an Open candidate cannot certify a clean composed outcome",
            );
        }
    }

    #[test]
    fn selected_fresh_origin_refuses_a_different_typed_boundary_target() {
        use crate::analyzer::semantic::{
            AbstractObjectIdentity, SemanticLanguage, UnmaterializedExternalTarget,
        };
        use crate::analyzer::semantic_model::{
            CatalogOptions, CompilerOptions, SemanticModelActivationControl,
            SemanticModelActivationEvidence, SemanticModelActivationRequest,
            SemanticModelControlAction, SemanticModelControlScope, SemanticModelPackSelector,
            SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome, SemanticPackCatalog,
            SessionPackSource, SessionPackSourceKind, SourceFormat, acquire_active_semantic_models,
            compile_source,
        };

        let source = "import com.example.res.Handle; class App { static void run() { Handle h = new Handle(); } }";
        let project = crate::inline_project::InlineTestProject::with_language(
            crate::analyzer::Language::Java,
        )
        .file("App.java", source)
        .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let mut pack: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/fixtures/9432-java-handle.json"))
                .expect("test-only Java model JSON");
        pack["schema_version"] = 11.into();
        pack["compatibility"]
            .as_object_mut()
            .unwrap()
            .remove("bifrost");
        let summary = &mut pack["shards"][1]["payload"]["summaries"][0];
        summary["ordinary_heap_unchanged"] = true.into();
        summary["no_concurrency_effects"] = true.into();
        let compiled = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).unwrap(),
            &CompilerOptions::default(),
        )
        .expect("test-only Java model compiles");
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:9432-java-handle-origin".into(),
                },
            )
            .unwrap();
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "java".into(),
                ecosystem: "maven".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: vec![SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: "test.9432.java-handle".into(),
                    version: None,
                    manifest_digest: None,
                },
            }],
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = CancellationToken::default();
        let activated = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &activation,
            &cancellation,
        );
        assert!(
            matches!(activated, SemanticModelRuntimeOutcome::Ready { .. }),
            "{activated:?}"
        );
        // Product routes read inside a request scope (RQL execution and the
        // policy evaluator install one); the JVM request source refuses reads
        // outside one, so the test holds a scope for its reads.
        let _query_scope = AnalyzerQueryScope::new(workspace.analyzer());
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("App.java"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .expect("Java semantic IR");
        let procedure = artifact
            .procedures()
            .iter()
            .filter_map(|row| artifact.procedure_handle(row.id()))
            .find(|procedure| {
                procedure.semantics().call_sites().iter().any(|row| {
                    procedure
                        .call_site_handle(row.id)
                        .and_then(|call| {
                            crate::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(
                                &call,
                            )
                            .ok()
                        })
                        .and_then(|span| source.get(span.start_byte..span.end_byte))
                        == Some("new Handle()")
                })
            })
            .expect("constructor procedure");
        let call = procedure
            .semantics()
            .call_sites()
            .iter()
            .filter_map(|row| procedure.call_site_handle(row.id))
            .find(|call| {
                crate::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(call)
                    .ok()
                    .and_then(|span| source.get(span.start_byte..span.end_byte))
                    == Some("new Handle()")
            })
            .expect("constructor call");
        let row = procedure.semantics().call_site(call.id()).unwrap();
        let result = procedure
            .value_handle(row.normal_result_values().next().expect("normal result"))
            .unwrap();
        let normal_point = row.normal_continuation.target().expect("normal arm");
        let object = AbstractObject::new(
            AbstractObjectIdentity::Value(result.clone()),
            ObjectCardinality::Unknown,
        )
        .expect("result object");
        let protocol = ProtocolSpec::from_json(br#"{
            "schema_version": 1, "states": ["open"], "initial_state": "open",
            "accepting_states": ["open"], "error_states": [], "events": [],
            "transitions": [], "terminal_expectations": [],
            "semantics": {"analysis_mode": "may", "unmatched_event": "preserve_state",
                "uncertainty": {"ambiguous_dispatch": "abstain", "unknown_call": "abstain",
                    "external_call": "abstain", "escape": "abstain", "incomplete_analysis": "abstain"}}
        }"#)
        .unwrap()
        .compile()
        .unwrap();
        let context = TypestateBindingContext::root();
        let subject = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("resource").unwrap(),
            object.clone(),
            TypestateBindingQuality::proven_unique(),
        );
        let seed = TypestateInitialSeedSpec::new_reviewed_fresh_result(
            subject.key().clone(),
            ProtocolStateKey::new("open").unwrap(),
            TypestateObservationSite::program_point(
                procedure.point_handle(normal_point).unwrap(),
                context.clone(),
            ),
            TypestateObjectRole::AllocationResult,
            TypestateBindingQuality::proven_unique(),
        );
        let bindings =
            TypestateBindingPlan::try_new(&protocol, vec![subject], vec![seed], vec![], vec![])
                .expect("one constructor subject");
        let discovery = WorkspaceCompositionDiscovery::new(
            &workspace,
            WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default()),
        );
        let provider = TypestateCompositionProvider::new(
            discovery,
            SemanticExecutionBudget::new(8),
            crate::taint::compose::CompositionBudget {
                max_procedures: 8,
                max_hops: 128,
                max_callers_per_procedure: 8,
            },
            &protocol,
            &bindings,
            &bindings.subjects()[0],
            context,
            usize::MAX,
        );
        let call_key = (procedure.durable_key(), call.id());
        let (dispatch, _) = provider
            .dispatch(
                &call_key,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("constructor dispatch");
        let gap = dispatch.external_body_unavailable.expect("typed body gap");
        let anchor = ObjectAnchor {
            procedure: procedure.durable_key(),
            site: ObjectAnchorSite::ProgramPoint(normal_point),
            role: ObjectAnchorRole::AllocationResult,
            object,
        };
        let port = PartialFlowPort::CallResult {
            call: call.id(),
            ordinal: Some(0),
        };
        assert!(
            provider
                .certified_object_origin(
                    &anchor,
                    &call_key,
                    &port,
                    &gap,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .is_some()
        );
        let wrong_gap = ExternalBodyUnavailableGap {
            target: UnmaterializedExternalTarget::new_modeled(
                "com.example.res.Other",
                "<init>",
                SemanticLanguage::Standard(crate::analyzer::Language::Java),
                0,
                false,
            )
            .expect("other external target"),
            raw_coverage: gap.raw_coverage,
        };
        assert!(
            provider
                .certified_object_origin(
                    &anchor,
                    &call_key,
                    &port,
                    &wrong_gap,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .is_none()
        );
    }
}
