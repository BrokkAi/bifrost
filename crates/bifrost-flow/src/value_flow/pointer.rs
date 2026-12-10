//! Query-local pointer-origin propagation over the shared value-flow solver.

use crate::analyzer::semantic::{
    CallBinding, CallBindings, ControlContinuation, ControlEdgeKind, EvidenceCompleteness,
    IcfgProvider, LogicalIncompleteSubject, OracleLimits, PointerAccess, PointerAccessKind,
    PointerAccessWidth, PointerAlias, PointerByteOffset, PointerIncompleteReason,
    PointerInvalidation, PointerInvalidationCause, PointerInvalidationTarget, PointerOrigin,
    PointerOriginId, PointerOriginKind, PointerRelationStrength, ProcedureHandle,
    ProcedurePortHandle, ProcedurePortKind, ProcedureSemantics, ProgramPointHandle, ProgramPointId,
    ProofStatus, ScopeEndAt, ScopeEndFact, SemanticBudget, SemanticEffect,
    SemanticIncompleteReason, SemanticPlace, SemanticValueKind, ValueFlowEndpoint, ValueFlowKind,
    ValueFlowRelation, ValueFlowRelationKind, ValueFlowSnapshot, ValueId,
};
use crate::analyzer::{Language, LanguageDialect};
use crate::dataflow::{DataflowRequest, IcfgSolveInput, WitnessRetentionLimits};
use crate::hash::{HashMap, HashSet};

use super::plan::{MAX_VALUE_FLOW_RELATIONS, MAX_VALUE_FLOW_SINKS, MAX_VALUE_FLOW_SOURCES};
use super::{
    ValueFlowCarrier, ValueFlowEdgeKillSpec, ValueFlowEventKey, ValueFlowEventKind, ValueFlowInput,
    ValueFlowObservationPhase, ValueFlowPlan, ValueFlowPlanError, ValueFlowSinkId,
    ValueFlowSinkSpec, ValueFlowSolveError, ValueFlowSourceId, ValueFlowSourceListId,
    ValueFlowSourceSpec, ValueFlowSources, ValueFlowSummaryResult,
    solve_value_flow_summaries_on_snapshot,
};

pub use brokk_bifrost_flow_api::value_flow::pointer::{
    PointerBounds, PointerInvalidationWitness, PointerProvenanceAccess,
    PointerProvenanceAdditionalFacts, PointerProvenanceOrigin, PointerScopeEndWitness,
};

mod sink_barrier;

pub use brokk_bifrost_flow_lib::engine::PointerProvenanceResult;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OriginIdentity {
    procedure: ProcedureKey,
    id: PointerOriginId,
}

type ProcedureKey = crate::analyzer::semantic::DurableProcedureKey;

impl OriginIdentity {
    fn new(procedure: &ProcedureHandle, id: PointerOriginId) -> Self {
        Self {
            procedure: procedure.durable_key(),
            id,
        }
    }
}

#[derive(Debug, Clone)]
struct AliasSeed {
    procedure: ProcedureHandle,
    origin_procedure: ProcedureHandle,
    alias: PointerAlias,
    origin: PointerOrigin,
    identity: OriginIdentity,
    trigger_id: ValueFlowSourceId,
}

#[derive(Debug, Clone)]
enum LifecycleFact {
    Invalidation {
        procedure: ProcedureHandle,
        target: PointerInvalidationTarget,
        row: PointerInvalidation,
        placement: Option<LifecyclePlacement>,
    },
    ScopeEnd {
        procedure: ProcedureHandle,
        origin: Box<OriginIdentity>,
        row: ScopeEndFact,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LifecyclePlacement {
    procedure: ProcedureHandle,
    point: ProgramPointId,
    observation: usize,
    trigger_alias: usize,
}

#[derive(Debug, Clone, Copy)]
enum SourceMetadata {
    Alias(usize),
    Lifecycle { alias: usize, fact: usize },
    Incomplete(PointerIncompleteReason),
}

#[derive(Debug, Clone)]
struct AccessSeed {
    procedure: ProcedureHandle,
    access: PointerAccess,
}

type PointerValueKey = (ProcedureKey, ValueId);
type PointerTransitions = HashMap<PointerValueKey, Vec<PointerTransition>>;

#[derive(Debug)]
struct PointerTransition {
    target: PointerValueKey,
    boundary: Option<ProgramPointId>,
}

/// A pointer solve plan contains only rows reachable from its discovered
/// procedure closure and is discarded with the query that built it.
#[derive(Debug)]
pub struct PointerProvenancePlan {
    flow: ValueFlowPlan,
    aliases: Box<[AliasSeed]>,
    lifecycle: Box<[LifecycleFact]>,
    sources: HashMap<ValueFlowSourceId, SourceMetadata>,
    sinks: HashMap<ValueFlowSinkId, AccessSeed>,
    placement_observations: Box<[ValueFlowSinkId]>,
    unsupported_procedures: HashSet<crate::analyzer::semantic::DurableProcedureKey>,
    storage_by_procedure:
        HashMap<crate::analyzer::semantic::DurableProcedureKey, PointerStorageIndex>,
    pointer_transitions: PointerTransitions,
    barrier_out_at_sinks: bool,
}

impl PointerProvenancePlan {
    /// Report an invalidation only at the first eligible sink on each path
    /// (CodeQL's outgoing sink barrier). The sink set is source independent;
    /// the default keeps ordinary propagation.
    pub fn with_barrier_out_at_sinks(mut self, enabled: bool) -> Self {
        self.barrier_out_at_sinks = enabled;
        self
    }

    pub fn try_new(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::try_new_with_additional_facts(
            root,
            snapshots,
            bindings,
            PointerProvenanceAdditionalFacts::default(),
        )
    }

    #[cfg(test)]
    fn try_new_with_additional_invalidations(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        additional_invalidations: Vec<(ProcedureHandle, PointerInvalidation)>,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::try_new_with_additional_facts(
            root,
            snapshots,
            bindings,
            PointerProvenanceAdditionalFacts {
                invalidations: additional_invalidations,
                ..PointerProvenanceAdditionalFacts::default()
            },
        )
    }

    pub fn try_new_with_additional_facts(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        additional_facts: PointerProvenanceAdditionalFacts,
    ) -> Result<Self, ValueFlowPlanError> {
        let mut procedures = Vec::new();
        let mut seen_procedures = HashSet::default();
        for input in &snapshots {
            let procedure = input.value().procedure().clone();
            if seen_procedures.insert(procedure.durable_key()) {
                procedures.push(procedure);
            }
        }

        let mut additional_origins_by_procedure =
            HashMap::<ProcedureKey, HashMap<PointerOriginId, PointerOrigin>>::default();
        for (procedure, origin) in &additional_facts.origins {
            assert!(
                seen_procedures.contains(&procedure.durable_key()),
                "an injected pointer origin must belong to the discovered procedure closure"
            );
            assert!(procedure.semantics().point(origin.point).is_some());
            let rows = additional_origins_by_procedure
                .entry(procedure.durable_key())
                .or_default();
            assert_eq!(
                origin.id.index(),
                procedure.semantics().pointer_origins().len() + rows.len(),
                "injected pointer origin IDs must extend the procedure's dense origin rows"
            );
            assert!(rows.insert(origin.id, origin.clone()).is_none());
        }

        let mut aliases = Vec::<AliasSeed>::new();
        let mut lifecycle = Vec::<LifecycleFact>::new();
        let mut source_specs = ValueFlowSources::default();
        let mut source_metadata = HashMap::<ValueFlowEventKey, SourceMetadata>::default();
        let mut aliases_by_origin =
            HashMap::<OriginIdentity, Vec<(usize, ValueFlowSourceId)>>::default();

        let mut storage_by_procedure = procedures
            .iter()
            .map(|procedure| {
                let mut index = PointerStorageIndex::new(procedure.semantics());
                for (owner, alias) in &additional_facts.aliases {
                    if owner.durable_key() == procedure.durable_key() {
                        index.record_alias(alias, procedure.semantics());
                    }
                }
                (procedure.durable_key(), index)
            })
            .collect::<HashMap<_, _>>();
        let pointer_transitions =
            propagate_projected_pointers(&procedures, &bindings, &mut storage_by_procedure);
        for procedure in &procedures {
            let semantics = procedure.semantics();
            for alias in semantics.pointer_aliases() {
                let origin = semantics.pointer_origins()[alias.origin.index()].clone();
                let identity = OriginIdentity::new(procedure, origin.id);
                let alias_index = aliases.len();
                let point = procedure
                    .point_handle(alias.point)
                    .expect("validated pointer alias names a live point");
                if source_specs.len() == MAX_VALUE_FLOW_SOURCES {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let key = source_event_key(&point, source_specs.len())?;
                let trigger_id = source_specs.push(ValueFlowSourceSpec::new(
                    key.clone(),
                    point,
                    ValueFlowObservationPhase::AfterEffects,
                    value_carrier(procedure, alias.pointer),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
                aliases.push(AliasSeed {
                    procedure: procedure.clone(),
                    origin_procedure: procedure.clone(),
                    alias: alias.clone(),
                    origin,
                    identity: identity.clone(),
                    trigger_id,
                });
                source_metadata.insert(key, SourceMetadata::Alias(alias_index));
                aliases_by_origin
                    .entry(identity)
                    .or_default()
                    .push((alias_index, trigger_id));
            }

            for (owner, alias) in additional_facts
                .aliases
                .iter()
                .filter(|(owner, _)| owner.durable_key() == procedure.durable_key())
            {
                assert!(procedure.semantics().point(alias.point).is_some());
                assert!(procedure.semantics().value(alias.pointer).is_some());
                let origin = procedure
                    .semantics()
                    .pointer_origins()
                    .get(alias.origin.index())
                    .or_else(|| {
                        additional_origins_by_procedure
                            .get(&procedure.durable_key())
                            .and_then(|origins| origins.get(&alias.origin))
                    })
                    .expect("an injected pointer alias names a known origin")
                    .clone();
                assert_eq!(owner.durable_key(), procedure.durable_key());
                let identity = OriginIdentity::new(procedure, origin.id);
                let alias_index = aliases.len();
                let point = procedure
                    .point_handle(alias.point)
                    .expect("injected pointer alias names a live point");
                if source_specs.len() == MAX_VALUE_FLOW_SOURCES {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let key = source_event_key(&point, source_specs.len())?;
                let trigger_id = source_specs.push(ValueFlowSourceSpec::new(
                    key.clone(),
                    point,
                    ValueFlowObservationPhase::AfterEffects,
                    value_carrier(procedure, alias.pointer),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
                aliases.push(AliasSeed {
                    procedure: procedure.clone(),
                    origin_procedure: procedure.clone(),
                    alias: alias.clone(),
                    origin,
                    identity: identity.clone(),
                    trigger_id,
                });
                source_metadata.insert(key, SourceMetadata::Alias(alias_index));
                aliases_by_origin
                    .entry(identity)
                    .or_default()
                    .push((alias_index, trigger_id));
            }

            for fact in semantics.logical_incomplete_facts() {
                let (
                    LogicalIncompleteSubject::Value(pointer),
                    SemanticIncompleteReason::Pointer(
                        PointerIncompleteReason::UnsupportedOperation,
                    ),
                ) = (fact.subject, fact.reason)
                else {
                    continue;
                };
                if source_specs.len() == MAX_VALUE_FLOW_SOURCES {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let point = procedure
                    .point_handle(fact.point)
                    .expect("validated incomplete point");
                let key = source_event_key(&point, source_specs.len())?;
                source_specs.push(ValueFlowSourceSpec::new(
                    key.clone(),
                    point,
                    ValueFlowObservationPhase::AfterEffects,
                    value_carrier(procedure, pointer),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
                source_metadata.insert(
                    key,
                    SourceMetadata::Incomplete(PointerIncompleteReason::UnsupportedOperation),
                );
            }
            for invalidation in semantics.logical_pointer_invalidations() {
                lifecycle.push(LifecycleFact::Invalidation {
                    procedure: procedure.clone(),
                    target: invalidation.target,
                    row: invalidation,
                    placement: None,
                });
            }
            let mut stack_origins_by_place =
                HashMap::<SemanticPlace, Vec<PointerOriginId>>::default();
            for origin in semantics.pointer_origins() {
                if let PointerOriginKind::StackPlace { place } = &origin.kind {
                    stack_origins_by_place
                        .entry(storage_by_procedure[&procedure.durable_key()].base(place))
                        .or_default()
                        .push(origin.id);
                }
            }
            for scope_end in semantics.logical_scope_ends() {
                for origin in stack_origins_by_place
                    .get(scope_end.place)
                    .into_iter()
                    .flatten()
                {
                    lifecycle.push(LifecycleFact::ScopeEnd {
                        procedure: procedure.clone(),
                        origin: Box::new(OriginIdentity::new(procedure, *origin)),
                        row: scope_end.to_owned(),
                    });
                }
            }
        }
        let mut normal_return_facts = HashMap::<ProcedureKey, NormalReturnValueFacts>::default();
        let mut seen_return_aliases = HashSet::default();
        for input in &bindings {
            let call_bindings = input.value();
            if !call_binding_is_proven_complete(call_bindings) {
                continue;
            }
            let call = call_bindings.call();
            let caller = call.procedure();
            let callee = call_bindings.callee();
            let Some(call_site) = caller.semantics().call_site(call.id()) else {
                unreachable!("validated call binding names a live call site");
            };
            let ControlContinuation::Target(continuation) = call_site.normal_continuation else {
                continue;
            };
            let return_facts = normal_return_facts
                .entry(callee.durable_key())
                .or_insert_with(|| normal_return_value_facts(callee));
            for binding in call_bindings.bindings() {
                let CallBinding::NormalReturn { formal, result, .. } = binding else {
                    continue;
                };
                if call_bindings
                    .port_step(crate::analyzer::semantic::CallBindingPort::Result(result))
                    .incomplete
                    .is_some()
                {
                    continue;
                }
                if formal.kind() != ProcedurePortKind::NormalReturn {
                    continue;
                }
                let point = caller
                    .point_handle(continuation)
                    .expect("validated normal continuation names a live point");
                for returned_alias in callee.semantics().pointer_aliases() {
                    if !pointer_alias_reaches_normal_return(callee, returned_alias, return_facts) {
                        continue;
                    }
                    let origin =
                        callee.semantics().pointer_origins()[returned_alias.origin.index()].clone();
                    let identity = OriginIdentity::new(callee, origin.id);
                    if !seen_return_aliases.insert((
                        caller.durable_key(),
                        continuation,
                        result.id(),
                        identity.clone(),
                        returned_alias.byte_offset,
                        returned_alias.strength,
                    )) {
                        continue;
                    }
                    if source_specs.len() == MAX_VALUE_FLOW_SOURCES {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    let key = source_event_key(&point, source_specs.len())?;
                    let alias_index = aliases.len();
                    let trigger_id = source_specs.push(ValueFlowSourceSpec::new(
                        key.clone(),
                        point.clone(),
                        ValueFlowObservationPhase::AfterEffects,
                        value_carrier(caller, result.id()),
                        ProofStatus::Proven,
                        EvidenceCompleteness::Complete,
                    ));
                    aliases.push(AliasSeed {
                        procedure: caller.clone(),
                        origin_procedure: callee.clone(),
                        alias: PointerAlias {
                            point: continuation,
                            pointer: result.id(),
                            origin: returned_alias.origin,
                            byte_offset: returned_alias.byte_offset,
                            strength: returned_alias.strength,
                            source: call_site.source,
                            evidence: call_site.evidence,
                        },
                        origin,
                        identity: identity.clone(),
                        trigger_id,
                    });
                    source_metadata.insert(key, SourceMetadata::Alias(alias_index));
                    aliases_by_origin
                        .entry(identity)
                        .or_default()
                        .push((alias_index, trigger_id));
                }
            }
        }
        for (procedure, invalidation) in &additional_facts.invalidations {
            assert!(
                seen_procedures.contains(&procedure.durable_key()),
                "an injected pointer invalidation must belong to the discovered procedure closure"
            );
            assert!(procedure.semantics().point(invalidation.point).is_some());
            match invalidation.target {
                PointerInvalidationTarget::Pointer(pointer) => {
                    assert!(procedure.semantics().value(pointer).is_some());
                }
                PointerInvalidationTarget::Origin(origin) => {
                    assert!(
                        procedure
                            .semantics()
                            .pointer_origins()
                            .get(origin.index())
                            .is_some()
                            || additional_origins_by_procedure
                                .get(&procedure.durable_key())
                                .is_some_and(|origins| origins.contains_key(&origin))
                    );
                }
            }
            lifecycle.push(LifecycleFact::Invalidation {
                procedure: procedure.clone(),
                target: invalidation.target,
                row: invalidation.clone(),
                placement: None,
            });
        }

        let mut sink_specs = Vec::<ValueFlowSinkSpec>::new();
        let mut observation_indices = HashMap::default();
        let mut observation_keys = Vec::new();
        let initial_lifecycle_len = lifecycle.len();
        let mut summarized_invalidations = Vec::new();
        let mut seen_placements = HashSet::default();
        let mut alias_indices_by_procedure = HashMap::<ProcedureKey, Vec<usize>>::default();
        for (alias_index, alias) in aliases.iter().enumerate() {
            alias_indices_by_procedure
                .entry(alias.procedure.durable_key())
                .or_default()
                .push(alias_index);
        }
        let mut callees_by_procedure = HashMap::<ProcedureKey, HashSet<ProcedureKey>>::default();
        for input in &bindings {
            let call_bindings = input.value();
            callees_by_procedure
                .entry(call_bindings.call().procedure().durable_key())
                .or_default()
                .insert(call_bindings.callee().durable_key());
        }
        let mut writebacks_by_procedure = HashMap::<
            ProcedureKey,
            brokk_bifrost_flow_lib::value_flow::SelfAddressedWritebacks,
        >::default();
        let mut called_procedures_by_caller =
            HashMap::<ProcedureKey, HashSet<ProcedureKey>>::default();
        for (fact_index, fact) in lifecycle.iter().take(initial_lifecycle_len).enumerate() {
            let LifecycleFact::Invalidation {
                procedure,
                target: PointerInvalidationTarget::Pointer(pointer),
                row,
                ..
            } = fact
            else {
                continue;
            };
            if !invalidation_reaches_normal_exit(procedure, row.point) {
                continue;
            }
            let formal_kinds = formal_kinds_reaching_pointer(
                procedure,
                *pointer,
                writebacks_by_procedure
                    .entry(procedure.durable_key())
                    .or_default(),
            );
            if formal_kinds.is_empty() {
                continue;
            }
            for input in &bindings {
                let call_bindings = input.value();
                if call_bindings.callee() != procedure
                    || !call_binding_is_proven_complete(call_bindings)
                {
                    continue;
                }
                let call = call_bindings.call();
                let caller = call.procedure();
                let call_site = caller
                    .semantics()
                    .call_site(call.id())
                    .expect("validated call binding names a live call site");
                let ControlContinuation::Target(continuation) = call_site.normal_continuation
                else {
                    continue;
                };
                let caller_key = caller.durable_key();
                let called_procedures = called_procedures_by_caller
                    .entry(caller_key.clone())
                    .or_insert_with(|| called_procedure_closure(caller_key, &callees_by_procedure));
                for (formal, actual) in proven_pointer_actuals(call_bindings) {
                    if !formal_kinds.contains(&formal) {
                        continue;
                    }
                    // Origins may come from any callee in the closure. Accept a
                    // placement only when its alias source reaches this caller's
                    // actual pointer observation before the call effects.
                    for origin_procedure in called_procedures.iter() {
                        for alias_index in alias_indices_by_procedure
                            .get(origin_procedure)
                            .into_iter()
                            .flatten()
                            .copied()
                        {
                            let observation = match observation_indices.entry((
                                caller.durable_key(),
                                call_site.point,
                                actual,
                            )) {
                                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                                std::collections::hash_map::Entry::Vacant(entry) => {
                                    if sink_specs.len() == MAX_VALUE_FLOW_SINKS {
                                        return Err(ValueFlowPlanError::LimitExceeded);
                                    }
                                    let point = caller
                                        .point_handle(call_site.point)
                                        .expect("validated call site names a live point");
                                    let key = sink_event_key(&point, sink_specs.len())?;
                                    sink_specs.push(ValueFlowSinkSpec::new(
                                        key.clone(),
                                        point,
                                        ValueFlowObservationPhase::BeforeEffects,
                                        value_carrier(caller, actual),
                                        ProofStatus::Proven,
                                        EvidenceCompleteness::Complete,
                                    ));
                                    let index = observation_keys.len();
                                    observation_keys.push(key);
                                    *entry.insert(index)
                                }
                            };
                            let placement = LifecyclePlacement {
                                procedure: caller.clone(),
                                point: continuation,
                                observation,
                                trigger_alias: alias_index,
                            };
                            if seen_placements.insert((fact_index, placement.clone())) {
                                if summarized_invalidations.len() == MAX_VALUE_FLOW_RELATIONS {
                                    return Err(ValueFlowPlanError::LimitExceeded);
                                }
                                summarized_invalidations.push(LifecycleFact::Invalidation {
                                    procedure: procedure.clone(),
                                    target: PointerInvalidationTarget::Pointer(*pointer),
                                    row: row.clone(),
                                    placement: Some(placement),
                                });
                            }
                        }
                    }
                }
            }
        }
        lifecycle.extend(summarized_invalidations);

        let mut sink_metadata = HashMap::<ValueFlowEventKey, AccessSeed>::default();
        for procedure in &procedures {
            for access in procedure.semantics().pointer_accesses() {
                if sink_specs.len() == MAX_VALUE_FLOW_SINKS {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let point = procedure
                    .point_handle(access.point)
                    .expect("validated pointer access names a live point");
                let key = sink_event_key(&point, sink_specs.len())?;
                sink_specs.push(ValueFlowSinkSpec::new(
                    key.clone(),
                    point,
                    ValueFlowObservationPhase::AfterEffects,
                    value_carrier(procedure, access.pointer),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
                sink_metadata.insert(
                    key,
                    AccessSeed {
                        procedure: procedure.clone(),
                        access: access.clone(),
                    },
                );
            }
        }

        let mut edge_kills = Vec::new();
        let mut candidates_by_pointer = HashMap::default();
        // Sources of reinitializable drops, by the pointer binding they anchor to.
        let mut dropped_sources = HashMap::<PointerValueKey, Vec<ValueFlowSourceId>>::default();
        for (fact_index, fact) in lifecycle.iter().enumerate() {
            if matches!(
                fact,
                LifecycleFact::Invalidation {
                    placement: Some(_),
                    ..
                }
            ) {
                continue;
            }
            let (procedure, invalidation_target) = match fact {
                LifecycleFact::Invalidation {
                    procedure, target, ..
                } => (procedure, Some(*target)),
                LifecycleFact::ScopeEnd { procedure, .. } => (procedure, None),
            };
            if let Some(PointerInvalidationTarget::Pointer(pointer)) = invalidation_target {
                // Seed the invalidation on the operation's actual pointer
                // value. Alias-origin sources activate it only when they reach
                // that same carrier, including through actual/formal bindings.
                for (alias_index, alias) in aliases.iter().enumerate() {
                    let trigger = alias.trigger_id;
                    let id = append_lifecycle_source(
                        fact,
                        fact_index,
                        alias_index,
                        trigger,
                        pointer,
                        &mut source_specs,
                        &mut source_metadata,
                        &mut edge_kills,
                    )?;
                    if drop_is_reinitializable(fact) {
                        dropped_sources
                            .entry((procedure.durable_key(), pointer))
                            .or_default()
                            .push(id);
                    }
                }
                continue;
            }
            let origin = match fact {
                LifecycleFact::Invalidation {
                    target: PointerInvalidationTarget::Origin(origin),
                    ..
                } => OriginIdentity::new(procedure, *origin),
                LifecycleFact::ScopeEnd { origin, .. } => origin.as_ref().clone(),
                LifecycleFact::Invalidation {
                    target: PointerInvalidationTarget::Pointer(_),
                    ..
                } => unreachable!("pointer invalidations were handled above"),
            };
            let Some(origin_aliases) = aliases_by_origin.get(&origin) else {
                continue;
            };
            for (alias_index, trigger) in origin_aliases {
                let alias = &aliases[*alias_index];
                if alias.procedure.durable_key() != procedure.durable_key() {
                    continue;
                }
                let candidate_key = (procedure.durable_key(), alias.alias.pointer);
                let candidates = candidates_by_pointer
                    .entry(candidate_key)
                    .or_insert_with(|| {
                        let seeds = std::iter::once(alias.alias.pointer).collect();
                        let mut candidates = brokk_bifrost_flow_lib::value_flow::identity_alias_closure_with_writebacks(procedure.semantics(), &seeds, writebacks_by_procedure.entry(procedure.durable_key()).or_default())
                            .into_iter()
                            .collect::<Vec<_>>();
                        candidates.sort_unstable();
                        candidates
                    });
                for candidate in candidates.iter().copied() {
                    append_lifecycle_source(
                        fact,
                        fact_index,
                        *alias_index,
                        *trigger,
                        candidate,
                        &mut source_specs,
                        &mut source_metadata,
                        &mut edge_kills,
                    )?;
                }
            }
        }

        // A write that initializes without dropping clears a dropped-pointee
        // fact only on the exact binding the drop anchored to: the same
        // procedure and the same pointer value, so no flow, copy or cast lies
        // between the drop's pointer and the write's pointer. A write through
        // any other carrier the fact reaches (a cast or copy of the binding)
        // may cover a different type, so it keeps the fact.
        let mut dropped_lists = HashMap::<PointerValueKey, ValueFlowSourceListId>::default();
        for procedure in &procedures {
            for access in procedure
                .semantics()
                .pointer_accesses()
                .iter()
                .filter(|access| access.kind == PointerAccessKind::WriteWithoutDrop)
            {
                let anchor = (procedure.durable_key(), access.pointer);
                let Some(drops) = dropped_sources.get(&anchor) else {
                    continue;
                };
                let sources = *dropped_lists
                    .entry(anchor)
                    .or_insert_with(|| source_specs.intern_list(drops.clone()));
                let point = procedure
                    .point_handle(access.point)
                    .expect("validated pointer access names a live point");
                for (_, edge) in procedure.semantics().successor_edges(access.point) {
                    if edge.kind != ControlEdgeKind::Normal {
                        continue;
                    }
                    if edge_kills.len() == MAX_VALUE_FLOW_RELATIONS {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    edge_kills.push(ValueFlowEdgeKillSpec {
                        call_to_return: true,
                        point: point.clone(),
                        target: edge.target_point,
                        kind: edge.kind,
                        carrier: value_carrier(procedure, access.pointer),
                        sources,
                        labels: None,
                    });
                }
            }
        }

        let mut unsupported_procedures = HashSet::default();
        let snapshots = snapshots
            .into_iter()
            .map(|input| {
                let (snapshot, status) = input.into_parts();
                let snapshot = snapshot.without_pointer_operand_dependencies();
                let procedure = snapshot.procedure().clone();
                let mut pointer_values = aliases
                    .iter()
                    .filter(|alias| alias.procedure.durable_key() == procedure.durable_key())
                    .map(|alias| alias.alias.pointer)
                    .collect::<HashSet<_>>();
                let seeds = pointer_values.clone();
                pointer_values.extend(
                    brokk_bifrost_flow_lib::value_flow::identity_alias_closure_with_writebacks(
                        procedure.semantics(),
                        &seeds,
                        writebacks_by_procedure
                            .entry(procedure.durable_key())
                            .or_default(),
                    ),
                );
                pointer_values.extend(
                    procedure
                        .semantics()
                        .pointer_accesses()
                        .iter()
                        .map(|access| access.pointer),
                );
                pointer_values.extend(lifecycle.iter().filter_map(|fact| match fact {
                    LifecycleFact::Invalidation {
                        procedure: owner,
                        target: PointerInvalidationTarget::Pointer(pointer),
                        ..
                    } if owner.durable_key() == procedure.durable_key() => Some(*pointer),
                    LifecycleFact::Invalidation { .. } | LifecycleFact::ScopeEnd { .. } => None,
                }));
                let identity_projection = snapshot.clone().into_class_identity_projection();
                let retained_relations = identity_projection
                    .relations()
                    .iter()
                    .map(|relation| relation.id.clone())
                    .collect::<HashSet<_>>();
                for relation in snapshot
                    .relations()
                    .iter()
                    .filter(|relation| !retained_relations.contains(&relation.id))
                {
                    if go_pointer_assignment_conversion(relation).is_none()
                        && !storage_by_procedure[&procedure.durable_key()]
                            .proves_pointer_identity(relation)
                        && relation_touches_values(relation, &pointer_values)
                    {
                        unsupported_procedures.insert(procedure.durable_key());
                    }
                }
                ValueFlowInput::new(snapshot, status)
            })
            .collect();
        let flow = ValueFlowPlan::try_new_with_edge_kills(
            root,
            snapshots,
            bindings,
            source_specs,
            sink_specs,
            edge_kills,
        )?;
        let sources = flow
            .sources()
            .map(|(id, source)| {
                let metadata = source_metadata
                    .get(source.key())
                    .copied()
                    .expect("each planned pointer source has query-local metadata");
                (id, metadata)
            })
            .collect();
        let sink_ids = flow
            .sinks()
            .map(|(id, sink)| (sink.key(), id))
            .collect::<HashMap<_, _>>();
        let placement_observations = observation_keys
            .iter()
            .map(|key| {
                *sink_ids
                    .get(key)
                    .expect("each placement observation has a bound sink")
            })
            .collect();
        let observation_keys = observation_keys.into_iter().collect::<HashSet<_>>();
        let sinks = flow
            .sinks()
            .filter(|(_, sink)| !observation_keys.contains(sink.key()))
            .map(|(id, sink)| {
                let seed = sink_metadata
                    .get(sink.key())
                    .expect("each planned pointer access has query-local metadata")
                    .clone();
                (id, seed)
            })
            .collect();
        Ok(Self {
            flow,
            aliases: aliases.into_boxed_slice(),
            lifecycle: lifecycle.into_boxed_slice(),
            sources,
            sinks,
            placement_observations,
            unsupported_procedures,
            storage_by_procedure,
            pointer_transitions,
            barrier_out_at_sinks: false,
        })
    }
}

pub fn solve_pointer_provenance_on_snapshot<Provider>(
    provider: &Provider,
    plan: &PointerProvenancePlan,
    input: IcfgSolveInput<'_>,
    limits: OracleLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<PointerProvenanceResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_pointer_provenance_with_barrier(
        provider,
        plan,
        plan.barrier_out_at_sinks,
        input,
        limits,
        semantic_budget,
        request,
    )
}

/// Solve with the outgoing sink barrier chosen by the caller. The opaque plan
/// handle carries the option, because the plan behind it is shared.
pub fn solve_pointer_provenance_with_barrier<Provider>(
    provider: &Provider,
    plan: &PointerProvenancePlan,
    barrier_out_at_sinks: bool,
    input: IcfgSolveInput<'_>,
    limits: OracleLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<PointerProvenanceResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let flow = solve_value_flow_summaries_on_snapshot(
        provider,
        &plan.flow,
        input,
        limits,
        WitnessRetentionLimits::disabled(),
        semantic_budget,
        request,
    )?;
    let mut off = plan.resolve(flow, None);
    if !barrier_out_at_sinks {
        return Ok(off);
    }
    let barrier = plan.sink_barrier_reachability(&off, input, request)?;
    if barrier.restricts_nothing() {
        // An interrupted barrier, or one with no witness to filter, leaves the
        // OFF rows as the answer. Record how the barrier ended and its
        // coverage; rebuild nothing.
        off.set_sink_barrier(barrier.termination, barrier.complete);
        return Ok(off);
    }
    Ok(plan.resolve(off.into_value_flow(), Some(&barrier)))
}

impl PointerProvenancePlan {
    fn resolve(
        &self,
        flow: ValueFlowSummaryResult,
        barrier: Option<&sink_barrier::SinkBarrierReachability>,
    ) -> PointerProvenanceResult {
        #[cfg(test)]
        tests::RESOLVE_CALLS.with(|calls| calls.set(calls.get() + 1));
        let mut ordered_sinks = self.sinks.iter().collect::<Vec<_>>();
        ordered_sinks.sort_unstable_by_key(|(id, _)| **id);
        let mut accesses = ordered_sinks
            .iter()
            .map(|(_, seed)| PointerProvenanceAccess {
                procedure: seed.procedure.clone(),
                access: seed.access.clone(),
                origins: Vec::new(),
                incomplete_reasons: Vec::new(),
            })
            .collect::<Vec<_>>();
        if !self.unsupported_procedures.is_empty() {
            for access in &mut accesses {
                push_reason(
                    &mut access.incomplete_reasons,
                    PointerIncompleteReason::UnsupportedOperation,
                );
            }
        }
        let sink_indices = ordered_sinks
            .iter()
            .enumerate()
            .map(|(index, (id, _))| (**id, index))
            .collect::<HashMap<_, _>>();
        let mut moved_values_by_alias = HashMap::<usize, PointerMoveOrder>::default();
        let mut origins_by_access =
            HashMap::<(usize, OriginIdentity, PointerByteOffset), usize>::default();
        let observation_meetings = flow
            .meetings()
            .iter()
            .filter(|meeting| !self.sinks.contains_key(&meeting.sink()))
            .map(|meeting| (meeting.sink(), meeting.source()))
            .collect::<HashSet<_>>();

        for meeting in flow.meetings() {
            let Some(&access_index) = sink_indices.get(&meeting.sink()) else {
                continue;
            };
            let Some(source) = self.sources.get(&meeting.source()).copied() else {
                continue;
            };
            let (alias_index, lifecycle_fact) = match source {
                SourceMetadata::Alias(alias_index) => (alias_index, None),
                SourceMetadata::Lifecycle { alias, fact } => (alias, Some(fact)),
                SourceMetadata::Incomplete(reason) => {
                    push_reason(&mut accesses[access_index].incomplete_reasons, reason);
                    continue;
                }
            };
            let seed = &self.aliases[alias_index];
            let access = &accesses[access_index];
            let byte_offset = if self.storage_by_procedure[&access.procedure.durable_key()]
                .projected_pointers
                .contains(&access.access.pointer)
            {
                PointerByteOffset::Unknown
            } else {
                seed.alias.byte_offset
            };
            let result_origin_index = *origins_by_access
                .entry((access_index, seed.identity.clone(), byte_offset))
                .or_insert_with(|| {
                    let bounds = bounds_for(
                        &seed.origin_procedure,
                        &accesses[access_index].procedure,
                        &seed.origin,
                        byte_offset,
                        accesses[access_index].access.width,
                    );
                    if let PointerBounds::Incomplete(reason) = bounds {
                        push_reason(&mut accesses[access_index].incomplete_reasons, reason);
                    }
                    accesses[access_index]
                        .origins
                        .push(PointerProvenanceOrigin {
                            procedure: seed.origin_procedure.clone(),
                            origin: seed.origin.clone(),
                            byte_offset,
                            strength: seed.alias.strength,
                            bounds,
                            invalidations_before: Vec::new(),
                            scope_ends_before: Vec::new(),
                        });
                    accesses[access_index].origins.len() - 1
                });
            let access_point = accesses[access_index].access.point;
            let seed_is_may = seed.alias.strength == PointerRelationStrength::May;
            if seed_is_may {
                push_reason(
                    &mut accesses[access_index].incomplete_reasons,
                    PointerIncompleteReason::AmbiguousAlias,
                );
            }
            if let PointerOriginKind::StackPlace { place } = &seed.origin.kind {
                let semantics = seed.origin_procedure.semantics();
                let storage = &self.storage_by_procedure[&seed.origin_procedure.durable_key()];
                let base = storage.base(place);
                let move_before = storage.move_reaches.get(&base).is_some_and(|reached| {
                    if seed.origin_procedure == accesses[access_index].procedure {
                        reached.contains(&access_point)
                    } else {
                        let order = moved_values_by_alias.entry(alias_index).or_insert_with(|| {
                            pointer_values_after_move(&self.pointer_transitions, seed, reached)
                        });
                        let access = (
                            accesses[access_index].procedure.durable_key(),
                            accesses[access_index].access.pointer,
                        );
                        order.affected.contains(&access) || !order.reached.contains(&access)
                    }
                });
                if semantics.locator().language() == LanguageDialect::Standard(Language::Rust)
                    && move_before
                {
                    push_reason(
                        &mut accesses[access_index].incomplete_reasons,
                        PointerIncompleteReason::UnsupportedOperation,
                    );
                }
            }
            let access_procedure = accesses[access_index].procedure.clone();
            let access_kind = accesses[access_index].access.kind;
            let output = &mut accesses[access_index].origins[result_origin_index];
            if seed_is_may || matches!(meeting.may_status(), super::ValueFlowMayStatus::Unproven) {
                output.strength = PointerRelationStrength::May;
            }
            if let Some(fact_index) = lifecycle_fact {
                if lifecycle_is_at_point(
                    &self.lifecycle[fact_index],
                    &access_procedure,
                    access_point,
                ) {
                    continue;
                }
                match &self.lifecycle[fact_index] {
                    LifecycleFact::Invalidation { procedure, row, .. } => {
                        if !(row.cause == PointerInvalidationCause::PointeeDropped
                            && access_kind == PointerAccessKind::WriteWithoutDrop)
                            && barrier.is_none_or(|barrier| {
                                barrier.reaches(
                                    fact_index,
                                    &seed.identity,
                                    &access_procedure,
                                    access_point,
                                )
                            })
                        {
                            push_invalidation(
                                &mut output.invalidations_before,
                                PointerInvalidationWitness {
                                    procedure: procedure.clone(),
                                    invalidation: row.clone(),
                                    path_status: meeting.may_status(),
                                },
                            );
                        }
                    }
                    LifecycleFact::ScopeEnd { procedure, row, .. } => {
                        push_scope_end(
                            &mut output.scope_ends_before,
                            PointerScopeEndWitness {
                                procedure: procedure.clone(),
                                scope_end: row.clone(),
                                path_status: meeting.may_status(),
                            },
                        );
                    }
                }
            }
            for (fact_index, fact) in self.lifecycle.iter().enumerate() {
                let LifecycleFact::Invalidation {
                    procedure,
                    row,
                    placement: Some(placement),
                    ..
                } = fact
                else {
                    continue;
                };
                if placement.trigger_alias == alias_index
                    && observation_meetings.contains(&(
                        self.placement_observations[placement.observation],
                        self.aliases[placement.trigger_alias].trigger_id,
                    ))
                    && placement.procedure == access_procedure
                    && !(row.cause == PointerInvalidationCause::PointeeDropped
                        && access_kind == PointerAccessKind::WriteWithoutDrop)
                    && control_reaches(&placement.procedure, placement.point, access_point)
                    && barrier.is_none_or(|barrier| {
                        barrier.reaches(fact_index, &seed.identity, &access_procedure, access_point)
                    })
                {
                    push_invalidation(
                        &mut output.invalidations_before,
                        PointerInvalidationWitness {
                            procedure: procedure.clone(),
                            invalidation: row.clone(),
                            path_status: meeting.may_status(),
                        },
                    );
                }
            }
        }

        for access in &mut accesses {
            if !flow.is_complete() {
                push_reason(
                    &mut access.incomplete_reasons,
                    PointerIncompleteReason::AmbiguousAlias,
                );
            }
            if !self.unsupported_procedures.is_empty() {
                push_reason(
                    &mut access.incomplete_reasons,
                    PointerIncompleteReason::UnsupportedOperation,
                );
                for origin in &mut access.origins {
                    origin.strength = PointerRelationStrength::May;
                    origin.bounds =
                        PointerBounds::Incomplete(PointerIncompleteReason::UnsupportedOperation);
                }
            }
            if access.origins.is_empty() {
                push_reason(
                    &mut access.incomplete_reasons,
                    PointerIncompleteReason::AmbiguousOrigin,
                );
                continue;
            }
            let mut distinct_origins = HashSet::default();
            let mut offsets_by_origin =
                HashMap::<OriginIdentity, HashSet<PointerByteOffset>>::default();
            for origin in &access.origins {
                let identity = OriginIdentity::new(&origin.procedure, origin.origin.id);
                distinct_origins.insert(identity.clone());
                offsets_by_origin
                    .entry(identity)
                    .or_default()
                    .insert(origin.byte_offset);
            }
            let ambiguous_origin = distinct_origins.len() > 1;
            let ambiguous_offset = offsets_by_origin.values().any(|offsets| offsets.len() > 1);
            if ambiguous_origin || ambiguous_offset {
                for origin in &mut access.origins {
                    origin.strength = PointerRelationStrength::May;
                }
                if ambiguous_origin {
                    push_reason(
                        &mut access.incomplete_reasons,
                        PointerIncompleteReason::AmbiguousOrigin,
                    );
                }
                if ambiguous_offset {
                    push_reason(
                        &mut access.incomplete_reasons,
                        PointerIncompleteReason::AmbiguousAlias,
                    );
                }
            }
        }

        let mut result = PointerProvenanceResult::from_parts(accesses.into_boxed_slice(), flow);
        if let Some(barrier) = barrier {
            result.set_sink_barrier(barrier.termination, barrier.complete);
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StorageNode {
    Place(SemanticPlace),
    Value(ValueId),
}

/// Index structural storage producers once, then memoize each functional
/// projection chain. Ambiguous producers and cycles retain unresolved places.
#[derive(Debug)]
struct PointerStorageIndex {
    bases: HashMap<SemanticPlace, SemanticPlace>,
    move_reaches: HashMap<SemanticPlace, HashSet<ProgramPointId>>,
    projected_pointers: HashSet<ValueId>,
    exact_aliases: HashMap<ValueId, HashSet<(PointerOriginId, i128)>>,
    exact_aliases_at: HashMap<(ProgramPointId, ValueId), HashSet<(PointerOriginId, i128)>>,
    inexact_aliases: HashSet<ValueId>,
}

impl PointerStorageIndex {
    fn new(semantics: &ProcedureSemantics) -> Self {
        use crate::analyzer::semantic::{MemoryLocationKind, SemanticLocator, SemanticRole};
        let mut next = HashMap::<StorageNode, StorageNode>::default();
        let mut ambiguous = HashSet::default();
        let mut insert = |source: StorageNode, target: StorageNode| {
            if ambiguous.contains(&source) {
                return;
            }
            if next.get(&source).is_some_and(|old| *old != target) {
                next.remove(&source);
                ambiguous.insert(source);
            } else {
                next.insert(source, target);
            }
        };
        for value in semantics.values() {
            if matches!(
                value.kind,
                SemanticValueKind::Local | SemanticValueKind::Parameter { .. }
            ) && let Some(source) = semantics.source_mapping(value.source)
            {
                let locator = &source.locator;
                insert(
                    StorageNode::Value(value.id),
                    StorageNode::Place(SemanticPlace::LocalBinding(SemanticLocator::new(
                        locator.mount(),
                        locator.path().clone(),
                        locator.language(),
                        locator.declaration().clone(),
                        SemanticRole::Value,
                        locator.anchor(),
                    ))),
                );
            }
        }
        for location in semantics.memory_locations() {
            if let MemoryLocationKind::Field { base, .. } = location.kind {
                insert(
                    StorageNode::Place(SemanticPlace::MemoryLocation(location.id)),
                    StorageNode::Value(base),
                );
            }
        }
        // A raw field address projects its field place without loading it:
        // the AddressOf from the field's base, at the point that created the
        // field location, names that place. Keying by (base, point source)
        // keeps `x.inner.f` linked through `x.inner` to `x`'s binding.
        let mut raw_field_places = HashMap::<
            (ValueId, crate::analyzer::semantic::SourceMappingId),
            Option<crate::analyzer::semantic::MemoryLocationId>,
        >::default();
        for location in semantics.memory_locations() {
            if let MemoryLocationKind::Field { base, .. } = location.kind {
                raw_field_places
                    .entry((base, location.source))
                    .and_modify(|unique| *unique = None)
                    .or_insert(Some(location.id));
            }
        }
        for point in semantics.points() {
            for event in point.events.iter() {
                match event.effect {
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Local | ValueFlowKind::Parameter | ValueFlowKind::Receiver,
                        source,
                        target,
                    } if !matches!(
                        semantics.value(target).map(|value| &value.kind),
                        Some(SemanticValueKind::Local | SemanticValueKind::Parameter { .. })
                    ) =>
                    {
                        insert(StorageNode::Value(target), StorageNode::Value(source));
                    }
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::AddressOf,
                        source,
                        target,
                    } => {
                        if let Some(Some(location)) = raw_field_places.get(&(source, point.source))
                        {
                            insert(
                                StorageNode::Value(target),
                                StorageNode::Place(SemanticPlace::MemoryLocation(*location)),
                            );
                        }
                    }
                    SemanticEffect::MemoryLoad {
                        location, result, ..
                    } => {
                        insert(
                            StorageNode::Value(result),
                            StorageNode::Place(SemanticPlace::MemoryLocation(location)),
                        );
                    }
                    _ => {}
                }
            }
        }
        let mut resolved = HashMap::<StorageNode, Option<SemanticPlace>>::default();
        for start in next.keys() {
            if resolved.contains_key(start) {
                continue;
            }
            let mut path = Vec::new();
            let mut seen = HashSet::default();
            let mut current = start.clone();
            let result = loop {
                if let Some(result) = resolved.get(&current) {
                    break result.clone();
                }
                if !seen.insert(current.clone()) {
                    break None;
                }
                path.push(current.clone());
                if let StorageNode::Place(SemanticPlace::LocalBinding(binding)) = &current {
                    break Some(SemanticPlace::LocalBinding(binding.clone()));
                }
                let Some(target) = next.get(&current) else {
                    break None;
                };
                current = target.clone();
            };
            for node in path {
                resolved.insert(node, result.clone());
            }
        }
        let bases = resolved
            .into_iter()
            .filter_map(|(node, base)| match (node, base) {
                (StorageNode::Place(place), Some(base)) => Some((place, base)),
                _ => None,
            })
            .collect();
        // A field projection is either a field load, or a raw field address,
        // which projects the base's storage without reading it: an AddressOf
        // from a value that is the base of a field location.
        let field_bases = semantics
            .memory_locations()
            .iter()
            .filter_map(|location| match &location.kind {
                MemoryLocationKind::Field { base, .. } => Some(*base),
                _ => None,
            })
            .collect::<HashSet<_>>();
        let field_loads = semantics
            .points()
            .iter()
            .flat_map(|point| point.events.iter())
            .filter_map(|event| match event.effect {
                SemanticEffect::MemoryLoad {
                    location, result, ..
                } if semantics.memory_location(location).is_some_and(|location| {
                    matches!(location.kind, MemoryLocationKind::Field { .. })
                }) =>
                {
                    Some(result)
                }
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::AddressOf,
                    source,
                    target,
                } if field_bases.contains(&source) => Some(target),
                _ => None,
            })
            .collect::<HashSet<_>>();
        let mut projected = HashSet::default();
        let mut successors = HashMap::<ValueId, Vec<ValueId>>::default();
        for point in semantics.points() {
            for event in &point.events {
                match event.effect {
                    SemanticEffect::ValueFlow { kind: ValueFlowKind::AddressOf, source, target }
                        if field_loads.contains(&source) && point.events.iter().any(|event| matches!(event.effect,
                            SemanticEffect::ValueFlow { kind: ValueFlowKind::Local, target: alias, .. } if alias == target)) => { projected.insert(target); }
                    SemanticEffect::ValueFlow { kind: ValueFlowKind::AddressOf, .. } => {}
                    SemanticEffect::ValueFlow { source, target, .. } => { successors.entry(source).or_default().push(target); }
                    SemanticEffect::Assignment { target, value } => { successors.entry(value).or_default().push(target); }
                    _ => {}
                }
            }
        }
        let mut pending = projected.iter().copied().collect::<Vec<_>>();
        while let Some(value) = pending.pop() {
            for target in successors.get(&value).into_iter().flatten() {
                if projected.insert(*target) {
                    pending.push(*target);
                }
            }
        }
        let mut index = Self {
            bases,
            move_reaches: HashMap::default(),
            projected_pointers: projected,
            exact_aliases: HashMap::default(),
            exact_aliases_at: HashMap::default(),
            inexact_aliases: HashSet::default(),
        };
        for alias in semantics.pointer_aliases() {
            index.record_alias(alias, semantics);
        }
        if semantics.locator().language() == LanguageDialect::Standard(Language::Rust) {
            let addressed = semantics
                .pointer_origins()
                .iter()
                .filter_map(|origin| match &origin.kind {
                    PointerOriginKind::StackPlace { place } => Some(index.base(place)),
                    PointerOriginKind::Allocation { .. } => None,
                })
                .collect::<HashSet<_>>();
            for moved in semantics.move_outs() {
                let base = index.base(&moved.place);
                if addressed.contains(&base) {
                    index
                        .move_reaches
                        .entry(base)
                        .or_default()
                        .insert(moved.point);
                }
            }
        }
        let mut control = HashMap::<ProgramPointId, Vec<ProgramPointId>>::default();
        for edge in semantics.control_edges() {
            control
                .entry(edge.source_point)
                .or_default()
                .push(edge.target_point);
        }
        for reached in index.move_reaches.values_mut() {
            let mut pending = reached.iter().copied().collect::<Vec<_>>();
            while let Some(point) = pending.pop() {
                for target in control.get(&point).into_iter().flatten() {
                    if reached.insert(*target) {
                        pending.push(*target);
                    }
                }
            }
        }
        index
    }

    fn record_alias(&mut self, alias: &PointerAlias, semantics: &ProcedureSemantics) {
        if let PointerByteOffset::Exact(offset) = alias.byte_offset
            && alias.strength == PointerRelationStrength::Must
            && semantics
                .evidence_row(alias.evidence)
                .is_some_and(|evidence| {
                    evidence
                        .proof
                        .establishes_complete_evidence(&evidence.completeness)
                })
        {
            self.exact_aliases
                .entry(alias.pointer)
                .or_default()
                .insert((alias.origin, offset));
            self.exact_aliases_at
                .entry((alias.point, alias.pointer))
                .or_default()
                .insert((alias.origin, offset));
        } else {
            self.inexact_aliases.insert(alias.pointer);
        }
    }

    /// Native Must aliases can prove an address-preserving coercion even
    /// when a generic runtime-class conversion cannot preserve class.
    fn proves_pointer_identity(&self, relation: &ValueFlowRelation) -> bool {
        let (ValueFlowEndpoint::Value(source), ValueFlowEndpoint::Value(target)) =
            (&relation.source, &relation.target)
        else {
            return false;
        };
        if source.procedure() != relation.point.procedure()
            || target.procedure() != relation.point.procedure()
            || self.inexact_aliases.contains(&source.id())
            || self.inexact_aliases.contains(&target.id())
        {
            return false;
        }
        self.exact_aliases
            .get(&source.id())
            .zip(
                self.exact_aliases_at
                    .get(&(relation.point.id(), target.id())),
            )
            .is_some_and(|(source, target)| !source.is_empty() && source == target)
    }

    fn base(&self, place: &SemanticPlace) -> SemanticPlace {
        self.bases.get(place).unwrap_or(place).clone()
    }
}

/// Propagate unknown projected offsets through the same local and exact call
/// bindings as pointer values, including callee-formal reborrows and returns.
fn propagate_projected_pointers(
    procedures: &[ProcedureHandle],
    bindings: &[ValueFlowInput<CallBindings>],
    storage: &mut HashMap<ProcedureKey, PointerStorageIndex>,
) -> PointerTransitions {
    let mut next = PointerTransitions::default();
    let mut ports = HashMap::<(ProcedureKey, ProcedurePortKind), Vec<ValueId>>::default();
    for procedure in procedures {
        let owner = procedure.durable_key();
        for value in procedure.semantics().values() {
            let kind = match value.kind {
                SemanticValueKind::Parameter { ordinal, .. } => {
                    Some(ProcedurePortKind::Parameter { ordinal })
                }
                SemanticValueKind::Receiver { .. } => Some(ProcedurePortKind::Receiver),
                SemanticValueKind::Return => Some(ProcedurePortKind::NormalReturn),
                _ => None,
            };
            if let Some(kind) = kind {
                ports
                    .entry((owner.clone(), kind))
                    .or_default()
                    .push(value.id);
            }
        }
        for event in procedure
            .semantics()
            .points()
            .iter()
            .flat_map(|point| point.events.iter())
        {
            let pair = match event.effect {
                SemanticEffect::Assignment { target, value } => Some((value, target)),
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::AddressOf,
                    ..
                } => None,
                SemanticEffect::ValueFlow { source, target, .. } => Some((source, target)),
                _ => None,
            };
            if let Some((source, target)) = pair {
                next.entry((owner.clone(), source))
                    .or_default()
                    .push(PointerTransition {
                        target: (owner.clone(), target),
                        boundary: None,
                    });
            }
        }
    }
    for input in bindings {
        let bindings = input.value();
        if !call_binding_is_proven_complete(bindings) {
            continue;
        }
        let caller = bindings.call().procedure().durable_key();
        let callee = bindings.callee();
        for (kind, actual) in proven_pointer_actuals(bindings) {
            for formal in ports
                .get(&(callee.durable_key(), kind))
                .into_iter()
                .flatten()
            {
                next.entry((caller.clone(), actual))
                    .or_default()
                    .push(PointerTransition {
                        target: (callee.durable_key(), *formal),
                        boundary: Some(
                            bindings
                                .call()
                                .procedure()
                                .semantics()
                                .call_site(bindings.call().id())
                                .expect("validated call")
                                .point,
                        ),
                    });
            }
        }
        for binding in bindings.bindings() {
            if let CallBinding::NormalReturn { result, formal, .. } = binding {
                if bindings
                    .port_step(crate::analyzer::semantic::CallBindingPort::Result(result))
                    .incomplete
                    .is_some()
                {
                    continue;
                }
                for value in ports
                    .get(&(callee.durable_key(), formal.kind()))
                    .into_iter()
                    .flatten()
                {
                    next.entry((callee.durable_key(), *value))
                        .or_default()
                        .push(PointerTransition {
                            target: (caller.clone(), result.id()),
                            boundary: Some(callee.semantics().normal_exit_point()),
                        });
                }
            }
        }
    }
    let mut seen = storage
        .iter()
        .flat_map(|(owner, index)| {
            index
                .projected_pointers
                .iter()
                .map(|value| (owner.clone(), *value))
        })
        .collect::<HashSet<_>>();
    let mut pending = seen.iter().cloned().collect::<Vec<_>>();
    while let Some(key) = pending.pop() {
        for target in next.get(&key).into_iter().flatten() {
            if seen.insert(target.target.clone()) {
                pending.push(target.target.clone());
            }
        }
    }
    for (owner, value) in seen {
        if let Some(index) = storage.get_mut(&owner) {
            index.projected_pointers.insert(value);
        }
    }
    next
}

#[derive(Default)]
struct PointerMoveOrder {
    affected: HashSet<PointerValueKey>,
    reached: HashSet<PointerValueKey>,
}

/// Reuse indexed carrier/call transitions once per alias. A move affects a
/// helper only across a call boundary reachable after that move, and only
/// when this pointer value reaches the matching actual/formal binding.
fn pointer_values_after_move(
    transitions: &PointerTransitions,
    seed: &AliasSeed,
    move_reaches: &HashSet<ProgramPointId>,
) -> PointerMoveOrder {
    let origin = seed.origin_procedure.durable_key();
    let after_return = seed.procedure != seed.origin_procedure
        && move_reaches.contains(&seed.origin_procedure.semantics().normal_exit_point());
    let start = (seed.procedure.durable_key(), seed.alias.pointer);
    let mut seen = HashSet::default();
    let mut order = PointerMoveOrder::default();
    let mut pending = vec![(start, after_return)];
    while let Some((key, after_move)) = pending.pop() {
        if !seen.insert((key.clone(), after_move)) {
            continue;
        }
        order.reached.insert(key.clone());
        if after_move {
            order.affected.insert(key.clone());
        }
        for transition in transitions.get(&key).into_iter().flatten() {
            let after_move = after_move
                || (key.0 == origin
                    && transition
                        .boundary
                        .is_some_and(|point| move_reaches.contains(&point)));
            pending.push((transition.target.clone(), after_move));
        }
    }
    order
}

/// Go emits this descriptor for assignment-context conversions, which retain
/// the pointer's address. Other class-identity-excluded operations stay typed
/// incomplete when they touch a tracked pointer value.
fn go_pointer_assignment_conversion(relation: &ValueFlowRelation) -> Option<(ValueId, ValueId)> {
    let procedure = relation.point.procedure();
    if procedure.semantics().locator().language() != LanguageDialect::Standard(Language::Go)
        || relation.kind != ValueFlowRelationKind::LanguageDefined
    {
        return None;
    }
    let point = procedure
        .semantics()
        .point(relation.point.id())
        .expect("validated relation belongs to a live program point");
    let event = point
        .events
        .get(relation.event_index as usize)
        .expect("validated relation names a live semantic event");
    let SemanticEffect::ValueFlow {
        kind: ValueFlowKind::LanguageDefined,
        source,
        target,
    } = event.effect
    else {
        return None;
    };
    if !matches!(
        procedure.semantics().value(target).map(|value| &value.kind),
        Some(SemanticValueKind::LanguageDefined(name)) if name.as_ref() == "go.assignment_conversion"
    ) {
        return None;
    }
    Some((source, target))
}

fn relation_touches_values(relation: &ValueFlowRelation, values: &HashSet<ValueId>) -> bool {
    [&relation.source, &relation.target].into_iter().any(|endpoint| {
        matches!(endpoint, ValueFlowEndpoint::Value(value) if values.contains(&value.id()))
    })
}

fn invalidation_reaches_normal_exit(procedure: &ProcedureHandle, point: ProgramPointId) -> bool {
    let semantics = procedure.semantics();
    let normal_exit = semantics.normal_exit_point();
    let mut reached = HashSet::default();
    let mut pending = vec![point];
    while let Some(point) = pending.pop() {
        if point == normal_exit {
            return true;
        }
        if !reached.insert(point) {
            continue;
        }
        pending.extend(
            semantics
                .control_edges()
                .iter()
                .filter(|edge| edge.source_point == point)
                .map(|edge| edge.target_point),
        );
    }
    false
}

fn called_procedure_closure(
    root: ProcedureKey,
    callees: &HashMap<ProcedureKey, HashSet<ProcedureKey>>,
) -> HashSet<ProcedureKey> {
    let mut reached = HashSet::default();
    let mut pending = vec![root];
    while let Some(procedure) = pending.pop() {
        if !reached.insert(procedure.clone()) {
            continue;
        }
        pending.extend(callees.get(&procedure).into_iter().flatten().cloned());
    }
    reached
}

struct NormalReturnValueFacts {
    reachable_values: HashSet<ValueId>,
    return_points: Vec<ProgramPointId>,
}

fn normal_return_value_facts(procedure: &ProcedureHandle) -> NormalReturnValueFacts {
    let semantics = procedure.semantics();
    let mut predecessors = HashMap::<ValueId, Vec<ValueId>>::default();
    let mut reachable_values = HashSet::default();
    let mut return_points = Vec::new();
    let rust = semantics.locator().language() == LanguageDialect::Standard(Language::Rust);
    for point in semantics.points() {
        for (index, event) in point.events.iter().enumerate() {
            match event.effect {
                SemanticEffect::Assignment { target, value }
                    if !rust || !point.assignment_has_transfer_marker(index) =>
                {
                    predecessors.entry(target).or_default().push(value);
                }
                SemanticEffect::ValueFlow {
                    source,
                    target,
                    kind,
                } if !rust
                    || (kind.preserves_runtime_class()
                        && !matches!(kind, ValueFlowKind::AddressOf)) =>
                {
                    // A returned address does not return the pointer stored
                    // there; a loaded pointer likewise needs contents evidence.
                    predecessors.entry(target).or_default().push(source);
                }
                SemanticEffect::ProcedureReturn { value: Some(value) } => {
                    reachable_values.insert(value);
                    return_points.push(point.id);
                }
                _ => {}
            }
        }
    }
    let mut pending = reachable_values.iter().copied().collect::<Vec<_>>();
    while let Some(target) = pending.pop() {
        for source in predecessors.get(&target).into_iter().flatten() {
            if reachable_values.insert(*source) {
                pending.push(*source);
            }
        }
    }
    NormalReturnValueFacts {
        reachable_values,
        return_points,
    }
}

fn pointer_alias_reaches_normal_return(
    procedure: &ProcedureHandle,
    alias: &PointerAlias,
    return_facts: &NormalReturnValueFacts,
) -> bool {
    return_facts.reachable_values.contains(&alias.pointer)
        && return_facts
            .return_points
            .iter()
            .any(|point| control_reaches(procedure, alias.point, *point))
}

fn control_reaches(
    procedure: &ProcedureHandle,
    source: ProgramPointId,
    target: ProgramPointId,
) -> bool {
    let mut reached = HashSet::default();
    let mut pending = vec![source];
    while let Some(point) = pending.pop() {
        if point == target {
            return true;
        }
        if !reached.insert(point) {
            continue;
        }
        pending.extend(
            procedure
                .semantics()
                .control_edges()
                .iter()
                .filter(|edge| edge.source_point == point)
                .map(|edge| edge.target_point),
        );
    }
    false
}

fn formal_kinds_reaching_pointer(
    procedure: &ProcedureHandle,
    pointer: ValueId,
    writebacks: &brokk_bifrost_flow_lib::value_flow::SelfAddressedWritebacks,
) -> HashSet<ProcedurePortKind> {
    let semantics = procedure.semantics();
    semantics
        .values()
        .iter()
        .filter_map(|value| {
            let kind = match value.kind {
                SemanticValueKind::Parameter { ordinal, .. } => {
                    ProcedurePortKind::Parameter { ordinal }
                }
                SemanticValueKind::Receiver { .. } => ProcedurePortKind::Receiver,
                _ => return None,
            };
            brokk_bifrost_flow_lib::value_flow::identity_alias_closure_with_writebacks(
                semantics,
                &std::iter::once(value.id).collect(),
                writebacks,
            )
            .contains(&pointer)
            .then_some(kind)
        })
        .collect()
}

fn call_binding_is_proven_complete(bindings: &CallBindings) -> bool {
    bindings.coverage().is_exhaustive()
        && matches!(bindings.candidate().proof(), ProofStatus::Proven)
        && matches!(
            bindings.candidate().completeness(),
            EvidenceCompleteness::Complete
        )
}

fn proven_pointer_actuals(bindings: &CallBindings) -> Vec<(ProcedurePortKind, ValueId)> {
    let mut actuals = Vec::new();
    for binding in bindings.bindings() {
        match binding {
            CallBinding::Receiver { actual, formal, .. }
                if formal.kind() == ProcedurePortKind::Receiver =>
            {
                actuals.push((formal.kind(), actual.id()));
            }
            CallBinding::ArgumentGroup(group) if group.coverage().is_exhaustive() => {
                for mapping in group.mappings() {
                    if matches!(mapping.proof(), ProofStatus::Proven)
                        && matches!(mapping.completeness(), EvidenceCompleteness::Complete)
                        && mapping.value().preserves_reference_identity()
                    {
                        actuals.push((
                            mapping.value().formal().kind(),
                            mapping.value().actual().value().id(),
                        ));
                    }
                }
            }
            CallBinding::ImplicitArgument { source, formal, .. }
                if source.procedure() == bindings.call().procedure() =>
            {
                actuals.push((formal.kind(), source.id()));
            }
            CallBinding::Receiver { .. }
            | CallBinding::ArgumentGroup(_)
            | CallBinding::ImplicitArgument { .. }
            | CallBinding::NormalReturn { .. }
            | CallBinding::ExceptionalReturn { .. } => {}
        }
    }
    actuals.retain(|(_, actual)| {
        let Some(value) = bindings.call().procedure().value_handle(*actual) else {
            return false;
        };
        bindings
            .port_step(crate::analyzer::semantic::CallBindingPort::Actual(&value))
            .incomplete
            .is_none()
    });
    actuals
}

/// Whether a write that initializes without dropping may clear this
/// invalidation. Only a `Must` pointee drop qualifies: the lowering emits it
/// for an uncast pointer binding of a proven dropping type, so a later
/// `ptr::write` through the same binding writes that same type. A `May` drop
/// (unknown or generic pointee, or a drop through a pointer cast, where the
/// dropped type can differ from the type the write covers) is never cleared.
fn drop_is_reinitializable(fact: &LifecycleFact) -> bool {
    matches!(
        fact,
        LifecycleFact::Invalidation { row, .. }
            if row.cause == PointerInvalidationCause::PointeeDropped
                && row.strength == PointerRelationStrength::Must
    )
}

#[allow(clippy::too_many_arguments)]
fn append_lifecycle_source(
    fact: &LifecycleFact,
    fact_index: usize,
    alias_index: usize,
    trigger: ValueFlowSourceId,
    pointer: ValueId,
    source_specs: &mut ValueFlowSources,
    source_metadata: &mut HashMap<ValueFlowEventKey, SourceMetadata>,
    edge_kills: &mut Vec<ValueFlowEdgeKillSpec>,
) -> Result<ValueFlowSourceId, ValueFlowPlanError> {
    if source_specs.len() == MAX_VALUE_FLOW_SOURCES {
        return Err(ValueFlowPlanError::LimitExceeded);
    }
    let (procedure, point_id, ending_edge) = lifecycle_observation(fact);
    let point = procedure
        .point_handle(point_id)
        .expect("validated lifecycle row names a live point");
    let key = source_event_key(&point, source_specs.len())?;
    let carrier = value_carrier(procedure, pointer);
    let phase = match fact {
        // A point-scoped end is in force on entry to its continuation. Observe
        // it before return/value-transfer effects at that point so the ended
        // pointer can still flow through the transfer to its caller.
        LifecycleFact::ScopeEnd {
            row:
                ScopeEndFact {
                    at: ScopeEndAt::Point(_),
                    ..
                },
            ..
        } => ValueFlowObservationPhase::BeforeEffects,
        LifecycleFact::Invalidation { .. } | LifecycleFact::ScopeEnd { .. } => {
            ValueFlowObservationPhase::AfterEffects
        }
    };
    let trigger = source_specs.intern_list(vec![trigger]);
    let id = source_specs.push(
        ValueFlowSourceSpec::new(
            key.clone(),
            point.clone(),
            phase,
            carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        )
        .when_sources_reach(trigger),
    );
    source_metadata.insert(
        key,
        SourceMetadata::Lifecycle {
            alias: alias_index,
            fact: fact_index,
        },
    );
    if let Some((end_target, end_kind)) = ending_edge {
        for edge in procedure.semantics().control_edges().iter().filter(|edge| {
            edge.source_point == point_id
                && (edge.target_point != end_target || edge.kind != end_kind)
        }) {
            if edge_kills.len() == MAX_VALUE_FLOW_RELATIONS {
                return Err(ValueFlowPlanError::LimitExceeded);
            }
            edge_kills.push(ValueFlowEdgeKillSpec {
                call_to_return: false,
                point: point.clone(),
                target: edge.target_point,
                kind: edge.kind,
                carrier: carrier.clone(),
                sources: source_specs.intern_list(vec![id]),
                labels: None,
            });
        }
    }
    Ok(id)
}

fn source_event_key(
    point: &ProgramPointHandle,
    ordinal: usize,
) -> Result<ValueFlowEventKey, ValueFlowPlanError> {
    let ordinal = u32::try_from(ordinal).map_err(|_| ValueFlowPlanError::LimitExceeded)?;
    ValueFlowEventKey::at_point(point, ordinal, ValueFlowEventKind::Source)
        .map_err(ValueFlowPlanError::from)
}

fn sink_event_key(
    point: &ProgramPointHandle,
    ordinal: usize,
) -> Result<ValueFlowEventKey, ValueFlowPlanError> {
    let ordinal = u32::try_from(ordinal).map_err(|_| ValueFlowPlanError::LimitExceeded)?;
    ValueFlowEventKey::at_point(point, ordinal, ValueFlowEventKind::Sink)
        .map_err(ValueFlowPlanError::from)
}

fn lifecycle_is_at_point(
    fact: &LifecycleFact,
    procedure: &ProcedureHandle,
    point: ProgramPointId,
) -> bool {
    let (observation_procedure, observation_point, _) = lifecycle_observation(fact);
    observation_procedure == procedure && observation_point == point
}

fn lifecycle_observation(
    fact: &LifecycleFact,
) -> (
    &ProcedureHandle,
    ProgramPointId,
    Option<(ProgramPointId, ControlEdgeKind)>,
) {
    match fact {
        LifecycleFact::Invalidation { procedure, row, .. } => (procedure, row.point, None),
        LifecycleFact::ScopeEnd { procedure, row, .. } => match row.at {
            ScopeEndAt::Point(point) => (procedure, point, None),
            ScopeEndAt::Edge {
                source_point,
                target_point,
                kind,
            } => (procedure, source_point, Some((target_point, kind))),
        },
    }
}

fn value_carrier(procedure: &ProcedureHandle, value: ValueId) -> ValueFlowCarrier {
    // Return effects use the normal-return port, including while explicit
    // returns traverse cleanup continuations before the actual exit edge.
    // A Return value carrier would miss sources that already reached that port.
    if procedure
        .semantics()
        .value(value)
        .is_some_and(|value| matches!(value.kind, SemanticValueKind::Return))
    {
        return ValueFlowCarrier::Port(ProcedurePortHandle::normal_return(procedure.clone()));
    }
    ValueFlowCarrier::for_value(
        procedure
            .value_handle(value)
            .expect("validated pointer row names a live value"),
    )
}

fn bounds_for(
    origin_procedure: &ProcedureHandle,
    access_procedure: &ProcedureHandle,
    origin: &PointerOrigin,
    offset: PointerByteOffset,
    width: PointerAccessWidth,
) -> PointerBounds {
    checked_bounds(
        origin.byte_extent,
        byte_offset(origin_procedure.semantics(), offset),
        access_width(access_procedure.semantics(), width),
    )
}

fn checked_bounds(
    extent: Option<u128>,
    offset: Result<(i128, i128), PointerIncompleteReason>,
    width: Result<u128, PointerIncompleteReason>,
) -> PointerBounds {
    let Some(extent) = extent else {
        return PointerBounds::Incomplete(PointerIncompleteReason::UnknownAllocationExtent);
    };
    let width = match width {
        Ok(width) => width,
        Err(reason) => return PointerBounds::Incomplete(reason),
    };
    let Ok(width) = i128::try_from(width) else {
        return PointerBounds::Incomplete(PointerIncompleteReason::OffsetOverflow);
    };
    let (minimum, maximum) = match offset {
        Ok(offset) => offset,
        Err(reason) => return PointerBounds::Incomplete(reason),
    };
    if minimum > maximum {
        return PointerBounds::Incomplete(PointerIncompleteReason::UnknownLayout);
    }
    if maximum < 0 {
        return PointerBounds::OutOfBounds;
    }
    if minimum < 0 {
        return PointerBounds::MayBeOutOfBounds;
    }
    let Some(minimum_end) = minimum.checked_add(width) else {
        return PointerBounds::Incomplete(PointerIncompleteReason::OffsetOverflow);
    };
    let Some(maximum_end) = maximum.checked_add(width) else {
        return PointerBounds::Incomplete(PointerIncompleteReason::OffsetOverflow);
    };
    let minimum_end = u128::try_from(minimum_end)
        .expect("a non-negative offset plus a non-negative width stays non-negative");
    let maximum_end = u128::try_from(maximum_end)
        .expect("a non-negative offset plus a non-negative width stays non-negative");
    if minimum_end > extent {
        PointerBounds::OutOfBounds
    } else if maximum_end <= extent {
        PointerBounds::InBounds
    } else {
        PointerBounds::MayBeOutOfBounds
    }
}

fn byte_offset(
    semantics: &ProcedureSemantics,
    offset: PointerByteOffset,
) -> Result<(i128, i128), PointerIncompleteReason> {
    match offset {
        PointerByteOffset::Exact(offset) => Ok((offset, offset)),
        PointerByteOffset::Range { minimum, maximum } => Ok((minimum, maximum)),
        PointerByteOffset::Unknown => Err(PointerIncompleteReason::UnknownLayout),
        PointerByteOffset::Value(value) => match semantics.value(value).map(|value| &value.kind) {
            Some(SemanticValueKind::SignedInteger(value)) => Ok((*value, *value)),
            Some(SemanticValueKind::UnsignedInteger(value)) => {
                let value =
                    i128::try_from(*value).map_err(|_| PointerIncompleteReason::OffsetOverflow)?;
                Ok((value, value))
            }
            _ => Err(PointerIncompleteReason::UnknownLayout),
        },
    }
}

fn access_width(
    semantics: &ProcedureSemantics,
    width: PointerAccessWidth,
) -> Result<u128, PointerIncompleteReason> {
    match width {
        PointerAccessWidth::Exact(width) => Ok(width),
        PointerAccessWidth::Unknown => Err(PointerIncompleteReason::UnknownLayout),
        PointerAccessWidth::ValueTimes { value, multiplier } => {
            let Some(value) = semantics.value(value).map(|value| &value.kind) else {
                return Err(PointerIncompleteReason::UnknownLayout);
            };
            let value = match value {
                SemanticValueKind::UnsignedInteger(value) => *value,
                SemanticValueKind::SignedInteger(value) => {
                    u128::try_from(*value).map_err(|_| PointerIncompleteReason::OffsetOverflow)?
                }
                _ => return Err(PointerIncompleteReason::UnknownLayout),
            };
            value
                .checked_mul(multiplier)
                .ok_or(PointerIncompleteReason::OffsetOverflow)
        }
    }
}

fn push_reason(reasons: &mut Vec<PointerIncompleteReason>, reason: PointerIncompleteReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn push_invalidation(
    witnesses: &mut Vec<PointerInvalidationWitness>,
    witness: PointerInvalidationWitness,
) {
    if let Some(existing) = witnesses.iter_mut().find(|existing| {
        existing.procedure == witness.procedure && existing.invalidation == witness.invalidation
    }) {
        if witness.path_status == super::ValueFlowMayStatus::Proven {
            existing.path_status = super::ValueFlowMayStatus::Proven;
        }
    } else {
        witnesses.push(witness);
    }
}

fn push_scope_end(witnesses: &mut Vec<PointerScopeEndWitness>, witness: PointerScopeEndWitness) {
    if let Some(existing) = witnesses.iter_mut().find(|existing| {
        existing.procedure == witness.procedure && existing.scope_end == witness.scope_end
    }) {
        if witness.path_status == super::ValueFlowMayStatus::Proven {
            existing.path_status = super::ValueFlowMayStatus::Proven;
        }
    } else {
        witnesses.push(witness);
    }
}

#[cfg(test)]
mod reinit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        CancellationToken, EvidenceCompleteness, IcfgSnapshotLimits, PointerInvalidationCause,
        ProofStatus, SemanticRequest,
    };
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::dataflow::{SolverBudget, SolverTermination};
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::{ClosureLimits, ValueFlowLocalRuleSpec, discover_closure};
    use brokk_bifrost_test_macros::hardwon;

    thread_local! {
        /// Counts `resolve` calls on this thread so a test can see that an
        /// interrupted barrier does not rebuild the access rows.
        pub(super) static RESOLVE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Limits sampled by the sink-barrier budget sweep: the setup limits, a
    /// dozen evenly spaced limits, and the near-complete limit N-1. Values at
    /// or above N are dropped and duplicates are removed.
    fn sampled_barrier_limits(n: usize) -> Vec<usize> {
        let mut limits = vec![0, 1, 2, 3];
        limits.extend((1..=12).map(|k| n * k / 13));
        limits.push(n.saturating_sub(1));
        limits.retain(|&limit| limit < n);
        limits.sort_unstable();
        limits.dedup();
        limits
    }

    #[test]
    #[hardwon(
        "#14039: sink barriers skipped formal bindings, observed pre-transfer carriers, and discarded interrupted OFF evidence"
    )]
    fn sink_barrier_local_transfers_and_interruption_retain_off_evidence() {
        for (
            case,
            (
                source,
                expected_on,
                expected_reads,
                incomplete_discovery,
                expected_off_reads,
                injected_transfer,
            ),
        ) in [
            (
                "fn release(p: *mut i32) {} fn entry(mut p: *mut i32) -> i32 { let mut x = 1; p = &mut x as *mut i32; release(p); unsafe { *p + *p } }",
                1,
                &[1, 0][..],
                false,
                None,
                None,
            ),
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); unsafe { *p + *p } }",
                1,
                &[1, 0][..],
                false,
                None,
                None,
            ),
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let mut p = &x as *const i32; release(p); let y = 2; let q: *const i32 = p; p = &y; unsafe { *q } }",
                1,
                &[1][..],
                false,
                None,
                None,
            ),
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let y = 2; let p = &x as *const i32; let q = &y as *const i32; release(p); let a = unsafe { *p }; release(q); a + unsafe { *p + *q } }",
                2,
                &[1, 0, 1][..],
                false,
                None,
                None,
            ),
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let a = unsafe { *p }; release(p); a + unsafe { *p } }",
                2,
                &[1, 1][..],
                false,
                None,
                None,
            ),
            // A parenthesized operand is lowered through extra temporaries but
            // is the same adjacent use of `p`, so the first access still ends
            // the path (ON reports only it, as for the unparenthesized form).
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let a = unsafe { *(p) }; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                None,
                None,
            ),
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let a = unsafe { *((p)) }; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                None,
                None,
            ),
            // Control: `q` is a new binding of the released pointer. Its read
            // does not use `p`, so `p` has no earlier adjacent sink and the
            // later `*p` is reported as well.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let q = p; let a = unsafe { *(q) }; a + unsafe { *p } }",
                2,
                &[1, 1][..],
                false,
                None,
                None,
            ),
            // Discovery is incomplete: `ext` has no body, so a route may reach
            // the second `*p` without passing the first. The represented graph
            // alone would suppress it; the barrier must keep every OFF witness
            // and report the reachability as incomplete.
            (
                "extern \"C\" { fn ext(); } fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); unsafe { ext(); } let a = unsafe { *p }; a + unsafe { *p } }",
                2,
                &[1, 1][..],
                true,
                None,
                None,
            ),
            // Reassigning the pointer to a fresh valid origin ends the released
            // pointer's route, in both modes. `y` is a separate allocation.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let y = 2; let mut p = &x as *const i32; release(p); let a = unsafe { *p }; p = &y as *const i32; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                Some(&[1, 0][..]),
                None,
            ),
            // A reset between the release and the first sink: nothing remains
            // released, so no read is reported in either mode.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let y = 2; let mut p = &x as *const i32; release(p); p = &y as *const i32; let a = unsafe { *p }; a + unsafe { *p } }",
                0,
                &[0, 0][..],
                false,
                Some(&[0, 0][..]),
                None,
            ),
            // A reset on one branch only: the other branch still reaches the
            // second read, but only through the first sink, so ON drops it.
            (
                "fn release(p: *const i32) {} fn entry(c: bool) -> i32 { let x = 1; let y = 2; let mut p = &x as *const i32; release(p); let a = unsafe { *p }; if c { p = &y as *const i32; } a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                Some(&[1, 1][..]),
                None,
            ),
            // The same shape with the first read on one branch only: the path
            // that skips it is a bypass of the sink and still reaches the
            // second read, so ON must keep it.
            (
                "fn release(p: *const i32) {} fn entry(c: bool, d: bool) -> i32 { let x = 1; let y = 2; let mut p = &x as *const i32; release(p); let mut a = 0; if c { a = unsafe { *p }; } if d { p = &y as *const i32; } a + unsafe { *p } }",
                2,
                &[1, 1][..],
                false,
                Some(&[1, 1][..]),
                None,
            ),
            // A reset on one branch before the first sink.
            (
                "fn release(p: *const i32) {} fn entry(c: bool) -> i32 { let x = 1; let y = 2; let mut p = &x as *const i32; release(p); if c { p = &y as *const i32; } let a = unsafe { *p }; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                Some(&[1, 1][..]),
                None,
            ),
            // Released after its last access: no witness reaches any read, so
            // the barrier restricts nothing and the projection is built once.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; let a = unsafe { *p }; release(p); a }",
                0,
                &[0][..],
                false,
                Some(&[0][..]),
                None,
            ),
            // A long chain of temporary copies at one read still ends at the
            // first sink, the same rows as the plain read.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let a = unsafe { *((((((((((((p)))))))))))) }; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                None,
                None,
            ),
            // Synthetic: `q` is a new binding of the released pointer and its
            // read is the first sink. A local transfer from `p` to that read
            // operand stands in for a connection proven only partially. It is
            // a may-flow, not an established adjacent use of `p`, so `p` keeps
            // its route and the later `*p` stays reported.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let q = p; let a = unsafe { *q }; a + unsafe { *p } }",
                2,
                &[1, 1][..],
                false,
                Some(&[1, 1][..]),
                Some(EvidenceCompleteness::Partial(
                    "partially proven connection".into(),
                )),
            ),
            // The same plan with a complete transfer: the first sink is `p`'s
            // next use, so ON drops the later read.
            (
                "fn release(p: *const i32) {} fn entry() -> i32 { let x = 1; let p = &x as *const i32; release(p); let q = p; let a = unsafe { *q }; a + unsafe { *p } }",
                1,
                &[1, 0][..],
                false,
                Some(&[1, 1][..]),
                Some(EvidenceCompleteness::Complete),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let project = InlineTestProject::with_language(Language::Rust)
                .file("pointers.rs", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("pointers.rs"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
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
                        == Some("entry")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .unwrap();
            let closure = discover_closure(
                &workspace,
                &root,
                ClosureLimits { max_procedures: 32 },
                &mut budget,
                &cancellation,
            )
            .unwrap();
            let release = closure
                .bindings
                .iter()
                .map(|input| input.value().callee())
                .find(|p| {
                    p.semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("release")
                })
                .unwrap();
            let pointer = release
                .semantics()
                .values()
                .iter()
                .find(|v| matches!(v.kind, SemanticValueKind::Parameter { .. }))
                .unwrap()
                .id;
            // Test-only deallocator semantics keep the source fixture independent
            // of product packs. All local transfers and call bindings come from
            // the real Rust artifact.
            let invalidation = PointerInvalidation {
                point: release.semantics().normal_exit_point(),
                target: PointerInvalidationTarget::Pointer(pointer),
                cause: PointerInvalidationCause::Deallocated,
                strength: PointerRelationStrength::Must,
                source: release.semantics().source_mappings()[0].id,
                evidence: release.semantics().evidence_rows()[0].id,
            };
            let mut plan = PointerProvenancePlan::try_new_with_additional_invalidations(
                root.clone(),
                closure.snapshots.clone(),
                closure.bindings.clone(),
                vec![(release.clone(), invalidation)],
            )
            .unwrap();
            if let Some(completeness) = injected_transfer {
                let mut sinks = plan.sinks.keys().copied().collect::<Vec<_>>();
                sinks.sort_unstable();
                let first = plan.flow.sink(sinks[0]).unwrap().carrier().clone();
                let first_id = plan.flow.carrier_id(&first).unwrap();
                let second = plan.flow.sink(sinks[1]).unwrap().carrier().clone();
                let second_id = plan.flow.carrier_id(&second).unwrap();
                let mut point = None;
                let mut binding = None;
                for row in root.semantics().points() {
                    let handle = root.point_handle(row.id).unwrap();
                    for rule in plan.flow.local_rule_views(&handle) {
                        if rule.target == first_id {
                            point = Some(handle.clone());
                        }
                        if rule.target == second_id {
                            binding = Some(plan.flow.carrier(rule.source).unwrap().clone());
                        }
                    }
                }
                let spec = ValueFlowLocalRuleSpec::new(
                    point.unwrap(),
                    binding.unwrap(),
                    first,
                    ProofStatus::Proven,
                    completeness,
                );
                plan.flow = plan.flow.clone().with_local_rules(vec![spec]).unwrap();
            }
            let provider = workspace.icfg_provider();
            let icfg = provider
                .snapshot(
                    &root,
                    IcfgSnapshotLimits::default(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let input = IcfgSolveInput::from_outcome(&icfg).unwrap();
            let mut solver_budget = SolverBudget::default();
            let result = solve_pointer_provenance_on_snapshot(
                &provider,
                &plan,
                input,
                OracleLimits::default(),
                &mut budget,
                &mut DataflowRequest::new(&mut solver_budget, &cancellation),
            )
            .unwrap();

            let off_count = result
                .accesses()
                .iter()
                .flat_map(|a| &a.origins)
                .map(|o| o.invalidations_before.len())
                .sum::<usize>();
            assert!(
                off_count > 0 || expected_off_reads.is_some(),
                "{source}: {:?}",
                result.accesses()
            );
            if let Some(expected_off_reads) = expected_off_reads {
                assert_eq!(
                    result
                        .accesses()
                        .iter()
                        .map(|access| access
                            .origins
                            .iter()
                            .map(|origin| origin.invalidations_before.len())
                            .sum::<usize>())
                        .collect::<Vec<_>>(),
                    expected_off_reads,
                    "OFF per-read invalidations: {source}",
                );
            }
            let mut on_budget = SolverBudget::default();
            let barrier = plan
                .sink_barrier_reachability(
                    &result,
                    input,
                    &mut DataflowRequest::new(&mut on_budget, &cancellation),
                )
                .unwrap();
            let on = plan.resolve(result.value_flow().clone(), Some(&barrier));
            assert_eq!(
                on.accesses()
                    .iter()
                    .flat_map(|a| &a.origins)
                    .map(|o| o.invalidations_before.len())
                    .sum::<usize>(),
                expected_on,
                "{source}"
            );
            assert_eq!(
                on.accesses()
                    .iter()
                    .map(|access| access
                        .origins
                        .iter()
                        .map(|origin| origin.invalidations_before.len())
                        .sum::<usize>())
                    .collect::<Vec<_>>(),
                expected_reads,
                "per-read invalidations: {source}",
            );
            assert_eq!(!barrier.complete, incomplete_discovery, "{source}");
            // The ordinary solve fits this request. The extra barrier work
            // must retain its findings when the remaining allowance runs out.
            let mut limited = SolverBudget::new(crate::dataflow::SolverWork {
                callback_rows: solver_budget.used().callback_rows,
                ..SolverBudget::default().limits()
            });
            plan.barrier_out_at_sinks = true;
            RESOLVE_CALLS.with(|calls| calls.set(0));
            let limited_result = solve_pointer_provenance_on_snapshot(
                &provider,
                &plan,
                input,
                OracleLimits::default(),
                &mut budget,
                &mut DataflowRequest::new(&mut limited, &cancellation),
            )
            .unwrap();
            plan.barrier_out_at_sinks = false;
            // The interrupted barrier returns the OFF rows unchanged, and the
            // access rows were built once (by the OFF resolve) and not again.
            assert_eq!(RESOLVE_CALLS.with(std::cell::Cell::get), 1, "{source}");
            assert_eq!(limited_result.accesses(), result.accesses(), "{source}");
            assert!(!limited_result.is_complete());
            assert!(matches!(
                limited_result.sink_barrier_termination(),
                Some(SolverTermination::ExceededBudget(_))
            ));
            assert_eq!(
                limited_result
                    .accesses()
                    .iter()
                    .flat_map(|a| &a.origins)
                    .map(|o| o.invalidations_before.len())
                    .sum::<usize>(),
                off_count
            );
            if off_count == 0 {
                // No witness exists to filter, so the barrier restricts
                // nothing: the projection is built once and equals OFF.
                plan.barrier_out_at_sinks = true;
                RESOLVE_CALLS.with(|calls| calls.set(0));
                let unrestricted = solve_pointer_provenance_on_snapshot(
                    &provider,
                    &plan,
                    input,
                    OracleLimits::default(),
                    &mut budget,
                    &mut DataflowRequest::new(&mut SolverBudget::default(), &cancellation),
                )
                .unwrap();
                plan.barrier_out_at_sinks = false;
                assert_eq!(RESOLVE_CALLS.with(std::cell::Cell::get), 1, "{source}");
                assert_eq!(unrestricted.accesses(), result.accesses(), "{source}");
            }
            // Case 0 sweeps every limit; the others sample it to keep the quadratic dev-profile cost affordable.
            let limits = if case == 0 {
                (0..on_budget.used().callback_rows).collect()
            } else {
                sampled_barrier_limits(on_budget.used().callback_rows)
            };
            for limit in limits {
                let mut exhausted = SolverBudget::new(crate::dataflow::SolverWork {
                    callback_rows: limit,
                    ..SolverBudget::default().limits()
                });
                let barrier = plan
                    .sink_barrier_reachability(
                        &result,
                        input,
                        &mut DataflowRequest::new(&mut exhausted, &cancellation),
                    )
                    .unwrap();
                if !barrier.termination.is_fixed_point() {
                    assert!(!barrier.complete);
                    let retained = plan.resolve(result.value_flow().clone(), Some(&barrier));
                    assert!(!retained.is_complete());
                    assert_eq!(
                        retained
                            .accesses()
                            .iter()
                            .flat_map(|a| &a.origins)
                            .map(|o| o.invalidations_before.len())
                            .sum::<usize>(),
                        off_count
                    );
                }
            }
            cancellation.cancel();
            let barrier = plan
                .sink_barrier_reachability(
                    &result,
                    input,
                    &mut DataflowRequest::new(&mut SolverBudget::default(), &cancellation),
                )
                .unwrap();
            assert!(!barrier.complete);
            assert_eq!(barrier.termination, SolverTermination::Cancelled);
            let retained = plan.resolve(result.value_flow().clone(), Some(&barrier));
            assert!(!retained.is_complete());
            assert_eq!(
                retained
                    .accesses()
                    .iter()
                    .flat_map(|a| &a.origins)
                    .map(|o| o.invalidations_before.len())
                    .sum::<usize>(),
                off_count
            );
        }
    }

    #[test]
    fn extent_checks_cover_exact_ranges_and_checked_overflow() {
        assert_eq!(
            checked_bounds(Some(8), Ok((4, 4)), Ok(4)),
            PointerBounds::InBounds
        );
        assert_eq!(
            checked_bounds(Some(8), Ok((5, 5)), Ok(4)),
            PointerBounds::OutOfBounds
        );
        assert_eq!(
            checked_bounds(Some(8), Ok((4, 7)), Ok(2)),
            PointerBounds::MayBeOutOfBounds
        );
        assert_eq!(
            checked_bounds(Some(8), Ok((i128::MAX, i128::MAX)), Ok(1)),
            PointerBounds::Incomplete(PointerIncompleteReason::OffsetOverflow)
        );
        assert_eq!(
            checked_bounds(None, Err(PointerIncompleteReason::UnknownLayout), Ok(1)),
            PointerBounds::Incomplete(PointerIncompleteReason::UnknownAllocationExtent)
        );
    }

    #[test]
    #[hardwon(
        "fd1a82c124e0: review of #13502 found a raw field address of a parameter's pointee kept the caller's exact byte offset"
    )]
    fn rust_field_storage_ends_with_its_base_only() {
        const PROJECTED_REBORROW: &str = "let p; { let x = P { f: 1 }; p = &x as *const P; } let q = unsafe { &(*p).f as *const i32 }; unsafe { *q }";
        // A raw field address of a parameter's pointee loads nothing, and the
        // helper has no local origin of its own, so only the solver's projection
        // marker keeps the caller's exact offset from reaching `*q`.
        const RAW_PROJECTED_PARAMETER: &str = "let x = P { f: 1 }; raw_field_read(&x as *const P)";
        const MOVED_BEFORE_HELPER: &str =
            "let p; { let x: P = P { f: 1 }; p = &x as *const P; let moved = x; } inspect(p)";
        const MOVED_AFTER_HELPER: &str =
            "let x: P = P { f: 1 }; let result = inspect(&x as *const P); let moved = x; result";
        const UNKNOWN_POINTER_JOIN: &str = "let x: i32 = 1; let p = if flag { &x as *const i32 } else { 1usize as *const i32 }; unsafe { *p }";
        const LOADED_POINTER: &str = "let x: i32 = 1; let q: *const i32 = &x; let p: *const *const i32 = &q; let loaded: *const i32 = unsafe { *p }; unsafe { *loaded }";
        const CONDITIONAL_DEFERRED_DROP: &str = "let p; { let x: Dropping; if flag { x = Dropping { f: 1 }; } else { x = Dropping { f: 2 }; } p = &x.f as *const i32; } unsafe { *p }";
        const UNINITIALIZED_UNUSED: &str = "let x: Dropping; 0";
        const RETURNED_LOAD: &str =
            "let x: i32 = 1; let loaded = load_return(&x as *const i32); unsafe { *loaded }";
        const EXTERNALLY_WRITTEN_POINTER: &str = "let x: i32 = 1; let mut q: *const i32 = &x; let p: *mut *const i32 = &mut q; unsafe { opaque(p); } let loaded: *const i32 = unsafe { *p }; unsafe { *loaded }";
        for (body, expired) in [
            (
                "let pointer; { let x = P { f: 1 }; pointer = &x.f as *const i32; } unsafe { *pointer }",
                true,
            ),
            (
                "let pointer; { let x = Outer { inner: P { f: 1 } }; pointer = &x.inner.f as *const i32; } unsafe { *pointer }",
                true,
            ),
            // A nested raw field address projects without loads; its field
            // origin must still reach `x`'s scope end through `x.inner`.
            (
                "let pointer: *const i32; { let x = Outer { inner: P { f: 1 } }; pointer = &raw const x.inner.f; } unsafe { *pointer }",
                true,
            ),
            (
                "let x = P { f: 1 }; let pointer = &x.f as *const i32; unsafe { *pointer }",
                false,
            ),
            (
                "let y = P { f: 1 }; let pointer = &y.f as *const i32; { let x = P { f: 2 }; let other = &x.f; } unsafe { *pointer }",
                false,
            ),
            (
                "let p; { let x: i32 = 1; p = &x as *const i32; } let pp = &p as *const *const i32; unsafe { let value = *pp; } 0",
                false,
            ),
            (
                "let p; { let x: i32 = 1; p = &x as *const i32; } let q = unsafe { &*p as *const i32 }; unsafe { *q }",
                true,
            ),
            (PROJECTED_REBORROW, true),
            (RAW_PROJECTED_PARAMETER, false),
            (MOVED_BEFORE_HELPER, true),
            (MOVED_AFTER_HELPER, false),
            (UNKNOWN_POINTER_JOIN, false),
            (LOADED_POINTER, false),
            (EXTERNALLY_WRITTEN_POINTER, false),
            ("let p = scalar_return(1); unsafe { *p }", true),
            ("let p = explicit_return(1); unsafe { *p }", true),
            ("let p = explicit_local_return(); unsafe { *p }", true),
            ("let p = explicit_mut_return(); unsafe { *p }", true),
            ("let p = explicit_raw_return(); unsafe { *p }", true),
            ("let p = explicit_raw_mut_return(); unsafe { *p }", true),
            ("let p = dropping_field_return(); unsafe { *p }", true),
            (CONDITIONAL_DEFERRED_DROP, true),
            (UNINITIALIZED_UNUSED, false),
            ("live_parameter(Outer { inner: P { f: 1 } })", false),
            ("let p = field_return(P { f: 1 }); unsafe { *p }", true),
            (
                "let p = nested_return(Outer { inner: P { f: 1 } }); unsafe { *p }",
                true,
            ),
            (
                "let pp = address_return(); unsafe { let value = *pp; } 0",
                true,
            ),
            (RETURNED_LOAD, false),
        ] {
            // The ownership producer deliberately leaves a plain nominal
            // type open. An exact negative Copy impl proves these moves.
            let move_proof = if body == MOVED_BEFORE_HELPER || body == MOVED_AFTER_HELPER {
                "impl !core::marker::Copy for P {}"
            } else {
                ""
            };
            let source = format!(
                "struct P {{ f: i32 }} {move_proof} struct Outer {{ inner: P }} fn inspect(pointer: *const P) -> i32 {{ unsafe {{ (*pointer).f }} }} struct Dropping {{ f: i32 }} impl Drop for Dropping {{ fn drop(&mut self) {{}} }} fn dropping_field_return() -> *const i32 {{ let x: Dropping; x = Dropping {{ f: 1 }}; return &x.f; }} fn explicit_local_return() -> *const i32 {{ let x: i32 = 1; return &x; }} fn explicit_mut_return() -> *mut i32 {{ let mut x: i32 = 1; return &mut x; }} fn explicit_raw_return() -> *const i32 {{ let x: i32 = 1; return &raw const x; }} fn explicit_raw_mut_return() -> *mut i32 {{ let mut x: i32 = 1; return &raw mut x; }} fn explicit_return(x: i32) -> *const i32 {{ return &x; }} fn live_parameter(x: Outer) -> i32 {{ let p = &x.inner.f as *const i32; unsafe {{ *p }} }} fn scalar_return(x: i32) -> *const i32 {{ &x }} fn field_return(x: P) -> *const i32 {{ &x.f }} fn nested_return(x: Outer) -> *const i32 {{ &x.inner.f }} fn address_return() -> *const *const i32 {{ let x: i32 = 1; let p: *const i32 = &x; &p }} fn load_return(x: *const i32) -> *const i32 {{ let q = x; let p = &q as *const *const i32; unsafe {{ *p }} }} fn raw_field_read(p: *const P) -> i32 {{ let q: *const i32 = unsafe {{ &raw const (*p).f }}; unsafe {{ *q }} }} fn entry(flag: bool) -> i32 {{ {body} }}"
            );
            let project = InlineTestProject::with_language(Language::Rust)
                .file("pointers.rs", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("pointers.rs"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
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
                        == Some("entry")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .unwrap();
            if body == MOVED_BEFORE_HELPER || body == MOVED_AFTER_HELPER {
                assert!(
                    !root.semantics().move_outs().is_empty(),
                    "move ordering controls require a native move fact: {source}"
                );
            }
            let closure = discover_closure(
                &workspace,
                &root,
                ClosureLimits { max_procedures: 32 },
                &mut budget,
                &cancellation,
            )
            .unwrap();
            let plan = PointerProvenancePlan::try_new(
                root.clone(),
                closure.snapshots.clone(),
                closure.bindings.clone(),
            )
            .unwrap();
            let provider = workspace.icfg_provider();
            let icfg = provider
                .snapshot(
                    &root,
                    IcfgSnapshotLimits::default(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let input = IcfgSolveInput::from_outcome(&icfg).unwrap();
            let mut solver_budget = SolverBudget::default();
            let result = solve_pointer_provenance_on_snapshot(
                &provider,
                &plan,
                input,
                OracleLimits::default(),
                &mut budget,
                &mut DataflowRequest::new(&mut solver_budget, &cancellation),
            )
            .unwrap();
            if body == UNINITIALIZED_UNUSED {
                assert!(result.accesses().is_empty(), "{source}");
                assert!(root.semantics().logical_drops().next().is_none());
                continue;
            }
            if body == CONDITIONAL_DEFERRED_DROP {
                assert!(root.semantics().logical_incomplete_facts().any(|fact| matches!(
                    fact.reason,
                    SemanticIncompleteReason::Lifecycle(crate::analyzer::semantic::LifecycleIncompleteReason::UnsupportedCleanup)
                )));
                assert!(root.semantics().logical_drops().next().is_none());
            }
            assert!(!result.accesses().is_empty(), "{source}");
            if body == LOADED_POINTER || body == EXTERNALLY_WRITTEN_POINTER || body == RETURNED_LOAD
            {
                let final_read = u32::try_from(source.rfind("*loaded").unwrap()).unwrap();
                let access = result
                    .accesses()
                    .iter()
                    .find(|access| {
                        access
                            .procedure
                            .semantics()
                            .source_mapping(access.access.source)
                            .unwrap()
                            .locator
                            .anchor()
                            .span()
                            .start()
                            .byte_offset()
                            == final_read
                    })
                    .expect("loaded pointer is dereferenced");
                assert!(
                    access.origins.is_empty(),
                    "an address is not its contents: {access:?}"
                );
                assert!(
                    access
                        .incomplete_reasons
                        .contains(&PointerIncompleteReason::UnsupportedOperation),
                    "{access:?}"
                );
                continue;
            }
            assert!(
                result
                    .accesses()
                    .iter()
                    .any(|access| !access.origins.is_empty()),
                "{source}"
            );
            assert!(
                result
                    .accesses()
                    .iter()
                    .all(|access| access.origins.len() == 1),
                "{source}: {:?}",
                result.accesses()
            );
            if body == MOVED_AFTER_HELPER {
                for (strength, offset) in [
                    (PointerRelationStrength::May, PointerByteOffset::Exact(0)),
                    (PointerRelationStrength::Must, PointerByteOffset::Unknown),
                ] {
                    let mut alias = root.semantics().pointer_aliases()[0].clone();
                    alias.strength = strength;
                    alias.byte_offset = offset;
                    let altered = PointerProvenancePlan::try_new_with_additional_facts(
                        root.clone(),
                        closure.snapshots.clone(),
                        closure.bindings.clone(),
                        PointerProvenanceAdditionalFacts {
                            aliases: vec![(root.clone(), alias)],
                            ..PointerProvenanceAdditionalFacts::default()
                        },
                    )
                    .unwrap();
                    assert!(!altered.unsupported_procedures.is_empty());
                }
                assert!(
                    result.accesses().iter().all(|access| {
                        !access
                            .incomplete_reasons
                            .contains(&PointerIncompleteReason::UnsupportedOperation)
                    }),
                    "unsupported={:?}; accesses={:?}",
                    plan.unsupported_procedures,
                    result.accesses()
                );
            }
            if body == UNKNOWN_POINTER_JOIN {
                assert!(result.accesses().iter().any(|access| {
                    access
                        .incomplete_reasons
                        .contains(&PointerIncompleteReason::UnsupportedOperation)
                }));
            }
            if body == MOVED_BEFORE_HELPER {
                assert!(result.accesses().iter().any(|access| {
                    access
                        .incomplete_reasons
                        .contains(&PointerIncompleteReason::UnsupportedOperation)
                }));
            }
            if body == PROJECTED_REBORROW || body == RAW_PROJECTED_PARAMETER {
                let final_read = u32::try_from(source.rfind("*q").unwrap()).unwrap();
                let access = result
                    .accesses()
                    .iter()
                    .find(|access| {
                        access
                            .procedure
                            .semantics()
                            .source_mapping(access.access.source)
                            .unwrap()
                            .locator
                            .anchor()
                            .span()
                            .start()
                            .byte_offset()
                            == final_read
                    })
                    .unwrap();
                assert!(
                    body != RAW_PROJECTED_PARAMETER || !access.origins.is_empty(),
                    "the caller's origin reaches the helper read: {access:?}"
                );
                assert!(
                    access
                        .origins
                        .iter()
                        .all(|origin| origin.byte_offset == PointerByteOffset::Unknown
                            && matches!(origin.bounds, PointerBounds::Incomplete(_))),
                    "{access:?}"
                );
            }
            assert_eq!(
                result
                    .accesses()
                    .iter()
                    .flat_map(|access| &access.origins)
                    .any(|origin| !origin.scope_ends_before.is_empty()),
                expired,
                "{source}; accesses={:?}",
                result.accesses()
            );
        }
    }

    #[test]
    #[hardwon(
        "#10561: an address-derived Go pointer actual lost its static class and weakened helper provenance"
    )]
    fn origins_cross_helper_parameters_returns_and_loop_cycles() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "pointers.go",
                "package fixture\n\
                 func read(pointer *int) int { return *pointer }\n\
                 func readExact(pointer *int) int { return *pointer }\n\
                 func bounce(pointer *int) *int {\n\
                     result := pointer\n\
                     for index := 0; index < 2; index++ { result = pointer }\n\
                     return result\n\
                 }\n\
                 func entry(flag bool) {\n\
                     exact := 0\n\
                     _ = readExact(bounce(&exact))\n\
                     left := 0\n\
                     right := 0\n\
                     var pointer *int\n\
                     if flag { pointer = &left } else { pointer = &right }\n\
                     _ = read(pointer)\n\
                     }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("pointers.go"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .expect("Go pointer fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("Go pointer fixture semantics remain available");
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
                    == Some("entry")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture declares entry");
        let closure = discover_closure(
            &workspace,
            &root,
            ClosureLimits { max_procedures: 32 },
            &mut semantic_budget,
            &cancellation,
        )
        .expect("fixture call closure resolves");
        assert_eq!(closure.bindings.len(), 3, "three selected helper calls");
        let mut callees = closure
            .bindings
            .iter()
            .map(|input| {
                input
                    .value()
                    .callee()
                    .semantics()
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    .expect("named pointer helper")
            })
            .collect::<Vec<_>>();
        callees.sort_unstable();
        assert_eq!(callees, ["bounce", "read", "readExact"]);
        for input in &closure.bindings {
            let groups = input
                .value()
                .bindings()
                .iter()
                .filter_map(|binding| match binding {
                    CallBinding::ArgumentGroup(group) => Some(group),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(
                groups.len(),
                1,
                "one argument group per helper call: {input:?}"
            );
            for group in groups {
                assert!(group.coverage().is_exhaustive(), "{input:?}");
                assert_eq!(
                    group.mappings().len(),
                    1,
                    "one pointer actual per helper: {input:?}"
                );
                for mapping in group.mappings() {
                    assert_eq!(mapping.proof(), &ProofStatus::Proven, "{input:?}");
                    assert_eq!(
                        mapping.completeness(),
                        &EvidenceCompleteness::Complete,
                        "{input:?}"
                    );
                    assert_eq!(mapping.value().conversion(), None, "{input:?}");
                }
            }
        }
        let closure_binding_count = closure.bindings.len();
        let plan =
            PointerProvenancePlan::try_new(root.clone(), closure.snapshots, closure.bindings)
                .expect("pointer plan builds over the discovered closure");
        let provider = workspace.icfg_provider();
        let icfg = provider
            .snapshot(
                &root,
                IcfgSnapshotLimits::default(),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .expect("fixture ICFG materializes");
        let input = IcfgSolveInput::from_outcome(&icfg).expect("ICFG snapshot is available");
        let mut solver_budget = SolverBudget::default();
        let result = solve_pointer_provenance_on_snapshot(
            &provider,
            &plan,
            input,
            OracleLimits::default(),
            &mut semantic_budget,
            &mut DataflowRequest::new(&mut solver_budget, &cancellation),
        )
        .expect("pointer provenance solve succeeds");
        let read_access = result
            .accesses()
            .iter()
            .find(|access| {
                access
                    .procedure
                    .semantics()
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("read")
            })
            .expect("read helper has one dereference access");
        assert_eq!(
            read_access.origins.len(),
            2,
            "both branch origins reach read; aliases={:?}, sources={:?}, sinks={:?}, procedures={:?}, bindings={}, meetings={:?}, complete={}",
            plan.aliases
                .iter()
                .map(|seed| (
                    seed.procedure.id().get(),
                    seed.alias.pointer.get(),
                    seed.origin.id.get(),
                    seed.origin.kind.clone(),
                ))
                .collect::<Vec<_>>(),
            plan.sources
                .iter()
                .map(|(id, source)| (id.get(), *source))
                .collect::<Vec<_>>(),
            plan.sinks
                .iter()
                .map(|(id, seed)| (
                    id.get(),
                    seed.procedure.id().get(),
                    seed.procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name()),
                    seed.access.pointer.get()
                ))
                .collect::<Vec<_>>(),
            closure
                .procedures
                .iter()
                .map(|procedure| {
                    procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                })
                .collect::<Vec<_>>(),
            closure_binding_count,
            result
                .value_flow()
                .meetings()
                .iter()
                .map(|meeting| (meeting.source().get(), meeting.sink().get()))
                .collect::<Vec<_>>(),
            result.value_flow().is_complete(),
        );
        assert_ne!(
            read_access.origins[0].origin.id, read_access.origins[1].origin.id,
            "both branch alternatives keep their distinct origin identities"
        );
        assert!(
            read_access
                .origins
                .iter()
                .all(|origin| origin.strength == PointerRelationStrength::May)
        );
        assert!(read_access.origins.iter().all(|origin| {
            origin.bounds
                == PointerBounds::Incomplete(PointerIncompleteReason::UnknownAllocationExtent)
        }));
        let exact_access = result
            .accesses()
            .iter()
            .find(|access| {
                access
                    .procedure
                    .semantics()
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("readExact")
            })
            .expect("readExact helper has one dereference access");
        assert_eq!(exact_access.origins.len(), 1);
        assert_eq!(
            exact_access.origins[0].strength,
            PointerRelationStrength::Must
        );
    }

    #[test]
    #[hardwon(
        "#10561: an inferred Go pointer actual lost its static class and hid helper invalidation"
    )]
    fn helper_pointer_invalidation_reaches_only_later_caller_accesses() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "pointer_lifetime.go",
                "package fixture\n\
                 func release(pointer *int) {}\n\
                 func after() {\n\
                     value := 0\n\
                     pointer := &value\n\
                     release(pointer)\n\
                     _ = *pointer\n\
                 }\n\
                 func before() {\n\
                     value := 0\n\
                     pointer := &value\n\
                     _ = *pointer\n\
                     release(pointer)\n\
                 }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("pointer_lifetime.go"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .expect("Go helper fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("Go helper fixture semantics remain available");
        let provider = workspace.icfg_provider();

        for (root_name, should_have_witness) in [("after", true), ("before", false)] {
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
                        == Some(root_name)
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("fixture declares each access-order root");
            let closure = discover_closure(
                &workspace,
                &root,
                ClosureLimits { max_procedures: 16 },
                &mut semantic_budget,
                &cancellation,
            )
            .expect("helper call closure resolves");
            assert!(
                closure
                    .bindings
                    .iter()
                    .all(|binding| binding.status().is_complete()),
                "pointer helper conversions must be complete: {:?}",
                closure.bindings
            );
            let release = closure
                .procedures
                .iter()
                .find(|procedure| {
                    procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("release")
                })
                .expect("discovered closure includes release helper");
            let pointer = release
                .semantics()
                .values()
                .iter()
                .find(|value| {
                    matches!(
                        &value.kind,
                        SemanticValueKind::Parameter { name: Some(name), .. }
                            if name.as_ref() == "pointer"
                    )
                })
                .map(|value| value.id)
                .expect("release has its pointer formal");
            let source = release
                .semantics()
                .source_mappings()
                .first()
                .expect("release has source evidence")
                .id;
            let evidence = release
                .semantics()
                .evidence_rows()
                .first()
                .expect("release has proof evidence")
                .id;
            // Go has no explicit deallocator. Inject the same typed IR fact a
            // language producer emits for a helper that frees this parameter,
            // while keeping actual/formal mapping and caller CFG real.
            let invalidation = PointerInvalidation {
                point: release.semantics().normal_exit_point(),
                target: PointerInvalidationTarget::Pointer(pointer),
                cause: PointerInvalidationCause::Deallocated,
                strength: PointerRelationStrength::Must,
                source,
                evidence,
            };
            let plan = PointerProvenancePlan::try_new_with_additional_invalidations(
                root.clone(),
                closure.snapshots,
                closure.bindings,
                vec![(release.clone(), invalidation)],
            )
            .expect("pointer plan includes the helper deallocation fact");
            let icfg = provider
                .snapshot(
                    &root,
                    IcfgSnapshotLimits::default(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .expect("caller/helper ICFG materializes");
            let input = IcfgSolveInput::from_outcome(&icfg).expect("ICFG snapshot is available");
            let mut solver_budget = SolverBudget::default();
            let result = solve_pointer_provenance_on_snapshot(
                &provider,
                &plan,
                input,
                OracleLimits::default(),
                &mut semantic_budget,
                &mut DataflowRequest::new(&mut solver_budget, &cancellation),
            )
            .expect("helper invalidation solve succeeds");
            let access = result
                .accesses()
                .iter()
                .find(|access| access.procedure == root)
                .expect("caller has one dereference access");
            assert!(
                !access.origins.is_empty(),
                "caller access resolves its origin"
            );
            let has_invalidation_witness = access
                .origins
                .iter()
                .any(|origin| !origin.invalidations_before.is_empty());
            assert_eq!(
                has_invalidation_witness, should_have_witness,
                "helper deallocation witness expectation for caller {root_name}"
            );
        }
    }

    #[test]
    fn call_free_invalidation_solve_is_complete_with_witness_controls() {
        use crate::analyzer::semantic::PointerAccessKind;
        let fixture = invalidation_fixture(
            "package fixture\nfunc entry() { x := 0; p := &x; q := p; r := q; _ = r }\n",
        );
        assert!(fixture.snapshots_complete);
        assert!(fixture.bindings_complete);
        assert!(fixture.result.value_flow().is_complete());
        let access = fixture
            .result
            .accesses()
            .iter()
            .find(|a| a.access.point == fixture.later && a.access.kind == PointerAccessKind::Read)
            .expect("later read");
        let origin = access
            .origins
            .iter()
            .find(|origin| origin.origin.id == fixture.origin)
            .expect("later read has origin");
        assert!(
            origin
                .invalidations_before
                .iter()
                .any(|w| w.invalidation.cause == PointerInvalidationCause::Deallocated),
            "{access:?}"
        );
        let access = fixture
            .result
            .accesses()
            .iter()
            .find(|a| {
                a.access.point == fixture.invalidation && a.access.kind == PointerAccessKind::Read
            })
            .expect("same-point read");
        let origin = access
            .origins
            .iter()
            .find(|origin| origin.origin.id == fixture.origin)
            .expect("same-point read has origin");
        assert!(origin.invalidations_before.is_empty(), "{access:?}");
    }

    #[test]
    fn helper_call_context_keeps_pointer_solve_incomplete() {
        let fixture = invalidation_fixture(
            "package fixture\nfunc helper(p *int) {}\nfunc entry() { x := 0; p := &x; q := p; r := q; helper(r); _ = r }\n",
        );
        assert!(fixture.snapshots_complete);
        assert!(fixture.bindings_complete);
        assert!(fixture.binding_count > 0);
        // ValueFlowPlan::execution_discovery_modeled refuses non-empty call contexts.
        assert!(
            fixture
                .result
                .value_flow()
                .result()
                .reached()
                .iter()
                .any(|r| !r.entry().call_context().calls().is_empty())
        );
        assert!(!fixture.result.value_flow().is_complete());
    }

    struct InvalidationFixture {
        result: PointerProvenanceResult,
        later: ProgramPointId,
        invalidation: ProgramPointId,
        origin: PointerOriginId,
        snapshots_complete: bool,
        bindings_complete: bool,
        binding_count: usize,
    }

    /// Fixture pattern for kill or absence tests at a Complete solver boundary.
    fn invalidation_fixture(source: &str) -> InvalidationFixture {
        use crate::analyzer::semantic::{PointerAccessKind, SemanticArtifact};
        use std::sync::Arc;

        let project = InlineTestProject::with_language(Language::Go)
            .file("pointer.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("pointer.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let mut parts = artifact
            .procedures()
            .iter()
            .map(|procedure| {
                let handle = artifact.procedure_handle(procedure.id()).unwrap();
                workspace
                    .stored_semantic_ir_procedure(&handle)
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let selected = parts
            .iter_mut()
            .find(|p| p.locator.declaration().last_segment_name() == Some("entry"))
            .unwrap();
        let alias = selected
            .pointer_aliases
            .first()
            .expect("origin alias")
            .clone();
        let original_root = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("entry"))
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let assignments = selected
            .points
            .iter()
            .filter(|point| {
                point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Assignment { .. }))
            })
            .map(|point| point.id)
            .collect::<Vec<_>>();
        let (invalidation, later) = assignments
            .iter()
            .copied()
            .flat_map(|a| assignments.iter().copied().map(move |b| (a, b)))
            .find(|&(a, b)| {
                a != alias.point
                    && a != b
                    && control_reaches(&original_root, alias.point, a)
                    && !control_reaches(&original_root, a, alias.point)
                    && control_reaches(&original_root, a, b)
                    && !control_reaches(&original_root, b, a)
            })
            .expect("two ordered assignments follow the origin");
        assert!(control_reaches(&original_root, alias.point, invalidation));
        assert!(!control_reaches(&original_root, invalidation, alias.point));
        assert!(control_reaches(&original_root, invalidation, later));
        assert!(!control_reaches(&original_root, later, invalidation));
        let read = PointerAccess {
            point: later,
            pointer: alias.pointer,
            kind: PointerAccessKind::Read,
            width: PointerAccessWidth::Unknown,
            source: alias.source,
            evidence: alias.evidence,
        };
        let at_invalidation = PointerAccess {
            point: invalidation,
            ..read.clone()
        };
        selected
            .pointer_accesses
            .extend([read.clone(), at_invalidation.clone()]);
        selected.pointer_invalidations.push(PointerInvalidation {
            point: invalidation,
            target: PointerInvalidationTarget::Origin(alias.origin),
            cause: PointerInvalidationCause::Deallocated,
            strength: PointerRelationStrength::Must,
            source: alias.source,
            evidence: alias.evidence,
        });
        let changed = Arc::new(
            SemanticArtifact::try_new(
                artifact.key().clone(),
                artifact.capabilities().clone(),
                parts,
            )
            .unwrap(),
        );
        let root = changed
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("entry"))
            .and_then(|p| changed.procedure_handle(p.id()))
            .unwrap();
        let closure = discover_closure(
            &workspace,
            &root,
            ClosureLimits { max_procedures: 16 },
            &mut budget,
            &cancellation,
        )
        .unwrap();
        let snapshots_complete = closure
            .snapshots
            .iter()
            .all(|input| input.status().is_complete());
        let bindings_complete = closure
            .bindings
            .iter()
            .all(|input| input.status().is_complete());
        let binding_count = closure.bindings.len();
        let plan =
            PointerProvenancePlan::try_new(root.clone(), closure.snapshots, closure.bindings)
                .unwrap();
        let provider = workspace.icfg_provider();
        let icfg = provider
            .snapshot(
                &root,
                IcfgSnapshotLimits::default(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let input = IcfgSolveInput::from_outcome(&icfg).unwrap();
        let mut solver_budget = SolverBudget::default();
        let result = solve_pointer_provenance_on_snapshot(
            &provider,
            &plan,
            input,
            OracleLimits::default(),
            &mut budget,
            &mut DataflowRequest::new(&mut solver_budget, &cancellation),
        )
        .unwrap();
        InvalidationFixture {
            result,
            later,
            invalidation,
            origin: alias.origin,
            snapshots_complete,
            bindings_complete,
            binding_count,
        }
    }
}
