//! One query-local proof of an authored branch guard. Origin graphs nominate
//! bindings; only the shared CFG reaching-definition solve certifies a version.
//! Consumers translate the proven edge into their existing source/label kills.

use std::collections::{HashMap, HashSet, VecDeque};

use super::rules::GuardEdgeKill;
use crate::analyzer::semantic::binding_initialization::{
    BindingDefinitions, BindingEventKey, BindingInitializationEvent, binding_write_target,
};
use crate::analyzer::semantic::cfg_algorithms::{
    self, CfgAlgorithmBudget, CfgAlgorithmRequest, DenseBidirectionalGraph, ReachingSets,
};
use crate::analyzer::semantic::workspace_oracle::common::Interruption;
use crate::analyzer::semantic::workspace_oracle::value_flow::named_member_slots;
use crate::analyzer::semantic::{
    ActualBorrowKind, AllocationId, BindingOriginIndex, CallSiteId, CallableReferenceKind,
    CallableValue, CaptureBinding, CaptureSource, ControlEdge, GapKey, GuardFact, GuardId,
    GuardPredicate, LogicalIncompleteSubject, MemoryLocationId, MemoryLocationKind, OracleLimits,
    PointerAccessWidth, PointerByteOffset, PointerInvalidationTarget, PointerOriginKind,
    ProcedureHandle, ProcedureSemantics, ProgramPointId, SemanticCallSite, SemanticCapability,
    SemanticEffect, SemanticGapDischarge, SemanticGapId, SemanticGapKind, SemanticGapSubject,
    SemanticIncompleteSubject, SemanticLocator, SemanticPlace, SemanticRequest, SemanticValueKind,
    SynchronizationPayload, ValueFlowEndpoint, ValueFlowKind, ValueId,
};

/// An affirmative type proof is independent of Copy, Drop, and let mutability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardInteriorMutability {
    Absent,
    Present,
    Unknown,
}

/// Query-only storage form. Exclusive additionally needs the shared proof's
/// nonescape inventory; a readonly referent is not exclusive owned storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardStorageExclusivity {
    Exclusive,
    NotExclusive,
    Unknown,
}

#[derive(
    Clone, Copy, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum UnknownWidthReason {
    SoleCallResult,
    EarlierExpandedOperand,
    TrailingLambda,
}

impl UnknownWidthReason {
    pub fn explanation(self) -> &'static str {
        match self {
            Self::TrailingLambda => {
                ": the trailing lambda positional index depends on the callee parameters, which are not known here"
            }
            Self::SoleCallResult | Self::EarlierExpandedOperand => "",
        }
    }

    pub fn max_debug_suffix_len() -> usize {
        // Exhaustive match makes additions require updating the census budget.
        fn variants(reason: UnknownWidthReason) -> [UnknownWidthReason; 3] {
            match reason {
                UnknownWidthReason::SoleCallResult
                | UnknownWidthReason::EarlierExpandedOperand
                | UnknownWidthReason::TrailingLambda => [
                    UnknownWidthReason::SoleCallResult,
                    UnknownWidthReason::EarlierExpandedOperand,
                    UnknownWidthReason::TrailingLambda,
                ],
            }
        }
        variants(Self::SoleCallResult)
            .iter()
            .map(|reason| format!(": {reason:?}").len())
            .max()
            .unwrap()
    }
}

/// A failed proof never carries a kill. These causes survive adapter transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardBindingReason {
    OpaqueGuard,
    UnprovenComparisonSemantics,
    IncompleteGuardSelector,
    GuardSelectorResultCap,
    GuardSelectorOperational(
        brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause,
    ),
    UnresolvedSelectedCall,
    AmbiguousOperand,
    UnknownOperandWidth(UnknownWidthReason),
    MissingAcceptingEdge,
    AmbiguousDefinition,
    ChangedDefinition,
    UnknownBorrow,
    MutableBorrow,
    RawAlias,
    Capture,
    InteriorMutabilityPresent,
    InteriorMutabilityUnknown,
    StorageNotExclusive,
    StorageExclusivityUnknown,
    MissingCapability,
    IncompleteUses,
    BudgetExceeded,
    IndexOverflow,
    Cancelled,
}

impl GuardBindingReason {
    /// Operational execution cause when the proof stopped due to cancellation,
    /// budget exhaustion, or an operational selector/provider stop; `None` for
    /// content-level declines.
    pub const fn execution_cause(
        self,
    ) -> Option<brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause> {
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        match self {
            Self::Cancelled => Some(DerivationExecutionCause::Cancelled),
            Self::BudgetExceeded => Some(DerivationExecutionCause::Budget),
            Self::IndexOverflow => Some(DerivationExecutionCause::Provider),
            Self::GuardSelectorOperational(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Classification of one call site referencing the guarded carrier or its
/// aliases, passed to the `nonmutating_call` callback so callers separate local
/// carrier stability from value preservation along outgoing transfers (#12805).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardSliceCallUse {
    /// This call is the selected guard predicate.
    pub is_selected_predicate_call: bool,
    /// Whether this call is a strictly terminal sink observation in the
    /// accepting slice (in `observation_set`, no address operand, no later uses
    /// of `binding_aliases`, and its result does not propagate).
    pub is_terminal_sink: bool,
    /// Whether this call's return value flows downstream to any call, sink
    /// observation, capture, address-taking, or escaping effect.
    pub result_propagates: bool,
    /// Whether this call executes inside the accepting slice (after the guard
    /// edge kill takes effect), as opposed to the guard's own pre-branch
    /// predicate or view call.
    pub in_accepting_slice: bool,
    /// When this call is a certified single-hop view call (e.g., `String::as_str`)
    /// whose sole non-binding, non-address normal result is consumed directly as
    /// the receiver of one non-terminal, non-propagating call (such as a sibling
    /// `str::contains` check in `if s.as_str().contains("..") || s.as_str().contains("/")`)
    /// and has no other IR reference anywhere in the procedure (nor any use of its
    /// `thrown` slot), holds that consumer call's ID so the policy barrier can
    /// certify both the view call's `TypeRef::ByRef` return and the consumer call's
    /// shared-receiver effect freedom.
    pub single_hop_view_consumer: Option<CallSiteId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardEstablishment {
    ParameterEntry(ValueId),
    Event(BindingEventKey),
}

/// A nomination after policy predicate and requirements have matched.
#[derive(Debug, Clone, Copy)]
pub struct GuardBindingCandidate {
    pub guard: GuardId,
    /// Exact predicate call site when the guard matches a call predicate
    /// (e.g., `str::contains`), required to anchor single-hop view proofs.
    pub call: Option<CallSiteId>,
    pub operand: ValueId,
    pub read_point: ProgramPointId,
    pub accepts: bool,
}

/// Exact per-procedure binding proof. No source-list IDs or solver state.
#[derive(Debug, Clone)]
pub struct GuardBinding {
    pub procedure: ProcedureHandle,
    pub guard: GuardId,
    pub operand: ValueId,
    pub read_point: ProgramPointId,
    pub establishment: GuardEstablishment,
    pub accepts: bool,
    pub kill: GuardEdgeKill,
    /// Kills on the same edge for the slots of the operand's members. Only an
    /// immutable operand has them: its members cannot hold anything the check
    /// did not see.
    pub member_kills: Box<[GuardEdgeKill]>,
}

impl GuardBinding {
    pub fn kills(&self) -> impl Iterator<Item = &GuardEdgeKill> {
        std::iter::once(&self.kill).chain(&self.member_kills)
    }
}

/// Opaque producer-owned removal token carried through shared guard bindings.
#[derive(Debug, Clone)]
pub struct GuardRemovalToken {
    producer_id: &'static str,
    payload: std::sync::Arc<dyn std::any::Any + Send + Sync>,
}

impl GuardRemovalToken {
    pub fn new<T: Send + Sync + 'static>(producer_id: &'static str, payload: T) -> Self {
        Self {
            producer_id,
            payload: std::sync::Arc::new(payload),
        }
    }

    pub const fn producer_id(&self) -> &'static str {
        self.producer_id
    }

    pub fn downcast<T: 'static>(&self, producer_id: &str) -> Option<&T> {
        (self.producer_id == producer_id)
            .then(|| self.payload.downcast_ref::<T>())
            .flatten()
    }
}

/// Producer-owned closed vocabulary for Match `:guard-barriers :removes`.
pub trait GuardRemovalVocabulary: Send + Sync {
    fn producer_id(&self) -> &'static str;
    fn resolve(&self, name: &str) -> Option<GuardRemovalToken>;
    fn names(&self) -> Vec<&'static str>;
}

/// Resolved removals carried by a compiled guard binding.
#[derive(Debug, Clone)]
pub enum GuardRemovals {
    TaintLabels(Box<[Box<str>]>),
    ProducerKinds(Box<[GuardRemovalToken]>),
}

impl GuardRemovals {
    pub fn taint_labels(&self) -> &[Box<str>] {
        match self {
            Self::TaintLabels(labels) => labels,
            Self::ProducerKinds(_) => &[],
        }
    }

    pub fn producer_kinds(&self) -> &[GuardRemovalToken] {
        match self {
            Self::ProducerKinds(tokens) => tokens,
            Self::TaintLabels(_) => &[],
        }
    }
}

/// Authored identity/labels decorate the same proof for Match and Taint.
#[derive(Debug, Clone)]
pub struct CompiledGuardBinding {
    pub id: Box<str>,
    pub removes: GuardRemovals,
    pub binding: GuardBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardBindingDecline {
    pub id: Box<str>,
    pub procedure: ProcedureHandle,
    pub guard: Option<GuardId>,
    pub reason: GuardBindingReason,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledGuardBindings {
    pub bindings: Vec<CompiledGuardBinding>,
    pub declines: Vec<GuardBindingDecline>,
}

/// The proof's shared CFG solve and ordered establishments, retained only for
/// this procedure in this request. No process or policy-product cache is added.
pub struct GuardBindingProof<'a> {
    procedure: &'a ProcedureHandle,
    origins: BindingOriginIndex,
    operand_predecessors: HashMap<ValueId, Result<(ValueId, BindingEventKey), GuardBindingReason>>,
    unique_receiver_consumer: HashMap<ValueId, Option<CallSiteId>>,
    events: Vec<BindingInitializationEvent>,
    definitions: BindingDefinitions,
    reaching: ReachingSets,
    dominance: cfg_algorithms::Dominators<ProgramPointId>,
}

impl<'a> GuardBindingProof<'a> {
    pub fn new(
        procedure: &'a ProcedureHandle,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Self, GuardBindingReason> {
        let ir = procedure.semantics();
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        let mut events = Vec::new();
        let mut operand_predecessors = HashMap::new();
        for value in ir.values() {
            if matches!(
                value.kind,
                SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
            ) {
                events.push(BindingInitializationEvent {
                    event: events.len(),
                    binding: value.id,
                    establishes: true,
                    key: BindingEventKey {
                        point: ir.entry_point(),
                        event_index: u32::MAX,
                        source: value.source,
                    },
                });
            }
        }
        for point in ir.points() {
            if !request.charge_execution_traversal(point.events.len()) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            for (index, event) in point.events.iter().enumerate() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                let event_index = BindingEventKey::checked_event_index(index)
                    .ok_or(GuardBindingReason::IndexOverflow)?;
                let predecessor = match event.effect {
                    SemanticEffect::Assignment { target, value } => Some((target, Ok(value))),
                    SemanticEffect::ValueFlow {
                        target,
                        source,
                        kind,
                    } => Some((
                        target,
                        if matches!(
                            kind,
                            ValueFlowKind::Local
                                | ValueFlowKind::AddressOf
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver
                        ) {
                            Ok(source)
                        } else {
                            Err(GuardBindingReason::AmbiguousOperand)
                        },
                    )),
                    _ => None,
                };
                if let Some((target, predecessor)) = predecessor {
                    let predecessor = predecessor.map(|source| {
                        (
                            source,
                            BindingEventKey {
                                point: point.id,
                                event_index,
                                source: event.source,
                            },
                        )
                    });
                    operand_predecessors
                        .entry(target)
                        .and_modify(|prior| {
                            if *prior != predecessor {
                                *prior = Err(GuardBindingReason::AmbiguousOperand);
                            }
                        })
                        .or_insert(predecessor);
                }
                let Some(binding) = binding_write_target(&event.effect) else {
                    continue;
                };
                if !ir
                    .value(binding)
                    .is_some_and(|value| value.kind.is_binding())
                {
                    continue;
                }
                // Lowering's adjacent Local row repeats the Assignment writer.
                if matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local | ValueFlowKind::AddressOf,
                        ..
                    }
                ) && index > 0
                    && matches!(point.events[index - 1].effect,
                        SemanticEffect::Assignment { target, .. } if target == binding)
                {
                    continue;
                }
                events.push(BindingInitializationEvent {
                    event: events.len(),
                    binding,
                    establishes: true,
                    key: BindingEventKey {
                        point: point.id,
                        event_index,
                        source: event.source,
                    },
                });
            }
        }
        // The solve uses the final ordered writer of each point, while
        // definition_at still has all events for before-event observations.
        let mut last = std::collections::HashMap::new();
        for event in &events {
            last.insert((event.key.point, event.binding), *event);
        }
        let mut final_events = last.into_values().collect::<Vec<_>>();
        final_events.sort_by_key(|event| event.event);
        let definitions = BindingDefinitions::build(ir, &final_events);
        let solve_cells = definitions.dense_solve_cells(ir);
        if !request.charge_execution_traversal(solve_cells.div_ceil(8)) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        let facts = definitions.gen_kill(ir);
        let remaining = request.budget.remaining();
        let mut budget =
            CfgAlgorithmBudget::uniform(remaining.events.saturating_add(remaining.control_edges));
        let dominated = cfg_algorithms::dominators(
            ir,
            ir.entry_point(),
            &mut CfgAlgorithmRequest::new(&mut budget, request.cancellation),
        );
        let solved = cfg_algorithms::reaching_definitions(
            ir,
            ir.entry_point(),
            &facts,
            &mut CfgAlgorithmRequest::new(&mut budget, request.cancellation),
        );
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(
            budget
                .used()
                .node_visits
                .saturating_add(budget.used().edge_visits),
        ) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        let reaching = solved.map_err(|_| GuardBindingReason::BudgetExceeded)?;
        let dominance = dominated.map_err(|_| GuardBindingReason::BudgetExceeded)?;
        let mut unique_receiver_consumer = HashMap::<ValueId, Option<CallSiteId>>::new();
        for call in ir.call_sites() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if let Some(receiver) = call.receiver {
                unique_receiver_consumer
                    .entry(receiver)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(call.id));
            }
        }
        Ok(Self {
            procedure,
            origins: BindingOriginIndex::new(procedure),
            operand_predecessors,
            unique_receiver_consumer,
            events,
            definitions,
            reaching,
            dominance,
        })
    }

    fn definition_at(
        &self,
        binding: ValueId,
        point: ProgramPointId,
        event_index: usize,
    ) -> Result<GuardEstablishment, GuardBindingReason> {
        // Same-point writes precede the observation in semantic event order.
        if let Some(event) = self.events.iter().rev().find(|event| {
            event.binding == binding
                && event.key.point == point
                && event.key.event_index != u32::MAX
                && (event.key.event_index as usize) < event_index
        }) {
            return Ok(GuardEstablishment::Event(event.key));
        }
        let mut reaching = self
            .reaching
            .reaching_in(point.index())
            .filter(|definition| {
                *definition < self.definitions.events().len()
                    && self.definitions.binding(*definition) == binding
            })
            .map(|definition| &self.events[self.definitions.events()[definition]]);
        let first = reaching
            .next()
            .ok_or(GuardBindingReason::AmbiguousDefinition)?;
        if reaching.next().is_some()
            || !self
                .dominance
                .dominates(self.procedure.semantics(), first.key.point, point)
        {
            return Err(GuardBindingReason::AmbiguousDefinition);
        }
        Ok(if first.key.event_index == u32::MAX {
            GuardEstablishment::ParameterEntry(binding)
        } else {
            GuardEstablishment::Event(first.key)
        })
    }

    /// Nomination cannot cross arbitrary derivations such as concatenation:
    /// exact local identity, explicit address creation, and at most one
    /// certified shared-borrow `Identity` view call (e.g., `String::as_str`)
    /// preserve the carrier read (#12805).
    fn nominated_binding_with_view(
        &self,
        operand: ValueId,
        request: &mut SemanticRequest<'_>,
        shared_view_source: &mut impl FnMut(
            CallSiteId,
            &mut SemanticRequest<'_>,
        ) -> Result<Option<ValueId>, GuardBindingReason>,
    ) -> Result<(ValueId, BindingEventKey, Option<CallSiteId>), GuardBindingReason> {
        let ir = self.procedure.semantics();
        let mut value = operand;
        let mut seen = HashSet::new();
        let mut read = None;
        let mut view_call = None;
        loop {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if !seen.insert(value) {
                return Err(GuardBindingReason::AmbiguousOperand);
            }
            if ir.value(value).is_some_and(|value| value.kind.is_binding()) {
                return Ok((
                    value,
                    read.ok_or(GuardBindingReason::AmbiguousOperand)?,
                    view_call,
                ));
            }
            if let Some(entry) = self.operand_predecessors.get(&value).copied() {
                let (predecessor, key) = entry?;
                // The innermost identity edge reads the binding. Later arguments
                // and outer address/copy events cannot move that read forward.
                read = Some(key);
                value = predecessor;
                continue;
            }
            if view_call.is_none() {
                let mut producers = ir
                    .call_sites()
                    .iter()
                    .filter(|call| call.normal_result_values().any(|result| result == value));
                if let (Some(call), None) = (producers.next(), producers.next())
                    && let Some(receiver) = shared_view_source(call.id, request)?
                {
                    let (index, event) = ir
                        .point(call.point)
                        .and_then(|point| {
                            point.events.iter().enumerate().find(|(_, event)| {
                                matches!(
                                    event.effect,
                                    SemanticEffect::Invoke { call_site } if call_site == call.id
                                )
                            })
                        })
                        .ok_or(GuardBindingReason::AmbiguousOperand)?;
                    let invoke_key = BindingEventKey {
                        point: call.point,
                        event_index: BindingEventKey::checked_event_index(index)
                            .ok_or(GuardBindingReason::IndexOverflow)?,
                        source: event.source,
                    };
                    read = Some(invoke_key);
                    view_call = Some(call.id);
                    value = receiver;
                    continue;
                }
            }
            return Err(GuardBindingReason::AmbiguousOperand);
        }
    }

    /// Resolve only exact stored identities through the same reaching owner.
    /// General value dependence is never evidence that a guard tests a result.
    pub fn tests_call_result(
        &self,
        subject: ValueId,
        point: ProgramPointId,
        result: ValueId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, GuardBindingReason> {
        let ir = self.procedure.semantics();
        let mut pending = vec![(subject, point, usize::MAX)];
        let mut seen = HashSet::new();
        while let Some((value, point, bound)) = pending.pop() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if !seen.insert((value, point, bound)) {
                return Err(GuardBindingReason::AmbiguousDefinition);
            }
            if value == result {
                continue;
            }
            if !ir.value(value).is_some_and(|value| value.kind.is_binding()) {
                return Ok(false);
            }
            let GuardEstablishment::Event(key) = self.definition_at(value, point, bound)? else {
                return Ok(false);
            };
            let event =
                &ir.point(key.point).expect("definition point").events[key.event_index as usize];
            let source = match event.effect {
                SemanticEffect::Assignment { value, .. } => value,
                SemanticEffect::ValueFlow {
                    source,
                    kind: ValueFlowKind::Local | ValueFlowKind::Transfer(_),
                    ..
                } => source,
                _ => return Err(GuardBindingReason::AmbiguousDefinition),
            };
            // The copy reads `source` at its own event, not at the end of the point.
            pending.push((source, key.point, key.event_index as usize));
        }
        Ok(true)
    }

    /// The binding-origin index this proof already built for its procedure.
    pub fn origins(&self) -> &BindingOriginIndex {
        &self.origins
    }

    fn address_origins(
        &self,
        address: ValueId,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(HashSet<ValueId>, bool), GuardBindingReason> {
        let ir = self.procedure.semantics();
        let mut pending = vec![address];
        let mut visited = HashSet::new();
        let mut bindings = HashSet::new();
        let mut complete = true;
        while let Some(value) = pending.pop() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if !visited.insert(value) {
                continue;
            }
            let Some(kind) = ir.value(value).map(|v| &v.kind) else {
                complete = false;
                continue;
            };
            if value != address && kind.is_binding() {
                bindings.insert(value);
                continue;
            }
            let mut has_pred = false;
            for pred in self.origins.value_predecessors(value) {
                has_pred = true;
                pending.push(pred);
            }
            if !has_pred {
                complete = false;
            }
        }
        let complete = complete && !bindings.is_empty();
        Ok((bindings, complete))
    }

    pub fn prove(
        &self,
        candidate: GuardBindingCandidate,
        observations: &[ProgramPointId],
        request: &mut SemanticRequest<'_>,
        interior: impl FnMut(
            ValueId,
            &mut SemanticRequest<'_>,
        ) -> Result<GuardInteriorMutability, GuardBindingReason>,
        mut nonmutating_call: impl FnMut(
            crate::analyzer::semantic::CallSiteId,
            ValueId,
            &mut SemanticRequest<'_>,
        ) -> Result<(), GuardBindingReason>,
    ) -> Result<GuardBinding, GuardBindingReason> {
        let empty_gaps = HashSet::new();
        self.prove_with_context(
            candidate,
            observations,
            &empty_gaps,
            request,
            interior,
            |_, _| Ok(None),
            |_, _| Ok(false),
            |_| Ok(false),
            |call, value, _call_use, request| nonmutating_call(call, value, request),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove_with_context(
        &self,
        candidate: GuardBindingCandidate,
        observations: &[ProgramPointId],
        discharged_gaps: &HashSet<GapKey>,
        request: &mut SemanticRequest<'_>,
        mut interior: impl FnMut(
            ValueId,
            &mut SemanticRequest<'_>,
        ) -> Result<GuardInteriorMutability, GuardBindingReason>,
        mut shared_view_source: impl FnMut(
            CallSiteId,
            &mut SemanticRequest<'_>,
        ) -> Result<Option<ValueId>, GuardBindingReason>,
        mut call_conversion_inert: impl FnMut(
            CallSiteId,
            &mut SemanticRequest<'_>,
        ) -> Result<bool, GuardBindingReason>,
        mut procedure_drops_inert: impl FnMut(
            &mut SemanticRequest<'_>,
        ) -> Result<bool, GuardBindingReason>,
        mut nonmutating_call: impl FnMut(
            CallSiteId,
            ValueId,
            GuardSliceCallUse,
            &mut SemanticRequest<'_>,
        ) -> Result<(), GuardBindingReason>,
    ) -> Result<GuardBinding, GuardBindingReason> {
        let ir = self.procedure.semantics();
        let pattern_payload_gaps = if ir.guarded_pattern_projections().is_empty() {
            HashSet::new()
        } else {
            crate::analyzer::semantic::pattern_payload_gaps(self.procedure).collect()
        };
        let established = self.establish(candidate, request, &mut shared_view_source)?;
        let EstablishedGuard {
            guard,
            edge,
            binding,
            read,
            view_call,
            ..
        } = established;
        let read_point = read.point;
        let read_event = read.event_index as usize;
        // This is the accepting slice. A later assignment creates an unguarded
        // definition; ordinary value flow supplies its fresh facts independently.
        let mut slice = HashSet::new();
        let mut pending = vec![edge.target_point];
        while let Some(point) = pending.pop() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if !slice.insert(point) {
                continue;
            }
            pending.extend(ir.successors(point).map(|(_, successor)| successor));
        }
        // Edge kills also enter callees and returned values. A local sink
        // cannot bound the stability proof for those later observations, so
        // retain the complete accepting slice, including outgoing call effects.
        let accepting_points = slice.clone();
        // A stored verdict describes the operand at its selected read. Check
        // every route from that read to the branch, before trusting the verdict.
        // Restrict the interval to points that can reach this branch so unrelated
        // earlier paths do not invalidate the proof.
        if read_point != guard.point {
            let mut to_guard = HashSet::new();
            let mut pending = vec![guard.point];
            while let Some(point) = pending.pop() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                if to_guard.insert(point) && point != read_point {
                    pending.extend(ir.predecessors(point).map(|(_, predecessor)| predecessor));
                }
            }
            let mut interval = HashSet::new();
            let mut pending = vec![read_point];
            while let Some(point) = pending.pop() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                if to_guard.contains(&point) && interval.insert(point) && point != guard.point {
                    pending.extend(ir.successors(point).map(|(_, successor)| successor));
                }
            }
            slice.extend(interval);
        }
        match interior(binding, request)? {
            GuardInteriorMutability::Absent => {}
            GuardInteriorMutability::Present => {
                return Err(GuardBindingReason::InteriorMutabilityPresent);
            }
            GuardInteriorMutability::Unknown => {
                return Err(GuardBindingReason::InteriorMutabilityUnknown);
            }
        }
        // Exclusive inline storage requires no unrepresented mutating
        // capability or observable escape defeating exclusive immutable storage.
        // An omitted address/capture effect before validation could have exposed
        // a mutating capability. Call-site gaps still have represented actuals
        // and are checked through selected formals below; callable-reference
        // gaps duplicate that dispatch frontier. Other point/value/capture
        // omissions have no such inventory unless a complete-snapshot query-time
        // Values discharge (e.g. #10213 admitted pattern projection) certified
        // the value read without any omitted address/capture effect.
        for gap in ir.logical_gaps() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if !gap_admitted_for_guard_binding(
                gap,
                discharged_gaps,
                &pattern_payload_gaps,
                &mut call_conversion_inert,
                &mut procedure_drops_inert,
                request,
            )? {
                return Err(GuardBindingReason::StorageExclusivityUnknown);
            }
        }
        // Index identity edges once; a worklist follows each alias edge at
        // most once instead of rescanning every event for each chain link.
        let mut alias_edges = HashMap::<ValueId, Vec<(ValueId, Option<GuardBindingReason>)>>::new();
        let mut non_invoke_edges = HashMap::<ValueId, Vec<ValueId>>::new();
        let mut result_flow_edges = HashMap::<ValueId, Vec<ValueId>>::new();
        let mut escaping_values = HashSet::<ValueId>::new();
        let mut invoke_edges = HashMap::<ValueId, Vec<(CallSiteId, ValueId)>>::new();
        let mut invoke_event_index = HashMap::<CallSiteId, usize>::new();
        let mut accepting_addresses = HashSet::new();
        let mut call_uses = HashMap::<ValueId, Vec<ProgramPointId>>::new();
        for capture in ir.captures() {
            match capture.captured {
                CaptureSource::Value(value) => {
                    escaping_values.insert(value);
                }
                CaptureSource::Location(location) => {
                    match ir.memory_location(location).map(|location| &location.kind) {
                        Some(MemoryLocationKind::LexicalCell { binding }) => {
                            escaping_values.insert(*binding);
                        }
                        Some(
                            MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }
                            | MemoryLocationKind::Index { base, .. },
                        ) => {
                            escaping_values.insert(*base);
                        }
                        Some(MemoryLocationKind::Dereference { address }) => {
                            escaping_values.insert(*address);
                        }
                        _ => {}
                    }
                }
            }
        }
        for point in ir.points() {
            for (event_index, event) in point.events.iter().enumerate() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                let target = match event.effect {
                    SemanticEffect::Assignment { target, .. }
                    | SemanticEffect::ValueFlow { target, .. } => Some(target),
                    SemanticEffect::MemoryLoad { result, .. } => Some(result),
                    _ => None,
                };
                if accepting_points.contains(&point.id)
                    && let Some(target) = target
                    && ir
                        .value(target)
                        .is_some_and(|value| value.kind == SemanticValueKind::Address)
                {
                    accepting_addresses.insert(target);
                }

                match event.effect {
                    SemanticEffect::Assignment { target, value } => {
                        alias_edges.entry(value).or_default().push((target, None));
                        non_invoke_edges.entry(value).or_default().push(target);
                        result_flow_edges.entry(value).or_default().push(target);
                    }
                    SemanticEffect::ValueFlow {
                        source,
                        target,
                        kind,
                    } => {
                        let step = if kind == ValueFlowKind::LanguageDefined
                            || ir.value(target).is_some_and(|value| {
                                matches!(value.kind, SemanticValueKind::LanguageDefined(_))
                            }) {
                            Some((
                                target,
                                Some(
                                    if ir.value(target).is_some_and(|value| {
                                        value.actual_borrow == ActualBorrowKind::Raw
                                    }) {
                                        GuardBindingReason::RawAlias
                                    } else {
                                        GuardBindingReason::UnknownBorrow
                                    },
                                ),
                            ))
                        } else if matches!(
                            kind,
                            ValueFlowKind::Local
                                | ValueFlowKind::AddressOf
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver
                                | ValueFlowKind::Transfer(_)
                        ) {
                            Some((target, None))
                        } else {
                            escaping_values.insert(source);
                            escaping_values.insert(target);
                            None
                        };
                        if let Some(step) = step {
                            alias_edges.entry(source).or_default().push(step);
                            non_invoke_edges.entry(source).or_default().push(step.0);
                            result_flow_edges.entry(source).or_default().push(step.0);
                        }
                    }
                    SemanticEffect::AggregateInitializer {
                        aggregate, value, ..
                    } => {
                        alias_edges
                            .entry(value)
                            .or_default()
                            .push((aggregate, None));
                        non_invoke_edges.entry(value).or_default().push(aggregate);
                        result_flow_edges.entry(value).or_default().push(aggregate);
                    }
                    SemanticEffect::MemoryLoad {
                        result, location, ..
                    } => {
                        let base = match ir.memory_location(location).map(|location| &location.kind)
                        {
                            Some(
                                MemoryLocationKind::Field { base, .. }
                                | MemoryLocationKind::Property { base, .. }
                                | MemoryLocationKind::Index { base, .. },
                            ) => Some(*base),
                            Some(MemoryLocationKind::Dereference { address }) => Some(*address),
                            Some(MemoryLocationKind::LexicalCell { binding }) => Some(*binding),
                            _ => None,
                        };
                        if let Some(base) = base {
                            alias_edges.entry(base).or_default().push((result, None));
                            non_invoke_edges.entry(base).or_default().push(result);
                            result_flow_edges.entry(base).or_default().push(result);
                        }
                    }
                    SemanticEffect::MemoryStore {
                        location, value, ..
                    } => match ir.memory_location(location).map(|location| &location.kind) {
                        Some(MemoryLocationKind::LexicalCell { binding }) => {
                            result_flow_edges.entry(value).or_default().push(*binding);
                        }
                        Some(
                            MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }
                            | MemoryLocationKind::Index { base, .. },
                        ) => {
                            escaping_values.insert(value);
                            alias_edges.entry(value).or_default().push((*base, None));
                            non_invoke_edges.entry(value).or_default().push(*base);
                            result_flow_edges.entry(value).or_default().push(*base);
                        }
                        Some(MemoryLocationKind::Dereference { address }) => {
                            escaping_values.insert(value);
                            alias_edges.entry(value).or_default().push((*address, None));
                            non_invoke_edges.entry(value).or_default().push(*address);
                            result_flow_edges.entry(value).or_default().push(*address);
                        }
                        _ => {
                            escaping_values.insert(value);
                        }
                    },
                    SemanticEffect::ProcedureReturn { value: Some(value) }
                    | SemanticEffect::Throw { value: Some(value) }
                    | SemanticEffect::Synchronization { subject: value, .. } => {
                        escaping_values.insert(value);
                    }
                    SemanticEffect::Invoke { call_site } => {
                        invoke_event_index.insert(call_site, event_index);
                        if let Some(call) = ir.call_site(call_site) {
                            call_uses.entry(call.callee).or_default().push(call.point);
                            for source in call
                                .receiver
                                .into_iter()
                                .chain(call.arguments.iter().map(|arg| arg.value))
                            {
                                call_uses.entry(source).or_default().push(call.point);
                                for target in call.normal_result_values() {
                                    if request.cancellation.is_cancelled() {
                                        return Err(GuardBindingReason::Cancelled);
                                    }
                                    if !request.charge_execution_traversal(1) {
                                        return Err(GuardBindingReason::BudgetExceeded);
                                    }
                                    alias_edges.entry(source).or_default().push((target, None));
                                    invoke_edges
                                        .entry(source)
                                        .or_default()
                                        .push((call_site, target));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // A reference can arrive as a parameter or call result, without any
        // local Address value. Trace store addresses back to the guarded
        // binding as well as checking explicit address introductions below.
        let mut store_roots = Vec::new();
        for point in ir
            .points()
            .iter()
            .filter(|point| slice.contains(&point.id) || point.id == guard.point)
        {
            for (index, event) in point.events.iter().enumerate() {
                if point.id == read_point && read_point != guard.point && index <= read_event {
                    continue;
                }
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                if let SemanticEffect::MemoryStore { location, .. } = event.effect {
                    match ir.memory_location(location).map(|location| &location.kind) {
                        Some(
                            MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }
                            | MemoryLocationKind::Index { base, .. },
                        ) => store_roots.push(*base),
                        Some(MemoryLocationKind::Dereference { address }) => {
                            store_roots.push(*address)
                        }
                        _ => {}
                    }
                }
            }
        }
        if !store_roots.is_empty() {
            let mut call_inputs = HashMap::<ValueId, Vec<ValueId>>::new();
            for call in ir.call_sites() {
                for result in call.normal_result_values() {
                    for input in call
                        .receiver
                        .into_iter()
                        .chain(call.arguments.iter().map(|argument| argument.value))
                    {
                        if request.cancellation.is_cancelled() {
                            return Err(GuardBindingReason::Cancelled);
                        }
                        if !request.charge_execution_traversal(1) {
                            return Err(GuardBindingReason::BudgetExceeded);
                        }
                        call_inputs.entry(result).or_default().push(input);
                    }
                }
            }
            let mut visited = HashSet::new();
            while let Some(value) = store_roots.pop() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                if !visited.insert(value) {
                    continue;
                }
                if value == binding {
                    return Err(GuardBindingReason::MutableBorrow);
                }
                store_roots.extend(self.origins.value_predecessors(value));
                store_roots.extend(call_inputs.get(&value).into_iter().flatten().copied());
            }
        }
        // Local bindings stop unique_binding_origin, but do not stop a
        // reference capability. Expand non-observation edges to a fixed point
        // first, then check whether any observation-point call in the accepting
        // slice is strictly terminal (no later uses of `binding_aliases`, no
        // Address operand, and its results neither reach another call nor escape
        // the procedure via return, throw, non-local store, capture, or address).
        // Escaping sink results remain in `binding_aliases` and require full
        // non-mutation/identity proof so accepting-edge kills cannot suppress
        // downstream observations of an unproven call result.
        let observation_set: HashSet<ProgramPointId> = observations.iter().copied().collect();
        let mut observed_values = HashSet::<ValueId>::new();
        for &obs_point in &observation_set {
            if let Some(pt) = ir.point(obs_point) {
                for ev in &pt.events {
                    match ev.effect {
                        SemanticEffect::Assignment { value, .. }
                        | SemanticEffect::ValueFlow { source: value, .. }
                        | SemanticEffect::ValueUse { value, .. }
                        | SemanticEffect::MemoryStore { value, .. }
                        | SemanticEffect::Synchronization { subject: value, .. } => {
                            observed_values.insert(value);
                        }
                        SemanticEffect::AggregateInitializer {
                            aggregate, value, ..
                        } => {
                            observed_values.insert(aggregate);
                            observed_values.insert(value);
                        }
                        SemanticEffect::ProcedureReturn { value: Some(value) }
                        | SemanticEffect::Throw { value: Some(value) } => {
                            observed_values.insert(value);
                        }
                        _ => {}
                    }
                }
            }
        }
        let call_result_propagates = |call: &SemanticCallSite,
                                      request: &mut SemanticRequest<'_>|
         -> Result<bool, GuardBindingReason> {
            let result_observed = call
                .normal_continuation
                .target()
                .is_some_and(|pt| observation_set.contains(&pt))
                || call
                    .exceptional_continuation
                    .target()
                    .is_some_and(|pt| observation_set.contains(&pt));
            if result_observed {
                return Ok(true);
            }
            let mut seen_res = HashSet::new();
            let mut res_pending: Vec<ValueId> = call.normal_result_values().collect();
            while let Some(v) = res_pending.pop() {
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                if !seen_res.insert(v) {
                    continue;
                }
                if escaping_values.contains(&v)
                    || observed_values.contains(&v)
                    || call_uses.get(&v).is_some_and(|points| !points.is_empty())
                    || ir
                        .value(v)
                        .is_some_and(|val| val.kind == SemanticValueKind::Address)
                {
                    return Ok(true);
                }
                for &next in result_flow_edges.get(&v).into_iter().flatten() {
                    res_pending.push(next);
                }
                for &(next, _) in alias_edges.get(&v).into_iter().flatten() {
                    res_pending.push(next);
                }
            }
            Ok(false)
        };
        let mut binding_aliases = HashSet::from([binding]);
        let mut terminal_sink_calls = HashSet::<CallSiteId>::new();
        let mut expanded_obs_calls = HashSet::<CallSiteId>::new();
        let mut pending = vec![binding];
        loop {
            while let Some(value) = pending.pop() {
                for &target in non_invoke_edges.get(&value).into_iter().flatten() {
                    if request.cancellation.is_cancelled() {
                        return Err(GuardBindingReason::Cancelled);
                    }
                    if !request.charge_execution_traversal(1) {
                        return Err(GuardBindingReason::BudgetExceeded);
                    }
                    if binding_aliases.insert(target) {
                        pending.push(target);
                    }
                }
                for &(call_site, target) in invoke_edges.get(&value).into_iter().flatten() {
                    if request.cancellation.is_cancelled() {
                        return Err(GuardBindingReason::Cancelled);
                    }
                    if !request.charge_execution_traversal(1) {
                        return Err(GuardBindingReason::BudgetExceeded);
                    }
                    let is_accepting_obs = ir.call_site(call_site).is_some_and(|call| {
                        observation_set.contains(&call.point)
                            && accepting_points.contains(&call.point)
                    });
                    if is_accepting_obs && !expanded_obs_calls.contains(&call_site) {
                        continue;
                    }
                    if binding_aliases.insert(target) {
                        pending.push(target);
                    }
                }
            }
            // Recompute terminal sink calls on every pass so that whenever an
            // expanded observation call grows `binding_aliases`, every earlier
            // observation call is rechecked for downstream uses of the newly
            // discovered aliases. Monotonicity holds because `expanded_obs_calls`
            // and `binding_aliases` only grow and `grew` is set only when
            // `binding_aliases` gains a new value.
            terminal_sink_calls.clear();
            let mut deferred_obs = Vec::new();
            for call in ir.call_sites() {
                if !observation_set.contains(&call.point)
                    || !accepting_points.contains(&call.point)
                    || expanded_obs_calls.contains(&call.id)
                {
                    continue;
                }
                let hits_aliases = call
                    .receiver
                    .into_iter()
                    .chain(call.arguments.iter().map(|arg| arg.value))
                    .any(|v| binding_aliases.contains(&v));
                if hits_aliases {
                    deferred_obs.push(call.id);
                }
            }
            if deferred_obs.is_empty() {
                break;
            }
            let mut grew = false;
            for call_id in deferred_obs {
                let call = ir.call_site(call_id).expect("live call");
                let has_address_operand = call
                    .receiver
                    .into_iter()
                    .chain(call.arguments.iter().map(|arg| arg.value))
                    .any(|v| {
                        binding_aliases.contains(&v)
                            && ir
                                .value(v)
                                .is_some_and(|val| val.kind == SemanticValueKind::Address)
                    });
                let result_escapes = if has_address_operand {
                    true
                } else {
                    call_result_propagates(call, request)?
                };
                let mut used_after_call = false;
                if !has_address_operand && !result_escapes {
                    let event_uses_aliases = |effect: &SemanticEffect| -> bool {
                        let loc_uses = |loc| {
                            ir.memory_location(loc).is_some_and(|m| match &m.kind {
                                MemoryLocationKind::LexicalCell { binding } => {
                                    binding_aliases.contains(binding)
                                }
                                MemoryLocationKind::Field { base, .. }
                                | MemoryLocationKind::Property { base, .. } => {
                                    binding_aliases.contains(base)
                                }
                                MemoryLocationKind::Index { base, index, .. } => {
                                    binding_aliases.contains(base)
                                        || index.is_some_and(|i| binding_aliases.contains(&i))
                                }
                                MemoryLocationKind::Dereference { address } => {
                                    binding_aliases.contains(address)
                                }
                                _ => false,
                            })
                        };
                        match *effect {
                            SemanticEffect::Assignment { value, .. }
                            | SemanticEffect::ValueFlow { source: value, .. }
                            | SemanticEffect::ValueUse { value, .. } => {
                                binding_aliases.contains(&value)
                            }
                            SemanticEffect::AggregateInitializer {
                                aggregate, value, ..
                            } => {
                                binding_aliases.contains(&value)
                                    || binding_aliases.contains(&aggregate)
                            }
                            SemanticEffect::ProcedureReturn { value: Some(v) }
                            | SemanticEffect::Throw { value: Some(v) } => {
                                binding_aliases.contains(&v)
                            }
                            SemanticEffect::Synchronization { subject, .. } => {
                                binding_aliases.contains(&subject)
                            }
                            SemanticEffect::MemoryStore {
                                value, location, ..
                            } => binding_aliases.contains(&value) || loc_uses(location),
                            SemanticEffect::MemoryLoad { location, .. } => loc_uses(location),
                            SemanticEffect::Invoke { call_site } => {
                                ir.call_site(call_site).is_some_and(|c| {
                                    std::iter::once(c.callee)
                                        .chain(c.receiver)
                                        .chain(c.arguments.iter().map(|a| a.value))
                                        .any(|v| binding_aliases.contains(&v))
                                })
                            }
                            _ => false,
                        }
                    };
                    let after_index = invoke_event_index
                        .get(&call_id)
                        .copied()
                        .unwrap_or(usize::MAX);
                    if let Some(pt) = ir.point(call.point) {
                        for (i, ev) in pt.events.iter().enumerate() {
                            if i <= after_index {
                                continue;
                            }
                            if request.cancellation.is_cancelled() {
                                return Err(GuardBindingReason::Cancelled);
                            }
                            if !request.charge_execution_traversal(1) {
                                return Err(GuardBindingReason::BudgetExceeded);
                            }
                            if event_uses_aliases(&ev.effect) {
                                used_after_call = true;
                                break;
                            }
                        }
                    }
                    if !used_after_call {
                        // Deterministic BFS over reachable accepting points,
                        // inspecting each point's events immediately upon pop
                        // so a nearby alias use exits early without walking the
                        // entire suffix and traversal-budget consumption stays
                        // order-independent.
                        let mut post_visited = HashSet::new();
                        let mut post_pending = VecDeque::new();
                        for (_, succ) in ir.successors(call.point) {
                            if accepting_points.contains(&succ) && post_visited.insert(succ) {
                                post_pending.push_back(succ);
                            }
                        }
                        'post: while let Some(pt_id) = post_pending.pop_front() {
                            if request.cancellation.is_cancelled() {
                                return Err(GuardBindingReason::Cancelled);
                            }
                            if !request.charge_execution_traversal(1) {
                                return Err(GuardBindingReason::BudgetExceeded);
                            }
                            if let Some(pt) = ir.point(pt_id) {
                                for ev in &pt.events {
                                    if request.cancellation.is_cancelled() {
                                        return Err(GuardBindingReason::Cancelled);
                                    }
                                    if !request.charge_execution_traversal(1) {
                                        return Err(GuardBindingReason::BudgetExceeded);
                                    }
                                    if event_uses_aliases(&ev.effect) {
                                        used_after_call = true;
                                        break 'post;
                                    }
                                }
                            }
                            for (_, succ) in ir.successors(pt_id) {
                                if accepting_points.contains(&succ) && post_visited.insert(succ) {
                                    post_pending.push_back(succ);
                                }
                            }
                        }
                    }
                }
                if !has_address_operand && !result_escapes && !used_after_call {
                    terminal_sink_calls.insert(call_id);
                } else {
                    expanded_obs_calls.insert(call_id);
                    for result in call.normal_result_values() {
                        if binding_aliases.insert(result) {
                            pending.push(result);
                            grew = true;
                        }
                    }
                }
            }
            if !grew {
                break;
            }
        }
        for value in ir
            .values()
            .iter()
            .filter(|value| value.kind == SemanticValueKind::Address)
        {
            let (bindings, complete) = self.address_origins(value.id, request)?;
            if !bindings.iter().any(|b| binding_aliases.contains(b)) {
                continue;
            }
            // An earlier mutable/raw borrow can escape into a container or
            // implicit cleanup as well as a represented call. Its absence of
            // later explicit uses is not a nonescape certificate.
            if value.actual_borrow != ActualBorrowKind::Shared {
                return Err(GuardBindingReason::StorageNotExclusive);
            }
            if !complete {
                return Err(GuardBindingReason::UnknownBorrow);
            }
            let mut aliases = HashSet::from([value.id]);
            let mut pending = vec![value.id];
            while let Some(source) = pending.pop() {
                for step in alias_edges.get(&source).into_iter().flatten() {
                    if request.cancellation.is_cancelled() {
                        return Err(GuardBindingReason::Cancelled);
                    }
                    if !request.charge_execution_traversal(1) {
                        return Err(GuardBindingReason::BudgetExceeded);
                    }
                    let (target, reason) = *step;
                    if let Some(reason) = reason {
                        return Err(reason);
                    }
                    if aliases.insert(target) {
                        pending.push(target);
                    }
                }
            }
            for alias in &aliases {
                for point in call_uses.get(alias).into_iter().flatten() {
                    if request.cancellation.is_cancelled() {
                        return Err(GuardBindingReason::Cancelled);
                    }
                    if !request.charge_execution_traversal(1) {
                        return Err(GuardBindingReason::BudgetExceeded);
                    }
                    if accepting_addresses.contains(&value.id) && accepting_points.contains(point) {
                        return Err(GuardBindingReason::StorageNotExclusive);
                    }
                }
            }
        }
        // Capturing a local alias or an aggregate carries the capability as
        // surely as capturing the original binding. Zero-argument closure calls
        // need not expose that capability as a receiver or actual argument.
        for capture in ir.captures() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            let related = match capture.captured {
                CaptureSource::Value(value) => binding_aliases.contains(&value),
                CaptureSource::Location(location) => {
                    match ir.memory_location(location).map(|location| &location.kind) {
                        Some(MemoryLocationKind::LexicalCell { binding }) => {
                            binding_aliases.contains(binding)
                        }
                        Some(
                            MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }
                            | MemoryLocationKind::Index { base, .. },
                        ) => binding_aliases.contains(base),
                        Some(MemoryLocationKind::Dereference { address }) => {
                            binding_aliases.contains(address)
                        }
                        _ => false,
                    }
                }
            };
            if related {
                return Err(GuardBindingReason::Capture);
            }
        }
        // The selected predicate must not mutate the value after inspecting
        // it either. Check every related local binding (or temporary call
        // result such as a certified shared view), so the callback checks
        // each corresponding receiver and formal rather than only the original.
        let checked_call_ids: HashSet<CallSiteId> = ir
            .call_sites()
            .iter()
            .filter(|call| {
                slice.contains(&call.point)
                    || call.point == candidate.read_point
                    || call.point == read_point
                    || candidate.call == Some(call.id)
                    || view_call == Some(call.id)
            })
            .map(|call| call.id)
            .collect();
        for call in ir
            .call_sites()
            .iter()
            .filter(|call| checked_call_ids.contains(&call.id))
        {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            let has_related_operand = call
                .receiver
                .into_iter()
                .chain(call.arguments.iter().map(|argument| argument.value))
                .any(|value| binding_aliases.contains(&value));
            if !has_related_operand {
                continue;
            }
            let mut checked = HashSet::new();
            let is_terminal_sink = terminal_sink_calls.contains(&call.id);
            let in_accepting_slice = accepting_points.contains(&call.point);
            let mut cached_result_propagates: Option<bool> = None;
            let mut cached_single_hop_view_consumer: Option<Option<CallSiteId>> = None;
            for value in call
                .receiver
                .into_iter()
                .chain(call.arguments.iter().map(|argument| argument.value))
            {
                if !binding_aliases.contains(&value) {
                    continue;
                }
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                if !request.charge_execution_traversal(1) {
                    return Err(GuardBindingReason::BudgetExceeded);
                }
                let result_propagates = match cached_result_propagates {
                    Some(propagates) => propagates,
                    None => {
                        let propagates = if is_terminal_sink {
                            false
                        } else {
                            call_result_propagates(call, request)?
                        };
                        cached_result_propagates = Some(propagates);
                        propagates
                    }
                };
                let single_hop_view_consumer = if !result_propagates
                    || is_terminal_sink
                    || !call
                        .receiver
                        .is_some_and(|receiver| binding_aliases.contains(&receiver))
                {
                    None
                } else {
                    match cached_single_hop_view_consumer {
                        Some(cached) => cached,
                        None => {
                            let candidate_consumer = single_hop_view_consumer_call(
                                ir,
                                call,
                                &self.unique_receiver_consumer,
                                &observation_set,
                                &terminal_sink_calls,
                                &mut |consumer, req| call_result_propagates(consumer, req),
                                request,
                            )?;
                            // Anchor the guard's own nominated view call strictly to its
                            // predicate call site (`candidate.call`).
                            let resolved = if view_call == Some(call.id) {
                                candidate_consumer
                                    .filter(|consumer_id| candidate.call == Some(*consumer_id))
                            } else {
                                candidate_consumer
                            };
                            cached_single_hop_view_consumer = Some(resolved);
                            resolved
                        }
                    }
                };
                let target = self.origins.unique_binding_origin(value).unwrap_or(value);
                if checked.insert(target) {
                    nonmutating_call(
                        call.id,
                        target,
                        GuardSliceCallUse {
                            is_selected_predicate_call: candidate.call == Some(call.id),
                            is_terminal_sink,
                            result_propagates,
                            in_accepting_slice,
                            single_hop_view_consumer,
                        },
                        request,
                    )?;
                }
            }
        }
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if request.stop_observed() {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        Ok(self.accepted_binding(candidate, &established))
    }

    /// Prove a guard whose operand has an immutable referent, such as text in a
    /// language where strings cannot change.
    ///
    /// No alias, callee or store can change what the operand denotes, so the
    /// storage inventory of [`Self::prove_with_context`] does not apply. Only a
    /// rebinding of the variable can, and one the lowering did not represent
    /// would be invisible to ordinary value flow as well as to this proof. The
    /// caller owns the claim that the referent is immutable.
    pub fn prove_immutable_referent(
        &self,
        candidate: GuardBindingCandidate,
        request: &mut SemanticRequest<'_>,
    ) -> Result<GuardBinding, GuardBindingReason> {
        let ir = self.procedure.semantics();
        let established = self.establish(candidate, request, &mut |_, _| Ok(None))?;
        let binding = established.binding;
        for gap in ir.logical_gaps() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            let capability = gap.base.capability;
            let hides_rebinding = match gap.base.subject {
                SemanticGapSubject::Value(value) if value == binding => true,
                // An omitted exceptional edge into a handler could skip the
                // check or rebind the operand. These two discharges state that
                // no such edge is missing.
                _ if capability == SemanticCapability::ExceptionalControlFlow => !matches!(
                    gap.base.control_flow_discharge(),
                    SemanticGapDischarge::RetainedControlTopology
                        | SemanticGapDischarge::NonRejoiningExceptionalExit
                ),
                _ => capability_gap_may_hide_rebinding(capability),
            };
            if hides_rebinding {
                return Err(GuardBindingReason::IncompleteUses);
            }
        }
        for capture in ir.captures() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if capture_uses_value(ir, capture, binding) {
                return Err(GuardBindingReason::Capture);
            }
        }
        let mut accepted = self.accepted_binding(candidate, &established);
        let slots = named_member_slots(
            self.procedure,
            candidate.operand,
            OracleLimits::default(),
            request.cancellation,
            |work| {
                request
                    .charge_execution_traversal(work.values.saturating_add(work.memory_locations))
                    .then_some(())
                    .ok_or(Interruption::Cancelled)
            },
        )
        .map_err(|_| {
            if request.cancellation.is_cancelled() {
                GuardBindingReason::Cancelled
            } else {
                GuardBindingReason::BudgetExceeded
            }
        })?;
        accepted.member_kills = slots
            .into_iter()
            .map(|slot| GuardEdgeKill {
                carrier: ValueFlowEndpoint::Location(Box::new(slot)),
                ..accepted.kill.clone()
            })
            .collect();
        Ok(accepted)
    }

    /// The accepting edge, and the one definition of the operand's binding that
    /// both the predicate read and the branch observe.
    fn establish(
        &self,
        candidate: GuardBindingCandidate,
        request: &mut SemanticRequest<'_>,
        shared_view_source: &mut impl FnMut(
            CallSiteId,
            &mut SemanticRequest<'_>,
        ) -> Result<Option<ValueId>, GuardBindingReason>,
    ) -> Result<EstablishedGuard<'a>, GuardBindingReason> {
        let ir = self.procedure.semantics();
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        let guard = ir
            .guard_facts()
            .iter()
            .find(|guard| guard.id == candidate.guard)
            .ok_or(GuardBindingReason::OpaqueGuard)?;
        let edge = if candidate.accepts {
            guard.true_edge
        } else {
            guard.false_edge
        }
        .and_then(|edge| ir.control_edge(edge))
        .ok_or(GuardBindingReason::MissingAcceptingEdge)?;
        let (binding, read, view_call) =
            self.nominated_binding_with_view(candidate.operand, request, shared_view_source)?;
        let establishment = self.definition_at(binding, read.point, read.event_index as usize)?;
        if self.definition_at(binding, guard.point, usize::MAX)? != establishment {
            return Err(GuardBindingReason::ChangedDefinition);
        }
        Ok(EstablishedGuard {
            guard,
            edge,
            binding,
            read,
            view_call,
            establishment,
        })
    }

    fn accepted_binding(
        &self,
        candidate: GuardBindingCandidate,
        established: &EstablishedGuard<'_>,
    ) -> GuardBinding {
        let EstablishedGuard {
            guard,
            edge,
            binding,
            read,
            establishment,
            ..
        } = *established;
        GuardBinding {
            procedure: self.procedure.clone(),
            guard: guard.id,
            operand: candidate.operand,
            read_point: read.point,
            establishment,
            accepts: candidate.accepts,
            kill: GuardEdgeKill {
                point: guard.point,
                target_point: edge.target_point,
                kind: edge.kind,
                carrier: ValueFlowEndpoint::for_value(
                    self.procedure
                        .value_handle(binding)
                        .expect("proven binding"),
                ),
            },
            member_kills: Box::default(),
        }
    }
}

#[derive(Clone, Copy)]
struct EstablishedGuard<'a> {
    guard: &'a GuardFact,
    edge: &'a ControlEdge,
    binding: ValueId,
    read: BindingEventKey,
    view_call: Option<CallSiteId>,
    establishment: GuardEstablishment,
}

/// Whether an omission of this kind can leave out a write to a local variable.
/// Exceptional control flow depends on the gap's discharge, so the caller asks
/// about it separately.
///
/// The listed capabilities concern what a call, a member or a shared slot does
/// to a value or to other storage. A callee and a suspended frame's caller
/// cannot rebind the frame's own locals. Everything else is assumed to.
fn capability_gap_may_hide_rebinding(capability: SemanticCapability) -> bool {
    !matches!(
        capability,
        SemanticCapability::Calls
            | SemanticCapability::CallableReferences
            | SemanticCapability::DynamicDispatch
            | SemanticCapability::FieldMemory
            | SemanticCapability::IndexMemory
            | SemanticCapability::StaticMemory
            | SemanticCapability::Values
            | SemanticCapability::ReturnFlow
            | SemanticCapability::ResourceManagement
            | SemanticCapability::AsyncSuspendResume
            | SemanticCapability::GeneratorSuspension
    )
}

#[derive(Clone, Copy)]
enum UniversalValueAuditAllowance {
    /// Sole normal result `v` of `view_call`:
    /// - defined only as `view_call.result` (with `view_call.normal_results` empty),
    /// - bound at most once as `CallableReference.callable.bound_receiver` for
    ///   `pred_call.callee` at `allowed_callable_ref`,
    /// - consumed only as `pred_call.receiver`.
    SingleHopViewResult {
        view_call: CallSiteId,
        pred_call: CallSiteId,
        allowed_callable_ref: Option<(ProgramPointId, usize)>,
    },
    /// `pred_call.callee`:
    /// - defined only as `result` of the single `CallableReference` at
    ///   `allowed_callable_ref`,
    /// - consumed only as `pred_call.callee`.
    PredicateCallee {
        pred_call: CallSiteId,
        allowed_callable_ref: (ProgramPointId, usize),
    },
    /// `view_call.thrown`:
    /// - appears only as `view_call.thrown`, with zero other uses anywhere.
    ViewThrownSlot { view_call: CallSiteId },
}

fn callable_uses_value(callable: &CallableValue, q: ValueId) -> bool {
    if callable.bound_receiver == Some(q) {
        return true;
    }
    match callable.kind {
        CallableReferenceKind::ModuleQualified { qualifier }
        | CallableReferenceKind::TypeQualifiedMethod { qualifier } => qualifier == q,
        CallableReferenceKind::Lambda
        | CallableReferenceKind::Function
        | CallableReferenceKind::BoundMethod
        | CallableReferenceKind::UnboundMethod
        | CallableReferenceKind::StaticMethod
        | CallableReferenceKind::Constructor => false,
    }
}

fn synchronization_payload_uses_value(payload: Option<SynchronizationPayload>, q: ValueId) -> bool {
    match payload {
        Some(SynchronizationPayload::Send { value, copy: _ }) => value == q,
        Some(SynchronizationPayload::Receive { result }) => result == q,
        None => false,
    }
}

fn guard_predicate_uses_value(predicate: GuardPredicate, q: ValueId) -> bool {
    match predicate {
        GuardPredicate::ConstantBoolean { value: _ }
        | GuardPredicate::NullComparison { null_on_true: _ }
        | GuardPredicate::NanComparison { nan_on_true: _ }
        | GuardPredicate::Opaque { digest: _ } => false,
        GuardPredicate::ConstantEquality {
            negated: _,
            constant,
        }
        | GuardPredicate::OrderedIntegerComparison {
            relation: _,
            constant,
        }
        | GuardPredicate::OrderedFloatComparison {
            relation: _,
            constant,
        } => constant == q,
        GuardPredicate::InstanceOf { value, classes }
        | GuardPredicate::ExactClass {
            value,
            classes,
            exact_on_true: _,
        } => value == q || classes == q,
        GuardPredicate::HasMember { value, member } => value == q || member == q,
        GuardPredicate::Truthy { value } => value == q,
        GuardPredicate::ValueEquality {
            left,
            right,
            negated: _,
        }
        | GuardPredicate::ValueOrdering {
            left,
            right,
            relation: _,
        } => left == q || right == q,
    }
}

fn memory_location_uses_value(
    ir: &ProcedureSemantics,
    location: MemoryLocationId,
    q: ValueId,
) -> bool {
    ir.memory_location(location)
        .is_none_or(|loc| loc.kind.uses_value(q))
}

fn capture_uses_value(ir: &ProcedureSemantics, capture: &CaptureBinding, q: ValueId) -> bool {
    if capture.callable == q {
        return true;
    }
    match capture.captured {
        CaptureSource::Value(v) => v == q,
        CaptureSource::Location(loc) => memory_location_uses_value(ir, loc, q),
    }
}

fn place_uses_value(
    ir: &ProcedureSemantics,
    place: &SemanticPlace,
    q: ValueId,
    q_binding_locator: Option<&SemanticLocator>,
) -> bool {
    match place {
        SemanticPlace::LocalBinding(locator) => q_binding_locator.is_some_and(|loc| loc == locator),
        SemanticPlace::MemoryLocation(location) => memory_location_uses_value(ir, *location, q),
    }
}

/// Exhaustive, zero-wildcard universal IR audit of every reference to `q`
/// across all 22 `SemanticEffect` variants and every remaining IR table
/// (`allocations`, `memory_locations`, `captures`, `call_sites`, `guard_facts`,
/// `switch_facts`, `drops`, `scope_ends`, `move_outs`, `cleanup_chains`,
/// `pointer_origins`, `pointer_aliases`, `pointer_accesses`,
/// `pointer_invalidations`, `incomplete_facts`, `guarded_pattern_projections`,
/// and `logical_gaps`).
fn value_passes_universal_audit(
    ir: &ProcedureSemantics,
    q: ValueId,
    allowance: UniversalValueAuditAllowance,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, GuardBindingReason> {
    let q_binding_locator = ir.value(q).and_then(|val| {
        val.kind
            .is_binding()
            .then(|| ir.source_mapping(val.source).map(|m| &m.locator))
            .flatten()
    });

    // 1. Exhaustive audit of every event across every point (all 22 variants, no wildcard).
    for point in ir.points() {
        for (event_index, event) in point.events.iter().enumerate() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            let forbidden = match &event.effect {
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit
                | SemanticEffect::MemoryInterference => false,
                SemanticEffect::Assignment { target, value } => *target == q || *value == q,
                SemanticEffect::AggregateInitializer {
                    aggregate,
                    selector: _,
                    value,
                } => *aggregate == q || *value == q,
                SemanticEffect::ValueFlow {
                    kind: _,
                    source,
                    target,
                } => *source == q || *target == q,
                SemanticEffect::ValueUse { kind: _, value } => *value == q,
                SemanticEffect::Allocation { allocation } => {
                    ir.allocation(*allocation).is_none_or(|a| a.result == q)
                }
                SemanticEffect::MemoryLoad {
                    kind: _,
                    location,
                    result,
                } => *result == q || memory_location_uses_value(ir, *location, q),
                SemanticEffect::MemoryStore {
                    kind: _,
                    location,
                    value,
                } => *value == q || memory_location_uses_value(ir, *location, q),
                SemanticEffect::Synchronization {
                    operation: _,
                    subject,
                    payload,
                } => *subject == q || synchronization_payload_uses_value(*payload, q),
                SemanticEffect::CallableCreation { result, callable } => {
                    *result == q || callable_uses_value(callable, q)
                }
                SemanticEffect::CallableReference { result, callable } => match allowance {
                    UniversalValueAuditAllowance::SingleHopViewResult {
                        allowed_callable_ref: Some((rp, ri)),
                        ..
                    } if point.id == rp && event_index == ri => {
                        *result == q
                            || callable.kind != CallableReferenceKind::BoundMethod
                            || callable.bound_receiver != Some(q)
                            || callable.environment.is_some()
                    }
                    UniversalValueAuditAllowance::PredicateCallee {
                        allowed_callable_ref: (rp, ri),
                        ..
                    } if point.id == rp && event_index == ri => {
                        *result != q || callable_uses_value(callable, q)
                    }
                    UniversalValueAuditAllowance::SingleHopViewResult { .. }
                    | UniversalValueAuditAllowance::PredicateCallee { .. }
                    | UniversalValueAuditAllowance::ViewThrownSlot { .. } => {
                        *result == q || callable_uses_value(callable, q)
                    }
                },
                SemanticEffect::CaptureBind { capture } => ir
                    .capture(*capture)
                    .is_none_or(|cap| capture_uses_value(ir, cap, q)),
                SemanticEffect::Invoke { call_site }
                | SemanticEffect::CallContinuation { call_site, kind: _ } => {
                    ir.call_site(*call_site).is_none()
                }
                SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                    *value == Some(q)
                }
                SemanticEffect::AsyncSuspend {
                    awaited,
                    normal_resume: _,
                    exceptional_resume: _,
                } => *awaited == Some(q),
                SemanticEffect::AsyncResume {
                    suspend: _,
                    kind: _,
                    result,
                } => *result == Some(q),
                SemanticEffect::Gap { gap } => ir.gap(*gap).is_none(),
            };
            if forbidden {
                return Ok(false);
            }
        }
    }

    // 2. Allocations table.
    for alloc in ir.allocations() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if alloc.result == q {
            return Ok(false);
        }
    }

    // 3. Memory locations table.
    for loc in ir.memory_locations() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if loc.kind.uses_value(q) {
            return Ok(false);
        }
    }

    // 4. Captures table.
    for cap in ir.captures() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if capture_uses_value(ir, cap, q) {
            return Ok(false);
        }
    }

    // 5. Call sites table.
    for call in ir.call_sites() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        let arg_uses = call.arguments.iter().any(|arg| arg.value == q);
        let member_place_uses = call
            .member_selection
            .as_ref()
            .and_then(|ms| ms.receiver_place.as_ref())
            .is_some_and(|place| place_uses_value(ir, place, q, q_binding_locator));
        let allow_member_place = matches!(
            allowance,
            UniversalValueAuditAllowance::SingleHopViewResult { pred_call, .. }
                if call.id == pred_call && call.receiver == Some(q)
        );
        let normal_results_uses = call.normal_results.contains(&q);
        if arg_uses || (member_place_uses && !allow_member_place) || normal_results_uses {
            return Ok(false);
        }
        match allowance {
            UniversalValueAuditAllowance::SingleHopViewResult {
                view_call,
                pred_call,
                ..
            } => {
                if call.callee == q || call.thrown == Some(q) {
                    return Ok(false);
                }
                if call.receiver == Some(q) && call.id != pred_call {
                    return Ok(false);
                }
                if call.result == Some(q)
                    && (call.id != view_call || !call.normal_results.is_empty())
                {
                    return Ok(false);
                }
            }
            UniversalValueAuditAllowance::PredicateCallee { pred_call, .. } => {
                if call.receiver == Some(q) || call.result == Some(q) || call.thrown == Some(q) {
                    return Ok(false);
                }
                if call.callee == q && call.id != pred_call {
                    return Ok(false);
                }
            }
            UniversalValueAuditAllowance::ViewThrownSlot { view_call } => {
                if call.callee == q || call.receiver == Some(q) || call.result == Some(q) {
                    return Ok(false);
                }
                if call.thrown == Some(q) && call.id != view_call {
                    return Ok(false);
                }
            }
        }
    }

    // 6. Guard facts table.
    for guard in ir.guard_facts() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if guard.subject == Some(q) || guard_predicate_uses_value(guard.predicate, q) {
            return Ok(false);
        }
    }

    // 7. Switch facts table.
    for sw in ir.switch_facts() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if sw.selector == Some(q) || sw.cases.iter().any(|c| c.value == q) {
            return Ok(false);
        }
    }

    // 8. Drops, scope ends, move outs, and cleanup chains.
    for drop_fact in ir.drops() {
        if place_uses_value(ir, &drop_fact.place, q, q_binding_locator) {
            return Ok(false);
        }
    }
    for drop_fact in ir.logical_drops() {
        if place_uses_value(ir, drop_fact.place, q, q_binding_locator) {
            return Ok(false);
        }
    }
    for scope_end in ir.scope_ends() {
        if place_uses_value(ir, &scope_end.place, q, q_binding_locator) {
            return Ok(false);
        }
    }
    for scope_end in ir.logical_scope_ends() {
        if place_uses_value(ir, scope_end.place, q, q_binding_locator) {
            return Ok(false);
        }
    }
    for move_out in ir.move_outs() {
        if move_out.source_value == q
            || move_out.target_value == q
            || place_uses_value(ir, &move_out.place, q, q_binding_locator)
        {
            return Ok(false);
        }
    }
    for anchor in ir.cleanup_chains().anchors() {
        for owner in ir.cleanup_chains().owners(anchor.segment) {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if owner.value == q
                || place_uses_value(ir, &owner.place, q, q_binding_locator)
                || matches!(
                    owner.invalidation.map(|inv| inv.target),
                    Some(PointerInvalidationTarget::Pointer(p)) if p == q
                )
            {
                return Ok(false);
            }
        }
    }

    // 9. Pointer origins, aliases, accesses, and invalidations.
    for origin in ir.pointer_origins() {
        if matches!(
            &origin.kind,
            PointerOriginKind::StackPlace { place }
                if place_uses_value(ir, place, q, q_binding_locator)
        ) {
            return Ok(false);
        }
    }
    for alias in ir.pointer_aliases() {
        if alias.pointer == q || matches!(alias.byte_offset, PointerByteOffset::Value(v) if v == q)
        {
            return Ok(false);
        }
    }
    for access in ir.pointer_accesses() {
        if access.pointer == q
            || matches!(access.width, PointerAccessWidth::ValueTimes { value, .. } if value == q)
        {
            return Ok(false);
        }
    }
    for inv in ir.pointer_invalidations() {
        if matches!(inv.target, PointerInvalidationTarget::Pointer(p) if p == q) {
            return Ok(false);
        }
    }
    for inv in ir.logical_pointer_invalidations() {
        if matches!(inv.target, PointerInvalidationTarget::Pointer(p) if p == q) {
            return Ok(false);
        }
    }

    // 10. Incomplete facts.
    for fact in ir.incomplete_facts() {
        let uses = match &fact.subject {
            SemanticIncompleteSubject::Value(v) => *v == q,
            SemanticIncompleteSubject::Place(p) => place_uses_value(ir, p, q, q_binding_locator),
            SemanticIncompleteSubject::Procedure | SemanticIncompleteSubject::PointerOrigin(_) => {
                false
            }
        };
        if uses {
            return Ok(false);
        }
    }
    for fact in ir.logical_incomplete_facts() {
        let uses = match fact.subject {
            LogicalIncompleteSubject::Value(v) => v == q,
            LogicalIncompleteSubject::Place(p) => place_uses_value(ir, p, q, q_binding_locator),
            LogicalIncompleteSubject::Procedure | LogicalIncompleteSubject::PointerOrigin(_) => {
                false
            }
        };
        if uses {
            return Ok(false);
        }
    }

    // 11. Guarded pattern projections.
    for proj in ir.guarded_pattern_projections() {
        if proj.whole_value == q || proj.binder == q {
            return Ok(false);
        }
    }

    // 12. Logical gaps.
    for gap in ir.logical_gaps() {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        if !request.charge_execution_traversal(1) {
            return Err(GuardBindingReason::BudgetExceeded);
        }
        if gap.member.is_some_and(|m| m.owner == q) {
            return Ok(false);
        }
        let allowed_predicate_callee_gap = matches!(
            allowance,
            UniversalValueAuditAllowance::PredicateCallee { pred_call, .. }
                if gap.member.is_none()
                    && gap.base.subject == SemanticGapSubject::Value(q)
                    && gap.base.capability == SemanticCapability::CallableReferences
                    && gap.base.kind == SemanticGapKind::Unknown
                    && ir.call_site(pred_call).is_some_and(|c| c.point == gap.base.point)
        );
        if allowed_predicate_callee_gap {
            continue;
        }
        let subject_uses = match gap.base.subject {
            SemanticGapSubject::Value(v) => v == q,
            SemanticGapSubject::MemoryLocation(loc) => memory_location_uses_value(ir, loc, q),
            SemanticGapSubject::Capture(cap) => {
                ir.capture(cap).is_none_or(|c| capture_uses_value(ir, c, q))
            }
            SemanticGapSubject::Procedure
            | SemanticGapSubject::FutureConstruction
            | SemanticGapSubject::FutureActivation
            | SemanticGapSubject::Point
            | SemanticGapSubject::CleanupOwners(_)
            | SemanticGapSubject::CallSite(_)
            | SemanticGapSubject::CallContinuation { .. }
            | SemanticGapSubject::AsyncContinuation { .. } => false,
        };
        if subject_uses {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Per-procedure exhaustive certificate for fresh-object argument uses.
#[doc(hidden)]
pub struct InitializerArgumentUseIndex {
    entries: HashMap<ValueId, InitializerUseEntry>,
    bindings: HashMap<SemanticLocator, Vec<ValueId>>,
    forbidden_bindings: HashSet<SemanticLocator>,
    complete: bool,
    resident_owner: std::sync::Arc<()>,
}

struct InitializerUseEntry {
    allocation: AllocationId,
    point: ProgramPointId,
    forbidden: bool,
    argument: Option<(CallSiteId, usize)>,
    initializer_locations: HashSet<MemoryLocationId>,
    initializer_stores: Vec<(MemoryLocationId, ValueId)>,
}

impl InitializerUseEntry {
    fn release_forbidden_stores(
        &mut self,
        budget: &mut crate::analyzer::semantic::SemanticBudget,
    ) -> usize {
        if self.forbidden {
            let capacity = self.initializer_stores.capacity();
            self.initializer_stores = Vec::new();
            budget.release_admission(crate::analyzer::semantic::SemanticWork {
                nested_entries: capacity,
                owned_text_bytes: capacity
                    .saturating_mul(std::mem::size_of::<(MemoryLocationId, ValueId)>()),
                ..Default::default()
            });
        }
        self.initializer_stores.capacity()
    }
}

impl InitializerArgumentUseIndex {
    fn forbid(&mut self, value: ValueId) {
        if let Some(entry) = self.entries.get_mut(&value) {
            entry.forbidden = true;
        }
    }

    fn location_values(&mut self, ir: &ProcedureSemantics, location: MemoryLocationId) {
        let Some(location) = ir.memory_location(location) else {
            self.complete = false;
            return;
        };
        match &location.kind {
            MemoryLocationKind::Field { base, .. } | MemoryLocationKind::Property { base, .. } => {
                self.forbid(*base)
            }
            MemoryLocationKind::Index { base, index, .. } => {
                self.forbid(*base);
                if let Some(value) = index {
                    self.forbid(*value);
                }
            }
            MemoryLocationKind::Dereference { address } => self.forbid(*address),
            MemoryLocationKind::LexicalCell { binding } => self.forbid(*binding),
            MemoryLocationKind::Capture { binding, .. } => {
                if let Some(value) = binding {
                    self.forbid(*value);
                }
            }
            MemoryLocationKind::Static { .. } => {}
        }
    }

    fn place_values(&mut self, ir: &ProcedureSemantics, place: &SemanticPlace) {
        match place {
            SemanticPlace::LocalBinding(locator) => {
                if self.bindings.contains_key(locator) {
                    self.forbidden_bindings.insert(locator.clone());
                }
            }
            SemanticPlace::MemoryLocation(location) => self.location_values(ir, *location),
        }
    }

    fn capture_values(&mut self, ir: &ProcedureSemantics, capture: &CaptureBinding) {
        self.forbid(capture.callable);
        match capture.captured {
            CaptureSource::Value(value) => self.forbid(value),
            CaptureSource::Location(location) => self.location_values(ir, location),
        }
    }

    fn callable_values(&mut self, callable: &CallableValue) {
        if let Some(value) = callable.bound_receiver {
            self.forbid(value);
        }
        match callable.kind {
            CallableReferenceKind::ModuleQualified { qualifier }
            | CallableReferenceKind::TypeQualifiedMethod { qualifier } => self.forbid(qualifier),
            CallableReferenceKind::Lambda
            | CallableReferenceKind::Function
            | CallableReferenceKind::BoundMethod
            | CallableReferenceKind::UnboundMethod
            | CallableReferenceKind::StaticMethod
            | CallableReferenceKind::Constructor => {}
        }
    }

    /// Build once per procedure, recording each examined row and nested
    /// operand as non-refusing semantic work. Only cancellation and resident
    /// admissions stop the build.
    pub fn build(
        ir: &ProcedureSemantics,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Self, GuardBindingReason> {
        use crate::analyzer::semantic::AllocationKind;
        // This builds a cached per-procedure certificate, so its row visits
        // are work that never refuses (crates/bifrost-semantic/AGENTS.md,
        // "Semantic resident lanes and work"): the policy drops and rebuilds
        // the index per sink, file and pass, and a refusing traversal charge
        // would make completion depend on how often it was rebuilt. The
        // sibling proof walks in this file serve one query, so they charge
        // the execution traversal allowance and refuse.
        macro_rules! charge {
            () => {{
                if request.cancellation.is_cancelled() {
                    return Err(GuardBindingReason::Cancelled);
                }
                request.budget.charge_work(SemanticWork {
                    events: 1,
                    ..Default::default()
                });
            }};
        }
        let mark = request.budget.scratch_mark();
        use crate::analyzer::semantic::SemanticWork;
        let result = (|| -> Result<(Self, SemanticWork), GuardBindingReason> {
            let mut entries_work = SemanticWork::default();
            let mut bindings_work = SemanticWork::default();
            let mut locations_work = SemanticWork::default();
            let mut stores_work = SemanticWork::default();
            // Admit the next capacity before a collection grows. Hash tables use
            // twice the per-bucket size to cover their load factor and controls.
            macro_rules! grow {
                ($collection:expr, $work:ident, $unit:expr) => {{
                    if $collection.len() == $collection.capacity() {
                        let old = $collection.capacity();
                        let bound = if old == 0 {
                            4usize
                        } else {
                            old.saturating_mul(2).saturating_add(1)
                        };
                        let grant = SemanticWork {
                            nested_entries: bound,
                            owned_text_bytes: bound.saturating_mul($unit),
                            ..Default::default()
                        };
                        request
                            .budget
                            .admit(grant)
                            .map_err(|_| GuardBindingReason::BudgetExceeded)?;
                        $work = $work.saturating_add(grant);
                        $collection.reserve(1);
                        let actual = $collection.capacity();
                        assert!(actual <= bound);
                        // Keep only the capacity actually allocated: refund
                        // the old storage and the unused part of the bound.
                        let previous = SemanticWork {
                            nested_entries: old.saturating_add(bound - actual),
                            owned_text_bytes: old
                                .saturating_add(bound - actual)
                                .saturating_mul($unit),
                            ..Default::default()
                        };
                        request.budget.release_admission(previous);
                        $work = $work.saturating_sub(previous);
                    }
                }};
            }
            let mut out = Self {
                entries: HashMap::new(),
                bindings: HashMap::new(),
                forbidden_bindings: HashSet::new(),
                complete: true,
                resident_owner: std::sync::Arc::new(()),
            };
            // One bit per value replaces the sparse set of every call actual.
            // Admit it before allocation and release it immediately after use.
            let words = ir.values().len().div_ceil(u64::BITS as usize);
            let bits_work = SemanticWork {
                nested_entries: words,
                owned_text_bytes: words.saturating_mul(std::mem::size_of::<u64>()),
                ..Default::default()
            };
            request
                .budget
                .admit(bits_work)
                .map_err(|_| GuardBindingReason::BudgetExceeded)?;
            let mut arguments = vec![0u64; words];
            for call in ir.call_sites() {
                charge!();
                for argument in &call.arguments {
                    charge!();
                    let index = argument.value.index();
                    assert!(index < ir.values().len(), "validated call argument value");
                    arguments[index / 64] |= 1u64 << (index % 64);
                }
            }
            for allocation in ir.allocations() {
                charge!();
                let index = allocation.result.index();
                assert!(index < ir.values().len(), "validated allocation result");
                if allocation.kind != AllocationKind::Object
                    || arguments[index / 64] & (1u64 << (index % 64)) == 0
                {
                    continue;
                }
                if !out.entries.contains_key(&allocation.result) {
                    grow!(
                        out.entries,
                        entries_work,
                        2 * (std::mem::size_of::<(ValueId, InitializerUseEntry)>() + 1)
                    );
                }
                match out.entries.entry(allocation.result) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(InitializerUseEntry {
                            allocation: allocation.id,
                            point: allocation.point,
                            forbidden: false,
                            argument: None,
                            initializer_locations: HashSet::new(),
                            initializer_stores: Vec::new(),
                        });
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        entry.get_mut().forbidden = true
                    }
                }
            }
            drop(arguments);
            request.budget.release_admission(bits_work);
            for &value in out.entries.keys() {
                charge!();
                if let Some(val) = ir.value(value)
                    && val.kind.is_binding()
                    && let Some(mapping) = ir.source_mapping(val.source)
                {
                    if !out.bindings.contains_key(&mapping.locator) {
                        grow!(
                            out.bindings,
                            bindings_work,
                            2 * (std::mem::size_of::<(SemanticLocator, Vec<ValueId>)>() + 1)
                        );
                    }
                    let values = out.bindings.entry(mapping.locator.clone()).or_default();
                    grow!(values, bindings_work, std::mem::size_of::<ValueId>());
                    values.push(value);
                }
            }
            let forbidden_bound = out.bindings.len().saturating_mul(2).saturating_add(3);
            let forbidden_work = SemanticWork {
                nested_entries: forbidden_bound,
                owned_text_bytes: forbidden_bound
                    .saturating_mul(2 * (std::mem::size_of::<SemanticLocator>() + 1)),
                ..Default::default()
            };
            if !out.bindings.is_empty() {
                request
                    .budget
                    .admit(forbidden_work)
                    .map_err(|_| GuardBindingReason::BudgetExceeded)?;
                out.forbidden_bindings.reserve(out.bindings.len());
                assert!(out.forbidden_bindings.capacity() <= forbidden_bound);
            }
            for point in ir.points() {
                charge!();
                for event in &point.events {
                    charge!();
                    match &event.effect {
                        SemanticEffect::Entry
                        | SemanticEffect::NormalExit
                        | SemanticEffect::ExceptionalExit
                        | SemanticEffect::MemoryInterference => {}
                        SemanticEffect::Assignment { target, value } => {
                            out.forbid(*target);
                            out.forbid(*value);
                        }
                        SemanticEffect::AggregateInitializer {
                            aggregate, value, ..
                        } => {
                            out.forbid(*aggregate);
                            out.forbid(*value);
                        }
                        SemanticEffect::ValueFlow { source, target, .. } => {
                            out.forbid(*source);
                            out.forbid(*target);
                        }
                        SemanticEffect::ValueUse { value, .. } => out.forbid(*value),
                        SemanticEffect::Allocation { allocation } => {
                            match ir.allocation(*allocation) {
                                Some(a) => {
                                    if let Some(entry) = out.entries.get_mut(&a.result)
                                        && entry.allocation != *allocation
                                    {
                                        entry.forbidden = true;
                                    }
                                }
                                None => out.complete = false,
                            }
                        }
                        SemanticEffect::MemoryLoad {
                            location, result, ..
                        } => {
                            out.forbid(*result);
                            out.location_values(ir, *location);
                        }
                        SemanticEffect::MemoryStore {
                            location, value, ..
                        } => {
                            out.forbid(*value);
                            match ir.memory_location(*location) {
                                Some(loc) => match &loc.kind {
                                    MemoryLocationKind::Field { base, .. } => {
                                        if let Some(entry) = out.entries.get_mut(base) {
                                            if entry.forbidden {
                                                // A disqualified candidate never yields a
                                                // proof; do not grow its store buffers.
                                            } else if entry.point == point.id && *value != *base {
                                                if !entry.initializer_locations.contains(location) {
                                                    grow!(
                                                        entry.initializer_locations,
                                                        locations_work,
                                                        2 * (std::mem::size_of::<MemoryLocationId>(
                                                        ) + 1)
                                                    );
                                                    entry.initializer_locations.insert(*location);
                                                }
                                                grow!(
                                                    entry.initializer_stores,
                                                    stores_work,
                                                    std::mem::size_of::<(MemoryLocationId, ValueId)>(
                                                    )
                                                );
                                                entry.initializer_stores.push((*location, *value));
                                            } else {
                                                entry.forbidden = true;
                                            }
                                        }
                                    }
                                    _ => out.location_values(ir, *location),
                                },
                                None => out.complete = false,
                            }
                        }
                        SemanticEffect::Synchronization {
                            subject, payload, ..
                        } => {
                            out.forbid(*subject);
                            match payload {
                                Some(SynchronizationPayload::Send { value, .. }) => {
                                    out.forbid(*value)
                                }
                                Some(SynchronizationPayload::Receive { result }) => {
                                    out.forbid(*result)
                                }
                                None => {}
                            }
                        }
                        SemanticEffect::CallableCreation { result, callable }
                        | SemanticEffect::CallableReference { result, callable } => {
                            out.forbid(*result);
                            out.callable_values(callable);
                        }
                        SemanticEffect::CaptureBind { capture } => match ir.capture(*capture) {
                            Some(cap) => out.capture_values(ir, cap),
                            None => out.complete = false,
                        },
                        SemanticEffect::Invoke { call_site }
                        | SemanticEffect::CallContinuation { call_site, .. } => {
                            if ir.call_site(*call_site).is_none() {
                                out.complete = false;
                            }
                        }
                        SemanticEffect::ProcedureReturn { value }
                        | SemanticEffect::Throw { value } => {
                            if let Some(value) = value {
                                out.forbid(*value);
                            }
                        }
                        SemanticEffect::AsyncSuspend { awaited, .. } => {
                            if let Some(value) = awaited {
                                out.forbid(*value);
                            }
                        }
                        SemanticEffect::AsyncResume { result, .. } => {
                            if let Some(value) = result {
                                out.forbid(*value);
                            }
                        }
                        SemanticEffect::Gap { gap } => {
                            if ir.gap(*gap).is_none() {
                                out.complete = false;
                            }
                        }
                    }
                }
            }
            for allocation in ir.allocations() {
                charge!();
                if let Some(entry) = out.entries.get_mut(&allocation.result)
                    && entry.allocation != allocation.id
                {
                    entry.forbidden = true;
                }
            }
            for loc in ir.memory_locations() {
                charge!();
                match &loc.kind {
                    MemoryLocationKind::Field { base, .. } => {
                        if let Some(entry) = out.entries.get_mut(base)
                            && !entry.initializer_locations.contains(&loc.id)
                        {
                            entry.forbidden = true;
                        }
                    }
                    _ => out.location_values(ir, loc.id),
                }
            }
            for cap in ir.captures() {
                charge!();
                out.capture_values(ir, cap);
            }
            for call in ir.call_sites() {
                charge!();
                out.forbid(call.callee);
                if let Some(value) = call.receiver {
                    out.forbid(value);
                }
                if let Some(value) = call.result {
                    out.forbid(value);
                }
                if let Some(value) = call.thrown {
                    out.forbid(value);
                }
                for &value in &call.normal_results {
                    charge!();
                    out.forbid(value);
                }
                if let Some(place) = call
                    .member_selection
                    .as_ref()
                    .and_then(|ms| ms.receiver_place.as_ref())
                {
                    out.place_values(ir, place);
                }
                for (index, argument) in call.arguments.iter().enumerate() {
                    charge!();
                    if let Some(entry) = out.entries.get_mut(&argument.value)
                        && entry.argument.replace((call.id, index)).is_some()
                    {
                        entry.forbidden = true;
                    }
                }
            }
            // Each guard predicate contributes at most two values. Reuse one
            // admitted buffer rather than allocating once per existing guard.
            if !ir.guard_facts().is_empty() {
                let guard_work = SemanticWork {
                    nested_entries: 2,
                    owned_text_bytes: 2 * std::mem::size_of::<ValueId>(),
                    ..Default::default()
                };
                request
                    .budget
                    .admit(guard_work)
                    .map_err(|_| GuardBindingReason::BudgetExceeded)?;
                let mut values = Vec::with_capacity(2);
                for guard in ir.guard_facts() {
                    charge!();
                    if let Some(value) = guard.subject {
                        out.forbid(value);
                    }
                    values.clear();
                    cfg_algorithms::guard_predicate_values(&guard.predicate, &mut values);
                    assert!(values.len() <= 2);
                    for &value in &values {
                        charge!();
                        out.forbid(value);
                    }
                }
                drop(values);
                request.budget.release_admission(guard_work);
            }
            for sw in ir.switch_facts() {
                charge!();
                if let Some(value) = sw.selector {
                    out.forbid(value);
                }
                for case in &sw.cases {
                    charge!();
                    out.forbid(case.value);
                }
            }
            for fact in ir.drops() {
                charge!();
                out.place_values(ir, &fact.place);
            }
            for fact in ir.logical_drops() {
                charge!();
                out.place_values(ir, fact.place);
            }
            for fact in ir.scope_ends() {
                charge!();
                out.place_values(ir, &fact.place);
            }
            for fact in ir.logical_scope_ends() {
                charge!();
                out.place_values(ir, fact.place);
            }
            for fact in ir.move_outs() {
                charge!();
                out.forbid(fact.source_value);
                out.forbid(fact.target_value);
                out.place_values(ir, &fact.place);
            }
            for anchor in ir.cleanup_chains().anchors() {
                charge!();
                for owner in ir.cleanup_chains().owners(anchor.segment) {
                    charge!();
                    out.forbid(owner.value);
                    out.place_values(ir, &owner.place);
                    if let Some(PointerInvalidationTarget::Pointer(value)) =
                        owner.invalidation.map(|inv| inv.target)
                    {
                        out.forbid(value);
                    }
                }
            }
            for origin in ir.pointer_origins() {
                charge!();
                match &origin.kind {
                    PointerOriginKind::StackPlace { place } => out.place_values(ir, place),
                    PointerOriginKind::Allocation { .. } => {}
                }
            }
            for alias in ir.pointer_aliases() {
                charge!();
                out.forbid(alias.pointer);
                match alias.byte_offset {
                    PointerByteOffset::Value(value) => out.forbid(value),
                    PointerByteOffset::Exact(_)
                    | PointerByteOffset::Range { .. }
                    | PointerByteOffset::Unknown => {}
                }
            }
            for access in ir.pointer_accesses() {
                charge!();
                out.forbid(access.pointer);
                match access.width {
                    PointerAccessWidth::ValueTimes { value, .. } => out.forbid(value),
                    PointerAccessWidth::Exact(_) | PointerAccessWidth::Unknown => {}
                }
            }
            for inv in ir.pointer_invalidations() {
                charge!();
                match inv.target {
                    PointerInvalidationTarget::Pointer(value) => out.forbid(value),
                    PointerInvalidationTarget::Origin(_) => {}
                }
            }
            for inv in ir.logical_pointer_invalidations() {
                charge!();
                match inv.target {
                    PointerInvalidationTarget::Pointer(value) => out.forbid(value),
                    PointerInvalidationTarget::Origin(_) => {}
                }
            }
            for fact in ir.incomplete_facts() {
                charge!();
                match &fact.subject {
                    SemanticIncompleteSubject::Value(value) => out.forbid(*value),
                    SemanticIncompleteSubject::Place(place) => out.place_values(ir, place),
                    SemanticIncompleteSubject::Procedure
                    | SemanticIncompleteSubject::PointerOrigin(_) => {}
                }
            }
            for fact in ir.logical_incomplete_facts() {
                charge!();
                match fact.subject {
                    LogicalIncompleteSubject::Value(value) => out.forbid(value),
                    LogicalIncompleteSubject::Place(place) => out.place_values(ir, place),
                    LogicalIncompleteSubject::Procedure
                    | LogicalIncompleteSubject::PointerOrigin(_) => {}
                }
            }
            for projection in ir.guarded_pattern_projections() {
                charge!();
                out.forbid(projection.whole_value);
                out.forbid(projection.binder);
            }
            for gap in ir.logical_gaps() {
                charge!();
                if let Some(member) = gap.member {
                    out.forbid(member.owner);
                }
                match gap.base.subject {
                    SemanticGapSubject::Value(value) => out.forbid(value),
                    SemanticGapSubject::MemoryLocation(location) => {
                        out.location_values(ir, location)
                    }
                    SemanticGapSubject::Capture(capture) => match ir.capture(capture) {
                        Some(cap) => out.capture_values(ir, cap),
                        None => out.complete = false,
                    },
                    SemanticGapSubject::Procedure
                    | SemanticGapSubject::FutureConstruction
                    | SemanticGapSubject::FutureActivation
                    | SemanticGapSubject::Point
                    | SemanticGapSubject::CleanupOwners(_)
                    | SemanticGapSubject::CallSite(_)
                    | SemanticGapSubject::CallContinuation { .. }
                    | SemanticGapSubject::AsyncContinuation { .. } => {}
                }
            }
            for locator in std::mem::take(&mut out.forbidden_bindings) {
                if let Some(values) = out.bindings.get(&locator) {
                    for value in values {
                        charge!();
                        if let Some(entry) = out.entries.get_mut(value) {
                            entry.forbidden = true;
                        }
                    }
                }
            }
            if forbidden_bound > 3 {
                request.budget.release_admission(forbidden_work);
            }
            out.bindings = HashMap::new();
            request.budget.release_admission(bindings_work);
            let mut stores = 0usize;
            for entry in out.entries.values_mut() {
                charge!();
                stores = stores.saturating_add(entry.release_forbidden_stores(request.budget));
                entry.initializer_locations = HashSet::new();
            }
            request.budget.release_admission(locations_work);
            // Account for hash buckets, their control bytes and the index itself.
            // The scratch lookup tables above have already been released.
            let bytes = std::mem::size_of::<Self>().saturating_add(
                out.entries.capacity().saturating_mul(
                    std::mem::size_of::<(ValueId, InitializerUseEntry)>()
                        .saturating_add(2)
                        .saturating_mul(2),
                ),
            );
            let census = crate::analyzer::semantic::SemanticWork {
                nested_entries: out.entries.len().saturating_add(stores),
                owned_text_bytes: bytes.saturating_add(
                    stores.saturating_mul(std::mem::size_of::<(MemoryLocationId, ValueId)>()),
                ),
                ..Default::default()
            };
            Ok((out, census))
        })();
        request.budget.release_scratch_since(&mark);
        let (out, census) = result?;
        request
            .budget
            .admit(census)
            .map_err(|_| GuardBindingReason::BudgetExceeded)?;
        request
            .budget
            .track_replay_holder(&out.resident_owner, census);
        Ok(out)
    }

    /// Initializer stores recorded during the charged procedure scan.
    pub fn initializer_stores(&self, value: ValueId) -> &[(MemoryLocationId, ValueId)] {
        &self
            .entries
            .get(&value)
            .expect("proven allocation indexed")
            .initializer_stores
    }

    pub fn proven_allocation(
        &self,
        value: ValueId,
        call: CallSiteId,
        argument: usize,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<(AllocationId, ProgramPointId)>, GuardBindingReason> {
        if request.cancellation.is_cancelled() {
            return Err(GuardBindingReason::Cancelled);
        }
        // A lookup in the cached certificate is non-refusing work, as in `build`.
        request
            .budget
            .charge_work(crate::analyzer::semantic::SemanticWork {
                events: 1,
                ..Default::default()
            });
        Ok(self.entries.get(&value).and_then(|entry| {
            (self.complete && !entry.forbidden && entry.argument == Some((call, argument)))
                .then_some((entry.allocation, entry.point))
        }))
    }
}

/// Locate the unique non-terminal, non-propagating call site consuming
/// `view_call`'s single normal result as a direct receiver, if `view_call`
/// passes the full single-hop guard-view audit.
fn single_hop_view_consumer_call(
    ir: &ProcedureSemantics,
    view_call: &SemanticCallSite,
    unique_receiver_consumer: &HashMap<ValueId, Option<CallSiteId>>,
    observation_set: &HashSet<ProgramPointId>,
    terminal_sink_calls: &HashSet<CallSiteId>,
    call_result_propagates: &mut impl FnMut(
        &SemanticCallSite,
        &mut SemanticRequest<'_>,
    ) -> Result<bool, GuardBindingReason>,
    request: &mut SemanticRequest<'_>,
) -> Result<Option<CallSiteId>, GuardBindingReason> {
    if !view_call.normal_results.is_empty() {
        return Ok(None);
    }
    let Some(v) = view_call.result else {
        return Ok(None);
    };
    let Some(Some(consumer_id)) = unique_receiver_consumer.get(&v).copied() else {
        return Ok(None);
    };
    if consumer_id == view_call.id {
        return Ok(None);
    }
    let Some(consumer) = ir.call_site(consumer_id) else {
        return Ok(None);
    };
    if terminal_sink_calls.contains(&consumer.id) || call_result_propagates(consumer, request)? {
        return Ok(None);
    }
    if call_is_single_hop_guard_view(ir, view_call, consumer, observation_set, request)? {
        Ok(Some(consumer.id))
    } else {
        Ok(None)
    }
}

/// Certify that `view_call` is an exact single-hop view into `pred_call`:
/// - `view_call` produces exactly one non-binding, non-address normal result `v`,
/// - `view_call` is not itself an observation point (nor are its continuations),
/// - `view_call`'s `thrown` slot (if any) has zero uses anywhere in the IR,
/// - `pred_call` consumes `v` directly as its receiver (optionally via one
///   unshared `CallableReference { kind: BoundMethod, bound_receiver: Some(v) }`
///   whose `result` is `pred_call.callee` and has no other IR use), and
/// - `v` has no other reference anywhere in the procedure IR.
fn call_is_single_hop_guard_view(
    ir: &ProcedureSemantics,
    view_call: &SemanticCallSite,
    pred_call: &SemanticCallSite,
    observation_set: &HashSet<ProgramPointId>,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, GuardBindingReason> {
    if !view_call.normal_results.is_empty() {
        return Ok(false);
    }
    let Some(v) = view_call.result else {
        return Ok(false);
    };
    if !ir
        .value(v)
        .is_some_and(|val| !val.kind.is_binding() && val.kind != SemanticValueKind::Address)
    {
        return Ok(false);
    }
    if observation_set.contains(&view_call.point)
        || view_call
            .normal_continuation
            .target()
            .is_some_and(|pt| observation_set.contains(&pt))
        || view_call
            .exceptional_continuation
            .target()
            .is_some_and(|pt| observation_set.contains(&pt))
    {
        return Ok(false);
    }
    if pred_call.receiver != Some(v) {
        return Ok(false);
    }
    if pred_call.callee == v {
        return Ok(false);
    }
    // Locate the predicate call's `CallableReference` (if any) that binds `v`
    // as `bound_receiver` for `pred_call.callee`.
    let mut allowed_callable_ref: Option<(ProgramPointId, usize)> = None;
    for point in ir.points() {
        for (event_index, event) in point.events.iter().enumerate() {
            if request.cancellation.is_cancelled() {
                return Err(GuardBindingReason::Cancelled);
            }
            if !request.charge_execution_traversal(1) {
                return Err(GuardBindingReason::BudgetExceeded);
            }
            if let SemanticEffect::CallableReference { result, callable } = &event.effect
                && *result == pred_call.callee
            {
                if allowed_callable_ref.is_some()
                    || callable.kind != CallableReferenceKind::BoundMethod
                    || callable.bound_receiver != Some(v)
                    || callable.environment.is_some()
                {
                    return Ok(false);
                }
                allowed_callable_ref = Some((point.id, event_index));
            }
        }
    }
    if let Some(ref_pos) = allowed_callable_ref
        && !value_passes_universal_audit(
            ir,
            pred_call.callee,
            UniversalValueAuditAllowance::PredicateCallee {
                pred_call: pred_call.id,
                allowed_callable_ref: ref_pos,
            },
            request,
        )?
    {
        return Ok(false);
    }
    if let Some(thrown) = view_call.thrown {
        if thrown == v || thrown == pred_call.callee {
            return Ok(false);
        }
        if !value_passes_universal_audit(
            ir,
            thrown,
            UniversalValueAuditAllowance::ViewThrownSlot {
                view_call: view_call.id,
            },
            request,
        )? {
            return Ok(false);
        }
    }
    value_passes_universal_audit(
        ir,
        v,
        UniversalValueAuditAllowance::SingleHopViewResult {
            view_call: view_call.id,
            pred_call: pred_call.id,
            allowed_callable_ref,
        },
        request,
    )
}

fn gap_admitted_for_guard_binding<C, D>(
    gap: crate::analyzer::semantic::LogicalGapRef<'_>,
    discharged_gaps: &HashSet<GapKey>,
    pattern_payload_gaps: &HashSet<SemanticGapId>,
    call_conversion_inert: &mut C,
    procedure_drops_inert: &mut D,
    request: &mut SemanticRequest<'_>,
) -> Result<bool, GuardBindingReason>
where
    C: FnMut(CallSiteId, &mut SemanticRequest<'_>) -> Result<bool, GuardBindingReason>,
    D: FnMut(&mut SemanticRequest<'_>) -> Result<bool, GuardBindingReason>,
{
    // 1. Handle ExceptionalControlFlow via normalized `control_flow_discharge`
    //    FIRST so implicit drop omissions (`InertDropGlue` /
    //    `ImplicitDropExecution`) never bypass the inert-drop proof.
    if gap.base.capability == SemanticCapability::ExceptionalControlFlow {
        return match gap.base.control_flow_discharge() {
            crate::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExit => {
                Ok(true)
            }
            crate::analyzer::semantic::SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops => {
                procedure_drops_inert(request)
            }
            _ => Ok(false),
        };
    }
    // 2. Non-exceptional implicit drop omissions: only `InertDropGlue` is
    //    admissible, and only when every dropped owner is proven inert.
    //    `ImplicitDropExecution` never certifies inert drops.
    if gap.base.discharge == crate::analyzer::semantic::SemanticGapDischarge::InertDropGlue {
        return procedure_drops_inert(request);
    }
    if gap.base.discharge == crate::analyzer::semantic::SemanticGapDischarge::ImplicitDropExecution
    {
        return Ok(false);
    }
    // 3. Explicit `Values` gaps and the opaque payload gap of a guarded
    //    pattern candidate are admitted strictly via complete-snapshot
    //    discharge membership, BEFORE any represented-call exemption (so macro
    //    or call-site `Values` gaps cannot bypass discharge proof). The
    //    selected-pattern certificate replaces both halves of the placeholder
    //    atomically: the binder's `Values` gap and the fallback payload's
    //    `LocalFlow` data-dependency gap.
    if gap.base.capability == SemanticCapability::Values
        || pattern_payload_gaps.contains(&gap.base.id)
    {
        return Ok(gap
            .key()
            .is_discharged_by(|key| discharged_gaps.contains(&key)));
    }
    // 4. Autoderef / autoref `CallResolution` gaps carrying `CallEvaluation`
    //    require exhaustive dispatch and an affirmative no-user-conversion proof.
    //    Ordinary direct-call `CallResolution` gaps without `CallEvaluation`
    //    fall through to step 5 and have their actuals checked through selected
    //    formals.
    if gap.base.capability == SemanticCapability::Calls
        && gap.base.discharge == crate::analyzer::semantic::SemanticGapDischarge::CallResolution
        && gap
            .base
            .impacts
            .contains(crate::analyzer::semantic::SemanticGapImpact::CallEvaluation)
        && let crate::analyzer::semantic::SemanticGapSubject::CallSite(call_id) = gap.base.subject
    {
        return call_conversion_inert(call_id, request);
    }
    // 5. Represented call-dispatch / callable-reference gaps (excluding
    //    `CallEvaluation` impacts) have represented actuals checked through
    //    selected formals below.
    let represented_call = (gap.base.capability == SemanticCapability::CallableReferences
        || (matches!(
            gap.base.capability,
            SemanticCapability::Calls | SemanticCapability::DynamicDispatch
        ) && matches!(
            gap.base.subject,
            crate::analyzer::semantic::SemanticGapSubject::CallSite(_)
        )))
        && !gap
            .base
            .impacts
            .contains(crate::analyzer::semantic::SemanticGapImpact::CallEvaluation);
    Ok(represented_call)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        CallTargetDispatch, CancellationToken, EvidenceId, LogicalGapRef, SemanticBudget,
        SemanticGap, SemanticGapDischarge, SemanticGapId, SemanticGapImpact, SemanticGapImpacts,
        SemanticGapKind, SemanticGapSubject, SourceMappingId,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17731: forbidden initializer stores must not inflate retained census"
    )]
    fn forbidden_stores_are_released_before_census() {
        use crate::analyzer::semantic::SemanticWork;
        let run = |count: usize| {
            let mut entry = InitializerUseEntry {
                allocation: AllocationId::new(0),
                point: ProgramPointId::new(0),
                forbidden: true,
                argument: None,
                initializer_locations: HashSet::new(),
                initializer_stores: vec![(MemoryLocationId::new(0), ValueId::new(0)); count],
            };
            let capacity = entry.initializer_stores.capacity();
            let charge = SemanticWork {
                nested_entries: capacity,
                owned_text_bytes: capacity * std::mem::size_of::<(MemoryLocationId, ValueId)>(),
                ..Default::default()
            };
            let mut budget = SemanticBudget::default();
            budget.admit(charge).unwrap();
            let retained = entry.release_forbidden_stores(&mut budget);
            assert!(entry.forbidden);
            assert_eq!(budget.resident(), SemanticWork::default());
            retained
        };
        assert_eq!(run(0), run(100));
    }

    fn synthetic_gap(
        id: u32,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        discharge: SemanticGapDischarge,
    ) -> SemanticGap {
        SemanticGap {
            id: SemanticGapId::new(id),
            point: ProgramPointId::new(0),
            subject,
            capability,
            impacts,
            kind: SemanticGapKind::Unknown,
            budget: None,
            discharge,
            dispatch: CallTargetDispatch::Unspecified,
            detail: "test gap".into(),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        }
    }

    #[test]
    fn discharged_gaps_admit_values_and_paired_pattern_payload_gaps() {
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let pattern_payload_gaps = HashSet::new();
        let values_gap = synthetic_gap(
            1,
            SemanticGapSubject::Value(ValueId::new(0)),
            SemanticCapability::Values,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::None,
        );
        let values_ref = LogicalGapRef {
            base: &values_gap,
            member: None,
        };
        let empty = HashSet::new();
        assert!(
            !gap_admitted_for_guard_binding(
                values_ref,
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );
        let discharged = HashSet::from([values_ref.key()]);
        assert!(
            gap_admitted_for_guard_binding(
                values_ref,
                &discharged,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );

        // #17795 pairs an opaque pattern payload's LocalFlow data-dependency
        // gap with the binder's Values gap; the selected-pattern certificate
        // discharges both. Only a gap that is both paired with a guarded
        // pattern candidate and discharged by the same snapshot may pass.
        let payload_gap = synthetic_gap(
            3,
            SemanticGapSubject::Value(ValueId::new(9)),
            SemanticCapability::LocalFlow,
            SemanticGapImpacts::single(SemanticGapImpact::ValueFlow),
            SemanticGapDischarge::DataDependency,
        );
        let payload_ref = LogicalGapRef {
            base: &payload_gap,
            member: None,
        };
        let paired_payloads = HashSet::from([payload_gap.id]);
        let discharged_payload = HashSet::from([payload_ref.key()]);
        assert!(
            gap_admitted_for_guard_binding(
                payload_ref,
                &discharged_payload,
                &paired_payloads,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap(),
            "the selected pattern certificate's paired payload discharge must be admitted"
        );
        assert!(
            !gap_admitted_for_guard_binding(
                payload_ref,
                &discharged_payload,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap(),
            "an opaque payload shape without a guarded pattern pair must stay closed"
        );
        assert!(
            !gap_admitted_for_guard_binding(
                payload_ref,
                &empty,
                &paired_payloads,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap(),
            "a paired payload gap without a snapshot discharge must stay closed"
        );

        for non_values_capability in SemanticCapability::ALL {
            if matches!(
                non_values_capability,
                SemanticCapability::Values | SemanticCapability::CallableReferences
            ) {
                continue;
            }
            let gap = synthetic_gap(
                2,
                SemanticGapSubject::Point,
                non_values_capability,
                SemanticGapImpacts::NONE,
                SemanticGapDischarge::None,
            );
            let gap_ref = LogicalGapRef {
                base: &gap,
                member: None,
            };
            let forged_discharge = HashSet::from([gap_ref.key()]);
            assert!(
                !gap_admitted_for_guard_binding(
                    gap_ref,
                    &forged_discharge,
                    &pattern_payload_gaps,
                    &mut |_, _| Ok(false),
                    &mut |_| Ok(false),
                    &mut request
                )
                .unwrap(),
                "discharged_gaps must never admit unpaired non-Values gap {non_values_capability:?}"
            );
        }
    }

    #[test]
    fn call_resolution_and_nonrejoining_exceptional_exit_admission_rules() {
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let pattern_payload_gaps = HashSet::new();
        let empty = HashSet::new();

        let call_gap = synthetic_gap(
            10,
            SemanticGapSubject::CallSite(CallSiteId::new(0)),
            SemanticCapability::Calls,
            SemanticGapImpacts::single(SemanticGapImpact::CallEvaluation),
            SemanticGapDischarge::CallResolution,
        );
        let call_ref = LogicalGapRef {
            base: &call_gap,
            member: None,
        };
        assert!(
            !gap_admitted_for_guard_binding(
                call_ref,
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );
        assert!(
            gap_admitted_for_guard_binding(
                call_ref,
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(true),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );

        let unconditional_abort_gap = synthetic_gap(
            11,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::NonRejoiningExceptionalExit,
        );
        assert!(
            gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &unconditional_abort_gap,
                    member: None
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );

        let inert_drops_abort_gap = synthetic_gap(
            12,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops,
        );
        assert!(
            !gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &inert_drops_abort_gap,
                    member: None
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap(),
            "NonRejoiningExceptionalExitAfterInertDrops must require inert-drop proof"
        );
        assert!(
            gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &inert_drops_abort_gap,
                    member: None
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(true),
                &mut request
            )
            .unwrap()
        );

        let exit_completion_gap = synthetic_gap(
            13,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::ExitOnlyProcedureCompletion,
        );
        assert!(
            !gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &exit_completion_gap,
                    member: None
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(true),
                &mut request
            )
            .unwrap(),
            "ExitOnlyProcedureCompletion may run arbitrary cleanup and must stay closed"
        );

        // Fix 2 (#12805): real Rust lowering emits ExceptionalControlFlow and
        // CleanupControlFlow rows carrying the raw `InertDropGlue` and
        // `ImplicitDropExecution` tags. None may bypass the inert-drop proof.
        for cap in [
            SemanticCapability::ExceptionalControlFlow,
            SemanticCapability::CleanupControlFlow,
            SemanticCapability::ResourceManagement,
            SemanticCapability::Calls,
        ] {
            let inert_gap = synthetic_gap(
                20,
                SemanticGapSubject::Point,
                cap,
                SemanticGapImpacts::NONE,
                SemanticGapDischarge::InertDropGlue,
            );
            assert!(
                !gap_admitted_for_guard_binding(
                    LogicalGapRef {
                        base: &inert_gap,
                        member: None
                    },
                    &empty,
                    &pattern_payload_gaps,
                    &mut |_, _| Ok(false),
                    &mut |_| Ok(false),
                    &mut request
                )
                .unwrap(),
                "{cap:?} + InertDropGlue must require inert-drop proof"
            );
            assert!(
                gap_admitted_for_guard_binding(
                    LogicalGapRef {
                        base: &inert_gap,
                        member: None
                    },
                    &empty,
                    &pattern_payload_gaps,
                    &mut |_, _| Ok(false),
                    &mut |_| Ok(true),
                    &mut request
                )
                .unwrap(),
                "{cap:?} + InertDropGlue should pass when drops are proven inert"
            );

            let implicit_drop_gap = synthetic_gap(
                21,
                SemanticGapSubject::Point,
                cap,
                SemanticGapImpacts::NONE,
                SemanticGapDischarge::ImplicitDropExecution,
            );
            assert!(
                !gap_admitted_for_guard_binding(
                    LogicalGapRef {
                        base: &implicit_drop_gap,
                        member: None
                    },
                    &empty,
                    &pattern_payload_gaps,
                    &mut |_, _| Ok(false),
                    &mut |_| Ok(true),
                    &mut request
                )
                .unwrap(),
                "{cap:?} + ImplicitDropExecution must stay closed even when inert-drop callback returns true"
            );
        }

        // A call-site `Values` gap (e.g. macro invocation) must NOT be admitted
        // via the represented-call exemption without an explicit Values discharge.
        let callsite_values_gap = synthetic_gap(
            22,
            SemanticGapSubject::CallSite(CallSiteId::new(0)),
            SemanticCapability::Values,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::None,
        );
        let callsite_values_ref = LogicalGapRef {
            base: &callsite_values_gap,
            member: None,
        };
        assert!(
            !gap_admitted_for_guard_binding(
                callsite_values_ref,
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(true),
                &mut |_| Ok(true),
                &mut request
            )
            .unwrap(),
            "CallSite(0) + Values must not bypass explicit Values discharge"
        );
        assert!(
            gap_admitted_for_guard_binding(
                callsite_values_ref,
                &HashSet::from([callsite_values_ref.key()]),
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );

        // Autoderef/autoref `CallResolution` gaps carry `CallEvaluation` and
        // require `call_conversion_inert`; ordinary direct-call `CallResolution`
        // gaps without `CallEvaluation` are admitted as represented calls.
        let conversion_call_gap = synthetic_gap(
            23,
            SemanticGapSubject::CallSite(CallSiteId::new(1)),
            SemanticCapability::Calls,
            SemanticGapImpacts::single(SemanticGapImpact::CallEvaluation),
            SemanticGapDischarge::CallResolution,
        );
        assert!(
            !gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &conversion_call_gap,
                    member: None,
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(true),
                &mut request
            )
            .unwrap()
        );
        assert!(
            gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &conversion_call_gap,
                    member: None,
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(true),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );
        let direct_call_gap = synthetic_gap(
            24,
            SemanticGapSubject::CallSite(CallSiteId::new(2)),
            SemanticCapability::Calls,
            SemanticGapImpacts::NONE,
            SemanticGapDischarge::CallResolution,
        );
        assert!(
            gap_admitted_for_guard_binding(
                LogicalGapRef {
                    base: &direct_call_gap,
                    member: None,
                },
                &empty,
                &pattern_payload_gaps,
                &mut |_, _| Ok(false),
                &mut |_| Ok(false),
                &mut request
            )
            .unwrap()
        );
    }

    #[test]
    fn guard_binding_reason_execution_cause_classifies_operational_stops_canonically() {
        use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
        assert_eq!(
            GuardBindingReason::Cancelled.execution_cause(),
            Some(DerivationExecutionCause::Cancelled)
        );
        assert_eq!(
            GuardBindingReason::BudgetExceeded.execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );
        assert_eq!(
            GuardBindingReason::IndexOverflow.execution_cause(),
            Some(DerivationExecutionCause::Provider)
        );
        assert_eq!(
            GuardBindingReason::GuardSelectorOperational(DerivationExecutionCause::Provider)
                .execution_cause(),
            Some(DerivationExecutionCause::Provider)
        );
        assert_eq!(
            GuardBindingReason::StorageNotExclusive.execution_cause(),
            None
        );
        assert_eq!(GuardBindingReason::MutableBorrow.execution_cause(), None);
        assert_eq!(
            GuardBindingReason::GuardSelectorResultCap.execution_cause(),
            None
        );
    }
}
