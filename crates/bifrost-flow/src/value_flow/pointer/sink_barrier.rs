//! Query-local definition/read positions for outgoing provenance barriers.
//!
//! The event plus full origin identifies a witness. A position identifies a
//! reaching definition or a read occurrence, independently of that witness.
//! Reading a persistent binding advances its route to that read, and so does a
//! pure copy of that read between temporaries; a copy into a persistent value
//! forks a separate definition route. A sink removes outgoing edges at its read node,
//! never every carrier or alias of an origin. The sink set has no source input.

use super::*;
use crate::analyzer::semantic::{IcfgSnapshot, SemanticValueKind};
use crate::dataflow::{
    BoundedSnapshotDataflowProblem, DataflowEdge, DataflowOutput, DataflowSeed,
    DistributiveDataflowProblem, SolverTermination, solve_on_snapshot,
};
use crate::value_flow::{ValueFlowCarrierId, ValueFlowFact, ValueFlowProblem};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WitnessKey {
    event: usize,
    origin: OriginIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Witness {
    key: WitnessKey,
    start: ProgramPointHandle,
    reset: Option<ProgramPointHandle>,
    required_carrier: Option<ValueFlowCarrierId>,
    after_point: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Position {
    carrier: ValueFlowCarrierId,
    definition_or_read: ProgramPointId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Phase {
    Origin,
    Plain,
    Barrier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Flow {
    witness: usize,
    raw: ValueFlowFact,
    position: Position,
    phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Fact {
    Zero,
    Flow(Flow),
    Observation {
        witness: usize,
        sink: ValueFlowSinkId,
        phase: Phase,
    },
}

struct AdjacentUses<'a> {
    plan: &'a PointerProvenancePlan,
    snapshot: &'a IcfgSnapshot,
    transfers: ValueFlowProblem<'a>,
    witnesses: Vec<Witness>,
    witnesses_by_alias: HashMap<ValueFlowSourceId, Vec<usize>>,
    sinks_by_point: HashMap<ProgramPointHandle, Vec<(ValueFlowSinkId, ValueFlowCarrierId)>>,
}

/// Streams delegated transfer rows through `sink` into the bounded outer
/// output as they are produced. Nothing is buffered, so an exhausted allowance
/// or a cancellation stops the delegated transfer at the next row instead of
/// after its whole fan-out.
struct Streamed<'a, F> {
    out: &'a mut dyn DataflowOutput<Fact>,
    sink: F,
    stopped: bool,
}
impl<F> DataflowOutput<ValueFlowFact> for Streamed<'_, F>
where
    F: FnMut(ValueFlowFact, &mut dyn DataflowOutput<Fact>) -> bool,
{
    fn should_continue(&self) -> bool {
        !self.stopped && self.out.should_continue()
    }
    fn emit(&mut self, row: ValueFlowFact) -> bool {
        if !self.should_continue() {
            return false;
        }
        if !(self.sink)(row, &mut *self.out) {
            self.stopped = true;
            return false;
        }
        true
    }
}

/// The set of flows live at one point while its local rules are applied,
/// indexed by raw carrier and by position carrier so a rule reaches only the
/// facts it can change.
#[derive(Default)]
struct Frontier {
    flows: HashSet<Flow>,
    by_raw: HashMap<Option<ValueFlowCarrierId>, Vec<Flow>>,
    by_position: HashMap<ValueFlowCarrierId, Vec<Flow>>,
}
impl Frontier {
    fn insert(&mut self, flow: Flow) {
        if self.flows.insert(flow) {
            self.by_raw
                .entry(flow.raw.carrier())
                .or_default()
                .push(flow);
            self.by_position
                .entry(flow.position.carrier)
                .or_default()
                .push(flow);
        }
    }
    fn remove(&mut self, flow: &Flow) {
        if self.flows.remove(flow) {
            for bucket in [
                self.by_raw.get_mut(&flow.raw.carrier()),
                self.by_position.get_mut(&flow.position.carrier),
            ]
            .into_iter()
            .flatten()
            {
                bucket.retain(|other| other != flow);
            }
        }
    }
    fn at_raw(&self, carrier: Option<ValueFlowCarrierId>) -> Vec<Flow> {
        self.by_raw.get(&carrier).cloned().unwrap_or_default()
    }
    fn at_position(&self, carrier: ValueFlowCarrierId) -> Vec<Flow> {
        self.by_position.get(&carrier).cloned().unwrap_or_default()
    }
}

impl AdjacentUses<'_> {
    fn is_persistent(&self, id: ValueFlowCarrierId) -> bool {
        match self.plan.flow.carrier(id) {
            Some(ValueFlowCarrier::Port(_) | ValueFlowCarrier::Location(_)) => true,
            Some(ValueFlowCarrier::Value(value)) => value
                .procedure()
                .semantics()
                .value(value.id())
                .is_some_and(|value| match value.kind {
                    SemanticValueKind::Local
                    | SemanticValueKind::Parameter { .. }
                    | SemanticValueKind::Receiver { .. } => true,
                    SemanticValueKind::DefaultArgument { .. }
                    | SemanticValueKind::Return
                    | SemanticValueKind::Temporary
                    | SemanticValueKind::Address
                    | SemanticValueKind::Null
                    | SemanticValueKind::Boolean(_)
                    | SemanticValueKind::UnsignedInteger(_)
                    | SemanticValueKind::SignedInteger(_)
                    | SemanticValueKind::FloatingPoint { .. }
                    | SemanticValueKind::Constant
                    | SemanticValueKind::ConstantString(_)
                    | SemanticValueKind::Exception
                    | SemanticValueKind::Callable
                    | SemanticValueKind::AwaitResult
                    | SemanticValueKind::LanguageDefined(_) => false,
                }),
            None => false,
        }
    }

    fn is_temporary(&self, id: ValueFlowCarrierId) -> bool {
        match self.plan.flow.carrier(id) {
            Some(ValueFlowCarrier::Value(value)) => value
                .procedure()
                .semantics()
                .value(value.id())
                .is_some_and(|value| matches!(value.kind, SemanticValueKind::Temporary)),
            Some(ValueFlowCarrier::Port(_) | ValueFlowCarrier::Location(_)) | None => false,
        }
    }

    fn is_read(&self, rule: &super::super::plan::LocalRuleView) -> bool {
        self.is_persistent(rule.source) && self.is_temporary(rule.target)
    }

    /// A pure copy between temporaries (a parenthesized operand, for example)
    /// introduces no binding. A copy into a persistent value does, and is not
    /// matched here.
    fn is_temporary_copy(&self, rule: &super::super::plan::LocalRuleView) -> bool {
        matches!(
            rule.kind,
            ValueFlowRelationKind::Assignment | ValueFlowRelationKind::OwnershipUnknown
        ) && self.is_temporary(rule.source)
            && self.is_temporary(rule.target)
    }

    /// Apply the point's local rules in order to the frontier seeded by
    /// `incoming`. Each rule touches only the facts at its source, found
    /// through the frontier's carrier indexes, so no rule rescans the whole
    /// set. Every touched fact and every generated fact takes one unit of the
    /// callback allowance (`reserve_rows`); on exhaustion the frontier is
    /// dropped and the solver reports the budget through the output.
    fn local(
        &self,
        point: &ProgramPointHandle,
        incoming: Flow,
        out: &mut dyn DataflowOutput<Fact>,
    ) -> Vec<Flow> {
        let mut frontier = Frontier::default();
        frontier.insert(incoming);
        for rule in self.plan.flow.local_rule_views(point) {
            if !out.should_continue() {
                return Vec::new();
            }
            if super::super::rule_kills_target(&rule) {
                for flow in frontier.at_raw(Some(rule.target)) {
                    frontier.remove(&flow);
                }
            }
            // The binding's position follows a transfer only when the transfer
            // is proven and complete (`LocalRuleView::complete`, the same
            // evidence test the solver applies to every rule). An incomplete
            // connection to a sink operand never establishes that the sink is
            // the binding's next use, so the binding keeps its route and only
            // the generated fact carries the incompleteness.
            let reading = self.is_read(&rule);
            let advancing = rule.complete;
            let copying = advancing && self.is_temporary_copy(&rule);
            let mut touched = frontier.at_raw(Some(rule.source));
            if copying {
                touched.extend(frontier.at_position(rule.source));
                touched.sort_unstable();
                touched.dedup();
            }
            if !out.reserve_rows(touched.len()) {
                return Vec::new();
            }
            let mut generated = Vec::new();
            for mut flow in touched {
                frontier.remove(&flow);
                if copying && flow.position.carrier == rule.source {
                    // The binding's current read was copied onward without
                    // creating a new binding, so the copy is its adjacent use.
                    flow.position = Position {
                        carrier: rule.target,
                        definition_or_read: point.id(),
                    };
                }
                let at_source = flow.raw.carrier() == Some(rule.source);
                if at_source {
                    if advancing && reading {
                        // This is the adjacent-use edge: the persistent binding
                        // continues from its current read, not its definition.
                        flow.position = Position {
                            carrier: rule.target,
                            definition_or_read: point.id(),
                        };
                    }
                    let source = flow.raw.source().expect("origin flow source");
                    generated.push(Flow {
                        raw: ValueFlowFact::carrier_fact(
                            source,
                            rule.target,
                            flow.raw.uncertainty().with_complete(rule.complete),
                        ),
                        position: Position {
                            carrier: rule.target,
                            definition_or_read: point.id(),
                        },
                        ..flow
                    });
                }
                if !(super::super::rule_invalidates_source(&rule) && at_source) {
                    frontier.insert(flow);
                }
            }
            if !out.reserve_rows(generated.len()) {
                return Vec::new();
            }
            for flow in generated {
                frontier.insert(flow);
            }
        }
        frontier.flows.into_iter().collect()
    }

    // This signature enforces the source-independence invariant: eligibility
    // accepts graph coordinates only, never an event, origin or flow phase.
    fn sink_positions<'a>(
        &'a self,
        point: &'a ProgramPointHandle,
        position: Position,
        carrier: ValueFlowCarrierId,
    ) -> impl Iterator<Item = ValueFlowSinkId> + 'a {
        self.sinks_by_point
            .get(point)
            .into_iter()
            .flatten()
            .filter(move |(_, pointer)| position.carrier == *pointer || carrier == *pointer)
            .map(|(sink, _)| *sink)
    }

    fn observe(
        &self,
        point: &ProgramPointHandle,
        flow: Flow,
        phase: ValueFlowObservationPhase,
        out: &mut dyn DataflowOutput<Fact>,
    ) -> bool {
        if flow.phase == Phase::Origin {
            return false;
        }
        let mut at_sink = false;
        for sink in self.sink_positions(
            point,
            flow.position,
            flow.raw.carrier().expect("origin carrier"),
        ) {
            let spec = self.plan.flow.sink(sink).expect("pointer sink");
            if spec.phase() != phase
                || (flow.phase == Phase::Plain
                    && self.plan.flow.carrier_id(spec.carrier()) != flow.raw.carrier())
            {
                continue;
            }
            at_sink = true;
            if !out.emit(Fact::Observation {
                witness: flow.witness,
                sink,
                phase: flow.phase,
            }) {
                return true;
            }
        }
        at_sink && flow.phase == Phase::Barrier
    }

    /// Run the native transfer for `raw` along `edge`, handing each row to
    /// `sink` as it is produced. Returns false when `sink` or the outer output
    /// asked to stop, in which case the caller must stop too.
    fn base_rows(
        &self,
        edge: DataflowEdge<'_, Fact>,
        raw: ValueFlowFact,
        out: &mut dyn DataflowOutput<Fact>,
        sink: impl FnMut(ValueFlowFact, &mut dyn DataflowOutput<Fact>) -> bool,
    ) -> bool {
        let Some(id) = edge.snapshot_edge() else {
            return true;
        };
        let Some(mut base) = DataflowEdge::<ValueFlowFact>::from_snapshot(self.snapshot, id) else {
            return true;
        };
        base = base.with_caller_conversion(edge.caller_conversion_may_run_user_code());
        base = base.with_closed_call_eligible(edge.closed_call_eligible());
        if let Some(context) = edge.call_context() {
            base = base.with_call_context(context);
        }
        if let Some(transfer) = edge.call_transfer() {
            base = base.with_call_transfer(transfer);
        }
        let mut streamed = Streamed {
            out,
            sink,
            stopped: false,
        };
        match edge.kind() {
            crate::analyzer::semantic::IcfgEdgeKind::Call => {
                self.transfers.call_flow(base, raw, &mut streamed)
            }
            crate::analyzer::semantic::IcfgEdgeKind::NormalReturn
            | crate::analyzer::semantic::IcfgEdgeKind::ExceptionalReturn => {
                self.transfers.return_flow(base, raw, &mut streamed)
            }
            crate::analyzer::semantic::IcfgEdgeKind::CallToNormalContinuation
            | crate::analyzer::semantic::IcfgEdgeKind::CallToExceptionalContinuation => {
                self.transfers.call_to_return_flow(base, raw, &mut streamed)
            }
            crate::analyzer::semantic::IcfgEdgeKind::Intraprocedural(_) => {
                self.transfers.normal_flow(base, raw, &mut streamed)
            }
        }
        !streamed.stopped && streamed.out.should_continue()
    }

    fn flow(&self, edge: DataflowEdge<'_, Fact>, fact: Fact, out: &mut dyn DataflowOutput<Fact>) {
        let point = edge.source();
        match fact {
            Fact::Observation { .. } => {}
            Fact::Zero => {
                // Reuse native, phase-correct alias introductions and exact
                // call/capture transport. No lifetime source is invented here.
                self.base_rows(edge, ValueFlowFact::zero(), out, |raw, out| {
                    let (Some(source), Some(carrier)) = (raw.source(), raw.carrier()) else {
                        return true;
                    };
                    for witness in self.witnesses_by_alias.get(&source).into_iter().flatten() {
                        if !out.emit(Fact::Flow(Flow {
                            witness: *witness,
                            raw,
                            position: Position {
                                carrier,
                                definition_or_read: point.id(),
                            },
                            phase: Phase::Origin,
                        })) {
                            return false;
                        }
                    }
                    true
                });
            }
            Fact::Flow(incoming) => {
                let witness = &self.witnesses[incoming.witness];
                // A repeated allocation is another instance of a static
                // origin; the zero fact introduces its new alias route.
                if witness.reset.as_ref() == Some(point) {
                    return;
                }
                let mut phases = vec![incoming.phase];
                let starting = incoming.phase == Phase::Origin && witness.start == *point;
                if starting
                    && !witness.after_point
                    && witness
                        .required_carrier
                        .is_none_or(|c| incoming.raw.carrier() == Some(c))
                {
                    // Preserve the origin route for a later free event/loop
                    // iteration, and fork this exact invalidation event.
                    phases.extend([Phase::Plain, Phase::Barrier]);
                }
                for phase in phases {
                    let incoming = Flow { phase, ..incoming };
                    if self.observe(
                        point,
                        incoming,
                        ValueFlowObservationPhase::BeforeEffects,
                        out,
                    ) {
                        continue;
                    }
                    for local in self.local(point, incoming, out) {
                        if self.observe(point, local, ValueFlowObservationPhase::AfterEffects, out)
                        {
                            continue;
                        }
                        let outgoing_phases = if starting
                            && witness.after_point
                            && witness
                                .required_carrier
                                .is_none_or(|c| local.raw.carrier() == Some(c))
                        {
                            vec![Phase::Origin, Phase::Plain, Phase::Barrier]
                        } else {
                            vec![phase]
                        };
                        for phase in outgoing_phases {
                            // A point-scoped invalidation is AfterEffects. Its
                            // own access precedes this new witness, so activation
                            // follows the local transfers and sink observation.
                            let local = Flow { phase, ..local };
                            if !self.base_rows(edge, local.raw, out, |raw, out| {
                                let Some(carrier) = raw.carrier() else {
                                    return true;
                                };
                                if raw.source() != local.raw.source() {
                                    return true;
                                }
                                let position = if Some(carrier) == local.raw.carrier() {
                                    local.position
                                } else {
                                    Position {
                                        carrier,
                                        definition_or_read: edge.target().id(),
                                    }
                                };
                                out.emit(Fact::Flow(Flow {
                                    raw,
                                    position,
                                    ..local
                                }))
                            }) {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

impl BoundedSnapshotDataflowProblem for AdjacentUses<'_> {
    fn seeds(&self, out: &mut dyn DataflowOutput<DataflowSeed<Fact>>) {
        for id in self.snapshot.node_ids() {
            let node = self.snapshot.node(id).expect("snapshot node");
            if node.point().procedure() == self.plan.flow.root()
                && node.point().id() == self.plan.flow.root().semantics().entry_point()
                && node.call_context().is_empty()
                && !out.emit(DataflowSeed::new(id, Fact::Zero))
            {
                break;
            }
        }
    }
}
impl DistributiveDataflowProblem for AdjacentUses<'_> {
    type Fact = Fact;
    fn zero_fact(&self) -> Fact {
        Fact::Zero
    }
    fn resolved_call_to_return(&self) -> bool {
        self.transfers.resolved_call_to_return()
    }
    fn withholds_call_entry(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.transfers.withholds_call_entry(call, callee)
    }
    fn enters_unmodeled_callback(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.transfers.enters_unmodeled_callback(call, callee)
    }
    fn call_replaced_by_model(&self, call: &crate::analyzer::semantic::CallSiteHandle) -> bool {
        self.transfers.call_replaced_by_model(call)
    }
    fn call_replaced_by_proven_model(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.transfers.call_replaced_by_proven_model(call)
    }
    fn call_replaced_by_closed_call(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        transfers: &crate::analyzer::semantic::icfg::CallTransferSet,
    ) -> bool {
        self.transfers.call_replaced_by_closed_call(call, transfers)
    }
    fn snapshot_has_closed_calls(&self) -> bool {
        self.transfers.snapshot_has_closed_calls()
    }
    fn snapshot_closed_call_eligible(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        self.transfers.snapshot_closed_call_eligible(call, evidence)
    }
    fn snapshot_closed_call_requires_evidence(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.transfers.snapshot_closed_call_requires_evidence(call)
    }

    fn is_flow_observation(&self, fact: &Fact) -> bool {
        matches!(fact, Fact::Observation { .. })
    }
    fn normal_flow(
        &self,
        edge: DataflowEdge<'_, Fact>,
        fact: Fact,
        out: &mut dyn DataflowOutput<Fact>,
    ) {
        self.flow(edge, fact, out);
    }
    fn call_flow(
        &self,
        edge: DataflowEdge<'_, Fact>,
        fact: Fact,
        out: &mut dyn DataflowOutput<Fact>,
    ) {
        self.flow(edge, fact, out);
    }
    fn return_flow(
        &self,
        edge: DataflowEdge<'_, Fact>,
        fact: Fact,
        out: &mut dyn DataflowOutput<Fact>,
    ) {
        self.flow(edge, fact, out);
    }
    fn call_to_return_flow(
        &self,
        edge: DataflowEdge<'_, Fact>,
        fact: Fact,
        out: &mut dyn DataflowOutput<Fact>,
    ) {
        self.flow(edge, fact, out);
    }
    fn exceptional_flow(
        &self,
        edge: DataflowEdge<'_, Fact>,
        fact: Fact,
        out: &mut dyn DataflowOutput<Fact>,
    ) {
        self.flow(edge, fact, out);
    }
}

pub(super) struct SinkBarrierReachability {
    tracked: HashSet<WitnessKey>,
    fact_events: Vec<Option<usize>>,
    reached: HashSet<(WitnessKey, ProgramPointHandle)>,
    pub(super) complete: bool,
    pub(super) termination: SolverTermination,
}
impl SinkBarrierReachability {
    fn interrupted(termination: SolverTermination) -> Self {
        Self {
            tracked: HashSet::default(),
            fact_events: Vec::new(),
            reached: HashSet::default(),
            complete: false,
            termination,
        }
    }

    /// Whether the barrier can filter no witness: nothing is tracked, or the
    /// solve stopped before proving anything. The unrestricted projection is
    /// then already the answer.
    pub(super) fn restricts_nothing(&self) -> bool {
        self.tracked.is_empty() || !self.termination.is_fixed_point()
    }

    pub(super) fn reaches(
        &self,
        fact: usize,
        origin: &OriginIdentity,
        procedure: &ProcedureHandle,
        point: ProgramPointId,
    ) -> bool {
        let Some(Some(event)) = self.fact_events.get(fact) else {
            return true;
        };
        let key = WitnessKey {
            event: *event,
            origin: origin.clone(),
        };
        !self.termination.is_fixed_point()
            || !self.tracked.contains(&key)
            || self.reached.contains(&(
                key,
                procedure
                    .point_handle(point)
                    .expect("validated access point"),
            ))
    }
}

impl PointerProvenancePlan {
    pub(super) fn sink_barrier_reachability(
        &self,
        off: &PointerProvenanceResult,
        input: IcfgSolveInput<'_>,
        request: &mut DataflowRequest<'_>,
    ) -> Result<SinkBarrierReachability, ValueFlowSolveError> {
        macro_rules! charge {
            ($rows:expr) => {
                if let Some(termination) = request.reserve(crate::dataflow::SolverWork {
                    callback_rows: $rows,
                    ..Default::default()
                }) {
                    return Ok(SinkBarrierReachability::interrupted(termination));
                }
            };
        }
        let mut aliases_by_origin =
            HashMap::<OriginIdentity, Vec<(usize, ValueFlowSourceId)>>::default();
        for (index, alias) in self.aliases.iter().enumerate() {
            charge!(1);
            aliases_by_origin
                .entry(alias.identity.clone())
                .or_default()
                .push((index, alias.trigger_id));
        }
        // A placement and a native fact may admit the same event at
        // different graph positions. They retain one event/origin identity.
        let mut facts_by_event = HashMap::<_, (usize, Vec<usize>)>::default();
        let mut fact_events = vec![None; self.lifecycle.len()];
        for (fact, row) in self.lifecycle.iter().enumerate() {
            charge!(1);
            if let LifecycleFact::Invalidation { procedure, row, .. } = row {
                let next = facts_by_event.len();
                let event = facts_by_event
                    .entry((procedure.durable_key(), row.clone()))
                    .or_insert_with(|| (next, Vec::new()));
                event.1.push(fact);
                fact_events[fact] = Some(event.0);
            }
        }
        let mut sink_ids = HashMap::<_, Vec<_>>::default();
        for (id, sink) in self.sinks.iter() {
            charge!(1);
            sink_ids
                .entry((sink.procedure.durable_key(), sink.access.clone()))
                .or_default()
                .push(*id);
        }
        // Keep placement admission identical to resolve(): an alias must have
        // reached this call's actual operand at its BeforeEffects observation.
        // The event key alone cannot distinguish calls of one release helper.
        let mut placement_meetings = HashSet::default();
        for meeting in off.value_flow().meetings() {
            charge!(1);
            placement_meetings.insert((meeting.sink(), meeting.source()));
        }
        let mut keys = HashMap::<(usize, OriginIdentity), usize>::default();
        let mut candidates = HashSet::default();
        let mut uncertain = HashSet::default();
        // OFF candidates define the admissible observation relation. The
        // adjacent-use graph may only restrict it; helper reachability gaps
        // are deliberately not repaired by enabling an outgoing barrier.
        for access in off.accesses() {
            charge!(1);
            let Some(sinks) =
                sink_ids.get(&(access.procedure.durable_key(), access.access.clone()))
            else {
                continue;
            };
            for origin in &access.origins {
                charge!(1);
                let identity = OriginIdentity::new(&origin.procedure, origin.origin.id);
                let Some(aliases) = aliases_by_origin.get(&identity) else {
                    continue;
                };
                for witness in &origin.invalidations_before {
                    charge!(1);
                    let Some((event, facts)) = facts_by_event.get(&(
                        witness.procedure.durable_key(),
                        witness.invalidation.clone(),
                    )) else {
                        continue;
                    };
                    for fact in facts {
                        charge!(1);
                        if let LifecycleFact::Invalidation {
                            placement: Some(placement),
                            ..
                        } = &self.lifecycle[*fact]
                        {
                            let alias = &self.aliases[placement.trigger_alias];
                            if alias.identity != identity
                                || !placement_meetings.contains(&(
                                    self.placement_observations[placement.observation],
                                    alias.trigger_id,
                                ))
                            {
                                continue;
                            }
                        }
                        let key = WitnessKey {
                            event: *event,
                            origin: identity.clone(),
                        };
                        keys.entry((*fact, identity.clone()))
                            .or_insert(aliases[0].0);
                        if witness.path_status != super::super::ValueFlowMayStatus::Proven {
                            uncertain.insert(key.clone());
                        }
                        for sink in sinks {
                            charge!(1);
                            candidates.insert((key.clone(), *sink));
                        }
                    }
                }
            }
        }
        let mut witnesses = Vec::new();
        let mut continuations = HashMap::<ProcedureKey, HashMap<_, _>>::default();
        for ((fact, origin), alias) in keys {
            charge!(1);
            let key = WitnessKey {
                event: fact_events[fact].expect("invalidation event"),
                origin,
            };
            let LifecycleFact::Invalidation {
                procedure,
                row,
                placement,
                target,
            } = &self.lifecycle[fact]
            else {
                unreachable!()
            };
            let point = match placement {
                Some(placement) => placement.point,
                None => {
                    // One index per procedure, built on first use and charged
                    // for the call sites it reads; each witness then does one
                    // lookup. The first call site at a point wins.
                    let key = procedure.durable_key();
                    if !continuations.contains_key(&key) {
                        let call_sites = procedure.semantics().call_sites();
                        charge!(call_sites.len());
                        let mut by_point = HashMap::default();
                        for call in call_sites {
                            by_point
                                .entry(call.point)
                                .or_insert_with(|| call.normal_continuation.target());
                        }
                        continuations.insert(key.clone(), by_point);
                    }
                    continuations[&key]
                        .get(&row.point)
                        .copied()
                        .flatten()
                        .unwrap_or(row.point)
                }
            };
            let owner = placement.as_ref().map_or(procedure, |p| &p.procedure);
            witnesses.push(Witness {
                key,
                start: owner
                    .point_handle(point)
                    .expect("validated invalidation continuation"),
                required_carrier: match (placement, target) {
                    (None, PointerInvalidationTarget::Pointer(pointer)) => {
                        self.flow.carrier_id(&value_carrier(procedure, *pointer))
                    }
                    _ => None,
                },
                after_point: *owner == *procedure && point == row.point,
                reset: (self.aliases[alias].origin_procedure == *owner).then(|| {
                    self.aliases[alias]
                        .origin_procedure
                        .point_handle(self.aliases[alias].origin.point)
                        .expect("validated origin")
                }),
            });
        }
        if witnesses.is_empty() {
            return Ok(SinkBarrierReachability {
                tracked: HashSet::default(),
                fact_events,
                reached: HashSet::default(),
                complete: true,
                termination: SolverTermination::FixedPoint,
            });
        }
        witnesses.sort_by_key(|w| {
            (
                w.key.event,
                w.key.origin.procedure.clone(),
                w.key.origin.id,
                w.start.procedure().durable_key(),
                w.start.id(),
                w.after_point,
                w.required_carrier,
            )
        });
        witnesses.dedup();
        let mut witnesses_by_alias = HashMap::<_, Vec<_>>::default();
        for (index, witness) in witnesses.iter().enumerate() {
            for (_, source) in &aliases_by_origin[&witness.key.origin] {
                charge!(1);
                witnesses_by_alias.entry(*source).or_default().push(index);
            }
        }
        let mut sinks_by_point = HashMap::<_, Vec<_>>::default();
        for (id, sink) in self.sinks.iter() {
            charge!(1);
            let spec = self.flow.sink(*id).expect("pointer sink");
            let carrier = self
                .flow
                .carrier_id(spec.carrier())
                .expect("mounted pointer carrier");
            sinks_by_point
                .entry(
                    sink.procedure
                        .point_handle(sink.access.point)
                        .expect("validated sink"),
                )
                .or_default()
                .push((*id, carrier));
        }
        let transfers =
            match ValueFlowProblem::for_adjacent_uses(&self.flow, input.snapshot(), request) {
                Ok(transfers) => transfers,
                Err(ValueFlowSolveError::CaptureProjectionBudgetExceeded(error)) => {
                    return Ok(SinkBarrierReachability::interrupted(
                        SolverTermination::ExceededBudget(error),
                    ));
                }
                Err(ValueFlowSolveError::CaptureProjectionCancelled) => {
                    return Ok(SinkBarrierReachability::interrupted(
                        SolverTermination::Cancelled,
                    ));
                }
                Err(error) => return Err(error),
            };
        let problem = AdjacentUses {
            plan: self,
            snapshot: input.snapshot(),
            transfers,
            witnesses,
            witnesses_by_alias,
            sinks_by_point,
        };
        let result = solve_on_snapshot(input, &problem, request)?;
        let mut plain = HashSet::default();
        let mut reached = HashSet::default();
        let mut barrier_routes = HashSet::default();
        for row in result.reached() {
            charge!(1);
            let Some(Fact::Observation {
                witness,
                sink,
                phase,
            }) = (match result.fact(row.fact()) {
                Some(Fact::Flow(flow)) => {
                    if flow.phase == Phase::Barrier {
                        barrier_routes.insert((flow.witness, row.node()));
                    }
                    continue;
                }
                fact => fact,
            })
            else {
                continue;
            };
            let key = problem.witnesses[*witness].key.clone();
            if *phase == Phase::Plain {
                plain.insert((key.clone(), *sink));
            }
            if *phase == Phase::Barrier {
                let access = &self.sinks[sink];
                reached.insert((
                    key,
                    access
                        .procedure
                        .point_handle(access.access.point)
                        .expect("validated access"),
                ));
            }
        }
        // Only restrict existing OFF witnesses. If the position graph cannot
        // represent one of a source's old paths, it cannot prove absence for
        // that source. This never publishes an ON-only helper finding.
        let mut tracked = problem
            .witnesses
            .iter()
            .map(|w| w.key.clone())
            .collect::<HashSet<_>>();
        let source_count = tracked.len();
        for key in uncertain {
            tracked.remove(&key);
        }
        for (key, sink) in candidates {
            charge!(1);
            if !plain.contains(&(key.clone(), sink)) {
                tracked.remove(&key);
            }
        }
        // The fixed point covers only the materialized graph. A route that
        // leaves it (a boundary, or a partial or unproven edge) may reach a
        // later sink without passing the earlier one, so a witness whose live
        // barrier route reaches such a node cannot prove absence: keep it. A
        // snapshot that is itself incomplete (budget, cancellation, unknown)
        // gives no proof for any witness. Origin and plain routes are not
        // consulted; they are what OFF already reports.
        let coverage = result.coverage();
        if !coverage.input_status().is_complete() {
            tracked.clear();
        }
        let mut unexplored_nodes = coverage
            .boundaries()
            .iter()
            .map(|boundary| boundary.at)
            .collect::<HashSet<_>>();
        for id in coverage
            .unproven_edges()
            .iter()
            .chain(coverage.partial_edges())
        {
            unexplored_nodes.insert(input.snapshot().edge(*id).expect("reached edge").source);
        }
        for (witness, node) in barrier_routes {
            charge!(1);
            if unexplored_nodes.contains(&node) {
                tracked.remove(&problem.witnesses[witness].key);
            }
        }
        let complete = result.termination().is_fixed_point()
            && coverage.is_complete()
            && tracked.len() == source_count;
        Ok(SinkBarrierReachability {
            tracked,
            fact_events,
            reached,
            complete,
            termination: result.termination(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// A hand-written bounded output: accepts `remaining` rows, then reports
    /// exhaustion on the next emit, as the kernel's callback-row cap does.
    struct Capped {
        remaining: usize,
        emitted: usize,
        exceeded: bool,
    }
    impl DataflowOutput<Fact> for Capped {
        fn should_continue(&self) -> bool {
            !self.exceeded
        }
        fn emit(&mut self, _: Fact) -> bool {
            if self.exceeded {
                return false;
            }
            if self.remaining == 0 {
                self.exceeded = true;
                return false;
            }
            self.remaining -= 1;
            self.emitted += 1;
            true
        }
    }

    #[test]
    #[hardwon(
        "#14039: delegated transfer rows were all buffered before the bounded output saw any"
    )]
    fn delegated_fan_out_stops_at_the_output_cap() {
        let mut out = Capped {
            remaining: 3,
            emitted: 0,
            exceeded: false,
        };
        let mut offered = 0;
        {
            let mut streamed = Streamed {
                out: &mut out,
                sink: |_, out: &mut dyn DataflowOutput<Fact>| out.emit(Fact::Zero),
                stopped: false,
            };
            for _ in 0..1000 {
                offered += 1;
                if !streamed.emit(ValueFlowFact::zero()) {
                    break;
                }
            }
            assert!(streamed.stopped && !streamed.should_continue());
        }
        assert_eq!((offered, out.emitted, out.exceeded), (4, 3, true));
    }
}
