use std::collections::HashSet;

use crate::analyzer::semantic::{
    AccessPathRoot, CaptureMode, CaptureSource, EvidenceCompleteness, IcfgEdgeId, IcfgEdgeKind,
    IcfgNodeId, IcfgProvider, IcfgSnapshot, OracleCallContext, OracleLimits, ProcedureHandle,
    ProcedurePortHandle, ProofStatus, SemanticBudget, ValueFlowRelationKind,
};
use crate::dataflow::{
    BoundedSnapshotDataflowProblem, DataflowEdge, DataflowOutput, DataflowRequest, DataflowSeed,
    DistributiveDataflowProblem, ReusableSummaryProvider, SolverBudgetExceeded, SolverWork,
    SummarySolveInput, WitnessRetentionLimits, solve_with_reusable_end_summaries,
    solve_with_reusable_root_and_end_summaries, solve_with_summaries,
};

use super::plan::CallFlowRuleKind;
use super::{
    FilteredOutput, PlanLiveness, ValueFlowCarrier, ValueFlowCarrierId, ValueFlowPlan,
    ValueFlowSourceId, ValueFlowSummaryResult,
};
use crate::hash::HashMap;

pub use brokk_bifrost_flow_api::value_flow::fact::{
    ValueFlowFact, ValueFlowFactKind, ValueFlowUncertainty,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ActiveFlow {
    source: ValueFlowSourceId,
    carrier: ValueFlowCarrierId,
    uncertainty: ValueFlowUncertainty,
}

impl ActiveFlow {
    const fn fact(self) -> ValueFlowFact {
        ValueFlowFact::carrier_fact(self.source, self.carrier, self.uncertainty)
    }

    const fn with_transfer_quality(
        mut self,
        proof: &ProofStatus,
        completeness: &EvidenceCompleteness,
    ) -> Self {
        self.uncertainty = self.uncertainty.with_quality(proof, completeness);
        self
    }

    const fn with_transfer_completeness(mut self, complete: bool) -> Self {
        if !complete {
            self.uncertainty = self.uncertainty.with_semantic();
        }
        self
    }
}

/// Fact-only direct/indirect value-flow client over one immutable plan.
pub struct ValueFlowProblem<'plan> {
    adjacent_uses: bool,
    plan: &'plan ValueFlowPlan,
    snapshot: Option<SnapshotValueFlow>,
    summary_captures: Option<SummaryCaptureAssociations>,
    /// Present when the client declared every fact it reads from the result, so
    /// facts about dead local values can be dropped.
    liveness: Option<&'plan PlanLiveness<'plan>>,
}

impl<'plan> ValueFlowProblem<'plan> {
    pub const fn new(plan: &'plan ValueFlowPlan) -> Self {
        Self {
            adjacent_uses: false,
            plan,
            snapshot: None,
            summary_captures: None,
            liveness: None,
        }
    }

    /// The problem over `liveness`'s plan that drops dead local values.
    const fn pruned(liveness: &'plan PlanLiveness<'plan>) -> Self {
        let mut problem = Self::new(liveness.plan());
        problem.liveness = Some(liveness);
        problem
    }

    /// Run one transfer over `edge`, dropping what is dead at its target.
    fn emit_live(
        &self,
        edge: DataflowEdge<'_, ValueFlowFact>,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
        transfer: impl FnOnce(&mut dyn DataflowOutput<ValueFlowFact>),
    ) {
        match self.liveness {
            None => transfer(out),
            Some(liveness) => transfer(&mut FilteredOutput {
                output: out,
                keeps: |fact: &ValueFlowFact| liveness.keeps(edge.target(), *fact),
            }),
        }
    }

    /// Prepare query-local contextual capture transfers for one frozen ICFG.
    /// Summary-only construction stays context independent; this constructor
    /// binds exact edge identities and root seeds for the bounded runner.
    fn for_snapshot(
        plan: &'plan ValueFlowPlan,
        snapshot: &IcfgSnapshot,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Self, ValueFlowSolveError> {
        let capture_edges = argument_capture_edges(plan, snapshot, request)?;
        let mut seeds = Vec::new();
        for id in snapshot.node_ids() {
            charge_capture_projection(request)?;
            let node = snapshot.node(id).expect("snapshot node ID");
            if node.point().procedure() == plan.root()
                && node.point().id() == plan.root().semantics().entry_point()
                && node.call_context().is_empty()
            {
                seeds.push(id);
            }
        }
        if seeds.is_empty() {
            return Err(ValueFlowSolveError::RootMismatch);
        }
        Ok(Self {
            adjacent_uses: false,
            plan,
            summary_captures: None,
            liveness: None,
            snapshot: Some(SnapshotValueFlow {
                capture_edges,
                seeds,
            }),
        })
    }

    /// Query-local transfer view for the adjacent-use pointer client. That
    /// client applies the same local rules while retaining definition/read
    /// positions, then delegates exact call/capture/boundary transport here.
    /// The ordinary value-flow constructors always apply their own rules.
    pub(crate) fn for_adjacent_uses(
        plan: &'plan ValueFlowPlan,
        snapshot: &IcfgSnapshot,
        request: &mut DataflowRequest<'_>,
    ) -> Result<Self, ValueFlowSolveError> {
        let mut problem = Self::for_snapshot(plan, snapshot, request)?;
        problem.adjacent_uses = true;
        Ok(problem)
    }

    fn active_before_point(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: ValueFlowFact,
        edge: Option<DataflowEdge<'_, ValueFlowFact>>,
        meetings: &mut Vec<ValueFlowFact>,
    ) -> Vec<ActiveFlow> {
        let mut active = Vec::new();
        let is_zero = matches!(fact.0, ValueFlowFactKind::Zero);
        if let ValueFlowFactKind::Carrier {
            source,
            carrier,
            uncertainty,
        } = fact.0
        {
            active.push(ActiveFlow {
                source,
                carrier,
                uncertainty,
            });
        }
        let generated = self.source_flows_at(
            point,
            super::ValueFlowObservationPhase::BeforeEffects,
            is_zero,
            &active,
            edge,
            meetings,
        );
        active.extend(generated);
        active.sort_unstable();
        active.dedup();
        active
    }

    fn source_flows_at(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: super::ValueFlowObservationPhase,
        is_zero: bool,
        active: &[ActiveFlow],
        edge: Option<DataflowEdge<'_, ValueFlowFact>>,
        meetings: &mut Vec<ValueFlowFact>,
    ) -> Vec<ActiveFlow> {
        // The adjacent-use client owns invalidation-event activation. It
        // still needs phase-correct native alias introductions from zero;
        // conditional lifetime sources would be discarded by that client.
        if self.adjacent_uses && !is_zero {
            return Vec::new();
        }
        if !is_zero {
            self.append_probe_meetings(point, phase, active, edge, meetings);
        }
        let mut generated = Vec::new();
        for source in self.plan.sources_at(point, phase) {
            for carrier in self.plan.source_carriers(source.carrier) {
                match source
                    .activation_triggers
                    .map(|list| self.plan.source_list(list))
                {
                    None if is_zero => generated.push(ActiveFlow {
                        source: source.id,
                        carrier,
                        uncertainty: quality_uncertainty(
                            source.spec.proof(),
                            source.spec.completeness(),
                        ),
                    }),
                    Some(triggers) if !is_zero => generated.extend(conditional_source_flows(
                        source.id,
                        carrier,
                        triggers,
                        active.iter().copied(),
                        source.spec.proof(),
                        source.spec.completeness(),
                    )),
                    None | Some(_) => {}
                }
            }
        }
        if !generated.is_empty()
            && self.plan.has_exact_calls()
            && phase == super::ValueFlowObservationPhase::AfterEffects
            && let Some(edge) = edge
            && edge.kind() == IcfgEdgeKind::CallToExceptionalContinuation
            && let Some(call) = edge.origin()
            && self.plan.is_certified_call(call)
        {
            generated.retain(|flow| !self.plan.is_call_normal_result_carrier(call, flow.carrier));
        }
        generated
    }

    /// Probe exactly the input used by conditional sources, before any
    /// same-phase source generation. Only terminal observations are emitted.
    /// A meeting carries no carrier, so each probe emits one per distinct
    /// (source, uncertainty) however many covered carriers the source is
    /// active on.
    fn append_probe_meetings(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: super::ValueFlowObservationPhase,
        active: &[ActiveFlow],
        edge: Option<DataflowEdge<'_, ValueFlowFact>>,
        meetings: &mut Vec<ValueFlowFact>,
    ) {
        for sink in self.plan.activation_probes_at(point, phase) {
            let Some((triggers, ending)) = sink.spec.conditional_activation() else {
                continue;
            };
            if let Some((target, kind)) = ending {
                let Some(edge) = edge else {
                    continue;
                };
                // Eager lifecycle ending kills apply only to local edges.
                if let IcfgEdgeKind::Intraprocedural(actual) = edge.kind()
                    && (actual != kind || edge.target().id() != target)
                {
                    continue;
                }
            }
            let triggers = self.plan.source_list(triggers);
            let mut seen = HashSet::<(ValueFlowSourceId, ValueFlowUncertainty)>::new();
            for flow in active
                .iter()
                .copied()
                .filter(|flow| triggers.binary_search(&flow.source).is_ok())
            {
                let uncertainty = flow
                    .uncertainty
                    .with_quality(sink.spec.proof(), sink.spec.completeness());
                // Test coverage first: a non-covered flow must not shadow a
                // covered one with the same key.
                if self.plan.source_carrier_covers(sink.carrier, flow.carrier)
                    && seen.insert((flow.source, uncertainty))
                {
                    meetings.push(ValueFlowFact(ValueFlowFactKind::Meeting {
                        source: flow.source,
                        sink: sink.id,
                        uncertainty,
                    }));
                }
            }
        }
    }

    /// Test observer for the meetings one probe pass buffers, before the
    /// transfer sorts and deduplicates them.
    #[cfg(test)]
    pub(super) fn buffered_probe_meetings_for_test(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: super::ValueFlowObservationPhase,
        flows: &[(ValueFlowSourceId, ValueFlowCarrierId)],
    ) -> Vec<ValueFlowFact> {
        let active = flows
            .iter()
            .map(|(source, carrier)| ActiveFlow {
                source: *source,
                carrier: *carrier,
                uncertainty: ValueFlowUncertainty::empty(),
            })
            .collect::<Vec<_>>();
        let mut meetings = Vec::new();
        self.append_probe_meetings(point, phase, &active, None, &mut meetings);
        meetings
    }

    #[cfg(test)]
    fn apply_point(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: ValueFlowFact,
        meetings: &mut Vec<ValueFlowFact>,
    ) -> Vec<ActiveFlow> {
        self.apply_point_at(point, fact, meetings, None)
    }

    fn apply_point_at(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        fact: ValueFlowFact,
        meetings: &mut Vec<ValueFlowFact>,
        edge: Option<DataflowEdge<'_, ValueFlowFact>>,
    ) -> Vec<ActiveFlow> {
        if fact.is_terminal_meeting() {
            return Vec::new();
        }
        let active = self.active_before_point(point, fact, edge, meetings);
        self.append_meetings(
            point,
            super::ValueFlowObservationPhase::BeforeEffects,
            &active,
            meetings,
        );
        let active = if point
            .procedure()
            .semantics()
            .point(point.id())
            .is_some_and(|point| {
                point.events.iter().any(|event| {
                    event.effect == crate::analyzer::semantic::SemanticEffect::MemoryInterference
                })
            }) {
            active
                .into_iter()
                .map(|mut flow| {
                    if self
                        .plan
                        .interference_may_modify_carrier(point.procedure(), flow.carrier)
                    {
                        flow.uncertainty = flow.uncertainty.with_semantic();
                    }
                    flow
                })
                .collect::<Vec<_>>()
        } else {
            active
        };
        let mut active = active.into_iter().collect::<HashSet<_>>();
        if !self.adjacent_uses {
            for rule in self.plan.local_rule_views(point) {
                apply_local_rule(&mut active, rule);
            }
        }
        let mut active = active.into_iter().collect::<Vec<_>>();
        let generated = self.source_flows_at(
            point,
            super::ValueFlowObservationPhase::AfterEffects,
            matches!(fact.0, ValueFlowFactKind::Zero),
            &active,
            edge,
            meetings,
        );
        // Evaluate every conditional source against the incoming active set.
        // Extending only after this loop prevents a source generated here from
        // recursively activating another source at the same point.
        active.extend(generated);
        active.sort_unstable();
        active.dedup();
        self.append_meetings(
            point,
            super::ValueFlowObservationPhase::AfterEffects,
            &active,
            meetings,
        );
        active
    }

    fn append_meetings(
        &self,
        point: &crate::analyzer::semantic::ProgramPointHandle,
        phase: super::ValueFlowObservationPhase,
        active: &[ActiveFlow],
        meetings: &mut Vec<ValueFlowFact>,
    ) {
        for sink in self.plan.sinks_at(point, phase) {
            if sink.spec.conditional_activation().is_some() {
                continue;
            }
            for flow in active.iter().filter(|flow| flow.carrier == sink.carrier) {
                let uncertainty = if matches!(sink.spec.proof(), ProofStatus::Proven)
                    && matches!(sink.spec.completeness(), EvidenceCompleteness::Complete)
                {
                    flow.uncertainty
                } else {
                    flow.uncertainty.with_semantic()
                };
                meetings.push(ValueFlowFact(ValueFlowFactKind::Meeting {
                    source: flow.source,
                    sink: sink.id,
                    uncertainty,
                }));
            }
        }
    }

    fn emit_all(
        &self,
        active: Vec<ActiveFlow>,
        mut meetings: Vec<ValueFlowFact>,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
    ) {
        meetings.extend(active.into_iter().map(ActiveFlow::fact));
        meetings.sort_unstable();
        meetings.dedup();
        for fact in meetings {
            if !out.emit(fact) {
                break;
            }
        }
    }

    fn call_transfer(
        &self,
        edge: DataflowEdge<'_, ValueFlowFact>,
        fact: ValueFlowFact,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
    ) {
        let mut meetings = Vec::new();
        let active = self.apply_point_at(edge.source(), fact, &mut meetings, Some(edge));
        let Some(call) = edge.origin() else {
            self.emit_all(Vec::new(), meetings, out);
            return;
        };
        let callee = edge.target().procedure();
        let mut mapped = Vec::new();
        let capture_rows = self
            .snapshot
            .as_ref()
            .and_then(|snapshot| {
                edge.snapshot_edge()
                    .and_then(|id| snapshot.capture_edges.get(&id))
            })
            .or_else(|| {
                let context = edge.call_context()?;
                if context.was_truncated() {
                    return None;
                }
                self.summary_captures
                    .as_ref()?
                    .get(&(call.clone(), edge.kind()))?
                    .get(callee)?
                    .get(context)
            });
        for flow in active {
            if let Some(rows) = capture_rows {
                for (source, target) in rows {
                    if flow.carrier == *source {
                        mapped.push(ActiveFlow {
                            carrier: *target,
                            uncertainty: flow.uncertainty.with_semantic(),
                            ..flow
                        });
                    }
                }
            }
            if self.plan.is_callee_port(flow.carrier, callee)
                && !self
                    .plan
                    .call_rules_to_target_in_context(
                        call,
                        callee,
                        CallFlowRuleKind::Call,
                        flow.carrier,
                        edge.call_context(),
                    )
                    .any(|rule| self.plan.is_default_argument_carrier(rule.source, callee))
            {
                mapped.push(flow);
            }
            for rule in self.plan.call_rules_in_context(
                call,
                callee,
                CallFlowRuleKind::Call,
                edge.call_context(),
            ) {
                if flow.carrier == rule.source {
                    mapped.push(ActiveFlow {
                        carrier: rule.target,
                        ..flow.with_transfer_quality(&rule.proof, &rule.completeness)
                    });
                }
            }
        }
        if matches!(fact.0, ValueFlowFactKind::Zero) {
            // A default value belongs to the callee, was saved at definition
            // time, and is exposed as a source at its entry. It is consequently
            // absent from the caller's active facts. Select that entry source
            // only for the call rule that explicitly binds the default.
            for rule in self
                .plan
                .call_rules_in_context(call, callee, CallFlowRuleKind::Call, edge.call_context())
                .filter(|rule| self.plan.is_default_argument_carrier(rule.source, callee))
            {
                for phase in [
                    super::ValueFlowObservationPhase::BeforeEffects,
                    super::ValueFlowObservationPhase::AfterEffects,
                ] {
                    for source in self.plan.sources_at(edge.target(), phase).filter(|source| {
                        source.carrier == rule.source && source.activation_triggers.is_none()
                    }) {
                        let uncertainty =
                            quality_uncertainty(source.spec.proof(), source.spec.completeness());
                        mapped.push(
                            ActiveFlow {
                                source: source.id,
                                carrier: rule.target,
                                uncertainty,
                            }
                            .with_transfer_quality(&rule.proof, &rule.completeness),
                        );
                    }
                }
            }
        }
        self.emit_all(mapped, meetings, out);
    }

    fn return_transfer(
        &self,
        edge: DataflowEdge<'_, ValueFlowFact>,
        fact: ValueFlowFact,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
    ) {
        let mut meetings = Vec::new();
        let active = self.apply_point_at(edge.source(), fact, &mut meetings, Some(edge));
        let Some(call) = edge.origin() else {
            self.emit_all(Vec::new(), meetings, out);
            return;
        };
        let kind = match edge.kind() {
            IcfgEdgeKind::NormalReturn => CallFlowRuleKind::NormalReturn,
            IcfgEdgeKind::ExceptionalReturn => CallFlowRuleKind::ExceptionalReturn,
            _ => {
                self.emit_all(Vec::new(), meetings, out);
                return;
            }
        };
        let callee = edge.source().procedure();
        let mut mapped = Vec::new();
        let capture_rows = self
            .snapshot
            .as_ref()
            .and_then(|snapshot| {
                edge.snapshot_edge()
                    .and_then(|id| snapshot.capture_edges.get(&id))
            })
            .or_else(|| {
                let context = edge.call_context()?;
                if context.was_truncated() {
                    return None;
                }
                self.summary_captures
                    .as_ref()?
                    .get(&(call.clone(), edge.kind()))?
                    .get(callee)?
                    .get(context)
            });
        for flow in active {
            if let Some(rows) = capture_rows {
                for (source, target) in rows {
                    if flow.carrier == *source {
                        mapped.push(ActiveFlow {
                            carrier: *target,
                            uncertainty: flow.uncertainty.with_semantic(),
                            ..flow
                        });
                    }
                }
            }
            for rule in self.plan.call_rules_from_source_in_context(
                call,
                callee,
                kind,
                flow.carrier,
                edge.call_context(),
            ) {
                mapped.push(ActiveFlow {
                    carrier: rule.target,
                    ..flow.with_transfer_quality(&rule.proof, &rule.completeness)
                });
            }
        }
        self.emit_all(mapped, meetings, out);
    }

    fn boundary_transfer(
        &self,
        edge: DataflowEdge<'_, ValueFlowFact>,
        fact: ValueFlowFact,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
    ) {
        let mut meetings = Vec::new();
        let mut active = self.apply_point_at(edge.source(), fact, &mut meetings, Some(edge));
        if edge.kind() == crate::analyzer::semantic::IcfgEdgeKind::CallToNormalContinuation {
            let kills = self.plan.edge_kills(
                edge.source(),
                edge.target().id(),
                crate::analyzer::semantic::ControlEdgeKind::Normal,
            );
            active.retain(|flow| {
                !kills.iter().any(|kill| {
                    kill.call_to_return
                        && kill.labels.is_none()
                        && kill.carrier == flow.carrier
                        && self
                            .plan
                            .source_list(kill.sources)
                            .binary_search(&flow.source)
                            .is_ok()
                })
            });
        }

        let Some(call) = edge.origin() else {
            self.emit_all(active, meetings, out);
            return;
        };
        meetings.sort_unstable();
        meetings.dedup();
        for meeting in meetings {
            if !out.emit(meeting) {
                return;
            }
        }
        for flow in active {
            let mut emitting = true;
            let application = self.plan.visit_boundary_transfers(
                call,
                edge.boundary(),
                edge.kind(),
                edge.caller_conversion_may_run_user_code(),
                edge.closed_call_eligible(),
                flow.carrier,
                |transfer| {
                    let transferred = ActiveFlow {
                        carrier: transfer.target,
                        uncertainty: if transfer.proven_complete {
                            flow.uncertainty
                        } else {
                            flow.uncertainty.with_semantic()
                        },
                        ..flow
                    };
                    emitting = out.emit(transferred.fact());
                    emitting
                },
            );
            if !emitting {
                return;
            }
            if self.plan.call_replaces_global_location(
                call,
                edge.boundary(),
                edge.kind(),
                flow.carrier,
            ) || self.plan.closed_call_overwrites(
                call,
                edge.kind(),
                flow.carrier,
                edge.caller_conversion_may_run_user_code(),
                edge.closed_call_eligible(),
            ) {
                continue;
            }
            let preserved = if application.abstained {
                ActiveFlow {
                    uncertainty: flow.uncertainty.with_semantic(),
                    ..flow
                }
            } else {
                flow
            };
            if !out.emit(preserved.fact()) {
                return;
            }
        }
    }
}

fn conditional_activation_matches(
    flow: ActiveFlow,
    carrier: ValueFlowCarrierId,
    triggers: &[ValueFlowSourceId],
) -> bool {
    flow.carrier == carrier && triggers.binary_search(&flow.source).is_ok()
}

fn conditional_source_flows(
    source: ValueFlowSourceId,
    carrier: ValueFlowCarrierId,
    triggers: &[ValueFlowSourceId],
    active: impl IntoIterator<Item = ActiveFlow>,
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> Vec<ActiveFlow> {
    active
        .into_iter()
        .filter(|flow| conditional_activation_matches(*flow, carrier, triggers))
        .map(|flow| ActiveFlow {
            source,
            carrier,
            uncertainty: flow.uncertainty.with_quality(proof, completeness),
        })
        .collect()
}

fn apply_local_rule(active: &mut HashSet<ActiveFlow>, rule: super::plan::LocalRuleView) {
    if kills_target(&rule) {
        active.retain(|flow| flow.carrier != rule.target);
    }
    let generated = active
        .iter()
        .copied()
        .filter(|flow| flow.carrier == rule.source)
        .map(|flow| ActiveFlow {
            carrier: rule.target,
            ..flow.with_transfer_completeness(rule.complete)
        })
        .collect::<Vec<_>>();
    if invalidates_source(&rule) {
        active.retain(|flow| flow.carrier != rule.source);
    }
    active.extend(generated);
}

/// Query-local bounded forward value-flow evidence. Plan discovery and ICFG
/// coverage remain separate and both are required for a complete result.
#[derive(Debug, Clone)]
pub struct ValueFlowSnapshotResult {
    raw: crate::dataflow::DataflowResult<ValueFlowFact>,
    discovery_complete: bool,
    work: SolverWork,
}

impl ValueFlowSnapshotResult {
    pub const fn work(&self) -> SolverWork {
        self.work
    }

    pub const fn raw(&self) -> &crate::dataflow::DataflowResult<ValueFlowFact> {
        &self.raw
    }
    pub fn is_complete(&self) -> bool {
        self.discovery_complete && self.raw.is_complete()
    }
}

/// Solve forward over the supplied bounded snapshot. Construction and solving
/// stay together so dense contextual edge IDs cannot escape into another input.
pub fn solve_value_flow_on_snapshot(
    plan: &ValueFlowPlan,
    input: crate::dataflow::IcfgSolveInput<'_>,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSnapshotResult, ValueFlowSolveError> {
    if plan.has_contextual_bindings() {
        return Err(ValueFlowSolveError::CallContextRequired);
    }
    let initial_work = request.budget.used();
    let problem = ValueFlowProblem::for_snapshot(plan, input.snapshot(), request)?;
    let raw = crate::dataflow::solve_on_snapshot(input, &problem, request)?;
    Ok(ValueFlowSnapshotResult {
        raw,
        discovery_complete: plan.discovery_complete(),
        work: request.budget.used().saturating_sub(initial_work),
    })
}

type CaptureCarrierPairs = Vec<(ValueFlowCarrierId, ValueFlowCarrierId)>;
type SummaryCaptureAssociations =
    HashMap<(crate::analyzer::semantic::CallSiteHandle, IcfgEdgeKind), SummaryCaptureTargets>;
type SummaryCaptureTargets =
    HashMap<ProcedureHandle, HashMap<OracleCallContext, CaptureCarrierPairs>>;

struct SnapshotValueFlow {
    capture_edges: HashMap<IcfgEdgeId, Vec<(ValueFlowCarrierId, ValueFlowCarrierId)>>,
    seeds: Vec<IcfgNodeId>,
}

impl BoundedSnapshotDataflowProblem for ValueFlowProblem<'_> {
    fn seeds(&self, out: &mut dyn DataflowOutput<DataflowSeed<Self::Fact>>) {
        if let Some(snapshot) = &self.snapshot {
            for node in &snapshot.seeds {
                if !out.emit(DataflowSeed::new(*node, ValueFlowFact::ZERO)) {
                    break;
                }
            }
        }
    }
}

pub(crate) enum CaptureProjectionError {
    Cancelled,
    ExceededBudget(SolverBudgetExceeded),
}

/// Preserve already represented member storage beneath an exact capture cell.
/// Member identity uses the shared call-location selector respelling. Typed
/// constant indexes can cross procedures; incomplete or absent paths cannot.
fn capture_carrier_transports(
    plan: &ValueFlowPlan,
    source: ValueFlowCarrierId,
    target: ValueFlowCarrierId,
    request: &mut DataflowRequest<'_>,
) -> Result<Vec<(ValueFlowCarrierId, ValueFlowCarrierId)>, CaptureProjectionError> {
    let mut rows = vec![(source, target)];
    let (Some(ValueFlowCarrier::Location(cell)), Some(ValueFlowCarrier::Port(port))) =
        (plan.carrier(source), plan.carrier(target))
    else {
        return Ok(rows);
    };
    let AccessPathRoot::LexicalCell(owner) = cell.path().root() else {
        return Ok(rows);
    };
    if !cell.path().selectors().is_empty() || !cell.path().is_exact() {
        return Ok(rows);
    }
    for carrier in plan.carriers() {
        charge_capture_projection(request)?;
        let ValueFlowCarrier::Location(location) = carrier else {
            continue;
        };
        if !location.path().is_exact()
            || !matches!(location.path().root(), AccessPathRoot::CaptureSlot(slot) if slot == port)
        {
            continue;
        }
        let target = plan
            .carrier_id(carrier)
            .expect("an enumerated carrier is retained");
        for candidate in plan.carriers() {
            charge_capture_projection(request)?;
            let ValueFlowCarrier::Location(projected) = candidate else {
                continue;
            };
            request
                .budget
                .charge(SolverWork {
                    callback_rows: location.path().selectors().len(),
                    ..SolverWork::default()
                })
                .map_err(CaptureProjectionError::ExceededBudget)?;
            if !super::plan::is_capture_location_projection(
                cell,
                projected,
                location,
                owner.procedure(),
            ) {
                continue;
            }
            let source = plan
                .carrier_id(candidate)
                .expect("an enumerated carrier is retained");
            let mut proven = true;
            // The owner-side rule can be Partial when an unfollowable prefix
            // store makes the read inconclusive. The exact carrier and
            // selector equality are already checked, so a proven owner store
            // remains a may-flow, and its partial relation keeps the answer
            // incomplete. The capture-slot side must stay complete.
            for (procedure, carrier, require_complete) in [
                (owner.procedure(), source, false),
                (port.procedure(), target, true),
            ] {
                let mut retained = false;
                for point in procedure.semantics().points() {
                    charge_capture_projection(request)?;
                    let point = procedure
                        .point_handle(point.id)
                        .expect("retained capture point");
                    for rule in plan.local_rules_at(&point) {
                        charge_capture_projection(request)?;
                        retained |= (rule.source == carrier || rule.target == carrier)
                            && rule.proof == ProofStatus::Proven
                            && (!require_complete
                                || rule.completeness == EvidenceCompleteness::Complete);
                    }
                }
                proven &= retained;
            }
            if !proven {
                continue;
            }
            rows.push((source, target));
        }
    }
    Ok(rows)
}

pub(crate) fn argument_capture_edges(
    plan: &ValueFlowPlan,
    snapshot: &IcfgSnapshot,
    request: &mut DataflowRequest<'_>,
) -> Result<
    HashMap<IcfgEdgeId, Vec<(ValueFlowCarrierId, ValueFlowCarrierId)>>,
    CaptureProjectionError,
> {
    let mut capture_edges: HashMap<IcfgEdgeId, Vec<(ValueFlowCarrierId, ValueFlowCarrierId)>> =
        HashMap::default();
    // These indexes live only for this bounded solve. Edge IDs retain the
    // full frozen context, so two callers of one Invoke cannot share rows.
    if request.cancellation.is_cancelled() {
        // The snapshot solver publishes the existing typed Cancelled result.
        return Ok(capture_edges);
    }
    let mut entries = HashMap::default();
    for (index, edge) in snapshot.edges().iter().enumerate() {
        charge_capture_projection(request)?;
        if edge.kind != IcfgEdgeKind::Call {
            continue;
        }
        let target = snapshot.node(edge.target).expect("snapshot edge target");
        request
            .budget
            .charge(SolverWork {
                callback_rows: target.call_context().len(),
                ..SolverWork::default()
            })
            .map_err(CaptureProjectionError::ExceededBudget)?;
        let key = (
            target.point().procedure().clone(),
            target.call_context().to_vec(),
        );
        let id = IcfgEdgeId::new(u32::try_from(index).expect("snapshot edge ID"));
        entries
            .entry(key)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(id));
    }
    for (index, edge) in snapshot.edges().iter().enumerate() {
        charge_capture_projection(request)?;
        if edge.kind != IcfgEdgeKind::Call {
            continue;
        }
        let node = snapshot.node(edge.target).expect("snapshot edge target");
        let Some(proof) = node.argument_callable() else {
            continue;
        };
        let context = node.call_context();
        // This consumer handles a direct actual/formal callback call. A
        // relay or truncated suffix is a different contract, not a guess.
        // Factory environments require an exact producer-return projection;
        // their storage is never substituted with a direct caller cell.
        if context.len() < 2
            || context[context.len() - 2] != *proof.entering_call()
            || edge.origin.as_ref() != context.last()
            || edge.origin.as_ref().map(|call| call.procedure()) != Some(proof.callee())
            || node.point().procedure() != proof.closure()
            || (proof.producer().is_none()
                && proof.creation().procedure() != proof.entering_call().procedure())
            || proof.caller_context().was_truncated()
            || context[..context.len() - 2] != *proof.caller_context().calls()
        {
            continue;
        }
        request
            .budget
            .charge(SolverWork {
                callback_rows: context.len(),
                ..SolverWork::default()
            })
            .map_err(CaptureProjectionError::ExceededBudget)?;
        let key = (
            proof.callee().clone(),
            context[..context.len() - 1].to_vec(),
        );
        let Some(Some(entering)) = entries.get(&key) else {
            continue;
        };
        if snapshot
            .edge(*entering)
            .expect("indexed entering edge")
            .origin
            .as_ref()
            != Some(proof.entering_call())
        {
            continue;
        }
        if let Some(producer) = proof.producer() {
            // Preserve an exact factory environment only on its matched normal
            // return, then the proven actual/formal entry and callback entry.
            // This carries the live capture port, not its initializer value.
            let mut producer_context = proof.caller_context().calls().to_vec();
            request
                .budget
                .charge(SolverWork {
                    callback_rows: producer_context.len().saturating_mul(2).saturating_add(2),
                    ..SolverWork::default()
                })
                .map_err(CaptureProjectionError::ExceededBudget)?;
            producer_context.push(producer.producer().clone());
            let producer_key = (producer.producer_callee().clone(), producer_context.clone());
            let Some(Some(producer_entry)) = entries.get(&producer_key) else {
                continue;
            };
            if snapshot
                .edge(*producer_entry)
                .expect("producer entry")
                .origin
                .as_ref()
                != Some(producer.producer())
            {
                continue;
            }
            let mut returns = Vec::new();
            for (return_index, returned) in snapshot.edges().iter().enumerate() {
                charge_capture_projection(request)?;
                if returned.kind != IcfgEdgeKind::NormalReturn
                    || returned.origin.as_ref() != Some(producer.producer())
                {
                    continue;
                }
                let source = snapshot
                    .node(returned.source)
                    .expect("factory return source");
                let target = snapshot
                    .node(returned.target)
                    .expect("factory return target");
                if source.point().procedure() == producer.producer_callee()
                    && source.call_context() == producer_context
                    && target.point().procedure() == producer.producer().procedure()
                    && target.call_context() == proof.caller_context().calls()
                {
                    returns.push(IcfgEdgeId::new(
                        u32::try_from(return_index).expect("return edge ID"),
                    ));
                }
            }
            if returns.is_empty() {
                continue;
            }
            for binding in proof.capture_bindings() {
                charge_capture_projection(request)?;
                if !matches!(
                    binding.mode,
                    CaptureMode::MutableCell | CaptureMode::SharedCell
                ) || !matches!(binding.captured, CaptureSource::Location(_))
                {
                    continue;
                }
                let port =
                    ProcedurePortHandle::capture(proof.closure().clone(), binding.destination)
                        .expect("factory capture slot");
                let Some(destination) = plan.carrier_id(&ValueFlowCarrier::Port(port)) else {
                    continue;
                };
                let point = proof
                    .creation()
                    .procedure()
                    .point_handle(binding.point)
                    .expect("factory capture point");
                for rule in plan.local_rules_at(&point) {
                    charge_capture_projection(request)?;
                    if rule.kind != ValueFlowRelationKind::Capture
                        || rule.target != destination
                        || rule.proof != ProofStatus::Proven
                        || rule.completeness != EvidenceCompleteness::Complete
                        || !matches!(
                            plan.carrier(rule.source),
                            Some(ValueFlowCarrier::Location(_))
                        )
                    {
                        continue;
                    }
                    for (source, destination) in
                        capture_carrier_transports(plan, rule.source, destination, request)?
                    {
                        for returned in &returns {
                            charge_capture_projection(request)?;
                            capture_edges
                                .entry(*returned)
                                .or_default()
                                .push((source, destination));
                        }
                        let callback =
                            IcfgEdgeId::new(u32::try_from(index).expect("callback edge ID"));
                        request
                            .budget
                            .charge(SolverWork {
                                callback_rows: 2,
                                ..SolverWork::default()
                            })
                            .map_err(CaptureProjectionError::ExceededBudget)?;
                        capture_edges
                            .entry(*entering)
                            .or_default()
                            .push((destination, destination));
                        capture_edges
                            .entry(callback)
                            .or_default()
                            .push((destination, destination));
                    }
                }
            }
            continue;
        }
        for binding in proof.capture_bindings() {
            charge_capture_projection(request)?;
            if !matches!(
                binding.mode,
                CaptureMode::MutableCell | CaptureMode::SharedCell
            ) || !matches!(binding.captured, CaptureSource::Location(_))
            {
                continue;
            }
            let port = ProcedurePortHandle::capture(proof.closure().clone(), binding.destination)
                .expect("proven capture slot");
            let Some(destination) = plan.carrier_id(&ValueFlowCarrier::Port(port)) else {
                continue;
            };
            let point = proof
                .creation()
                .procedure()
                .point_handle(binding.point)
                .expect("proven capture point");
            for rule in plan.local_rules_at(&point) {
                charge_capture_projection(request)?;
                if rule.kind != ValueFlowRelationKind::Capture
                    || rule.target != destination
                    || !matches!(rule.proof, crate::analyzer::semantic::ProofStatus::Proven)
                    || !matches!(
                        rule.completeness,
                        crate::analyzer::semantic::EvidenceCompleteness::Complete
                    )
                    || !matches!(
                        plan.carrier(rule.source),
                        Some(ValueFlowCarrier::Location(_))
                    )
                {
                    continue;
                }
                for (source, destination) in
                    capture_carrier_transports(plan, rule.source, destination, request)?
                {
                    request
                        .budget
                        .charge(SolverWork {
                            callback_rows: 2,
                            ..SolverWork::default()
                        })
                        .map_err(CaptureProjectionError::ExceededBudget)?;
                    let callback = IcfgEdgeId::new(u32::try_from(index).expect("snapshot edge ID"));
                    capture_edges
                        .entry(callback)
                        .or_default()
                        .push((source, destination));
                    capture_edges
                        .entry(*entering)
                        .or_default()
                        .push((source, source));
                }
            }
        }
    }
    for rows in capture_edges.values_mut() {
        rows.sort_unstable();
        rows.dedup();
    }
    Ok(capture_edges)
}
pub(crate) fn charge_capture_projection(
    request: &mut DataflowRequest<'_>,
) -> Result<(), CaptureProjectionError> {
    if request.cancellation.is_cancelled() {
        return Err(CaptureProjectionError::Cancelled);
    }
    request
        .budget
        .charge(SolverWork {
            callback_rows: 1,
            ..SolverWork::default()
        })
        .map_err(CaptureProjectionError::ExceededBudget)
}

impl DistributiveDataflowProblem for ValueFlowProblem<'_> {
    type Fact = ValueFlowFact;

    fn zero_fact(&self) -> Self::Fact {
        ValueFlowFact::ZERO
    }

    fn resolved_call_to_return(&self) -> bool {
        true
    }

    fn withholds_call_entry(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.plan.withholds_callback_entry(call, callee)
    }

    fn enters_unmodeled_callback(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        callee: &crate::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        self.plan.is_callback_entry(call, callee)
    }

    fn call_replaced_by_model(&self, call: &crate::analyzer::semantic::CallSiteHandle) -> bool {
        self.plan.curated_model_for_call(call).is_some()
    }

    fn call_replaced_by_proven_model(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.plan.curated_model_is_proven_complete(call)
    }

    fn call_replaced_by_closed_call(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        transfers: &crate::analyzer::semantic::icfg::CallTransferSet,
    ) -> bool {
        self.plan
            .closed_call_eligible_for_transfers(call, transfers)
    }

    fn snapshot_has_closed_calls(&self) -> bool {
        self.plan.has_exact_calls()
    }

    fn snapshot_closed_call_eligible(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
        evidence: &crate::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        self.plan.closed_call_eligible_for_snapshot(call, evidence)
    }

    fn snapshot_closed_call_requires_evidence(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> bool {
        self.plan.curated_model_for_call(call).is_none()
            && call
                .procedure()
                .semantics()
                .certified_call(call.id())
                .is_some()
    }

    fn normal_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_live(edge, out, |out| self.flow(edge, fact, out));
    }

    fn call_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_live(edge, out, |out| self.call_transfer(edge, fact, out));
    }

    fn return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_live(edge, out, |out| self.return_transfer(edge, fact, out));
    }

    fn call_to_return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_live(edge, out, |out| self.boundary_transfer(edge, fact, out));
    }

    fn exceptional_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.emit_live(edge, out, |out| self.flow(edge, fact, out));
    }
}

impl ValueFlowProblem<'_> {
    fn flow(
        &self,
        edge: DataflowEdge<'_, ValueFlowFact>,
        fact: ValueFlowFact,
        out: &mut dyn DataflowOutput<ValueFlowFact>,
    ) {
        let mut meetings = Vec::new();
        let mut active = self.apply_point_at(edge.source(), fact, &mut meetings, Some(edge));
        if let crate::analyzer::semantic::IcfgEdgeKind::Intraprocedural(kind) = edge.kind() {
            let kills = self
                .plan
                .edge_kills(edge.source(), edge.target().id(), kind);
            active.retain(|flow| {
                !kills.iter().any(|kill| {
                    // A label narrowing cannot remove the whole provenance fact.
                    !kill.call_to_return
                        && kill.labels.is_none()
                        && kill.carrier == flow.carrier
                        && self
                            .plan
                            .source_list(kill.sources)
                            .binary_search(&flow.source)
                            .is_ok()
                })
            });
        }
        self.emit_all(active, meetings, out);
    }
}

pub fn solve_value_flow_with_summaries<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &ValueFlowPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_value_flow_with_witnesses(
        root,
        provider,
        plan,
        WitnessRetentionLimits::disabled(),
        semantic_budget,
        request,
    )
}

pub fn solve_value_flow_with_witnesses<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    plan: &ValueFlowPlan,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_problem_with_witnesses(
        root,
        provider,
        &ValueFlowProblem::new(plan),
        witness_retention,
        semantic_budget,
        request,
    )
}

/// Solve `liveness`'s plan, dropping facts about local values that no transfer,
/// sink or declared observation reads again. The answers a dense solve gives to
/// those readers are unchanged; other local facts are absent from the result.
pub(crate) fn solve_live_value_flow<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    liveness: &PlanLiveness<'_>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    solve_problem_with_witnesses(
        root,
        provider,
        &ValueFlowProblem::pruned(liveness),
        witness_retention,
        semantic_budget,
        request,
    )
}

fn solve_problem_with_witnesses<Provider>(
    root: &ProcedureHandle,
    provider: &Provider,
    problem: &ValueFlowProblem<'_>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let plan = problem.plan;
    let _selected_operations =
        crate::analyzer::semantic::SelectedOperationScope::new(provider, request.cancellation);
    if root != plan.root() {
        return Err(ValueFlowSolveError::RootMismatch);
    }
    if plan.has_contextual_bindings() {
        return Err(ValueFlowSolveError::CallContextRequired);
    }
    let result = solve_with_summaries(
        SummarySolveInput::new(root, &[]).with_witness_retention(witness_retention),
        provider,
        problem,
        semantic_budget,
        request,
    )?;
    ValueFlowSummaryResult::from_result(plan, result)
}

/// Execute query-local summaries with capture associations from this exact
/// frozen input. Snapshot edge IDs are discarded before summary evaluation.
pub fn solve_value_flow_summaries_on_snapshot<Provider>(
    provider: &Provider,
    plan: &ValueFlowPlan,
    input: crate::dataflow::IcfgSolveInput<'_>,
    limits: OracleLimits,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let _selected_operations =
        crate::analyzer::semantic::SelectedOperationScope::new(provider, request.cancellation);
    let producer_meter =
        brokk_bifrost_core::analyzer::carried_context::current_rust_producer_meter()
            .unwrap_or_else(|| {
                std::sync::Arc::new(
                    brokk_bifrost_core::analyzer::carried_context::RustProducerMeter::new(),
                )
            });
    let _producer_work = producer_meter.install();
    let producer_before = producer_meter.performed();
    let admission_before = producer_meter.admission_performed();
    let initial_work = request.budget.used();
    let snapshot = input.snapshot();
    let mut problem = ValueFlowProblem::for_snapshot(plan, snapshot, request)?;
    let projected = problem
        .snapshot
        .take()
        .expect("validated snapshot projection")
        .capture_edges;
    let mut captures = SummaryCaptureAssociations::default();
    for (id, rows) in projected {
        charge_capture_projection(request)?;
        let edge = snapshot.edge(id).expect("projected snapshot edge");
        let source = snapshot.node(edge.source).expect("projected source");
        let target = snapshot.node(edge.target).expect("projected target");
        let caller = if edge.kind == IcfgEdgeKind::NormalReturn {
            target
        } else {
            source
        };
        let callee = if edge.kind == IcfgEdgeKind::NormalReturn {
            source
        } else {
            target
        };
        let context = OracleCallContext::bounded(caller.call_context().to_vec(), limits);
        if context.was_truncated() || callee.call_context().len() > limits.call_context_depth() {
            continue;
        }
        request
            .budget
            .charge(SolverWork {
                callback_rows: context.calls().len() + rows.len(),
                ..SolverWork::default()
            })
            .map_err(CaptureProjectionError::ExceededBudget)?;
        captures
            .entry((
                edge.origin.clone().expect("projected call origin"),
                edge.kind,
            ))
            .or_default()
            .entry(callee.point().procedure().clone())
            .or_default()
            .entry(context)
            .or_default()
            .extend(rows);
    }
    for targets in captures.values_mut() {
        for contexts in targets.values_mut() {
            for rows in contexts.values_mut() {
                rows.sort_unstable();
                rows.dedup();
            }
        }
    }
    problem.summary_captures = Some(captures);
    let replay = crate::dataflow::SnapshotReplayProvider::new(provider, input);
    let mut result = solve_with_summaries(
        SummarySolveInput::new(plan.root(), &[])
            .with_call_context(limits)
            .with_witness_retention(witness_retention),
        &replay,
        &problem,
        semantic_budget,
        request,
    )?;
    result.set_query_work(request.budget.used().saturating_sub(initial_work));
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "value_flow.producer_work root={} work={:?} admission={:?}",
            plan.root().id(),
            producer_meter.performed().saturating_sub(producer_before),
            producer_meter
                .admission_performed()
                .saturating_sub(admission_before),
        )
    });
    ValueFlowSummaryResult::from_result(plan, result)
}

pub(crate) fn solve_value_flow_with_reusable_summaries<Provider, Reusable>(
    root: &ProcedureHandle,
    provider: &Provider,
    reusable: &mut Reusable,
    liveness: &PlanLiveness<'_>,
    witness_retention: WitnessRetentionLimits,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<ValueFlowFact> + ?Sized,
{
    let plan = liveness.plan();
    if root != plan.root() {
        return Err(ValueFlowSolveError::RootMismatch);
    }
    if plan.has_contextual_bindings() {
        return Err(ValueFlowSolveError::CallContextRequired);
    }
    let problem = ValueFlowProblem::pruned(liveness);
    let result = solve_with_reusable_root_and_end_summaries(
        SummarySolveInput::new(root, &[]).with_witness_retention(witness_retention),
        provider,
        &problem,
        reusable,
        semantic_budget,
        request,
    )?;
    ValueFlowSummaryResult::from_result(plan, result)
}

/// Solve one procedure already present in `plan` from one exact entry fact.
///
/// This is the maintenance counterpart to the ordinary root solve. It reuses
/// the immutable plan and its validated call bindings, but roots tabulation at
/// a demanded procedure entry so an incremental summary coordinator can
/// refresh that relation without solving an unrelated caller. The summary
/// kernel always includes its distinguished zero entry; a nonzero
/// `entry_fact` is the only additional entry relation. Witness retention is
/// deliberately disabled because persisted class-set summaries retain the
/// normalized relation rather than witness fragments.
pub(crate) fn solve_value_flow_entry_with_reusable_summaries<Provider, Reusable>(
    procedure: &ProcedureHandle,
    entry_fact: ValueFlowFact,
    provider: &Provider,
    reusable: &mut Reusable,
    liveness: &PlanLiveness<'_>,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<ValueFlowSummaryResult, ValueFlowSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<ValueFlowFact> + ?Sized,
{
    let plan = liveness.plan();
    if procedure != plan.root() && !plan.has_snapshot(procedure) {
        return Err(ValueFlowSolveError::RootMismatch);
    }
    if plan.has_contextual_bindings() {
        return Err(ValueFlowSolveError::CallContextRequired);
    }
    let problem = ValueFlowProblem::pruned(liveness);
    let explicit_entry = (entry_fact != ValueFlowFact::zero()).then_some(entry_fact);
    let result = solve_with_reusable_end_summaries(
        SummarySolveInput::new(procedure, explicit_entry.as_slice()),
        provider,
        &problem,
        reusable,
        semantic_budget,
        request,
    )?;
    ValueFlowSummaryResult::from_result(plan, result)
}

pub use brokk_bifrost_flow_api::value_flow::solve_error::ValueFlowSolveError;

/// Whether a point-local rule replaces, rather than joins, the facts at its
/// target carrier. The rule is defined once in
/// `brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules`.
pub(crate) fn kills_target(rule: &super::plan::LocalRuleView) -> bool {
    brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::kills_target(
        rule.kind,
        rule.source != rule.target,
        rule.strong_update,
        rule.direct_cell_overwrite,
    ) && !rule.joins_same_event_alternative
}

/// Whether a by-value relation consumes the value held by its source. The rule
/// is defined once in
/// `brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules`.
pub(crate) fn invalidates_source(rule: &super::plan::LocalRuleView) -> bool {
    brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::invalidates_source(
        rule.transfer,
    )
}

pub(super) fn quality_uncertainty(
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> ValueFlowUncertainty {
    if matches!(proof, ProofStatus::Proven)
        && matches!(completeness, EvidenceCompleteness::Complete)
    {
        ValueFlowUncertainty::empty()
    } else {
        ValueFlowUncertainty::empty().with_semantic()
    }
}

impl From<CaptureProjectionError> for ValueFlowSolveError {
    fn from(error: CaptureProjectionError) -> Self {
        match error {
            CaptureProjectionError::Cancelled => Self::CaptureProjectionCancelled,
            CaptureProjectionError::ExceededBudget(error) => {
                Self::CaptureProjectionBudgetExceeded(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        CancellationToken, EvidenceCompleteness, MoveInvalidation, SemanticRequest,
        SemanticValueKind, TransferKind, TransferOperation, ValueTransfer,
    };
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::{
        ValueFlowCarrier, ValueFlowEventKey, ValueFlowEventKind, ValueFlowObservationPhase,
        ValueFlowSourceSpec,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn carrier(index: usize) -> ValueFlowCarrierId {
        ValueFlowCarrierId::try_from_index(index).expect("carrier id")
    }

    fn active_at(index: usize) -> ActiveFlow {
        ActiveFlow {
            source: ValueFlowSourceId::try_from_index(0).expect("source id"),
            carrier: carrier(index),
            uncertainty: ValueFlowUncertainty::empty(),
        }
    }

    fn transfer_rule(kind: TransferKind) -> super::super::plan::LocalRuleView {
        super::super::plan::LocalRuleView {
            event_index: 0,
            source: carrier(0),
            target: carrier(1),
            kind: ValueFlowRelationKind::Assignment,
            transfer: Some(ValueTransfer {
                kind,
                operation: TransferOperation::None,
            }),
            complete: true,
            policy_local: false,
            strong_update: false,
            direct_cell_overwrite: false,
            joins_same_event_alternative: false,
        }
    }

    #[test]
    fn copy_preserves_source_while_move_invalidates_it_after_generation() {
        let mut copied = HashSet::from([active_at(0)]);
        apply_local_rule(&mut copied, transfer_rule(TransferKind::Copy));
        assert_eq!(
            copied
                .iter()
                .map(|flow| flow.carrier.get())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([0, 1])
        );

        let mut moved = HashSet::from([active_at(0)]);
        apply_local_rule(
            &mut moved,
            transfer_rule(TransferKind::Move {
                invalidation: MoveInvalidation::Invalidated,
            }),
        );
        assert_eq!(
            moved
                .iter()
                .map(|flow| flow.carrier.get())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([1])
        );

        let mut later_use = transfer_rule(TransferKind::Copy);
        later_use.target = carrier(2);
        apply_local_rule(&mut moved, later_use);
        assert_eq!(
            moved
                .iter()
                .map(|flow| flow.carrier.get())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([1]),
            "a later read of the invalidated source must not regenerate flow"
        );

        let mut unknown_move = HashSet::from([active_at(0)]);
        apply_local_rule(
            &mut unknown_move,
            transfer_rule(TransferKind::Move {
                invalidation: MoveInvalidation::Unknown,
            }),
        );
        assert_eq!(
            unknown_move
                .iter()
                .map(|flow| flow.carrier.get())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([0, 1]),
            "an unknown invalidation cannot prove the source value was killed"
        );
    }

    #[test]
    #[hardwon(
        "#3131: A conditional unknown source activates only when its exact trigger source reaches the same carrier and keeps that source's uncertainty."
    )]
    fn conditional_source_requires_matching_source_on_same_carrier() {
        let matching = ActiveFlow {
            source: ValueFlowSourceId::try_from_index(1).expect("source id"),
            carrier: carrier(0),
            uncertainty: ValueFlowUncertainty::empty().with_semantic(),
        };
        let unrelated_source = ActiveFlow {
            source: ValueFlowSourceId::try_from_index(2).expect("source id"),
            ..matching
        };
        let unrelated_carrier = ActiveFlow {
            carrier: carrier(3),
            ..matching
        };
        let active = [matching, unrelated_source, unrelated_carrier];
        let generated = conditional_source_flows(
            ValueFlowSourceId::try_from_index(4).expect("source id"),
            carrier(0),
            &[ValueFlowSourceId::try_from_index(1).expect("source id")],
            active,
            &ProofStatus::Proven,
            &EvidenceCompleteness::Complete,
        );
        assert_eq!(generated.len(), 1);
        assert_eq!(generated[0].source.get(), 4);
        assert_eq!(generated[0].carrier.get(), 0);
        assert_eq!(generated[0].uncertainty, matching.uncertainty);
    }

    #[test]
    fn conditional_sources_are_forward_only_and_never_zero_seeded() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(value string) string { return value }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = crate::analyzer::semantic::SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture declares run");
        // The conditional sources ride a carrier other than the parameter's
        // port. A formal's only carrier is its port, so this is a value that is
        // not a formal.
        let local = root
            .semantics()
            .values()
            .iter()
            .find(|value| {
                !matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                )
            })
            .expect("fixture has a value that is not a formal")
            .id;
        let value_carrier = ValueFlowCarrier::for_value(
            root.value_handle(local).expect("local value remains live"),
        );
        let other_carrier = ValueFlowCarrier::Port(
            crate::analyzer::semantic::ProcedurePortHandle::parameter(root.clone(), 0)
                .expect("parameter port remains live"),
        );
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry point remains live");
        let exit = root
            .point_handle(root.semantics().normal_exit_point())
            .expect("normal exit remains live");
        let trigger_key = ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source)
            .expect("trigger key");
        let unrelated_key = ValueFlowEventKey::at_point(&entry, 1, ValueFlowEventKind::Source)
            .expect("unrelated key");
        let before_key = ValueFlowEventKey::at_point(&exit, 2, ValueFlowEventKind::Source)
            .expect("before-effects key");
        let after_key = ValueFlowEventKey::at_point(&exit, 3, ValueFlowEventKind::Source)
            .expect("after-effects key");
        let trigger = ValueFlowSourceSpec::new(
            trigger_key.clone(),
            entry.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            value_carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let unrelated = ValueFlowSourceSpec::new(
            unrelated_key.clone(),
            entry,
            ValueFlowObservationPhase::BeforeEffects,
            other_carrier,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let mut sources = super::super::ValueFlowSources::from(vec![unrelated, trigger]);
        let trigger_id = sources.id_for_key(&trigger_key).expect("seeded trigger");
        let triggers = sources.intern_list(vec![trigger_id]);
        let before = ValueFlowSourceSpec::new(
            before_key,
            exit.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            value_carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        )
        .when_sources_reach(triggers);
        let after = ValueFlowSourceSpec::new(
            after_key,
            exit.clone(),
            ValueFlowObservationPhase::AfterEffects,
            value_carrier,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        )
        .when_sources_reach(triggers);
        sources.push(before);
        sources.push(after);
        let plan = ValueFlowPlan::try_new(root, Vec::new(), Vec::new(), sources, Vec::new())
            .expect("conditional source plan");
        let problem = ValueFlowProblem::new(&plan);
        let before_id = plan
            .sources()
            .find(|(_, spec)| {
                spec.phase() == ValueFlowObservationPhase::BeforeEffects
                    && spec.activation_triggers().is_some()
            })
            .map(|(id, _)| id)
            .expect("before conditional source");
        let after_id = plan
            .sources()
            .find(|(_, spec)| {
                spec.phase() == ValueFlowObservationPhase::AfterEffects
                    && spec.activation_triggers().is_some()
            })
            .map(|(id, _)| id)
            .expect("after conditional source");
        let trigger_id = plan
            .source_id_for_key(&trigger_key)
            .expect("trigger source");
        let unrelated_id = plan
            .source_id_for_key(&unrelated_key)
            .expect("unrelated source");
        let value_carrier_id = plan
            .carrier_id_for_key(
                &ValueFlowCarrier::for_value(
                    plan.root()
                        .value_handle(local)
                        .expect("local value remains live"),
                )
                .stable_key()
                .expect("value carrier key"),
            )
            .expect("value carrier id");
        let unrelated_carrier_id = plan
            .carrier_id_for_key(
                &ValueFlowCarrier::Port(
                    crate::analyzer::semantic::ProcedurePortHandle::parameter(
                        plan.root().clone(),
                        0,
                    )
                    .expect("parameter port remains live"),
                )
                .stable_key()
                .expect("port carrier key"),
            )
            .expect("port carrier id");
        assert!(
            plan.has_edge_kills(),
            "conditional plans require forward solving"
        );
        let zero = problem.apply_point(&exit, ValueFlowFact::ZERO, &mut Vec::new());
        assert!(
            zero.iter()
                .all(|flow| flow.source != before_id && flow.source != after_id)
        );
        let unmatched = problem.apply_point(
            &plan
                .root()
                .point_handle(plan.root().semantics().normal_exit_point())
                .expect("normal exit remains live"),
            ValueFlowFact::carrier_fact(
                unrelated_id,
                unrelated_carrier_id,
                ValueFlowUncertainty::empty(),
            ),
            &mut Vec::new(),
        );
        assert!(
            unmatched
                .iter()
                .all(|flow| flow.source != before_id && flow.source != after_id)
        );
        let mut meetings = Vec::new();
        let matched = problem.apply_point(
            &plan
                .root()
                .point_handle(plan.root().semantics().normal_exit_point())
                .expect("normal exit remains live"),
            ValueFlowFact::carrier_fact(
                trigger_id,
                value_carrier_id,
                ValueFlowUncertainty::empty(),
            ),
            &mut meetings,
        );
        assert!(matched.iter().any(|flow| flow.source == before_id));
        assert!(matched.iter().any(|flow| flow.source == after_id));
    }
}

// Synthetic call-owned resolver and selected model. The model deliberately
// collapses receiver to result, so the two source identities distinguish it
// from the exact slot-to-result transfer.
#[cfg(test)]
mod closed_call_selected_model_tests {
    use crate::analyzer::semantic::icfg::{CallBoundary, CallToReturnModel, CallTransferSet};
    use crate::analyzer::semantic::oracle::value_flow::ClosedCallSlots;
    use crate::analyzer::semantic::*;
    use crate::analyzer::semantic_model::{
        SemanticModelActivationEvidence, UnmaterializedExternalSummaryCallShapeBinding,
    };
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::dataflow::*;
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::*;
    use brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryShapeAuthority;

    struct Injected<'a> {
        inner: WorkspaceIcfgProvider<'a>,
        call: CallSiteHandle,
        boundary: DispatchBoundary,
        case: &'static str,
    }
    impl DispatchOracle for Injected<'_> {
        fn resolve_call(
            &self,
            call: &CallSiteHandle,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<DispatchResult>, SemanticProviderError> {
            self.inner.resolve_call(call, request)
        }
    }
    impl IcfgProvider for Injected<'_> {
        fn memo_attribution(&self) -> crate::analyzer::workspace_authority::OwnedMemoCapability {
            self.inner.memo_attribution()
        }
        fn call_transfers(
            &self,
            caller: &ProcedureHandle,
            id: CallSiteId,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<CallTransferSet>, SemanticProviderError> {
            if caller == self.call.procedure() && id == self.call.id() {
                let set = CallTransferSet {
                    caller_conversion_may_run_user_code: false,
                    caller_evaluation: if self.case == "unresolved-gap" {
                        CallEvaluationStatus::Incomplete
                    } else {
                        CallEvaluationStatus::Complete
                    },
                    transfers: Box::default(),
                    boundaries: vec![CallBoundary {
                        origin: self.call.clone(),
                        dispatch: self.boundary.clone(),
                        model: CallToReturnModel::NormalAndExceptional,
                    }]
                    .into_boxed_slice(),
                    coverage: CandidateCoverage::Exhaustive,
                    family: None,
                    family_inputs: None,
                };
                return Ok(match self.case {
                    "unresolved-budget" | "named-budget" => SemanticOutcome::ExceededBudget {
                        partial: Some(set),
                        exceeded: crate::test_support::procedure_budget_error(1, 2),
                        work: SemanticWork::default(),
                    },
                    "unresolved-gap" => SemanticOutcome::Unproven {
                        partial: set,
                        work: SemanticWork::default(),
                    },
                    "unresolved-only" => SemanticOutcome::Unknown {
                        partial: Some(set),
                        work: SemanticWork::default(),
                    },
                    _ => SemanticOutcome::Complete {
                        value: set,
                        work: SemanticWork::default(),
                    },
                });
            }
            self.inner.call_transfers(caller, id, request)
        }
        fn snapshot(
            &self,
            root: &ProcedureHandle,
            limits: IcfgSnapshotLimits,
            request: &mut SemanticRequest<'_>,
        ) -> Result<SemanticOutcome<IcfgSnapshot>, SemanticProviderError> {
            self.inner.snapshot(root, limits, request)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16963: exact calls replace only the selected coarse summary"
    )]
    fn selected_summary_yields_to_certified_call_in_actual_icfg_solve() {
        run_selected_summary_cases(&[
            "ordinary",
            "exact",
            "unproven",
            "changed-shape",
            "unresolved-only",
            "unresolved-gap",
            "unresolved-budget",
        ]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16963: projected result demands cannot be closed by scalar list transfers"
    )]
    fn selected_summary_projected_result_refuses_or_remains_incomplete() {
        run_selected_summary_cases(&[
            "projected-summary",
            "ordinary-projected-summary",
            "projected-demand",
        ]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16963: a complete external model cannot close a caller budget stop"
    )]
    fn selected_summary_does_not_erase_caller_budget_refusal() {
        run_selected_summary_cases(&["named-budget"]);
    }

    fn run_selected_summary_cases(cases: &[&'static str]) {
        for (argument, case) in ["0", ""]
            .into_iter()
            .flat_map(|argument| cases.iter().copied().map(move |case| (argument, case)))
        {
            let exact = !matches!(case, "ordinary" | "ordinary-projected-summary");
            let source = if exact {
                let output = if case == "projected-demand" {
                    "result.field"
                } else {
                    "result"
                };
                format!(
                    "def run(param):\n    values = ['clean', param]\n    result = values.pop({argument})\n    return {output}\n"
                )
            } else {
                format!(
                    "def run(values):\n    result = values.pop({argument})\n    return result\n"
                )
            };
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut semantic_budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("app.py"),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let row = artifact
                .procedures()
                .iter()
                .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
                .unwrap();
            let root = artifact.procedure_handle(row.id()).unwrap();
            let site = root.semantics().call_sites().first().unwrap();
            assert_eq!(root.semantics().certified_call(site.id).is_some(), exact);
            let call = root.call_site_handle(site.id).unwrap();
            let point = root.point_handle(site.point).unwrap();
            let normal = root
                .point_handle(site.normal_continuation.target().unwrap())
                .unwrap();
            let receiver =
                ValueFlowCarrier::for_value(root.value_handle(site.receiver.unwrap()).unwrap());
            let result =
                ValueFlowCarrier::for_value(root.value_handle(site.result.unwrap()).unwrap());
            let outcome = workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &root,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap();
            let status = SemanticInputStatus::from_outcome(&outcome);
            let snapshot = outcome.available_value().unwrap().clone();
            let mut sources =
                vec![ValueFlowSourceSpec::at_point(&point, 0, receiver.clone()).unwrap()];
            let slot = if exact {
                let Some(ClosedCallSlots::Available(slots)) = snapshot.closed_call_slots(site.id)
                else {
                    panic!("certified cells absent")
                };
                let removed = u32::from(argument.is_empty());
                let location = slots
                    .iter()
                    .find(|(index, _)| *index == removed)
                    .unwrap()
                    .1
                    .clone();
                let slot = ValueFlowCarrier::from(&ValueFlowEndpoint::Location(Box::new(location)));
                sources.push(ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, 1, ValueFlowEventKind::Source).unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    slot.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
                Some(slot)
            } else {
                None
            };
            let path = vec![PatternProjectionStep::Named("field".into())].into_boxed_slice();
            let (sink_point, sink_carrier) = if case == "projected-demand" {
                let relation = snapshot.relations().iter().find(|relation| {
                    matches!(relation.kind, ValueFlowRelationKind::MemoryLoad)
                        && matches!(&relation.source, ValueFlowEndpoint::Location(location) if location.path().selectors().iter().any(|selector| matches!(selector, AccessSelector::Field(_))))
                }).expect("product Python field load");
                (
                    relation.point.clone(),
                    ValueFlowCarrier::from(&relation.source),
                )
            } else {
                (normal, result)
            };
            let sink = ValueFlowSinkSpec::at_point(&sink_point, 0, sink_carrier).unwrap();
            let evidence = SemanticModelActivationEvidence {
                authored_block: None,
                language: "python".into(),
                ecosystem: "python".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts: Vec::new(),
                production_input_digest: None,
            };
            let target = UnmaterializedExternalTarget::new_modeled(
                "builtins.list",
                "pop",
                SemanticLanguage::Standard(Language::Python),
                u32::try_from(site.arguments.len()).unwrap(),
                true,
            )
            .unwrap()
            .with_python_formal_shape_for_test(evidence, 1, 0)
            .with_python_mapping_for_test(Some(
                (0..u32::try_from(site.arguments.len()).unwrap()).collect(),
            ))
            .with_call_arguments(site.arguments.as_ref());
            let kind = DispatchBoundaryKind::External(Some(target.locator().clone()));
            let provenance = OracleRelationArena::new(
                OracleRelationOwner::Dispatch(call.clone()),
                vec![
                    OracleRelationRecord::dispatch_boundary(
                        kind.clone(),
                        [root.evidence_handle(site.evidence).unwrap()],
                        OracleLimits::default(),
                    )
                    .unwrap(),
                ],
                OracleLimits::default(),
            )
            .unwrap()
            .handle(OracleRelationId::new(0))
            .unwrap();
            let boundary = DispatchBoundary {
                kind: kind.clone(),
                executed_external_target: None,
                from_import_boundary: false,
                external_callee_identity: None,
                exact_external_target: None,
                unmaterialized_external_target: Some(target.clone()),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                partial_cause: None,
                provenance: vec![provenance].into_boxed_slice(),
            };
            let origin = ExternalSummaryOrigin::new(
                ExternalSummaryModelId::new("test.pop").unwrap(),
                ExternalSummaryContentHash::hash_bytes(b"pop"),
                1,
                true,
            )
            .unwrap();
            let formal_locator = target.formal_summary_locator(1);
            let internal = ExternalSummaryTarget::internal_summary_locator(
                &formal_locator,
                origin.model().as_str(),
            )
            .unwrap();
            let root_key = root.artifact().key();
            let artifact_key = SemanticArtifactKey::new(
                internal.mount(),
                internal.path().clone(),
                internal.language(),
                root_key.revision(),
                root_key.adapter().clone(),
                root_key.ir_version(),
                root_key.configuration(),
                root_key.dependencies(),
            );
            let schema = SummarySchemaVersion::CURRENT;
            let semantics = SummarySemanticsVersion::hash_bytes(b"test");
            let context = SummaryContextKey::hash_bytes(b"test");
            let behavior = SummaryBehaviorKey::hash_bytes(b"test");
            let identity = ProcedureSummaryIdentity::new(
                artifact_key,
                internal.declaration().clone(),
                schema,
                semantics,
                context,
                behavior,
                SummaryOrigin::External(origin.clone()),
            );
            let transfer = SummaryTransfer::try_new(
                SummaryPort::Receiver,
                SummaryExit::try_new(
                    SummaryExitKind::Normal,
                    SummaryPort::NormalReturn.projected(
                        matches!(case, "projected-summary" | "ordinary-projected-summary")
                            .then_some(&path),
                    ),
                )
                .unwrap(),
                SummaryEvidence::proven_complete(),
            )
            .unwrap();
            let coverage = [SummaryDimension::ValueTransfer, SummaryDimension::Effect]
                .into_iter()
                .map(|dimension| {
                    SummaryDimensionClaim::new(dimension, SummaryDimensionStatus::Complete).unwrap()
                })
                .collect();
            let summary = SemanticProcedureSummary::try_new_with_coverage(
                ProcedureSummaryKey::try_new(identity, &[], None).unwrap(),
                vec![transfer],
                vec![],
                vec![],
                SummaryCompleteness::Complete,
                coverage,
            )
            .unwrap();
            let binding = UnmaterializedExternalSummaryCallShapeBinding {
                actual_locator: target.locator().clone(),
                formal_locator,
                actual_to_formal: Some((0..u32::try_from(site.arguments.len()).unwrap()).collect()),
                receiver_binds_first_formal: false,
                model_id: origin.model().as_str().into(),
                content: origin.content().digest(),
                contract_version: 1,
                covers_overrides: true,
                possible_runtime_target: false,
            };
            let compatibility = ExternalSummaryCompatibilityKey::new(
                schema,
                semantics,
                context,
                behavior,
                root_key.dependencies(),
                UnmodeledCallBehavior::RequireModel,
            );
            let models =
                ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                    vec![],
                    vec![summary],
                    vec![brokk_bifrost_flow_api::dataflow::reusable_summary::CallAuthorizedUnmaterializedSummaryBinding::for_call(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, binding)],
                    compatibility,
                )
                .unwrap();
            assert_eq!(
                models
                    .summary_for_call_boundary(&call, &kind)
                    .unwrap()
                    .1
                    .authority,
                ExternalSummaryShapeAuthority::ResolverValidated
            );
            let boundary = if case.starts_with("unresolved-") {
                let kind = DispatchBoundaryKind::Unresolved;
                let provenance = OracleRelationArena::new(
                    OracleRelationOwner::Dispatch(call.clone()),
                    vec![
                        OracleRelationRecord::dispatch_boundary(
                            kind.clone(),
                            [root.evidence_handle(site.evidence).unwrap()],
                            OracleLimits::default(),
                        )
                        .unwrap(),
                    ],
                    OracleLimits::default(),
                )
                .unwrap()
                .handle(OracleRelationId::new(0))
                .unwrap();
                DispatchBoundary {
                    kind,
                    unmaterialized_external_target: None,
                    provenance: vec![provenance].into_boxed_slice(),
                    ..boundary
                }
            } else {
                boundary
            };
            let plan = ValueFlowPlan::with_external_summary_inputs(
                root.clone(),
                vec![ValueFlowInput::new(snapshot, status)],
                vec![],
                sources,
                vec![sink],
                vec![],
                UnmodeledCallBehavior::RequireModel,
                vec![],
                models,
                std::slice::from_ref(&boundary),
                Vec::new(),
            );
            if matches!(case, "projected-summary" | "ordinary-projected-summary") {
                assert!(
                    matches!(plan, Err(ValueFlowPlanError::InvalidSummaryLocationPort)),
                    "Python cannot represent this selected result-field projection"
                );
                continue;
            }
            let plan = plan.unwrap();
            let receiver_source = plan
                .sources()
                .find(|(_, spec)| spec.carrier() == &receiver)
                .unwrap()
                .0;
            let slot_source = slot.as_ref().map(|slot| {
                plan.sources()
                    .find(|(_, spec)| spec.carrier() == slot)
                    .unwrap()
                    .0
            });
            let mut actual_boundary = boundary;
            if case == "unproven" {
                actual_boundary.proof = ProofStatus::Unproven("test unresolved target".into());
            }
            if case == "changed-shape" {
                actual_boundary
                    .unmaterialized_external_target
                    .as_mut()
                    .unwrap()
                    .resolver_owned_call_shape = false;
            }
            let provider = Injected {
                inner: workspace.icfg_provider(),
                call,
                boundary: actual_boundary,
                case,
            };
            let mut solver_budget = SolverBudget::default();
            let solved = solve_value_flow_with_summaries(
                &root,
                &provider,
                &plan,
                &mut semantic_budget,
                &mut DataflowRequest::new(&mut solver_budget, &cancellation),
            )
            .unwrap();
            let found = |id| {
                solved
                    .meetings()
                    .iter()
                    .any(|meeting| meeting.source() == id)
            };
            if matches!(
                case,
                "unresolved-gap" | "unresolved-budget" | "named-budget"
            ) {
                assert!(
                    !solved.is_complete(),
                    "caller evaluation refusal remains incomplete"
                );
            }
            if case == "named-budget" {
                assert!(
                    !plan.execution_result_complete_accepting_authored_summaries(solved.result()),
                    "an ordinary complete model must not erase the caller's budget refusal"
                );
            }
            if case == "projected-demand" {
                assert!(
                    !solved.is_complete(),
                    "scalar summary must not close an unsupported return-field demand"
                );
            }
            assert_eq!(
                found(receiver_source),
                matches!(
                    case,
                    "ordinary"
                        | "unproven"
                        | "changed-shape"
                        | "projected-summary"
                        | "named-budget"
                ),
                "coarse receiver-to-result is replaced only at the exact call"
            );
            if let Some(slot_source) = slot_source {
                assert_eq!(
                    found(slot_source),
                    matches!(case, "exact" | "unresolved-only"),
                    "only the admissible certificate transfers the slot"
                );
            }
        }
    }
}

#[cfg(test)]
mod call_to_return_kill_regression {
    use super::*;
    use crate::analyzer::semantic::{CancellationToken, ControlEdgeKind, SemanticRequest};
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::{
        ValueFlowEdgeKillSpec, ValueFlowEventKey, ValueFlowEventKind, ValueFlowObservationPhase,
        ValueFlowSourceSpec, ValueFlowSources,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#13791: ordinary edge kills must not kill call-to-return flows")]
    fn unmarked_kill_does_not_apply_on_call_to_return() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(value string) string { return value }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &CancellationToken::default()),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .clone();
        let root = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let control = root
            .semantics()
            .control_edges()
            .iter()
            .find(|e| e.kind == ControlEdgeKind::Normal)
            .unwrap();
        let point = root.point_handle(control.source_point).unwrap();
        let target = root.point_handle(control.target_point).unwrap();
        let carrier =
            ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
        let key = ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap();
        let spec = ValueFlowSourceSpec::new(
            key.clone(),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let mut sources = ValueFlowSources::from(vec![spec]);
        let id = sources.id_for_key(&key).unwrap();
        let list = sources.intern_list(vec![id]);
        let kill = ValueFlowEdgeKillSpec {
            call_to_return: false,
            point: point.clone(),
            target: target.id(),
            kind: ControlEdgeKind::Normal,
            carrier: carrier.clone(),
            sources: list,
            labels: None,
        };
        let plan = ValueFlowPlan::try_new_with_edge_kills(
            root,
            Vec::new(),
            Vec::new(),
            sources,
            Vec::new(),
            vec![kill],
        )
        .unwrap();
        assert_eq!(
            plan.edge_kills(&point, target.id(), ControlEdgeKind::Normal)
                .len(),
            1
        );
        let id = plan.source_id_for_key(&key).unwrap();
        let carrier_id = plan
            .carrier_id_for_key(&carrier.stable_key().unwrap())
            .unwrap();
        let fact = ValueFlowFact::carrier_fact(id, carrier_id, ValueFlowUncertainty::empty());
        struct Output(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Output {
            fn emit(&mut self, value: ValueFlowFact) -> bool {
                self.0.push(value);
                true
            }
        }
        let mut out = Output(Vec::new());
        let edge = DataflowEdge::new(
            IcfgEdgeKind::CallToNormalContinuation,
            None,
            &point,
            &target,
            &ProofStatus::Proven,
            &EvidenceCompleteness::Complete,
        );
        ValueFlowProblem::new(&plan).boundary_transfer(edge, fact, &mut out);
        assert!(
            out.0.contains(&fact),
            "unmarked kill must leave the fact live"
        );
    }
}
