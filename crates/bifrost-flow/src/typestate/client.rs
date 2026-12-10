use std::collections::BTreeSet;

use crate::analyzer::semantic::{
    EvidenceCompleteness, IcfgEdgeKind, IcfgProvider, IcfgSnapshot, IcfgSnapshotLimits,
    ProcedureHandle, ProofStatus, SemanticBudget, SemanticWork,
};
use crate::dataflow::{
    BackwardDistributiveDataflowProblem, BackwardSnapshotDemand, BackwardSnapshotProblem,
    DataflowDirectionCapabilities, DataflowDirectionPlan, DataflowDirectionPlanningError,
    DataflowDirectionRequirements, DataflowEdge, DataflowOutput, DataflowRequest,
    DistributiveDataflowProblem, IcfgSolveInput, NoReusableSummaries, ReusableSummaryProvider,
    SummaryPointSeed, SummarySolveInput, WitnessRetentionLimits, acquire_backward_snapshot,
    plan_snapshot_dataflow_direction, snapshot_node_ids_for_points,
    solve_backward_demands_on_snapshot, solve_with_reusable_end_summaries,
};

pub(super) mod compose_labels;

use super::{
    BoundTypestateEvent, BoundTypestateTerminal, CompiledProtocol, CoverageCandidatePhase,
    DirectScalarSource, ProtocolAnalysisMode, ProtocolEventId, ProtocolEventOccurrence,
    ProtocolObservationPhase, ProtocolStateKey, ProtocolTerminalObservationSpec,
    ProtocolUncertaintyCause, ProtocolUncertaintyResolution, ProtocolUnmatchedEventBehavior,
    TypestateBindingPlan, TypestateBindingQuality, TypestateEventBindingId,
    TypestateEventCondition, TypestateSubjectId, TypestateSubjectKey, TypestateTerminalBindingId,
    direct_scalar_source,
};

use brokk_bifrost_flow_api::typestate::fact::{coverage_arm, coverage_refuses_at_arm};

pub use brokk_bifrost_flow_api::typestate::fact::{
    MAX_TYPESTATE_CALLBACK_EXPANSIONS, MAX_TYPESTATE_CALLBACK_FACTS, TypestateBackwardDemand,
    TypestateBackwardResult, TypestateBackwardSolveError, TypestateFact, TypestateFactKind,
    TypestateFlowProblemError, TypestateSolveError, TypestateSummaryResult, TypestateUncertainty,
    TypestateUncertaintySet, TypestateViolation,
};

const MAX_TYPESTATE_RETAINED_WITNESS_RELATIONS: usize = 65_536;
const MAX_TYPESTATE_RETAINED_WITNESS_BYTES: usize = 64 * 1024 * 1024;

/// Plan a typestate query against one already materialized ICFG snapshot.
///
/// Initial-seed binding sites provide forward endpoints, while demanded
/// observations provide backward endpoints. The planner counts the unique
/// snapshot nodes and edges reachable from those endpoints and uses the
/// binding rows as a conservative transfer fan-out estimate. No semantic
/// provider or solver is invoked here, so a caller can reuse the same
/// immutable snapshot for the selected solve without rebuilding it.
///
/// `requirements` remains explicit because typestate has two distinct query
/// families: bounded snapshot propagation can use the finite backward
/// preimage solver, while reusable summaries and normalized witnesses remain
/// forward-only. The adapter supplies the bounded-snapshot and complete
/// reverse-semantics requirements unconditionally, and derives capabilities
/// from the engine's current support plus typestate's exact finite preimage
/// implementation. Passing output requirements through the generic planner
/// preserves typed unsupported-direction errors instead of silently claiming
/// an unavailable backward result.
pub fn plan_typestate_query(
    request: &DataflowRequest<'_>,
    snapshot: &IcfgSnapshot,
    bindings: &TypestateBindingPlan,
    demands: &[TypestateBackwardDemand],
    requirements: DataflowDirectionRequirements,
) -> Result<DataflowDirectionPlan, DataflowDirectionPlanningError> {
    let forward_seed_points = bindings
        .initial_seeds()
        .iter()
        .filter_map(|binding| binding.site().program_point_handle())
        .collect::<Vec<_>>();
    let backward_demand_points = demands
        .iter()
        .map(|demand| demand.point())
        .collect::<Vec<_>>();
    let forward_seed_nodes = snapshot_node_ids_for_points(snapshot, &forward_seed_points);
    let backward_demand_nodes = snapshot_node_ids_for_points(snapshot, &backward_demand_points);
    let transfer_fanout = bindings
        .event_bindings()
        .len()
        .saturating_add(bindings.terminal_bindings().len());

    let requirements = requirements
        .with_bounded_snapshot(true)
        .with_complete_reverse_semantics(true);

    plan_snapshot_dataflow_direction(
        request,
        snapshot,
        &forward_seed_nodes,
        &backward_demand_nodes,
        transfer_fanout,
        transfer_fanout,
        bindings.initial_seeds().len(),
        demands.len(),
        typestate_query_capabilities(),
        requirements,
    )
}

fn typestate_query_capabilities() -> DataflowDirectionCapabilities {
    let mut capabilities = DataflowDirectionCapabilities::current();
    // `TypestateFlowProblem::predecessor_transfer` enumerates the finite
    // protocol state and uncertainty domains and checks the existing forward
    // relation, so its bounded reverse model is complete for this client.
    capabilities.backward_reverse_semantics_complete = true;
    capabilities
}

/// Reusable finite-state transfer relation over one pre-resolved binding plan.
///
/// All semantic and oracle work happens before construction. Transfer
/// callbacks perform only bounded plan lookups and finite protocol-state
/// transitions.
#[derive(Debug)]
pub struct TypestateFlowProblem<'plan> {
    protocol: &'plan CompiledProtocol,
    bindings: &'plan TypestateBindingPlan,
    conditional_seed_root: Option<ProcedureHandle>,
}

impl<'plan> TypestateFlowProblem<'plan> {
    fn zero_fact(&self) -> TypestateFact {
        TypestateFact::zero()
    }

    pub fn try_new(
        protocol: &'plan CompiledProtocol,
        bindings: &'plan TypestateBindingPlan,
    ) -> Result<Self, TypestateFlowProblemError> {
        if bindings.protocol_hash() != protocol.hash() {
            return Err(TypestateFlowProblemError::ProtocolMismatch);
        }
        if bindings
            .initial_seeds()
            .iter()
            .any(|binding| !is_root_context(binding.site()))
            || bindings
                .event_bindings()
                .iter()
                .any(|binding| !is_root_context(binding.site()))
            || bindings
                .terminal_bindings()
                .iter()
                .any(|binding| !is_root_context(binding.site()))
        {
            return Err(TypestateFlowProblemError::ContextSensitiveBindingsUnsupported);
        }
        Ok(Self {
            protocol,
            bindings,
            conditional_seed_root: None,
        })
    }

    fn try_new_for_analysis_root(
        protocol: &'plan CompiledProtocol,
        bindings: &'plan TypestateBindingPlan,
        root: &ProcedureHandle,
    ) -> Result<Self, TypestateFlowProblemError> {
        let mut problem = Self::try_new(protocol, bindings)?;
        problem.conditional_seed_root = Some(root.clone());
        Ok(problem)
    }

    pub const fn protocol(&self) -> &CompiledProtocol {
        self.protocol
    }

    pub const fn bindings(&self) -> &TypestateBindingPlan {
        self.bindings
    }

    pub fn state_fact(
        &self,
        subject: &TypestateSubjectKey,
        state: &ProtocolStateKey,
    ) -> Result<TypestateFact, TypestateFlowProblemError> {
        let subject = self
            .bindings
            .subject_id(subject)
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        let state = self
            .protocol
            .state_id(state)
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        Ok(TypestateFact::state(self.bindings.hash(), subject, state))
    }

    fn validate_entry_facts(
        &self,
        facts: &[TypestateFact],
    ) -> Result<(), TypestateFlowProblemError> {
        for fact in facts {
            if !matches!(fact.0, TypestateFactKind::State { .. })
                || !fact.matches_plan(self.protocol, self.bindings)
            {
                return Err(TypestateFlowProblemError::InvalidEntryFact);
            }
        }
        Ok(())
    }

    fn validate_backward_demands(
        &self,
        demands: &[TypestateBackwardDemand],
    ) -> Result<(), TypestateFlowProblemError> {
        for demand in demands {
            if !demand.fact().matches_plan(self.protocol, self.bindings) {
                return Err(TypestateFlowProblemError::InvalidFactIdentity);
            }
        }
        Ok(())
    }

    fn validate_analysis_root(
        &self,
        root: &ProcedureHandle,
    ) -> Result<(), TypestateFlowProblemError> {
        let root_subjects = self
            .bindings
            .initial_seeds()
            .iter()
            .filter(|binding| {
                binding
                    .site()
                    .program_point_handle()
                    .expect("validated initial seed has a program-point site")
                    .procedure()
                    == root
            })
            .map(|binding| binding.subject())
            .collect::<BTreeSet<_>>();
        for binding in self.bindings.terminal_bindings() {
            let Some(terminal) = self.protocol.terminal_expectation(binding.expectation()) else {
                return Err(TypestateFlowProblemError::InvalidFactIdentity);
            };
            if matches!(
                terminal.on(),
                ProtocolTerminalObservationSpec::AnalysisRootExit { .. }
            ) && root_subjects.contains(&binding.subject())
                && binding
                    .site()
                    .program_point_handle()
                    .is_none_or(|point| point.procedure() != root)
            {
                return Err(TypestateFlowProblemError::AnalysisRootMismatch);
            }
        }
        Ok(())
    }

    fn summary_point_seeds(&self, root: &ProcedureHandle) -> Vec<SummaryPointSeed<TypestateFact>> {
        let mut seeds = Vec::new();
        for seed in self.bindings.initial_seeds() {
            if seed.activation_edge().is_some() {
                continue;
            }
            let Some(point) = seed.site().program_point_handle() else {
                continue;
            };
            if point.procedure() != root {
                continue;
            }
            let fact = TypestateFact::state(self.bindings.hash(), seed.subject(), seed.state());
            let mut facts =
                TransferFactSet::new(self.apply_seed_quality(fact, seed.subject(), seed.quality()));
            if point.id() == root.semantics().normal_exit_point()
                || point.id() == root.semantics().exceptional_exit_point()
            {
                let output = ContinueOutput;
                for binding in self
                    .bindings
                    .event_bindings_at_program_point_all_contexts(point)
                {
                    if exit_point_occurrence(self.protocol, binding.event(), point)
                        && !self.apply_binding(&mut facts, binding, &output)
                    {
                        break;
                    }
                }
                for binding in self
                    .bindings
                    .terminal_bindings_at_program_point_all_contexts(point)
                {
                    if terminal_exit_point_occurrence(self.protocol, binding, point)
                        && !self.append_terminal_observations(&mut facts, binding, &output)
                    {
                        break;
                    }
                }
            }
            seeds.extend(
                facts
                    .into_facts()
                    .into_iter()
                    .map(|fact| SummaryPointSeed::new(point.clone(), fact)),
            );
        }
        seeds
    }

    fn transfer(
        &self,
        edge: DataflowEdge<'_, TypestateFact>,
        fact: TypestateFact,
        family: TransferFamily,
        out: &mut dyn DataflowOutput<TypestateFact>,
    ) {
        match fact.0 {
            TypestateFactKind::Zero => {
                for seed in self
                    .bindings
                    .initial_seeds_at_program_point_all_contexts(edge.source())
                {
                    if !out.should_continue() {
                        return;
                    }
                    if seed.activation_edge().is_some()
                        && let Some(root) = &self.conditional_seed_root
                    {
                        let procedure = seed
                            .site()
                            .program_point_handle()
                            .expect("validated initial seed has a program-point site")
                            .procedure();
                        if procedure != root {
                            continue;
                        }
                    }
                    if seed.activation_successor().is_some_and(|(target, kind)| {
                        edge.target() != &target
                            || edge.kind() != IcfgEdgeKind::Intraprocedural(kind)
                    }) {
                        continue;
                    }
                    let fact =
                        TypestateFact::state(self.bindings.hash(), seed.subject(), seed.state());
                    let facts = self.apply_seed_quality(fact, seed.subject(), seed.quality());
                    if !self.transfer_facts(edge, family, facts, out) {
                        return;
                    }
                }
            }
            TypestateFactKind::State { .. } => {
                if fact.binding_plan_hash() != Some(self.bindings.hash()) {
                    return;
                }
                let _ = self.transfer_facts(edge, family, vec![fact], out);
            }
            TypestateFactKind::Violation { .. }
            | TypestateFactKind::NonViolation { .. }
            | TypestateFactKind::Terminal { .. } => {}
        }
    }

    fn transfer_facts(
        &self,
        edge: DataflowEdge<'_, TypestateFact>,
        family: TransferFamily,
        facts: Vec<TypestateFact>,
        out: &mut dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        let mut facts = TransferFactSet::new(facts);
        let subject = facts.subject();
        let has_transfer = self
            .bindings
            .state_transfers_at_edge(edge.origin(), edge.source())
            .any(|transfer| transfer.source == subject && transfer.source != Some(transfer.result));
        let mut transfer_source = None;
        let call_noninterference = subject.is_some_and(|subject| {
            self.bindings
                .call_is_proven_noninterfering(subject, edge.origin(), edge.source())
        });
        // The uncertainty a dispatch boundary leaves on this edge, unless an
        // authored external model or a noninterference proof accounts for the
        // call.
        //
        // Every event bound on this edge is accounted for exactly once, in
        // stage order. `apply_binding` applies a binding or resolves that
        // binding's own uncertainty. A call-stage binding the boundary
        // withholds may or may not have fired, so the boundary's uncertainty
        // resolves it where it stands: a later event on the same call then
        // sees both outcomes. Resolving withheld events after the edge's
        // other events would reverse their order, and offering an applied
        // binding to the boundary would fire the authored event twice.
        let boundary_cause = edge
            .boundary()
            .filter(|_| {
                !call_noninterference && !self.modeled_external_effect_applies(edge, subject)
            })
            .map(|boundary| match boundary {
                crate::analyzer::semantic::DispatchBoundaryKind::External(_)
                | crate::analyzer::semantic::DispatchBoundaryKind::Unmaterialized(_)
                | crate::analyzer::semantic::DispatchBoundaryKind::Deferred { .. } => {
                    ProtocolUncertaintyCause::ExternalCall
                }
                crate::analyzer::semantic::DispatchBoundaryKind::Unresolved
                | crate::analyzer::semantic::DispatchBoundaryKind::HierarchyUnenumerated
                | crate::analyzer::semantic::DispatchBoundaryKind::Truncated => {
                    ProtocolUncertaintyCause::UnknownCall
                }
            });
        for binding in self
            .bindings
            .event_bindings_at_program_point_all_contexts(edge.source())
        {
            if !out.should_continue() {
                return false;
            }
            if point_occurrence(self.protocol, binding.event())
                && !self.apply_binding(&mut facts, binding, out)
            {
                return facts.emit(out);
            }
        }
        for binding in self
            .bindings
            .terminal_bindings_at_program_point_all_contexts(edge.source())
        {
            if !out.should_continue() {
                return false;
            }
            if terminal_point_occurrence(self.protocol, binding)
                && !self.append_terminal_observations(&mut facts, binding, out)
            {
                return facts.emit(out);
            }
        }

        if let Some(call) = edge.origin() {
            let stages = family.stages(edge.kind());
            if edge.boundary().is_some_and(modeled_external_boundary) {
                for binding in self.bindings.event_bindings_at_call_site_all_contexts(call) {
                    if subject == Some(binding.subject())
                        && binding.modeled_external_effect().is_some()
                        && !coverage_refuses_at_arm(
                            self.bindings,
                            binding.subject(),
                            Some(call),
                            None,
                            true,
                        )
                        && stages.is_empty()
                        && edge.boundary().is_some_and(deferred_boundary)
                        && !self.apply_binding(&mut facts, binding, out)
                    {
                        return facts.emit(out);
                    }
                }
            }
            for stage in stages {
                if *stage == CallStage::AfterNormalReturn && has_transfer {
                    transfer_source = Some(facts.clone());
                }
                for binding in self.bindings.event_bindings_at_call_site_all_contexts(call) {
                    if !out.should_continue() {
                        return false;
                    }
                    let modeled_boundary = subject == Some(binding.subject())
                        && binding.modeled_external_effect().is_some()
                        && !coverage_phase(*stage).is_some_and(|arm| {
                            coverage_refuses_at_arm(
                                self.bindings,
                                binding.subject(),
                                Some(call),
                                Some(arm),
                                true,
                            )
                        })
                        && edge.boundary().is_some_and(modeled_external_boundary);
                    if call_occurrence(self.protocol, binding.event(), *stage) {
                        if event_survives_dispatch_boundary(
                            self.protocol,
                            edge.boundary(),
                            binding,
                            modeled_boundary,
                        ) {
                            if !self.apply_binding(&mut facts, binding, out) {
                                return facts.emit(out);
                            }
                        } else if let Some(cause) = boundary_cause
                            && !self.apply_withheld_binding(&mut facts, binding, cause, out)
                        {
                            return facts.emit(out);
                        }
                    }
                }
                for binding in self
                    .bindings
                    .terminal_bindings_at_call_site_all_contexts(call)
                {
                    if !out.should_continue() {
                        return false;
                    }
                    if terminal_call_occurrence(self.protocol, binding, *stage)
                        && !self.append_terminal_observations(&mut facts, binding, out)
                    {
                        return facts.emit(out);
                    }
                }
            }
        } else {
            let stages = family.originless_call_stages();
            if edge.boundary().is_some_and(modeled_external_boundary) {
                for binding in self
                    .bindings
                    .event_bindings_at_call_program_point_all_contexts(edge.source())
                {
                    if subject == Some(binding.subject())
                        && binding.modeled_external_effect().is_some()
                        && stages.is_empty()
                        && edge.boundary().is_some_and(deferred_boundary)
                        && !self.apply_binding(&mut facts, binding, out)
                    {
                        return facts.emit(out);
                    }
                }
            }
            for stage in stages {
                if *stage == CallStage::AfterNormalReturn && has_transfer {
                    transfer_source = Some(facts.clone());
                }
                for binding in self
                    .bindings
                    .event_bindings_at_call_program_point_all_contexts(edge.source())
                {
                    if !out.should_continue() {
                        return false;
                    }
                    let modeled_boundary = subject == Some(binding.subject())
                        && binding.modeled_external_effect().is_some()
                        && edge.boundary().is_some_and(modeled_external_boundary);
                    if call_occurrence(self.protocol, binding.event(), *stage) {
                        if event_survives_dispatch_boundary(
                            self.protocol,
                            edge.boundary(),
                            binding,
                            modeled_boundary,
                        ) {
                            if !self.apply_binding(&mut facts, binding, out) {
                                return facts.emit(out);
                            }
                        } else if let Some(cause) = boundary_cause
                            && !self.apply_withheld_binding(&mut facts, binding, cause, out)
                        {
                            return facts.emit(out);
                        }
                    }
                }
                for binding in self
                    .bindings
                    .terminal_bindings_at_call_program_point_all_contexts(edge.source())
                {
                    if !out.should_continue() {
                        return false;
                    }
                    if terminal_call_occurrence(self.protocol, binding, *stage)
                        && !self.append_terminal_observations(&mut facts, binding, out)
                    {
                        return facts.emit(out);
                    }
                }
            }
        }
        if edge.boundary().is_some() {
            if let Some(cause) = boundary_cause
                && !self.apply_edge_uncertainty(&mut facts, &mut transfer_source, cause, out)
            {
                return facts.emit(out);
            }
        } else if ((!matches!(edge.proof(), ProofStatus::Proven) && !edge.analyzed_family_arm())
            || !matches!(edge.completeness(), EvidenceCompleteness::Complete))
            && !call_noninterference
            && !self.apply_edge_uncertainty(
                &mut facts,
                &mut transfer_source,
                ProtocolUncertaintyCause::IncompleteAnalysis,
                out,
            )
        {
            return facts.emit(out);
        }

        // A return or call-to-return edge can both apply a call-stage event and
        // enter the procedure exit. Exit observations must see the post-return
        // state, including any uncertainty introduced by the edge boundary.
        for binding in self
            .bindings
            .event_bindings_at_program_point_all_contexts(edge.target())
        {
            if !out.should_continue() {
                return false;
            }
            if exit_point_occurrence(self.protocol, binding.event(), edge.target())
                && !self.apply_binding(&mut facts, binding, out)
            {
                return facts.emit(out);
            }
        }
        for binding in self
            .bindings
            .terminal_bindings_at_program_point_all_contexts(edge.target())
        {
            if !out.should_continue() {
                return false;
            }
            if terminal_exit_point_occurrence(self.protocol, binding, edge.target())
                && !self.append_terminal_observations(&mut facts, binding, out)
            {
                return facts.emit(out);
            }
        }

        let call_stages = if edge.origin().is_some() {
            family.stages(edge.kind())
        } else {
            family.originless_call_stages()
        };
        if call_stages.contains(&CallStage::AfterNormalReturn) {
            for transfer in self
                .bindings
                .state_transfers_at_edge(edge.origin(), edge.source())
            {
                if !out.should_continue() {
                    return false;
                }
                // The same subject already observed this edge's events.
                if transfer.source != subject || transfer.source == Some(transfer.result) {
                    continue;
                }
                // The source's before-call observations have run; its return
                // observations must not change the state inherited by a copy.
                let copied = transfer_source
                    .as_ref()
                    .expect("normal-return transfer captured its source")
                    .facts()
                    .iter()
                    .filter_map(|fact| {
                        let TypestateFactKind::State {
                            plan,
                            subject,
                            state,
                            uncertainty,
                            abstained,
                        } = fact.0
                        else {
                            return None;
                        };
                        (transfer.source == Some(subject)).then(|| {
                            TypestateFact::summary_state(
                                plan,
                                transfer.result,
                                state,
                                uncertainty,
                                abstained,
                            )
                        })
                    })
                    .collect::<Vec<_>>();
                if copied.is_empty() {
                    continue;
                }
                let mut copied = TransferFactSet::new(copied);
                let continuing = self.apply_transferred_result_observations(edge, &mut copied, out);
                if !copied.emit(out) {
                    return false;
                }
                if !continuing {
                    return facts.emit(out);
                }
            }
        }
        facts.emit(out)
    }

    /// Mark the edge's facts, and the state a transfer copies, with the
    /// uncertainty the edge itself carries. The events bound on the edge are
    /// already accounted for, so this fires none.
    fn apply_edge_uncertainty(
        &self,
        facts: &mut TransferFactSet,
        transfer_source: &mut Option<TransferFactSet>,
        cause: ProtocolUncertaintyCause,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        if !facts.map_stream(out, |fact, emit| {
            self.emit_uncertainty(fact, cause, &[], emit)
        }) {
            return false;
        }
        if let Some(source) = transfer_source {
            return source.map_stream(out, |fact, emit| {
                self.emit_uncertainty(fact, cause, &[], emit)
            });
        }
        true
    }

    /// Resolve a call-stage binding a dispatch boundary withheld: the call may
    /// or may not have fired it for this subject.
    fn apply_withheld_binding(
        &self,
        facts: &mut TransferFactSet,
        binding: &BoundTypestateEvent,
        cause: ProtocolUncertaintyCause,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        facts.map_stream(out, |fact, emit| {
            if fact.accepts_bound_event(binding.subject()) {
                self.emit_uncertainty(fact, cause, &[EligibleEvent::from_binding(binding)], emit)
            } else {
                emit(fact)
            }
        })
    }

    /// Whether an authored external model accounts for this edge's dispatch
    /// boundary for `subject`, so the boundary leaves no uncertainty of its
    /// own.
    fn modeled_external_effect_applies(
        &self,
        edge: DataflowEdge<'_, TypestateFact>,
        subject: Option<TypestateSubjectId>,
    ) -> bool {
        if !edge.boundary().is_some_and(modeled_external_boundary) {
            return false;
        }
        let modeled = |binding: &&BoundTypestateEvent| {
            subject == Some(binding.subject()) && binding.modeled_external_effect().is_some()
        };
        let Some(call) = edge.origin() else {
            return self
                .bindings
                .event_bindings_at_call_program_point_all_contexts(edge.source())
                .any(|binding| modeled(&binding));
        };
        // Judge the arm this edge continues on. An edge with no arm (the call
        // edge itself) closes only when neither arm is refused, so a Covered
        // normal exit never hides a Refused exceptional one.
        let arm = coverage_arm(edge.kind());
        self.bindings
            .event_bindings_at_call_site_all_contexts(call)
            .filter(modeled)
            .any(|binding| {
                !coverage_refuses_at_arm(self.bindings, binding.subject(), Some(call), arm, true)
            })
    }

    /// A copied result starts before the source's return observations. Apply
    /// only the new subject's normal-return and exit observations; source facts
    /// have already taken this path and must not take it a second time.
    fn apply_transferred_result_observations(
        &self,
        edge: DataflowEdge<'_, TypestateFact>,
        facts: &mut TransferFactSet,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        let subject = facts.subject();
        let events = edge
            .origin()
            .into_iter()
            .flat_map(|call| self.bindings.event_bindings_at_call_site_all_contexts(call))
            .chain(
                edge.origin()
                    .is_none()
                    .then_some(edge.source())
                    .into_iter()
                    .flat_map(|point| {
                        self.bindings
                            .event_bindings_at_call_program_point_all_contexts(point)
                    }),
            );
        for binding in events {
            if !out.should_continue() {
                return false;
            }
            if subject != Some(binding.subject())
                || !call_occurrence(self.protocol, binding.event(), CallStage::AfterNormalReturn)
            {
                continue;
            }
            let modeled_boundary = binding.modeled_external_effect().is_some()
                && edge.boundary().is_some_and(modeled_external_boundary)
                && edge.origin().is_none_or(|call| {
                    !coverage_refuses_at_arm(
                        self.bindings,
                        binding.subject(),
                        Some(call),
                        coverage_phase(CallStage::AfterNormalReturn),
                        true,
                    )
                });
            if event_survives_dispatch_boundary(
                self.protocol,
                edge.boundary(),
                binding,
                modeled_boundary,
            ) && !self.apply_binding(facts, binding, out)
            {
                return false;
            }
        }
        let terminals = edge
            .origin()
            .into_iter()
            .flat_map(|call| {
                self.bindings
                    .terminal_bindings_at_call_site_all_contexts(call)
            })
            .chain(
                edge.origin()
                    .is_none()
                    .then_some(edge.source())
                    .into_iter()
                    .flat_map(|point| {
                        self.bindings
                            .terminal_bindings_at_call_program_point_all_contexts(point)
                    }),
            );
        for binding in terminals {
            if !out.should_continue() {
                return false;
            }
            if subject == Some(binding.subject())
                && terminal_call_occurrence(self.protocol, binding, CallStage::AfterNormalReturn)
                && !self.append_terminal_observations(facts, binding, out)
            {
                return false;
            }
        }
        for binding in self
            .bindings
            .event_bindings_at_program_point_all_contexts(edge.target())
        {
            if !out.should_continue() {
                return false;
            }
            if subject == Some(binding.subject())
                && exit_point_occurrence(self.protocol, binding.event(), edge.target())
                && !self.apply_binding(facts, binding, out)
            {
                return false;
            }
        }
        for binding in self
            .bindings
            .terminal_bindings_at_program_point_all_contexts(edge.target())
        {
            if !out.should_continue() {
                return false;
            }
            if subject == Some(binding.subject())
                && terminal_exit_point_occurrence(self.protocol, binding, edge.target())
                && !self.append_terminal_observations(facts, binding, out)
            {
                return false;
            }
        }
        true
    }

    /// Compute the exact finite preimage of one successor fact.
    ///
    /// Typestate's state component is finite and the forward transfer is
    /// distributive over the observation facts. Enumerating that finite state
    /// domain and checking the already-defined forward relation gives an
    /// explicit predecessor relation, including event observations,
    /// violations, terminal states, and uncertainty flags. This is more
    /// precise than reversing control-flow edges and reusing a forward state
    /// transition, which cannot invert kills or observation side effects.
    fn predecessor_transfer(
        &self,
        edge: DataflowEdge<'_, TypestateFact>,
        output_fact: TypestateFact,
        family: TransferFamily,
        out: &mut dyn DataflowOutput<TypestateFact>,
    ) {
        if !out.should_continue() {
            return;
        }

        let subjects = match output_fact.subject() {
            Some(subject) => {
                let mut subjects = vec![subject];
                subjects.extend(
                    self.bindings
                        .state_transfers_at_edge(edge.origin(), edge.source())
                        .filter(|transfer| transfer.result == subject)
                        .filter_map(|transfer| transfer.source),
                );
                subjects.sort_unstable();
                subjects.dedup();
                subjects
            }
            None => self
                .bindings
                .subjects()
                .iter()
                .map(|subject| subject.id())
                .collect(),
        };
        for subject in subjects {
            let Some(subject_binding) = self.bindings.subject(subject) else {
                continue;
            };
            let output_uncertainty = output_fact.uncertainty().bits();
            let abstained_candidates: &[bool] = if output_fact.abstained() {
                &[false, true]
            } else {
                &[false]
            };
            let mut uncertainty_candidates = vec![TypestateUncertaintySet::empty()];
            for uncertainty in [
                TypestateUncertainty::AmbiguousDispatch,
                TypestateUncertainty::UnknownCall,
                TypestateUncertainty::ExternalCall,
                TypestateUncertainty::Escape,
                TypestateUncertainty::IncompleteAnalysis,
                TypestateUncertainty::UnmatchedEvent,
                TypestateUncertainty::ConditionalAlias,
            ] {
                if output_uncertainty & (1 << uncertainty as u8) != 0 {
                    let existing = uncertainty_candidates.clone();
                    uncertainty_candidates.extend(
                        existing
                            .into_iter()
                            .map(|candidate| candidate.with(uncertainty)),
                    );
                }
            }
            let mut candidates = Vec::with_capacity(
                self.protocol
                    .states()
                    .len()
                    .saturating_mul(uncertainty_candidates.len())
                    .saturating_mul(abstained_candidates.len())
                    .saturating_add(1),
            );
            candidates.push(TypestateFact::zero());
            for (state, _) in self.protocol.states() {
                for uncertainty in &uncertainty_candidates {
                    for abstained in abstained_candidates {
                        candidates.push(TypestateFact::summary_state(
                            self.bindings.hash(),
                            subject_binding.id(),
                            state,
                            *uncertainty,
                            *abstained,
                        ));
                    }
                }
            }

            for candidate in candidates {
                if !out.should_continue() {
                    return;
                }
                let mut outputs = TypestateFactOutput::default();
                self.transfer(edge, candidate, family, &mut outputs);
                if outputs.facts.contains(&output_fact) && !out.emit(candidate) {
                    return;
                }
            }
        }
    }

    fn apply_seed_quality(
        &self,
        fact: TypestateFact,
        subject: TypestateSubjectId,
        quality: &TypestateBindingQuality,
    ) -> Vec<TypestateFact> {
        if self.effective_quality_is_definitive(subject, quality) {
            vec![fact]
        } else {
            self.apply_uncertainty(fact, ProtocolUncertaintyCause::IncompleteAnalysis, &[])
        }
    }

    fn apply_binding(
        &self,
        facts: &mut TransferFactSet,
        binding: &BoundTypestateEvent,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        if let Some(condition) = binding.condition() {
            match Self::event_condition_matches(binding, condition) {
                Some(true) => {}
                Some(false) => return true,
                None => {
                    return facts.map_stream(out, |fact, emit| {
                        if !fact.accepts_bound_event(binding.subject()) {
                            return emit(fact);
                        }
                        let eligible_events = [EligibleEvent::from_binding(binding)];
                        let eligible =
                            incomplete_analysis_eligible(self.protocol, binding, &eligible_events);
                        self.emit_uncertainty(
                            fact,
                            ProtocolUncertaintyCause::IncompleteAnalysis,
                            eligible,
                            emit,
                        )
                    });
                }
            }
        }
        let quality = binding.quality();
        // Subject uncertainty says whether the selected object is really in
        // the policy population; it does not make an authored semantic event
        // optional for that candidate. Initial-seed processing already marks
        // the candidate state incomplete. Only uncertainty in the event row
        // itself should branch or abstain instead of applying the transition.
        if quality.is_definitive() {
            if matches!(
                self.protocol
                    .event(binding.event())
                    .expect("binding-plan events retain valid protocol IDs")
                    .observation()
                    .occurrence,
                ProtocolEventOccurrence::Escape
            ) {
                return facts.map_stream(out, |fact, emit| {
                    if !fact.accepts_bound_event(binding.subject()) {
                        emit(fact)
                    } else {
                        self.emit_uncertainty(
                            fact,
                            ProtocolUncertaintyCause::Escape,
                            &[EligibleEvent::from_binding(binding)],
                            emit,
                        )
                    }
                });
            }
            return facts.map(out, |fact| {
                if !fact.accepts_bound_event(binding.subject()) {
                    vec![fact]
                } else {
                    self.apply_event(fact, binding)
                }
            });
        }

        let retained_multiple = quality.multiplicity().retained() > 1;
        let call_site = binding.site().call_site_handle().is_some();
        if retained_multiple
            && call_site
            && !facts.map_stream(out, |fact, emit| {
                if !fact.accepts_bound_event(binding.subject()) {
                    emit(fact)
                } else {
                    self.emit_uncertainty(
                        fact,
                        ProtocolUncertaintyCause::AmbiguousDispatch,
                        &[EligibleEvent::from_binding(binding)],
                        emit,
                    )
                }
            })
        {
            return false;
        }
        if (!quality.is_proven() || !quality.is_complete() || (retained_multiple && !call_site))
            && !facts.map_stream(out, |fact, emit| {
                if !fact.accepts_bound_event(binding.subject()) {
                    return emit(fact);
                }
                // A heap-oracle may-alias binding names a *candidate* subject,
                // not the selected operand: its doubt is about which subject
                // the event observed, not about the event row's proof. The
                // helper clears the list for it only under the finding-reducing
                // behavior; ConservativeTransition still gets its one event.
                let eligible_events = [EligibleEvent::from_binding(binding)];
                let eligible =
                    incomplete_analysis_eligible(self.protocol, binding, &eligible_events);
                let keep = self.emit_uncertainty(
                    fact,
                    ProtocolUncertaintyCause::IncompleteAnalysis,
                    eligible,
                    emit,
                );
                if !keep {
                    return false;
                }
                // The fork itself lives in resolve_uncertainty_events: the
                // incomplete-analysis behavior already emitted the preserved
                // state and the single-event alternatives, including an error
                // witness for a violation.
                true
            })
        {
            return false;
        }
        true
    }

    fn event_condition_matches(
        binding: &BoundTypestateEvent,
        condition: TypestateEventCondition,
    ) -> Option<bool> {
        let index = condition.argument_index()?;
        let call = binding
            .site()
            .call_site_handle()
            .expect("validated event conditions retain one exact call site");
        let semantics = call.procedure().semantics();
        let call_row = semantics
            .call_site(call.id())
            .expect("validated event condition call site retains its semantic row");
        let argument = call_row
            .arguments
            .get(index as usize)
            .expect("validated event condition retains its selected argument");
        let source = direct_scalar_source(call.procedure(), argument.value);
        match source {
            Some(DirectScalarSource::Boolean(value)) => Some(value == condition.expected()),
            Some(DirectScalarSource::Port(_))
            | Some(DirectScalarSource::UnsignedInteger(_))
            | Some(DirectScalarSource::ConstantString(_))
            | Some(DirectScalarSource::IntegerOffset { .. })
            | None => None,
        }
    }

    fn effective_quality_is_definitive(
        &self,
        subject: TypestateSubjectId,
        row: &TypestateBindingQuality,
    ) -> bool {
        row.is_definitive()
            && self
                .bindings
                .subject(subject)
                .is_some_and(|subject| subject.quality().is_definitive())
    }

    fn append_terminal_observations(
        &self,
        facts: &mut TransferFactSet,
        binding: &BoundTypestateTerminal,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        if !out.should_continue() {
            return false;
        }
        let definitive = self.effective_quality_is_definitive(binding.subject(), binding.quality());
        let observations = facts
            .facts()
            .iter()
            .filter_map(|fact| match fact.0 {
                TypestateFactKind::State {
                    plan,
                    subject,
                    state,
                    uncertainty,
                    abstained,
                } if subject == binding.subject() => {
                    Some((plan, subject, state, uncertainty, abstained))
                }
                TypestateFactKind::Zero
                | TypestateFactKind::State { .. }
                | TypestateFactKind::Violation { .. }
                | TypestateFactKind::NonViolation { .. }
                | TypestateFactKind::Terminal { .. } => None,
            })
            .flat_map(|(plan, subject, state, uncertainty, abstained)| {
                let state_fact = TypestateFact(TypestateFactKind::State {
                    plan,
                    subject,
                    state,
                    uncertainty,
                    abstained,
                });
                if definitive {
                    vec![state_fact]
                } else {
                    self.apply_uncertainty(
                        state_fact,
                        ProtocolUncertaintyCause::IncompleteAnalysis,
                        &[],
                    )
                }
            })
            .filter_map(|fact| match fact.0 {
                TypestateFactKind::State {
                    plan,
                    subject,
                    state,
                    uncertainty,
                    abstained,
                } => Some(TypestateFact(TypestateFactKind::Terminal {
                    plan,
                    subject,
                    terminal_binding: binding.id(),
                    state,
                    uncertainty,
                    abstained,
                })),
                TypestateFactKind::Zero
                | TypestateFactKind::Violation { .. }
                | TypestateFactKind::NonViolation { .. }
                | TypestateFactKind::Terminal { .. } => None,
            })
            .collect::<Vec<_>>();
        facts.extend_with_output(observations, out)
    }

    fn apply_event(
        &self,
        fact: TypestateFact,
        binding: &BoundTypestateEvent,
    ) -> Vec<TypestateFact> {
        compose_labels::apply_bound_event(self.protocol, self.bindings, fact, binding)
    }

    fn apply_uncertainty(
        &self,
        fact: TypestateFact,
        cause: ProtocolUncertaintyCause,
        eligible_events: &[EligibleEvent],
    ) -> Vec<TypestateFact> {
        let mut facts = Vec::new();
        let emitted_all = self.emit_uncertainty(fact, cause, eligible_events, &mut |fact| {
            facts.push(fact);
            true
        });
        debug_assert!(emitted_all, "Vec-backed uncertainty sink cannot stop");
        facts
    }

    fn emit_uncertainty(
        &self,
        fact: TypestateFact,
        cause: ProtocolUncertaintyCause,
        eligible_events: &[EligibleEvent],
        emit: &mut dyn FnMut(TypestateFact) -> bool,
    ) -> bool {
        let uncertainty_kind = uncertainty_kind(cause);
        match fact.0 {
            TypestateFactKind::Violation {
                plan,
                subject,
                violation,
                uncertainty,
                abstained,
            } => {
                return emit(TypestateFact(TypestateFactKind::Violation {
                    plan,
                    subject,
                    violation,
                    uncertainty: uncertainty.with(uncertainty_kind),
                    abstained,
                }));
            }
            TypestateFactKind::NonViolation {
                plan,
                subject,
                event_binding,
                uncertainty,
                abstained,
            } => {
                return emit(TypestateFact(TypestateFactKind::NonViolation {
                    plan,
                    subject,
                    event_binding,
                    uncertainty: uncertainty.with(uncertainty_kind),
                    abstained,
                }));
            }
            TypestateFactKind::Terminal {
                plan,
                subject,
                terminal_binding,
                state,
                uncertainty,
                abstained,
            } => {
                return emit(TypestateFact(TypestateFactKind::Terminal {
                    plan,
                    subject,
                    terminal_binding,
                    state,
                    uncertainty: uncertainty.with(uncertainty_kind),
                    abstained,
                }));
            }
            TypestateFactKind::Zero | TypestateFactKind::State { .. } => {}
        }
        let TypestateFactKind::State {
            plan,
            subject,
            state,
            uncertainty,
            abstained,
        } = fact.0
        else {
            return true;
        };
        let cardinality = self
            .bindings
            .subject(subject)
            .expect("binding-plan facts retain valid subject IDs")
            .cardinality();
        let Some(resolution) = self.protocol.resolve_uncertainty_events(
            cause,
            state,
            cardinality,
            eligible_events.iter().map(|eligible| eligible.event),
        ) else {
            return emit(TypestateFact(TypestateFactKind::State {
                plan,
                subject,
                state,
                uncertainty: uncertainty.with(TypestateUncertainty::IncompleteAnalysis),
                abstained: true,
            }));
        };
        let uncertainty = uncertainty.with(uncertainty_kind);
        match resolution {
            ProtocolUncertaintyResolution::StateSet(states) => {
                for state in states.states() {
                    if !emit(TypestateFact(TypestateFactKind::State {
                        plan,
                        subject,
                        state: *state,
                        uncertainty,
                        abstained,
                    })) {
                        return false;
                    }
                }
                for witness in states.error_witnesses() {
                    for binding in eligible_events
                        .iter()
                        .filter(|eligible| eligible.event == witness.event())
                    {
                        if !emit(TypestateFact(TypestateFactKind::Violation {
                            plan,
                            subject,
                            violation: TypestateViolation::new(
                                binding.binding,
                                witness.from(),
                                witness.to(),
                            ),
                            uncertainty,
                            abstained,
                        })) {
                            return false;
                        }
                    }
                }
                true
            }
            ProtocolUncertaintyResolution::PreserveUncertainty { state } => {
                emit(TypestateFact(TypestateFactKind::State {
                    plan,
                    subject,
                    state,
                    uncertainty,
                    abstained,
                }))
            }
            ProtocolUncertaintyResolution::Abstain => {
                emit(TypestateFact(TypestateFactKind::State {
                    plan,
                    subject,
                    state,
                    uncertainty,
                    abstained: true,
                }))
            }
        }
    }
}

/// Solve a pre-resolved typestate plan while retaining its durable identity.
pub fn solve_typestate_with_summaries<Provider>(
    root: &ProcedureHandle,
    entry_facts: &[TypestateFact],
    provider: &Provider,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateSummaryResult, TypestateSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let mut reusable = NoReusableSummaries;
    solve_typestate_with_reusable_provider(
        root,
        entry_facts,
        provider,
        &mut reusable,
        protocol,
        bindings,
        semantic_budget,
        request,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_typestate_with_reusable_provider<Provider, Reusable>(
    root: &ProcedureHandle,
    entry_facts: &[TypestateFact],
    provider: &Provider,
    reusable: &mut Reusable,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateSummaryResult, TypestateSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<TypestateFact> + ?Sized,
{
    let witness_retention = WitnessRetentionLimits::best_effort(
        1,
        MAX_TYPESTATE_RETAINED_WITNESS_RELATIONS,
        MAX_TYPESTATE_RETAINED_WITNESS_BYTES,
    )
    .expect("typestate best-effort witness limits are valid");
    solve_typestate_with_reusable_provider_with_retention(
        root,
        entry_facts,
        provider,
        reusable,
        protocol,
        bindings,
        witness_retention,
        None,
        semantic_budget,
        request,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_typestate_with_reusable_provider_with_receipts<Provider, Reusable>(
    root: &ProcedureHandle,
    entry_facts: &[TypestateFact],
    provider: &Provider,
    reusable: &mut Reusable,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    analyzer: &dyn crate::analyzer::IAnalyzer,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateSummaryResult, TypestateSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<TypestateFact> + ?Sized,
{
    // The shared solver admits complete fragments while this existing cap
    // keeps large solves from retaining unbounded witness relations.
    let witness_retention = WitnessRetentionLimits::bounded_complete(
        1,
        MAX_TYPESTATE_RETAINED_WITNESS_RELATIONS,
        MAX_TYPESTATE_RETAINED_WITNESS_BYTES,
    )
    .expect("typestate bounded witness limits are valid");
    solve_typestate_with_reusable_provider_with_retention(
        root,
        entry_facts,
        provider,
        reusable,
        protocol,
        bindings,
        witness_retention,
        Some(analyzer),
        semantic_budget,
        request,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_typestate_with_reusable_provider_with_retention<Provider, Reusable>(
    root: &ProcedureHandle,
    entry_facts: &[TypestateFact],
    provider: &Provider,
    reusable: &mut Reusable,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    witness_retention: WitnessRetentionLimits,
    member_read_analyzer: Option<&dyn crate::analyzer::IAnalyzer>,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateSummaryResult, TypestateSolveError>
where
    Provider: IcfgProvider + ?Sized,
    Reusable: ReusableSummaryProvider<TypestateFact> + ?Sized,
{
    let problem = TypestateFlowProblem::try_new_for_analysis_root(protocol, bindings, root)?;
    problem.validate_analysis_root(root)?;
    problem.validate_entry_facts(entry_facts)?;
    let point_seeds = problem.summary_point_seeds(root);
    let mut input = SummarySolveInput::new(root, entry_facts)
        .with_point_seeds(&point_seeds)
        .with_witness_retention(witness_retention);
    if let Some(analyzer) = member_read_analyzer {
        input = input.with_member_read_receipts(analyzer);
    }
    let result = solve_with_reusable_end_summaries(
        input,
        provider,
        &problem,
        reusable,
        semantic_budget,
        request,
    )?;
    Ok(TypestateSummaryResult::new(
        protocol,
        bindings,
        root,
        entry_facts,
        result,
    ))
}

fn coverage_phase(stage: CallStage) -> Option<CoverageCandidatePhase> {
    match stage {
        CallStage::AfterNormalReturn => Some(CoverageCandidatePhase::AfterNormalReturn),
        CallStage::AfterExceptionalReturn => Some(CoverageCandidatePhase::AfterExceptionalReturn),
        CallStage::BeforeCall | CallStage::ActualToFormal | CallStage::ReturnFlow => None,
    }
}

struct TypestateBackwardSnapshotProblem<'problem, 'demands> {
    problem: &'problem TypestateFlowProblem<'problem>,
    demands: &'demands [TypestateBackwardDemand],
}

impl BackwardSnapshotProblem for TypestateBackwardSnapshotProblem<'_, '_> {
    fn demands(&self, out: &mut dyn DataflowOutput<BackwardSnapshotDemand<Self::Fact>>) {
        for demand in self.demands {
            if !out.emit(BackwardSnapshotDemand::new(
                demand.point().clone(),
                demand.fact(),
            )) {
                return;
            }
        }
    }
}

impl BackwardDistributiveDataflowProblem for TypestateBackwardSnapshotProblem<'_, '_> {
    type Fact = TypestateFact;

    fn zero_fact(&self) -> Self::Fact {
        BackwardDistributiveDataflowProblem::zero_fact(self.problem)
    }

    fn normal_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.normal_predecessor_flow(edge, output_fact, out);
    }

    fn call_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.call_predecessor_flow(edge, output_fact, out);
    }

    fn return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem.return_predecessor_flow(edge, output_fact, out);
    }

    fn call_to_return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem
            .call_to_return_predecessor_flow(edge, output_fact, out);
    }

    fn exceptional_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.problem
            .exceptional_predecessor_flow(edge, output_fact, out);
    }
}

/// Solve a root-scoped typestate query from demanded successor observations.
///
/// The snapshot adapter supplies context-expanded predecessor traversal while
/// this client supplies the protocol-specific finite preimage relation. The
/// result retains the generic coverage, termination, uncertainty, and
/// incoming-call evidence from that bounded solve.
#[allow(clippy::too_many_arguments)]
pub fn solve_typestate_backward_on_snapshot(
    root: &ProcedureHandle,
    demands: &[TypestateBackwardDemand],
    input: IcfgSolveInput<'_>,
    snapshot_work: SemanticWork,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateBackwardResult, TypestateBackwardSolveError> {
    let problem = TypestateFlowProblem::try_new_for_analysis_root(protocol, bindings, root)?;
    problem.validate_analysis_root(root)?;
    problem.validate_backward_demands(demands)?;
    let backward_problem = TypestateBackwardSnapshotProblem {
        problem: &problem,
        demands,
    };
    let result =
        solve_backward_demands_on_snapshot(input, &backward_problem, snapshot_work, request)?;
    Ok(TypestateBackwardResult::new(
        protocol, bindings, demands, result,
    ))
}

/// Solve a root-scoped typestate query from demanded successor observations.
///
/// This compatibility wrapper retains the provider-backed entry point while
/// the planned client uses [`solve_typestate_backward_on_snapshot`] to avoid
/// rebuilding an already materialized snapshot.
#[allow(clippy::too_many_arguments)]
pub fn solve_typestate_backward_with_snapshot<Provider>(
    root: &ProcedureHandle,
    demands: &[TypestateBackwardDemand],
    limits: IcfgSnapshotLimits,
    provider: &Provider,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    semantic_budget: &mut SemanticBudget,
    request: &mut DataflowRequest<'_>,
) -> Result<TypestateBackwardResult, TypestateBackwardSolveError>
where
    Provider: IcfgProvider + ?Sized,
{
    let outcome = acquire_backward_snapshot(
        root,
        limits,
        provider,
        semantic_budget,
        request.cancellation,
    )?;
    let snapshot_work = outcome.work();
    let input = IcfgSolveInput::try_from(&outcome).expect("the retained snapshot is available");
    solve_typestate_backward_on_snapshot(
        root,
        demands,
        input,
        snapshot_work,
        protocol,
        bindings,
        request,
    )
}

impl DistributiveDataflowProblem for TypestateFlowProblem<'_> {
    type Fact = TypestateFact;

    fn zero_fact(&self) -> Self::Fact {
        self.zero_fact()
    }

    // Every arm's facts join at the call's continuations, so a violation
    // through any arm survives and a closed state needs every arm (#11296).
    fn closes_analyzed_dispatch_families(&self) -> bool {
        true
    }

    fn normal_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.transfer(edge, fact, TransferFamily::Normal, out);
    }

    fn call_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.transfer(edge, fact, TransferFamily::Call, out);
    }

    fn return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.transfer(edge, fact, TransferFamily::Return, out);
    }

    fn call_to_return_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.transfer(edge, fact, TransferFamily::CallToReturn, out);
    }

    fn exceptional_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.transfer(edge, fact, TransferFamily::Exceptional, out);
    }
}

impl BackwardDistributiveDataflowProblem for TypestateFlowProblem<'_> {
    type Fact = TypestateFact;

    fn zero_fact(&self) -> Self::Fact {
        self.zero_fact()
    }

    fn normal_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.predecessor_transfer(edge, output_fact, TransferFamily::Normal, out);
    }

    fn call_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.predecessor_transfer(edge, output_fact, TransferFamily::Call, out);
    }

    fn return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.predecessor_transfer(edge, output_fact, TransferFamily::Return, out);
    }

    fn call_to_return_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.predecessor_transfer(edge, output_fact, TransferFamily::CallToReturn, out);
    }

    fn exceptional_predecessor_flow(
        &self,
        edge: DataflowEdge<'_, Self::Fact>,
        output_fact: Self::Fact,
        out: &mut dyn DataflowOutput<Self::Fact>,
    ) {
        self.predecessor_transfer(edge, output_fact, TransferFamily::Exceptional, out);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EligibleEvent {
    event: ProtocolEventId,
    binding: TypestateEventBindingId,
}

impl EligibleEvent {
    const fn from_binding(binding: &BoundTypestateEvent) -> Self {
        Self {
            event: binding.event(),
            binding: binding.id(),
        }
    }
}

#[derive(Debug, Clone)]
struct TransferFactSet {
    facts: BTreeSet<TypestateFact>,
    fallback: Option<TypestateFact>,
    expansions: usize,
    overflowed: bool,
}

impl TransferFactSet {
    fn new(facts: Vec<TypestateFact>) -> Self {
        let fallback = facts
            .iter()
            .copied()
            .find(|fact| matches!(fact.0, TypestateFactKind::State { .. }));
        let mut set = Self {
            facts: BTreeSet::new(),
            fallback,
            expansions: 0,
            overflowed: false,
        };
        if !set.extend(facts) {
            set.collapse();
        }
        set
    }

    fn subject(&self) -> Option<TypestateSubjectId> {
        self.fallback.and_then(TypestateFact::subject)
    }

    fn facts(&self) -> &BTreeSet<TypestateFact> {
        &self.facts
    }

    fn into_facts(self) -> BTreeSet<TypestateFact> {
        self.facts
    }

    fn map(
        &mut self,
        out: &dyn DataflowOutput<TypestateFact>,
        mut mapper: impl FnMut(TypestateFact) -> Vec<TypestateFact>,
    ) -> bool {
        self.map_stream(out, |fact, emit| {
            for output in mapper(fact) {
                if !emit(output) {
                    return false;
                }
            }
            true
        })
    }

    fn map_stream(
        &mut self,
        out: &dyn DataflowOutput<TypestateFact>,
        mut mapper: impl FnMut(TypestateFact, &mut dyn FnMut(TypestateFact) -> bool) -> bool,
    ) -> bool {
        if self.overflowed {
            return false;
        }
        let current = std::mem::take(&mut self.facts);
        let mut next = BTreeSet::new();
        let mut expansions = self.expansions;
        let mut outputs = 0usize;
        let mut overflowed = false;
        for fact in current {
            if !out.should_continue() {
                self.facts = next;
                return false;
            }
            let mut emit = |output| {
                outputs = outputs.saturating_add(1);
                if outputs.is_multiple_of(256) && !out.should_continue() {
                    return false;
                }
                if output != fact {
                    expansions = expansions.saturating_add(1);
                    if expansions > MAX_TYPESTATE_CALLBACK_EXPANSIONS {
                        overflowed = true;
                        return false;
                    }
                }
                if !next.contains(&output) && next.len() >= MAX_TYPESTATE_CALLBACK_FACTS {
                    overflowed = true;
                    return false;
                }
                next.insert(output);
                true
            };
            if !mapper(fact, &mut emit) {
                self.expansions = expansions;
                self.facts = next;
                if overflowed {
                    self.collapse();
                }
                return false;
            }
        }
        self.expansions = expansions;
        self.facts = next;
        true
    }

    fn extend(&mut self, facts: impl IntoIterator<Item = TypestateFact>) -> bool {
        for fact in facts {
            if !self.insert(fact) {
                self.collapse();
                return false;
            }
        }
        true
    }

    fn extend_with_output(
        &mut self,
        facts: impl IntoIterator<Item = TypestateFact>,
        out: &dyn DataflowOutput<TypestateFact>,
    ) -> bool {
        for fact in facts {
            if self.expansions.is_multiple_of(256) && !out.should_continue() {
                return false;
            }
            if !self.insert(fact) {
                self.collapse();
                return false;
            }
        }
        true
    }

    fn insert(&mut self, fact: TypestateFact) -> bool {
        self.expansions = self.expansions.saturating_add(1);
        if self.expansions > MAX_TYPESTATE_CALLBACK_EXPANSIONS {
            return false;
        }
        if !self.facts.contains(&fact) && self.facts.len() >= MAX_TYPESTATE_CALLBACK_FACTS {
            return false;
        }
        self.facts.insert(fact);
        true
    }

    fn collapse(&mut self) {
        self.overflowed = true;
        self.facts.clear();
        if let Some(TypestateFact(TypestateFactKind::State {
            plan,
            subject,
            state,
            uncertainty,
            ..
        })) = self.fallback
        {
            self.facts.insert(TypestateFact(TypestateFactKind::State {
                plan,
                subject,
                state,
                uncertainty: uncertainty.with(TypestateUncertainty::IncompleteAnalysis),
                abstained: true,
            }));
        }
    }

    fn emit(self, out: &mut dyn DataflowOutput<TypestateFact>) -> bool {
        if !out.should_continue() {
            return false;
        }
        for fact in self.facts {
            if !out.emit(fact) {
                return false;
            }
        }
        true
    }
}

struct ContinueOutput;

impl DataflowOutput<TypestateFact> for ContinueOutput {
    fn emit(&mut self, _fact: TypestateFact) -> bool {
        true
    }
}

#[derive(Default)]
struct TypestateFactOutput {
    facts: Vec<TypestateFact>,
}

impl DataflowOutput<TypestateFact> for TypestateFactOutput {
    fn emit(&mut self, fact: TypestateFact) -> bool {
        self.facts.push(fact);
        true
    }
}

#[derive(Debug, Clone, Copy)]
enum TransferFamily {
    Normal,
    Call,
    Return,
    CallToReturn,
    Exceptional,
}

impl TransferFamily {
    fn stages(self, edge_kind: IcfgEdgeKind) -> &'static [CallStage] {
        match self {
            Self::Call => &[CallStage::BeforeCall, CallStage::ActualToFormal],
            Self::Return if edge_kind == IcfgEdgeKind::NormalReturn => {
                &[CallStage::ReturnFlow, CallStage::AfterNormalReturn]
            }
            Self::Return if edge_kind == IcfgEdgeKind::ExceptionalReturn => {
                &[CallStage::ReturnFlow, CallStage::AfterExceptionalReturn]
            }
            Self::CallToReturn if edge_kind == IcfgEdgeKind::CallToNormalContinuation => {
                &[CallStage::BeforeCall, CallStage::AfterNormalReturn]
            }
            Self::CallToReturn if edge_kind == IcfgEdgeKind::CallToExceptionalContinuation => {
                &[CallStage::BeforeCall, CallStage::AfterExceptionalReturn]
            }
            Self::Normal | Self::Return | Self::CallToReturn | Self::Exceptional => &[],
        }
    }

    fn originless_call_stages(self) -> &'static [CallStage] {
        match self {
            Self::Normal => &[CallStage::BeforeCall, CallStage::AfterNormalReturn],
            Self::Exceptional => &[CallStage::BeforeCall, CallStage::AfterExceptionalReturn],
            Self::Call | Self::Return | Self::CallToReturn => &[],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStage {
    BeforeCall,
    AfterNormalReturn,
    AfterExceptionalReturn,
    ActualToFormal,
    ReturnFlow,
}

fn modeled_external_boundary(boundary: &crate::analyzer::semantic::DispatchBoundaryKind) -> bool {
    matches!(
        boundary,
        crate::analyzer::semantic::DispatchBoundaryKind::External(_)
            | crate::analyzer::semantic::DispatchBoundaryKind::Unmaterialized(_)
            | crate::analyzer::semantic::DispatchBoundaryKind::Deferred { .. }
            | crate::analyzer::semantic::DispatchBoundaryKind::Unresolved
    )
}

/// Whether a call-stage event binding still applies on an edge whose call has a
/// dispatch boundary.
///
/// A dispatch boundary about target identity describes which callee bodies this
/// call may reach. It is not evidence about which value the call site bound:
/// the typestate selector compiler resolves that binding itself and publishes
/// `Proven` + `Complete` for a call site selected under the selector's
/// declared-call contract (see `PolicySelectorSession::selected_sites` in
/// `bifrost-policy`). A definitive binding therefore carries an identity proof
/// the boundary cannot take away, and dropping the event would report the
/// reviewed call as if it had never happened.
///
/// The boundary still reaches the answer through the uncertainty the transfer
/// emits for the edge, so an unresolved or unmodeled target keeps the run
/// inconclusive instead of being silently discharged. That uncertainty does
/// not fire the applied event again. A binding that is not definitive keeps
/// the conservative rule: only an authored external model may apply it across
/// a boundary, and otherwise the boundary's uncertainty decides whether it
/// fired.
///
/// A `Deferred` boundary is the exception, because it is about *when* the
/// callee runs rather than which declaration it is: the call is registered at
/// this edge and executes later, so its event belongs to the deferred edge and
/// never to the registration edge.
/// Whether a doubtful event binding may take the incomplete-analysis fork:
/// the protocol opted into `ConservativeFindingReducing`, the mode is May, the
/// event is finding-reducing, and the row is not a heap-oracle may-alias.
/// The eligible events one incomplete-analysis uncertainty offers the behavior
/// table.
///
/// Only the finding-reducing behavior is narrowed: it may fork a selector- or
/// dispatch-doubtful event, and clears the list otherwise so it cannot fork a
/// subject, transfer or may-alias observation. Every other behavior --
/// PreserveUncertainty, Abstain and ConservativeTransition -- gets the base
/// one-event list unchanged, because ConservativeTransition reads it too.
fn incomplete_analysis_eligible<'a>(
    protocol: &CompiledProtocol,
    binding: &BoundTypestateEvent,
    eligible_events: &'a [EligibleEvent],
) -> &'a [EligibleEvent] {
    if protocol.semantics().uncertainty.incomplete_analysis
        == crate::typestate::ProtocolUncertaintyBehavior::ConservativeFindingReducing
        && !forks_doubtful_finding_reducing_event(protocol, binding)
    {
        &[]
    } else {
        eligible_events
    }
}

fn forks_doubtful_finding_reducing_event(
    protocol: &CompiledProtocol,
    binding: &BoundTypestateEvent,
) -> bool {
    protocol.semantics().analysis_mode == ProtocolAnalysisMode::May
        && protocol.semantics().uncertainty.incomplete_analysis
            == crate::typestate::ProtocolUncertaintyBehavior::ConservativeFindingReducing
        && !binding.alias_derived()
        && binding.row_selector_doubt()
        && protocol.is_finding_reducing_event(binding.event())
}

fn event_survives_dispatch_boundary(
    protocol: &CompiledProtocol,
    boundary: Option<&crate::analyzer::semantic::DispatchBoundaryKind>,
    binding: &BoundTypestateEvent,
    modeled_boundary: bool,
) -> bool {
    match boundary {
        None => true,
        Some(_) if modeled_boundary => true,
        Some(crate::analyzer::semantic::DispatchBoundaryKind::Deferred { .. }) => false,
        // A doubtful finding-reducing event row reaches the bound-event path,
        // where the incomplete-analysis behavior keeps the preserved state and
        // also reports the event's possible transition. Withholding it here
        // would abstain the very violation the row may have observed. A
        // suppressing event, or a protocol that did not opt into the fork,
        // keeps today's withheld/abstain path: applying it could mint a
        // finding the protocol never had.
        Some(_) => {
            binding.quality().is_definitive()
                || forks_doubtful_finding_reducing_event(protocol, binding)
        }
    }
}

fn deferred_boundary(boundary: &crate::analyzer::semantic::DispatchBoundaryKind) -> bool {
    matches!(
        boundary,
        crate::analyzer::semantic::DispatchBoundaryKind::Deferred { .. }
    )
}

fn point_occurrence(protocol: &CompiledProtocol, event: ProtocolEventId) -> bool {
    point_occurrence_kind(
        protocol
            .event(event)
            .expect("binding-plan events retain valid protocol IDs")
            .observation()
            .occurrence,
    )
}

fn point_occurrence_kind(occurrence: ProtocolEventOccurrence) -> bool {
    matches!(
        occurrence,
        ProtocolEventOccurrence::Allocation
            | ProtocolEventOccurrence::Endpoint {
                phase: ProtocolObservationPhase::AtMatch
            }
            | ProtocolEventOccurrence::FieldRead
            | ProtocolEventOccurrence::FieldWrite
            | ProtocolEventOccurrence::Escape
            | ProtocolEventOccurrence::SuspensionBoundary
    )
}

fn exit_point_occurrence(
    protocol: &CompiledProtocol,
    event: ProtocolEventId,
    point: &crate::analyzer::semantic::ProgramPointHandle,
) -> bool {
    let Some(event) = protocol.event(event) else {
        return false;
    };
    matches!(
        event.observation().occurrence,
        ProtocolEventOccurrence::ProcedureExit { kind }
            if point_has_exit_kind(point, kind)
    )
}

fn call_occurrence(protocol: &CompiledProtocol, event: ProtocolEventId, stage: CallStage) -> bool {
    let occurrence = &protocol
        .event(event)
        .expect("binding-plan events retain valid protocol IDs")
        .observation()
        .occurrence;
    call_occurrence_kind(*occurrence, stage)
}

fn call_occurrence_kind(occurrence: ProtocolEventOccurrence, stage: CallStage) -> bool {
    matches!(
        (occurrence, stage),
        (
            ProtocolEventOccurrence::Endpoint {
                phase: ProtocolObservationPhase::BeforeCall
            },
            CallStage::BeforeCall
        ) | (
            ProtocolEventOccurrence::Endpoint {
                phase: ProtocolObservationPhase::AfterNormalReturn
            },
            CallStage::AfterNormalReturn
        ) | (
            ProtocolEventOccurrence::Endpoint {
                phase: ProtocolObservationPhase::AfterExceptionalReturn
            },
            CallStage::AfterExceptionalReturn
        ) | (
            ProtocolEventOccurrence::ActualToFormal,
            CallStage::ActualToFormal
        ) | (ProtocolEventOccurrence::ReturnFlow, CallStage::ReturnFlow)
    )
}

fn terminal_point_occurrence(
    protocol: &CompiledProtocol,
    binding: &BoundTypestateTerminal,
) -> bool {
    let terminal = protocol
        .terminal_expectation(binding.expectation())
        .expect("binding-plan expectations retain valid protocol IDs");
    match terminal.on() {
        ProtocolTerminalObservationSpec::AnalysisRootExit { .. } => false,
        ProtocolTerminalObservationSpec::Event { observation } => {
            point_occurrence_kind(observation.occurrence)
        }
    }
}

fn terminal_exit_point_occurrence(
    protocol: &CompiledProtocol,
    binding: &BoundTypestateTerminal,
    point: &crate::analyzer::semantic::ProgramPointHandle,
) -> bool {
    let Some(terminal) = protocol.terminal_expectation(binding.expectation()) else {
        return false;
    };
    matches!(
        terminal.on(),
        ProtocolTerminalObservationSpec::Event { observation }
            if matches!(
                observation.occurrence,
                ProtocolEventOccurrence::ProcedureExit { kind }
                    if point_has_exit_kind(point, kind)
            )
    )
}

fn terminal_call_occurrence(
    protocol: &CompiledProtocol,
    binding: &BoundTypestateTerminal,
    stage: CallStage,
) -> bool {
    let terminal = protocol
        .terminal_expectation(binding.expectation())
        .expect("binding-plan expectations retain valid protocol IDs");
    match terminal.on() {
        ProtocolTerminalObservationSpec::AnalysisRootExit { .. } => false,
        ProtocolTerminalObservationSpec::Event { observation } => {
            call_occurrence_kind(observation.occurrence, stage)
        }
    }
}

fn point_has_exit_kind(
    point: &crate::analyzer::semantic::ProgramPointHandle,
    kind: super::ProtocolProcedureExitKind,
) -> bool {
    crate::dataflow::is_procedure_exit_kind(
        point,
        match kind {
            super::ProtocolProcedureExitKind::Normal => {
                crate::analyzer::semantic::ReturnTransferKind::Normal
            }
            super::ProtocolProcedureExitKind::Exceptional => {
                crate::analyzer::semantic::ReturnTransferKind::Exceptional
            }
        },
    )
}

fn is_root_context(site: &super::TypestateObservationSite) -> bool {
    site.context().runtime().calls().is_empty() && !site.context().was_truncated()
}

#[cfg(test)]
mod tests {
    use super::{
        TypestateBackwardDemand, TypestateFact, TypestateFlowProblem, TypestateFlowProblemError,
    };
    use crate::analyzer::semantic::{
        AbstractObject, AccessPathRoot, ObjectCardinality, ScopedSemanticLocator, SemanticBudget,
        SemanticRequest,
    };
    use crate::cancellation::CancellationToken;
    use crate::inline_project::InlineTestProject;
    use crate::typestate::{
        BoundTypestateSubjectSpec, ProtocolEventKey, ProtocolExpectationKey, ProtocolSpec,
        TypestateBindingContext, TypestateBindingPlan, TypestateBindingQuality,
        TypestateEventBindingSpec, TypestateObjectRole, TypestateObservationSite,
        TypestateSubjectClassKey, TypestateTerminalBindingSpec,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    fn backward_identity_test_setup() -> (
        crate::typestate::CompiledProtocol,
        TypestateBindingPlan,
        crate::typestate::TypestateSubjectId,
        crate::analyzer::semantic::ProgramPointHandle,
    ) {
        let protocol = ProtocolSpec::from_json(
            br#"{
                "schema_version":1,"states":["ready"],"initial_state":"ready",
                "accepting_states":["ready"],"error_states":[],
                "events":[{"id":"use","observation":{"occurrence":{"type":"endpoint","phase":"at_match"}}}],
                "transitions":[{"from":"ready","on":"use","to":"ready"}],
                "terminal_expectations":[{"id":"done","on":{"type":"analysis_root_exit","kind":"normal"},"expected_states":["ready"]}],
                "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state",
                    "uncertainty":{"ambiguous_dispatch":"preserve_uncertainty",
                        "unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty",
                        "escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
            }"#,
        )
        .unwrap()
        .compile()
        .unwrap();
        let project = InlineTestProject::with_language(crate::analyzer::Language::Rust)
            .file("root.rs", "fn root(value: i32) { consume(value); }\n")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("root.rs"),
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact.procedures().first().unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let locator = ScopedSemanticLocator::new(
            Arc::clone(root.artifact()),
            root.semantics().locator().clone(),
        )
        .unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::External(locator),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let quality = TypestateBindingQuality::proven_unique();
        let subject_a = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("object-a").unwrap(),
            object.clone(),
            quality.clone(),
        );
        let subject_b = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("object-b").unwrap(),
            object,
            quality.clone(),
        );
        let subject_a_key = subject_a.key().clone();
        let subject_b_key = subject_b.key().clone();
        let point = root.point_handle(root.semantics().entry_point()).unwrap();
        let terminal_point = root
            .point_handle(root.semantics().normal_exit_point())
            .unwrap();
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![subject_a, subject_b],
            vec![],
            vec![TypestateEventBindingSpec::new(
                ProtocolEventKey::new("use").unwrap(),
                subject_b_key.clone(),
                TypestateObservationSite::program_point(
                    point.clone(),
                    TypestateBindingContext::root(),
                ),
                0,
                TypestateObjectRole::MatchedValue,
                quality.clone(),
            )],
            vec![TypestateTerminalBindingSpec::new(
                ProtocolExpectationKey::new("done").unwrap(),
                subject_b_key,
                TypestateObservationSite::program_point(
                    terminal_point,
                    TypestateBindingContext::root(),
                ),
                TypestateObjectRole::CurrentObject,
                quality,
            )],
        )
        .unwrap();
        let subject_a = bindings.subject_id(&subject_a_key).unwrap();
        (protocol, bindings, subject_a, point)
    }

    #[test]
    #[hardwon("#15556: backward demands must reject event bindings owned by another subject")]
    fn backward_demand_rejects_event_binding_from_another_subject() {
        let (protocol, bindings, subject_a, point) = backward_identity_test_setup();
        let problem = TypestateFlowProblem::try_new(&protocol, &bindings).unwrap();
        let demand = TypestateBackwardDemand::new(
            point,
            TypestateFact::summary_non_violation(
                bindings.hash(),
                subject_a,
                bindings.event_bindings()[0].id(),
                crate::typestate::TypestateUncertaintySet::empty(),
                false,
            ),
        );

        assert_eq!(
            problem.validate_backward_demands(&[demand]),
            Err(TypestateFlowProblemError::InvalidFactIdentity)
        );
    }

    #[test]
    #[hardwon("#15556: backward demands must reject terminal bindings owned by another subject")]
    fn backward_demand_rejects_terminal_binding_from_another_subject() {
        let (protocol, bindings, subject_a, point) = backward_identity_test_setup();
        let problem = TypestateFlowProblem::try_new(&protocol, &bindings).unwrap();
        let demand = TypestateBackwardDemand::new(
            point,
            TypestateFact::summary_terminal(
                bindings.hash(),
                subject_a,
                bindings.terminal_bindings()[0].id(),
                protocol
                    .state_id(&crate::typestate::ProtocolStateKey::new("ready").unwrap())
                    .unwrap(),
                crate::typestate::TypestateUncertaintySet::empty(),
                false,
            ),
        );

        assert_eq!(
            problem.validate_backward_demands(&[demand]),
            Err(TypestateFlowProblemError::InvalidFactIdentity)
        );
    }
    /// Compile one protocol whose incomplete analysis either preserves
    /// uncertainty or forks a finding-reducing event.
    fn incomplete_analysis_protocol(
        behavior: &str,
        analysis_mode: &str,
    ) -> crate::typestate::CompiledProtocol {
        let spec = format!(
            r#"{{"schema_version":1,"states":["ready","violated"],"initial_state":"ready",
                "accepting_states":["ready"],"error_states":["violated"],
                "events":[{{"id":"use","observation":{{"occurrence":{{"type":"endpoint","phase":"at_match"}}}}}}],
                "transitions":[
                    {{"from":"ready","on":"use","to":"violated"}},
                    {{"from":"violated","on":"use","to":"violated"}}],
                "terminal_expectations":[],
                "semantics":{{"analysis_mode":"{analysis_mode}","unmatched_event":"preserve_state",
                    "uncertainty":{{"ambiguous_dispatch":"preserve_uncertainty",
                        "unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty",
                        "escape":"preserve_uncertainty","incomplete_analysis":"{behavior}"}}}}}}"#
        );
        ProtocolSpec::from_json(spec.as_bytes())
            .unwrap()
            .compile()
            .unwrap()
    }

    /// One non-definitive event row on one subject, as a dispatch boundary
    /// would withhold it.
    fn doubtful_event_plan(
        protocol: &crate::typestate::CompiledProtocol,
        row_selector_doubt: bool,
        alias_derived: bool,
    ) -> TypestateBindingPlan {
        use crate::analyzer::semantic::{CandidateCoverage, EvidenceCompleteness, ProofStatus};
        let project = InlineTestProject::with_language(crate::analyzer::Language::Rust)
            .file("root.rs", "fn root(value: i32) { consume(value); }\n")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("root.rs"),
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact.procedures().first().unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let locator = ScopedSemanticLocator::new(
            Arc::clone(root.artifact()),
            root.semantics().locator().clone(),
        )
        .unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::External(locator),
            ObjectCardinality::Unknown,
        )
        .unwrap();
        let subject = BoundTypestateSubjectSpec::new(
            TypestateSubjectClassKey::new("row-subject").unwrap(),
            object,
            TypestateBindingQuality::proven_unique(),
        );
        let subject_key = subject.key().clone();
        let point = root.point_handle(root.semantics().entry_point()).unwrap();
        let row = TypestateBindingQuality::new(
            ProofStatus::Unproven("the test row's selector proof is absent".into()),
            EvidenceCompleteness::Partial("the test row's selector proof is absent".into()),
            crate::typestate::TypestateBindingMultiplicity::new(CandidateCoverage::Exhaustive, 1)
                .unwrap(),
        );
        TypestateBindingPlan::try_new(
            protocol,
            vec![subject],
            vec![],
            vec![
                TypestateEventBindingSpec::new(
                    ProtocolEventKey::new("use").unwrap(),
                    subject_key,
                    TypestateObservationSite::program_point(
                        point.clone(),
                        TypestateBindingContext::root(),
                    ),
                    0,
                    TypestateObjectRole::MatchedValue,
                    row,
                )
                .with_alias_derived(alias_derived)
                .with_row_selector_doubt(row_selector_doubt),
            ],
            vec![],
        )
        .unwrap()
    }

    #[test]
    #[hardwon("#14395: the incomplete-analysis fork is gated on its own protocol behavior")]
    fn incomplete_analysis_fork_is_gated_on_the_protocol_behavior() {
        use crate::analyzer::semantic::DispatchBoundaryKind;
        use crate::typestate::ProtocolUncertaintyResolution;

        let base = incomplete_analysis_protocol("preserve_uncertainty", "may");
        let fork = incomplete_analysis_protocol("conservative_finding_reducing", "may");
        let state = base
            .state_id(&crate::typestate::ProtocolStateKey::new("ready").unwrap())
            .unwrap();
        let event = base
            .event_id(&ProtocolEventKey::new("use").unwrap())
            .unwrap();
        assert!(base.is_finding_reducing_event(event));
        assert_eq!(
            base.resolve_uncertainty_events(
                crate::typestate::ProtocolUncertaintyCause::IncompleteAnalysis,
                state,
                brokk_bifrost_flow_api::typestate::protocol::ProtocolObjectCardinality::Unknown,
                std::iter::once(event),
            ),
            Some(ProtocolUncertaintyResolution::PreserveUncertainty { state })
        );
        let Some(ProtocolUncertaintyResolution::StateSet(states)) = fork
            .resolve_uncertainty_events(
                crate::typestate::ProtocolUncertaintyCause::IncompleteAnalysis,
                state,
                brokk_bifrost_flow_api::typestate::protocol::ProtocolObjectCardinality::Unknown,
                std::iter::once(event),
            )
        else {
            panic!("the fork protocol must offer the event's possible state");
        };
        assert!(states.states().len() > 1);

        // The same non-definitive row survives a dispatch boundary only under
        // the protocol that opted into the fork.
        let base_bindings = doubtful_event_plan(&base, true, false);
        assert!(!super::event_survives_dispatch_boundary(
            &base,
            Some(&DispatchBoundaryKind::Unresolved),
            base_bindings.event_bindings().first().unwrap(),
            false,
        ));
        let fork_protocol = incomplete_analysis_protocol("conservative_finding_reducing", "may");
        let fork_bindings = doubtful_event_plan(&fork_protocol, true, false);
        assert!(super::event_survives_dispatch_boundary(
            &fork_protocol,
            Some(&DispatchBoundaryKind::Unresolved),
            fork_bindings.event_bindings().first().unwrap(),
            false,
        ));
        let must_protocol = incomplete_analysis_protocol("conservative_finding_reducing", "must");
        let must_bindings = doubtful_event_plan(&must_protocol, true, false);
        assert!(!super::event_survives_dispatch_boundary(
            &must_protocol,
            Some(&DispatchBoundaryKind::Unresolved),
            must_bindings.event_bindings().first().unwrap(),
            false,
        ));

        // A doubtful subject or transfer with an exact event row is not a
        // selector doubt: it must not fork, and its eligible set stays empty
        // so the incomplete-analysis behavior preserves the state.
        let subject_doubt_bindings = doubtful_event_plan(&fork_protocol, false, false);
        let subject_doubt = subject_doubt_bindings.event_bindings().first().unwrap();
        assert!(!subject_doubt.row_selector_doubt());
        assert!(!super::event_survives_dispatch_boundary(
            &fork_protocol,
            Some(&DispatchBoundaryKind::Unresolved),
            subject_doubt,
            false,
        ));
        assert_eq!(
            fork_protocol.resolve_uncertainty_events(
                crate::typestate::ProtocolUncertaintyCause::IncompleteAnalysis,
                state,
                brokk_bifrost_flow_api::typestate::protocol::ProtocolObjectCardinality::Unknown,
                std::iter::empty(),
            ),
            Some(ProtocolUncertaintyResolution::PreserveUncertainty { state })
        );
        let fork_eligible = [super::EligibleEvent::from_binding(
            fork_bindings.event_bindings().first().unwrap(),
        )];
        assert_eq!(
            super::incomplete_analysis_eligible(
                &fork_protocol,
                fork_bindings.event_bindings().first().unwrap(),
                &fork_eligible,
            )
            .len(),
            1
        );
        let subject_eligible = [super::EligibleEvent::from_binding(subject_doubt)];
        assert!(
            super::incomplete_analysis_eligible(&fork_protocol, subject_doubt, &subject_eligible,)
                .is_empty()
        );

        // Every other behavior keeps the base one-event list. In particular
        // ConservativeTransition reads the list, so narrow it only for the
        // finding-reducing behavior.
        let transition = incomplete_analysis_protocol("conservative_transition", "may");
        let transition_bindings = doubtful_event_plan(&transition, false, false);
        let transition_binding = transition_bindings.event_bindings().first().unwrap();
        let transition_eligible = [super::EligibleEvent::from_binding(transition_binding)];
        assert_eq!(
            super::incomplete_analysis_eligible(
                &transition,
                transition_binding,
                &transition_eligible,
            )
            .len(),
            1
        );
        let Some(ProtocolUncertaintyResolution::StateSet(transition_states)) = transition
            .resolve_uncertainty_events(
                crate::typestate::ProtocolUncertaintyCause::IncompleteAnalysis,
                state,
                brokk_bifrost_flow_api::typestate::protocol::ProtocolObjectCardinality::Unknown,
                std::iter::once(event),
            )
        else {
            panic!("ConservativeTransition must offer the event's possible state");
        };
        assert!(transition_states.states().len() > 1);
        let alias_transition_bindings = doubtful_event_plan(&transition, false, true);
        let alias_transition_binding = alias_transition_bindings.event_bindings().first().unwrap();
        let alias_transition_eligible =
            [super::EligibleEvent::from_binding(alias_transition_binding)];
        assert_eq!(
            super::incomplete_analysis_eligible(
                &transition,
                alias_transition_binding,
                &alias_transition_eligible,
            )
            .len(),
            1
        );
    }
}

const fn uncertainty_kind(cause: ProtocolUncertaintyCause) -> TypestateUncertainty {
    match cause {
        ProtocolUncertaintyCause::AmbiguousDispatch => TypestateUncertainty::AmbiguousDispatch,
        ProtocolUncertaintyCause::UnknownCall => TypestateUncertainty::UnknownCall,
        ProtocolUncertaintyCause::ExternalCall => TypestateUncertainty::ExternalCall,
        ProtocolUncertaintyCause::Escape => TypestateUncertainty::Escape,
        ProtocolUncertaintyCause::IncompleteAnalysis => TypestateUncertainty::IncompleteAnalysis,
    }
}

#[cfg(test)]
use std::cell::Cell;

#[cfg(test)]
struct PollingOutput {
    polls: Cell<usize>,
}

#[cfg(test)]
impl DataflowOutput<TypestateFact> for PollingOutput {
    fn should_continue(&self) -> bool {
        let polls = self.polls.get().saturating_add(1);
        self.polls.set(polls);
        polls <= 2
    }

    fn emit(&mut self, _value: TypestateFact) -> bool {
        true
    }
}

#[test]
fn streamed_mapper_stops_generation_during_expansion() {
    let mut facts = TransferFactSet::new(vec![TypestateFact::zero()]);
    let output = PollingOutput {
        polls: Cell::new(0),
    };
    let generated = Cell::new(0usize);

    let completed = facts.map_stream(&output, |_fact, emit| {
        for _ in 0..1_000_000 {
            generated.set(generated.get().saturating_add(1));
            if !emit(TypestateFact::zero()) {
                return false;
            }
        }
        true
    });

    assert!(!completed);
    assert_eq!(generated.get(), 512);
}
