//! Re-evaluate the first search's supports. Topology is immutable; the
//! evidence on an existing summary edge can change after a path is blocked.

use super::*;

pub(super) fn item_edges(derivation: &Derivation) -> usize {
    match derivation {
        Derivation::Root => 0,
        Derivation::Step { hops, .. } => hops.len() + 1,
        Derivation::Summary(step) => step.annotations.len() + 4,
    }
}

pub(super) fn reach_edges(derivation: &ReachDerivation) -> usize {
    match derivation {
        ReachDerivation::Direct { hops, .. } => hops.len() + 1,
        ReachDerivation::Through { hops, .. } => hops.len() + 2,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Node {
    Item(usize),
    Reach(usize),
}

impl<Provider, L> Search<'_, '_, Provider, L>
where
    Provider: CompositionProvider,
    L: ComposeLabels<Fact = Provider::Fact, Function = Provider::Function>,
{
    /// Supports and their edges each share the existing hop ceiling. An
    /// unrecordable support stops the baseline honestly, before witness
    /// selection can depend on it. No second discovery budget is created.
    pub(super) fn reserve_support(&mut self, edges: usize) -> bool {
        if self.recorded_supports >= self.budget.max_hops
            || self.recorded_edges.saturating_add(edges) > self.budget.max_hops
        {
            self.exhaust(BudgetLane::Hops);
            self.stopped = true;
            return false;
        }
        self.recorded_supports += 1;
        self.recorded_edges += edges;
        true
    }

    fn accepted_reaches(&self) -> Vec<usize> {
        self.reaches
            .iter()
            .enumerate()
            .filter_map(|(id, reach)| {
                if !reach.active {
                    return None;
                }
                let Root::Sink(sink, _) = reach.key.root.base() else {
                    return None;
                };
                let accepted = &self.inputs.accepted[sink];
                let labels = self.functions.labels();
                labels
                    .intersects(
                        &labels.apply(
                            self.functions.function(reach.key.function),
                            &self.inputs.sources[reach.key.source.index()].classes,
                        ),
                        accepted,
                    )
                    .then_some(id)
            })
            .collect()
    }

    fn chop(&self, reaches: &[usize]) -> std::collections::HashSet<DurableProcedureKey> {
        let mut chop = std::collections::HashSet::default();
        let mut seen = HashSet::default();
        let mut stack = reaches.iter().copied().map(Node::Reach).collect::<Vec<_>>();
        while let Some(node) = stack.pop() {
            if !seen.insert(node) {
                continue;
            }
            match node {
                Node::Item(id) => {
                    chop.insert(self.items[id].key.procedure.clone());
                    for alternative in &self.items[id].alternatives {
                        match alternative {
                            Derivation::Root => {}
                            Derivation::Step { next, .. } => stack.push(Node::Item(*next)),
                            Derivation::Summary(step) => {
                                stack.push(Node::Item(step.inner));
                                stack.push(Node::Item(step.next));
                            }
                        }
                    }
                }
                Node::Reach(id) => {
                    chop.insert(
                        self.inputs.sources[self.reaches[id].key.source.index()]
                            .point
                            .procedure()
                            .durable_key(),
                    );
                    for alternative in &self.reaches[id].alternatives {
                        match alternative {
                            ReachDerivation::Direct { next, .. } => stack.push(Node::Item(*next)),
                            ReachDerivation::Through { inner, next, .. } => {
                                stack.push(Node::Reach(*inner));
                                stack.push(Node::Item(*next));
                            }
                        }
                    }
                }
            }
        }
        chop
    }

    fn has_certified_member_lane(&self, procedure: &DurableProcedureKey) -> bool {
        self.provider.supports_call_frontier()
            && self
                .closed_candidates
                .get(procedure)
                .and_then(Option::as_ref)
                .is_some_and(|calls| !calls.is_empty())
    }

    /// Acquire the same all-ordinary mask used by the member solve, while
    /// restoring the active cache lane before any projection is requested.
    fn refinement_member_masks(
        &mut self,
        procedure: &DurableProcedureKey,
        request: &mut SemanticRequest<'_>,
    ) -> Result<CallMasks, ComposeError> {
        let active = self.active_member;
        self.activate_lane(true);
        let masks = self.call_masks(procedure, request);
        self.activate_lane(active);
        masks
    }

    pub(super) fn refine(&mut self, request: &mut SemanticRequest<'_>) -> Result<(), ComposeError> {
        let candidates = self.accepted_reaches();
        self.baseline_candidate_pairs = candidates
            .iter()
            .map(|&id| {
                let key = &self.reaches[id].key;
                (key.source, key.root.clone())
            })
            .collect::<HashSet<_>>()
            .len();
        if candidates.is_empty() {
            return Ok(());
        }
        if request.cancellation.is_cancelled() {
            self.note(Incompleteness::Cancelled);
            // Cancellation does not refute any first-search derivation. Name
            // its already materialized source observations without projecting
            // more relations or asking the native resolver for more work.
            for pair in self.current_pairs() {
                let source = &self.inputs.sources[pair.source.index()];
                let endpoint = match &source.carrier {
                    ValueFlowCarrier::Value(value) => {
                        brokk_bifrost_analysis::analyzer::semantic::ValueFlowEndpoint::Value(
                            value.clone(),
                        )
                    }
                    ValueFlowCarrier::Port(port) => {
                        brokk_bifrost_analysis::analyzer::semantic::ValueFlowEndpoint::Port(
                            port.clone(),
                        )
                    }
                    ValueFlowCarrier::Location(_) => continue,
                };
                let Some(value) =
                    brokk_bifrost_analysis::analyzer::semantic::partial_flow::observation_value(
                        &endpoint,
                    )
                else {
                    continue;
                };
                let observation = brokk_bifrost_analysis::analyzer::semantic::BarrierObservation::new(
                    source.point.clone(),
                    value,
                    match source.phase {
                        ValueFlowObservationPhase::BeforeEffects => {
                            brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects
                        }
                        ValueFlowObservationPhase::AfterEffects => {
                            brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::AfterEffects
                        }
                    },
                );
                let mut checks = self
                    .provider
                    .value_type_barrier_checks(&[observation], request)
                    .map_err(|error| classified_provider_error(self.provider, error))?;
                for check in &mut checks {
                    check.decision = brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::Undecided(
                        brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierReason::Cancelled,
                    );
                }
                let omitted_lower_bound = u64::from(checks.len() > 64);
                checks.truncate(64);
                self.barrier_notes
                    .push(super::super::ValueTypeBarrierFindingNotes {
                        source: source.origin.clone(),
                        sink: self
                            .value_flow
                            .expect("value refinement has a value plan")
                            .sink(pair.sink)
                            .expect("a pair sink is live")
                            .key()
                            .clone(),
                        checks,
                        omitted_lower_bound,
                    });
            }
            return Ok(());
        }
        let baseline_pairs = candidates
            .iter()
            .map(|&id| self.reaches[id].key.clone())
            .collect::<HashSet<_>>();
        let chop = self.chop(&candidates);
        debug_assert!(
            chop.iter()
                .all(|procedure| self.visited.contains(procedure))
        );
        self.chop_procedures = chop.len();
        self.refinement_chop = chop.clone();
        self.provider.filter_value_type_barriers(&chop);
        self.replay_filtered(request)?;
        self.refine_undecided_witnesses(&candidates, &chop, request)?;
        if request.cancellation.is_cancelled() {
            self.note(Incompleteness::Cancelled);
        }
        debug_assert!(
            self.accepted_reaches()
                .iter()
                .all(|&id| baseline_pairs.contains(&self.reaches[id].key))
        );
        Ok(())
    }

    /// Both removing strategies use this same fixed-topology algorithm.
    fn replay_filtered(&mut self, request: &mut SemanticRequest<'_>) -> Result<(), ComposeError> {
        let _timing = brokk_bifrost_analysis::profiling::scope("taint.barriers.replay");
        let mut cache = HashMap::default();
        let mut items = Vec::with_capacity(self.items.len());
        for id in 0..self.items.len() {
            let mut retained = Vec::new();
            for alternative in self.items[id].alternatives.clone() {
                if let Some(alternative) = self.refine_item(alternative, &mut cache, request)? {
                    retained.push(alternative);
                }
            }
            items.push(retained);
        }
        let mut reaches = Vec::with_capacity(self.reaches.len());
        for id in 0..self.reaches.len() {
            let mut retained = Vec::new();
            for alternative in self.reaches[id].alternatives.clone() {
                if let Some(alternative) = self.refine_reach(alternative, &mut cache, request)? {
                    retained.push(alternative);
                }
            }
            reaches.push(retained);
        }
        self.replay(&items, &reaches);
        Ok(())
    }

    fn refine_undecided_witnesses(
        &mut self,
        candidates: &[usize],
        global_chop: &std::collections::HashSet<DurableProcedureKey>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(), ComposeError> {
        let lenient = self.current_pairs();
        let mut selected = Vec::new();
        for pair in lenient {
            if !pair.paths.iter().any(|(hops, _)| {
                let labels = self.functions.labels();
                labels.intersects(
                    &labels.apply(
                        &self.functions.hops_value(hops),
                        &self.inputs.sources[pair.source.index()].classes,
                    ),
                    &self.inputs.accepted[&pair.sink],
                )
            }) {
                continue;
            }
            self.provider.filter_value_type_barriers(global_chop);
            let mut notes = Vec::new();
            let mut omitted = 0;
            let mut unavailable = false;
            for (hops, _) in &pair.paths {
                let (checks, complete) = self.witness_checks(hops, request)?;
                if !complete {
                    unavailable = true;
                    omitted = 1;
                }
                for check in checks {
                    if !matches!(
                        check.decision,
                        brokk_bifrost_analysis::analyzer::semantic::ValueTypeBarrierDecision::Undecided(_)
                    ) || notes.contains(&check)
                    {
                        continue;
                    }
                    if notes.len() < 64 {
                        notes.push(check);
                    } else {
                        omitted = 1;
                    }
                }
            }
            if unavailable {
                self.barrier_notes
                    .push(super::super::ValueTypeBarrierFindingNotes {
                        source: self.inputs.sources[pair.source.index()].origin.clone(),
                        sink: self
                            .value_flow
                            .expect("value refinement has a value plan")
                            .sink(pair.sink)
                            .expect("a pair sink is live")
                            .key()
                            .clone(),
                        checks: notes,
                        omitted_lower_bound: omitted,
                    });
                selected.push(pair);
                continue;
            }
            if notes.is_empty() && omitted == 0 {
                self.strict_pairs.push(pair.clone());
                selected.push(pair);
                continue;
            }
            let roots = candidates
                .iter()
                .copied()
                .filter(|&id| {
                    self.reaches[id].key.source == pair.source
                        && self.reaches[id].key.root.base()
                            == &Root::Sink(pair.sink, pair.certificate.clone())
                })
                .collect::<Vec<_>>();
            let chop = self.chop(&roots);
            self.refinement_chop = chop.clone();
            self.strict_replays += 1;
            self.provider.strict_value_type_barriers(&chop);
            self.replay_filtered(request)?;
            let strict = self.current_pairs().into_iter().find(|candidate| {
                candidate.source == pair.source
                    && candidate.sink == pair.sink
                    && candidate.certificate == pair.certificate
                    && candidate.paths.iter().any(|(hops, _)| {
                        let labels = self.functions.labels();
                        labels.intersects(
                            &labels.apply(
                                &self.functions.hops_value(hops),
                                &self.inputs.sources[pair.source.index()].classes,
                            ),
                            &self.inputs.accepted[&pair.sink],
                        )
                    })
            });
            if let Some(strict) = strict {
                self.strict_pairs.push(strict);
            }
            self.barrier_notes
                .push(super::super::ValueTypeBarrierFindingNotes {
                    source: self.inputs.sources[pair.source.index()].origin.clone(),
                    sink: self
                        .value_flow
                        .expect("value refinement has a value plan")
                        .sink(pair.sink)
                        .expect("a pair sink is live")
                        .key()
                        .clone(),
                    checks: notes,
                    omitted_lower_bound: omitted,
                });
            selected.push(pair);
        }
        self.provider.filter_value_type_barriers(global_chop);
        self.refinement_chop = global_chop.clone();
        self.refined_pairs = Some(selected);
        Ok(())
    }

    fn witness_checks(
        &mut self,
        hops: &[Hop],
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Vec<super::super::ValueTypeBarrierCheck>, bool), ComposeError> {
        let mut checks = Vec::new();
        let mut complete = true;
        let mixed = if self.closed_candidates.is_empty() {
            None
        } else {
            match super::super::graph::certified_mixed_path(
                hops,
                self.provider,
                |procedure, call| {
                    self.closed_candidates
                        .get(procedure)
                        .and_then(Option::as_ref)
                        .is_some_and(|calls| calls.contains(&call))
                },
            ) {
                Ok(mixed) => mixed,
                Err(()) => {
                    self.exhaust(BudgetLane::Semantic);
                    return Ok((Vec::new(), false));
                }
            }
        };
        for hop in hops {
            let ordinary = match hop {
                Hop::Stored { ordinary, .. } | Hop::Interior { ordinary, .. } => *ordinary,
                _ => false,
            };
            let previous = self.active_member;
            self.activate_lane(ordinary);
            let result = self.witness_checks_in_lane(hop, ordinary, mixed.as_ref(), request);
            self.activate_lane(previous);
            let (next, hop_complete) = result?;
            complete &= hop_complete;
            checks.extend(next);
            if !hop_complete {
                break;
            }
        }
        Ok((checks, complete))
    }

    fn witness_checks_in_lane(
        &mut self,
        hop: &Hop,
        ordinary: bool,
        mixed: Option<&super::super::graph::CertifiedMixedPath<'_>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(Vec<super::super::ValueTypeBarrierCheck>, bool), ComposeError> {
        use brokk_bifrost_analysis::analyzer::semantic::{BarrierObservation, ObservationPhase};
        let (procedure, from, to, stored, function) = match hop {
            Hop::Stored {
                procedure,
                from,
                to,
                function,
                ..
            } => (
                procedure,
                Endpoint::Port(from.clone()),
                Endpoint::Port(to.clone()),
                true,
                *function,
            ),
            Hop::Interior {
                procedure,
                from,
                to,
                function,
                ..
            } => (procedure, from.clone(), to.clone(), false, *function),
            _ => {
                let mut checks = Vec::new();
                for (procedure, port) in boundary_ports(hop) {
                    checks.extend(
                        self.provider
                            .value_type_barrier_port_checks(procedure, port, request)
                            .map_err(|error| classified_provider_error(self.provider, error))?,
                    );
                }
                return Ok((checks, true));
            }
        };
        let seed = super::super::report::interior_seed(&self.inputs.sources, &from)
            .expect("a recorded seed is a source or port");
        let (observations, target) =
            super::super::report::interior_endpoint_observation(self.value_flow, &to, |write| {
                self.inputs.store_writes[write].clone()
            })
            .expect("a recorded output is not a source or execution");
        let mut _products = None;
        let mut _scalar = None;
        let mut _partitioned = None;
        let special_member = ordinary && self.has_certified_member_lane(procedure);
        let mixed_scalar = !ordinary && mixed.is_some_and(|path| path.contains(procedure));
        let head_replay = matches!(hop, Hop::Stored { .. });
        if let Hop::Stored {
            origin,
            partition_ordinal,
            replay_receipt,
            partition_function,
            partition_restricted,
            ..
        } = hop
        {
            if let Some(failure) = self.provider.head_replay_failure(*replay_receipt) {
                self.note(failure.incompleteness(
                    procedure,
                    "selected head barrier witness partition is unavailable",
                ));
                return Ok((Vec::new(), false));
            }
            let mut _mask_reservation = None;
            let mut ordinary_calls = None;
            if special_member {
                let Some((calls, reservation, _)) =
                    self.refinement_member_masks(procedure, request)?
                else {
                    return Ok((Vec::new(), false));
                };
                if self.stopped {
                    return Ok((Vec::new(), false));
                }
                ordinary_calls = Some(calls);
                _mask_reservation = Some(reservation);
            }
            let masks = ordinary_calls.as_ref().map(|calls| CallProjectionMasks {
                ordinary: Some(calls),
            });
            let restriction =
                partition_restricted.then(|| self.functions.function(*partition_function));
            let Some(products) = self
                .provider
                .projected_head_witness_flows(
                    procedure,
                    &[seed],
                    &observations,
                    *origin,
                    *replay_receipt,
                    *partition_ordinal as usize,
                    restriction,
                    masks,
                    request,
                )
                .map_err(|error| classified_provider_error(self.provider, error))?
            else {
                let failure = self
                    .provider
                    .head_replay_failure(*replay_receipt)
                    .unwrap_or(super::super::HeadReplayFailure::Content);
                self.note(failure.incompleteness(
                    procedure,
                    "selected head barrier witness partition is unavailable",
                ));
                return Ok((Vec::new(), false));
            };
            if products.refused {
                self.exhaust(BudgetLane::Semantic);
                return Ok((Vec::new(), false));
            }
            _products = Some(products);
        } else if special_member {
            let masks = self.refinement_member_masks(procedure, request)?;
            if self.stopped || masks.is_none() {
                return Ok((Vec::new(), false));
            }
            let (ordinary_calls, _mask_reservation, _) = masks.expect("checked masks");
            let masks = CallProjectionMasks {
                ordinary: Some(&ordinary_calls),
            };
            let products = if stored {
                self.provider.projected_stored_interior_flows_for_calls(
                    procedure,
                    &[seed],
                    &observations,
                    true,
                    masks,
                    request,
                )
            } else {
                self.provider.projected_interior_flows_for_calls(
                    procedure,
                    &[seed],
                    &observations,
                    true,
                    masks,
                    request,
                )
            }
            .map_err(|error| classified_provider_error(self.provider, error))?;
            if products.refused {
                self.exhaust(BudgetLane::Semantic);
                return Ok((Vec::new(), false));
            }
            _products = Some(products);
        } else if mixed_scalar {
            _partitioned = Some(
                if stored {
                    self.provider.projected_stored_interior_flows(
                        procedure,
                        &[seed],
                        &observations,
                        true,
                        request,
                    )
                } else {
                    self.provider.projected_interior_flows(
                        procedure,
                        &[seed],
                        &observations,
                        true,
                        request,
                    )
                }
                .map_err(|error| classified_provider_error(self.provider, error))?,
            );
        } else {
            _scalar = Some(
                if stored {
                    self.provider.stored_interior_flows(
                        procedure,
                        &[seed],
                        &observations,
                        true,
                        request,
                    )
                } else {
                    self.provider
                        .interior_flows(procedure, &[seed], &observations, true, request)
                }
                .map_err(|error| classified_provider_error(self.provider, error))?,
            );
        }
        let partitions = _products
            .as_ref()
            .map(|products| &products.partitions)
            .or(_partitioned.as_ref());
        let flows = if let Some(partitions) = partitions {
            let selected = self.functions.function(function);
            partitions
                .iter()
                .find(|(restriction, _)| {
                    if head_replay {
                        return true;
                    }
                    restriction
                        .as_ref()
                        .map_or(function == LabelFunctionId::IDENTITY, |restriction| {
                            restriction == selected
                        })
                })
                .map(|(_, flows)| flows)
        } else {
            _scalar.as_ref()
        };
        let Some(flows) = flows else {
            if let Hop::Stored { replay_receipt, .. } = hop
                && let Some(failure) = self.provider.head_replay_failure(*replay_receipt)
            {
                self.note(failure.incompleteness(
                    procedure,
                    "selected head barrier witness partition is unavailable",
                ));
                return Ok((Vec::new(), false));
            }
            self.note(Incompleteness::Interior {
                procedure: procedure.clone(),
                cause: super::super::IncompleteCause::Content,
                reason: if mixed_scalar {
                    "mixed scalar barrier witness partition is unavailable"
                } else {
                    "ordinary member barrier witness partition is unavailable"
                }
                .into(),
            });
            return Ok((Vec::new(), false));
        };
        if (special_member || mixed_scalar)
            && let Completeness::Incomplete { cause, reason } = &flows.completeness
        {
            self.note(Incompleteness::Interior {
                procedure: procedure.clone(),
                cause: *cause,
                reason: reason.clone(),
            });
        }
        let steps = flows
            .flows
            .iter()
            .find(|flow| flow.seed == 0 && flow.target == target)
            .and_then(|flow| flow.witness.as_deref());
        if (special_member || mixed_scalar) && steps.is_none() {
            let (cause, reason) = match &flows.completeness {
                Completeness::Incomplete { cause, reason } => (*cause, reason.clone()),
                Completeness::Complete => (
                    super::super::IncompleteCause::Content,
                    if mixed_scalar {
                        "mixed scalar barrier witness is unavailable"
                    } else {
                        "ordinary member barrier witness is unavailable"
                    }
                    .into(),
                ),
            };
            self.note(Incompleteness::Interior {
                procedure: procedure.clone(),
                cause,
                reason,
            });
            return Ok((Vec::new(), false));
        }
        let mut values = Vec::new();
        if let Some(steps) = steps {
            for step in steps {
                let point = flows
                    .procedure
                    .point_handle(step.point)
                    .expect("a witness point is live");
                if let Some(value) = step.source {
                    values.push(BarrierObservation::new(
                        point.clone(),
                        value,
                        ObservationPhase::BeforeEffects,
                    ));
                }
                if let Some(value) = step.target {
                    values.push(BarrierObservation::new(point, value, step.phase));
                }
            }
        }
        let complete = !(special_member || mixed_scalar)
            || matches!(flows.completeness, Completeness::Complete);
        Ok((
            self.provider
                .value_type_barrier_checks(&values, request)
                .map_err(|error| classified_provider_error(self.provider, error))?,
            complete,
        ))
    }

    fn refine_item(
        &mut self,
        alternative: Derivation,
        cache: &mut HashMap<Hop, Option<Hop>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Derivation>, ComposeError> {
        Ok(match alternative {
            Derivation::Root => Some(Derivation::Root),
            Derivation::Step { hops, next } => self
                .refine_hops(hops, cache, request)?
                .map(|hops| Derivation::Step { hops, next }),
            Derivation::Summary(step) => {
                let mut step = *step;
                let Some(caller) = self.refine_hop(step.caller, cache, request)? else {
                    return Ok(None);
                };
                let Some(callee) = self.refine_hop(step.callee, cache, request)? else {
                    return Ok(None);
                };
                let Some(annotations) = self.refine_hops(step.annotations, cache, request)? else {
                    return Ok(None);
                };
                step.caller = caller;
                step.callee = callee;
                step.annotations = annotations;
                Some(Derivation::Summary(Box::new(step)))
            }
        })
    }

    fn refine_reach(
        &mut self,
        alternative: ReachDerivation,
        cache: &mut HashMap<Hop, Option<Hop>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<ReachDerivation>, ComposeError> {
        Ok(match alternative {
            ReachDerivation::Direct { hops, next } => self
                .refine_hops(hops, cache, request)?
                .map(|hops| ReachDerivation::Direct { hops, next }),
            ReachDerivation::Through { inner, hops, next } => self
                .refine_hops(hops, cache, request)?
                .map(|hops| ReachDerivation::Through { inner, hops, next }),
        })
    }

    fn refine_hops(
        &mut self,
        hops: Vec<Hop>,
        cache: &mut HashMap<Hop, Option<Hop>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Vec<Hop>>, ComposeError> {
        let mut retained = Vec::with_capacity(hops.len());
        for hop in hops {
            let Some(hop) = self.refine_hop(hop, cache, request)? else {
                return Ok(None);
            };
            retained.push(hop);
        }
        Ok(Some(retained))
    }

    fn refined_quality(
        &mut self,
        procedure: &DurableProcedureKey,
        uncertain: bool,
        crossed: &[Box<[CallSiteId]>],
        target: &Endpoint,
        request: &mut SemanticRequest<'_>,
    ) -> Result<(HopQuality, Box<[CallSiteId]>), ComposeError> {
        let extra = crossed
            .iter()
            .flat_map(|class| class.iter())
            .copied()
            .filter(|call| {
                !self
                    .inputs
                    .dispatches
                    .contains_key(&(procedure.clone(), *call))
            })
            .collect::<HashSet<_>>();
        self.extra_proof_lookups += extra.len();
        // This reads continuation and selected-model evidence. It never calls descend,
        // process_item or add_item, hence cannot expand the frozen topology.
        let ordinary_inventory = self
            .inputs
            .procedures
            .get(procedure)
            .and_then(Option::as_ref)
            .is_some_and(|data| data.certified_calls_empty);
        self.flow_quality(
            procedure,
            ordinary_inventory,
            uncertain,
            crossed,
            target,
            request,
        )
    }

    fn refine_hop(
        &mut self,
        hop: Hop,
        cache: &mut HashMap<Hop, Option<Hop>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Hop>, ComposeError> {
        let lane = match &hop {
            Hop::Stored { ordinary, .. } | Hop::Interior { ordinary, .. } => Some(*ordinary),
            _ => None,
        };
        let previous = self.active_member;
        if let Some(ordinary) = lane {
            self.activate_lane(ordinary);
        }
        let result = self.refine_hop_in_lane(hop, cache, request);
        self.activate_lane(previous);
        result
    }

    fn retain_unreconciled_hop(
        &mut self,
        hop: &Hop,
        cache: &mut HashMap<Hop, Option<Hop>>,
    ) -> Option<Hop> {
        let mut retained = hop.clone();
        match &mut retained {
            Hop::Stored { quality, .. } | Hop::Interior { quality, .. } => {
                *quality = HopQuality::UNCERTAIN;
            }
            _ => unreachable!("only projected hops need member reconciliation"),
        }
        if retained.quality() != hop.quality() && self.changed_edges.insert(hop.clone()) {
            self.changed_edge_qualities += 1;
        }
        cache.insert(hop.clone(), Some(retained.clone()));
        Some(retained)
    }

    fn refine_hop_in_lane(
        &mut self,
        hop: Hop,
        cache: &mut HashMap<Hop, Option<Hop>>,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Option<Hop>, ComposeError> {
        if let Some(retained) = cache.get(&hop) {
            return Ok(retained.clone());
        }
        for (procedure, port) in boundary_ports(&hop) {
            if !self.refinement_chop.contains(procedure) {
                continue;
            }
            let checks = self
                .provider
                .value_type_barrier_port_checks(procedure, port, request)
                .map_err(|error| classified_provider_error(self.provider, error))?;
            if checks
                .iter()
                .any(|check| !self.provider.permits_value_type_barrier(check.decision))
            {
                cache.insert(hop, None);
                return Ok(None);
            }
        }
        if let Hop::Stored { procedure, .. } | Hop::Interior { procedure, .. } = &hop
            && !self.refinement_chop.contains(procedure)
        {
            return Ok(Some(hop));
        }
        let retained = match &hop {
            Hop::Stored {
                procedure,
                origin,
                partition_ordinal,
                replay_receipt,
                partition_function,
                partition_restricted,
                from,
                to,
                function,
                ordinary,
                ..
            } => {
                if let Some(failure) = self.provider.head_replay_failure(*replay_receipt) {
                    self.note(failure.incompleteness(
                        procedure,
                        "selected head refinement partition is unavailable",
                    ));
                    return Ok(self.retain_unreconciled_hop(&hop, cache));
                }
                let mut _reservations = Vec::new();
                let mut _metadata = None;
                let special_member = *ordinary && self.has_certified_member_lane(procedure);
                let projections = if special_member {
                    let masks = self.refinement_member_masks(procedure, request)?;
                    if self.stopped || masks.is_none() {
                        return Ok(self.retain_unreconciled_hop(&hop, cache));
                    }
                    let (ordinary_calls, _mask_reservation, _) = masks.expect("checked masks");
                    let mut products = self
                        .provider
                        .projected_partial_flows_for_calls(
                            procedure,
                            CallProjectionMasks {
                                ordinary: Some(&ordinary_calls),
                            },
                            request,
                        )
                        .map_err(|error| classified_provider_error(self.provider, error))?;
                    if products.refused {
                        self.exhaust(BudgetLane::Semantic);
                        return Ok(self.retain_unreconciled_hop(&hop, cache));
                    }
                    _metadata = products.metadata_reservation.take();
                    _reservations = std::mem::take(&mut products.reservations);
                    std::mem::take(&mut products.partitions)
                } else {
                    self.provider
                        .projected_partial_flows(procedure, request)
                        .map_err(|error| classified_provider_error(self.provider, error))?
                };
                let replay_failure =
                    self.provider
                        .head_replay_failure(*replay_receipt)
                        .or_else(|| {
                            projections.get(*partition_ordinal as usize).and_then(
                                |(_, _, _, candidate)| {
                                    self.provider.head_replay_failure(*candidate)
                                },
                            )
                        });
                if let Some(failure) = replay_failure {
                    self.note(failure.incompleteness(
                        procedure,
                        "selected head refinement partition is unavailable",
                    ));
                    return Ok(self.retain_unreconciled_hop(&hop, cache));
                }
                let selected = self.functions.function(*partition_function);
                let Some((_, partial, _, candidate_receipt)) = projections
                    .get(*partition_ordinal as usize)
                    .filter(|(restriction, _, candidate_origin, candidate_receipt)| {
                        candidate_origin == origin
                            && self
                                .provider
                                .same_head_replay_receipt(*candidate_receipt, *replay_receipt)
                            && restriction.is_some() == *partition_restricted
                            && restriction
                                .as_ref()
                                .is_none_or(|restriction| restriction == selected)
                    })
                else {
                    self.note(Incompleteness::Interior {
                        procedure: procedure.clone(),
                        cause: super::super::IncompleteCause::Content,
                        reason: "selected head refinement partition is unavailable".into(),
                    });
                    return Ok(self.retain_unreconciled_hop(&hop, cache));
                };
                let _ = candidate_receipt;
                let partial = partial.as_ref();
                let member_open = special_member
                    && (partial.outcome != PartialFlowOutcome::Complete
                        || !partial.relations_proven());
                if member_open {
                    if partial.outcome == PartialFlowOutcome::Complete {
                        self.note(Incompleteness::Interior {
                            procedure: procedure.clone(),
                            cause: super::super::IncompleteCause::Content,
                            reason: "ordinary member barrier projection is incomplete".into(),
                        });
                    } else {
                        self.note(Incompleteness::PartialFlows {
                            procedure: procedure.clone(),
                            outcome: partial.outcome,
                        });
                    }
                }
                // A carried member hop (#12777) has no row of its own: it is
                // answered by the whole-return row it was carried from.
                let carried = carried_return_member(to, &partial.ports);
                let flow = partial.flows.iter().find(|flow| {
                    let source = &partial.ports[flow.from.index()];
                    let target = &partial.ports[flow.to.index()];
                    match &carried {
                        None => source == from && target == to,
                        Some((root, selectors, tail)) => {
                            target == root
                                && carry_return_suffix(source, &flow.crossed, selectors, *tail)
                                    .is_some_and(|carried| &carried == from)
                        }
                    }
                });
                match flow {
                    None if partial.outcome != PartialFlowOutcome::Complete || member_open => {
                        Some(Hop::Stored {
                            origin: *origin,
                            partition_ordinal: *partition_ordinal,
                            replay_receipt: *replay_receipt,
                            partition_function: *partition_function,
                            partition_restricted: *partition_restricted,
                            procedure: procedure.clone(),
                            from: from.clone(),
                            to: to.clone(),
                            function: *function,
                            quality: HopQuality::UNCERTAIN,
                            ordinary: *ordinary,
                            crossed: match &hop {
                                Hop::Stored { crossed, .. } => crossed.clone(),
                                _ => unreachable!(),
                            },
                        })
                    }
                    None => None,
                    Some(flow) => {
                        let (quality, crossed) = self.refined_quality(
                            procedure,
                            flow.uncertain,
                            &flow.crossed,
                            &Endpoint::Port(to.clone()),
                            request,
                        )?;
                        let quality = if member_open {
                            quality.conjoin(HopQuality::new(true, false))
                        } else {
                            quality
                        };
                        Some(Hop::Stored {
                            origin: *origin,
                            partition_ordinal: *partition_ordinal,
                            replay_receipt: *replay_receipt,
                            partition_function: *partition_function,
                            partition_restricted: *partition_restricted,
                            procedure: procedure.clone(),
                            from: from.clone(),
                            to: to.clone(),
                            function: *function,
                            quality,
                            ordinary: *ordinary,
                            crossed,
                        })
                    }
                }
            }
            Hop::Interior {
                procedure,
                from,
                to,
                function,
                ordinary,
                ..
            } => {
                let seed = match from {
                    Endpoint::Source(id) => {
                        let source = &self.inputs.sources[id.index()];
                        InteriorSeed::Source {
                            selected_entry: source.selected_entry.clone(),
                            point: source.point.id(),
                            phase: source.phase,
                            carrier: source.carrier.clone(),
                        }
                    }
                    Endpoint::Port(port) => InteriorSeed::Port(port.clone()),
                    Endpoint::Writeback {
                        call,
                        heap,
                        storage,
                        ..
                    } => {
                        let PartialFlowPort::Heap {
                            selectors, tail, ..
                        } = heap
                        else {
                            unreachable!("a writeback names a heap output");
                        };
                        InteriorSeed::Writeback {
                            call: *call,
                            storage: storage.clone(),
                            selectors: selectors.clone(),
                            tail: *tail,
                        }
                    }
                    _ => unreachable!("an interior seed is a source or input port"),
                };
                // A carried member target (#12777) is no projected port: it is
                // observed at the whole-return port it was carried from.
                let carried_to = match to {
                    Endpoint::Port(port) => self.procedure(procedure, request)?.and_then(|data| {
                        carried_return_member(port, &data.flows.ports)
                            .map(|(root, _, _)| Endpoint::Port(root))
                    }),
                    _ => None,
                };
                let (observations, target) = super::super::report::interior_endpoint_observation(
                    self.value_flow,
                    carried_to.as_ref().unwrap_or(to),
                    |write| self.inputs.store_writes[write].clone(),
                )
                .expect("an interior output is not a source or execution");
                let mut _reservations = Vec::new();
                let mut _metadata = None;
                let special_member = *ordinary && self.has_certified_member_lane(procedure);
                let projections = if special_member {
                    let masks = self.refinement_member_masks(procedure, request)?;
                    if self.stopped || masks.is_none() {
                        return Ok(self.retain_unreconciled_hop(&hop, cache));
                    }
                    let (ordinary_calls, _mask_reservation, _) = masks.expect("checked masks");
                    let mut products = self
                        .provider
                        .projected_interior_flows_for_calls(
                            procedure,
                            &[seed],
                            &observations,
                            false,
                            CallProjectionMasks {
                                ordinary: Some(&ordinary_calls),
                            },
                            request,
                        )
                        .map_err(|error| classified_provider_error(self.provider, error))?;
                    if products.refused {
                        self.exhaust(BudgetLane::Semantic);
                        return Ok(self.retain_unreconciled_hop(&hop, cache));
                    }
                    _metadata = products.metadata_reservation.take();
                    _reservations = std::mem::take(&mut products.reservations);
                    std::mem::take(&mut products.partitions)
                } else {
                    self.provider
                        .projected_interior_flows(procedure, &[seed], &observations, false, request)
                        .map_err(|error| classified_provider_error(self.provider, error))?
                };
                let selected = self.functions.function(*function);
                let flows = projections.into_iter().find_map(|(restriction, flows)| {
                    (restriction
                        .as_ref()
                        .map_or(*function == LabelFunctionId::IDENTITY, |restriction| {
                            restriction == selected
                        }))
                    .then_some(flows)
                });
                let flows = flows.expect("a recorded hop's label partition is stable");
                let incomplete = !matches!(flows.completeness, Completeness::Complete);
                if let Completeness::Incomplete { reason, cause } = flows.completeness {
                    self.note(Incompleteness::Interior {
                        cause,
                        procedure: procedure.clone(),
                        reason,
                    });
                }
                let flow = flows.flows.iter().find(|flow| flow.target == target);
                match flow {
                    // An unavailable projection cannot prove a barrier killed
                    // the original path. Keep its positive evidence partial.
                    None if incomplete => {
                        let Hop::Interior {
                            procedure,
                            from,
                            to,
                            crossed,
                            function,
                            ..
                        } = &hop
                        else {
                            unreachable!("this branch refines an interior edge")
                        };
                        Some(Hop::Interior {
                            procedure: procedure.clone(),
                            from: from.clone(),
                            to: to.clone(),
                            function: *function,
                            quality: HopQuality::UNCERTAIN,
                            ordinary: *ordinary,
                            crossed: crossed.clone(),
                        })
                    }
                    None => None,
                    Some(flow) => {
                        let (quality, crossed) = self.refined_quality(
                            procedure,
                            flow.uncertain,
                            &flow.crossed,
                            to,
                            request,
                        )?;
                        let quality = if special_member && incomplete {
                            quality.conjoin(HopQuality::new(true, false))
                        } else {
                            quality
                        };
                        Some(Hop::Interior {
                            procedure: procedure.clone(),
                            from: from.clone(),
                            to: to.clone(),
                            function: *function,
                            quality,
                            ordinary: *ordinary,
                            crossed,
                        })
                    }
                }
            }
            _ => Some(hop.clone()),
        };
        if retained
            .as_ref()
            .is_some_and(|retained| retained.quality() != hop.quality())
            && self.changed_edges.insert(hop.clone())
        {
            self.changed_edge_qualities += 1;
        }
        cache.insert(hop, retained.clone());
        Ok(retained)
    }

    /// Least fixpoint of the retained supports, with the original context and
    /// label-function keys. Only grounded supports become witnesses; cycles
    /// alone cannot manufacture a path. No provider lookup happens here.
    fn replay(&mut self, items: &[Vec<Derivation>], reaches: &[Vec<ReachDerivation>]) {
        let mut dependents: HashMap<Node, Vec<(Node, usize)>> = HashMap::default();
        let mut queue = std::collections::VecDeque::new();
        let mut queued = HashSet::default();
        for (id, alternatives) in items.iter().enumerate() {
            for (index, alternative) in alternatives.iter().enumerate() {
                let owner = (Node::Item(id), index);
                let dependencies = match alternative {
                    Derivation::Root => Vec::new(),
                    Derivation::Step { next, .. } => vec![Node::Item(*next)],
                    Derivation::Summary(step) => {
                        vec![Node::Item(step.inner), Node::Item(step.next)]
                    }
                };
                for dependency in dependencies {
                    dependents.entry(dependency).or_default().push(owner);
                }
                queue.push_back(owner);
                queued.insert(owner);
            }
        }
        for (id, alternatives) in reaches.iter().enumerate() {
            for (index, alternative) in alternatives.iter().enumerate() {
                let owner = (Node::Reach(id), index);
                let dependencies = match alternative {
                    ReachDerivation::Direct { next, .. } => vec![Node::Item(*next)],
                    ReachDerivation::Through { inner, next, .. } => {
                        vec![Node::Reach(*inner), Node::Item(*next)]
                    }
                };
                for dependency in dependencies {
                    dependents.entry(dependency).or_default().push(owner);
                }
                queue.push_back(owner);
                queued.insert(owner);
            }
        }
        for item in &mut self.items {
            item.active = false;
            item.quality = HopQuality::UNCERTAIN;
        }
        for reach in &mut self.reaches {
            reach.active = false;
            reach.quality = HopQuality::UNCERTAIN;
        }
        while let Some((node, index)) = queue.pop_front() {
            queued.remove(&(node, index));
            let changed = match node {
                Node::Item(id) => {
                    let alternative = &items[id][index];
                    let quality = match alternative {
                        Derivation::Root => Some(self.items[id].root_quality),
                        Derivation::Step { hops, next } => self.items[*next]
                            .active
                            .then(|| Hop::path_quality(hops).conjoin(self.items[*next].quality)),
                        Derivation::Summary(step) => (self.items[step.inner].active
                            && self.items[step.next].active)
                            .then(|| {
                                step.caller
                                    .quality()
                                    .conjoin(step.callee.quality())
                                    .conjoin(Hop::path_quality(&step.annotations))
                                    .conjoin(self.items[step.inner].quality)
                                    .conjoin(self.items[step.next].quality)
                            }),
                    };
                    let Some(quality) = quality else {
                        continue;
                    };
                    let item = &mut self.items[id];
                    if !item.active {
                        item.active = true;
                        item.quality = quality;
                        item.derivations = Derivations::new(quality, alternative.clone());
                        true
                    } else if item
                        .derivations
                        .improve(item.quality, quality, alternative.clone())
                    {
                        item.quality = item.quality.join(quality);
                        true
                    } else {
                        false
                    }
                }
                Node::Reach(id) => {
                    let alternative = &reaches[id][index];
                    let quality = match alternative {
                        ReachDerivation::Direct { hops, next } => {
                            self.items[*next].active.then(|| {
                                Hop::path_quality(hops)
                                    .conjoin(self.items[*next].quality)
                                    .conjoin(
                                        match self.inputs.sources
                                            [self.reaches[id].key.source.index()]
                                        .evidence
                                        {
                                            EndpointEvidence::Known(quality) => quality,
                                            EndpointEvidence::Unknown => HopQuality::CERTAIN,
                                        },
                                    )
                            })
                        }
                        ReachDerivation::Through { inner, hops, next } => {
                            (self.reaches[*inner].active && self.items[*next].active).then(|| {
                                Hop::path_quality(hops)
                                    .conjoin(self.reaches[*inner].quality)
                                    .conjoin(self.items[*next].quality)
                            })
                        }
                    };
                    let Some(quality) = quality else {
                        continue;
                    };
                    let reach = &mut self.reaches[id];
                    if !reach.active {
                        reach.active = true;
                        reach.quality = quality;
                        reach.derivations = Derivations::new(quality, alternative.clone());
                        true
                    } else if reach
                        .derivations
                        .improve(reach.quality, quality, alternative.clone())
                    {
                        reach.quality = reach.quality.join(quality);
                        true
                    } else {
                        false
                    }
                }
            };
            if changed {
                for &dependent in dependents.get(&node).into_iter().flatten() {
                    if queued.insert(dependent) {
                        queue.push_back(dependent);
                    }
                }
            }
        }
    }
}

fn boundary_ports(hop: &Hop) -> Vec<(&DurableProcedureKey, &PartialFlowPort)> {
    match hop {
        Hop::Caller {
            call,
            callee,
            actual,
            formal,
            ..
        } => vec![(&call.0, actual), (callee, formal)],
        Hop::Callee {
            call,
            callee,
            from,
            to,
            ..
        } => {
            let mut ports = vec![(callee, from)];
            if let Endpoint::Port(to) = to {
                ports.push((&call.0, to));
            }
            ports
        }
        Hop::Model {
            call,
            actual,
            result,
            ..
        } => vec![(&call.0, actual), (&call.0, result)],
        Hop::Unmodeled {
            call,
            input,
            output,
        }
        | Hop::ClosedCall {
            call,
            input,
            output,
            ..
        }
        | Hop::OrdinaryCallSlot {
            call,
            input,
            output,
            ..
        } => vec![(&call.0, input), (&call.0, output)],
        Hop::Closure {
            parent,
            closure,
            binding,
            slot,
            ..
        } => vec![(parent, binding), (closure, slot)],
        _ => Vec::new(),
    }
}
