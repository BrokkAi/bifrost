//! May-source evidence at ordered definition boundaries in a preliminary solve.

use super::correlations::{CorrelationError, charge_entries, check_cancelled};
use crate::analyzer::semantic::{
    CancellationToken, EvidenceCompleteness, ProcedureHandle, ProgramPointHandle, ProgramPointId,
    ProofStatus, SemanticBudget, ValueId,
};
use crate::hash::{HashMap, HashSet};
use crate::value_flow::{
    ValueFlowCarrier, ValueFlowCarrierId, ValueFlowObservationPhase, ValueFlowPlan,
    ValueFlowSourceId, ValueFlowSummaryResult,
};

type Sources = HashMap<ValueFlowSourceId, bool>;
type Carriers = HashMap<ValueFlowCarrierId, Sources>;

/// One may-source question about a solved plan: which sources can `carrier`
/// hold at this boundary?
///
/// Asking requires the preliminary solve to still hold the carrier's facts at
/// `point`, so every question is declared to [`DefinitionSources::new`] first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EvidenceRead {
    pub point: ProgramPointHandle,
    pub boundary: EvidenceBoundary,
    pub carrier: ValueFlowCarrier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EvidenceBoundary {
    /// Before the local effects of the event at this index.
    Before(usize),
    /// After all local effects and explicit sources. Entry receiver ports use
    /// this boundary because root seeds are installed after entry effects,
    /// while actual caller bindings arrive at entry.
    After,
}

impl EvidenceRead {
    /// The question about one local value of `procedure`.
    pub fn of_value(
        procedure: &ProcedureHandle,
        point: ProgramPointId,
        boundary: EvidenceBoundary,
        value: ValueId,
    ) -> Self {
        Self {
            point: procedure
                .point_handle(point)
                .expect("an evidence point is live in its procedure"),
            boundary,
            carrier: ValueFlowCarrier::for_value(
                procedure
                    .value_handle(value)
                    .expect("an evidence value is live in its procedure"),
            ),
        }
    }
}

pub(super) struct DefinitionSources {
    incoming: HashMap<ProgramPointHandle, Carriers>,
    declared: HashMap<ProgramPointHandle, HashSet<ValueFlowCarrier>>,
}

impl DefinitionSources {
    /// Index the may-source evidence the declared reads can ask for.
    ///
    /// Only the facts that reach a declared point can change an answer.
    /// Indexing the whole solve would carry evidence for thousands of points
    /// that nothing reads.
    pub fn new(
        result: &ValueFlowSummaryResult,
        reads: impl IntoIterator<Item = EvidenceRead>,
        budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self, CorrelationError> {
        let mut declared = HashMap::<ProgramPointHandle, HashSet<ValueFlowCarrier>>::default();
        for read in reads {
            declared.entry(read.point).or_default().insert(read.carrier);
        }
        let mut incoming = HashMap::<ProgramPointHandle, Carriers>::default();
        for reached in result.result().reached() {
            check_cancelled(Some(cancellation))?;
            if !declared.contains_key(reached.point()) {
                continue;
            }
            charge_entries(budget, 1)?;
            let fact = result
                .result()
                .fact(reached.fact())
                .expect("a retained fact is interned");
            let (Some(carrier), Some(source)) = (fact.carrier(), fact.source()) else {
                continue;
            };
            let sources = incoming
                .entry(reached.point().clone())
                .or_default()
                .entry(carrier)
                .or_default();
            sources
                .entry(source)
                .and_modify(|uncertain| *uncertain |= !fact.uncertainty().is_empty())
                .or_insert(!fact.uncertainty().is_empty());
        }
        Ok(Self { incoming, declared })
    }

    /// The sources `read` can observe, or `None` when none reach it.
    pub fn observe(
        &self,
        plan: &ValueFlowPlan,
        read: &EvidenceRead,
        budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<(ValueFlowSourceId, bool)>>, CorrelationError> {
        check_cancelled(Some(cancellation))?;
        let EvidenceRead {
            point,
            boundary,
            carrier,
        } = read;
        assert!(
            self.declared
                .get(point)
                .is_some_and(|carriers| carriers.contains(carrier)),
            "an evidence read was declared before the solve was indexed: {read:?}"
        );
        match *boundary {
            EvidenceBoundary::Before(event) => {
                self.before(plan, point, event, carrier, budget, cancellation)
            }
            EvidenceBoundary::After => self.after(plan, point, carrier, budget, cancellation),
        }
    }

    fn after(
        &self,
        plan: &ValueFlowPlan,
        point: &ProgramPointHandle,
        carrier: &ValueFlowCarrier,
        budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<(ValueFlowSourceId, bool)>>, CorrelationError> {
        let observed = self
            .before(plan, point, usize::MAX, carrier, budget, cancellation)?
            .unwrap_or_default();
        charge_entries(budget, observed.len())?;
        let mut sources = observed.into_iter().collect::<Sources>();
        let Some(target) = plan.carrier_id(carrier) else {
            return Ok(None);
        };
        for source in plan.sources_at(point, ValueFlowObservationPhase::AfterEffects) {
            check_cancelled(Some(cancellation))?;
            charge_entries(budget, 1)?;
            if source.carrier != target {
                continue;
            }
            let uncertain = source_is_uncertain(source.spec.proof(), source.spec.completeness());
            sources
                .entry(source.id)
                .and_modify(|old| *old |= uncertain)
                .or_insert(uncertain);
        }
        if sources.is_empty() {
            return Ok(None);
        }
        charge_entries(budget, sources.len())?;
        let mut sources = sources.into_iter().collect::<Vec<_>>();
        sources.sort_unstable_by_key(|(source, _)| *source);
        Ok(Some(sources))
    }

    fn before(
        &self,
        plan: &ValueFlowPlan,
        point: &ProgramPointHandle,
        event: usize,
        carrier: &ValueFlowCarrier,
        budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<(ValueFlowSourceId, bool)>>, CorrelationError> {
        let target = plan.carrier_id(carrier);
        let Some(target) = target else {
            return Ok(None);
        };
        let mut rules = Vec::new();
        for rule in plan.local_rule_views(point) {
            check_cancelled(Some(cancellation))?;
            charge_entries(budget, 1)?;
            if (rule.event_index as usize) >= event {
                break;
            }
            rules.push(rule);
        }
        // Only incoming carriers that can reach this observation are needed.
        // Backward dependency selection uses the same ordered replacement
        // semantics as the forward replay below. In particular, a direct
        // store at event zero only reads its RHS carrier, not every live value.
        let mut needed = HashSet::from_iter([target]);
        for rule in rules.iter().rev() {
            check_cancelled(Some(cancellation))?;
            charge_entries(budget, 1)?;
            if needed.contains(&rule.target) {
                if crate::value_flow::rule_kills_target(rule) {
                    needed.remove(&rule.target);
                }
                needed.insert(rule.source);
            }
        }
        let mut active = clone_carriers(self.incoming.get(point), &needed, budget, cancellation)?;
        for source in plan.sources_at(point, ValueFlowObservationPhase::BeforeEffects) {
            check_cancelled(Some(cancellation))?;
            charge_entries(budget, 1)?;
            if !needed.contains(&source.carrier) {
                continue;
            }
            let uncertain = source_is_uncertain(source.spec.proof(), source.spec.completeness());
            active
                .entry(source.carrier)
                .or_default()
                .entry(source.id)
                .and_modify(|old| *old |= uncertain)
                .or_insert(uncertain);
        }
        for rule in rules {
            check_cancelled(Some(cancellation))?;
            charge_entries(budget, 1)?;
            let sources = clone_sources(active.get(&rule.source), budget, cancellation)?;
            if crate::value_flow::rule_kills_target(&rule) {
                active.remove(&rule.target);
            }
            if let Some(sources) = sources {
                let destination = active.entry(rule.target).or_default();
                for (source, uncertain) in sources {
                    check_cancelled(Some(cancellation))?;
                    charge_entries(budget, 1)?;
                    destination
                        .entry(source)
                        .and_modify(|old| *old |= uncertain || !rule.complete)
                        .or_insert(uncertain || !rule.complete);
                }
            }
        }
        check_cancelled(Some(cancellation))?;
        let Some(sources) = active.remove(&target) else {
            return Ok(None);
        };
        if sources.is_empty() {
            return Ok(None);
        }
        charge_entries(budget, sources.len())?;
        let mut sources = sources.into_iter().collect::<Vec<_>>();
        sources.sort_unstable_by_key(|(source, _)| *source);
        check_cancelled(Some(cancellation))?;
        Ok(Some(sources))
    }
}

fn source_is_uncertain(proof: &ProofStatus, completeness: &EvidenceCompleteness) -> bool {
    !matches!(proof, ProofStatus::Proven) || !matches!(completeness, EvidenceCompleteness::Complete)
}

fn clone_carriers(
    incoming: Option<&Carriers>,
    needed: &HashSet<ValueFlowCarrierId>,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<Carriers, CorrelationError> {
    let mut cloned = Carriers::default();
    let Some(incoming) = incoming else {
        return Ok(cloned);
    };
    for &carrier in needed {
        check_cancelled(Some(cancellation))?;
        charge_entries(budget, 1)?;
        let Some(sources) = incoming.get(&carrier) else {
            continue;
        };
        let cloned_sources =
            clone_sources(Some(sources), budget, cancellation)?.expect("sources are present");
        cloned.insert(carrier, cloned_sources);
    }
    Ok(cloned)
}

fn clone_sources(
    sources: Option<&Sources>,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<Option<Sources>, CorrelationError> {
    let Some(sources) = sources else {
        return Ok(None);
    };
    let mut cloned = Sources::default();
    for (&source, &uncertain) in sources {
        check_cancelled(Some(cancellation))?;
        charge_entries(budget, 1)?;
        cloned.insert(source, uncertain);
    }
    Ok(Some(cloned))
}
