//! Solve-local pruning of facts about procedure-local values nothing reads again.
//!
//! A value is live at a point when some path from that point still reads it.
//! Dropping a dead value's fact at an edge target cannot change an answer, and
//! keeps a large procedure from carrying every value to every later point. The
//! client supplies the reads, because only it knows what its transfers consume.

use std::cell::{RefCell, RefMut};

use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, GenKillFacts, LiveValueSets,
    live_values, live_values_successors_first,
};
use crate::analyzer::semantic::partial_flow::ports::DirectAwaits;
use crate::analyzer::semantic::{
    CancellationToken, CaptureSource, ProcedureHandle, ProgramPointHandle, ProgramPointId,
    SemanticEffect, SemanticValueKind,
};
use crate::dataflow::DataflowOutput;
use crate::hash::{HashMap, HashSet};

use super::{
    ValueFlowCarrier, ValueFlowCarrierId, ValueFlowFact, ValueFlowObservationPhase, ValueFlowPlan,
    rule_kills_target,
};

/// A flat per-procedure cap, independent of the request's remaining budget.
const PROCEDURE_LIVENESS_BUDGET: usize = 1_000_000;

/// The 64-bit words the dense point-by-value tables of one plan may take at
/// once (64 MiB).
const PLAN_LIVENESS_TABLE_WORDS: usize = 8 * 1024 * 1024;

#[derive(Debug)]
struct ProcedureValueLiveness {
    /// The live sets, and the values the client keeps at every point.
    /// `None` when liveness is unavailable, so every value counts as live.
    live: Option<(LiveValueSets, Option<Vec<bool>>)>,
}

impl ProcedureValueLiveness {
    fn is_live(&self, point: usize, value: usize) -> bool {
        self.live.as_ref().is_none_or(|(live, kept)| {
            live.live_in(point, value) || kept.as_ref().is_some_and(|kept| kept[value])
        })
    }
}

/// Value liveness for the procedures one solve visits, computed on first use.
#[derive(Debug)]
pub(crate) struct ValueLiveness {
    procedures: RefCell<HashMap<ProcedureHandle, ProcedureValueLiveness>>,
    /// The largest table to build. A client may set a limit only if what it
    /// publishes does not show which procedures have a table.
    max_table_words: usize,
}

impl Default for ValueLiveness {
    fn default() -> Self {
        Self {
            procedures: RefCell::default(),
            max_table_words: usize::MAX,
        }
    }
}

/// `None` when the client cannot provide `T` for the procedure.
type Available<T> = Result<Option<T>, CfgAlgorithmError<ProgramPointId>>;

impl ValueLiveness {
    /// Whether a fact about `carrier` must be kept on arrival at `target`, for a
    /// client that also observes every fact reaching an exceptional exit and
    /// every value a procedure exit projects.
    ///
    /// `reads` returns the procedure's facts, or `None` when the client cannot
    /// enumerate them. Every value is kept then, and also when the computation
    /// is cancelled or exceeds its budget.
    pub(crate) fn keeps(
        &self,
        plan: &ValueFlowPlan,
        target: &ProgramPointHandle,
        carrier: ValueFlowCarrierId,
        cancellation: &CancellationToken,
        reads: impl FnOnce(&ProcedureHandle, &mut CfgAlgorithmRequest<'_>) -> Available<GenKillFacts>,
    ) -> bool {
        let procedure = target.procedure();
        let Some(value) = local_value(plan, procedure, carrier) else {
            return true;
        };
        if target.id() == procedure.semantics().exceptional_exit_point()
            || cancellation.is_cancelled()
        {
            return true;
        }
        self.procedure(procedure, cancellation, |procedure, request| {
            let Some(facts) = reads(procedure, request)? else {
                return Ok(None);
            };
            let live = live_values(procedure.semantics(), &facts, request)?;
            Ok(Some((live, Some(exit_projected_values(procedure)))))
        })
        .is_live(target.id().index(), value)
    }

    /// The liveness of `procedure`, computed on first use.
    ///
    /// Live-in is the may-union over all successors, including exceptional
    /// edges, so a value is dead only when no path from the point reads it.
    /// Transfer at an edge source runs before its target is tested: a result it
    /// writes is judged by its own liveness, and an operand it consumed can go.
    fn procedure(
        &self,
        procedure: &ProcedureHandle,
        cancellation: &CancellationToken,
        compute: impl FnOnce(
            &ProcedureHandle,
            &mut CfgAlgorithmRequest<'_>,
        ) -> Available<(LiveValueSets, Option<Vec<bool>>)>,
    ) -> RefMut<'_, ProcedureValueLiveness> {
        RefMut::map(self.procedures.borrow_mut(), |procedures| {
            procedures
                .entry(procedure.clone())
                .or_insert_with(|| ProcedureValueLiveness {
                    live: self.live_values(procedure, cancellation, compute),
                })
        })
    }

    fn live_values(
        &self,
        procedure: &ProcedureHandle,
        cancellation: &CancellationToken,
        compute: impl FnOnce(
            &ProcedureHandle,
            &mut CfgAlgorithmRequest<'_>,
        ) -> Available<(LiveValueSets, Option<Vec<bool>>)>,
    ) -> Option<(LiveValueSets, Option<Vec<bool>>)> {
        if table_words(procedure) > self.max_table_words {
            return None;
        }
        let mut budget = CfgAlgorithmBudget::uniform(PROCEDURE_LIVENESS_BUDGET);
        let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
        match compute(procedure, &mut request) {
            Ok(live) => live,
            Err(CfgAlgorithmError::ExceededBudget(_) | CfgAlgorithmError::Cancelled { .. }) => None,
            Err(CfgAlgorithmError::InvalidNode(node)) => {
                panic!("validated CFG contains invalid node {node:?}")
            }
        }
    }
}

/// The 64-bit words of `procedure`'s dense point-by-value table.
fn table_words(procedure: &ProcedureHandle) -> usize {
    let semantics = procedure.semantics();
    let row = semantics.values().len().div_ceil(u64::BITS as usize);
    semantics.points().len().saturating_mul(row)
}

/// The largest table to build so that all tables together stay within `limit`.
///
/// Tables are admitted smallest first. The answer depends only on which bodies
/// the plan holds, never on the order a solve enters them or on what an earlier
/// solve replayed, and a plan holding fewer bodies admits no fewer of them.
fn max_table_words(limit: usize, mut tables: Vec<usize>) -> usize {
    tables.sort_unstable();
    let mut kept = 0usize;
    for words in tables {
        kept = kept.saturating_add(words);
        // Building a table holds two more of its size.
        if kept.saturating_add(words.saturating_mul(2)) > limit {
            return words - 1;
        }
    }
    usize::MAX
}

/// Value liveness for one plan, shared by every solve of that plan.
///
/// Reads and kills both come from the rules the solve executes, not from the
/// IR. An IR definition can lack a retained rule, and dropping its target would
/// lose a fact the solve still carries, so no procedure has to be excluded for
/// having incomplete semantics.
pub(crate) struct PlanLiveness<'plan> {
    plan: &'plan ValueFlowPlan,
    observed: HashMap<ProgramPointHandle, Vec<ValueFlowCarrierId>>,
    values: ValueLiveness,
    cancellation: CancellationToken,
}

impl<'plan> PlanLiveness<'plan> {
    /// `observed` names the facts the client reads from the solved relation
    /// itself. Facts that no transfer, sink or observation reads are dropped,
    /// so the result answers nothing else about local values.
    pub(crate) fn new(
        plan: &'plan ValueFlowPlan,
        observed: impl IntoIterator<Item = (ProgramPointHandle, ValueFlowCarrier)>,
        cancellation: &CancellationToken,
    ) -> Self {
        // A callee's exit facts are reused by callers this plan does not know,
        // so what a return edge reads must be kept for every plan alike.
        assert!(
            plan.return_rule_sources()
                .all(|source| !matches!(source, ValueFlowCarrier::Value(_))),
            "a return edge reads ports and locations, which are never dropped"
        );
        let mut by_point = HashMap::<ProgramPointHandle, Vec<_>>::default();
        for (point, carrier) in observed {
            // A carrier the plan does not hold has no facts to keep.
            if let Some(carrier) = plan.carrier_id(&carrier) {
                by_point.entry(point).or_default().push(carrier);
            }
        }
        Self {
            plan,
            observed: by_point,
            values: ValueLiveness {
                max_table_words: max_table_words(
                    PLAN_LIVENESS_TABLE_WORDS,
                    // The plan may also list its root among the snapshots.
                    plan.mounted_procedures()
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .map(table_words)
                        .collect(),
                ),
                ..ValueLiveness::default()
            },
            cancellation: cancellation.clone(),
        }
    }

    /// Build no liveness table, so every procedure falls back.
    #[cfg(test)]
    pub(crate) fn without_tables(mut self) -> Self {
        self.values.max_table_words = 0;
        self
    }

    pub(crate) const fn plan(&self) -> &'plan ValueFlowPlan {
        self.plan
    }

    /// Whether `fact` must be kept on arrival at `target`.
    ///
    /// At an exit the answer comes from the exit alone, whether or not liveness
    /// is available. A reusable summary publishes what reaches an exit, so that
    /// must not depend on which other bodies the plan holds.
    pub(crate) fn keeps(&self, target: &ProgramPointHandle, fact: ValueFlowFact) -> bool {
        let procedure = target.procedure();
        let Some((carrier, value)) = fact.carrier().and_then(|carrier| {
            local_value(self.plan, procedure, carrier).map(|value| (carrier, value))
        }) else {
            return true;
        };
        let semantics = procedure.semantics();
        if target.id() == semantics.normal_exit_point()
            || target.id() == semantics.exceptional_exit_point()
        {
            return self.reads_at(target).any(|read| read == carrier);
        }
        self.cancellation.is_cancelled()
            || self
                .values
                .procedure(procedure, &self.cancellation, |procedure, request| {
                    let semantics = procedure.semantics();
                    let facts = self.value_reads(procedure, request)?;
                    // A long body needs this order: Python numbers a statement's
                    // points against the direction they run in.
                    let live = live_values_successors_first(semantics, &facts, request)?;
                    Ok(Some((live, None)))
                })
                .is_live(target.id().index(), value)
    }

    /// Everything that reads a carrier's fact while it is held at `point`.
    fn reads_at<'a>(
        &'a self,
        point: &'a ProgramPointHandle,
    ) -> impl Iterator<Item = ValueFlowCarrierId> + 'a {
        let plan = self.plan;
        let procedure = point.procedure();
        let triggers = [
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowObservationPhase::AfterEffects,
        ]
        .into_iter()
        .flat_map(|phase| plan.sources_at(point, phase))
        .filter(|source| source.activation_triggers.is_some())
        .map(|source| source.carrier);
        let calls = procedure
            .semantics()
            .point(point.id())
            .expect("validated point")
            .events
            .iter()
            .filter_map(|event| match event.effect {
                SemanticEffect::Invoke { call_site } => Some(
                    procedure
                        .call_site_handle(call_site)
                        .expect("an invoke event names a live call"),
                ),
                _ => None,
            })
            .flat_map(|call| plan.call_read_carriers(&call).collect::<Vec<_>>());
        let observed = self.observed.get(point).into_iter().flatten().copied();
        plan_reads_at(plan, point)
            .chain(triggers)
            .chain(calls)
            .chain(observed)
    }

    fn value_reads(
        &self,
        procedure: &ProcedureHandle,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<GenKillFacts, CfgAlgorithmError<ProgramPointId>> {
        let plan = self.plan;
        let semantics = procedure.semantics();
        let mut facts = GenKillFacts::new(semantics.points().len(), semantics.values().len());
        for point in semantics.points() {
            request.visit_node()?;
            let handle = procedure.point_handle(point.id).expect("validated point");
            for carrier in self.reads_at(&handle) {
                record_read(&mut facts, plan, procedure, point.id, carrier, request)?;
            }
            for rule in plan.local_rule_views(&handle).filter(rule_kills_target) {
                if let Some(value) = local_value(plan, procedure, rule.target) {
                    facts.record_killed(point.id.index(), value);
                }
            }
        }
        Ok(facts)
    }
}

/// The dense index of `carrier` when it is a local value of `procedure`.
fn local_value(
    plan: &ValueFlowPlan,
    procedure: &ProcedureHandle,
    carrier: ValueFlowCarrierId,
) -> Option<usize> {
    match plan.carrier(carrier) {
        Some(ValueFlowCarrier::Value(value)) if value.procedure() == procedure => {
            Some(value.id().index())
        }
        _ => None,
    }
}

/// The carriers the plan's own local rules and sinks read at `point`.
pub(crate) fn plan_reads_at<'a>(
    plan: &'a ValueFlowPlan,
    point: &'a ProgramPointHandle,
) -> impl Iterator<Item = ValueFlowCarrierId> + 'a {
    plan.local_rule_views(point).map(|rule| rule.source).chain(
        [
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowObservationPhase::AfterEffects,
        ]
        .into_iter()
        .flat_map(|phase| {
            plan.sink_bindings_at(point, phase)
                .map(|(_, carrier)| carrier)
        }),
    )
}

/// Record that the client reads `carrier` at `point`, beyond what the IR shows.
///
/// An authored transfer may consume an argument at the continuation, and a sink
/// can observe a value at procedure exit. These are uses at their exact points,
/// not reasons to retain the carrier for the remainder of the procedure.
pub(crate) fn record_read(
    facts: &mut GenKillFacts,
    plan: &ValueFlowPlan,
    procedure: &ProcedureHandle,
    point: ProgramPointId,
    carrier: ValueFlowCarrierId,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<(), CfgAlgorithmError<ProgramPointId>> {
    request.visit_node()?;
    if let Some(value) = local_value(plan, procedure, carrier) {
        facts.record_generated(point.index(), value);
    }
    Ok(())
}

/// The values a caller, a handler or a closure can observe after a point that
/// no longer reads them, indexed by value.
fn exit_projected_values(procedure: &ProcedureHandle) -> Vec<bool> {
    let semantics = procedure.semantics();
    let mut retained = vec![false; semantics.values().len()];
    for value in semantics.values() {
        retained[value.id.index()] = matches!(
            value.kind,
            SemanticValueKind::Parameter { .. }
                | SemanticValueKind::Receiver { .. }
                | SemanticValueKind::Return
                | SemanticValueKind::Exception
        );
    }
    for point in semantics.points() {
        for event in &point.events {
            if let SemanticEffect::ProcedureReturn { value: Some(value) }
            | SemanticEffect::Throw { value: Some(value) } = event.effect
            {
                retained[value.index()] = true;
            }
        }
    }
    for call in semantics.call_sites() {
        if let Some(thrown) = call.thrown {
            retained[thrown.index()] = true;
        }
        // A directly awaited lazy call's return lands on its await's
        // resume value at the call's continuation, before the resume
        // point defines that value (#18156).
        if let Some(direct) = DirectAwaits::for_call(procedure, call.id) {
            retained[direct.result.index()] = true;
        }
    }
    for capture in semantics.captures() {
        retained[capture.callable.index()] = true;
        match capture.captured {
            CaptureSource::Value(value) => retained[value.index()] = true,
            CaptureSource::Location(location) => {
                let location = semantics
                    .memory_location(location)
                    .expect("validated capture location");
                for value in location.kind.used_values() {
                    retained[value.index()] = true;
                }
            }
        }
    }
    retained
}

/// Forward only the rows `keeps` accepts. A dropped row is not a refusal, so
/// the transfer that emitted it continues.
pub(crate) struct FilteredOutput<'a, Row, Keeps> {
    pub output: &'a mut dyn DataflowOutput<Row>,
    pub keeps: Keeps,
}

impl<Row, Keeps: Fn(&Row) -> bool> DataflowOutput<Row> for FilteredOutput<'_, Row, Keeps> {
    fn should_continue(&self) -> bool {
        self.output.should_continue()
    }

    fn reserve_rows(&mut self, rows: usize) -> bool {
        self.output.reserve_rows(rows)
    }

    fn emit(&mut self, row: Row) -> bool {
        if (self.keeps)(&row) {
            self.output.emit(row)
        } else {
            self.output.should_continue()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ProcedureValueLiveness, max_table_words};
    use crate::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, DenseUsizeGraph, GenKillFacts,
        live_values,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;

    #[test]
    fn exhausted_liveness_budget_keeps_every_value() {
        let graph = DenseUsizeGraph::new(2, [(0, 1)]);
        let mut facts = GenKillFacts::new(2, 2);
        facts.record_generated(1, 0);
        let cancellation = CancellationToken::default();
        let mut budget = CfgAlgorithmBudget::uniform(0);
        let computed = live_values(
            &graph,
            &facts,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        );
        assert!(matches!(
            computed,
            Err(CfgAlgorithmError::ExceededBudget(_))
        ));
        let unavailable = ProcedureValueLiveness {
            live: computed.ok().map(|live| (live, None)),
        };
        assert!((0..2).all(|value| unavailable.is_live(0, value)));
    }

    #[test]
    fn table_admission_depends_only_on_the_bodies_of_the_plan() {
        // Tables 4 and 9 hold 4 + 9 + 18 = 31 words while the second is built.
        assert_eq!(max_table_words(31, vec![9, 4]), usize::MAX);
        assert_eq!(max_table_words(30, vec![9, 4]), 8);
        assert_eq!(max_table_words(30, vec![4, 9]), 8);
        // A plan that replays the smaller body still admits the larger one.
        assert_eq!(max_table_words(30, vec![9]), usize::MAX);
        // Equal tables are admitted or refused together.
        assert_eq!(max_table_words(30, vec![9, 9, 4, 0]), 8);
    }
}
