//! Temporal identity of procedure-local bindings at guard points.
//!
//! A static predecessor walk can say that a temporary was once copied from a
//! local binding, but it cannot say that the binding has not been overwritten
//! since that copy.  This analysis keeps only the bindings that are still
//! current at each CFG point.  Alternatives meet by intersection: a
//! provenance absent from one incoming path is not a proof at the join.
//!
//! Only a guard-subject query can observe the result, so state is carried for
//! the values such a query can name and for the values that copy into one.
//! Every other value would carry state that nothing reads.

use std::collections::VecDeque;

use super::correlations::{
    CorrelationError, admit_set_entry, charge_edges, charge_entries, check_cancelled,
    correlation_event_candidate, open_bindings_from_copy_graph, produced_value, record_entry_work,
    tested_boolean_bindings_from_copy_graph, unknown_write_bindings,
};
use super::is_assignment_transfer_marker;
use crate::analyzer::WorkspaceAnalyzer;
use crate::analyzer::semantic::type_flow::{GuardCallActuals, SavedResultRead};
use crate::analyzer::semantic::{
    BindingOriginIndex, CancellationToken, GuardFact, GuardPredicate, ProcedureHandle,
    ProcedureSemantics, ProgramPointId, SemanticBudget, SemanticEffect, SemanticValueKind,
    SemanticWork, TypeFlowAdapter, ValueFlowKind, ValueId,
};
use crate::hash::{HashMap, HashSet};

/// The still-current lexical binding for each supported guard subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GuardBindings {
    saved_by_guard: Vec<Vec<ValueId>>,
    /// The bindings guard call actuals may still equal at their decision,
    /// sorted. See [`JoinedRow`].
    joined: Vec<JoinedRow>,
    by_guard: Vec<Option<ValueId>>,
    /// Exit state at the points a query may name.  See [`queried_points`].
    exits: HashMap<ProgramPointId, State>,
    /// The values a query may name.  See [`queried_values`].
    queried: HashSet<ValueId>,
    /// The points a query may name.  See [`queried_points`].
    retained: HashSet<ProgramPointId>,
    /// Values on a structured identity path from a boolean literal to a guard
    /// that correlation analysis can refine. This reuses the copy graph the
    /// binding analysis already built instead of rescanning every event.
    correlation_bindings: Vec<ValueId>,
    /// Every local whose storage an opaque effect can replace. Correlation
    /// refinement consumes the same inventory, so retain it with the copy
    /// graph result instead of rescanning the procedure's events.
    open_bindings: HashSet<ValueId>,
    /// Every local/parameter/receiver binding in deterministic order.
    data_bindings: Vec<ValueId>,
    /// Event indices that can replace a data or boolean component, grouped by
    /// dense program-point index.
    correlation_events: Vec<Vec<usize>>,
}

/// One binding a value handed to a guard's condition call may still equal at
/// the decision, on some path from the call: the guard's index, what the
/// binding was handed as, and the binding.
type JoinedRow = (usize, Handed, ValueId);

/// What a [`JoinedRow`]'s binding was handed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Handed {
    /// Anything handed to a call nested in the tested expression, including
    /// contents the adapter cannot list. Each such row constrains the guard.
    Nested,
    /// One direct argument of the directly tested call.
    Tested(ValueId),
    /// Anything a spread handed the directly tested call, listed or not.
    TestedSpread,
}

impl GuardBindings {
    pub(super) fn saved_for_guard(&self, index: usize) -> &[ValueId] {
        self.saved_by_guard.get(index).map_or(&[], Vec::as_slice)
    }

    /// The bindings that calls nested in a guard's tested expression were
    /// handed, equal at the decision on at least one path.
    pub(super) fn nested_actuals_for_guard(
        &self,
        index: usize,
    ) -> impl Iterator<Item = ValueId> + '_ {
        self.joined_rows(index, Handed::Nested)
    }

    /// The bindings one actual of the directly tested call equals at the
    /// decision on at least one path.
    pub(super) fn tested_actual_for_guard(
        &self,
        index: usize,
        value: ValueId,
    ) -> impl Iterator<Item = ValueId> + '_ {
        self.joined_rows(index, Handed::Tested(value))
    }

    /// The bindings spreads in the directly tested call may have handed it,
    /// listed or not, kept at the decision on at least one path.
    pub(super) fn tested_spread_for_guard(
        &self,
        index: usize,
    ) -> impl Iterator<Item = ValueId> + '_ {
        self.joined_rows(index, Handed::TestedSpread)
    }

    fn joined_rows(&self, index: usize, actual: Handed) -> impl Iterator<Item = ValueId> + '_ {
        let start = self
            .joined
            .partition_point(|&(guard, tested, _)| (guard, tested) < (index, actual));
        self.joined[start..]
            .iter()
            .take_while(move |&&(guard, tested, _)| (guard, tested) == (index, actual))
            .map(|&(_, _, binding)| binding)
    }

    pub(super) fn census(&self) -> crate::analyzer::semantic::SemanticWork {
        crate::analyzer::semantic::SemanticWork {
            nested_entries: self.by_guard.len()
                + self.saved_by_guard.len()
                + self.saved_by_guard.iter().map(Vec::len).sum::<usize>()
                + self.joined.len()
                + self.exits.len()
                + self.exits.values().map(State::size).sum::<usize>()
                + self.queried.len()
                + self.retained.len()
                + self.correlation_bindings.len()
                + self.open_bindings.len()
                + self.data_bindings.len()
                + self.correlation_events.len()
                + self.correlation_events.iter().map(Vec::len).sum::<usize>(),
            ..Default::default()
        }
    }

    pub(super) fn binding_for_guard(&self, guard_index: usize) -> Option<ValueId> {
        self.by_guard.get(guard_index).copied().flatten()
    }

    /// The binding one adapter-supplied subject still equals at a point.
    ///
    /// The subject must be one [`queried_values`] admits and the point one
    /// [`queried_points`] admits.  Anything else carries no state, so
    /// answering it would silently report "not proven" for a value this
    /// analysis never tracked.
    pub(super) fn binding_at_point(
        &self,
        point: ProgramPointId,
        subject: ValueId,
    ) -> Option<ValueId> {
        assert!(
            self.queried.contains(&subject),
            "a binding query names a guard subject or an adapter refinement subject"
        );
        assert!(
            self.retained.contains(&point),
            "a binding query names a guard point or a normal continuation"
        );
        self.exits
            .get(&point)
            .and_then(|state| state.current.get(&subject))
            .copied()
    }

    pub(super) fn correlation_bindings(&self) -> &[ValueId] {
        &self.correlation_bindings
    }

    pub(super) fn open_bindings(&self) -> &HashSet<ValueId> {
        &self.open_bindings
    }

    pub(super) fn data_bindings(&self) -> &[ValueId] {
        &self.data_bindings
    }

    pub(super) fn correlation_events(&self) -> &[Vec<usize>] {
        &self.correlation_events
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State {
    /// A value is mapped only when it is known to equal the current value in
    /// one lexical binding.  Missing entries are deliberately unproven.
    current: HashMap<ValueId, ValueId>,
}

impl State {
    fn entry(bindings: &HashSet<ValueId>, tracked: &HashSet<ValueId>) -> Self {
        Self {
            current: bindings
                .iter()
                .copied()
                .filter(|binding| tracked.contains(binding))
                .map(|binding| (binding, binding))
                .collect(),
        }
    }

    fn clear_value(&mut self, value: ValueId) {
        self.current.remove(&value);
    }

    fn invalidate_binding(&mut self, binding: ValueId, tracked: &HashSet<ValueId>) {
        if !tracked.contains(&binding) {
            // Every origin this map records is a tracked binding, because the
            // entry state and this method are the only places that install
            // one, so an untracked binding is nobody's origin.
            debug_assert!(
                self.current.values().all(|origin| *origin != binding),
                "an untracked binding is not the origin of a tracked value"
            );
            return;
        }
        self.current
            .retain(|value, origin| *value == binding || *origin != binding);
        self.current.insert(binding, binding);
    }

    fn copy(&mut self, source: ValueId, target: ValueId, tracked: &HashSet<ValueId>) {
        super::copy_tracked_value(&mut self.current, source, target, tracked);
    }

    fn intersect(&mut self, other: &Self) -> bool {
        let before = self.current.len();
        self.current.retain(|value, binding| {
            other
                .current
                .get(value)
                .is_some_and(|other_binding| other_binding == binding)
        });
        before != self.current.len()
    }

    fn size(&self) -> usize {
        self.current.len()
    }
}

/// Derive the binding that each supported guard subject still equals.
///
/// The result is indexed by the procedure's validated `guard_facts()` order.
/// A missing entry means that the subject was never an identity read, was
/// overwritten, or did not survive every incoming CFG path.
///
/// `nested_entries` is charged for retained state alone: the entries stored
/// per point for the fixpoint, the entries kept in the exit map at a queried
/// point, and the per-procedure indexes. The copy a visit works on is
/// transient and is not charged; the propagation that makes those visits is
/// charged one `control_edges` unit per edge traversal. The cache derivation
/// scope refunds scratch on every returned outcome and admits only the result census.
pub(super) fn derive(
    workspace: &WorkspaceAnalyzer,
    adapter: &dyn TypeFlowAdapter,
    procedure: &ProcedureHandle,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<GuardBindings, CorrelationError> {
    check_cancelled(Some(cancellation))?;
    let semantics = procedure.semantics();
    let binding_origins = BindingOriginIndex::new(procedure);
    let bindings = semantics
        .values()
        .iter()
        .filter(|value| value.kind.is_binding())
        .map(|value| value.id)
        .collect::<HashSet<_>>();
    check_cancelled(Some(cancellation))?;
    charge_entries(budget, bindings.len().saturating_add(1))?;
    let actuals = adapter
        .guard_condition_call_actuals(workspace, procedure, cancellation)
        .map_err(|_| CorrelationError::Cancelled {
            timed_out: cancellation.is_timed_out(),
        })?;
    assert!(
        actuals.is_empty() || actuals.len() == semantics.guard_facts().len(),
        "one set of call actuals per guard fact"
    );
    // The adapter's table stays live until derivation returns.
    charge_entries(
        budget,
        actuals.len()
            + actuals
                .iter()
                .map(|handed| {
                    handed.nested.len()
                        + handed.tested.len()
                        + handed.tested_spread.len()
                        + handed.nested_open.len()
                        + usize::from(handed.tested_open.is_some())
                })
                .sum::<usize>(),
    )?;
    let queried = queried_values(
        workspace,
        adapter,
        procedure,
        &actuals,
        budget,
        cancellation,
    )?;
    let TrackedValues {
        values: tracked,
        reverse_copies,
        forward_copies,
        address_sources,
        correlation_events,
    } = tracked_values(semantics, &bindings, &queried, budget, cancellation)?;
    let correlation_bindings = tested_boolean_bindings_from_copy_graph(
        semantics,
        &reverse_copies,
        &forward_copies,
        budget,
        Some(cancellation),
    )?;
    let open =
        open_bindings_from_copy_graph(semantics, &bindings, &reverse_copies, &address_sources);
    check_cancelled(Some(cancellation))?;
    charge_entries(budget, open.len().saturating_add(1))?;

    let entry = semantics.entry_point();
    let point_count = semantics.points().len();
    let retained = queried_points(semantics, budget, cancellation)?;
    check_cancelled(Some(cancellation))?;
    charge_entries(budget, point_count.saturating_mul(2).saturating_add(1))?;
    let mut incoming = vec![None::<State>; point_count];
    let mut exits = HashMap::<ProgramPointId, State>::default();
    let entry_state = State::entry(&bindings, &tracked);
    charge_entries(budget, entry_state.size())?;
    incoming[entry.index()] = Some(entry_state);
    let mut queued = vec![false; point_count];
    queued[entry.index()] = true;
    check_cancelled(Some(cancellation))?;
    charge_entries(budget, 1)?;
    let mut worklist = VecDeque::from([entry]);
    let transfer = TransferContext {
        semantics,
        bindings: &bindings,
        tracked: &tracked,
        open: &open,
        binding_origins: &binding_origins,
        cancellation,
    };

    while let Some(point_id) = worklist.pop_front() {
        check_cancelled(Some(cancellation))?;
        queued[point_id.index()] = false;
        // The visit's working copy is transient: it is charged only where it
        // becomes retained state, below and at the exit map.
        let mut state = incoming[point_id.index()]
            .as_ref()
            .expect("a scheduled binding-refinement point is reachable")
            .clone();
        transfer_point(&transfer, point_id, &mut state)?;
        if retained.contains(&point_id) {
            let previous = exits.get(&point_id).map_or(0, State::size);
            charge_entries(budget, state.size().saturating_sub(previous))?;
            budget.release_admission(SemanticWork {
                nested_entries: previous.saturating_sub(state.size()),
                ..SemanticWork::default()
            });
            exits.insert(point_id, state.clone());
        }

        for (_edge_id, edge) in semantics.successor_edges(point_id) {
            check_cancelled(Some(cancellation))?;
            charge_edges(budget, 1)?;
            let target = edge.target_point.index();
            let changed = if let Some(existing) = &mut incoming[target] {
                // Intersection only removes entries, so this join retains
                // nothing new and charges nothing new.
                let previous = existing.size();
                let changed = existing.intersect(&state);
                budget.release_admission(SemanticWork {
                    nested_entries: previous - existing.size(),
                    ..SemanticWork::default()
                });
                changed
            } else {
                charge_entries(budget, state.size())?;
                incoming[target] = Some(state.clone());
                true
            };
            if changed && !queued[target] {
                queued[target] = true;
                worklist.push_back(edge.target_point);
            }
        }
    }

    check_cancelled(Some(cancellation))?;
    let guard_count = semantics.guard_facts().len();
    charge_entries(budget, guard_count.saturating_add(1))?;
    let mut by_guard = Vec::with_capacity(guard_count);
    for guard in semantics.guard_facts() {
        check_cancelled(Some(cancellation))?;
        record_entry_work(budget, 1);
        let subject = guard_predicate_subject(guard);
        let binding = subject
            .and_then(|subject| exits.get(&guard.point)?.current.get(&subject))
            .copied();
        by_guard.push(binding);
    }

    let sites = adapter
        .saved_result_sites(workspace, procedure, cancellation)
        .map_err(|_| CorrelationError::Cancelled {
            timed_out: cancellation.is_timed_out(),
        })?;
    // A read the entry-rooted fixpoint never reached cannot hand its value
    // to any call, so neither walk starts from one.
    assert!(
        incoming[entry.index()].is_some(),
        "the entry point is reached"
    );
    let mut reads = LexicalReads::default();
    let saved_by_guard = saved_guard_arguments(
        semantics,
        &bindings,
        sites,
        &incoming,
        &mut reads,
        budget,
        cancellation,
    )?;
    let joined = joined_guard_actuals(
        semantics,
        &bindings,
        &exits,
        &actuals,
        &incoming,
        &mut reads,
        budget,
        cancellation,
    )?;
    let mut data_bindings = bindings.into_iter().collect::<Vec<_>>();
    data_bindings.sort_unstable();
    Ok(GuardBindings {
        saved_by_guard,
        joined,
        by_guard,
        exits,
        queried,
        retained,
        correlation_bindings,
        open_bindings: open,
        data_bindings,
        correlation_events,
    })
}

/// Trace possible saved names statically. Only the argument must survive
/// on a path from its read to the decision.
fn saved_guard_arguments(
    semantics: &ProcedureSemantics,
    bindings: &HashSet<ValueId>,
    sites: brokk_bifrost_analysis::analyzer::semantic::type_flow::SavedResultSites,
    incoming: &[Option<State>],
    index: &mut LexicalReads,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<Vec<Vec<ValueId>>, CorrelationError> {
    // With no row writing a tested name, leave queried and the budget
    // untouched. An empty table supplies &[] to the planner.
    let mut writers = HashMap::<ValueId, Vec<usize>>::default();
    for (i, row) in sites.rows.iter().enumerate() {
        check_cancelled(Some(cancellation))?;
        for target in &row.targets {
            writers.entry(*target).or_default().push(i);
        }
    }
    if writers.is_empty()
        || sites.guard_reads.iter().all(|reads| {
            reads
                .as_ref()
                .is_some_and(|names| names.iter().all(|name| !writers.contains_key(name)))
        })
    {
        return Ok(Vec::new());
    }
    let guards = semantics.guard_facts();
    assert_eq!(guards.len(), sites.guard_reads.len());
    charge_entries(budget, guards.len())?;
    let mut result = vec![Vec::new(); guards.len()];
    for rows in writers.values() {
        charge_entries(budget, rows.len())?;
    }
    let LexicalReadIndex { copies, reads } =
        index.get(semantics, bindings, budget, cancellation)?;
    // Cache reachable rows for repeated tests of the same name. A missing
    // extent anywhere in the dependency chain admits every row.
    let mut closure = HashMap::<ValueId, Option<Vec<usize>>>::default();
    let mut candidates = vec![Vec::new(); sites.rows.len()];
    for (index, tested) in sites.guard_reads.into_iter().enumerate() {
        check_cancelled(Some(cancellation))?;
        let mut all = tested.is_none();
        let mut selected = HashSet::default();
        for root in tested.into_iter().flatten() {
            if !writers.contains_key(&root) {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = closure.entry(root) {
                let mut stack = vec![root];
                let mut names = HashSet::default();
                let mut rows = HashSet::default();
                while let Some(name) = stack.pop() {
                    check_cancelled(Some(cancellation))?;
                    if !names.insert(name) {
                        continue;
                    }
                    charge_entries(budget, 1)?;
                    for &i in writers.get(&name).into_iter().flatten() {
                        if rows.insert(i) {
                            let row = &sites.rows[i];
                            charge_entries(budget, 1 + row.reads.len())?;
                            if row.unlocated {
                                all = true;
                                break;
                            }
                            stack.extend(&row.reads);
                        }
                    }
                    if all {
                        break;
                    }
                }
                entry.insert((!all).then(|| rows.into_iter().collect()));
            }
            let Some(rows) = &closure[&root] else {
                all = true;
                break;
            };
            charge_entries(budget, rows.len())?;
            selected.extend(rows.iter().copied());
        }
        if all {
            charge_entries(budget, sites.rows.len())?;
            selected.extend(0..sites.rows.len());
        }
        for i in selected {
            candidates[i].push(index);
        }
    }

    #[derive(Default)]
    struct Argument {
        seeds: Vec<(ProgramPointId, usize)>,
        guards: HashMap<ProgramPointId, Vec<usize>>,
    }
    let mut arguments = HashMap::<ValueId, Argument>::default();
    for (row, indices) in sites.rows.into_iter().zip(candidates) {
        if indices.is_empty() {
            continue;
        }
        check_cancelled(Some(cancellation))?;
        // An unreached call returns no result for any decision to read.
        let open = row
            .open
            .iter()
            .copied()
            .filter(|continuation| incoming[continuation.index()].is_some())
            .collect::<Vec<_>>();
        if !open.is_empty() {
            // Both lists are scratch for this row's one solve.
            charge_entries(budget, open.len() + indices.len())?;
            let decisions = indices.iter().map(|&i| guards[i].point).collect::<Vec<_>>();
            bindings_surviving_open_calls(
                semantics,
                bindings,
                &open,
                &decisions,
                budget,
                cancellation,
                |budget, decision, binding| {
                    // Duplicates are released after the final sort below.
                    charge_entries(budget, 1)?;
                    result[indices[decision]].push(binding);
                    Ok(())
                },
            )?;
            budget.release_admission(SemanticWork {
                nested_entries: open.len() + indices.len(),
                ..SemanticWork::default()
            });
        }
        if row.actuals.is_empty() {
            continue;
        }
        charge_entries(budget, row.actuals.len())?;
        let actuals = super::tracked_copy_sources(
            copies,
            row.actuals.into_iter().collect(),
            budget,
            cancellation,
        )?;
        let mut bindings_in_row = HashSet::default();
        for value in &actuals {
            for read in reads.get(value).into_iter().flatten() {
                if incoming[read.point.index()].is_none() {
                    continue;
                }
                charge_entries(budget, 1)?;
                let arg = arguments.entry(read.binding).or_default();
                arg.seeds.push((read.point, read.event + 1));
                if bindings_in_row.insert(read.binding) {
                    charge_entries(budget, indices.len())?;
                    for &i in &indices {
                        arg.guards.entry(guards[i].point).or_default().push(i);
                    }
                }
            }
        }
        super::release_copy_closure(copies, &actuals, budget);
    }
    for (binding, mut arg) in arguments {
        let mut seen = HashSet::default();
        let mut queue = VecDeque::new();
        let mut enqueue = |queue: &mut VecDeque<_>,
                           budget: &mut SemanticBudget,
                           fact|
         -> Result<(), CorrelationError> {
            if !seen.contains(&fact) {
                admit_set_entry(budget, &mut seen, fact)?;
                queue.push_back(fact);
            }
            Ok(())
        };
        for seed in arg.seeds {
            enqueue(&mut queue, budget, seed)?;
        }
        while let Some((id, start)) = queue.pop_front() {
            check_cancelled(Some(cancellation))?;
            let point = semantics
                .point(id)
                .expect("read or successor names a point");
            // Assigning the argument ends its survival on this path.
            if point.events[start..].iter().any(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::Assignment { target, .. } if target == binding
                )
            }) {
                continue;
            }
            if let Some(indices) = arg.guards.remove(&id) {
                for i in indices {
                    result[i].push(binding);
                }
                if arg.guards.is_empty() {
                    break;
                }
            }
            for (_, edge) in semantics.successor_edges(id) {
                charge_edges(budget, 1)?;
                enqueue(&mut queue, budget, (edge.target_point, 0))?;
            }
        }
    }
    // Every pushed entry was charged at least once, so the duplicates a
    // sort removes can be released.
    for row in &mut result {
        let pushed = row.len();
        row.sort_unstable();
        row.dedup();
        budget.release_admission(SemanticWork {
            nested_entries: pushed - row.len(),
            ..SemanticWork::default()
        });
    }
    Ok(result)
}

/// The identity copies between temporaries and the lexical reads that feed
/// them, found once per procedure when a consumer first needs them.
#[derive(Default)]
struct LexicalReads(Option<LexicalReadIndex>);

struct LexicalReadIndex {
    /// Sources of each non-binding copy target.
    copies: HashMap<ValueId, Vec<ValueId>>,
    /// Every occurrence of a lexical read, by the temporary it fills. Stops
    /// at bindings, so a temporary can be read in several lowerings.
    reads: HashMap<ValueId, Vec<SavedResultRead>>,
}

impl LexicalReads {
    fn get(
        &mut self,
        semantics: &ProcedureSemantics,
        bindings: &HashSet<ValueId>,
        budget: &mut SemanticBudget,
        cancellation: &CancellationToken,
    ) -> Result<&LexicalReadIndex, CorrelationError> {
        if self.0.is_none() {
            // tracked_values has already discarded its temporary copy graph.
            let mut copies = HashMap::<ValueId, Vec<ValueId>>::default();
            let mut reads = HashMap::<ValueId, Vec<_>>::default();
            for point in semantics.points() {
                check_cancelled(Some(cancellation))?;
                for (i, event) in point.events.iter().enumerate() {
                    if let Some((read, temp)) = SavedResultRead::at(semantics, point.id, i) {
                        charge_entries(budget, 1)?;
                        reads.entry(temp).or_default().push(read);
                        continue;
                    }
                    let (source, target) = match event.effect {
                        SemanticEffect::Assignment { target, value } => (value, target),
                        SemanticEffect::ValueFlow {
                            kind,
                            source,
                            target,
                        } if is_identity_flow(kind)
                            && !is_assignment_transfer_marker(point, i, source, target) =>
                        {
                            (source, target)
                        }
                        _ => continue,
                    };
                    if source != target && !bindings.contains(&target) {
                        charge_entries(budget, 1)?;
                        copies.entry(target).or_default().push(source);
                    }
                }
            }
            self.0 = Some(LexicalReadIndex { copies, reads });
        }
        Ok(self.0.as_ref().expect("the index was just built"))
    }
}

/// Resolve the values a guard's condition handed to calls to the bindings
/// they may still equal at the decision.
///
/// A value that equals one binding on every path into the decision is that
/// binding, which the must-alias state answers directly. Any other value, such
/// as `v or w` or `v if flag else w`, copies from several reads; the bindings
/// it may hold are those some path from a read keeps unassigned through the
/// call's return and on to the decision. Each guard is walked on its own: a
/// value handed to one guard's call says nothing about another guard.
#[allow(clippy::too_many_arguments)]
fn joined_guard_actuals(
    semantics: &ProcedureSemantics,
    bindings: &HashSet<ValueId>,
    exits: &HashMap<ProgramPointId, State>,
    actuals: &[GuardCallActuals],
    incoming: &[Option<State>],
    reads: &mut LexicalReads,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<Vec<JoinedRow>, CorrelationError> {
    // Each row is admitted once, when first found, so the admitted rows are
    // the retained rows at every moment.
    let mut rows = HashSet::<JoinedRow>::default();
    for (index, (guard, handed)) in semantics.guard_facts().iter().zip(actuals).enumerate() {
        check_cancelled(Some(cancellation))?;
        let nested = handed.nested.iter().map(|actual| (actual, Handed::Nested));
        let tested = handed
            .tested
            .iter()
            .map(|actual| (actual, Handed::Tested(actual.value)));
        let tested_spread = handed
            .tested_spread
            .iter()
            .map(|actual| (actual, Handed::TestedSpread));
        for (actual, key) in nested.chain(tested).chain(tested_spread) {
            let fast = exits
                .get(&guard.point)
                .and_then(|state| state.current.get(&actual.value));
            if let Some(&binding) = fast {
                admit_set_entry(budget, &mut rows, (index, key, binding))?;
                continue;
            }
            let Some(continuation) = actual.continuation else {
                continue;
            };
            let read_index = reads.get(semantics, bindings, budget, cancellation)?;
            bindings_reaching_guard(
                semantics,
                read_index,
                incoming,
                actual.value,
                continuation,
                guard.point,
                (index, key),
                &mut rows,
                budget,
                cancellation,
            )?;
        }
        // An unreached call hands nothing to the decision. The nested calls
        // share one solve; the tested call's contents count only for an
        // unmodeled call, so it keeps its own key and solve.
        let nested_open = handed
            .nested_open
            .iter()
            .copied()
            .filter(|continuation| incoming[continuation.index()].is_some())
            .collect::<Vec<_>>();
        let tested_open = handed
            .tested_open
            .filter(|continuation| incoming[continuation.index()].is_some());
        for (calls, key) in [
            (nested_open.as_slice(), Handed::Nested),
            (tested_open.as_slice(), Handed::TestedSpread),
        ] {
            if calls.is_empty() {
                continue;
            }
            bindings_surviving_open_calls(
                semantics,
                bindings,
                calls,
                &[guard.point],
                budget,
                cancellation,
                |budget, _, binding| admit_set_entry(budget, &mut rows, (index, key, binding)),
            )?;
        }
    }
    let mut joined = rows.into_iter().collect::<Vec<_>>();
    joined.sort_unstable();
    Ok(joined)
}

/// Add a row for each binding whose read can still be `value` at `guard`:
/// some path runs from the read, through the point where the call returned,
/// to the decision without a lexical assignment to the binding.
///
/// Only a lexical assignment ends a binding's survival; any other write
/// leaves the binding in place, which only adds uncertainty. The point where
/// the call returned is never itself a barrier, because its events cannot be
/// split into those before and after the call. A binding that already has
/// this row is not walked again.
#[allow(clippy::too_many_arguments)]
fn bindings_reaching_guard(
    semantics: &ProcedureSemantics,
    index: &LexicalReadIndex,
    incoming: &[Option<State>],
    value: ValueId,
    continuation: ProgramPointId,
    guard_point: ProgramPointId,
    (guard, key): (usize, Handed),
    rows: &mut HashSet<JoinedRow>,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<(), CorrelationError> {
    let sources = super::tracked_copy_sources(
        &index.copies,
        HashSet::from_iter([value]),
        budget,
        cancellation,
    )?;
    let occurrences = sources
        .iter()
        .map(|source| index.reads.get(source).map_or(0, Vec::len))
        .sum::<usize>();
    charge_entries(budget, occurrences)?;
    let mut seeds = sources
        .iter()
        .flat_map(|source| index.reads.get(source).into_iter().flatten())
        .filter(|read| incoming[read.point.index()].is_some())
        .copied()
        .collect::<Vec<_>>();
    super::release_copy_closure(&index.copies, &sources, budget);
    seeds.sort_unstable_by_key(|read| (read.binding, read.point, read.event));
    for group in seeds.chunk_by(|left, right| left.binding == right.binding) {
        let binding = group[0].binding;
        if rows.contains(&(guard, key, binding)) {
            continue;
        }
        // Every queued fact is in `seen`, which carries the admission.
        let mut seen = HashSet::<(ProgramPointId, usize, bool)>::default();
        let mut queue = VecDeque::new();
        for read in group {
            let fact = (read.point, read.event + 1, false);
            if !seen.contains(&fact) {
                admit_set_entry(budget, &mut seen, fact)?;
                queue.push_back(fact);
            }
        }
        let mut reached = false;
        while let Some((id, start, mut passed)) = queue.pop_front() {
            check_cancelled(Some(cancellation))?;
            let point = semantics
                .point(id)
                .expect("a read or successor names a live point");
            passed |= id == continuation;
            // Assigning the binding ends its survival on this path.
            if id != continuation
                && point.events[start..].iter().any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::Assignment { target, .. } if target == binding
                    )
                })
            {
                continue;
            }
            if passed && id == guard_point {
                reached = true;
                break;
            }
            for (_, edge) in semantics.successor_edges(id) {
                charge_edges(budget, 1)?;
                let fact = (edge.target_point, 0, passed);
                if !seen.contains(&fact) {
                    admit_set_entry(budget, &mut seen, fact)?;
                    queue.push_back(fact);
                }
            }
        }
        // The walk's visited set is scratch: a blocked walk keeps nothing.
        budget.release_admission(SemanticWork {
            nested_entries: seen.len(),
            ..SemanticWork::default()
        });
        if reached {
            admit_set_entry(budget, rows, (guard, key, binding))?;
        }
    }
    budget.release_admission(SemanticWork {
        nested_entries: occurrences,
        ..SemanticWork::default()
    });
    Ok(())
}

/// Pass `keep` each decision index and binding such that some path from one
/// of `calls`, the normal continuations of calls handed contents the adapter
/// cannot list, to that decision leaves the binding lexically unassigned.
/// Any binding may be among those contents, so each one that may still hold
/// its value at the decision is constrained. As in
/// [`bindings_reaching_guard`], the point where such a call returned is never
/// a barrier, even when a loop reaches it again, and only a lexical
/// assignment is one, including an assignment at the decision itself.
///
/// One walk from the calls numbers the region they reach and finds the
/// bindings it assigns. A binding nothing there assigns survives at every
/// reached decision. For the rest, one may-reaching-definitions solve over
/// the region answers every decision at once: a virtual root that defines
/// each assigned binding leads to every call, each assignment kills its
/// binding, and a binding survives where its definition still reaches. The
/// region and the solver's tables are scratch, charged before they are built
/// and released before returning.
fn bindings_surviving_open_calls(
    semantics: &ProcedureSemantics,
    bindings: &HashSet<ValueId>,
    calls: &[ProgramPointId],
    decisions: &[ProgramPointId],
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
    mut keep: impl FnMut(&mut SemanticBudget, usize, ValueId) -> Result<(), CorrelationError>,
) -> Result<(), CorrelationError> {
    use crate::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, DenseUsizeGraph, GenKillFacts,
        reaching_definitions,
    };
    // Paths to a lone decision end at its first arrival, so the walk need
    // not continue past it. Paths to one of several decisions may pass
    // through another.
    let stop = match decisions {
        [decision] => Some(*decision),
        _ => None,
    };
    // The forward walk numbers every point the calls reach, calls first, and
    // records the edges between them. Every table in this function is
    // scratch, charged as it grows and released at the end.
    let mut forward = HashMap::<ProgramPointId, usize>::default();
    let mut points = Vec::<ProgramPointId>::new();
    let mut forward_edges = Vec::<(usize, usize)>::new();
    let mut queue = VecDeque::new();
    for &call in calls {
        if let std::collections::hash_map::Entry::Vacant(entry) = forward.entry(call) {
            charge_entries(budget, 2)?;
            entry.insert(points.len());
            points.push(call);
            queue.push_back(call);
        }
    }
    let call_nodes = points.len();
    while let Some(id) = queue.pop_front() {
        check_cancelled(Some(cancellation))?;
        if stop == Some(id) {
            continue;
        }
        let from = forward[&id];
        for (_, edge) in semantics.successor_edges(id) {
            charge_edges(budget, 1)?;
            let target = edge.target_point;
            let to = match forward.entry(target) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    charge_entries(budget, 2)?;
                    entry.insert(points.len());
                    points.push(target);
                    queue.push_back(target);
                    points.len() - 1
                }
            };
            charge_entries(budget, 1)?;
            forward_edges.push((from, to));
        }
    }
    // The backward walk from the decisions keeps the points on some path
    // from a call to a decision, so a tail after the last decision or an
    // exceptional exit that never reaches one adds nothing to the solve. It
    // stops at the calls: the root reaches each call directly, so a path
    // through an earlier call adds nothing either.
    let backward = 3 * points.len() + forward_edges.len();
    charge_entries(budget, backward)?;
    let mut predecessors = vec![Vec::new(); points.len()];
    for &(from, to) in &forward_edges {
        predecessors[to].push(from);
    }
    let mut sliced = vec![false; points.len()];
    let mut stack = Vec::with_capacity(points.len());
    for decision in decisions {
        if let Some(&node) = forward.get(decision)
            && !sliced[node]
        {
            sliced[node] = true;
            stack.push(node);
        }
    }
    while let Some(node) = stack.pop() {
        check_cancelled(Some(cancellation))?;
        if node < call_nodes {
            continue;
        }
        for &from in &predecessors[node] {
            charge_edges(budget, 1)?;
            if !sliced[from] {
                sliced[from] = true;
                stack.push(from);
            }
        }
    }
    drop((predecessors, stack));
    // Node 0 is the virtual root; the sliced points follow in forward order.
    charge_entries(budget, points.len())?;
    let mut dense = vec![0; points.len()];
    let mut region = 1;
    for (node, slot) in dense.iter_mut().enumerate() {
        if sliced[node] {
            *slot = region;
            region += 1;
        }
    }
    let mut edges = Vec::<(usize, usize)>::new();
    for node in (0..call_nodes).filter(|&node| sliced[node]) {
        charge_entries(budget, 1)?;
        edges.push((0, dense[node]));
    }
    for &(from, to) in &forward_edges {
        if sliced[from] && sliced[to] {
            charge_entries(budget, 1)?;
            edges.push((dense[from], dense[to]));
        }
    }
    // Each binding assigned in the slice gets a dense definition index;
    // `kills` lists where each is assigned. A call is never a barrier.
    let mut definitions = HashMap::<ValueId, usize>::default();
    let mut kills = Vec::<(usize, usize)>::new();
    for node in (call_nodes..points.len()).filter(|&node| sliced[node]) {
        check_cancelled(Some(cancellation))?;
        let point = semantics
            .point(points[node])
            .expect("a continuation or successor names a live point");
        for event in &point.events {
            if let SemanticEffect::Assignment { target, .. } = event.effect
                && bindings.contains(&target)
            {
                let next = definitions.len();
                let definition = *definitions.entry(target).or_insert_with(|| next);
                charge_entries(budget, 1 + usize::from(definition == next))?;
                kills.push((dense[node], definition));
            }
        }
    }
    // A reached decision is always in the slice.
    let decision_node = |decision: &ProgramPointId| forward.get(decision).map(|&node| dense[node]);
    // The assignments at each decision, which end a path there.
    let mut decision_nodes = HashSet::<usize>::default();
    for decision in decisions {
        if let Some(node) = decision_node(decision) {
            admit_set_entry(budget, &mut decision_nodes, node)?;
        }
    }
    let mut final_kills = HashSet::<(usize, usize)>::default();
    for &kill in &kills {
        if decision_nodes.contains(&kill.0) {
            admit_set_entry(budget, &mut final_kills, kill)?;
        }
    }
    let words = region * definitions.len().div_ceil(u64::BITS as usize);
    // The solve keeps generated, killed, IN and OUT words for each node, and
    // the graph keeps each edge in both directions.
    let tables = if definitions.is_empty() {
        0
    } else {
        4 * words + 2 * edges.len()
    };
    charge_entries(budget, tables)?;
    let reaching = if definitions.is_empty() {
        None
    } else {
        let mut facts = GenKillFacts::new(region, definitions.len());
        for definition in 0..definitions.len() {
            facts.record_generated(0, definition);
        }
        for &(node, definition) in &kills {
            facts.record_killed(node, definition);
        }
        let graph = DenseUsizeGraph::new(region, edges.iter().copied());
        let mut cfg_budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut cfg_budget, cancellation);
        let reaching =
            reaching_definitions(&graph, 0, &facts, &mut request).map_err(|error| match error {
                CfgAlgorithmError::Cancelled { .. } => CorrelationError::Cancelled {
                    timed_out: cancellation.is_timed_out(),
                },
                CfgAlgorithmError::InvalidNode(_) | CfgAlgorithmError::ExceededBudget(_) => {
                    panic!("an unbounded solve over a dense region cannot fail: {error:?}")
                }
            })?;
        charge_edges(budget, reaching.work().edge_visits)?;
        Some(reaching)
    };
    for (index, decision) in decisions.iter().enumerate() {
        check_cancelled(Some(cancellation))?;
        let Some(node) = decision_node(decision) else {
            continue;
        };
        for &binding in bindings {
            let survives = definitions.get(&binding).is_none_or(|&definition| {
                reaching
                    .as_ref()
                    .expect("an assigned binding has a solve")
                    .reaches_in(node, definition)
                    && !final_kills.contains(&(node, definition))
            });
            if survives {
                keep(budget, index, binding)?;
            }
        }
    }
    budget.release_admission(SemanticWork {
        nested_entries: tables
            + 2 * points.len()
            + forward_edges.len()
            + backward
            + points.len()
            + edges.len()
            + definitions.len()
            + kills.len()
            + decision_nodes.len()
            + final_kills.len(),
        ..SemanticWork::default()
    });
    Ok(())
}

#[derive(Clone, Copy)]
struct TransferContext<'a> {
    semantics: &'a ProcedureSemantics,
    bindings: &'a HashSet<ValueId>,
    tracked: &'a HashSet<ValueId>,
    open: &'a HashSet<ValueId>,
    binding_origins: &'a BindingOriginIndex,
    cancellation: &'a CancellationToken,
}

fn transfer_point(
    context: &TransferContext<'_>,
    point_id: ProgramPointId,
    state: &mut State,
) -> Result<(), CorrelationError> {
    let TransferContext {
        semantics,
        bindings,
        tracked,
        open,
        binding_origins,
        cancellation,
    } = *context;
    let point = semantics
        .point(point_id)
        .expect("a validated binding-refinement point remains live");
    for (event_index, event) in point.events.iter().enumerate() {
        check_cancelled(Some(cancellation))?;
        match &event.effect {
            SemanticEffect::Assignment { target, value } => {
                if bindings.contains(target) {
                    state.invalidate_binding(*target, tracked);
                } else {
                    state.copy(*value, *target, tracked);
                }
            }
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            } => {
                if is_assignment_transfer_marker(point, event_index, *source, *target) {
                    continue;
                }
                if bindings.contains(target) {
                    state.invalidate_binding(*target, tracked);
                } else if is_identity_flow(*kind) {
                    state.copy(*source, *target, tracked);
                } else {
                    state.clear_value(*target);
                }
            }
            SemanticEffect::MemoryStore {
                location, value, ..
            } if semantics
                .memory_location(*location)
                .is_some_and(|location| {
                    matches!(
                        location.kind,
                        crate::analyzer::semantic::MemoryLocationKind::Dereference { .. }
                    )
                }) =>
            {
                let address = match semantics.memory_location(*location).map(|row| &row.kind) {
                    Some(crate::analyzer::semantic::MemoryLocationKind::Dereference {
                        address,
                    }) => *address,
                    _ => unreachable!("the guard above selected a dereference store"),
                };
                let origins = binding_origins.addressed_binding_origins(address);
                if let Some(binding) = origins.unique_binding() {
                    if bindings.contains(&binding) {
                        state.invalidate_binding(binding, tracked);
                        state.copy(*value, binding, tracked);
                    }
                } else {
                    for binding in
                        unknown_write_bindings(&event.effect, semantics, open, binding_origins)
                    {
                        if bindings.contains(&binding) {
                            state.invalidate_binding(binding, tracked);
                        } else {
                            state.clear_value(binding);
                        }
                    }
                }
                if let Some(result) = produced_value(&event.effect) {
                    if bindings.contains(&result) {
                        state.invalidate_binding(result, tracked);
                    } else {
                        state.clear_value(result);
                    }
                }
            }
            effect => {
                for value in unknown_write_bindings(effect, semantics, open, binding_origins) {
                    if bindings.contains(&value) {
                        state.invalidate_binding(value, tracked);
                    } else {
                        state.clear_value(value);
                    }
                }
                if let Some(result) = produced_value(effect) {
                    if bindings.contains(&result) {
                        state.invalidate_binding(result, tracked);
                    } else {
                        state.clear_value(result);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The value one guard fact tests directly, when the predicate names one.
fn guard_predicate_subject(guard: &GuardFact) -> Option<ValueId> {
    match guard.predicate {
        GuardPredicate::InstanceOf { value, .. }
        | GuardPredicate::ExactClass { value, .. }
        | GuardPredicate::HasMember { value, .. }
        | GuardPredicate::Truthy { value } => Some(value),
        GuardPredicate::NullComparison { .. } => guard.subject,
        GuardPredicate::ConstantBoolean { .. }
        | GuardPredicate::ConstantEquality { .. }
        | GuardPredicate::OrderedIntegerComparison { .. }
        | GuardPredicate::OrderedFloatComparison { .. }
        | GuardPredicate::NanComparison { .. }
        | GuardPredicate::ValueEquality { .. }
        | GuardPredicate::ValueOrdering { .. }
        | GuardPredicate::Opaque { .. } => None,
    }
}

/// Every value a consumer of this analysis may ask about.
///
/// Two kinds of query exist.  A guard fact asks for the binding its own
/// predicate subject equals.  An adapter asks for the binding one call's
/// actual argument equals, through `call_guard_narrowing` or
/// `normal_return_type_constraints`; `TypeFlowAdapter::refinement_subjects`
/// states which values those two can name. The values a condition handed to
/// calls are asked about as well.
fn queried_values(
    workspace: &WorkspaceAnalyzer,
    adapter: &dyn TypeFlowAdapter,
    procedure: &ProcedureHandle,
    actuals: &[GuardCallActuals],
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<HashSet<ValueId>, CorrelationError> {
    let semantics = procedure.semantics();
    let mut queried = HashSet::default();
    for guard in semantics.guard_facts() {
        check_cancelled(Some(cancellation))?;
        record_entry_work(budget, 1);
        if let Some(subject) = guard.subject {
            admit_set_entry(budget, &mut queried, subject)?;
        }
        if let Some(subject) = guard_predicate_subject(guard) {
            admit_set_entry(budget, &mut queried, subject)?;
        }
    }
    for actual in actuals.iter().flat_map(|handed| {
        handed
            .nested
            .iter()
            .chain(&handed.tested)
            .chain(&handed.tested_spread)
    }) {
        check_cancelled(Some(cancellation))?;
        admit_set_entry(budget, &mut queried, actual.value)?;
    }
    let subjects = adapter.refinement_subjects(workspace, procedure);
    charge_entries(budget, subjects.len().saturating_add(1))?;
    for subject in subjects {
        check_cancelled(Some(cancellation))?;
        admit_set_entry(budget, &mut queried, subject)?;
    }
    Ok(queried)
}

/// The points whose exit state a query may name: every guard point, and
/// every normal continuation a return contract can constrain.
fn queried_points(
    semantics: &ProcedureSemantics,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<HashSet<ProgramPointId>, CorrelationError> {
    let mut points = HashSet::default();
    for guard in semantics.guard_facts() {
        check_cancelled(Some(cancellation))?;
        record_entry_work(budget, 1);
        admit_set_entry(budget, &mut points, guard.point)?;
    }
    for call in semantics.call_sites() {
        check_cancelled(Some(cancellation))?;
        record_entry_work(budget, 1);
        if let Some(normal) = call.normal_continuation.target() {
            admit_set_entry(budget, &mut points, normal)?;
        }
    }
    Ok(points)
}

/// The queried values together with every value that copies into one.
///
/// The transfer function reads the state of a copy's source to write the
/// state of its target, so a value outside this closure can never change the
/// answer at a queried value and needs no state.  The closure ignores CFG
/// order on purpose: taking every copy event in the procedure over-covers any
/// one path through it.
struct TrackedValues {
    values: HashSet<ValueId>,
    reverse_copies: HashMap<ValueId, Vec<ValueId>>,
    forward_copies: HashMap<ValueId, Vec<ValueId>>,
    address_sources: HashSet<ValueId>,
    correlation_events: Vec<Vec<usize>>,
}

fn tracked_values(
    semantics: &ProcedureSemantics,
    bindings: &HashSet<ValueId>,
    queried: &HashSet<ValueId>,
    budget: &mut SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<TrackedValues, CorrelationError> {
    let mut sources_of = HashMap::<ValueId, Vec<ValueId>>::default();
    let mut correlation_sources_of = HashMap::<ValueId, Vec<ValueId>>::default();
    let mut correlation_targets_of = HashMap::<ValueId, Vec<ValueId>>::default();
    let mut address_sources = HashSet::default();
    charge_entries(budget, semantics.points().len())?;
    let mut correlation_events = vec![Vec::new(); semantics.points().len()];
    for point in semantics.points() {
        check_cancelled(Some(cancellation))?;
        record_entry_work(budget, point.events.len().saturating_add(1));
        for (event_index, event) in point.events.iter().enumerate() {
            if correlation_event_candidate(&event.effect) {
                charge_entries(budget, 1)?;
                correlation_events[point.id.index()].push(event_index);
            }
            match &event.effect {
                SemanticEffect::Assignment { target, value }
                | SemanticEffect::ValueFlow {
                    source: value,
                    target,
                    ..
                } if semantics
                    .value(*target)
                    .is_some_and(|target| target.kind == SemanticValueKind::Address) =>
                {
                    admit_set_entry(budget, &mut address_sources, *value)?;
                }
                _ => {}
            }
            let (source, target, binding_copy) = match &event.effect {
                SemanticEffect::Assignment { target, value } => (*value, *target, true),
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    if !kind.preserves_runtime_class() {
                        continue;
                    }
                    (
                        *source,
                        *target,
                        is_identity_flow(*kind)
                            && !is_assignment_transfer_marker(point, event_index, *source, *target),
                    )
                }
                _ => continue,
            };
            if source == target {
                continue;
            }
            charge_entries(budget, 2)?;
            correlation_sources_of
                .entry(target)
                .or_default()
                .push(source);
            correlation_targets_of
                .entry(source)
                .or_default()
                .push(target);
            if bindings.contains(&target) || !binding_copy {
                continue;
            }
            charge_entries(budget, 1)?;
            sources_of.entry(target).or_default().push(source);
        }
    }
    let tracked = super::tracked_copy_sources(&sources_of, queried.clone(), budget, cancellation)?;
    Ok(TrackedValues {
        values: tracked,
        reverse_copies: correlation_sources_of,
        forward_copies: correlation_targets_of,
        address_sources,
        correlation_events,
    })
}

fn is_identity_flow(kind: ValueFlowKind) -> bool {
    matches!(
        kind,
        ValueFlowKind::Local
            | ValueFlowKind::AddressOf
            | ValueFlowKind::Parameter
            | ValueFlowKind::Receiver
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        CancellationToken, ProcedureHandle, SemanticBudget, SemanticRequest, SemanticWork,
        type_flow_adapter,
    };
    use crate::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
    use crate::inline_project::InlineTestProject;
    use crate::type_flow::correlations::analyze_correlations_with_boolean_bindings;
    use brokk_bifrost_test_macros::hardwon;

    const SOURCE: &str = concat!(
        "class Thing:\n",
        "    pass\n",
        "\n",
        "def check(flag, spare):\n",
        "    idle = spare\n",
        "    if isinstance(flag, Thing):\n",
        "        return idle\n",
        "    return None\n",
    );

    fn derive_check() -> (WorkspaceAnalyzer, ProcedureHandle, GuardBindings) {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("the fixture materializes")
            .available_value()
            .cloned()
            .expect("the fixture stays available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("check")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("the fixture declares `check`");
        let adapter = type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
        let bindings = derive(&workspace, adapter, &procedure, &mut budget, &cancellation)
            .expect("binding refinement completes within the default budget");
        (workspace, procedure, bindings)
    }

    fn parameter(procedure: &ProcedureHandle, name: &str) -> ValueId {
        procedure
            .semantics()
            .values()
            .iter()
            .find(|value| {
                matches!(
                    &value.kind,
                    SemanticValueKind::Parameter { name: Some(actual), .. } if actual.as_ref() == name
                )
            })
            .map(|value| value.id)
            .unwrap_or_else(|| panic!("the fixture declares the parameter `{name}`"))
    }

    #[test]
    #[hardwon(
        "#3124+#3129+#3152: 271660e00562: sparse refinement state must retain the queried guard subject binding"
    )]
    fn a_guard_subject_still_refines_to_its_lexical_binding() {
        let (_workspace, procedure, bindings) = derive_check();
        let guard = bindings
            .binding_for_guard(0)
            .expect("the `isinstance` guard subject is still the parameter it was read from");
        assert_eq!(guard, parameter(&procedure, "flag"));
    }

    #[test]
    #[hardwon("#21794: a rebound copy must not reopen its source binding")]
    fn rebinding_a_copy_keeps_the_guarded_source_closed() {
        let source = "class A { touch() {} }\nclass B { touch() {} }\nfunction root(y) {\n if (y instanceof A) {\n  let x = y;\n  const f = () => { x = new B(); };\n  f();\n  y.touch();\n  x.touch();\n }\n}\n";
        for (language, path) in [
            (Language::JavaScript, "app.js"),
            (Language::TypeScript, "app.ts"),
        ] {
            let project = InlineTestProject::with_language(language)
                .file(path, source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file(path),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("semantics materialize")
                .available_value()
                .cloned()
                .expect("semantics available");
            let procedure = artifact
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
                .expect("root exists");
            let y = parameter(&procedure, "y");
            let rebound = crate::flow_state::rebinding_gap_bindings(procedure.semantics())
                .collect::<Vec<_>>();
            assert_eq!(rebound.len(), 1, "the closure marks exactly x: {rebound:?}");
            let x = rebound[0];
            let adapter = type_flow_adapter(language).expect("type-flow adapter exists");
            let bindings = derive(&workspace, adapter, &procedure, &mut budget, &cancellation)
                .expect("binding refinement completes");
            assert_eq!(
                bindings.binding_for_guard(0),
                Some(y),
                "the source guard is retained"
            );
            assert!(
                bindings.open_bindings().contains(&x),
                "the rebound copy must reopen"
            );
            assert!(
                !bindings.open_bindings().contains(&y),
                "a copied source must remain closed"
            );
        }
    }

    #[test]
    fn correlation_reuses_the_binding_event_inventory() {
        let source = concat!(
            "def correlate(condition):\n",
            "    flag = False\n",
            "    value = []\n",
            "    if condition:\n",
            "        flag = True\n",
            "        value = {}\n",
            "    if flag:\n",
            "        return value.index\n",
            "    return None\n",
        );
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("the fixture materializes")
            .available_value()
            .cloned()
            .expect("the fixture stays available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("correlate")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("the fixture declares `correlate`");
        let adapter = type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
        let mut derivation_budget = SemanticBudget::default();
        let bindings = derive(
            &workspace,
            adapter,
            &procedure,
            &mut derivation_budget,
            &cancellation,
        )
        .expect("binding refinement completes");
        assert!(
            !bindings.correlation_bindings().is_empty(),
            "the literal-backed flag activates correlation"
        );

        let mut correlation_budget = SemanticBudget::new(SemanticWork {
            events: 1,
            ..SemanticWork::default_limits()
        })
        .expect("the event limit is positive");
        analyze_correlations_with_boolean_bindings(
            &procedure,
            bindings.correlation_bindings(),
            bindings.data_bindings(),
            bindings.open_bindings(),
            bindings.correlation_events(),
            &mut correlation_budget,
            Some(&cancellation),
        )
        .expect("correlation consumes the prepared event inventory");
        assert_eq!(
            correlation_budget.used().events,
            0,
            "correlation does not rescan semantic events"
        );
    }
}
