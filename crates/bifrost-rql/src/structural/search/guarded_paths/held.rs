//! Held RAII values on a path.
//!
//! An acquisition is a call at the end of a place-rooted call chain
//! (`m.lock().unwrap()` rooted at the binding `m`). It is tracked by the exact
//! binding the result is stored in, never by the binding's name, so shadowing
//! another binding of the same name cannot satisfy or hide it. A value is
//! reported `Proven` only when nothing on the prefix released, moved,
//! replaced or forgot it and a later use or scope end proves it survives the
//! event; everything else is reported open with the reason.

use super::analysis::*;
use super::guard_identity::GuardIdentity;
use super::traverse::{LocalPath, RowBuilder, Truncation};
use super::*;
use crate::analyzer::semantic::{
    CallSiteId, DropBehavior, LifecycleIncompleteReason, LogicalIncompleteSubject, ProgramPointId,
    ScopeEndAt, SemanticEffect, SemanticIncompleteReason, SemanticPlace, TransferKind,
    ValueFlowKind, ValueId, ValueTransfer,
};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy)]
enum AcquisitionKind {
    Bound {
        binding: ValueId,
        point: ProgramPointId,
        index: usize,
    },
    Projection,
    Temporary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Extraction {
    None,
    Panicking,
    PoisonRecovery,
}

#[derive(Debug, Clone)]
struct Acquisition {
    call: CallSiteId,
    /// The chain's extraction syntax; poison recovery needs semantic proof.
    extracted: Extraction,
    /// The call whose callee decides whether the result is a guard: the lock
    /// method itself, not the `unwrap` that extracts its result.
    identity_call: CallSiteId,
    point: ProgramPointId,
    index: usize,
    kind: AcquisitionKind,
    root: Option<ValueId>,
}

/// The path-independent facts about one bound acquisition's binding. A path
/// supplies only positions; which facts exist is decided here, once, so that
/// `held_values` and held-aware family splitting read the same facts.
#[derive(Debug, Default)]
struct BindingFacts {
    /// Assignments to the binding, as `(point, effect index)`.
    assignments: Vec<(ProgramPointId, usize)>,
    /// Non-trivial drops (`sem.drops`).
    drops: Vec<ProgramPointId>,
    /// Every logical drop of the place, and whether it is non-trivial.
    logical_drops: Vec<(ProgramPointId, bool)>,
    incomplete: Vec<(ProgramPointId, SemanticIncompleteReason)>,
    move_outs: Vec<ProgramPointId>,
    /// Moves or assignments that transfer the binding's value to another binding.
    transfers: Vec<(ProgramPointId, usize)>,
    /// Calls with an argument whose root binding is this one, by call.
    by_value_calls: Vec<(CallSiteId, ProgramPointId)>,
    /// Calls with an argument that is a receiver chain rooted at this binding.
    receiver_calls: Vec<(CallSiteId, ProgramPointId)>,
    scope_end_points: Vec<ProgramPointId>,
    scope_end_edges: Vec<ScopeEndAt>,
}

impl BindingFacts {
    fn collect(analysis: &ProcedureAnalysis<'_>, binding: ValueId) -> Self {
        let sem = analysis.sem;
        let on_place = |place: &SemanticPlace| place_is_binding(analysis, place, binding);
        let mut facts = Self::default();
        for point in sem
            .points()
            .iter()
            .filter(|point| analysis.control.live(point.id))
        {
            for (index, effect) in point.events.iter().enumerate() {
                match effect.effect {
                    SemanticEffect::Assignment { target, value } => {
                        if target == binding {
                            facts.assignments.push((point.id, index));
                        } else if is_binding(sem, target)
                            && analysis.root_binding(value) == Some(binding)
                        {
                            facts.transfers.push((point.id, index));
                        }
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::LanguageDefined
                            | ValueFlowKind::Transfer(ValueTransfer {
                                kind: TransferKind::Move { .. },
                                ..
                            }),
                        source,
                        target,
                    } if source == binding && target != binding => {
                        facts.transfers.push((point.id, index));
                    }
                    _ => {}
                }
            }
        }
        for drop in sem.drops() {
            if analysis.control.live(drop.point)
                && on_place(&drop.place)
                && !matches!(drop.behavior, DropBehavior::Trivial)
            {
                facts.drops.push(drop.point);
            }
        }
        for drop in sem.logical_drops() {
            if analysis.control.live(drop.point) && on_place(drop.place) {
                facts
                    .logical_drops
                    .push((drop.point, !matches!(drop.behavior, DropBehavior::Trivial)));
            }
        }
        for fact in sem.logical_incomplete_facts() {
            if analysis.control.live(fact.point)
                && matches!(fact.subject, LogicalIncompleteSubject::Place(place) if on_place(place))
            {
                facts.incomplete.push((fact.point, fact.reason));
            }
        }
        for moved in sem.move_outs() {
            if analysis.control.live(moved.point) && on_place(&moved.place) {
                facts.move_outs.push(moved.point);
            }
        }
        for call in sem
            .call_sites()
            .iter()
            .filter(|call| analysis.control.live(call.point))
        {
            if call
                .arguments
                .iter()
                .any(|argument| analysis.root_binding(argument.value) == Some(binding))
            {
                facts.by_value_calls.push((call.id, call.point));
            }
            if analysis.call_may_move_held_place(call, binding) {
                facts.receiver_calls.push((call.id, call.point));
            }
        }
        for end in sem.logical_scope_ends() {
            if analysis.control.live_scope_end(end.at) && on_place(end.place) {
                match end.at {
                    ScopeEndAt::Point(point) => facts.scope_end_points.push(point),
                    at @ ScopeEndAt::Edge { .. } => facts.scope_end_edges.push(at),
                }
            }
        }
        facts
    }
}

/// The one input to the held cascade for an acquired binding's event window.
/// Entries are indices into `BindingFacts`, preserving fact identity and order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldWindow {
    acquisitions: Vec<CallSiteId>,
    assignments: Vec<usize>,
    drops: Vec<usize>,
    logical_drops: Vec<usize>,
    incomplete: Vec<usize>,
    move_outs: Vec<usize>,
    transfers: Vec<usize>,
    by_value_calls: Vec<usize>,
    receiver_calls: Vec<usize>,
    scope_end_points: Vec<usize>,
    scope_end_edges: Vec<usize>,
    /// Outer None means an earlier cascade step decided the binding. Inner
    /// None means step 6 ran and found no post-event lifetime witness.
    post_event_witness: Option<Option<GuardedPathHeldProofBasis>>,
}

impl HeldWindow {
    /// Compare identity-preserving inputs without an uninterruptible fact scan.
    #[allow(dead_code, reason = "used by held-aware post-walk partitioning")]
    pub(super) fn same_input(
        &self,
        other: &Self,
        cancellation: &CancellationToken,
    ) -> Result<bool, Truncation> {
        // Exhaustive destructuring makes a newly added input require review
        // here, rather than silently dropping it from partition equality.
        let Self {
            acquisitions: _,
            assignments: _,
            drops: _,
            logical_drops: _,
            incomplete: _,
            move_outs: _,
            transfers: _,
            by_value_calls: _,
            receiver_calls: _,
            scope_end_points: _,
            scope_end_edges: _,
            post_event_witness: _,
        } = self;
        fn same<T: PartialEq>(
            left: &[T],
            right: &[T],
            cancellation: &CancellationToken,
        ) -> Result<bool, Truncation> {
            if left.len() != right.len() {
                return Ok(false);
            }
            for (left, right) in left.iter().zip(right) {
                if cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if left != right {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        if self.post_event_witness != other.post_event_witness {
            return Ok(false);
        }
        macro_rules! compare {
            ($field:ident) => {
                if !same(&self.$field, &other.$field, cancellation)? {
                    return Ok(false);
                }
            };
        }
        compare!(acquisitions);
        compare!(assignments);
        compare!(drops);
        compare!(logical_drops);
        compare!(incomplete);
        compare!(move_outs);
        compare!(transfers);
        compare!(by_value_calls);
        compare!(receiver_calls);
        compare!(scope_end_points);
        compare!(scope_end_edges);
        Ok(true)
    }

    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    pub(super) fn bytes(&self) -> usize {
        let facts = [
            &self.assignments,
            &self.drops,
            &self.logical_drops,
            &self.incomplete,
            &self.move_outs,
            &self.transfers,
            &self.by_value_calls,
            &self.receiver_calls,
            &self.scope_end_points,
            &self.scope_end_edges,
        ];
        facts.iter().fold(
            std::mem::size_of::<Self>().saturating_add(
                self.acquisitions
                    .capacity()
                    .saturating_mul(std::mem::size_of::<CallSiteId>()),
            ),
            |bytes, fact| {
                bytes.saturating_add(fact.capacity().saturating_mul(std::mem::size_of::<usize>()))
            },
        )
    }
}

pub(super) type HeldOutput = (
    Vec<GuardedPathHeldValue>,
    Vec<(GuardedPathOpenKind, String)>,
);
type HeldObserver<'a> = dyn FnMut(
        ValueId,
        &HeldWindow,
        &[GuardedPathHeldValue],
        &[(GuardedPathOpenKind, String)],
    ) -> Result<(), Truncation>
    + 'a;

/// Raw identities of facts on an arm, independent of its prefix and event.
/// Nested folds retain their own arm summaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RawHeldSummary {
    facts: Vec<(ValueId, u8, usize)>,
    acquisitions: Vec<usize>,
}

impl RawHeldSummary {
    pub(super) fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.facts.capacity() * std::mem::size_of::<(ValueId, u8, usize)>()
            + self.acquisitions.capacity() * std::mem::size_of::<usize>()
    }
}

/// The path-independent acquisitions of one procedure.
#[derive(Debug, Default)]
pub(super) struct HeldContext {
    acquisitions: Vec<Acquisition>,
    /// Facts of every binding that a bound acquisition stores into.
    bindings: BTreeMap<ValueId, BindingFacts>,
    /// Per point: a tracked fact changes there whatever a guard identity says.
    change_static: Vec<bool>,
    /// Per point: the distinct acquired bindings whose receiver chain a call
    /// at that point passes on. Such a call changes what is held only if one
    /// of the binding's acquisitions may be a guard.
    change_invokes: Vec<Vec<ValueId>>,
    /// Per acquired binding: the distinct calls whose identity decides whether
    /// an acquisition into it is a guard. Joined with `change_invokes` at query
    /// time, so storage stays linear in points, arguments and acquisitions.
    binding_identity_calls: BTreeMap<ValueId, Vec<CallSiteId>>,
}

impl HeldContext {
    /// Without a candidate acquisition, no member can have a held outcome.
    pub(super) fn has_acquisitions(&self) -> bool {
        !self.acquisitions.is_empty()
    }

    /// Bound acquisitions assigned on this prefix, before the outgoing edge
    /// of its last point. The caller resolves each guard identity separately.
    #[allow(dead_code, reason = "used by held-aware post-walk refusal")]
    pub(super) fn prefix_acquisitions(
        &self,
        points: &[ProgramPointId],
        cancellation: &CancellationToken,
    ) -> Option<Vec<(ValueId, CallSiteId)>> {
        let mut prefix = HashSet::new();
        for point in points {
            if cancellation.is_cancelled() {
                return None;
            }
            prefix.insert(*point);
        }
        let mut acquisitions = Vec::new();
        for acquisition in &self.acquisitions {
            if cancellation.is_cancelled() {
                return None;
            }
            if let AcquisitionKind::Bound { binding, point, .. } = acquisition.kind
                && prefix.contains(&point)
                && prefix.contains(&acquisition.point)
            {
                acquisitions.push((binding, acquisition.identity_call));
            }
        }
        Some(acquisitions)
    }

    /// Guard candidate calls and assignments on a raw arm, without applying
    /// an event window or a path prefix to the memoized summary.
    #[allow(dead_code, reason = "used by held-aware post-walk refusal")]
    pub(super) fn raw_acquisition_calls<'a>(
        &'a self,
        summary: &'a RawHeldSummary,
    ) -> impl Iterator<Item = CallSiteId> + 'a {
        summary
            .acquisitions
            .iter()
            .map(|index| self.acquisitions[*index].identity_call)
    }

    #[allow(dead_code, reason = "used by held-aware post-walk refusal")]
    pub(super) fn raw_assigns(
        summary: &RawHeldSummary,
        binding: ValueId,
        cancellation: &CancellationToken,
    ) -> Option<bool> {
        for (found, kind, _) in &summary.facts {
            if cancellation.is_cancelled() {
                return None;
            }
            if *found == binding && *kind == 0 {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Record all tracked bindings' facts at strict-interior points and on
    /// this arm's actual edges. No event window or prefix is applied here.
    pub(super) fn raw_summary(
        &self,
        analysis: &ProcedureAnalysis<'_>,
        points: &[ProgramPointId],
        edges: &[crate::analyzer::semantic::ControlEdgeId],
        cancellation: &CancellationToken,
    ) -> Option<RawHeldSummary> {
        let mut interior = HashSet::new();
        for point in points.iter().skip(1).take(points.len().saturating_sub(2)) {
            if cancellation.is_cancelled() {
                return None;
            }
            interior.insert(*point);
        }
        let mut summary = RawHeldSummary::default();
        for (binding, facts) in &self.bindings {
            if cancellation.is_cancelled() {
                return None;
            }
            let mut add = |kind, index, point| {
                if interior.contains(&point) {
                    summary.facts.push((*binding, kind, index));
                }
            };
            for (i, (p, _)) in facts.assignments.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(0, i, *p);
            }
            for (i, p) in facts.drops.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(1, i, *p);
            }
            for (i, (p, _)) in facts.logical_drops.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(2, i, *p);
            }
            for (i, (p, _)) in facts.incomplete.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(3, i, *p);
            }
            for (i, p) in facts.move_outs.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(4, i, *p);
            }
            for (i, (p, _)) in facts.transfers.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(5, i, *p);
            }
            for (i, (_, p)) in facts.by_value_calls.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(6, i, *p);
            }
            for (i, (_, p)) in facts.receiver_calls.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(7, i, *p);
            }
            for (i, p) in facts.scope_end_points.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                add(8, i, *p);
            }
            for (i, end) in facts.scope_end_edges.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                if let ScopeEndAt::Edge {
                    source_point,
                    target_point,
                    kind,
                } = *end
                {
                    for id in edges {
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        let edge = analysis
                            .sem
                            .control_edge(*id)
                            .expect("arm edges belong to the procedure");
                        if edge.source_point == source_point
                            && edge.target_point == target_point
                            && edge.kind == kind
                        {
                            summary.facts.push((*binding, 9, i));
                            break;
                        }
                    }
                }
            }
        }
        for (i, acquisition) in self.acquisitions.iter().enumerate() {
            if cancellation.is_cancelled() {
                return None;
            }
            if interior.contains(&acquisition.point) {
                summary.acquisitions.push(i);
            }
        }
        Some(summary)
    }

    /// Whether a fact that `held_values` tracks changes at `point`: a release,
    /// move, forgotten owner, scope end, replacement or escape of an acquired
    /// binding. Read from tables built once per procedure; only whether an
    /// acquisition may be a guard is decided at the call.
    pub(super) fn changes_at(
        &self,
        point: ProgramPointId,
        may_hold_guard: impl Fn(CallSiteId) -> bool,
    ) -> bool {
        self.change_static[point.index()]
            || self.change_invokes[point.index()].iter().any(|binding| {
                self.binding_identity_calls[binding]
                    .iter()
                    .any(|call| may_hold_guard(*call))
            })
    }

    /// An upper bound on the bytes the per-point tables of `analysis` take,
    /// reserved before they are built.
    pub(super) fn index_estimate(analysis: &ProcedureAnalysis<'_>) -> usize {
        let sem = analysis.sem;
        sem.points()
            .len()
            .saturating_mul(2 + std::mem::size_of::<Vec<ValueId>>())
            .saturating_add(
                sem.call_sites()
                    .iter()
                    .map(|call| call.arguments.len() * std::mem::size_of::<ValueId>())
                    .sum::<usize>(),
            )
            .saturating_add(sem.call_sites().len().saturating_mul(32))
    }

    /// Fill the per-point tables that `changes_at` reads. Stops early when
    /// `cancellation` fires; the caller then discards the context.
    fn index_changes(
        &mut self,
        analysis: &ProcedureAnalysis<'_>,
        cancellation: &CancellationToken,
    ) {
        let sem = analysis.sem;
        let mut stat = vec![false; sem.points().len()];
        let mut invokes: Vec<Vec<ValueId>> = vec![Vec::new(); sem.points().len()];
        let mut identity_calls: BTreeMap<ValueId, Vec<CallSiteId>> = BTreeMap::new();
        for fact in &self.acquisitions {
            stat[fact.point.index()] = true;
            if let AcquisitionKind::Bound { binding, .. } = fact.kind {
                let calls = identity_calls.entry(binding).or_default();
                if !calls.contains(&fact.identity_call) {
                    calls.push(fact.identity_call);
                }
            }
        }
        // Only a fact on a tracked binding's place changes what `held_values`
        // reports. The per-binding facts already keep that place filter. A
        // statement-end Drop or scope end of an unrelated temporary is a
        // procedure fact, not a held-state change; marking every logical fact
        // here stopped hammock collapse around any discarded call result
        // (#17491).
        for facts in self.bindings.values() {
            if cancellation.is_cancelled() {
                break;
            }
            for (point, _) in &facts.logical_drops {
                stat[point.index()] = true;
            }
            for point in &facts.move_outs {
                stat[point.index()] = true;
            }
            for (point, _) in &facts.incomplete {
                stat[point.index()] = true;
            }
            for point in &facts.scope_end_points {
                stat[point.index()] = true;
            }
            for end in &facts.scope_end_edges {
                let ScopeEndAt::Edge { source_point, .. } = *end else {
                    unreachable!("BindingFacts stores only edge scope ends here");
                };
                stat[source_point.index()] = true;
            }
        }
        let acquired = |binding: ValueId| identity_calls.contains_key(&binding);
        let held_bindings: Vec<ValueId> = identity_calls.keys().copied().collect();
        for point in sem.points() {
            if point.id.index().is_multiple_of(64) && cancellation.is_cancelled() {
                break;
            }
            for event in point.events.iter() {
                // An unresolved acquired type can transfer through assignment
                // or language-defined value flow without a move_out row.
                match event.effect {
                    SemanticEffect::Assignment { target, value } => {
                        if acquired(target) || analysis.root_binding(value).is_some_and(acquired) {
                            stat[point.id.index()] = true;
                        }
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::LanguageDefined
                            | ValueFlowKind::Transfer(ValueTransfer {
                                kind: TransferKind::Move { .. },
                                ..
                            }),
                        source,
                        target,
                    } => {
                        if acquired(source) && target != source {
                            stat[point.id.index()] = true;
                        }
                    }
                    SemanticEffect::Invoke { call_site } => {
                        let call = sem.call_site(call_site).expect("owned call");
                        for binding in analysis.held_place_candidates(call, &held_bindings) {
                            if acquired(binding) && !invokes[point.id.index()].contains(&binding) {
                                invokes[point.id.index()].push(binding);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.change_static = stat;
        self.change_invokes = invokes;
        self.binding_identity_calls = identity_calls;
    }

    /// The calls whose callee identity decides whether an acquisition is a guard.
    pub(super) fn identity_calls(&self) -> Vec<(CallSiteId, Extraction)> {
        let mut calls: Vec<_> = self
            .acquisitions
            .iter()
            .map(|acquisition| (acquisition.identity_call, acquisition.extracted))
            .collect();
        calls.sort();
        calls.dedup();
        calls
    }

    pub(super) fn build(
        analysis: &ProcedureAnalysis<'_>,
        cancellation: &CancellationToken,
    ) -> Self {
        let mut context = Self::collect(analysis);
        context.index_changes(analysis, cancellation);
        context
    }

    fn collect(analysis: &ProcedureAnalysis<'_>) -> Self {
        // Scope-bound destructors are a Rust (and C++) lifecycle; no other
        // supported language gives a binding an implicit release point.
        if analysis.language != Language::Rust {
            return Self::default();
        }
        let sem = analysis.sem;
        let mut acquisitions = Vec::new();
        for call in sem
            .call_sites()
            .iter()
            .filter(|call| analysis.control.live(call.point))
        {
            let Some(receiver) = call.receiver else {
                continue;
            };
            let inner = analysis
                .call_of_result
                .get(&receiver)
                .and_then(|inner| sem.call_site(*inner));
            // `m.lock().unwrap()` is a chain rooted at the binding `m`. A
            // guard method called directly on a place and stored in a local
            // (`let g = self.controller.lock();`) is the depth-one form.
            let mut chain_extracted = Extraction::None;
            let root = match inner {
                Some(inner) => {
                    let Some(extracted) = chain_extraction(analysis, call, inner) else {
                        continue;
                    };
                    chain_extracted = extracted;
                    let Some(root) = inner
                        .receiver
                        .and_then(|receiver| analysis.chain_root_binding(receiver))
                    else {
                        continue;
                    };
                    Some(root)
                }
                None => {
                    if !is_guard_acquisition(analysis, call, GUARD_METHODS) {
                        continue;
                    }
                    analysis.chain_root_binding(receiver)
                }
            };
            let Some(result) = call.result else { continue };
            let Some(point) = sem.point(call.point) else {
                continue;
            };
            let Some(index) = point
                .events
                .iter()
                .position(|event| matches!(event.effect, SemanticEffect::Invoke { call_site } if call_site == call.id))
            else {
                continue;
            };
            let uses = analysis
                .uses
                .get(&result)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let bound = uses.iter().find_map(|usage| match usage {
                ValueUse::Assigned { binding, point } => Some((*binding, *point)),
                _ => None,
            });
            if inner.is_none() && bound.is_none() {
                // A direct guard method result that is not stored in a local
                // is not claimed as held.
                continue;
            }
            let kind = if let Some((binding, assign_point)) = bound {
                let assign_index = sem.point(assign_point).and_then(|point| {
                    point.events.iter().position(|event| {
                        matches!(event.effect, SemanticEffect::Assignment { target, value } if target == binding && value == result)
                    })
                });
                match assign_index {
                    Some(assign_index) => AcquisitionKind::Bound {
                        binding,
                        point: assign_point,
                        index: assign_index,
                    },
                    None => AcquisitionKind::Projection,
                }
            } else if uses
                .iter()
                .any(|usage| matches!(usage, ValueUse::Argument(_) | ValueUse::Other))
            {
                AcquisitionKind::Projection
            } else {
                AcquisitionKind::Temporary
            };
            acquisitions.push(Acquisition {
                call: call.id,
                extracted: chain_extracted,
                identity_call: inner.map_or(call.id, |inner| inner.id),
                point: call.point,
                index,
                kind,
                root,
            });
        }
        let mut bindings = BTreeMap::new();
        for acquisition in &acquisitions {
            if let AcquisitionKind::Bound { binding, .. } = acquisition.kind {
                bindings
                    .entry(binding)
                    .or_insert_with(|| BindingFacts::collect(analysis, binding));
            }
        }
        Self {
            acquisitions,
            bindings,
            ..Self::default()
        }
    }
}

/// Methods that return an RAII guard (or a `Result` of one) from a lock or
/// cell, always called without arguments. A bare `read()` or `write()` may be
/// any user method, so guard identity resolution decides it: a callee proven
/// not to return a guard is no acquisition, an unresolved one is reported open.
const GUARD_METHODS: &[&str] = &[
    "lock",
    "try_lock",
    "read",
    "write",
    "try_read",
    "try_write",
    "borrow",
    "borrow_mut",
    "try_borrow",
    "try_borrow_mut",
    "lock_arc",
    "read_arc",
    "write_arc",
];

/// Methods that extract the guard from the `Result` or `Option` an
/// acquisition returns, whatever their arguments.
/// `ok()` is not one: it yields an `Option` that may be `None`.
/// `unwrap_or_else` is not one either: it extracts the guard only through the
/// recovery closure `|e| e.into_inner()` (see `recovers_poisoned_guard`).
const GUARD_EXTRACTORS: &[&str] = &["unwrap", "expect"];

/// The method identifier and explicit argument count of a method call, read
/// from the call's syntax node.
pub(super) fn method_name<'a>(
    analysis: &'a ProcedureAnalysis<'_>,
    call: CallSiteId,
) -> Option<&'a str> {
    let call = analysis.sem.call_site(call)?;
    method_shape(analysis, call).map(|(name, _)| name)
}

/// The method-call syntax node (`receiver.name(arguments)`) of a call site.
fn method_call_node<'a>(
    analysis: &'a ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<tree_sitter::Node<'a>> {
    let syntax = analysis.syntax.as_ref()?;
    super::events::exact_chain(syntax.tree(), &analysis.span_of(call.source))
        .into_iter()
        .filter(|node| node.kind() == "call_expression")
        .find(|node| {
            node.child_by_field_name("function")
                .is_some_and(|function| function.kind() == "field_expression")
                && node.child_by_field_name("arguments").is_some()
        })
}

/// The method name of a method-call node.
fn method_node_name<'s>(source: &'s str, node: tree_sitter::Node<'_>) -> Option<&'s str> {
    let field = node
        .child_by_field_name("function")?
        .child_by_field_name("field")?;
    Some(super::events::node_text(source, field))
}

fn method_shape<'a>(
    analysis: &'a ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<(&'a str, usize)> {
    let source = analysis.procedure.source_text();
    let node = method_call_node(analysis, call)?;
    let arguments = node.child_by_field_name("arguments")?;
    Some((
        method_node_name(source, node)?,
        significant_children(arguments).len(),
    ))
}

/// The named children of `node` that are not comments. Tree-sitter reports
/// comments as extra named children wherever they appear.
fn significant_children(node: tree_sitter::Node<'_>) -> Vec<tree_sitter::Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect()
}

/// Recognize the recovery closure or a proven standard function path. The
/// acquisition's identity must separately prove that its error owns the guard.
fn recovers_poisoned_guard(
    analysis: &ProcedureAnalysis<'_>,
    argument: tree_sitter::Node<'_>,
) -> bool {
    let source = analysis.procedure.source_text();
    if argument.kind() != "closure_expression" {
        let Some(syntax) = analysis.syntax.as_ref() else {
            return false;
        };
        let Ok(index) = brokk_bifrost_rust::ownership::RustOwnershipIndex::build(
            syntax.tree().root_node(),
            source,
            super::guard_identity::OWNERSHIP_WORK_LIMIT,
            |_| Ok::<(), ()>(()),
        ) else {
            return false;
        };
        return index
            .resolves_standard_path(argument, &["std", "sync", "PoisonError", "into_inner"]);
    }
    let Some(parameters) = argument.child_by_field_name("parameters") else {
        return false;
    };
    let [parameter] = significant_children(parameters)[..] else {
        return false;
    };
    let pattern = match parameter.kind() {
        "parameter" => parameter.child_by_field_name("pattern"),
        _ => Some(parameter),
    };
    let Some(pattern) = pattern.filter(|pattern| pattern.kind() == "identifier") else {
        return false;
    };
    let Some(mut body) = argument.child_by_field_name("body") else {
        return false;
    };
    // A block whose only content is a tail expression returns that expression.
    while body.kind() == "block" {
        let [tail] = significant_children(body)[..] else {
            return false;
        };
        if tail.kind() == "expression_statement" {
            return false;
        }
        body = tail;
    }
    if body.kind() != "call_expression" {
        return false;
    }
    let (Some(function), Some(arguments)) = (
        body.child_by_field_name("function"),
        body.child_by_field_name("arguments"),
    ) else {
        return false;
    };
    if function.kind() != "field_expression" || !significant_children(arguments).is_empty() {
        return false;
    }
    let (Some(value), Some(field)) = (
        function.child_by_field_name("value"),
        function.child_by_field_name("field"),
    ) else {
        return false;
    };
    value.kind() == "identifier"
        && super::events::node_text(source, value) == super::events::node_text(source, pattern)
        && super::events::node_text(source, field) == "into_inner"
}

/// Classify the syntax of an extraction. Poison recovery still needs the
/// acquisition's semantic identity to prove the error is a PoisonError.
fn extraction_of(
    analysis: &ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<Extraction> {
    let source = analysis.procedure.source_text();
    let node = method_call_node(analysis, call)?;
    let name = method_node_name(source, node)?;
    if GUARD_EXTRACTORS.contains(&name) {
        return Some(Extraction::Panicking);
    }
    if name != "unwrap_or_else" {
        return None;
    }
    let arguments = node.child_by_field_name("arguments")?;
    Some(
        if matches!(significant_children(arguments)[..], [argument] if recovers_poisoned_guard(analysis, argument))
        {
            Extraction::PoisonRecovery
        } else {
            Extraction::None
        },
    )
}

/// A guard method with no explicit arguments, so the argument-taking
/// `io::Read::read(buf)` is not one.
fn is_guard_acquisition(
    analysis: &ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
    methods: &[&str],
) -> bool {
    method_shape(analysis, call)
        .is_some_and(|(name, arguments)| arguments == 0 && methods.contains(&name))
}

/// `r.lock().unwrap()`: an extractor applied directly to a guard acquisition.
/// An unrecognized `unwrap_or_else` fallback stays an acquisition that is
/// not extracted, so its binding is held only on a success path and is open.
fn chain_extraction(
    analysis: &ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
    inner: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<Extraction> {
    if !is_guard_acquisition(analysis, inner, GUARD_METHODS) {
        return None;
    }
    extraction_of(analysis, call)
}

fn place_is_binding(
    analysis: &ProcedureAnalysis<'_>,
    place: &SemanticPlace,
    binding: ValueId,
) -> bool {
    let SemanticPlace::LocalBinding(locator) = place else {
        return false;
    };
    let Some(value) = analysis.sem.value(binding) else {
        return false;
    };
    let span = locator.anchor().span();
    analysis.span_of(value.source) == (span.start_byte() as usize..span.end_byte() as usize)
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    /// The held values on `path` before the event, and the opens that explain
    /// every claim this analysis declined to make.
    #[cfg(test)]
    pub(super) fn held_values(
        &mut self,
        path: &LocalPath<'_>,
        event_index: usize,
    ) -> Result<HeldOutput, Truncation> {
        self.held_values_with_inputs(path, event_index, &mut |_, _, _, _| Ok(()))
    }

    /// Evaluate the same cascade while exposing its exact per-binding inputs.
    pub(super) fn held_values_with_inputs(
        &mut self,
        path: &LocalPath<'_>,
        event_index: usize,
        observe: &mut HeldObserver<'_>,
    ) -> Result<HeldOutput, Truncation> {
        let event = &self.analysis.events[event_index];
        self.held_values_at(path, event.point, event.index, event.call_site, observe)
    }

    pub(super) fn held_values_for_target(
        &mut self,
        path: &LocalPath<'_>,
        target: super::traverse::WitnessTarget<'_>,
        observe: &mut HeldObserver<'_>,
    ) -> Result<HeldOutput, Truncation> {
        match target {
            super::traverse::WitnessTarget::Event(index) => {
                self.held_values_with_inputs(path, index, observe)
            }
            super::traverse::WitnessTarget::Point(point) => self.held_values_at(
                path,
                point.point,
                point.effect_index,
                point.call_site,
                observe,
            ),
        }
    }

    /// Evaluate the held-value prefix at an arbitrary ordered IR point.
    pub(super) fn held_values_at(
        &mut self,
        path: &LocalPath<'_>,
        target_point: ProgramPointId,
        target_index: usize,
        target_call: Option<CallSiteId>,
        observe: &mut HeldObserver<'_>,
    ) -> Result<HeldOutput, Truncation> {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let cancellation = self.cancellation;
        let mut held = Vec::new();
        let mut opens = Vec::new();
        let position: HashMap<ProgramPointId, usize> = path
            .points
            .iter()
            .take_while(|_| !cancellation.is_cancelled())
            .enumerate()
            .map(|(index, point)| (*point, index))
            .collect();
        let Some(&event_position) = position.get(&target_point) else {
            return if cancellation.is_cancelled() {
                Err(Truncation::Cancelled)
            } else {
                Ok((held, opens))
            };
        };
        // Whether a fact at `(point, index)` lies on the prefix, strictly
        // before the event.
        let before_event = |point: ProgramPointId, index: usize| -> bool {
            match position.get(&point) {
                Some(&at) if at < event_position => true,
                Some(&at) if at == event_position => index < target_index,
                _ => false,
            }
        };
        let acquisitions: Vec<Acquisition> = self
            .held_acquisitions()
            .iter()
            .take_while(|_| !cancellation.is_cancelled())
            .filter(|acquisition| before_event(acquisition.point, acquisition.index))
            .filter(|acquisition| self.may_hold_guard(acquisition.identity_call))
            .cloned()
            .collect();
        let mut by_binding: BTreeMap<ValueId, Vec<(Acquisition, ProgramPointId, usize)>> =
            BTreeMap::new();
        for acquisition in acquisitions {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let root_text = acquisition
                .root
                .and_then(|root| analysis.sem.value(root))
                .and_then(|value| analysis.text_of(value.source))
                .unwrap_or("<unknown>")
                .to_owned();
            let unresolved = match self.guard_identity(acquisition.identity_call) {
                GuardIdentity::Unknown(reason) => Some(reason.clone()),
                _ => None,
            };
            match acquisition.kind {
                _ if matches!(
                    acquisition.kind,
                    AcquisitionKind::Temporary | AcquisitionKind::Projection
                ) && unresolved.is_some() =>
                {
                    opens.push((
                        GuardedPathOpenKind::SemanticGap,
                        format!(
                            "the call chain rooted at {root_text} may hold a guard, but its acquisition identity is unresolved: {}",
                            unresolved.unwrap_or_default()
                        ),
                    ));
                }
                AcquisitionKind::Temporary => opens.push((
                    GuardedPathOpenKind::HeldTemporaryLifetimeOpen,
                    format!("the call chain rooted at {root_text} yields a temporary whose lifetime is not modeled"),
                )),
                AcquisitionKind::Projection => opens.push((
                    GuardedPathOpenKind::HeldProjectionUnmodeled,
                    format!("the call chain rooted at {root_text} is stored in an aggregate or passed on; the projection is not modeled"),
                )),
                AcquisitionKind::Bound { binding, point, index } => {
                    if before_event(point, index) {
                        by_binding
                            .entry(binding)
                            .or_default()
                            .push((acquisition, point, index));
                    }
                }
            }
        }
        for (binding, mut group) in by_binding {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            group.sort_by_key(|(_, point, index)| (position[point], *index));
            let (acquisition, assign_point, assign_index) = group
                .last()
                .cloned()
                .expect("a group has at least one acquisition");
            let after_acquisition = |point: ProgramPointId, index: usize| -> bool {
                match (position.get(&point), position.get(&assign_point)) {
                    (Some(at), Some(origin)) => {
                        *at > *origin || (*at == *origin && index > assign_index)
                    }
                    _ => false,
                }
            };
            let binding_value = sem.value(binding).expect("bindings are procedure values");
            let binding_name = analysis
                .text_of(binding_value.source)
                .map(super::traverse::clip);
            let root_text = acquisition
                .root
                .and_then(|root| sem.value(root))
                .and_then(|value| analysis.text_of(value.source))
                .map(super::traverse::clip);
            let acquired_at = self.held_site(acquisition.call);
            let place_id = analysis
                .procedure
                .handle
                .value_handle(binding)
                .map(|handle| super::super::semantic::semantic_value_wire_id(&handle))
                .unwrap_or_default();
            let entry = |status, proof_basis, detail: Option<String>| GuardedPathHeldValue {
                binding_name: binding_name.clone(),
                place_id: place_id.clone(),
                acquired_at: acquired_at.clone(),
                receiver_or_place: root_text.clone(),
                status,
                proof_basis,
                detail,
            };
            let facts = self
                .held
                .bindings
                .get(&binding)
                .expect("every bound acquisition's binding has its facts");
            let in_window =
                |point, index| after_acquisition(point, index) && before_event(point, index);
            let mut input = HeldWindow {
                acquisitions: group
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .map(|(acquisition, _, _)| acquisition.call)
                    .collect(),
                assignments: facts
                    .assignments
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (p, n))| in_window(*p, *n).then_some(i))
                    .collect(),
                drops: facts
                    .drops
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, p)| in_window(*p, 0).then_some(i))
                    .collect(),
                logical_drops: facts
                    .logical_drops
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (p, _))| in_window(*p, 0).then_some(i))
                    .collect(),
                incomplete: facts
                    .incomplete
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (p, _))| in_window(*p, 0).then_some(i))
                    .collect(),
                move_outs: facts
                    .move_outs
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, p)| in_window(*p, 0).then_some(i))
                    .collect(),
                transfers: facts
                    .transfers
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (p, n))| in_window(*p, *n).then_some(i))
                    .collect(),
                by_value_calls: facts
                    .by_value_calls
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (_, p))| in_window(*p, 0).then_some(i))
                    .collect(),
                receiver_calls: facts
                    .receiver_calls
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, (_, p))| in_window(*p, 0).then_some(i))
                    .collect(),
                scope_end_points: facts
                    .scope_end_points
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, p)| in_window(*p, 0).then_some(i))
                    .collect(),
                scope_end_edges: facts
                    .scope_end_edges
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .enumerate()
                    .filter_map(|(i, end)| {
                        let ScopeEndAt::Edge {
                            source_point,
                            target_point,
                            kind,
                        } = *end
                        else {
                            return None;
                        };
                        path.edges
                            .iter()
                            .take_while(|_| !cancellation.is_cancelled())
                            .any(|id| {
                                let edge = sem
                                    .control_edge(*id)
                                    .expect("path edges belong to the procedure");
                                edge.source_point == source_point
                                    && edge.target_point == target_point
                                    && edge.kind == kind
                                    && position.get(&source_point).is_some_and(|&src| {
                                        src >= position[&assign_point] && src < event_position
                                    })
                            })
                            .then_some(i)
                    })
                    .collect(),
                post_event_witness: None,
            };
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let held_start = held.len();
            let opens_start = opens.len();
            macro_rules! observe_binding {
                () => {{
                    let entries = &held[held_start..];
                    let frontiers = &opens[opens_start..];
                    debug_assert!(frontiers.iter().all(|(_, detail)| {
                        entries
                            .iter()
                            .filter(|entry| {
                                entry.status == GuardedPathHeldStatus::Open
                                    && entry.detail.as_ref() == Some(detail)
                            })
                            .count()
                            == 1
                    }));
                    debug_assert!(entries.iter().all(|entry| {
                        entry.detail.as_deref() != Some("no post-event lifetime witness")
                            || input.post_event_witness == Some(None)
                    }));
                    observe(binding, &input, entries, frontiers)?;
                }};
            }
            if matches!(
                self.guard_identity(acquisition.identity_call),
                GuardIdentity::Fallible
            ) {
                let detail =
                    "the binding is not proven to hold the acquisition's guard on every path"
                        .to_owned();
                opens.push((GuardedPathOpenKind::HeldProjectionUnmodeled, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }
            if let GuardIdentity::Unknown(reason) = self.guard_identity(acquisition.identity_call) {
                let detail = format!(
                    "the acquired value may be a guard, but its type identity is unresolved: {reason}"
                );
                opens.push((GuardedPathOpenKind::SemanticGap, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }

            if input.acquisitions.len() > 1 || !input.assignments.is_empty() {
                let detail = "the binding was assigned again after its acquisition; the replaced owner is not claimed".to_owned();
                opens.push((
                    GuardedPathOpenKind::HeldReplacementUnmodeled,
                    detail.clone(),
                ));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }
            // Distinguish explicit direct drops (`drop(g)`) from lexical scope
            // cleanup drops so an explicit `drop(g)` (which also records a
            // consuming move and call site at the same point) is recognized as
            // a clean release, while an earlier forget or move-out inside an
            // inner block is never masked by that block's later cleanup drop or
            // scope end.
            let direct_non_trivial_drops: HashSet<ProgramPointId> = input
                .drops
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .map(|&i| facts.drops[i])
                .collect();
            let prefix_non_trivial_drops: HashSet<ProgramPointId> = input
                .logical_drops
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .filter_map(|&i| {
                    let (point, non_trivial) = facts.logical_drops[i];
                    non_trivial.then_some(point)
                })
                .filter(|point| analysis.control.live(*point))
                .collect();

            // Check lifecycle incompleteness (`std::mem::forget`, `ManuallyDrop`,
            // partial move, unsupported cleanup) before treating a drop or
            // scope end as a release. Destructor-body resolution gaps
            // (`MissingType`, `UnresolvedTraitDispatch`, `GenericDropObligation`)
            // paired with a non-trivial drop of an already-proven guard (such as
            // external `std::sync::MutexGuard`) mean only that `Drop::drop`'s
            // callee body was not resolved locally, not that the drop failed to
            // run.
            if let Some((_, reason)) = input
                .incomplete
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .map(|&i| &facts.incomplete[i])
                .find(|(point, reason)| {
                    !(prefix_non_trivial_drops.contains(point)
                        && matches!(
                            reason,
                            SemanticIncompleteReason::Lifecycle(
                                LifecycleIncompleteReason::MissingType
                                    | LifecycleIncompleteReason::UnresolvedTraitDispatch
                                    | LifecycleIncompleteReason::GenericDropObligation
                            )
                        ))
                })
            {
                let (kind, detail) = match *reason {
                    SemanticIncompleteReason::Lifecycle(LifecycleIncompleteReason::ForgottenOwner) => (
                        GuardedPathOpenKind::HeldForgottenOwner,
                        "the owner was forgotten; its destructor never runs, so it is not claimed released".to_owned(),
                    ),
                    reason => (
                        GuardedPathOpenKind::SemanticGap,
                        format!("lifecycle of the held value is incomplete: {reason:?}"),
                    ),
                };
                opens.push((kind, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }

            // Ownership moves/transfers out of the binding (other than an
            // explicit `drop(g)` at the same program point) must be checked
            // before an enclosing block's scope end or lexical cleanup drop:
            // ending the original binding's storage does not establish that an
            // escaped guard was released.
            let moved_out_before_release = input
                .move_outs
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .any(|&i| !direct_non_trivial_drops.contains(&facts.move_outs[i]));
            let transferred_out_before_release = input
                .transfers
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .any(|&i| !direct_non_trivial_drops.contains(&facts.transfers[i].0));
            let passed_by_value_before_release = input
                .by_value_calls
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .any(|&i| {
                    let (call, point) = facts.by_value_calls[i];
                    call != acquisition.call && !direct_non_trivial_drops.contains(&point)
                });
            if moved_out_before_release
                || transferred_out_before_release
                || passed_by_value_before_release
            {
                let detail =
                    "ownership of the held value may have moved out of its binding".to_owned();
                opens.push((GuardedPathOpenKind::HeldOwnershipEscaped, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }

            // Receiver calls and receiver chains can move or replace the owner
            // even when root_binding cannot follow them. Check before
            // accepting lexical cleanup. The facts hold the calls that
            // `call_may_move_held_place` accepts.
            // The event call itself is the event, not something before it.
            let passed_on = input
                .receiver_calls
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .any(|&i| {
                    let (call, point) = facts.receiver_calls[i];
                    call != acquisition.call
                        && Some(call) != target_call
                        && !direct_non_trivial_drops.contains(&point)
                });
            if passed_on {
                let detail =
                    "ownership of the held value may have moved out of its binding".to_owned();
                opens.push((GuardedPathOpenKind::HeldOwnershipEscaped, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
                observe_binding!();
                continue;
            }

            if !prefix_non_trivial_drops.is_empty() {
                observe_binding!();
                continue;
            }
            let scope_ends: Vec<ScopeEndAt> = input
                .scope_end_points
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .filter_map(|&i| {
                    let point = facts.scope_end_points[i];
                    analysis
                        .control
                        .live(point)
                        .then_some(ScopeEndAt::Point(point))
                })
                .chain(
                    input
                        .scope_end_edges
                        .iter()
                        .take_while(|_| !cancellation.is_cancelled())
                        .filter_map(|&i| {
                            let at = facts.scope_end_edges[i];
                            analysis.control.live_scope_end(at).then_some(at)
                        }),
                )
                .collect();
            if !scope_ends.is_empty() {
                observe_binding!();
                continue;
            }
            // A post-event witness: a later read of the exact binding, or a
            // scope end of that exact place after the event.
            let reads: Vec<ProgramPointId> = analysis
                .reads_of
                .get(&binding)
                .map(|points| {
                    points
                        .iter()
                        .take_while(|_| !cancellation.is_cancelled())
                        .filter(|point| **point != target_point)
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            // A reassignment or reacquisition of the binding after the event
            // ends the acquired guard's life: a read beyond it is not a use
            // of that guard, so no witness may pass through or terminate on one.
            let mut reassigned: HashSet<ProgramPointId> = facts
                .assignments
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .map(|(point, _)| *point)
                .collect();
            reassigned.extend([assign_point, acquisition.point]);
            // A drop or move-out ends the guard's lifetime at that point: it
            // proves the guard survived up to that point, so it may serve as
            // the terminal witness (or host a consuming read), while stopping
            // traversal beyond it.
            let drop_points: Vec<ProgramPointId> = facts
                .logical_drops
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .map(|(point, _)| *point)
                .filter(|point| analysis.control.live(*point))
                .collect();
            let mut stop_after: HashSet<ProgramPointId> = drop_points
                .iter()
                .take_while(|_| !cancellation.is_cancelled())
                .copied()
                .collect();
            stop_after.extend(
                facts
                    .move_outs
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .copied(),
            );
            let mut read_blocked = reassigned.clone();
            read_blocked.extend(
                scope_ends
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .filter_map(|end| match *end {
                        ScopeEndAt::Point(point) => Some(point),
                        ScopeEndAt::Edge { .. } => None,
                    }),
            );
            let mut proof = None;
            for read in reads {
                if cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if self.reaches_after_avoiding(
                    target_point,
                    read,
                    &read_blocked,
                    &stop_after,
                    &scope_ends,
                )? {
                    proof = Some(GuardedPathHeldProofBasis::PostEventUse);
                    break;
                }
            }
            if proof.is_none() {
                let mut lifetime_end_points: Vec<ProgramPointId> = scope_ends
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .map(|end| match *end {
                        ScopeEndAt::Point(point) => point,
                        ScopeEndAt::Edge { source_point, .. } => source_point,
                    })
                    .collect();
                lifetime_end_points.extend(drop_points);
                for point in lifetime_end_points {
                    if cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    if self.reaches_after_avoiding(
                        target_point,
                        point,
                        &reassigned,
                        &stop_after,
                        &scope_ends,
                    )? {
                        proof = Some(GuardedPathHeldProofBasis::UnreleasedOnPrefixUntilScopeEnd);
                        break;
                    }
                }
            }
            input.post_event_witness = Some(proof);
            if let Some(proof) = proof {
                held.push(entry(GuardedPathHeldStatus::Proven, proof, None));
            } else {
                // The guard passed every release check on the prefix, so it
                // is still held at the event, but no later read, scope end or
                // drop is reachable to witness its lifetime (for example the
                // event is followed only by divergence). Report it open rather
                // than omitting it, which would leave the row falsely complete.
                // #16000's edge cut makes this branch common for raise events;
                // it must stay fail-closed there.
                let detail = "no post-event lifetime witness".to_owned();
                opens.push((GuardedPathOpenKind::SemanticGap, detail.clone()));
                held.push(entry(
                    GuardedPathHeldStatus::Open,
                    GuardedPathHeldProofBasis::Open,
                    Some(detail),
                ));
            }
            observe_binding!();
        }
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        Ok((held, opens))
    }

    /// Whether `to` is reachable from `from` without entering a hard-blocked
    /// point (reassignment/reacquisition, or scope end for reads), traversing
    /// past a lifetime-ending point (`stop_after`: drop/move-out), or crossing
    /// a scope-ending edge.
    fn reaches_after_avoiding(
        &self,
        from: ProgramPointId,
        to: ProgramPointId,
        hard_blocked: &HashSet<ProgramPointId>,
        stop_after: &HashSet<ProgramPointId>,
        scope_ends: &[ScopeEndAt],
    ) -> Result<bool, Truncation> {
        let cancellation = self.cancellation;
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        debug_assert!(self.analysis.control.live(from));
        debug_assert!(self.analysis.control.live(to));
        if from == to {
            return Ok(true);
        }
        if stop_after.contains(&from) {
            return Ok(false);
        }
        let sem = self.analysis.sem;
        let mut seen = vec![false; sem.points().len()];
        let mut stack = vec![from];
        seen[from.index()] = true;
        while let Some(point) = stack.pop() {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for (_, edge) in self.analysis.control.successor_edges(point) {
                if cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if scope_ends
                    .iter()
                    .take_while(|_| !cancellation.is_cancelled())
                    .any(|end| {
                        matches!(
                            *end,
                            ScopeEndAt::Edge {
                                source_point,
                                target_point,
                                kind
                            } if source_point == edge.source_point
                                && target_point == edge.target_point
                                && kind == edge.kind
                        )
                    })
                {
                    continue;
                }
                let next = edge.target_point;
                if hard_blocked.contains(&next) || seen[next.index()] {
                    continue;
                }
                if next == to {
                    return Ok(true);
                }
                if stop_after.contains(&next) {
                    continue;
                }
                seen[next.index()] = true;
                stack.push(next);
            }
        }
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        Ok(false)
    }

    fn held_acquisitions(&self) -> Vec<Acquisition> {
        self.held.acquisitions.clone()
    }

    fn held_site(&self, call: CallSiteId) -> GuardedPathSiteRef {
        let analysis = self.analysis;
        let source = analysis
            .sem
            .call_site(call)
            .expect("acquisitions name call sites")
            .source;
        let span = analysis.span_of(source);
        GuardedPathSiteRef {
            file: rel_path_string(analysis.procedure.file()),
            range: Some(self.range_of(&span)),
            call_site_id: analysis
                .procedure
                .handle
                .call_site_handle(call)
                .map(|handle| super::super::semantic::call_site_wire_id(&handle)),
            ast_id: None,
            snippet: analysis.text_of(source).map(super::traverse::clip),
        }
    }
}
