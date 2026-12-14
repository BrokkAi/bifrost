//! Families: the paths to one event, with independent decisions folded.
//!
//! A row stands for a *family* of routes: a skeleton route plus alternatives,
//! where each member route takes exactly one arm of every alternatives entry,
//! recursively. This module owns everything that builds families:
//!
//! * the forward feasible graph of a procedure (the successor relation the
//!   walk follows, minus dominator back edges, which no simple route takes);
//! * per event, the target graph `G_t` and the target-relative immediate
//!   post-dominators `ipdom_t`;
//! * fold regions: a branching point `b` with join `j = ipdom_t(b)` folds when
//!   its interior is loop-free and not blocked; target-specific held facts
//!   refine the resulting raw family after the walk;
//! * arm enumeration, memoized per procedure by `(b, j, env, relevance)`;
//! * the walk itself, one explicit-stack machine that runs the event's
//!   skeleton and, on demand, the arms of each region.
//!
//! No recursion follows the nesting of decisions: a walk that meets a region
//! it has not built yet is suspended while a child walk builds it.

use super::*;
use crate::analyzer::semantic::ValueId;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

/// An environment of immutable-guard polarities: `(key id, polarity)`, sorted by key.
pub(in super::super) type EnvKeys = Vec<(u32, bool)>;

const FOLD_MARK: u32 = u32::MAX - 1;
const ARM_MARK: u32 = u32::MAX - 2;
const GROUP_MARK: u32 = u32::MAX - 3;

#[cfg(test)]
thread_local! {
    /// Bytes reserved for the representative currently being built. The
    /// allocation check in `Segment::representative` uses it; `usize::MAX`
    /// means no reservation is being checked.
    pub(super) static REPRESENTATIVE_RESERVATION: std::cell::Cell<usize> =
        const { std::cell::Cell::new(usize::MAX) };
}

/// The immutable-guard keys of a procedure: `(binding, definition)` pairs that
/// some conditional edge tests, numbered densely in sorted order.
pub(in super::super) struct KeyUniverse {
    edges: HashMap<ControlEdgeId, (u32, bool)>,
    count: usize,
    words: usize,
}

impl KeyUniverse {
    fn build(analysis: &ProcedureAnalysis<'_>) -> Self {
        let mut keys: Vec<(usize, usize)> = analysis
            .edge_immutable_guard
            .values()
            .map(|(binding, definition, _)| (binding.index(), *definition))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        let edges = analysis
            .edge_immutable_guard
            .iter()
            .map(|(edge, (binding, definition, polarity))| {
                let id = keys
                    .binary_search(&(binding.index(), *definition))
                    .expect("every tested key is numbered");
                (*edge, (id as u32, *polarity))
            })
            .collect();
        Self {
            edges,
            count: keys.len(),
            words: keys.len().div_ceil(64),
        }
    }

    fn guard(&self, edge: ControlEdgeId) -> Option<(u32, bool)> {
        self.edges.get(&edge).copied()
    }
}

fn key_hash(key: u32, polarity: bool) -> u64 {
    // splitmix64 over the key and polarity: XOR-combinable and well mixed.
    let mut value = (u64::from(key) << 1 | u64::from(polarity)).wrapping_add(0x9E37_79B9_7F4A_7C15);
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

fn set_bit(set: &mut [u64], key: u32) {
    set[key as usize / 64] |= 1 << (key % 64);
}

fn has_bit(set: &[u64], key: u32) -> bool {
    set.get(key as usize / 64)
        .is_some_and(|word| word & (1 << (key % 64)) != 0)
}

/// The forward feasible graph of one procedure: every successor the walk can
/// follow, with the dominator back edges removed. A simple route from the entry
/// never takes a back edge `u -> h` with `h` dominating `u`, because every route
/// to `u` already passes `h`. What remains is acyclic except inside irreducible
/// cycles, which keep the walk's `on_path` and dynamic reachability machinery.
pub(in super::super) struct ForwardGraph {
    succ: Vec<Vec<(ControlEdgeId, usize)>>,
    pred_start: Vec<u32>,
    pred: Vec<u32>,
    /// Depth-first postorder number from the entry; `u32::MAX` when unreachable.
    post: Vec<u32>,
    component_of: Vec<usize>,
    cyclic_component: Vec<bool>,
    keys: KeyUniverse,
}

impl ForwardGraph {
    fn preds(&self, point: usize) -> &[u32] {
        &self.pred[self.pred_start[point] as usize..self.pred_start[point + 1] as usize]
    }

    pub(in super::super) fn cyclic(&self, point: usize) -> bool {
        self.cyclic_component[self.component_of[point]]
    }
}

/// What one event needs of the forward graph: the points that reach the target
/// and their immediate post-dominators towards it.
pub(in super::super) struct EventContext {
    target: usize,
    reaches: Vec<bool>,
    ipdom: Vec<u32>,
    /// Keys tested on edges reachable from each point inside `G_t`, one
    /// `words`-long set per point; empty when the procedure tests no key.
    keys_after: Vec<u64>,
    words: usize,
}

impl EventContext {
    fn keys_after(&self, point: usize) -> &[u64] {
        if self.words == 0 {
            return &[];
        }
        &self.keys_after[point * self.words..(point + 1) * self.words]
    }
}

/// A foldable region: the branch `b`, the join `j`, and the points between.
pub(in super::super) struct Region {
    pub(in super::super) branch: ProgramPointId,
    pub(in super::super) join: ProgramPointId,
    /// Sorted points of the interior: reachable from `b` without passing `j`,
    /// nested interiors included.
    pub(in super::super) interior: Vec<ProgramPointId>,
    /// `b` and the interior, sorted by index.
    nodes: Vec<usize>,
    /// Keys tested on the region's edges, including the edges into `j`.
    tested: Vec<u64>,
    /// Keys tested on region edges reachable from each node, `words` per node.
    after: Vec<u64>,
    words: usize,
    #[cfg(test)]
    raw_tracked_bytes: usize,
}

#[cfg(test)]
impl Drop for Region {
    fn drop(&mut self) {
        super::VALUE_RAW_REGION_ACTUAL.with(|live| {
            live.set(
                live.get()
                    .checked_sub(self.raw_tracked_bytes)
                    .expect("raw region was counted"),
            );
        });
    }
}

impl Region {
    /// Retained vectors plus allocation headers and the Rc allocation.
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(10 * std::mem::size_of::<usize>())
            .saturating_add(
                self.interior
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ProgramPointId>()),
            )
            .saturating_add(
                self.nodes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<usize>()),
            )
            .saturating_add(
                self.tested
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.after
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
    }

    fn holds(&self, point: usize) -> bool {
        point != self.branch.index() && self.nodes.binary_search(&point).is_ok()
    }

    fn after_of(&self, point: usize) -> Option<&[u64]> {
        if self.words == 0 {
            return None;
        }
        let local = self.nodes.binary_search(&point).ok()?;
        Some(&self.after[local * self.words..(local + 1) * self.words])
    }
}

/// The memo key of a built region: arms depend on the branch, the join, the
/// polarities already known for the keys tested inside, and which of those
/// keys any later decision tests.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(in super::super) struct EntryKey {
    branch: usize,
    join: usize,
    env: EnvKeys,
    relevant: Vec<u64>,
    /// An unconditional raw hammock arm set, independent of event and prefix.
    raw_hammock: bool,
}

/// One env group of a built region: the arms that export the same polarities
/// of the keys a later decision tests.
pub(in super::super) struct Group {
    delta: EnvKeys,
    body: GroupBody,
}

pub(in super::super) enum GroupBody {
    /// A single arm is no alternative: it replaces the fold on the owner's route.
    Inline(Rc<Segment>),
    Alternatives(Rc<MultiGroup>),
}

pub(in super::super) struct Entry {
    groups: Vec<Group>,
    bytes: usize,
    // Raw candidates own their region here, not in the required-region cache.
    raw_region: Option<Rc<Region>>,
    #[cfg(test)]
    raw_region_bytes: usize,
}

/// The guards along a route's edges, with the folds between them.
pub(in super::super) struct RenderedEdges {
    pub(in super::super) guards: Vec<GuardedPathGuard>,
    /// How many guards are not constant-proven.
    pub(in super::super) non_constant: usize,
    /// Each fold with the number of guards that precede it.
    pub(in super::super) alternatives: Vec<(u32, Rc<MultiGroup>)>,
    /// The values every guard this rendering reports reads, in edge order.
    pub(in super::super) guard_reads: Vec<GuardRead>,
}

/// One decision with at least two arms, rendered once and shared by every
/// family that folds it.
pub(in super::super) struct MultiGroup {
    /// Raw arm segments, retained for target-specific processing after the walk.
    #[allow(dead_code)]
    pub(in super::super) arms: Vec<Segment>,
    #[allow(dead_code)]
    pub(in super::super) held_summaries: Vec<super::super::held::RawHeldSummary>,
    // Raw groups keep the charged region alive with the arms.
    raw_region: Option<Rc<Region>>,
    pub(in super::super) alt: GuardedPathAlternatives,
    pub(in super::super) routes: u64,
    pub(in super::super) non_constant: usize,
    /// Every event on any arm, nested arms and collapsed branches included.
    pub(in super::super) events: Vec<usize>,
    pub(in super::super) opens: Vec<GuardedPathOpenFrontier>,
    pub(in super::super) omitted: Vec<LocatedOmitted>,
    /// Every guard read reported by any arm, nested arms included.
    pub(in super::super) guard_reads: Vec<GuardRead>,
    pub(in super::super) delta: EnvKeys,
    pub(in super::super) identity: Vec<u32>,
}

/// A route fragment: the points, edges and folds between two points.
#[derive(Clone, Default)]
pub(in super::super) struct Segment {
    pub(in super::super) points: Vec<ProgramPointId>,
    pub(in super::super) edges: Vec<ControlEdgeId>,
    /// Parallel to `edges`: whether the edge was taken at a branching point.
    pub(in super::super) flags: Vec<bool>,
    /// Pure collapses with the length of `may_prior` before their calls.
    pub(in super::super) collapsed: Vec<(ProgramPointId, usize)>,
    pub(in super::super) may_prior: Vec<usize>,
    pub(in super::super) folds: Vec<FoldStep>,
    /// A weak reference to each optional raw group, beside its collapse.
    deferred: Vec<DeferredFold>,
}

/// A collapsed candidate does not keep its optional memo entry alive.
#[derive(Clone)]
struct DeferredFold {
    branch: ProgramPointId,
    branch_index: usize,
    edge_index: usize,
    join: ProgramPointId,
    group: Weak<MultiGroup>,
}

/// The latest skeleton edge at which a guard can consume each conditional
/// decision's value. Built once per family, before the per-candidate proof, so
/// a candidate no later guard can consume does not scan the deferred list.
struct SkeletonGuardReach {
    latest_edge: HashMap<ProgramPointId, usize>,
}

impl SkeletonGuardReach {
    /// Whether a later skeleton guard can consume this candidate's value.
    fn admits(&self, candidate: &DeferredFold) -> bool {
        self.latest_edge
            .get(&candidate.branch)
            .is_some_and(|latest| *latest >= candidate.edge_index)
    }
}

/// One folded decision on a route.
#[derive(Clone)]
pub(in super::super) struct FoldStep {
    pub(in super::super) branch: ProgramPointId,
    /// Position of `branch` in `points`.
    pub(in super::super) branch_index: usize,
    /// Number of the route's edges before the decision.
    pub(in super::super) edge_index: usize,
    #[allow(dead_code, reason = "the seam a contract-case consumer reads")]
    pub(in super::super) join: ProgramPointId,
    pub(in super::super) region: Rc<Region>,
    pub(in super::super) group: Rc<MultiGroup>,
    #[cfg(test)]
    value_hammock: bool,
}

#[cfg(test)]
thread_local! {
    pub(in super::super) static HELD_PREWALK_GROUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Walk each shared group once. Mark groups before enqueueing them, so both
/// the stack and the visited set are bounded by the stored group count.
fn walk_held_segments<'a>(
    root: &'a Segment,
    cancellation: &CancellationToken,
    mut visit: impl FnMut(&Segment),
) -> Result<(), Truncation> {
    let mut seen = HashSet::default();
    let mut pending: Vec<&'a MultiGroup> = Vec::new();
    let mut enqueue = |segment: &'a Segment, pending: &mut Vec<&'a MultiGroup>| {
        for fold in &segment.folds {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            if seen.insert(Rc::as_ptr(&fold.group)) {
                pending.push(&fold.group);
            }
        }
        Ok(())
    };
    if cancellation.is_cancelled() {
        return Err(Truncation::Cancelled);
    }
    visit(root);
    enqueue(root, &mut pending)?;
    while let Some(group) = pending.pop() {
        #[cfg(test)]
        HELD_PREWALK_GROUPS.with(|count| count.set(count.get() + 1));
        for arm in &group.arms {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            visit(arm);
            enqueue(arm, &mut pending)?;
        }
    }
    Ok(())
}

/// A concrete member selected from a segment without enumerating its siblings.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "used by held-aware post-walk processing")
)]
struct Representative {
    points: Vec<ProgramPointId>,
    edges: Vec<ControlEdgeId>,
}

impl Segment {
    /// Replace a fold with one arm while retaining nested fold ownership.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by held-aware post-walk processing")
    )]
    fn inline_fold(&self, fold_index: usize, arm: &Segment) -> Segment {
        let fold = &self.folds[fold_index];
        let point = fold.branch_index;
        let edge = fold.edge_index;
        assert_eq!(self.points[point], fold.branch);
        assert_eq!(self.points[point + 1], fold.join);
        assert_eq!(arm.points.first(), Some(&fold.branch));
        assert_eq!(arm.points.last(), Some(&fold.join));
        assert!(arm.points.len() >= 2);
        let point_delta = arm.points.len() - 2;
        let edge_delta = arm.edges.len();
        let collapsed_index = self
            .collapsed
            .iter()
            .position(|(branch, _)| !self.points[..=point].contains(branch))
            .unwrap_or(self.collapsed.len());
        let call_offset = self
            .collapsed
            .get(collapsed_index)
            .map_or(self.may_prior.len(), |(_, mark)| *mark);
        let mut result = self.clone();
        result
            .points
            .splice(point + 1..point + 2, arm.points[1..].iter().copied());
        result.edges.splice(edge..edge, arm.edges.iter().copied());
        result.flags.splice(edge..edge, arm.flags.iter().copied());
        result
            .may_prior
            .splice(call_offset..call_offset, arm.may_prior.iter().copied());
        for (_, mark) in &mut result.collapsed[collapsed_index..] {
            *mark += arm.may_prior.len();
        }
        result.collapsed.splice(
            collapsed_index..collapsed_index,
            arm.collapsed
                .iter()
                .map(|(branch, mark)| (*branch, mark + call_offset)),
        );
        let mut folds = Vec::with_capacity(self.folds.len() - 1 + arm.folds.len());
        folds.extend(self.folds[..fold_index].iter().cloned());
        folds.extend(arm.folds.iter().map(|nested| FoldStep {
            branch_index: nested.branch_index + point,
            edge_index: nested.edge_index + edge,
            ..nested.clone()
        }));
        folds.extend(self.folds[fold_index + 1..].iter().map(|later| FoldStep {
            branch_index: later.branch_index + point_delta,
            edge_index: later.edge_index + edge_delta,
            ..later.clone()
        }));
        result.folds = folds;
        result.deferred = self
            .deferred
            .iter()
            .map(|candidate| DeferredFold {
                branch_index: candidate.branch_index
                    + usize::from(candidate.branch_index > point) * point_delta,
                edge_index: candidate.edge_index
                    + usize::from(candidate.branch_index > point) * edge_delta,
                ..candidate.clone()
            })
            .chain(arm.deferred.iter().map(|candidate| DeferredFold {
                branch_index: candidate.branch_index + point,
                edge_index: candidate.edge_index + edge,
                ..candidate.clone()
            }))
            .collect();
        result
            .deferred
            .sort_unstable_by_key(|candidate| candidate.branch_index);
        result
    }

    /// Flatten one arm of every nested fold. An occurrence is identified by
    /// alternating enclosing fold and arm indices, then its own fold index.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by held-aware post-walk processing")
    )]
    fn representative(
        &self,
        choices: &HashMap<Vec<usize>, usize>,
        cancellation: &CancellationToken,
    ) -> Result<Representative, Truncation> {
        struct Cursor<'a> {
            segment: &'a Segment,
            point: usize,
            edge: usize,
            fold: usize,
            path: Vec<usize>,
        }
        let mut result = Representative {
            points: Vec::new(),
            edges: Vec::new(),
        };
        let mut stack = vec![Cursor {
            segment: self,
            point: 0,
            edge: 0,
            fold: 0,
            path: Vec::new(),
        }];
        #[cfg(test)]
        let mut peak_aux_bytes = 0usize;
        result
            .points
            .push(*self.points.first().expect("a segment begins at a point"));
        #[allow(
            clippy::while_let_loop,
            reason = "the test-only allocation sampler runs before the cursor borrow"
        )]
        loop {
            #[cfg(test)]
            {
                let aux = stack.capacity() * std::mem::size_of::<Cursor<'_>>()
                    + stack
                        .iter()
                        .map(|cursor| cursor.path.capacity())
                        .sum::<usize>()
                        * std::mem::size_of::<usize>();
                peak_aux_bytes = peak_aux_bytes.max(aux);
            }
            let Some(cursor) = stack.last_mut() else {
                break;
            };
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            if cursor.point + 1 == cursor.segment.points.len() {
                assert_eq!(cursor.edge, cursor.segment.edges.len());
                assert_eq!(cursor.fold, cursor.segment.folds.len());
                stack.pop();
                continue;
            }
            let point = cursor.segment.points[cursor.point];
            if let Some(fold) = cursor.segment.folds.get(cursor.fold)
                && fold.branch_index == cursor.point
            {
                assert_eq!(fold.branch, point);
                assert_eq!(fold.edge_index, cursor.edge);
                let mut key = cursor.path.clone();
                key.push(cursor.fold);
                let choice = choices.get(&key).copied().unwrap_or(0);
                key.push(choice);
                let arm = &fold.group.arms[choice];
                assert_eq!(arm.points.first(), Some(&point));
                assert_eq!(arm.points.last(), Some(&fold.join));
                cursor.point += 1;
                assert_eq!(cursor.segment.points[cursor.point], fold.join);
                cursor.fold += 1;
                stack.push(Cursor {
                    segment: arm,
                    point: 0,
                    edge: 0,
                    fold: 0,
                    path: key,
                });
            } else {
                if !cursor
                    .segment
                    .collapsed
                    .iter()
                    .any(|(branch, _)| *branch == point)
                {
                    result.edges.push(cursor.segment.edges[cursor.edge]);
                    cursor.edge += 1;
                }
                cursor.point += 1;
                result.points.push(cursor.segment.points[cursor.point]);
            }
        }
        #[cfg(test)]
        {
            let reserved = REPRESENTATIVE_RESERVATION.with(std::cell::Cell::get);
            if reserved != usize::MAX {
                let actual = result
                    .points
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ProgramPointId>())
                    .saturating_add(
                        result
                            .edges
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ControlEdgeId>()),
                    )
                    .saturating_add(peak_aux_bytes);
                debug_assert!(
                    actual <= reserved,
                    "the representative allocated {actual} bytes but only {reserved} were reserved"
                );
                REPRESENTATIVE_RESERVATION.with(|cell| cell.set(usize::MAX));
            }
        }
        Ok(result)
    }
}

/// The held cascade output and exact inputs for one selected member.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "used by held-aware post-walk processing")
)]
struct MemberHeld {
    held: Vec<GuardedPathHeldValue>,
    #[allow(dead_code, reason = "used by held-aware post-walk processing")]
    opens: Vec<(GuardedPathOpenKind, String)>,
    #[allow(dead_code, reason = "used by held-aware post-walk processing")]
    bindings: BTreeMap<ValueId, BindingHeld>,
}

#[allow(dead_code, reason = "used by held-aware post-walk processing")]
struct BindingHeld {
    input: super::super::held::HeldWindow,
    held: Vec<GuardedPathHeldValue>,
    opens: Vec<(GuardedPathOpenKind, String)>,
}

/// Per-binding meets, kept separate until every owner's contribution is known.
#[allow(dead_code, reason = "used by held-aware post-walk processing")]
#[derive(Default)]
struct HeldContributions {
    row: Vec<GuardedPathHeldValue>,
    arms: BTreeMap<Vec<usize>, Vec<GuardedPathHeldValue>>,
    opens: Vec<(GuardedPathOpenKind, String)>,
}

#[allow(dead_code, reason = "used by held-aware post-walk admission")]
fn held_entries_bytes(
    entries: &[GuardedPathHeldValue],
    cancellation: &CancellationToken,
) -> Result<usize, Truncation> {
    let mut total = 0usize;
    for entry in entries {
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        total = total.saturating_add(super::super::summary::estimate_witnesses(
            &[],
            &[],
            &[],
            &[],
            &[],
            std::slice::from_ref(entry),
            &[],
            &[],
        ));
    }
    Ok(total)
}

#[allow(dead_code, reason = "used by held-aware post-walk admission")]
fn held_opens_bytes(
    opens: &[(GuardedPathOpenKind, String)],
    cancellation: &CancellationToken,
) -> Result<usize, Truncation> {
    let mut total = 0usize;
    for (_, detail) in opens {
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        total = total
            .saturating_add(std::mem::size_of::<(GuardedPathOpenKind, String)>())
            .saturating_add(detail.capacity());
    }
    Ok(total)
}

#[allow(dead_code, reason = "used by held-aware post-walk admission")]
fn choices_bytes(
    choices: &HashMap<Vec<usize>, usize>,
    cancellation: &CancellationToken,
) -> Result<usize, Truncation> {
    let mut total = choices
        .capacity()
        .saturating_mul(2 * std::mem::size_of::<(Vec<usize>, usize)>());
    for path in choices.keys() {
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        total = total.saturating_add(path.capacity().saturating_mul(std::mem::size_of::<usize>()));
    }
    Ok(total)
}

impl MemberHeld {
    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn bytes(&self, cancellation: &CancellationToken) -> Result<usize, Truncation> {
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(
                self.held
                    .capacity()
                    .saturating_mul(std::mem::size_of::<GuardedPathHeldValue>()),
            )
            .saturating_add(
                self.opens
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(GuardedPathOpenKind, String)>()),
            )
            .saturating_add(held_entries_bytes(&self.held, cancellation)?)
            .saturating_add(held_opens_bytes(&self.opens, cancellation)?);
        for value in self.bindings.values() {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            total = total
                .saturating_add(128)
                .saturating_add(
                    value
                        .held
                        .capacity()
                        .saturating_mul(std::mem::size_of::<GuardedPathHeldValue>()),
                )
                .saturating_add(
                    value
                        .opens
                        .capacity()
                        .saturating_mul(std::mem::size_of::<(GuardedPathOpenKind, String)>()),
                )
                .saturating_add(value.input.bytes())
                .saturating_add(held_entries_bytes(&value.held, cancellation)?)
                .saturating_add(held_opens_bytes(&value.opens, cancellation)?);
        }
        Ok(total)
    }
}

impl HeldContributions {
    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn bytes(&self, cancellation: &CancellationToken) -> Result<usize, Truncation> {
        if cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(
                self.row
                    .capacity()
                    .saturating_mul(std::mem::size_of::<GuardedPathHeldValue>()),
            )
            .saturating_add(
                self.opens
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(GuardedPathOpenKind, String)>()),
            )
            .saturating_add(held_entries_bytes(&self.row, cancellation)?)
            .saturating_add(held_opens_bytes(&self.opens, cancellation)?);
        for (path, entries) in &self.arms {
            if cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            total = total
                .saturating_add(128)
                .saturating_add(path.capacity().saturating_mul(std::mem::size_of::<usize>()))
                .saturating_add(
                    entries
                        .capacity()
                        .saturating_mul(std::mem::size_of::<GuardedPathHeldValue>()),
                )
                .saturating_add(held_entries_bytes(entries, cancellation)?);
        }
        Ok(total)
    }
}

impl RowBuilder<'_, '_> {
    /// Build one strict arm subset without changing the region shared by the
    /// fold seam. The caller reserves the retained copy before invoking this.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by held-aware post-walk splitting")
    )]
    fn subset_fold(&self, segment: &Segment, fold_index: usize, selected: &[usize]) -> Segment {
        let fold = &segment.folds[fold_index];
        assert!(!selected.is_empty() && selected.len() < fold.group.arms.len());
        assert!(selected.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            selected
                .last()
                .is_some_and(|index| *index < fold.group.arms.len())
        );
        if selected.len() == 1 {
            return segment.inline_fold(fold_index, &fold.group.arms[selected[0]]);
        }
        let arms = selected
            .iter()
            .map(|&index| {
                let segment = fold.group.arms[index].clone();
                let render = self.render_arm(&segment);
                ArmOut {
                    segment,
                    held_summary: fold.group.held_summaries[index].clone(),
                    env: fold.group.delta.clone(),
                    render,
                }
            })
            .collect();
        let group = self.multi_group(&fold.region, &fold.group.delta, arms);
        let mut result = segment.clone();
        result.folds[fold_index].group = Rc::new(group);
        result
    }

    /// Apply a subset at a nested occurrence and rebuild each enclosing arm.
    /// Occurrence paths alternate fold and arm indices and end with a fold.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by held-aware post-walk splitting")
    )]
    fn subset_occurrence(
        &self,
        segment: &Segment,
        path: &[usize],
        selected: &[usize],
    ) -> Result<Segment, Truncation> {
        assert!(!path.is_empty() && !path.len().is_multiple_of(2));
        let mut parents = Vec::new();
        let mut current = segment;
        for pair in path[..path.len() - 1].as_chunks::<2>().0 {
            let fold = &current.folds[pair[0]];
            assert!(fold.group.arms.len() >= 2);
            parents.push((current, pair[0], pair[1]));
            current = &fold.group.arms[pair[1]];
        }
        let mut result = self.subset_fold(current, path[path.len() - 1], selected);
        while let Some((parent, fold_index, arm_index)) = parents.pop() {
            let fold = &parent.folds[fold_index];
            let arms = fold
                .group
                .arms
                .iter()
                .enumerate()
                .map(|(index, arm)| {
                    let segment = if index == arm_index {
                        result.clone()
                    } else {
                        arm.clone()
                    };
                    let render = self.render_arm(&segment);
                    let held_summary = if index == arm_index {
                        let summary = self
                            .held
                            .raw_summary(
                                self.analysis,
                                &segment.points,
                                &segment.edges,
                                self.cancellation,
                            )
                            .ok_or(Truncation::Cancelled)?;
                        #[cfg(test)]
                        if summary != fold.group.held_summaries[index] {
                            super::RAW_SUMMARY_UPDATES.with(|count| count.set(count.get() + 1));
                        }
                        summary
                    } else {
                        fold.group.held_summaries[index].clone()
                    };
                    Ok(ArmOut {
                        segment,
                        held_summary,
                        env: fold.group.delta.clone(),
                        render,
                    })
                })
                .collect::<Result<Vec<_>, Truncation>>()?;
            let group = self.multi_group(&fold.region, &fold.group.delta, arms);
            result = parent.clone();
            result.folds[fold_index].group = Rc::new(group);
        }
        Ok(result)
    }

    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "used by held-aware post-walk processing")
    )]
    fn member_held(
        &mut self,
        segment: &Segment,
        choices: &HashMap<Vec<usize>, usize>,
        event_index: WitnessTarget<'_>,
    ) -> Result<MemberHeld, Truncation> {
        let member = segment.representative(choices, self.cancellation)?;
        let mut bindings = BTreeMap::new();
        let (held, opens) = self.held_values_for_target(
            &LocalPath {
                points: &member.points,
                edges: &member.edges,
                collapsed_branches: &[],
                may_prior: &[],
                folds: &[],
                identity: &[],
            },
            event_index,
            &mut |binding, input, held, opens| {
                bindings.insert(
                    binding,
                    BindingHeld {
                        input: input.clone(),
                        held: held.to_vec(),
                        opens: opens.to_vec(),
                    },
                );
                Ok(())
            },
        )?;
        Ok(MemberHeld {
            held,
            opens,
            bindings,
        })
    }
}

/// Bindings whose exact held input varies at each fold occurrence.
type FoldVariations = BTreeMap<Vec<usize>, BTreeSet<ValueId>>;
type SiblingConflict = (Vec<usize>, BTreeSet<ValueId>);
type MaybeWindow = Option<super::super::held::HeldWindow>;
type WindowTuple = Vec<MaybeWindow>;

#[allow(dead_code, reason = "used by held-aware post-walk partitioning")]
fn same_optional_window(
    left: Option<&super::super::held::HeldWindow>,
    right: Option<&super::super::held::HeldWindow>,
    cancellation: &CancellationToken,
) -> Result<bool, Truncation> {
    if cancellation.is_cancelled() {
        return Err(Truncation::Cancelled);
    }
    match (left, right) {
        (Some(left), Some(right)) => left.same_input(right, cancellation),
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

#[allow(dead_code, reason = "used by held-aware post-walk partitioning")]
fn same_window_tuple(
    left: &[MaybeWindow],
    right: &[MaybeWindow],
    cancellation: &CancellationToken,
) -> Result<bool, Truncation> {
    if cancellation.is_cancelled() {
        return Err(Truncation::Cancelled);
    }
    if left.len() != right.len() {
        return Ok(false);
    }
    for (left, right) in left.iter().zip(right) {
        if !same_optional_window(left.as_ref(), right.as_ref(), cancellation)? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl RowBuilder<'_, '_> {
    /// Build per-use groups bottom-up with the held entries owned by each
    /// arm. Raw memo entries remain unchanged and may be reused by targets.
    /// The caller admits the retained segments, summaries and rendered arms.
    #[allow(dead_code, reason = "used by held-aware post-walk processing")]
    fn attach_contributions(
        &mut self,
        segment: &Segment,
        contributions: &HeldContributions,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Segment, Truncation> {
        enum Task<'a> {
            Enter(&'a Segment, Vec<usize>),
            Finish(&'a Segment, Vec<usize>),
        }
        budget.admit(self, std::mem::size_of::<Task<'_>>())?;
        let mut tasks = vec![Task::Enter(segment, Vec::new())];
        // Each finished subtree carries the charge admitted for it. When a
        // parent moves its children into a new group it refunds those charges
        // and admits the whole parent subtree once, so descendants are never
        // billed again at every enclosing Finish.
        let mut built: BTreeMap<Vec<usize>, (Segment, usize)> = BTreeMap::new();
        while let Some(task) = tasks.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            match task {
                Task::Enter(current, path) => {
                    budget.admit(
                        self,
                        std::mem::size_of::<Task<'_>>().saturating_add(
                            path.capacity().saturating_mul(std::mem::size_of::<usize>()),
                        ),
                    )?;
                    tasks.push(Task::Finish(current, path.clone()));
                    for (fold_index, fold) in current.folds.iter().enumerate().rev() {
                        for (arm_index, arm) in fold.group.arms.iter().enumerate().rev() {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            let mut child = path.clone();
                            child.extend([fold_index, arm_index]);
                            budget.admit(
                                self,
                                std::mem::size_of::<Task<'_>>().saturating_add(
                                    child
                                        .capacity()
                                        .saturating_mul(std::mem::size_of::<usize>()),
                                ),
                            )?;
                            tasks.push(Task::Enter(arm, child));
                        }
                    }
                }
                Task::Finish(current, path) => {
                    let mut descendants = 0usize;
                    let mut result = current.clone();
                    for (fold_index, fold) in current.folds.iter().enumerate() {
                        let mut arms = Vec::with_capacity(fold.group.arms.len());
                        for (arm_index, _) in fold.group.arms.iter().enumerate() {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            let mut child = path.clone();
                            child.extend([fold_index, arm_index]);
                            let (segment, child_charge) =
                                built.remove(&child).expect("child arm completed");
                            descendants = descendants.saturating_add(child_charge);
                            self.admit_segment_guards(&segment, budget.account, budget.semantic);
                            let mut render = self.render_arm(&segment);
                            let previous = super::super::summary::estimate_arm_bytes(&render.arm);
                            if let Some(held) = contributions.arms.get(&child) {
                                render.arm.held.extend(held.iter().cloned());
                                brokk_bifrost_rql_api::structural::sort_guarded_path_held(
                                    &mut render.arm.held,
                                );
                            }
                            let current = super::super::summary::estimate_arm_bytes(&render.arm);
                            render.bytes = render
                                .bytes
                                .saturating_add(current.saturating_sub(previous));
                            budget.admit(
                                self,
                                render
                                    .bytes
                                    .saturating_add(fold.group.held_summaries[arm_index].bytes())
                                    .saturating_add(std::mem::size_of::<ArmOut>()),
                            )?;
                            arms.push(ArmOut {
                                segment,
                                held_summary: fold.group.held_summaries[arm_index].clone(),
                                env: fold.group.delta.clone(),
                                render,
                            });
                        }
                        let group = self.multi_group(&fold.region, &fold.group.delta, arms);
                        result.folds[fold_index].group = Rc::new(group);
                    }
                    let bytes = self.retained_view_bytes(&result, budget)?;
                    let charge = bytes
                        .saturating_add(
                            path.capacity().saturating_mul(std::mem::size_of::<usize>()),
                        )
                        .saturating_add(128);
                    if charge >= descendants {
                        budget.admit(self, charge - descendants)?;
                    } else {
                        budget.release(descendants - charge);
                    }
                    built.insert(path, (result, charge));
                }
            }
        }
        let (root, _) = built.remove(&Vec::new()).expect("root completed");
        assert!(built.is_empty());
        Ok(root)
    }

    /// Meet one binding at a time along its unique varying sibling chain.
    /// None asks the caller to expand when ownership cannot be established.
    /// The caller admits the retained maps, tuples, choices and held entries.
    #[allow(dead_code, reason = "used by held-aware post-walk processing")]
    fn held_contributions(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        variations: &FoldVariations,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<HeldContributions>, Truncation> {
        enum Task<'a> {
            Enter {
                fold: &'a FoldStep,
                path: Vec<usize>,
                choices: HashMap<Vec<usize>, usize>,
            },
            Leaf {
                arm_path: Vec<usize>,
                choices: HashMap<Vec<usize>, usize>,
            },
            Link {
                arm_path: Vec<usize>,
                child_path: Vec<usize>,
            },
            Finish {
                path: Vec<usize>,
                arms: usize,
            },
        }
        let scratch = budget.admit_representative(self, segment)?;
        let base = self.member_held(segment, &HashMap::default(), event_index)?;
        let base_bytes = base.bytes(self.cancellation)?;
        budget.admit(self, base_bytes)?;
        budget.release(scratch);
        for bindings in variations.values() {
            for binding in bindings {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if !base.bindings.contains_key(binding) {
                    return Ok(None);
                }
            }
        }
        // Temporary and projection acquisitions have no bound entry; their
        // opens still belong to every member after unsafe folds are expanded.
        let base_open_bytes = held_opens_bytes(&base.opens, self.cancellation)?;
        budget.admit(self, base_open_bytes)?;
        let mut result = HeldContributions {
            opens: base.opens.clone(),
            ..HeldContributions::default()
        };
        for (&binding, value) in &base.bindings {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let mut owner = None;
            for (index, fold) in segment.folds.iter().enumerate() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let path = vec![index];
                if variations
                    .get(&path)
                    .is_some_and(|set| set.contains(&binding))
                {
                    if owner.is_some() {
                        return Ok(None);
                    }
                    owner = Some((fold, path));
                }
            }
            let Some((fold, path)) = owner else {
                let bytes = held_entries_bytes(&value.held, self.cancellation)?
                    .saturating_add(held_opens_bytes(&value.opens, self.cancellation)?);
                budget.admit(self, bytes)?;
                result.row.extend(value.held.iter().cloned());
                result.opens.extend(value.opens.iter().cloned());
                continue;
            };
            let owner_path = path.clone();
            budget.admit(
                self,
                std::mem::size_of::<Task<'_>>().saturating_add(
                    path.capacity()
                        .saturating_mul(2 * std::mem::size_of::<usize>()),
                ),
            )?;
            let mut tasks = vec![Task::Enter {
                fold,
                path,
                choices: HashMap::default(),
            }];
            let mut values: BTreeMap<Vec<usize>, Vec<GuardedPathHeldValue>> = BTreeMap::new();
            let mut common: BTreeMap<Vec<usize>, Vec<GuardedPathHeldValue>> = BTreeMap::new();
            while let Some(task) = tasks.pop() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                match task {
                    Task::Enter {
                        fold,
                        path,
                        choices,
                    } => {
                        assert!(fold.group.arms.len() >= 2);
                        budget.admit(
                            self,
                            std::mem::size_of::<Task<'_>>().saturating_add(
                                path.capacity().saturating_mul(std::mem::size_of::<usize>()),
                            ),
                        )?;
                        tasks.push(Task::Finish {
                            path: path.clone(),
                            arms: fold.group.arms.len(),
                        });
                        for (index, arm) in fold.group.arms.iter().enumerate().rev() {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            let mut chosen = choices.clone();
                            chosen.insert(path.clone(), index);
                            let mut arm_path = path.clone();
                            arm_path.push(index);
                            let choice_charge = choices_bytes(&chosen, self.cancellation)?;
                            budget.admit(
                                self,
                                choice_charge
                                    .saturating_add(
                                        arm_path
                                            .capacity()
                                            .saturating_mul(std::mem::size_of::<usize>()),
                                    )
                                    .saturating_add(2 * std::mem::size_of::<Task<'_>>()),
                            )?;
                            let mut child = None;
                            for (child_index, nested) in arm.folds.iter().enumerate() {
                                if self.cancellation.is_cancelled() {
                                    return Err(Truncation::Cancelled);
                                }
                                let mut child_path = arm_path.clone();
                                child_path.push(child_index);
                                if variations
                                    .get(&child_path)
                                    .is_some_and(|set| set.contains(&binding))
                                {
                                    if child.is_some() {
                                        return Ok(None);
                                    }
                                    budget.admit(
                                        self,
                                        child_path
                                            .capacity()
                                            .saturating_mul(std::mem::size_of::<usize>()),
                                    )?;
                                    child = Some((nested, child_path));
                                }
                            }
                            if let Some((nested, child_path)) = child {
                                budget.admit(
                                    self,
                                    child_path
                                        .capacity()
                                        .saturating_mul(2 * std::mem::size_of::<usize>()),
                                )?;
                                tasks.push(Task::Link {
                                    arm_path,
                                    child_path: child_path.clone(),
                                });
                                tasks.push(Task::Enter {
                                    fold: nested,
                                    path: child_path,
                                    choices: chosen,
                                });
                            } else {
                                tasks.push(Task::Leaf {
                                    arm_path,
                                    choices: chosen,
                                });
                            }
                        }
                    }
                    Task::Leaf { arm_path, choices } => {
                        let scratch = budget.admit_representative(self, segment)?;
                        let member = self.member_held(segment, &choices, event_index)?;
                        let member_bytes = member.bytes(self.cancellation)?;
                        budget.admit(self, member_bytes)?;
                        budget.release(scratch);
                        let Some(value) = member.bindings.get(&binding) else {
                            return Ok(None);
                        };
                        let bytes = held_opens_bytes(&value.opens, self.cancellation)?
                            .saturating_add(held_entries_bytes(&value.held, self.cancellation)?)
                            .saturating_add(
                                arm_path
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<usize>()),
                            )
                            .saturating_add(256);
                        budget.admit(self, bytes)?;
                        result.opens.extend(value.opens.iter().cloned());
                        values.insert(arm_path, value.held.clone());
                        drop(member);
                        budget.release(member_bytes);
                    }
                    Task::Link {
                        arm_path,
                        child_path,
                    } => {
                        let value = common.remove(&child_path).expect("child meet completed");
                        budget.admit(
                            self,
                            arm_path
                                .capacity()
                                .saturating_mul(std::mem::size_of::<usize>())
                                .saturating_add(128),
                        )?;
                        values.insert(arm_path, value);
                    }
                    Task::Finish { path, arms } => {
                        budget.admit(
                            self,
                            arms.saturating_mul(std::mem::size_of::<(
                                Vec<usize>,
                                Vec<GuardedPathHeldValue>,
                            )>())
                            .saturating_add(
                                path.capacity()
                                    .saturating_mul(arms)
                                    .saturating_mul(std::mem::size_of::<usize>()),
                            ),
                        )?;
                        let mut arm_values = Vec::with_capacity(arms);
                        for index in 0..arms {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            let mut arm_path = path.clone();
                            arm_path.push(index);
                            let value = values.remove(&arm_path).expect("every arm completed");
                            arm_values.push((arm_path, value));
                        }
                        let mut meet = arm_values[0].1.clone();
                        let bytes = held_entries_bytes(&meet, self.cancellation)?;
                        budget.admit(self, bytes)?;
                        for (_, value) in &arm_values[1..] {
                            let bytes = held_entries_bytes(value, self.cancellation)?;
                            budget.admit(self, bytes)?;
                            let mut available = value.clone();
                            let mut next = Vec::new();
                            for entry in meet {
                                if self.cancellation.is_cancelled() {
                                    return Err(Truncation::Cancelled);
                                }
                                if let Some(index) =
                                    available.iter().position(|other| *other == entry)
                                {
                                    available.remove(index);
                                    budget.admit(
                                        self,
                                        std::mem::size_of::<GuardedPathHeldValue>()
                                            .saturating_mul(2),
                                    )?;
                                    next.push(entry);
                                }
                            }
                            meet = next;
                        }
                        for (arm_path, mut value) in arm_values {
                            for entry in &meet {
                                if self.cancellation.is_cancelled() {
                                    return Err(Truncation::Cancelled);
                                }
                                let index = value
                                    .iter()
                                    .position(|other| other == entry)
                                    .expect("meet is a submultiset");
                                value.remove(index);
                            }
                            debug_assert!(value.iter().all(|entry| {
                                entry.status != GuardedPathHeldStatus::Open
                                    || entry.detail.as_ref().is_some_and(|detail| {
                                        result.opens.iter().any(|(_, open)| open == detail)
                                            && value
                                                .iter()
                                                .filter(|other| {
                                                    other.status == GuardedPathHeldStatus::Open
                                                        && other.detail.as_ref() == Some(detail)
                                                })
                                                .count()
                                                == 1
                                    })
                            }));
                            budget.admit(
                                self,
                                arm_path
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<usize>())
                                    .saturating_add(128),
                            )?;
                            budget.admit(
                                self,
                                value.capacity().saturating_mul(
                                    2 * std::mem::size_of::<GuardedPathHeldValue>(),
                                ),
                            )?;
                            result.arms.entry(arm_path).or_default().extend(value);
                        }
                        budget.admit(
                            self,
                            path.capacity()
                                .saturating_mul(std::mem::size_of::<usize>())
                                .saturating_add(128),
                        )?;
                        common.insert(path, meet);
                    }
                }
            }
            let owner_held = common.remove(&owner_path).expect("owner meet completed");
            let bytes = held_entries_bytes(&owner_held, self.cancellation)?;
            budget.admit(self, bytes)?;
            result.row.extend(owner_held);
            assert!(common.is_empty() && values.is_empty());
        }
        drop(base);
        budget.release(base_bytes);
        Ok(Some(result))
    }

    /// Refine one raw family until each binding varies in at most one sibling
    /// chain. The caller reserves all retained views and releases scratch.
    #[allow(dead_code, reason = "used by held-aware post-walk splitting")]
    fn split_families(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Vec<(Segment, usize)>, Truncation> {
        let initial = segment.clone();
        let initial_bytes = self.retained_view_bytes(&initial, budget)?;
        let initial_charge = initial_bytes.saturating_add(2 * std::mem::size_of::<Segment>());
        budget.admit(self, initial_charge)?;
        // Each pending view carries the exact charge admitted for it, so a
        // parent that its children replace can refund it instead of holding
        // every discarded generation until the event's families finish.
        let mut pending = vec![(initial, initial_charge)];
        let mut finished = Vec::new();
        while let Some((view, view_charge)) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let unsafe_path = self.first_unsafe_occurrence(&view, budget)?;
            if let Some(path) = &unsafe_path {
                budget.admit(
                    self,
                    path.capacity().saturating_mul(std::mem::size_of::<usize>()),
                )?;
            }
            let (path, classes) = if let Some(path) = unsafe_path {
                let arms = Self::occurrence(&view, &path).group.arms.len();
                (path, (0..arms).map(|arm| vec![arm]).collect())
            } else {
                let variations = self.fold_variations(&view, event_index, budget)?;
                let Some((path, bindings)) =
                    self.first_sibling_conflict(&view, &variations, budget)?
                else {
                    finished.push((view, view_charge));
                    continue;
                };
                budget.admit(
                    self,
                    path.capacity()
                        .saturating_mul(std::mem::size_of::<usize>())
                        .saturating_add(bindings.len().saturating_mul(64)),
                )?;
                let arms = Self::occurrence(&view, &path).group.arms.len();
                let mut classes =
                    self.partition_arms(&view, &path, &bindings, event_index, budget)?;
                if classes.len() == 1 {
                    // A nested distinction was not visible in the direct arm
                    // representatives. Expand this occurrence: every child
                    // removes the fold and strictly decreases unresolved work.
                    classes = (0..arms).map(|arm| vec![arm]).collect();
                }
                (path, classes)
            };
            let arms = Self::occurrence(&view, &path).group.arms.len();
            assert!(arms >= 2 && classes.len() >= 2);
            let classes_bytes = classes.iter().fold(
                classes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Vec<usize>>()),
                |bytes, class| {
                    bytes.saturating_add(
                        class
                            .capacity()
                            .saturating_mul(std::mem::size_of::<usize>()),
                    )
                },
            );
            budget.admit(self, classes_bytes.saturating_add(arms))?;
            let mut seen = vec![false; arms];
            for class in &classes {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                assert!(!class.is_empty() && class.len() < arms);
                for &arm in class {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    assert!(
                        arm < arms && !seen[arm],
                        "classes partition arms exactly once"
                    );
                    seen[arm] = true;
                }
            }
            assert!(seen.into_iter().all(|present| present));
            let before = self.fold_measure(&view, budget)?;
            for class in classes.iter().rev() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let child = self.subset_occurrence(&view, &path, class)?;
                assert!(
                    self.fold_measure(&child, budget)? < before,
                    "every split must strictly reduce fold and arm occurrences"
                );
                let child_bytes = self.retained_view_bytes(&child, budget)?;
                let child_charge = child_bytes.saturating_add(2 * std::mem::size_of::<Segment>());
                budget.admit(self, child_charge)?;
                pending.push((child, child_charge));
            }
            // The children own fresh copies of everything this view retained;
            // dropping it and refunding its charge keeps the resident account
            // on the live split frontier rather than every past generation.
            drop(view);
            budget.release(view_charge);
        }
        Ok(finished)
    }

    /// A structural measure, independent of a possibly saturated route count.
    fn fold_measure(
        &mut self,
        segment: &Segment,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<usize, Truncation> {
        let mut measure = 0usize;
        let entry_bytes = 2 * std::mem::size_of::<&Segment>();
        budget.admit(self, entry_bytes)?;
        let mut scratch = entry_bytes;
        let mut pending = vec![segment];
        while let Some(current) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for fold in &current.folds {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let Some(next) = measure
                    .checked_add(1)
                    .and_then(|value| value.checked_add(fold.group.arms.len()))
                else {
                    return Err(budget.refuse());
                };
                measure = next;
                for arm in &fold.group.arms {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    budget.admit(self, entry_bytes)?;
                    scratch += entry_bytes;
                    pending.push(arm);
                }
            }
        }
        drop(pending);
        budget.release(scratch);
        Ok(measure)
    }

    /// Upper bound on the scratch one representative allocates: the member's
    /// own route points and edges plus the fold-path stack it builds. A
    /// representative takes one arm of every sequential fold in a segment, so
    /// points and edges sum the best (longest) arm per fold and recurse into
    /// the nested folds that arm holds. Only the cursor stack depth is a
    /// maximum. The family-wide fold and arm count would reserve every sibling
    /// at once; a single arm's length would reserve too little.
    fn representative_scratch(
        &mut self,
        segment: &Segment,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<usize, Truncation> {
        enum Task<'a> {
            Enter(&'a Segment),
            Combine {
                points: usize,
                edges: usize,
                arm_counts: Vec<usize>,
            },
        }
        let entry_bytes = std::mem::size_of::<Task<'_>>();
        budget.admit(self, entry_bytes)?;
        let mut scratch = entry_bytes;
        let mut tasks = vec![Task::Enter(segment)];
        // One (points, edges, depth) result per completed segment, in the order
        // its `Combine` will consume.
        let mut results: Vec<(usize, usize, usize)> = Vec::new();
        while let Some(task) = tasks.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            match task {
                Task::Enter(current) => {
                    let arm_counts: Vec<usize> = current
                        .folds
                        .iter()
                        .map(|fold| fold.group.arms.len())
                        .collect();
                    let combine_bytes = entry_bytes.saturating_add(
                        2 * arm_counts
                            .capacity()
                            .saturating_mul(std::mem::size_of::<usize>()),
                    );
                    budget.admit(self, combine_bytes)?;
                    scratch += combine_bytes;
                    tasks.push(Task::Combine {
                        points: current.points.len(),
                        edges: current.edges.len(),
                        arm_counts: arm_counts.clone(),
                    });
                    for fold in &current.folds {
                        for arm in &fold.group.arms {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            budget.admit(self, entry_bytes)?;
                            scratch += entry_bytes;
                            tasks.push(Task::Enter(arm));
                        }
                    }
                }
                Task::Combine {
                    points: base_points,
                    edges: base_edges,
                    arm_counts,
                } => {
                    let arms: usize = arm_counts.iter().sum();
                    assert!(
                        results.len() >= arms,
                        "every arm of a segment completes before it combines"
                    );
                    let start = results.len() - arms;
                    let mut cursor = start;
                    let mut points = base_points;
                    let mut edges = base_edges;
                    let mut depth = 0usize;
                    // Arms are pushed fold-major, so their results are on the
                    // stack in reverse fold order.
                    for arms_in_fold in arm_counts.iter().rev() {
                        let mut fold_points = 0usize;
                        let mut fold_edges = 0usize;
                        let mut fold_depth = 0usize;
                        for _ in 0..*arms_in_fold {
                            let (arm_points, arm_edges, arm_depth) = results[cursor];
                            cursor += 1;
                            fold_points = fold_points.max(arm_points);
                            fold_edges = fold_edges.max(arm_edges);
                            fold_depth = fold_depth.max(arm_depth);
                        }
                        points = points.saturating_add(fold_points.saturating_sub(2));
                        edges = edges.saturating_add(fold_edges);
                        depth = depth.max(fold_depth.saturating_add(1));
                    }
                    results.truncate(start);
                    let result_bytes = 2 * std::mem::size_of::<(usize, usize, usize)>();
                    budget.admit(self, result_bytes)?;
                    scratch += result_bytes;
                    results.push((points, edges, depth));
                }
            }
        }
        drop(tasks);
        budget.release(scratch);
        let (max_points, max_edges, max_depth) =
            results.pop().expect("the root segment combines once");
        assert!(
            results.is_empty(),
            "one result remains for the root segment"
        );
        let route_bytes = max_points
            .saturating_mul(2 * std::mem::size_of::<ProgramPointId>())
            .saturating_add(max_edges.saturating_mul(2 * std::mem::size_of::<ControlEdgeId>()));
        // `Segment::representative` keeps one cursor per fold level; level d
        // clones a path of 2*d indices. Both vectors can double their length,
        // so charge twice the summed elements and the cursor fields.
        const CURSOR_WORDS: usize = 7;
        let stack_bytes = max_depth
            .saturating_add(1)
            .saturating_mul(2 * CURSOR_WORDS * std::mem::size_of::<usize>());
        let path_bytes = max_depth
            .saturating_mul(max_depth.saturating_add(1))
            .saturating_mul(2 * std::mem::size_of::<usize>());
        let bytes = route_bytes
            .saturating_add(stack_bytes)
            .saturating_add(path_bytes);
        if bytes == usize::MAX {
            return Err(budget.refuse());
        }
        Ok(bytes)
    }

    /// Conservative retained size of one per-use view, including its nested
    /// groups. Shared raw groups are counted too, so releasing this charge can
    /// never release their separate memo charge.
    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn retained_view_bytes(
        &mut self,
        segment: &Segment,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<usize, Truncation> {
        self.measure_retained_view_bytes(segment, budget, |builder, budget, bytes| {
            budget.admit(builder, bytes)?;
            Ok(true)
        })?
        .ok_or_else(|| budget.refuse())
    }

    fn measure_retained_view_bytes(
        &mut self,
        segment: &Segment,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        mut admit: impl FnMut(
            &mut Self,
            &mut PostWalkBudget<'_, '_, '_, '_>,
            usize,
        ) -> Result<bool, Truncation>,
    ) -> Result<Option<usize>, Truncation> {
        let mut total = 0usize;
        let entry_bytes = 2 * std::mem::size_of::<&Segment>();
        if !admit(self, budget, entry_bytes)? {
            return Ok(None);
        }
        let mut scratch = entry_bytes;
        let mut pending = vec![segment];
        while let Some(current) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            total = total
                .saturating_add(std::mem::size_of::<Segment>())
                .saturating_add(
                    current
                        .points
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ProgramPointId>()),
                )
                .saturating_add(
                    current
                        .edges
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ControlEdgeId>()),
                )
                .saturating_add(current.flags.capacity())
                .saturating_add(
                    current
                        .collapsed
                        .capacity()
                        .saturating_mul(std::mem::size_of::<(ProgramPointId, usize)>()),
                )
                .saturating_add(
                    current
                        .may_prior
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>()),
                )
                .saturating_add(
                    current
                        .folds
                        .capacity()
                        .saturating_mul(std::mem::size_of::<FoldStep>()),
                )
                .saturating_add(
                    current
                        .deferred
                        .capacity()
                        .saturating_mul(std::mem::size_of::<DeferredFold>()),
                );
            for fold in &current.folds {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let group = &fold.group;
                total = total
                    .saturating_add(std::mem::size_of::<MultiGroup>())
                    .saturating_add(2 * std::mem::size_of::<usize>())
                    .saturating_add(
                        group
                            .arms
                            .capacity()
                            .saturating_mul(std::mem::size_of::<Segment>()),
                    )
                    .saturating_add(
                        group
                            .alt
                            .arms
                            .capacity()
                            .saturating_mul(std::mem::size_of::<GuardedPathArm>()),
                    )
                    .saturating_add(
                        group
                            .events
                            .capacity()
                            .saturating_mul(std::mem::size_of::<usize>()),
                    )
                    .saturating_add(
                        group
                            .identity
                            .capacity()
                            .saturating_mul(std::mem::size_of::<u32>()),
                    )
                    .saturating_add(
                        group
                            .delta
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(u32, bool)>()),
                    )
                    .saturating_add(
                        group
                            .opens
                            .capacity()
                            .saturating_mul(std::mem::size_of::<GuardedPathOpenFrontier>()),
                    )
                    .saturating_add(
                        group
                            .omitted
                            .capacity()
                            .saturating_mul(std::mem::size_of::<LocatedOmitted>()),
                    )
                    .saturating_add(
                        group
                            .held_summaries
                            .capacity()
                            .saturating_sub(group.held_summaries.len())
                            .saturating_mul(
                                std::mem::size_of::<super::super::held::RawHeldSummary>(),
                            ),
                    )
                    .saturating_add(group.alt.file.as_ref().map_or(0, String::capacity));
                for summary in &group.held_summaries {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    total = total.saturating_add(summary.bytes());
                }
                for arm in &group.alt.arms {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    total = total.saturating_add(super::super::summary::estimate_arm_bytes(arm));
                }
                for open in &group.opens {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    total = total
                        .saturating_add(open.file.as_ref().map_or(0, String::capacity))
                        .saturating_add(open.detail.capacity());
                }
                for (file, omitted) in &group.omitted {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    total = total
                        .saturating_add(file.as_ref().map_or(0, String::capacity))
                        .saturating_add(omitted.capacity());
                }
                for arm in &group.arms {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    if !admit(self, budget, entry_bytes)? {
                        budget.release(scratch);
                        return Ok(None);
                    }
                    scratch += entry_bytes;
                    pending.push(arm);
                }
            }
        }
        drop(pending);
        budget.release(scratch);
        Ok((total != usize::MAX).then_some(total))
    }

    fn occurrence<'a>(segment: &'a Segment, path: &[usize]) -> &'a FoldStep {
        assert!(!path.is_empty() && !path.len().is_multiple_of(2));
        let mut current = segment;
        for pair in path[..path.len() - 1].as_chunks::<2>().0 {
            current = &current.folds[pair[0]].group.arms[pair[1]];
        }
        &current.folds[path[path.len() - 1]]
    }

    /// Partition direct arms by the exact canonical cascade windows for the
    /// conflicting bindings. A nested-only distinction can leave one class;
    /// the caller then expands the fold instead of retrying unchanged.
    #[allow(dead_code, reason = "used by held-aware post-walk splitting")]
    fn partition_arms(
        &mut self,
        segment: &Segment,
        path: &[usize],
        bindings: &BTreeSet<ValueId>,
        event_index: WitnessTarget<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Vec<Vec<usize>>, Truncation> {
        assert!(!path.is_empty() && !path.len().is_multiple_of(2));
        assert!(!bindings.is_empty());
        let mut choices = HashMap::default();
        let mut current = segment;
        for (level, pair) in path[..path.len() - 1].as_chunks::<2>().0.iter().enumerate() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            budget.admit(
                self,
                (level * 2 + 1)
                    .saturating_mul(std::mem::size_of::<usize>())
                    .saturating_add(128),
            )?;
            choices.insert(path[..level * 2 + 1].to_vec(), pair[1]);
            current = &current.folds[pair[0]].group.arms[pair[1]];
        }
        let choice_charge = choices_bytes(&choices, self.cancellation)?;
        budget.admit(self, choice_charge)?;
        let fold = &current.folds[path[path.len() - 1]];
        assert!(fold.group.arms.len() >= 2);
        let mut classes: Vec<(WindowTuple, Vec<usize>)> = Vec::new();
        for arm in 0..fold.group.arms.len() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            choices.insert(path.to_vec(), arm);
            let choice_charge = choices_bytes(&choices, self.cancellation)?;
            budget.admit(self, choice_charge)?;
            let scratch = budget.admit_representative(self, segment)?;
            let member = self.member_held(segment, &choices, event_index)?;
            let member_bytes = member.bytes(self.cancellation)?;
            budget.admit(self, member_bytes)?;
            budget.release(scratch);
            budget.admit(
                self,
                bindings
                    .len()
                    .saturating_mul(std::mem::size_of::<Option<super::super::held::HeldWindow>>())
                    .saturating_mul(2),
            )?;
            let mut key = Vec::with_capacity(bindings.len());
            for binding in bindings {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let input = member.bindings.get(binding).map(|value| &value.input);
                if let Some(input) = input {
                    budget.admit(self, input.bytes())?;
                }
                key.push(input.cloned());
            }
            budget.admit(self, 2 * std::mem::size_of::<usize>() + 128)?;
            let mut matching = None;
            for (index, (existing, _)) in classes.iter().enumerate() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if same_window_tuple(existing, &key, self.cancellation)? {
                    matching = Some(index);
                    break;
                }
            }
            if let Some(index) = matching {
                classes[index].1.push(arm);
            } else {
                classes.push((key, vec![arm]));
            }
            drop(member);
            budget.release(member_bytes);
        }
        let result: Vec<Vec<usize>> = classes.into_iter().map(|(_, members)| members).collect();
        assert!(result.iter().all(|class| !class.is_empty()));
        if result.len() > 1 {
            assert!(
                result
                    .iter()
                    .all(|class| class.len() < fold.group.arms.len())
            );
        }
        Ok(result)
    }

    /// Find the first fold whose own raw arms acquire a possible guard or
    /// reassign a guard binding acquired on its actual incoming prefix.
    /// Nested folds are checked separately, with their enclosing arm chosen.
    #[allow(dead_code, reason = "used by held-aware post-walk refusal")]
    fn first_unsafe_occurrence(
        &mut self,
        segment: &Segment,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<Vec<usize>>, Truncation> {
        struct Pending<'a> {
            segment: &'a Segment,
            path: Vec<usize>,
            choices: HashMap<Vec<usize>, usize>,
        }
        budget.admit(self, 2 * std::mem::size_of::<Pending<'_>>())?;
        let mut pending = vec![Pending {
            segment,
            path: Vec::new(),
            choices: HashMap::default(),
        }];
        while let Some(task) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for (fold_index, fold) in task.segment.folds.iter().enumerate() {
                let mut path = task.path.clone();
                path.push(fold_index);
                let path_bytes = path.capacity().saturating_mul(std::mem::size_of::<usize>());
                budget.admit(self, path_bytes)?;
                {
                    // The representative, prefix scan and tracked bindings
                    // live only for this fold. Refund them on every exit,
                    // including cancellation, refusal and an unsafe arm.
                    let mut iteration = PostWalkBudget {
                        tasks: &mut *budget.tasks,
                        account: budget.account,
                        semantic: &mut *budget.semantic,
                        charged: 0,
                    };
                    let scratch = iteration.admit_representative(self, segment)?;
                    let representative =
                        segment.representative(&task.choices, self.cancellation)?;
                    iteration.admit(
                        self,
                        representative
                            .points
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ProgramPointId>())
                            .saturating_add(
                                representative
                                    .edges
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<ControlEdgeId>()),
                            ),
                    )?;
                    iteration.release(scratch);
                    let branch = representative
                        .points
                        .iter()
                        .position(|point| *point == fold.branch)
                        .expect("the selected member reaches its fold branch");
                    let prefix_bytes = representative
                        .points
                        .len()
                        .saturating_mul(64)
                        .saturating_add(self.analysis.sem.call_sites().len().saturating_mul(64));
                    iteration.admit(self, prefix_bytes)?;
                    let acquisitions = self
                        .held
                        .prefix_acquisitions(&representative.points[..=branch], self.cancellation)
                        .ok_or(Truncation::Cancelled)?;
                    let mut tracked = BTreeSet::new();
                    for (binding, call) in acquisitions {
                        if self.cancellation.is_cancelled() {
                            return Err(Truncation::Cancelled);
                        }
                        if self.may_hold_guard(call) {
                            iteration.admit(self, 64)?;
                            tracked.insert(binding);
                        }
                    }
                    for summary in &fold.group.held_summaries {
                        for call in self.held.raw_acquisition_calls(summary) {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            if self.may_hold_guard(call) {
                                return Ok(Some(path));
                            }
                        }
                        for binding in &tracked {
                            if super::super::held::HeldContext::raw_assigns(
                                summary,
                                *binding,
                                self.cancellation,
                            )
                            .ok_or(Truncation::Cancelled)?
                            {
                                return Ok(Some(path));
                            }
                        }
                    }
                }
                for (arm_index, arm) in fold.group.arms.iter().enumerate().rev() {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    let mut choices = task.choices.clone();
                    choices.insert(path.clone(), arm_index);
                    let mut child = path.clone();
                    child.push(arm_index);
                    let choice_charge = choices_bytes(&choices, self.cancellation)?;
                    budget.admit(
                        self,
                        choice_charge
                            .saturating_add(
                                child
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<usize>()),
                            )
                            .saturating_add(2 * std::mem::size_of::<Pending<'_>>()),
                    )?;
                    pending.push(Pending {
                        segment: arm,
                        path: child,
                        choices,
                    });
                }
                budget.release(path_bytes);
            }
        }
        Ok(None)
    }

    /// Find the first later sibling that varies a binding already owned by
    /// an earlier sibling. Nested sequences are visited before their parent.
    #[allow(dead_code, reason = "used by held-aware post-walk splitting")]
    fn first_sibling_conflict(
        &mut self,
        segment: &Segment,
        variations: &FoldVariations,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<SiblingConflict>, Truncation> {
        budget.admit(self, 128)?;
        let mut pending = vec![(segment, Vec::new(), false)];
        while let Some((current, prefix, expanded)) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            if !expanded {
                budget.admit(
                    self,
                    prefix
                        .capacity()
                        .saturating_mul(std::mem::size_of::<usize>())
                        .saturating_add(128),
                )?;
                pending.push((current, prefix.clone(), true));
                for (fold_index, fold) in current.folds.iter().enumerate().rev() {
                    for (arm_index, arm) in fold.group.arms.iter().enumerate().rev() {
                        if self.cancellation.is_cancelled() {
                            return Err(Truncation::Cancelled);
                        }
                        let mut child = prefix.clone();
                        child.extend([fold_index, arm_index]);
                        budget.admit(
                            self,
                            child
                                .capacity()
                                .saturating_mul(std::mem::size_of::<usize>())
                                .saturating_add(128),
                        )?;
                        pending.push((arm, child, false));
                    }
                }
                continue;
            }
            let mut seen: BTreeSet<ValueId> = BTreeSet::new();
            for fold_index in 0..current.folds.len() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let mut path = prefix.clone();
                path.push(fold_index);
                budget.admit(
                    self,
                    path.capacity().saturating_mul(std::mem::size_of::<usize>()),
                )?;
                let varies = variations
                    .get(&path)
                    .expect("every fold has a variation set");
                let mut conflict = BTreeSet::new();
                for binding in varies {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    if seen.contains(binding) {
                        budget.admit(self, 64)?;
                        conflict.insert(*binding);
                    }
                }
                if !conflict.is_empty() {
                    return Ok(Some((path, conflict)));
                }
                budget.admit(self, varies.len().saturating_mul(64))?;
                seen.extend(varies);
            }
        }
        Ok(None)
    }

    /// Compare the canonical cascade inputs under each arm, with unrelated
    /// choices fixed to arm zero. Nested differences count at their parents.
    #[allow(dead_code, reason = "used by held-aware post-walk processing")]
    fn fold_variations(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<FoldVariations, Truncation> {
        struct Pending<'a> {
            segment: &'a Segment,
            path: Vec<usize>,
            choices: HashMap<Vec<usize>, usize>,
        }
        budget.admit(self, 2 * std::mem::size_of::<Pending<'_>>())?;
        let mut pending = vec![Pending {
            segment,
            path: Vec::new(),
            choices: HashMap::default(),
        }];
        let mut variations = FoldVariations::new();
        while let Some(task) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for (fold_index, fold) in task.segment.folds.iter().enumerate() {
                let mut key = task.path.clone();
                key.push(fold_index);
                let mut base_choices = task.choices.clone();
                base_choices.insert(key.clone(), 0);
                let choice_charge = choices_bytes(&base_choices, self.cancellation)?;
                budget.admit(
                    self,
                    choice_charge.saturating_add(
                        key.capacity()
                            .saturating_mul(2 * std::mem::size_of::<usize>()),
                    ),
                )?;
                let scratch = budget.admit_representative(self, segment)?;
                let baseline = self.member_held(segment, &base_choices, event_index)?;
                let baseline_bytes = baseline.bytes(self.cancellation)?;
                budget.admit(self, baseline_bytes)?;
                budget.release(scratch);
                let mut varies = BTreeSet::new();
                for arm_index in 0..fold.group.arms.len() {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    let mut choices = task.choices.clone();
                    choices.insert(key.clone(), arm_index);
                    let choice_charge = choices_bytes(&choices, self.cancellation)?;
                    budget.admit(self, choice_charge)?;
                    if arm_index != 0 {
                        let scratch = budget.admit_representative(self, segment)?;
                        let arm = self.member_held(segment, &choices, event_index)?;
                        let arm_bytes = arm.bytes(self.cancellation)?;
                        budget.admit(self, arm_bytes)?;
                        budget.release(scratch);
                        for binding in baseline.bindings.keys().chain(arm.bindings.keys()) {
                            if self.cancellation.is_cancelled() {
                                return Err(Truncation::Cancelled);
                            }
                            if !same_optional_window(
                                baseline.bindings.get(binding).map(|value| &value.input),
                                arm.bindings.get(binding).map(|value| &value.input),
                                self.cancellation,
                            )? {
                                if !varies.contains(binding) {
                                    budget.admit(self, 64)?;
                                }
                                varies.insert(*binding);
                            }
                        }
                        drop(arm);
                        budget.release(arm_bytes);
                    }
                    let mut path = key.clone();
                    path.push(arm_index);
                    budget.admit(
                        self,
                        path.capacity()
                            .saturating_mul(std::mem::size_of::<usize>())
                            .saturating_add(2 * std::mem::size_of::<Pending<'_>>()),
                    )?;
                    pending.push(Pending {
                        segment: &fold.group.arms[arm_index],
                        path,
                        choices,
                    });
                }
                drop(baseline);
                budget.release(baseline_bytes);
                budget.admit(
                    self,
                    key.capacity()
                        .saturating_mul(std::mem::size_of::<usize>())
                        .saturating_add(varies.len().saturating_mul(64))
                        .saturating_add(128),
                )?;
                variations.insert(key, varies);
            }
        }
        // Each path alternates fold and chosen-arm indices. A nested change
        // also varies every enclosing fold on that same arm.
        let copy_bytes = variations.iter().fold(0usize, |bytes, (path, bindings)| {
            bytes
                .saturating_add(path.capacity().saturating_mul(std::mem::size_of::<usize>()))
                .saturating_add(bindings.len().saturating_mul(64))
                .saturating_add(128)
        });
        budget.admit(self, copy_bytes)?;
        let nested: Vec<_> = variations
            .iter()
            .map(|(path, bindings)| (path.clone(), bindings.clone()))
            .collect();
        for (path, bindings) in nested {
            for len in (1..path.len()).step_by(2) {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                budget.admit(self, bindings.len().saturating_mul(64))?;
                variations
                    .get_mut(&path[..len])
                    .expect("an enclosing fold has a variation entry")
                    .extend(&bindings);
            }
        }
        Ok(variations)
    }
}

#[derive(Clone)]
struct Step {
    kind: StepKind,
    next: usize,
    /// Polarities this step asserts.
    delta: EnvKeys,
}

#[derive(Clone)]
enum StepKind {
    Edge(ControlEdgeId),
    Collapse(Option<Weak<MultiGroup>>),
    Fold {
        group: Rc<MultiGroup>,
        region: Rc<Region>,
    },
    Inline(Rc<Segment>),
}

struct Frame {
    successors: Vec<Step>,
    next: usize,
    point: usize,
    emitted: bool,
    cycle_dependent: bool,
    branching: bool,
}

/// Lengths to restore when a step is undone.
struct Mark {
    points: usize,
    edges: usize,
    collapsed: usize,
    may_prior: usize,
    folds: usize,
    deferred: usize,
    undo: usize,
}

type DeadState = EnvKeys;

/// One arm of a region, as the walk found it.
struct ArmOut {
    segment: Segment,
    held_summary: super::super::held::RawHeldSummary,
    env: EnvKeys,
    render: ArmRender,
}

/// An arm rendered for its row.
pub(in super::super) struct ArmRender {
    arm: GuardedPathArm,
    routes: u64,
    non_constant: usize,
    events: Vec<usize>,
    opens: Vec<GuardedPathOpenFrontier>,
    omitted: Vec<LocatedOmitted>,
    guard_reads: Vec<GuardRead>,
    identity: Vec<u32>,
    bytes: usize,
}

/// One depth-first search over a segment of the forward graph.
struct Walk {
    /// The region this walk enumerates the arms of; `None` for the event's own route.
    region: Option<Rc<Region>>,
    key: Option<EntryKey>,
    stop: usize,
    /// Keys a later decision tests, for the export grouping of nested folds.
    relevant_extra: Vec<u64>,
    frames: Vec<Frame>,
    marks: Vec<Mark>,
    seg: Segment,
    active: Vec<u8>,
    base: Vec<u8>,
    active_count: usize,
    env_hash: u64,
    undo: Vec<u32>,
    dead: HashMap<(usize, u64), Vec<DeadState>>,
    dead_bytes: usize,
    started: bool,
    pending_undo: Option<Mark>,
    arms: Vec<ArmOut>,
    charged: usize,
    /// The two guard-universe polarity arrays of this walk, charged with a
    /// raw region's optional admission and held until the walk ends.
    array_bytes: usize,
    #[cfg(test)]
    raw_region_bytes: usize,
    start: usize,
}

/// Charges per-use post-walk intermediates and refunds them on every exit.
/// A retained family transfers its group charge to the caller before drop.
#[allow(dead_code, reason = "used by held-aware post-walk admission")]
struct PostWalkBudget<'a, 's, 'q, 'r> {
    tasks: &'a mut [Walk],
    account: &'a super::super::semantic::GuardedPathsResidentAccount<'s, 'q>,
    semantic: &'a mut SemanticQueryContext<'r>,
    charged: usize,
}

impl PostWalkBudget<'_, '_, '_, '_> {
    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn admit(&mut self, builder: &mut RowBuilder<'_, '_>, bytes: usize) -> Result<(), Truncation> {
        if bytes == usize::MAX {
            return Err(self.refuse());
        }
        let Some(total) = self.charged.checked_add(bytes) else {
            return Err(self.refuse());
        };
        if !builder.admit_required(self.tasks, self.account, self.semantic, bytes) {
            return Err(Truncation::BudgetRefused);
        }
        self.charged = total;
        Ok(())
    }

    /// Optional candidate proof memory may be refused without changing the
    /// event's completion: the old pure collapse remains available.
    fn try_admit_optional(&mut self, builder: &mut RowBuilder<'_, '_>, bytes: usize) -> bool {
        let Some(total) = self.charged.checked_add(bytes) else {
            self.semantic.mark_execution_dependent();
            #[cfg(test)]
            super::VALUE_PROOF_REFUSALS.with(|count| count.set(count.get() + 1));
            return false;
        };
        if bytes == usize::MAX {
            self.semantic.mark_execution_dependent();
            #[cfg(test)]
            super::VALUE_PROOF_REFUSALS.with(|count| count.set(count.get() + 1));
            return false;
        }
        if !self.account.try_admit_using(self.semantic, bytes) {
            builder.release_optional(self.tasks, self.account, self.semantic);
            if !self.account.try_admit_using(self.semantic, bytes) {
                self.semantic.mark_execution_dependent();
                #[cfg(test)]
                super::VALUE_PROOF_REFUSALS.with(|count| count.set(count.get() + 1));
                return false;
            }
        }
        self.charged = total;
        true
    }

    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn refuse(&mut self) -> Truncation {
        self.semantic.mark_execution_dependent();
        Truncation::BudgetRefused
    }

    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn admit_representative(
        &mut self,
        builder: &mut RowBuilder<'_, '_>,
        segment: &Segment,
    ) -> Result<usize, Truncation> {
        let scratch = builder.representative_scratch(segment, self)?;
        #[cfg(test)]
        REPRESENTATIVE_RESERVATION.with(|cell| cell.set(scratch));
        let points = builder.analysis.sem.points().len().saturating_mul(128);
        let calls = builder.analysis.sem.call_sites().len().saturating_mul(128);
        let bytes = scratch.saturating_add(points).saturating_add(calls);
        self.admit(builder, bytes)?;
        Ok(bytes)
    }

    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn release(&mut self, bytes: usize) {
        self.charged = self
            .charged
            .checked_sub(bytes)
            .expect("released charge was admitted");
        self.account.release_using(self.semantic, bytes);
    }

    #[allow(dead_code, reason = "used by held-aware post-walk admission")]
    fn retain(&mut self, bytes: usize) {
        self.charged = self
            .charged
            .checked_sub(bytes)
            .expect("retained charge was admitted");
    }

    /// Give back every post-walk charge for this event. Used only when the
    /// refined families are dropped in favor of the raw family: their views,
    /// their staging and their refinement scratch are all really freed.
    #[allow(dead_code, reason = "used by held-aware post-walk fallback")]
    fn release_refinement(&mut self) {
        self.account.release_using(self.semantic, self.charged);
        self.charged = 0;
    }
}

impl Drop for PostWalkBudget<'_, '_, '_, '_> {
    fn drop(&mut self) {
        self.account.release_using(self.semantic, self.charged);
    }
}

/// Scratch shared by every walk of one event: together they trace one path.
struct Shared {
    on_path: Vec<u32>,
    component_on_path: Vec<u32>,
    /// An optional raw build refused for this event is not retried on another
    /// route. The event's pre-admitted per-point scratch covers this bitset.
    raw_refused: Vec<bool>,
}

#[cfg(test)]
fn release_raw_region_counter(bytes: usize) {
    super::VALUE_RAW_REGION_LIVE.with(|live| {
        live.set(
            live.get()
                .checked_sub(bytes)
                .expect("raw region charge was retained"),
        );
    });
}

#[cfg(test)]
fn release_raw_array_counter(bytes: usize) {
    super::VALUE_RAW_ARRAY_LIVE.with(|live| {
        live.set(
            live.get()
                .checked_sub(bytes)
                .expect("raw walk array bytes were retained"),
        );
    });
}

enum Need {
    Required { key: EntryKey, region: Rc<Region> },
    Raw { key: EntryKey, max_nodes: usize },
}

enum Interrupt {
    Need(Box<Need>),
    Stop(Truncation),
}

impl From<Truncation> for Interrupt {
    fn from(stop: Truncation) -> Self {
        Self::Stop(stop)
    }
}

enum Advance {
    Emit,
    Need(Box<Need>),
    Finished,
    Stop(Truncation),
}

/// The read-only inputs of a walk.
struct Env<'e> {
    fwd: &'e ForwardGraph,
    ctx: &'e EventContext,
    /// Full feasible reverse reachability of the event, as B1b's escape check reads it.
    full: &'e Reachability<ProgramPointId>,
}

impl Walk {
    fn new(
        start: usize,
        stop: usize,
        region: Option<Rc<Region>>,
        point: ProgramPointId,
        universe: usize,
    ) -> Self {
        Self {
            region,
            key: None,
            stop,
            relevant_extra: Vec::new(),
            frames: Vec::new(),
            marks: Vec::new(),
            seg: Segment {
                points: vec![point],
                ..Segment::default()
            },
            active: vec![0; universe],
            base: vec![0; universe],
            active_count: 0,
            env_hash: 0,
            undo: Vec::new(),
            dead: HashMap::default(),
            dead_bytes: 0,
            started: false,
            pending_undo: None,
            arms: Vec::new(),
            charged: 0,
            array_bytes: 0,
            #[cfg(test)]
            raw_region_bytes: 0,
            start,
        }
    }

    fn set_base(&mut self, key: u32, polarity: bool) {
        let slot = &mut self.active[key as usize];
        assert_eq!(*slot, 0, "a base polarity is set once");
        *slot = 1 + u8::from(polarity);
        self.base[key as usize] = *slot;
        self.active_count += 1;
        self.env_hash ^= key_hash(key, polarity);
    }

    fn mark(&self) -> Mark {
        Mark {
            points: self.seg.points.len(),
            edges: self.seg.edges.len(),
            collapsed: self.seg.collapsed.len(),
            may_prior: self.seg.may_prior.len(),
            folds: self.seg.folds.len(),
            deferred: self.seg.deferred.len(),
            undo: self.undo.len(),
        }
    }

    /// Restore the segment and the polarities to `mark`.
    fn undo_to(&mut self, mark: &Mark) {
        self.seg.points.truncate(mark.points);
        self.seg.edges.truncate(mark.edges);
        self.seg.flags.truncate(mark.edges);
        self.seg.collapsed.truncate(mark.collapsed);
        self.seg.may_prior.truncate(mark.may_prior);
        self.seg.folds.truncate(mark.folds);
        self.seg.deferred.truncate(mark.deferred);
        while self.undo.len() > mark.undo {
            let key = self.undo.pop().expect("undo entry");
            let slot = &mut self.active[key as usize];
            debug_assert_ne!(*slot, 0);
            self.env_hash ^= key_hash(key, *slot == 2);
            *slot = 0;
            self.active_count -= 1;
        }
    }

    /// The polarities currently asserted, sorted by key.
    fn env(&self) -> EnvKeys {
        self.active
            .iter()
            .enumerate()
            .filter(|(_, slot)| **slot != 0)
            .map(|(key, slot)| (key as u32, *slot == 2))
            .collect()
    }

    /// The polarities this walk asserted beyond its starting environment.
    fn env_delta(&self) -> EnvKeys {
        self.active
            .iter()
            .zip(&self.base)
            .enumerate()
            .filter(|(_, (slot, base))| **slot != 0 && **base == 0)
            .map(|(key, (slot, _))| (key as u32, *slot == 2))
            .collect()
    }
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    /// Procedure facts that fold regions are not allowed to contain, set by a
    /// consumer that must see every point of its own tracer on the skeleton.
    #[allow(
        dead_code,
        reason = "the seam a contract-case consumer sets; tests exercise it"
    )]
    pub(in super::super) fn set_fold_blockers(&mut self, blockers: HashSet<ProgramPointId>) {
        assert!(
            self.regions.is_empty() && self.entries.is_empty() && self.hammocks.is_empty(),
            "fold blockers must be fixed before traversal"
        );
        self.fold_blockers = blockers;
        self.fold_blockers.extend(self.waypoint);
    }

    /// The points strictly between the branch and the join of a fold, sorted,
    /// nested interiors included.
    #[allow(
        dead_code,
        reason = "the seam a contract-case consumer reads; tests exercise it"
    )]
    pub(in super::super) fn fold_interior<'f>(&self, fold: &'f FoldStep) -> &'f [ProgramPointId] {
        &fold.region.interior
    }

    fn forward_graph(&mut self) -> Result<Rc<ForwardGraph>, Truncation> {
        if let Some(forward) = &self.fwd {
            return Ok(Rc::clone(forward));
        }
        let built = Rc::new(self.build_forward_graph()?);
        self.fwd = Some(Rc::clone(&built));
        Ok(built)
    }

    fn build_forward_graph(&self) -> Result<ForwardGraph, Truncation> {
        use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError;
        let sem = self.analysis.sem;
        let n = sem.points().len();
        let entry = self.analysis.control.entry_point();
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
        let doms = match dominators(&self.analysis.control, entry, &mut request) {
            Ok(doms) => doms,
            Err(CfgAlgorithmError::Cancelled { .. }) => return Err(Truncation::Cancelled),
            Err(error) => panic!("validated feasible CFG dominators failed: {error:?}"),
        };
        let mut succ: Vec<Vec<(ControlEdgeId, usize)>> = vec![Vec::new(); n];
        for point in sem.points() {
            if !self.analysis.control.live(point.id) {
                continue;
            }
            if point.id.index().is_multiple_of(256) && self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for (id, edge) in self.analysis.control.successor_edges(point.id) {
                if doms.dominates(&self.analysis.control, edge.target_point, point.id) {
                    continue;
                }
                succ[point.id.index()].push((id, edge.target_point.index()));
            }
        }
        let mut pred_start = vec![0u32; n + 1];
        for edges in &succ {
            for (_, target) in edges {
                pred_start[target + 1] += 1;
            }
        }
        for index in 0..n {
            pred_start[index + 1] += pred_start[index];
        }
        let mut fill = pred_start.clone();
        let mut pred = vec![0u32; pred_start[n] as usize];
        for (source, edges) in succ.iter().enumerate() {
            for (_, target) in edges {
                pred[fill[*target] as usize] = source as u32;
                fill[*target] += 1;
            }
        }
        // Iterative depth-first postorder from the entry.
        let mut post = vec![u32::MAX; n];
        let mut visited = vec![false; n];
        let mut numbered = 0u32;
        let mut stack = vec![(entry.index(), 0usize)];
        visited[entry.index()] = true;
        while let Some((point, next)) = stack.pop() {
            if let Some((_, target)) = succ[point].get(next) {
                stack.push((point, next + 1));
                if !visited[*target] {
                    visited[*target] = true;
                    stack.push((*target, 0));
                }
            } else {
                post[point] = numbered;
                numbered += 1;
            }
        }
        let graph = DenseUsizeGraph::new(
            n,
            succ.iter()
                .enumerate()
                .flat_map(|(source, edges)| edges.iter().map(move |(_, target)| (source, *target)))
                .collect::<Vec<_>>(),
        );
        let components = match strongly_connected_components(&graph, &mut request) {
            Ok(components) => components,
            Err(CfgAlgorithmError::Cancelled { .. }) => return Err(Truncation::Cancelled),
            Err(error) => panic!("validated forward CFG components failed: {error:?}"),
        };
        let component_of = (0..n)
            .map(|point| {
                components
                    .component_of(&graph, point)
                    .expect("every point has a component")
            })
            .collect();
        let cyclic_component = components
            .components
            .iter()
            .map(|nodes| nodes.len() > 1)
            .collect();
        Ok(ForwardGraph {
            succ,
            pred_start,
            pred,
            post,
            component_of,
            cyclic_component,
            keys: KeyUniverse::build(self.analysis),
        })
    }

    /// `G_t`, `ipdom_t` and the later-tested keys for one event.
    fn event_context(
        &self,
        fwd: &ForwardGraph,
        target: usize,
        reaches_target: &Reachability<ProgramPointId>,
    ) -> Result<EventContext, Truncation> {
        use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError;
        let n = fwd.succ.len();
        let mut reaches = vec![false; n];
        let mut pending = vec![target];
        reaches[target] = true;
        let mut visited = 0usize;
        while let Some(point) = pending.pop() {
            visited += 1;
            if visited.is_multiple_of(256) && self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for &source in fwd.preds(point) {
                if !reaches[source as usize]
                    && reaches_target.contains(
                        &self.analysis.control,
                        self.analysis.sem.points()[source as usize].id,
                    )
                {
                    reaches[source as usize] = true;
                    pending.push(source as usize);
                }
            }
        }
        // Only points the entry can reach have routes; the rest never matter.
        let mut members: Vec<usize> = (0..n)
            .filter(|point| reaches[*point] && fwd.post[*point] != u32::MAX)
            .collect();
        let mut ipdom = vec![u32::MAX; n];
        if members.iter().any(|point| fwd.cyclic(*point)) {
            // Irreducible cycles: general dominators over the compacted reversed graph.
            let mut local = vec![usize::MAX; n];
            for (index, point) in members.iter().enumerate() {
                local[*point] = index;
            }
            let mut edges = Vec::new();
            for &point in &members {
                if point == target {
                    continue;
                }
                for &(_, successor) in &fwd.succ[point] {
                    if local[successor] != usize::MAX {
                        edges.push((local[successor], local[point]));
                    }
                }
            }
            let graph = DenseUsizeGraph::new(members.len(), edges);
            let mut budget = CfgAlgorithmBudget::default();
            let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
            let doms = match dominators(&graph, local[target], &mut request) {
                Ok(doms) => doms,
                Err(CfgAlgorithmError::Cancelled { .. }) => return Err(Truncation::Cancelled),
                Err(error) => panic!("validated target graph dominators failed: {error:?}"),
            };
            for &point in &members {
                if let Some(parent) = doms.immediate_dominator(&graph, local[point]) {
                    ipdom[point] = members[parent] as u32;
                }
            }
        } else {
            // Acyclic: every successor finishes before its predecessor in the
            // postorder, so one pass in that order sees all successors' ipdom.
            members.sort_unstable_by_key(|point| fwd.post[*point]);
            debug_assert_eq!(members.first(), Some(&target));
            ipdom[target] = target as u32;
            for (visited, &point) in members.iter().enumerate().skip(1) {
                if visited.is_multiple_of(256) && self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let mut meet: Option<usize> = None;
                for &(_, successor) in &fwd.succ[point] {
                    if !reaches[successor] {
                        continue;
                    }
                    meet = Some(match meet {
                        None => successor,
                        Some(mut left) => {
                            let mut right = successor;
                            while left != right {
                                if fwd.post[left] > fwd.post[right] {
                                    left = ipdom[left] as usize;
                                } else {
                                    right = ipdom[right] as usize;
                                }
                            }
                            left
                        }
                    });
                }
                ipdom[point] =
                    meet.expect("a point that reaches the target has a successor that does") as u32;
            }
            ipdom[target] = u32::MAX;
        }
        let words = fwd.keys.words;
        let mut keys_after = Vec::new();
        if words > 0 {
            keys_after = vec![0u64; n * words];
            members.sort_unstable_by_key(|point| fwd.post[*point]);
            let mut changed = true;
            while changed {
                changed = false;
                for (visited, &point) in members.iter().enumerate() {
                    if visited.is_multiple_of(256) && self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    if point == target {
                        continue;
                    }
                    for &(edge, successor) in &fwd.succ[point] {
                        if !reaches[successor] {
                            continue;
                        }
                        let mut incoming = vec![0u64; words];
                        if let Some((key, _)) = fwd.keys.guard(edge) {
                            set_bit(&mut incoming, key);
                        }
                        for (slot, word) in incoming
                            .iter_mut()
                            .zip(&keys_after[successor * words..(successor + 1) * words])
                        {
                            *slot |= *word;
                        }
                        for (index, word) in incoming.iter().enumerate() {
                            let own = &mut keys_after[point * words + index];
                            if *own | *word != *own {
                                *own |= *word;
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        Ok(EventContext {
            target,
            reaches,
            ipdom,
            keys_after,
            words,
        })
    }

    /// The region from `branch` to `join`, built once per procedure. `None`
    /// when it cannot fold: a cycle, a blocker, or an interior that changes
    /// what `held_values` reports.
    fn region_for(
        &mut self,
        fwd: &ForwardGraph,
        ctx: &EventContext,
        branch: usize,
        join: usize,
    ) -> Result<Option<Rc<Region>>, Truncation> {
        if let Some(region) = self.regions.get(&(branch, join)) {
            return Ok(region.clone());
        }
        let built = self.build_region(fwd, ctx, branch, join)?;
        self.regions.insert((branch, join), built.clone());
        Ok(built)
    }

    fn build_region(
        &self,
        fwd: &ForwardGraph,
        ctx: &EventContext,
        branch: usize,
        join: usize,
    ) -> Result<Option<Rc<Region>>, Truncation> {
        let sem = self.analysis.sem;
        let id = |point: usize| sem.points()[point].id;
        if fwd.cyclic(branch) || self.fold_blockers.contains(&id(branch)) {
            return Ok(None);
        }
        let mut interior: Vec<usize> = Vec::new();
        let mut visited: HashSet<usize> = HashSet::default();
        visited.insert(branch);
        let mut pending = vec![branch];
        let mut steps = 0usize;
        while let Some(point) = pending.pop() {
            steps += 1;
            if steps.is_multiple_of(64) && self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for &(_, successor) in &fwd.succ[point] {
                if successor == join || !ctx.reaches[successor] || !visited.insert(successor) {
                    continue;
                }
                if fwd.cyclic(successor) || self.fold_blockers.contains(&id(successor)) {
                    return Ok(None);
                }
                interior.push(successor);
                pending.push(successor);
            }
        }
        interior.sort_unstable();
        let mut nodes = interior.clone();
        let at = nodes.binary_search(&branch).unwrap_or_else(|at| at);
        nodes.insert(at, branch);
        let words = fwd.keys.words;
        let mut after = vec![0u64; nodes.len() * words];
        // Postorder of the acyclic region, successors before predecessors.
        let mut order = Vec::with_capacity(nodes.len());
        let mut seen = vec![false; nodes.len()];
        let local = |point: usize| nodes.binary_search(&point).ok();
        let mut stack = vec![(local(branch).expect("branch is a node"), 0usize)];
        seen[stack[0].0] = true;
        while let Some((node, next)) = stack.pop() {
            let successors = &fwd.succ[nodes[node]];
            if let Some((_, target)) = successors.get(next) {
                stack.push((node, next + 1));
                if let Some(target) = local(*target)
                    && !seen[target]
                {
                    seen[target] = true;
                    stack.push((target, 0));
                }
            } else {
                order.push(node);
            }
        }
        if words > 0 {
            for &node in &order {
                for &(edge, target) in &fwd.succ[nodes[node]] {
                    let inside = local(target);
                    if inside.is_none() && target != join {
                        continue;
                    }
                    if let Some((key, _)) = fwd.keys.guard(edge) {
                        set_bit(&mut after[node * words..(node + 1) * words], key);
                    }
                    if let Some(target) = inside {
                        for index in 0..words {
                            let word = after[target * words + index];
                            after[node * words + index] |= word;
                        }
                    }
                }
            }
        }
        let tested = if words > 0 {
            let at = local(branch).expect("branch is a node");
            after[at * words..(at + 1) * words].to_vec()
        } else {
            Vec::new()
        };
        Ok(Some(Rc::new(Region {
            branch: id(branch),
            join: id(join),
            interior: interior.iter().map(|point| id(*point)).collect(),
            nodes,
            tested,
            after,
            words,
            #[cfg(test)]
            raw_tracked_bytes: 0,
        })))
    }
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    /// The keys some decision after `point` tests, for the export grouping of a fold.
    fn keys_after_point(&self, walk: &Walk, env: &Env<'_>, point: usize) -> Vec<u64> {
        match &walk.region {
            None => env.ctx.keys_after(point).to_vec(),
            Some(region) => {
                let mut keys = vec![0u64; walk.relevant_extra.len()];
                if let Some(after) = region.after_of(point) {
                    for (slot, word) in keys.iter_mut().zip(after) {
                        *slot |= *word;
                    }
                }
                for (slot, word) in keys.iter_mut().zip(&walk.relevant_extra) {
                    *slot |= *word;
                }
                keys
            }
        }
    }

    /// Whether the hammock at `branch` may stand for all its routes on this walk.
    fn collapse_allowed(&self, walk: &Walk, env: &Env<'_>, hammock: &Hammock) -> bool {
        let sem = self.analysis.sem;
        match &walk.region {
            None => {
                !hammock.interior.contains(&sem.points()[env.ctx.target].id)
                    && hammock
                        .escapes
                        .iter()
                        .all(|escape| !env.full.contains(&self.analysis.control, *escape))
            }
            // Inside a region the collapse must stay inside it, and an escape
            // that can reach the region's join reaches the target through it.
            Some(region) => {
                let within =
                    |point: ProgramPointId| point == region.join || region.holds(point.index());
                within(hammock.join)
                    && hammock
                        .interior
                        .iter()
                        .all(|point| region.holds(point.index()))
                    && hammock.escapes.iter().all(|escape| !within(*escape))
            }
        }
    }

    /// The ways forward from `point`: a pure collapse, a fold step per env
    /// group of its region, or one step per feasible edge.
    fn successors_for(
        &mut self,
        walk: &Walk,
        env: &Env<'_>,
        shared: &Shared,
        point: usize,
        states: &mut usize,
        edge_guard: &mut dyn FnMut(&Self, ControlEdgeId) -> Rc<EdgeGuard>,
    ) -> Result<Vec<Step>, Interrupt> {
        if self.cancellation.is_cancelled() {
            return Err(Interrupt::Stop(Truncation::Cancelled));
        }
        let sem = self.analysis.sem;
        let fwd = env.fwd;
        let id = sem.points()[point].id;
        // A region walk's first point is the region's branch, which its owner
        // already declined to collapse; its arms start with the branch's edges.
        let first_of_region = walk.region.is_some() && walk.frames.is_empty();
        if !first_of_region {
            if !self.hammocks.contains_key(&id) {
                let proof = self.discover_hammock(id, states, edge_guard)?;
                self.hammocks.insert(id, proof);
            }
            if point != walk.stop
                && let Some(hammock) = self.hammocks.get(&id).and_then(Option::as_ref)
                && self.collapse_allowed(walk, env, hammock)
            {
                let join = hammock.join.index();
                // A cached proof can outlive an evicted conditional index.
                let candidate = self.conditional_index.is_some()
                    && hammock.value_candidate
                    && hammock.calls.is_empty()
                    && !shared.raw_refused[point];
                let mut raw = None;
                if candidate {
                    let key = EntryKey {
                        branch: point,
                        join,
                        env: Vec::new(),
                        relevant: vec![0; fwd.keys.words],
                        raw_hammock: true,
                    };
                    if let Some(entry) = self.entries.get(&key) {
                        if let [group] = entry.groups.as_slice()
                            && let GroupBody::Alternatives(multi) = &group.body
                            && multi.arms.len() == 2
                            && entry.raw_region.is_some()
                        {
                            raw = Some(Rc::downgrade(multi));
                        }
                    } else {
                        return Err(Interrupt::Need(Box::new(Need::Raw {
                            key,
                            // The hammock excludes its branch; Region includes it.
                            max_nodes: hammock.interior.len().saturating_add(1),
                        })));
                    }
                }
                return Ok(vec![Step {
                    kind: StepKind::Collapse(raw),
                    next: join,
                    delta: Vec::new(),
                }]);
            }
        }
        let edges = &fwd.succ[point];
        let reaching = edges
            .iter()
            .filter(|(_, target)| env.ctx.reaches[*target])
            .count();
        let join = env.ctx.ipdom[point];
        if !first_of_region && reaching >= 2 && point != walk.stop && join != u32::MAX {
            let join = join as usize;
            if let Some(region) = self.region_for(fwd, env.ctx, point, join)? {
                let key = self.entry_key(walk, env, &region);
                if let Some(entry) = self.entries.get(&key) {
                    let steps = entry
                        .groups
                        .iter()
                        .map(|group| Step {
                            kind: match &group.body {
                                GroupBody::Inline(segment) => StepKind::Inline(Rc::clone(segment)),
                                GroupBody::Alternatives(multi) => StepKind::Fold {
                                    group: Rc::clone(multi),
                                    region: Rc::clone(&region),
                                },
                            },
                            next: join,
                            delta: group.delta.clone(),
                        })
                        .collect();
                    return Ok(steps);
                }
                return Err(Interrupt::Need(Box::new(Need::Required { key, region })));
            }
        }
        Ok(edges
            .iter()
            .map(|(edge, target)| Step {
                kind: StepKind::Edge(*edge),
                next: *target,
                delta: fwd.keys.guard(*edge).into_iter().collect(),
            })
            .collect())
    }

    fn entry_key(&self, walk: &Walk, env: &Env<'_>, region: &Region) -> EntryKey {
        let mut known = EnvKeys::new();
        let mut relevant = self.keys_after_point(walk, env, region.join.index());
        for key in 0..env.fwd.keys.count as u32 {
            if has_bit(&region.tested, key) {
                let slot = walk.active[key as usize];
                if slot != 0 {
                    known.push((key, slot == 2));
                }
            }
        }
        for (slot, word) in relevant.iter_mut().zip(&region.tested) {
            *slot &= *word;
        }
        EntryKey {
            branch: region.branch.index(),
            join: region.join.index(),
            env: known,
            relevant,
            raw_hammock: false,
        }
    }

    /// A walk for the arms of `need.region` under the polarities in its key.
    fn region_walk(&self, key: EntryKey, region: Rc<Region>, env: &Env<'_>) -> Walk {
        let sem = self.analysis.sem;
        let branch = key.branch;
        let mut walk = Walk::new(
            branch,
            key.join,
            Some(region),
            sem.points()[branch].id,
            env.fwd.keys.count,
        );
        for (key, polarity) in &key.env {
            walk.set_base(*key, *polarity);
        }
        walk.relevant_extra = key.relevant.clone();
        walk.key = Some(key);
        walk
    }

    /// Run `walk` until it needs something from outside: an emitted route, a
    /// region it must build first, the end, or a stop.
    fn advance(
        &mut self,
        walk: &mut Walk,
        shared: &mut Shared,
        env: &Env<'_>,
        states: &mut usize,
        admit_dead: &mut dyn FnMut(usize) -> bool,
        edge_guard: &mut dyn FnMut(&Self, ControlEdgeId) -> Rc<EdgeGuard>,
    ) -> Advance {
        let sem = self.analysis.sem;
        let fwd = env.fwd;
        if let Some(mark) = walk.pending_undo.take() {
            walk.undo_to(&mark);
        }
        if !walk.started {
            let successors =
                match self.successors_for(walk, env, shared, walk.start, states, edge_guard) {
                    Ok(successors) => successors,
                    Err(Interrupt::Need(need)) => return Advance::Need(need),
                    Err(Interrupt::Stop(stop)) => return Advance::Stop(stop),
                };
            shared.on_path[walk.start] += 1;
            shared.component_on_path[fwd.component_of[walk.start]] += 1;
            walk.frames.push(Frame {
                branching: successors.len() > 1,
                successors,
                next: 0,
                point: walk.start,
                emitted: false,
                cycle_dependent: false,
            });
            walk.started = true;
        }
        loop {
            let Some(frame) = walk.frames.last() else {
                return Advance::Finished;
            };
            let at = walk.frames.len() - 1;
            if frame.next >= frame.successors.len() {
                let finished = walk.frames.pop().expect("current DFS frame");
                if let Some(parent) = walk.frames.last_mut() {
                    parent.emitted |= finished.emitted;
                    parent.cycle_dependent |= finished.cycle_dependent;
                }
                if !walk.frames.is_empty() && !finished.emitted && !finished.cycle_dependent {
                    let env_now = walk.env();
                    let bytes = 512 + env_now.len() * std::mem::size_of::<(u32, bool)>();
                    #[cfg(test)]
                    let fits = MEMO_HEADROOM.with(|limit| bytes <= limit.get());
                    #[cfg(not(test))]
                    let fits = true;
                    // This memo is a pure performance cache. A refused entry is
                    // not retained; it never anchors an event or changes reuse.
                    if fits && admit_dead(bytes) {
                        walk.dead_bytes += bytes;
                        walk.dead
                            .entry((finished.point, walk.env_hash))
                            .or_default()
                            .push(env_now);
                    }
                }
                shared.on_path[finished.point] -= 1;
                shared.component_on_path[fwd.component_of[finished.point]] -= 1;
                if let Some(mark) = walk.marks.pop() {
                    walk.undo_to(&mark);
                }
                continue;
            }
            let branching = frame.branching;
            let step = frame.successors[frame.next].clone();
            walk.frames[at].next += 1;
            let next = step.next;
            if shared.on_path[next] != 0 {
                walk.frames[at].cycle_dependent = true;
                continue;
            }
            // `on_path` makes this search acyclic. An immutable single-definition
            // binding cannot change along a simple path; its polarity must agree.
            let mut added: EnvKeys = Vec::new();
            let mut conflict = false;
            for (key, polarity) in &step.delta {
                match walk.active[*key as usize] {
                    0 => added.push((*key, *polarity)),
                    slot if (slot == 2) == *polarity => {}
                    _ => conflict = true,
                }
            }
            if conflict {
                continue;
            }
            let next_hash = added.iter().fold(walk.env_hash, |hash, (key, polarity)| {
                hash ^ key_hash(*key, *polarity)
            });
            if walk.dead.get(&(next, next_hash)).is_some_and(|entries| {
                entries.iter().any(|known| {
                    known.len() == walk.active_count + added.len()
                        && known.iter().all(|(key, polarity)| {
                            walk.active[*key as usize] == 1 + u8::from(*polarity)
                                || added.contains(&(*key, *polarity))
                        })
                })
            }) {
                continue;
            }
            let component = fwd.component_of[next];
            let needs_dynamic =
                fwd.cyclic_component[component] && shared.component_on_path[component] != 0;
            let target_point = sem.points()[walk.stop].id;
            let next_point = sem.points()[next].id;
            // Any path ancestor reachable from this successor must be in its
            // SCC: the current path already reaches the successor from that
            // ancestor. Otherwise static reverse reachability is exact.
            let reachable = if needs_dynamic {
                let mut budget = CfgAlgorithmBudget::default();
                let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
                #[cfg(test)]
                super::super::LAST_BFS_CHECKS.with(|count| count.set(count.get() + 1));
                let result = self.reach_scratch.reaches_matching_avoiding(
                    &self.analysis.control,
                    next_point,
                    // On leaving this SCC, no path ancestor can be reached.
                    // A statically target-reaching exit therefore proves the suffix.
                    |point| {
                        point == target_point
                            || (fwd.component_of[point.index()] != component
                                && env.ctx.reaches[point.index()])
                    },
                    |point| shared.on_path[point.index()] != 0 || !env.ctx.reaches[point.index()],
                    &mut request,
                );
                #[cfg(test)]
                super::super::LAST_REACH_VISITS
                    .with(|count| count.set(count.get() + budget.used().node_visits));
                #[cfg(test)]
                if VERIFY_SCC_FAST_PATH.with(std::cell::Cell::get)
                    && let Ok(reachable) = &result
                {
                    let mut full_budget = CfgAlgorithmBudget::default();
                    let mut full_request =
                        CfgAlgorithmRequest::new(&mut full_budget, self.cancellation);
                    let full = self
                        .reach_scratch
                        .reaches_avoiding(
                            &self.analysis.control,
                            next_point,
                            target_point,
                            |point| shared.on_path[point.index()] != 0,
                            &mut full_request,
                        )
                        .expect("fixture reachability completes");
                    assert_eq!(
                        *reachable, full,
                        "SCC-local search must agree with full reachability"
                    );
                }
                result
            } else {
                let reachable = env.ctx.reaches[next];
                #[cfg(test)]
                if VERIFY_SCC_FAST_PATH.with(std::cell::Cell::get) {
                    let mut budget = CfgAlgorithmBudget::default();
                    let mut request = CfgAlgorithmRequest::new(&mut budget, self.cancellation);
                    let full = self
                        .reach_scratch
                        .reaches_avoiding(
                            &self.analysis.control,
                            next_point,
                            target_point,
                            |point| shared.on_path[point.index()] != 0,
                            &mut request,
                        )
                        .expect("fixture reachability completes");
                    assert_eq!(
                        reachable, full,
                        "SCC fast path must agree with full reachability"
                    );
                }
                Ok(reachable)
            };
            match reachable {
                Ok(true) => {}
                Ok(false) => {
                    walk.frames[at].cycle_dependent |= needs_dynamic && env.ctx.reaches[next];
                    continue;
                }
                Err(crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError::Cancelled {
                    ..
                }) => return Advance::Stop(Truncation::Cancelled),
                Err(error) => panic!("validated feasible CFG reachability failed: {error:?}"),
            }
            *states = states.saturating_add(1);
            if self.walk_state_limit.is_some_and(|limit| *states >= limit) {
                self.walk_limit_reached = true;
                return Advance::Stop(Truncation::BudgetRefused);
            }
            if (*states).is_multiple_of(256) && self.cancellation.is_cancelled() {
                return Advance::Stop(Truncation::Cancelled);
            }
            let mark = walk.mark();
            for (key, polarity) in &added {
                walk.active[*key as usize] = 1 + u8::from(*polarity);
                walk.active_count += 1;
                walk.env_hash ^= key_hash(*key, *polarity);
                walk.undo.push(*key);
            }
            self.apply_step(walk, &step, branching);
            if next == walk.stop {
                walk.frames[at].emitted = true;
                walk.pending_undo = Some(mark);
                return Advance::Emit;
            }
            let successors = match self.successors_for(walk, env, shared, next, states, edge_guard)
            {
                Ok(successors) => successors,
                Err(interrupt) => {
                    // Retry this step once the region it needs is built.
                    walk.undo_to(&mark);
                    walk.frames[at].next -= 1;
                    *states = states.saturating_sub(1);
                    return match interrupt {
                        Interrupt::Need(need) => Advance::Need(need),
                        Interrupt::Stop(stop) => Advance::Stop(stop),
                    };
                }
            };
            shared.on_path[next] += 1;
            shared.component_on_path[component] += 1;
            walk.marks.push(mark);
            walk.frames.push(Frame {
                branching: successors.len() > 1,
                successors,
                next: 0,
                point: next,
                emitted: false,
                cycle_dependent: false,
            });
        }
    }

    /// Append what `step` adds to the walk's segment.
    fn apply_step(&self, walk: &mut Walk, step: &Step, branching: bool) {
        let sem = self.analysis.sem;
        let next = sem.points()[step.next].id;
        match &step.kind {
            StepKind::Edge(edge) => {
                walk.seg.edges.push(*edge);
                walk.seg.flags.push(branching);
                walk.seg.points.push(next);
            }
            StepKind::Collapse(raw) => {
                let branch = *walk.seg.points.last().expect("current point");
                if let Some(group) = raw {
                    walk.seg.deferred.push(DeferredFold {
                        branch,
                        branch_index: walk.seg.points.len() - 1,
                        edge_index: walk.seg.edges.len(),
                        join: next,
                        group: Weak::clone(group),
                    });
                }
                walk.seg.collapsed.push((branch, walk.seg.may_prior.len()));
                let hammock = self.hammocks.get(&branch).and_then(Option::as_ref);
                walk.seg
                    .may_prior
                    .extend(hammock.expect("a collapse step has a proof").calls.iter());
                walk.seg.points.push(next);
            }
            StepKind::Fold { group, region } => {
                let branch = *walk.seg.points.last().expect("current point");
                walk.seg.folds.push(FoldStep {
                    branch,
                    branch_index: walk.seg.points.len() - 1,
                    edge_index: walk.seg.edges.len(),
                    join: next,
                    region: Rc::clone(region),
                    group: Rc::clone(group),
                    #[cfg(test)]
                    value_hammock: false,
                });
                walk.seg.points.push(next);
            }
            StepKind::Inline(arm) => {
                let point_offset = walk.seg.points.len() - 1;
                let edge_offset = walk.seg.edges.len();
                let prior_offset = walk.seg.may_prior.len();
                walk.seg.points.extend_from_slice(&arm.points[1..]);
                walk.seg.edges.extend_from_slice(&arm.edges);
                walk.seg.flags.extend_from_slice(&arm.flags);
                walk.seg.collapsed.extend(
                    arm.collapsed
                        .iter()
                        .map(|(branch, mark)| (*branch, mark + prior_offset)),
                );
                walk.seg.may_prior.extend_from_slice(&arm.may_prior);
                walk.seg.folds.extend(arm.folds.iter().map(|fold| FoldStep {
                    branch_index: fold.branch_index + point_offset,
                    edge_index: fold.edge_index + edge_offset,
                    ..fold.clone()
                }));
                walk.seg
                    .deferred
                    .extend(arm.deferred.iter().map(|candidate| DeferredFold {
                        branch_index: candidate.branch_index + point_offset,
                        edge_index: candidate.edge_index + edge_offset,
                        ..candidate.clone()
                    }));
            }
        }
    }
}

/// What one control edge contributes to a row: its guard, if it is a decision
/// or a switch fallthrough, whether that guard is constant-proven, and the gaps
/// rendering it reports.
///
/// The guard depends on the edge and on procedure-wide facts only (guard
/// facts, reaching definitions, syntax, line table). It does not depend on the
/// route, the event, the polarity environment or held values, so one rendering
/// serves every family of every event of the procedure.
pub(in super::super) struct EdgeGuard {
    guard: Option<(GuardedPathGuard, bool)>,
    /// A non-constant choice that no guard in `guard` carries: an exceptional
    /// edge that is a non-constant choice (`exceptional_edge_is_non_constant`),
    /// or a decision edge with no rendering and no guard fact, whose gap stays
    /// open and whose unknown choice still counts. Reads the edge, its source
    /// point and the rendering only, so it caches with the guard.
    non_constant_without_guard: bool,
    /// The frontiers rendering this edge reports, located at the source
    /// mapping each came from.
    pub(in super::super) opens: Vec<GuardedPathOpenFrontier>,
    /// The values the reported guard reads, or `unknown` when its read set is
    /// not modeled. A decision that renders no guard still reports an unknown
    /// read: its choice is not proven independent of anything. `None` when the
    /// edge reports no guard.
    pub(in super::super) read: Option<GuardRead>,
    bytes: usize,
}

type FamilyVisitor<'a> = dyn FnMut(
        &Segment,
        PathParts,
        usize,
        &mut SemanticQueryContext<'_>,
        &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    ) -> Result<(), Truncation>
    + 'a;

/// A refined family that `build_family_row` rendered. A promoted row's
/// optional output charge is already admitted; a collapsed row still needs
/// the caller's admission.
enum RefinedFamilyRow {
    Collapsed(PathParts, usize, Option<Segment>),
    Promoted(PathParts, usize, Option<Segment>),
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    /// The cached rendering of `edge_id`.
    pub(in super::super) fn edge_guard(&self, edge_id: ControlEdgeId) -> Rc<EdgeGuard> {
        if let Some(cached) = self.guard_cache.borrow().get(&edge_id) {
            return Rc::clone(cached);
        }
        #[cfg(test)]
        {
            super::EDGE_RENDERS.with(|count| count.set(count.get() + 1));
            super::RENDERED_EDGES.with(|edges| {
                *edges.borrow_mut().entry(edge_id).or_default() += 1;
            });
        }
        let edge = self
            .analysis
            .control
            .control_edge(edge_id)
            .expect("path edges belong to the procedure");
        let mut opens: Vec<GuardedPathOpenFrontier> = Vec::new();
        let guard = {
            let mut sink = self.open_sink(&mut opens);
            match edge.kind {
                ControlEdgeKind::ConditionalTrue
                | ControlEdgeKind::ConditionalFalse
                | ControlEdgeKind::SwitchCase => self.decision_guard(edge_id, edge, &mut sink),
                // Every other kind is asked too, as the hammock proof does; only
                // decisions and fallthroughs render.
                _ => self.fallthrough_guard(edge, &mut sink),
            }
        };
        // The row reports the guard a decision or fallthrough renders; when a
        // decision renders none, its choice is still not proven, so its read
        // set stays unknown and the loop proof must not ignore it.
        let fact_backed = guard.as_ref().is_some_and(|(guard, _)| {
            matches!(
                guard.kind,
                GuardedPathGuardKind::Condition | GuardedPathGuardKind::PatternTestOpaque
            )
        });
        let read = match edge.kind {
            ControlEdgeKind::ConditionalTrue
            | ControlEdgeKind::ConditionalFalse
            | ControlEdgeKind::SwitchCase => Some(self.guard_read(edge_id, edge, fact_backed)),
            // A switch fallthrough guard has no modeled selector.
            ControlEdgeKind::Normal if guard.is_some() => Some(GuardRead {
                point: edge.source_point,
                edge: edge_id,
                values: Vec::new(),
                unknown: true,
            }),
            _ => None,
        };
        let bytes =
            192 + super::super::summary::estimate_witnesses(
                &[],
                guard
                    .as_ref()
                    .map(|(guard, _)| std::slice::from_ref(guard))
                    .unwrap_or_default(),
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            ) + opens
                .iter()
                .map(|frontier| {
                    48 + frontier.detail.len() + frontier.file.as_ref().map_or(0, String::len)
                })
                .sum::<usize>()
                + read.as_ref().map_or(0, |read| 64 + 8 * read.values.len());
        let non_constant_without_guard = self.exceptional_edge_is_non_constant(edge)
            || (guard.is_none()
                && matches!(
                    edge.kind,
                    ControlEdgeKind::ConditionalTrue
                        | ControlEdgeKind::ConditionalFalse
                        | ControlEdgeKind::SwitchCase
                ));
        Rc::new(EdgeGuard {
            guard,
            non_constant_without_guard,
            opens,
            read,
            bytes,
        })
    }

    /// Render first and charge exactly the bytes of a retained cache entry.
    fn admitted_edge_guard(
        &self,
        edge_id: ControlEdgeId,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) -> Rc<EdgeGuard> {
        if let Some(cached) = self.guard_cache.borrow().get(&edge_id) {
            return Rc::clone(cached);
        }
        let rendered = self.edge_guard(edge_id);
        if account.try_admit_using(semantic, rendered.bytes) {
            self.guard_cache_charged
                .set(self.guard_cache_charged.get() + rendered.bytes);
            self.guard_cache
                .borrow_mut()
                .insert(edge_id, Rc::clone(&rendered));
        } else {
            #[cfg(test)]
            super::GUARD_CACHE_REFUSALS.with(|count| count.set(count.get() + 1));
        }
        rendered
    }

    /// Admit the edges an emitted segment renders.
    fn admit_segment_guards(
        &self,
        segment: &Segment,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) {
        for edge in &segment.edges {
            self.admitted_edge_guard(*edge, account, semantic);
        }
    }

    /// Held-family refinement can render nested arms as it rebuilds folds.
    fn admit_held_segment_guards(
        &self,
        segment: &Segment,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) -> Result<(), Truncation> {
        walk_held_segments(segment, self.cancellation, |segment| {
            self.admit_segment_guards(segment, account, semantic);
        })
    }

    /// Give back everything optional before an answer allocation can be
    /// refused: the dead-state proofs of every walk and the guard cache.
    fn release_optional(
        &mut self,
        tasks: &mut [Walk],
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) {
        for walk in tasks {
            drop(std::mem::take(&mut walk.dead));
            account.release_using(semantic, walk.dead_bytes);
            walk.dead_bytes = 0;
        }
        self.drop_guard_cache(account, semantic);
        // Memoized entries are optional occupancy until an emitted family or
        // an active required fold holds their group. Weak hammock candidates
        // never keep a raw entry alive. Drop unshared entries to a fixpoint,
        // since a parent entry can itself keep a nested entry alive.
        loop {
            let before = self.entries.len();
            self.entries.retain(|key, entry| {
                // A raw negative entry can still own a charged region.
                if entry.groups.is_empty() && !key.raw_hammock {
                    return true;
                }
                let unshared = entry.groups.iter().all(|group| match &group.body {
                    GroupBody::Inline(segment) => Rc::strong_count(segment) == 1,
                    GroupBody::Alternatives(multi) => Rc::strong_count(multi) == 1,
                });
                if unshared {
                    account.release_using(semantic, entry.bytes);
                    #[cfg(test)]
                    release_raw_region_counter(entry.raw_region_bytes);
                    if key.raw_hammock && !entry.groups.is_empty() {
                        // A weak deferred candidate cannot promote after its
                        // raw arms are evicted.
                        semantic.mark_execution_dependent();
                        #[cfg(test)]
                        super::VALUE_RAW_EVICTIONS.with(|count| count.set(count.get() + 1));
                    }
                }
                !unshared
            });
            if self.entries.len() == before {
                break;
            }
        }
        // The never-return memo is optional occupancy of the same account.
        account.yield_optional(semantic);
    }

    /// Release the optional index and report whether it contained candidates.
    fn release_conditional_index(
        &mut self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) -> bool {
        let Some(index) = self.conditional_index.take() else {
            return false;
        };
        let had_candidates = index.has_candidates();
        drop(index);
        account.release_using(semantic, std::mem::take(&mut self.conditional_index_bytes));
        had_candidates
    }

    /// Admit bytes that answer data needs (an event's header and scratch, a
    /// family, an arm). Cache and proof occupancy is optional, so a refusal first
    /// gives all of it back and asks once more; only then is the refusal real.
    /// The first ask is optional admission, which does not mark the query as
    /// execution dependent; the second is the one that can.
    fn admit_required(
        &mut self,
        tasks: &mut [Walk],
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
        bytes: usize,
    ) -> bool {
        if account.try_admit_using(semantic, bytes) {
            return true;
        }
        self.release_optional(tasks, account, semantic);
        #[cfg(test)]
        super::OPTIONAL_RELEASE_RETRIES.with(|count| count.set(count.get() + 1));
        if self.release_conditional_index(account, semantic) {
            semantic.mark_execution_dependent();
            #[cfg(test)]
            super::VALUE_INDEX_EVICTIONS.with(|count| count.set(count.get() + 1));
        }
        account.admit_using(semantic, bytes)
    }

    /// `admit_required` for a caller with no walk running: an event's header
    /// and anchor, before any of its walks exist.
    pub(in super::super) fn admit_required_for_event(
        &mut self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
        bytes: usize,
    ) -> bool {
        #[cfg(test)]
        let before = super::OPTIONAL_RELEASE_RETRIES.with(std::cell::Cell::get);
        let admitted = self.admit_required(&mut [], account, semantic, bytes);
        #[cfg(test)]
        if super::OPTIONAL_RELEASE_RETRIES.with(std::cell::Cell::get) > before {
            super::EVENT_ADMISSION_RETRIES.with(|count| count.set(count.get() + 1));
        }
        admitted
    }

    /// Raw candidates take priority over the optional guard-render cache.
    fn try_admit_raw(
        &mut self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
        bytes: usize,
    ) -> bool {
        if account.try_admit_using(semantic, bytes) {
            return true;
        }
        self.drop_guard_cache(account, semantic);
        account.try_admit_using(semantic, bytes)
    }

    /// Empty the guard cache and give back what it was charged.
    fn drop_guard_cache(
        &mut self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) {
        // Drop the table itself, not only its entries, so its buckets are freed
        // before the charge is refunded.
        drop(std::mem::take(&mut *self.guard_cache.borrow_mut()));
        account.release_using(semantic, self.guard_cache_charged.take());
    }

    /// The guards of `edges` in route order, how many are not constant-proven,
    /// and each fold with the number of guards that precede it.
    pub(in super::super) fn render_edges(
        &self,
        edges: &[ControlEdgeId],
        folds: &[FoldStep],
        open: &mut Vec<GuardedPathOpenFrontier>,
    ) -> RenderedEdges {
        let mut guards = Vec::new();
        let mut guard_reads = Vec::new();
        let mut non_constant = 0usize;
        let mut before = Vec::with_capacity(edges.len() + 1);
        for edge_id in edges {
            before.push(guards.len() as u32);
            let edge = self
                .analysis
                .control
                .control_edge(*edge_id)
                .expect("path edges belong to the procedure");
            let rendered = matches!(
                edge.kind,
                ControlEdgeKind::ConditionalTrue
                    | ControlEdgeKind::ConditionalFalse
                    | ControlEdgeKind::SwitchCase
                    | ControlEdgeKind::Normal
            );
            if !rendered
                && !matches!(
                    edge.kind,
                    ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                )
            {
                continue;
            }
            let cached = self.edge_guard(*edge_id);
            if cached.non_constant_without_guard {
                non_constant += 1;
            }
            if !rendered {
                continue;
            }
            for frontier in &cached.opens {
                push_open(
                    open,
                    frontier.kind,
                    frontier.detail.clone(),
                    frontier.file.clone(),
                    frontier.range,
                );
            }
            if let Some(read) = &cached.read {
                guard_reads.push(read.clone());
            }
            if let Some((guard, constant)) = &cached.guard {
                if !constant {
                    non_constant += 1;
                }
                guards.push(guard.clone());
            }
        }
        before.push(guards.len() as u32);
        let alternatives = folds
            .iter()
            .map(|fold| (before[fold.edge_index], Rc::clone(&fold.group)))
            .collect();
        RenderedEdges {
            guards,
            non_constant,
            alternatives,
            guard_reads,
        }
    }

    /// The identity of a segment: its edges (all of them, or the ones taken at
    /// branching points), then each fold with its env group and arms.
    pub(in super::super) fn segment_identity(
        &self,
        segment: &Segment,
        only_choices: bool,
    ) -> Vec<u32> {
        let mut identity = Vec::new();
        if only_choices {
            identity.extend(
                segment
                    .edges
                    .iter()
                    .zip(&segment.flags)
                    .filter(|(_, branching)| **branching)
                    .map(|(edge, _)| edge.index() as u32),
            );
        } else {
            identity.push(segment.edges.len() as u32);
            identity.extend(segment.edges.iter().map(|edge| edge.index() as u32));
        }
        identity.push(segment.folds.len() as u32);
        for fold in &segment.folds {
            identity.push(FOLD_MARK);
            identity.push(fold.branch.index() as u32);
            identity.push(fold.group.delta.len() as u32);
            for (key, polarity) in &fold.group.delta {
                identity.push(*key);
                identity.push(u32::from(*polarity));
            }
            identity.push(fold.group.identity.len() as u32);
            identity.extend_from_slice(&fold.group.identity);
        }
        identity
    }

    /// One arm of a region, rendered for its row.
    fn render_arm(&self, segment: &Segment) -> ArmRender {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let mut opens = Vec::new();
        let RenderedEdges {
            guards,
            mut non_constant,
            alternatives: folds,
            mut guard_reads,
        } = self.render_edges(&segment.edges, &segment.folds, &mut opens);
        debug_assert!(
            segment
                .points
                .iter()
                .all(|point| analysis.control.live(*point))
        );
        let interior = &segment.points[1..segment.points.len().saturating_sub(1)];
        let mut events = Vec::new();
        let mut index = Vec::new();
        let mut omitted = Vec::new();
        for point in interior {
            for event_index in &analysis.point_events[point.index()] {
                let event = &analysis.events[*event_index];
                let located = !mapping_is_synthetic(sem, event.source);
                let span = analysis.span_of(event.source);
                let file = located.then(|| self.path_string());
                let range = located.then(|| self.range_of(&span));
                // An interior call whose never-return check did not finish
                // keeps its normal edge without proof, so the paths through
                // this segment are open too.
                for (kind, detail) in event.opens.iter().chain(&event.continuation_opens) {
                    push_open(&mut opens, *kind, detail.clone(), file.clone(), range);
                }
                if event.omitted_expansion {
                    omitted.push((
                        file.clone(),
                        format!(
                            "{} at {:?}",
                            event.target_or_place.as_deref().unwrap_or("<macro>"),
                            span
                        ),
                    ));
                }
                events.push(GuardedPathMayPriorEvent {
                    kind: event.kind,
                    file,
                    range,
                    target_or_place: event.target_or_place.clone(),
                });
                index.push(*event_index);
            }
        }
        index.extend(segment.may_prior.iter().copied());
        let mut routes = 1u64;
        let mut alternatives = Vec::with_capacity(folds.len());
        for (after_guard, group) in &folds {
            let mut alt = group.alt.clone();
            alt.after_guard = *after_guard;
            alternatives.push(alt);
            routes = routes.saturating_mul(group.routes);
            non_constant += group.non_constant;
            index.extend_from_slice(&group.events);
            for open in &group.opens {
                push_open(
                    &mut opens,
                    open.kind,
                    open.detail.clone(),
                    open.file.clone(),
                    open.range,
                );
            }
            guard_reads.extend(group.guard_reads.iter().cloned());
            omitted.extend(group.omitted.iter().cloned());
        }
        index.sort_unstable_by_key(|event| {
            let event = &analysis.events[*event];
            (event.point.index(), event.index)
        });
        index.dedup();
        omitted.sort_unstable();
        omitted.dedup();
        let mut collapsed_branches: Vec<GuardedPathCollapsedBranch> = segment
            .collapsed
            .iter()
            .map(|(point, _)| self.collapsed_branch(*point))
            .collect();
        collapsed_branches.sort_unstable_by(|a, b| (&a.file, a.range).cmp(&(&b.file, b.range)));
        collapsed_branches.dedup();
        let arm = GuardedPathArm {
            guards,
            alternatives,
            events,
            collapsed_branches,
            held: Vec::new(),
        };
        let mut identity = vec![ARM_MARK];
        identity.extend(self.segment_identity(segment, false));
        let bytes = super::super::summary::estimate_arm_bytes(&arm)
            + 24 * segment.points.len()
            + 24 * segment.edges.len()
            + 160 * segment.folds.len()
            + 160 * segment.deferred.len()
            + omitted
                .iter()
                .map(|(file, item)| {
                    std::mem::size_of::<LocatedOmitted>()
                        + file.as_ref().map_or(0, String::capacity)
                        + item.capacity()
                })
                .sum::<usize>()
            + guard_reads
                .iter()
                .map(|read| 64 + 8 * read.values.len())
                .sum::<usize>();
        ArmRender {
            arm,
            routes,
            non_constant,
            events: index,
            opens,
            omitted,
            guard_reads,
            identity,
            bytes,
        }
    }

    pub(in super::super) fn collapsed_branch(
        &self,
        point: ProgramPointId,
    ) -> GuardedPathCollapsedBranch {
        let analysis = self.analysis;
        GuardedPathCollapsedBranch {
            file: (!mapping_is_synthetic(
                analysis.sem,
                analysis.sem.point(point).expect("owned point").source,
            ))
            .then(|| self.path_string()),
            range: self.range_of(&analysis.point_span(point)),
        }
    }

    /// Group the arms a finished region walk found by the polarities a later
    /// decision tests, and memoize the result.
    fn finish_region(&mut self, mut walk: Walk) {
        let key = walk.key.take().expect("a region walk has its key");
        let region = walk.region.take().expect("a region walk has its region");
        let mut grouped: BTreeMap<EnvKeys, Vec<ArmOut>> = BTreeMap::new();
        for arm in walk.arms.drain(..) {
            let delta: EnvKeys = arm
                .env
                .iter()
                .filter(|(key_id, _)| has_bit(&key.relevant, *key_id))
                .copied()
                .collect();
            grouped.entry(delta).or_default().push(arm);
        }
        let mut groups = Vec::with_capacity(grouped.len());
        for (delta, mut arms) in grouped {
            let body = if arms.len() == 1 {
                GroupBody::Inline(Rc::new(arms.pop().expect("one arm").segment))
            } else {
                let mut multi = self.multi_group(&region, &delta, arms);
                if key.raw_hammock {
                    multi.raw_region = Some(Rc::clone(&region));
                }
                GroupBody::Alternatives(Rc::new(multi))
            };
            groups.push(Group { delta, body });
        }
        let raw_region = key.raw_hammock.then_some(region);
        self.entries.insert(
            key,
            Rc::new(Entry {
                groups,
                bytes: walk.charged,
                raw_region,
                #[cfg(test)]
                raw_region_bytes: walk.raw_region_bytes,
            }),
        );
    }

    fn multi_group(&self, region: &Region, delta: &EnvKeys, mut arms: Vec<ArmOut>) -> MultiGroup {
        let analysis = self.analysis;
        let sem = analysis.sem;
        assert!(arms.len() >= 2, "a folded decision has at least two arms");
        arms.sort_by(|left, right| left.render.identity.cmp(&right.render.identity));
        let mut segments = Vec::with_capacity(arms.len());
        let mut held_summaries = Vec::with_capacity(arms.len());
        let mut routes = 0u64;
        let mut non_constant = 0usize;
        let mut events = Vec::new();
        let mut opens = Vec::new();
        let mut omitted = Vec::new();
        let mut guard_reads = Vec::new();
        let mut identity = vec![GROUP_MARK, arms.len() as u32];
        let mut rendered = Vec::with_capacity(arms.len());
        for arm in arms {
            segments.push(arm.segment);
            held_summaries.push(arm.held_summary);
            let render = arm.render;
            routes = routes.saturating_add(render.routes);
            non_constant += render.non_constant;
            events.extend(render.events);
            for open in render.opens {
                push_open(&mut opens, open.kind, open.detail, open.file, open.range);
            }
            guard_reads.extend(render.guard_reads);
            omitted.extend(render.omitted);
            identity.extend(render.identity);
            rendered.push(render.arm);
        }
        events.sort_unstable_by_key(|event| {
            let event = &analysis.events[*event];
            (event.point.index(), event.index)
        });
        events.dedup();
        omitted.sort_unstable();
        omitted.dedup();
        let located = |point: ProgramPointId| {
            !mapping_is_synthetic(sem, sem.point(point).expect("owned point").source)
        };
        MultiGroup {
            raw_region: None,
            arms: segments,
            held_summaries,
            alt: GuardedPathAlternatives {
                file: located(region.branch).then(|| self.path_string()),
                branch: self.range_of(&analysis.point_span(region.branch)),
                join: located(region.join)
                    .then(|| self.range_of(&analysis.point_span(region.join))),
                after_guard: 0,
                arms: rendered,
            },
            routes,
            non_constant,
            events,
            opens,
            omitted,
            guard_reads,
            delta: delta.clone(),
            identity,
        }
    }

    /// Give back what the memoized regions charged, except what a retained
    /// family still shares. Called when the procedure's events are done.
    pub(in super::super) fn release_family_memo(
        &mut self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut SemanticQueryContext<'_>,
    ) {
        self.release_conditional_index(account, semantic);
        // Drop the table itself, not only its entries, so its buckets are freed
        // before the charge is refunded.
        drop(std::mem::take(&mut *self.guard_cache.borrow_mut()));
        account.release_using(semantic, self.guard_cache_charged.take());
        let mut entries: Vec<Rc<Entry>> = std::mem::take(&mut self.entries).into_values().collect();
        // An inlined single arm holds references to the groups nested in it;
        // only a retained family keeps a group alive past the memo.
        for entry in &mut entries {
            if let Some(entry) = Rc::get_mut(entry) {
                entry
                    .groups
                    .retain(|group| matches!(group.body, GroupBody::Alternatives(_)));
            }
        }
        for entry in entries {
            let shared = entry.groups.iter().any(|group| match &group.body {
                GroupBody::Alternatives(multi) => Rc::strong_count(multi) > 1,
                GroupBody::Inline(_) => false,
            });
            if !shared {
                account.release_using(semantic, entry.bytes);
                #[cfg(test)]
                release_raw_region_counter(entry.raw_region_bytes);
            }
        }
    }

    /// Visit either an existing classified event or an explicit point target.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn visit_witness_paths(
        &mut self,
        target: WitnessTarget<'_>,
        reaches_target: &Reachability<ProgramPointId>,
        states: &mut usize,
        semantic: &mut SemanticQueryContext<'_>,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        observe: &mut SkeletonObserver<'_>,
    ) -> Truncation {
        self.visit_local_paths(
            target,
            reaches_target,
            states,
            semantic,
            account,
            |segment, parts, bytes, semantic, account| {
                let collapsed: Vec<_> = segment.collapsed.iter().map(|(point, _)| *point).collect();
                let path = LocalPath {
                    points: &segment.points,
                    edges: &segment.edges,
                    collapsed_branches: &collapsed,
                    may_prior: &segment.may_prior,
                    folds: &segment.folds,
                    identity: parts.identity_key(),
                };
                let result = observe(&path, &parts, semantic, account);
                drop(parts);
                account.release_using(semantic, bytes);
                result
            },
        )
    }

    /// Enumerate the families of routes from the entry to `event_index`.
    /// `states` records work without imposing a limit. `visit` receives each
    /// family's parts and the bytes admitted for them.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super) fn visit_local_paths(
        &mut self,
        event_index: WitnessTarget<'_>,
        reaches_target: &Reachability<ProgramPointId>,
        states: &mut usize,
        semantic: &mut SemanticQueryContext<'_>,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        mut visit: impl FnMut(
            &Segment,
            PathParts,
            usize,
            &mut SemanticQueryContext<'_>,
            &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        ) -> Result<(), Truncation>,
    ) -> Truncation {
        #[cfg(test)]
        super::VALUE_FALLBACK_BRANCHES.with(|branches| branches.borrow_mut().clear());
        let sem = self.analysis.sem;
        let entry = self.analysis.control.entry_point();
        let target = match event_index {
            WitnessTarget::Event(index) => self.analysis.events[index].point,
            WitnessTarget::Point(point) => point.point,
        };
        debug_assert!(self.analysis.control.live(target));
        if !reaches_target.contains(&self.analysis.control, entry) {
            return Truncation::None;
        }
        let fwd = match self.forward_graph() {
            Ok(forward) => forward,
            Err(stop) => return stop,
        };
        // A walk holds at most V frames, V undo entries and E successor slots,
        // plus the event witnesses of collapsed hammocks, and each event's
        // target graph is a few words per point. Reserve a conservative linear
        // bound, including hash/Vec growth.
        let scratch_bytes = sem
            .points()
            .len()
            .saturating_mul(1024)
            .saturating_add(
                sem.points()
                    .iter()
                    .map(|p| self.analysis.control.successor_edges(p.id).count())
                    .sum::<usize>()
                    .saturating_mul(64),
            )
            .saturating_add(self.analysis.events.len().saturating_mul(64))
            .saturating_add(
                sem.points()
                    .len()
                    .saturating_mul(fwd.keys.words.saturating_mul(8).saturating_add(8)),
            );
        if !self.admit_required_for_event(account, semantic, scratch_bytes) {
            return Truncation::BudgetRefused;
        }
        let ctx = match self.event_context(&fwd, target.index(), reaches_target) {
            Ok(ctx) => ctx,
            Err(stop) => {
                account.release_using(semantic, scratch_bytes);
                return stop;
            }
        };
        let mut truncation = Truncation::None;
        if ctx.reaches[entry.index()] {
            let env = Env {
                fwd: &fwd,
                ctx: &ctx,
                full: reaches_target,
            };
            truncation = self.run_walks(event_index, &env, states, semantic, account, &mut visit);
        }
        account.release_using(semantic, scratch_bytes);
        truncation
    }

    #[allow(clippy::too_many_arguments)]
    /// Refine a raw memoized family for this target, then render and charge
    /// each resulting family independently. An unresolved owner is expanded
    /// rather than guessing how its binding depends on choices.
    fn emit_held_families(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        states: &mut usize,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        visit: &mut FamilyVisitor<'_>,
    ) -> Result<(), Truncation> {
        let mut pending: Vec<(Segment, usize)> =
            match self.split_families(segment, event_index, budget) {
                Ok(pending) => pending,
                Err(Truncation::BudgetRefused) => {
                    // The first split could not even be reserved. Its partial
                    // work is still charged; the raw fallback releases it.
                    return self.emit_raw_fallback(segment, event_index, env, budget, visit);
                }
                Err(stop) => return Err(stop),
            };
        // A refused refined family can still emit the whole raw family, which
        // represents every route exactly once.
        let mut refined = pending.len() != 1;
        // Staged rows keep their charge in the budget until the caller really
        // receives them. Every early exit then drops their bytes as well, so
        // no path can leak a charge for a row the caller never saw.
        let mut staged: Vec<(PathParts, usize, Option<Segment>)> = Vec::new();
        pending.reverse();
        while let Some((view, view_charge)) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            match self.build_family_row(&view, event_index, env, states, budget) {
                Ok(Some(row)) => {
                    let (parts, bytes, skeleton) = match row {
                        RefinedFamilyRow::Collapsed(parts, bytes, skeleton) => {
                            match budget.admit(self, bytes) {
                                Ok(()) => (parts, bytes, skeleton),
                                Err(Truncation::BudgetRefused) if refined => {
                                    return self.emit_unsplit_fallback(
                                        segment,
                                        event_index,
                                        env,
                                        budget,
                                        visit,
                                        &mut pending,
                                        view,
                                        &mut staged,
                                    );
                                }
                                Err(stop) => return Err(stop),
                            }
                        }
                        // A promoted row's optional output charge is already
                        // admitted; staging leaves it in the budget until
                        // delivery, exactly like a collapsed row's admission.
                        RefinedFamilyRow::Promoted(parts, bytes, skeleton) => {
                            (parts, bytes, skeleton)
                        }
                    };
                    staged.push((parts, bytes, skeleton));
                    // The row that now stands for this view is charged; the
                    // view's own storage can go and so can its charge.
                    drop(view);
                    budget.release(view_charge);
                }
                Ok(None) => {
                    // held_contributions cannot own a binding in this family;
                    // promote one fold's arms into their own families. The
                    // promotion's own admissions can refuse too, and that must
                    // reach the same unsplit fallback.
                    refined = true;
                    match self.promote_unresolved_owner(&view, event_index, budget, &mut pending) {
                        Ok(()) => {
                            // The promoted children carry their own charges;
                            // the replaced view's storage and charge go now.
                            drop(view);
                            budget.release(view_charge);
                        }
                        Err(Truncation::BudgetRefused) => {
                            return self.emit_unsplit_fallback(
                                segment,
                                event_index,
                                env,
                                budget,
                                visit,
                                &mut pending,
                                view,
                                &mut staged,
                            );
                        }
                        Err(stop) => return Err(stop),
                    }
                }
                Err(Truncation::BudgetRefused) if refined => {
                    return self.emit_unsplit_fallback(
                        segment,
                        event_index,
                        env,
                        budget,
                        visit,
                        &mut pending,
                        view,
                        &mut staged,
                    );
                }
                Err(stop) => return Err(stop),
            }
        }
        for (parts, bytes, skeleton) in staged {
            budget.retain(bytes);
            visit(
                skeleton.as_ref().unwrap_or(segment),
                parts,
                bytes,
                budget.semantic,
                budget.account,
            )?;
        }
        Ok(())
    }

    /// Expand one unresolved owner's first fold into per-arm families.
    fn promote_unresolved_owner(
        &mut self,
        view: &Segment,
        event_index: WitnessTarget<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        pending: &mut Vec<(Segment, usize)>,
    ) -> Result<(), Truncation> {
        let fold = view.folds.first().expect("an unresolved owner has a fold");
        let count = fold.group.arms.len();
        assert!(count >= 2);
        let before = self.fold_measure(view, budget)?;
        for index in (0..count).rev() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let child = self.subset_occurrence(view, &[0], &[index])?;
            assert!(self.fold_measure(&child, budget)? < before);
            let children = self.split_families(&child, event_index, budget)?;
            pending.extend(children.into_iter().rev());
        }
        Ok(())
    }

    /// Render one refined family, or `None` when its owner is unresolved and
    /// the caller must promote one fold's arms.
    ///
    /// A value hammock whose structured proof holds is promoted first, after
    /// the held split. If the promoted row cannot be retained, the same held
    /// family is rendered as a collapse instead, so only a real budget refusal
    /// reaches the caller's unsplit fallback. A promoted row's optional output
    /// charge is already admitted when it is returned.
    fn build_family_row(
        &mut self,
        view: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        states: &mut usize,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<RefinedFamilyRow>, Truncation> {
        let variations = self.fold_variations(view, event_index, budget)?;
        let Some(contributions) =
            self.held_contributions(view, event_index, &variations, budget)?
        else {
            return Ok(None);
        };
        let attached = self.attach_contributions(view, &contributions, budget)?;
        // If the promoted row cannot be retained, retry the same held family
        // as a collapse before reporting any budget refusal.
        let before_promotion = budget.charged;
        let mut promoted = if attached.deferred.is_empty() {
            None
        } else {
            self.promote_value_hammocks(&attached, env, states, budget)?
        };
        loop {
            let selected = promoted.as_ref().unwrap_or(&attached);
            self.admit_held_segment_guards(selected, budget.account, budget.semantic)?;
            let collapsed: Vec<_> = selected
                .collapsed
                .iter()
                .map(|(branch, _)| *branch)
                .collect();
            let mut calls = selected.may_prior.clone();
            calls.sort_unstable_by_key(|call| {
                let event = &self.analysis.events[*call];
                (event.point.index(), event.index)
            });
            let identity = self.segment_identity(selected, true);
            #[allow(unused_mut)]
            let mut parts = self.path_parts_for_target(
                event_index,
                &LocalPath {
                    points: &selected.points,
                    edges: &selected.edges,
                    collapsed_branches: &collapsed,
                    may_prior: &calls,
                    folds: &selected.folds,
                    identity: &identity,
                },
                env.full,
                (contributions.row.clone(), contributions.opens.clone()),
            )?;
            #[cfg(test)]
            if super::ORACLE.with(std::cell::Cell::get) {
                parts.oracle_segment = Some(selected.clone());
            }
            if promoted.is_some() {
                let retained = self.measure_retained_view_bytes(
                    selected,
                    budget,
                    |builder, budget, bytes| Ok(budget.try_admit_optional(builder, bytes)),
                )?;
                if let Some(retained) = retained {
                    let bytes =
                        super::super::summary::estimate_bytes(&parts).saturating_add(retained);
                    if self.try_admit_promoted_output(budget, bytes) {
                        // The output admission includes the retained view; the
                        // promotion and measurement reservations are temporary.
                        let skeleton = promoted.take();
                        drop(promoted);
                        budget.release(budget.charged - before_promotion - bytes);
                        #[cfg(test)]
                        super::PROMOTED_CHARGES.with(|charges| {
                            charges
                                .borrow_mut()
                                .push((before_promotion, budget.charged, bytes))
                        });
                        return Ok(Some(RefinedFamilyRow::Promoted(parts, bytes, skeleton)));
                    }
                } else {
                    budget.semantic.mark_execution_dependent();
                }
            } else {
                let bytes = super::super::summary::estimate_bytes(&parts)
                    .saturating_add(self.retained_view_bytes(selected, budget)?);
                let skeleton = Some(attached);
                return Ok(Some(RefinedFamilyRow::Collapsed(parts, bytes, skeleton)));
            }
            // Dropping the promoted view and every reservation acquired for it
            // leaves the original family available for admission.
            drop(parts);
            promoted = None;
            budget.release(budget.charged - before_promotion);
            #[cfg(test)]
            super::VALUE_FALLBACK_BRANCHES.with(|branches| {
                branches
                    .borrow_mut()
                    .extend(attached.deferred.iter().map(|fold| fold.branch));
            });
        }
    }

    /// Replace refined rows that do not fit with one family for the whole raw
    /// segment. Everything the refinement built is dropped first: the current
    /// view, the pending views, the staged rows and the refinement scratch.
    /// Releasing all of it means the raw family fits whenever it would fit
    /// alone.
    #[allow(clippy::too_many_arguments)]
    fn emit_unsplit_fallback(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        visit: &mut FamilyVisitor<'_>,
        pending: &mut Vec<(Segment, usize)>,
        view: Segment,
        staged: &mut Vec<(PathParts, usize, Option<Segment>)>,
    ) -> Result<(), Truncation> {
        // Free the buffers themselves, not only their contents, before the
        // refinement charge is released.
        let pending = std::mem::take(pending);
        let staged = std::mem::take(staged);
        drop(pending);
        drop(staged);
        drop(view);
        self.emit_raw_fallback(segment, event_index, env, budget, visit)
    }

    /// Release everything the refinement work still holds, then emit the raw
    /// family. This is also the entry for a refusal of the very first split,
    /// where no view has been built yet.
    fn emit_raw_fallback(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        visit: &mut FamilyVisitor<'_>,
    ) -> Result<(), Truncation> {
        budget.release_refinement();
        self.drop_guard_cache(budget.account, budget.semantic);
        budget.semantic.mark_execution_dependent();
        let (parts, bytes) = self.unsplit_family_parts(segment, event_index, env, budget)?;
        budget.admit(self, bytes)?;
        budget.retain(bytes);
        visit(segment, parts, bytes, budget.semantic, budget.account)?;
        Ok(())
    }

    /// The whole raw family as one row, used when a refined row cannot be
    /// admitted. It keeps every route and its fold structure but makes no held
    /// claim: per-route held was not refined, so an open states that and the
    /// row stays incomplete and conservatively possibly held.
    fn unsplit_family_parts(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<(PathParts, usize), Truncation> {
        let collapsed: Vec<_> = segment
            .collapsed
            .iter()
            .map(|(branch, _)| *branch)
            .collect();
        let mut calls = segment.may_prior.clone();
        calls.sort_unstable_by_key(|call| {
            let event = &self.analysis.events[*call];
            (event.point.index(), event.index)
        });
        let identity = self.segment_identity(segment, true);
        // This row makes no held claim, so render it through the held-aware
        // entry with empty contributions: no held evaluation, position map,
        // acquisition data or guard-cache state is allocated at all.
        let mut parts = self.path_parts_for_target(
            event_index,
            &LocalPath {
                points: &segment.points,
                edges: &segment.edges,
                collapsed_branches: &collapsed,
                may_prior: &calls,
                folds: &segment.folds,
                identity: &identity,
            },
            env.full,
            (Vec::new(), Vec::new()),
        )?;
        let (file, range) = match event_index {
            WitnessTarget::Event(index) => {
                let record = self.event_record(index);
                (record.file, record.range)
            }
            WitnessTarget::Point(point) => {
                let located =
                    !super::super::analysis::mapping_is_synthetic(self.analysis.sem, point.source);
                (
                    located.then(|| self.path_string()),
                    located.then(|| self.range_of(&self.analysis.span_of(point.source))),
                )
            }
        };
        push_open(
            &mut parts.open,
            GuardedPathOpenKind::BudgetExceeded,
            "resident memory refused per-route held refinement; this family makes no held claim"
                .to_owned(),
            file,
            range,
        );
        let bytes = super::super::summary::estimate_bytes(&parts)
            .saturating_add(self.retained_view_bytes(segment, budget)?);
        Ok((parts, bytes))
    }

    /// A chosen definition is usable only if every represented path from it
    /// to `end` preserves that binding. Hidden pure-collapse interiors count
    /// too; they may assign ordinary bindings even though they are held-neutral.
    fn binding_unmodified_between(
        &self,
        segment: &Segment,
        binding: ValueId,
        start: usize,
        end: usize,
        include_end: bool,
    ) -> Result<bool, Truncation> {
        let assigned = |point: ProgramPointId| {
            self.analysis.sem.point(point).expect("owned point").events.iter().any(|event| {
                matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == binding)
            })
        };
        let start_assignments = self.analysis.sem.point(segment.points[start]).expect("owned point").events.iter().filter(|event| {
            matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == binding)
        }).count();
        if start_assignments != 1 {
            return Ok(false);
        }
        let end_exclusive = end + usize::from(include_end);
        for point in &segment.points[start + 1..end_exclusive] {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            if assigned(*point) {
                return Ok(false);
            }
        }
        for (branch, _) in &segment.collapsed {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let Some(index) = segment.points.iter().position(|point| point == branch) else {
                return Ok(false);
            };
            if index < start || index >= end {
                continue;
            }
            let Some(hammock) = self.hammocks.get(branch).and_then(Option::as_ref) else {
                return Ok(false);
            };
            for point in &hammock.interior {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if assigned(*point) {
                    return Ok(false);
                }
            }
        }
        let mut pending = Vec::new();
        for fold in &segment.folds {
            if fold.branch_index >= start && fold.branch_index < end {
                pending.extend(&fold.group.arms);
            }
        }
        while let Some(arm) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for point in arm
                .points
                .iter()
                .skip(1)
                .take(arm.points.len().saturating_sub(2))
            {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if assigned(*point) {
                    return Ok(false);
                }
            }
            for (branch, _) in &arm.collapsed {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let Some(hammock) = self.hammocks.get(branch).and_then(Option::as_ref) else {
                    return Ok(false);
                };
                for point in &hammock.interior {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    if assigned(*point) {
                        return Ok(false);
                    }
                }
            }
            for fold in &arm.folds {
                pending.extend(&fold.group.arms);
            }
        }
        Ok(true)
    }

    /// Where a later skeleton guard can consume each conditional decision's
    /// value, in one pass per family. A guard binding may hold a copy of
    /// another binding, so the guard bindings are closed backwards through the
    /// procedure's value flow. Only a decision present here can be promoted;
    /// a candidate absent from the index need not run the proof, whose
    /// deferred-list overlap scan is quadratic across candidates.
    fn skeleton_guard_reach(&self, segment: &Segment) -> Result<SkeletonGuardReach, Truncation> {
        // Walk the skeleton latest first, without materializing a seed list.
        // A guard edge starts a propagation only when its binding is not yet
        // finalized; a binding already reached by a later guard holds that
        // later position, so an earlier guard on it needs no further work.
        // Only per-binding storage remains, bounded by the procedure's
        // definitions and covered by the fact_scratch reservation.
        let mut reachable: HashMap<ValueId, usize> = HashMap::default();
        for (edge_index, edge) in segment.edges.iter().enumerate().rev() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let Some((guard_id, _)) = self.analysis.guard_edges.get(edge) else {
                continue;
            };
            let guard = self
                .analysis
                .sem
                .guard_fact(*guard_id)
                .expect("owned guard");
            let Some(binding) = guard
                .subject
                .and_then(|value| self.analysis.root_binding(value))
            else {
                continue;
            };
            #[cfg(test)]
            super::VALUE_GUARD_REACH_EDGES.with(|count| count.set(count.get() + 1));
            if reachable.contains_key(&binding) {
                continue;
            }
            #[cfg(test)]
            super::VALUE_GUARD_REACH_ROOTS.with(|count| count.set(count.get() + 1));
            reachable.insert(binding, edge_index);
            let mut pending = vec![binding];
            while let Some(binding) = pending.pop() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let Some(sources) = self.analysis.flow_sources.get(&binding) else {
                    continue;
                };
                for (source, _) in sources {
                    let Some(source) = self.analysis.root_binding(*source) else {
                        continue;
                    };
                    if reachable.contains_key(&source) {
                        continue;
                    }
                    reachable.insert(source, edge_index);
                    pending.push(source);
                    #[cfg(test)]
                    super::VALUE_GUARD_REACH_STEPS.with(|count| count.set(count.get() + 1));
                }
            }
        }
        if reachable.is_empty() {
            return Ok(SkeletonGuardReach {
                latest_edge: HashMap::default(),
            });
        }
        let Some(conditional) = self.conditional_index.as_ref() else {
            return Ok(SkeletonGuardReach {
                latest_edge: HashMap::default(),
            });
        };
        let mut latest_edge: HashMap<ProgramPointId, usize> = HashMap::default();
        for (index, definition) in self.analysis.definitions.iter().enumerate() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let Some(decision) = conditional.definition_decision(index) else {
                continue;
            };
            let Some(latest) = reachable.get(&definition.binding) else {
                continue;
            };
            latest_edge
                .entry(decision)
                .and_modify(|previous| *previous = (*previous).max(*latest))
                .or_insert(*latest);
        }
        Ok(SkeletonGuardReach { latest_edge })
    }

    /// Whether an exact joined assignment reaches a guard on this skeleton.
    /// Candidate groups and this proof depend only on structured facts; the
    /// final skeleton is deliberately read after held-family splitting.
    fn value_hammock_has_skeleton_guard(
        &self,
        segment: &Segment,
        candidate: &DeferredFold,
        region: &Region,
        fwd: &ForwardGraph,
        reach: &SkeletonGuardReach,
        states: &mut usize,
    ) -> Result<bool, Truncation> {
        if self.cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        // A candidate whose value no later skeleton guard can consume cannot
        // be promoted. Answer that before the deferred-list overlap scan.
        if !reach.admits(candidate) {
            return Ok(false);
        }
        self.value_hammock_full_guard_proof(segment, candidate, region, fwd, states)
    }

    /// The original full proof: the deferred-list overlap scan and the
    /// reaching-definition walk to a later skeleton guard. Production runs it
    /// only after `SkeletonGuardReach` admits the candidate; the family oracle
    /// runs it unfiltered so a false negative in the reach index cannot hide a
    /// candidate the proof would promote.
    fn value_hammock_full_guard_proof(
        &self,
        segment: &Segment,
        candidate: &DeferredFold,
        region: &Region,
        fwd: &ForwardGraph,
        states: &mut usize,
    ) -> Result<bool, Truncation> {
        if self.cancellation.is_cancelled() {
            return Err(Truncation::Cancelled);
        }
        // A repeated immutable condition may prune an arm or split its
        // environment. Keep the collapse when the raw arms cannot be proven
        // compatible with all choices made outside this hammock.
        if segment
            .edges
            .iter()
            .filter_map(|edge| fwd.keys.guard(*edge))
            .any(|(key, _)| has_bit(&region.tested, key))
            || segment
                .folds
                .iter()
                .flat_map(|fold| &fold.group.delta)
                .any(|(key, _)| has_bit(&region.tested, *key))
            || segment.deferred.iter().any(|other| {
                #[cfg(test)]
                super::VALUE_OVERLAP_CHECKS.with(|count| count.set(count.get() + 1));
                other.branch != candidate.branch
                    && other.group.upgrade().is_none_or(|other_group| {
                        other_group.raw_region.as_ref().is_none_or(|other_region| {
                            region
                                .tested
                                .iter()
                                .zip(&other_region.tested)
                                .any(|(left, right)| left & right != 0)
                        })
                    })
            })
        {
            return Ok(false);
        }
        // Exported deltas do not include keys tested only inside an arm.
        // Inspect every represented arm and nested arm, without following a
        // Cartesian product, before combining it with the candidate arms.
        let mut pending_arms = Vec::new();
        for fold in &segment.folds {
            if fold.branch != candidate.branch {
                pending_arms.extend(&fold.group.arms);
            }
        }
        while let Some(arm) = pending_arms.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for edge in &arm.edges {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                if fwd
                    .keys
                    .guard(*edge)
                    .is_some_and(|(key, _)| has_bit(&region.tested, key))
                {
                    return Ok(false);
                }
            }
            // A pure collapse inside an arm can hide further tested keys.
            // Its full interior is part of the represented arm even though
            // those edges do not appear on the arm's skeleton.
            for (branch, _) in &arm.collapsed {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                let Some(hammock) = self.hammocks.get(branch).and_then(Option::as_ref) else {
                    return Ok(false);
                };
                let mut conflict = false;
                for point in std::iter::once(branch).chain(&hammock.interior) {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    for (edge, _) in self.analysis.sem.successor_edges(*point) {
                        *states = states.saturating_add(1);
                        conflict |= fwd
                            .keys
                            .guard(edge)
                            .is_some_and(|(key, _)| has_bit(&region.tested, key));
                    }
                }
                if conflict {
                    return Ok(false);
                }
            }
            for fold in &arm.folds {
                pending_arms.extend(&fold.group.arms);
            }
        }
        for edge in &segment.edges[candidate.edge_index..] {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            let Some((guard_id, _)) = self.analysis.guard_edges.get(edge) else {
                continue;
            };
            let guard = self
                .analysis
                .sem
                .guard_fact(*guard_id)
                .expect("owned guard");
            let Some(binding) = guard
                .subject
                .and_then(|value| self.analysis.root_binding(value))
            else {
                continue;
            };
            let Some(reaching) = &self.analysis.reaching else {
                continue;
            };
            // Follow reaching assignments back through binding-to-binding
            // value flow. A visited pair is queued once, so the worklist is
            // bounded by the number of definitions and terminates on cycles.
            let Some(guard_position) = segment
                .points
                .iter()
                .position(|point| *point == guard.point)
            else {
                continue;
            };
            let mut pending = vec![(guard.point, binding, guard_position, true)];
            let mut visited = HashSet::default();
            visited.insert((guard.point, binding, guard_position, true));
            while let Some((point, binding, limit, include_end)) = pending.pop() {
                if self.cancellation.is_cancelled() {
                    return Err(Truncation::Cancelled);
                }
                for index in reaching.reaching_in(point.index()) {
                    if self.cancellation.is_cancelled() {
                        return Err(Truncation::Cancelled);
                    }
                    let definition = &self.analysis.definitions[index];
                    if definition.binding != binding {
                        continue;
                    }
                    let Some(definition_position) = segment
                        .points
                        .iter()
                        .position(|point| *point == definition.point)
                    else {
                        continue;
                    };
                    if definition_position <= candidate.branch_index
                        || definition_position >= limit
                        || !self.binding_unmodified_between(
                            segment,
                            binding,
                            definition_position,
                            limit,
                            include_end,
                        )?
                    {
                        continue;
                    }
                    *states = states.saturating_add(1);
                    #[cfg(test)]
                    super::VALUE_INDEX_LOOKUPS.with(|count| count.set(count.get() + 1));
                    if self.conditional_index.as_ref().is_some_and(|conditional| {
                        conditional.assignment_value_is_conditional_of(index, candidate.branch)
                    }) {
                        return Ok(true);
                    }
                    if let Some(source) = definition
                        .value
                        .and_then(|value| self.analysis.root_binding(value))
                    {
                        // The source need only survive until this copy reads it.
                        // Other writes at the copy point have unknown ordering,
                        // except the self-assignment which performs the copy.
                        let predecessor = (
                            definition.point,
                            source,
                            definition_position,
                            source != binding,
                        );
                        if visited.insert(predecessor) {
                            pending.push(predecessor);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    /// Promote only candidates whose binding definition reaches a guard on
    /// this family's own skeleton after the join. Raw groups remain memoized.
    fn promote_value_hammocks(
        &mut self,
        segment: &Segment,
        env: &Env<'_>,
        states: &mut usize,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<Segment>, Truncation> {
        let before = budget.charged;
        #[cfg(test)]
        let refusals_before = super::VALUE_PROOF_REFUSALS.with(std::cell::Cell::get);
        let result = self.try_promote_value_hammocks(segment, env, states, budget);
        if matches!(result, Ok(None)) {
            budget.release(budget.charged - before);
            #[cfg(test)]
            if super::VALUE_PROOF_REFUSALS.with(std::cell::Cell::get) != refusals_before {
                super::VALUE_FALLBACK_BRANCHES.with(|branches| {
                    branches
                        .borrow_mut()
                        .extend(segment.deferred.iter().map(|fold| fold.branch));
                });
            }
        }
        result
    }

    fn try_promote_value_hammocks(
        &mut self,
        segment: &Segment,
        env: &Env<'_>,
        states: &mut usize,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
    ) -> Result<Option<Segment>, Truncation> {
        let mut selected = Vec::new();
        let selected_bytes = segment
            .deferred
            .len()
            .saturating_mul(2 * std::mem::size_of::<(usize, Rc<MultiGroup>, Rc<Region>)>());
        if !budget.try_admit_optional(self, selected_bytes) {
            return Ok(None);
        }
        // Bound the iterative arm scan without making optional proof scratch a
        // required allocation. Each pushed segment receives a charge.
        let unit = 2 * std::mem::size_of::<&Segment>();
        if !budget.try_admit_optional(self, unit) {
            return Ok(None);
        }
        let mut scratch = unit;
        let mut fold_count = 0usize;
        let mut pending = vec![segment];
        while let Some(current) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Err(Truncation::Cancelled);
            }
            for fold in &current.folds {
                fold_count = fold_count
                    .saturating_add(1)
                    .saturating_add(fold.group.arms.len());
                for arm in &fold.group.arms {
                    if !budget.try_admit_optional(self, unit) {
                        budget.release(scratch);
                        return Ok(None);
                    }
                    scratch += unit;
                    pending.push(arm);
                }
            }
        }
        drop(pending);
        budget.release(scratch);
        // The guard-reach index holds at most one entry per definition:
        // reachable bindings come from definition value flow and decisions
        // from conditional definitions. This per-definition reservation covers
        // it, and the index is dropped before the reservation is released.
        let fact_scratch = self
            .analysis
            .definitions
            .len()
            .saturating_add(1)
            .saturating_mul(128)
            .saturating_add(fold_count.saturating_add(1).saturating_mul(32));
        if !budget.try_admit_optional(self, fact_scratch) {
            return Ok(None);
        }
        let reach = self.skeleton_guard_reach(segment)?;
        for (index, candidate) in segment.deferred.iter().enumerate() {
            let Some(group) = candidate.group.upgrade() else {
                continue;
            };
            let Some(region) = group.raw_region.as_ref().cloned() else {
                continue;
            };
            if self.value_hammock_has_skeleton_guard(
                segment, candidate, &region, env.fwd, &reach, states,
            )? {
                selected.push((index, group, region));
            }
        }
        // The reach index is proof scratch: end it before giving back the
        // scratch reservation, so later admissions cannot reuse its allowance.
        drop(reach);
        budget.release(fact_scratch);
        if selected.is_empty() {
            return Ok(None);
        }
        let Some(view_bytes) =
            self.measure_retained_view_bytes(segment, budget, |builder, budget, bytes| {
                Ok(budget.try_admit_optional(builder, bytes))
            })?
        else {
            budget.semantic.mark_execution_dependent();
            return Ok(None);
        };
        let bytes = view_bytes.saturating_add(
            selected
                .len()
                .saturating_mul(2 * std::mem::size_of::<FoldStep>()),
        );
        #[cfg(test)]
        if !super::VALUE_PROMOTION_HEADROOM.with(|limit| bytes <= limit.get()) {
            budget.semantic.mark_execution_dependent();
            super::VALUE_PROOF_REFUSALS.with(|count| count.set(count.get() + 1));
            return Ok(None);
        }
        if !budget.try_admit_optional(self, bytes) {
            return Ok(None);
        }
        let mut view = segment.clone();
        for (index, group, region) in &selected {
            let candidate = &segment.deferred[*index];
            let position = view
                .collapsed
                .iter()
                .position(|(branch, _)| *branch == candidate.branch)
                .expect("a deferred fold retains its collapse marker");
            view.collapsed.remove(position);
            view.folds.push(FoldStep {
                branch: candidate.branch,
                branch_index: candidate.branch_index,
                edge_index: candidate.edge_index,
                join: candidate.join,
                region: Rc::clone(region),
                group: Rc::clone(group),
                #[cfg(test)]
                value_hammock: true,
            });
        }
        view.folds.sort_unstable_by_key(|fold| fold.branch_index);
        for (index, _, _) in selected.into_iter().rev() {
            view.deferred.remove(index);
        }
        Ok(Some(view))
    }

    /// A promoted answer is conditional until its output is admitted. If it
    /// does not fit, the caller can still emit the original collapsed path.
    fn try_admit_promoted_output(
        &mut self,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        bytes: usize,
    ) -> bool {
        #[cfg(test)]
        if !super::VALUE_OUTPUT_HEADROOM.with(|limit| bytes <= limit.get()) {
            budget.semantic.mark_execution_dependent();
            return false;
        }
        budget.try_admit_optional(self, bytes)
    }

    fn emit_unheld_promotion(
        &mut self,
        segment: &Segment,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        budget: &mut PostWalkBudget<'_, '_, '_, '_>,
        visit: &mut FamilyVisitor<'_>,
    ) -> Result<bool, Truncation> {
        self.admit_held_segment_guards(segment, budget.account, budget.semantic)?;
        let collapsed: Vec<_> = segment
            .collapsed
            .iter()
            .map(|(branch, _)| *branch)
            .collect();
        let mut calls = segment.may_prior.clone();
        calls.sort_unstable_by_key(|call| {
            let event = &self.analysis.events[*call];
            (event.point.index(), event.index)
        });
        let identity = self.segment_identity(segment, true);
        #[allow(unused_mut)]
        let mut parts = self.path_parts_target(
            event_index,
            &LocalPath {
                points: &segment.points,
                edges: &segment.edges,
                collapsed_branches: &collapsed,
                may_prior: &calls,
                folds: &segment.folds,
                identity: &identity,
            },
            env.full,
        )?;
        #[cfg(test)]
        if super::ORACLE.with(std::cell::Cell::get) {
            parts.oracle_segment = Some(segment.clone());
        }
        let bytes = super::super::summary::estimate_bytes(&parts);
        if !self.try_admit_promoted_output(budget, bytes) {
            #[cfg(test)]
            super::VALUE_FALLBACK_BRANCHES.with(|branches| {
                branches.borrow_mut().extend(
                    segment
                        .folds
                        .iter()
                        .filter(|fold| fold.value_hammock)
                        .map(|fold| fold.branch),
                );
            });
            return Ok(false);
        }
        budget.retain(bytes);
        visit(segment, parts, bytes, budget.semantic, budget.account)?;
        Ok(true)
    }

    fn run_walks(
        &mut self,
        event_index: WitnessTarget<'_>,
        env: &Env<'_>,
        states: &mut usize,
        semantic: &mut SemanticQueryContext<'_>,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        visit: &mut FamilyVisitor<'_>,
    ) -> Truncation {
        let sem = self.analysis.sem;
        let entry = self.analysis.control.entry_point();
        let target = env.ctx.target;
        #[cfg(test)]
        if super::NO_CROSS_EVENT_MEMO.with(std::cell::Cell::get) {
            self.entries.clear();
        }
        let mut shared = Shared {
            on_path: vec![0; sem.points().len()],
            component_on_path: vec![0; env.fwd.cyclic_component.len()],
            raw_refused: vec![false; sem.points().len()],
        };
        let mut tasks = vec![Walk::new(
            entry.index(),
            target,
            None,
            entry,
            env.fwd.keys.count,
        )];
        let truncation = loop {
            let top = tasks.len() - 1;
            let advance = {
                let context = std::cell::RefCell::new(&mut *semantic);
                let mut admit =
                    |bytes: usize| account.try_admit_using(&mut context.borrow_mut(), bytes);
                let mut guard = |builder: &Self, id| {
                    builder.admitted_edge_guard(id, account, &mut context.borrow_mut())
                };
                self.advance(
                    &mut tasks[top],
                    &mut shared,
                    env,
                    states,
                    &mut admit,
                    &mut guard,
                )
            };
            match advance {
                Advance::Stop(stop) => break stop,
                Advance::Need(need) => match *need {
                    Need::Required { key, region } => {
                        tasks.push(self.region_walk(key, region, env));
                    }
                    Need::Raw { key, max_nodes } => {
                        // The pure-hammock proof already bounds its reachable
                        // nodes. Charge the matrix, all construction scratch and
                        // the walk's two guard-universe polarity arrays before
                        // building; retain the region and arrays for the walk's
                        // lifetime.
                        let array_bytes = env
                            .fwd
                            .keys
                            .count
                            .saturating_mul(2 * std::mem::size_of::<u8>());
                        let bytes = max_nodes
                            .saturating_add(1)
                            .saturating_mul(env.fwd.keys.words)
                            .saturating_mul(std::mem::size_of::<u64>())
                            .saturating_add(max_nodes.saturating_mul(256))
                            .saturating_add(1024)
                            .saturating_add(array_bytes);
                        #[cfg(test)]
                        {
                            super::VALUE_RAW_ADMISSION_BASE
                                .with(|base| base.set(account.retained_for_test()));
                            super::VALUE_RAW_ADMISSION_REQUEST.with(|request| request.set(bytes));
                        }
                        #[cfg(test)]
                        let within_headroom =
                            super::VALUE_RAW_REGION_HEADROOM.with(|limit| bytes <= limit.get());
                        #[cfg(not(test))]
                        let within_headroom = true;
                        if bytes == usize::MAX
                            || !within_headroom
                            || !self.try_admit_raw(account, semantic, bytes)
                        {
                            semantic.mark_execution_dependent();
                            #[cfg(test)]
                            super::VALUE_RAW_REGION_REFUSALS
                                .with(|count| count.set(count.get() + 1));
                            shared.raw_refused[key.branch] = true;
                            continue;
                        }
                        let region = self.build_region(env.fwd, env.ctx, key.branch, key.join);
                        let region = match region {
                            Ok(Some(region)) => region,
                            Ok(None) => {
                                account.release_using(semantic, bytes);
                                shared.raw_refused[key.branch] = true;
                                continue;
                            }
                            Err(stop) => {
                                account.release_using(semantic, bytes);
                                break stop;
                            }
                        };
                        debug_assert!(region.nodes.len() <= max_nodes);
                        let retained = region.retained_bytes();
                        assert!(
                            retained.saturating_add(array_bytes) <= bytes,
                            "raw-region scratch reservation covers the retained region and walk arrays"
                        );
                        account.release_using(semantic, bytes - retained - array_bytes);
                        #[cfg(test)]
                        let region = {
                            let mut region = region;
                            Rc::get_mut(&mut region)
                                .expect("new region is uniquely owned")
                                .raw_tracked_bytes = retained;
                            super::VALUE_RAW_REGION_ACTUAL.with(|actual| {
                                let current = actual.get() + retained;
                                actual.set(current);
                                super::VALUE_RAW_REGION_ACTUAL_PEAK
                                    .with(|peak| peak.set(peak.get().max(current)));
                            });
                            region
                        };
                        let mut child = self.region_walk(key, region, env);
                        child.charged = retained;
                        child.array_bytes = array_bytes;
                        #[cfg(test)]
                        {
                            child.raw_region_bytes = retained;
                            super::VALUE_RAW_REGION_BUILDS.with(|count| count.set(count.get() + 1));
                            super::VALUE_RAW_REGION_LIVE.with(|live| {
                                let current = live.get() + retained;
                                live.set(current);
                                super::VALUE_RAW_REGION_PEAK
                                    .with(|peak| peak.set(peak.get().max(current)));
                            });
                            super::VALUE_RAW_ARRAY_LIVE.with(|live| {
                                let current = live.get() + array_bytes;
                                live.set(current);
                                super::VALUE_RAW_ARRAY_PEAK
                                    .with(|peak| peak.set(peak.get().max(current)));
                            });
                        }
                        tasks.push(child);
                    }
                },
                Advance::Finished => {
                    let mut finished = tasks.pop().expect("the finished walk");
                    account.release_using(semantic, finished.dead_bytes + finished.array_bytes);
                    #[cfg(test)]
                    release_raw_array_counter(finished.array_bytes);
                    finished.dead_bytes = 0;
                    finished.array_bytes = 0;
                    drop(std::mem::take(&mut finished.dead));
                    if tasks.is_empty() {
                        break Truncation::None;
                    }
                    self.finish_region(finished);
                }
                Advance::Emit if tasks[top].region.is_none() => {
                    if self
                        .waypoint
                        .is_some_and(|point| !tasks[top].seg.points.contains(&point))
                    {
                        continue;
                    }
                    if self.held.has_acquisitions()
                        && (!tasks[top].seg.folds.is_empty() || !tasks[top].seg.deferred.is_empty())
                    {
                        // Split views only select and inline edges and groups from
                        // this family. Admit them once before refinement; if the
                        // cache is refused or evicted, renders remain cache misses.
                        if let Err(stop) =
                            self.admit_held_segment_guards(&tasks[top].seg, account, semantic)
                        {
                            break stop;
                        }
                        let segment = std::mem::take(&mut tasks[top].seg);
                        let result = {
                            let mut budget = PostWalkBudget {
                                tasks: &mut tasks,
                                account,
                                semantic,
                                charged: 0,
                            };
                            self.emit_held_families(
                                &segment,
                                event_index,
                                env,
                                states,
                                &mut budget,
                                visit,
                            )
                        };
                        tasks[top].seg = segment;
                        if let Err(stop) = result {
                            break stop;
                        }
                        continue;
                    }
                    if !tasks[top].seg.deferred.is_empty() {
                        let segment = std::mem::take(&mut tasks[top].seg);
                        let result = {
                            let mut budget = PostWalkBudget {
                                tasks: &mut tasks,
                                account,
                                semantic,
                                charged: 0,
                            };
                            match self.promote_value_hammocks(&segment, env, states, &mut budget) {
                                Ok(Some(view)) => self.emit_unheld_promotion(
                                    &view,
                                    event_index,
                                    env,
                                    &mut budget,
                                    visit,
                                ),
                                Ok(None) => Ok(false),
                                Err(stop) => Err(stop),
                            }
                        };
                        tasks[top].seg = segment;
                        match result {
                            Ok(true) => continue,
                            Ok(false) => {}
                            Err(stop) => break stop,
                        }
                    }
                    self.admit_segment_guards(&tasks[top].seg, account, semantic);
                    let walk = &tasks[top];
                    let collapsed: Vec<_> = walk
                        .seg
                        .collapsed
                        .iter()
                        .map(|(branch, _)| *branch)
                        .collect();
                    let mut calls = walk.seg.may_prior.clone();
                    calls.sort_unstable_by_key(|call| {
                        let event = &self.analysis.events[*call];
                        (event.point.index(), event.index)
                    });
                    let identity = self.segment_identity(&walk.seg, true);
                    #[allow(unused_mut)]
                    let mut parts = match self.path_parts_target(
                        event_index,
                        &LocalPath {
                            points: &walk.seg.points,
                            edges: &walk.seg.edges,
                            collapsed_branches: &collapsed,
                            may_prior: &calls,
                            folds: &walk.seg.folds,
                            identity: &identity,
                        },
                        env.full,
                    ) {
                        Ok(parts) => parts,
                        Err(stop) => break stop,
                    };
                    #[cfg(test)]
                    if super::ORACLE.with(std::cell::Cell::get) {
                        parts.oracle_segment = Some(walk.seg.clone());
                    }
                    #[cfg(test)]
                    if super::ORACLE.with(std::cell::Cell::get) && !walk.seg.folds.is_empty() {
                        let member =
                            match self.member_held(&walk.seg, &HashMap::default(), event_index) {
                                Ok(member) => member,
                                Err(stop) => break stop,
                            };
                        assert_eq!(
                            member.held, parts.held,
                            "the representative agrees with its held-neutral family"
                        );
                        let first_fold = &walk.seg.folds[0];
                        if first_fold.group.arms.len() > 2 {
                            let subset = self.subset_fold(&walk.seg, 0, &[0, 1]);
                            let retained = &subset.folds[0];
                            assert_eq!(retained.branch, first_fold.branch);
                            assert_eq!(retained.branch_index, first_fold.branch_index);
                            assert_eq!(retained.join, first_fold.join);
                            assert!(Rc::ptr_eq(&retained.region, &first_fold.region));
                            assert_eq!(
                                self.fold_interior(retained),
                                self.fold_interior(first_fold)
                            );
                            assert_eq!(retained.group.arms.len(), 2);
                        }
                        if let Some((arm_index, arm)) = first_fold
                            .group
                            .arms
                            .iter()
                            .enumerate()
                            .find(|(_, arm)| !arm.folds.is_empty())
                        {
                            let nested = &arm.folds[0];
                            let nested_arm = nested
                                .group
                                .held_summaries
                                .iter()
                                .position(|summary| {
                                    *summary != super::super::held::RawHeldSummary::default()
                                })
                                .unwrap_or(0);
                            let changed = match self.subset_occurrence(
                                &walk.seg,
                                &[0, arm_index, 0],
                                &[nested_arm],
                            ) {
                                Ok(changed) => changed,
                                Err(stop) => break stop,
                            };
                            let retained = &changed.folds[0];
                            assert!(Rc::ptr_eq(&retained.region, &first_fold.region));
                            assert_eq!(
                                self.fold_interior(retained),
                                self.fold_interior(first_fold)
                            );
                            let mut choices = HashMap::default();
                            choices.insert(vec![0], arm_index);
                            choices.insert(vec![0, arm_index, 0], nested_arm);
                            let before = match walk.seg.representative(&choices, self.cancellation)
                            {
                                Ok(route) => route,
                                Err(stop) => break stop,
                            };
                            choices.remove(&vec![0, arm_index, 0]);
                            // Rebuilding sorts the parent arms by their new
                            // identities, so the selected arm may move.
                            let matched =
                                (0..retained.group.arms.len()).try_fold(false, |matched, index| {
                                    choices.insert(vec![0], index);
                                    let after =
                                        changed.representative(&choices, self.cancellation)?;
                                    Ok::<_, Truncation>(
                                        matched
                                            || (before.points == after.points
                                                && before.edges == after.edges),
                                    )
                                });
                            let matched = match matched {
                                Ok(matched) => matched,
                                Err(stop) => break stop,
                            };
                            assert!(matched, "nested inlining preserves the selected route");
                            assert_eq!(nested.region.branch, nested.branch);
                        }
                        let inlined = walk.seg.inline_fold(0, &first_fold.group.arms[0]);
                        let original_route = match walk
                            .seg
                            .representative(&HashMap::default(), self.cancellation)
                        {
                            Ok(route) => route,
                            Err(stop) => break stop,
                        };
                        let inlined_route =
                            match inlined.representative(&HashMap::default(), self.cancellation) {
                                Ok(route) => route,
                                Err(stop) => break stop,
                            };
                        assert_eq!(original_route.points, inlined_route.points);
                        assert_eq!(original_route.edges, inlined_route.edges);
                        for fold in &inlined.folds {
                            assert_eq!(inlined.points[fold.branch_index], fold.branch);
                            assert_eq!(inlined.points[fold.branch_index + 1], fold.join);
                            assert!(
                                fold.region
                                    .interior
                                    .windows(2)
                                    .all(|pair| pair[0] < pair[1])
                            );
                        }
                        let inlined_member =
                            match self.member_held(&inlined, &HashMap::default(), event_index) {
                                Ok(member) => member,
                                Err(stop) => break stop,
                            };
                        assert_eq!(
                            inlined_member.held, member.held,
                            "inlining preserves representative held"
                        );
                    }
                    let bytes = super::super::summary::estimate_bytes(&parts);
                    // Optional proofs give their headroom back before an answer
                    // allocation can be refused. Cache occupancy is not content.
                    if !self.admit_required(&mut tasks, account, semantic, bytes) {
                        break Truncation::BudgetRefused;
                    }
                    if let Err(stop) = visit(&tasks[top].seg, parts, bytes, semantic, account) {
                        break stop;
                    }
                }
                Advance::Emit => {
                    // One arm of a region: charge it as it is found, so a
                    // region with more arms than memory refuses early.
                    self.admit_segment_guards(&tasks[top].seg, account, semantic);
                    let render = self.render_arm(&tasks[top].seg);
                    let Some(held_summary) = self.held.raw_summary(
                        self.analysis,
                        &tasks[top].seg.points,
                        &tasks[top].seg.edges,
                        self.cancellation,
                    ) else {
                        break Truncation::Cancelled;
                    };
                    let arm_bytes = render.bytes.saturating_add(held_summary.bytes());
                    let raw_root = tasks
                        .iter()
                        .rposition(|walk| walk.key.as_ref().is_some_and(|key| key.raw_hammock));
                    if let Some(root) = raw_root {
                        #[cfg(test)]
                        let within_headroom = super::VALUE_RAW_HEADROOM
                            .with(|limit| arm_bytes <= limit.get())
                            && !super::VALUE_RAW_REFUSE_ONCE.with(|flag| flag.replace(false));
                        #[cfg(not(test))]
                        let within_headroom = true;
                        #[cfg(test)]
                        let old_pool = super::RAW_ARM_CACHE_PRESSURE.with(|pressure| {
                            if pressure.replace(false) {
                                let cached = self.guard_cache_charged.get();
                                assert!(cached > 0, "guard cache must occupy the pool");
                                Some(
                                    super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(
                                        |limit| {
                                            limit.replace(
                                                account.retained_for_test() - cached + arm_bytes,
                                            )
                                        },
                                    ),
                                )
                            } else {
                                None
                            }
                        });
                        let admitted =
                            within_headroom && self.try_admit_raw(account, semantic, arm_bytes);
                        #[cfg(test)]
                        if let Some(old) = old_pool {
                            super::super::super::semantic::GUARDED_PATHS_POOL_BYTES
                                .with(|limit| limit.set(old));
                        }
                        if !admitted {
                            semantic.mark_execution_dependent();
                            #[cfg(test)]
                            super::VALUE_RAW_REFUSALS.with(|count| count.set(count.get() + 1));
                            // An optional raw group, including any nested
                            // region currently being built for it, can be
                            // abandoned without truncating the event.
                            let branch =
                                tasks[root].key.as_ref().expect("raw walk has a key").branch;
                            for walk in tasks.drain(root..) {
                                for frame in &walk.frames {
                                    shared.on_path[frame.point] -= 1;
                                    shared.component_on_path[env.fwd.component_of[frame.point]] -=
                                        1;
                                }
                                account.release_using(
                                    semantic,
                                    walk.dead_bytes + walk.charged + walk.array_bytes,
                                );
                                #[cfg(test)]
                                release_raw_region_counter(walk.raw_region_bytes);
                                #[cfg(test)]
                                release_raw_array_counter(walk.array_bytes);
                            }
                            shared.raw_refused[branch] = true;
                            self.release_optional(&mut tasks, account, semantic);
                            continue;
                        }
                    } else if !self.admit_required(&mut tasks, account, semantic, arm_bytes) {
                        break Truncation::BudgetRefused;
                    }
                    let walk = &mut tasks[top];
                    walk.charged += arm_bytes;
                    let segment = walk.seg.clone();
                    let env_delta = walk.env_delta();
                    walk.arms.push(ArmOut {
                        segment,
                        held_summary,
                        env: env_delta,
                        render,
                    });
                }
            }
        };
        for walk in &tasks {
            account.release_using(semantic, walk.dead_bytes + walk.charged + walk.array_bytes);
            #[cfg(test)]
            release_raw_region_counter(walk.raw_region_bytes);
            #[cfg(test)]
            release_raw_array_counter(walk.array_bytes);
        }
        truncation
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
struct OracleRoute {
    points: Vec<ProgramPointId>,
    edges: Vec<ControlEdgeId>,
    collapsed: Vec<ProgramPointId>,
    may_prior: Vec<usize>,
}

#[cfg(test)]
impl<'a, 'p> RowBuilder<'a, 'p> {
    /// Every simple route to the event, by a plain depth-first search over the
    /// feasible graph with the polarity rule and B1b's collapse, none of the
    /// forward graph, regions or memo. `None` when the search exceeds `budget`
    /// steps. The independent reference for F1.
    fn oracle_routes(
        &mut self,
        event_index: usize,
        reaches: &Reachability<ProgramPointId>,
        budget: usize,
        expand_hammocks: &BTreeSet<ProgramPointId>,
    ) -> Option<Vec<OracleRoute>> {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let target = analysis.events[event_index].point;
        let mut routes = Vec::new();
        let mut steps = 0usize;
        let mut on_path = vec![false; sem.points().len()];
        let mut env: HashMap<(usize, usize), bool> = HashMap::default();
        struct Frame {
            options: Vec<(Option<ControlEdgeId>, ProgramPointId)>,
            next: usize,
            entered_edge: bool,
            guard_key: Option<((usize, usize), Option<bool>)>,
            may_prior_mark: usize,
            collapsed_mark: usize,
        }
        let mut points = vec![self.analysis.control.entry_point()];
        let mut edges: Vec<ControlEdgeId> = Vec::new();
        let mut collapsed: Vec<ProgramPointId> = Vec::new();
        let mut may_prior: Vec<usize> = Vec::new();
        on_path[self.analysis.control.entry_point().index()] = true;
        let mut ignored = 0usize;
        let mut options_at = |builder: &mut Self,
                              point: ProgramPointId|
         -> Vec<(Option<ControlEdgeId>, ProgramPointId)> {
            if !builder.hammocks.contains_key(&point) {
                let proof = builder
                    .discover_hammock(point, &mut ignored, &mut |builder, id| {
                        builder.edge_guard(id)
                    })
                    .expect("not cancelled");
                builder.hammocks.insert(point, proof);
            }
            if point != target
                && !expand_hammocks.contains(&point)
                && let Some(proof) = builder.hammocks.get(&point).and_then(Option::as_ref)
                && !proof.interior.contains(&target)
                && proof
                    .escapes
                    .iter()
                    .all(|escape| !reaches.contains(&self.analysis.control, *escape))
            {
                return vec![(None, proof.join)];
            }
            builder
                .analysis
                .control
                .successor_edges(point)
                .map(|(id, edge)| (Some(id), edge.target_point))
                .collect()
        };
        let first = options_at(self, self.analysis.control.entry_point());
        let mut stack = vec![Frame {
            options: first,
            next: 0,
            entered_edge: false,
            guard_key: None,
            may_prior_mark: 0,
            collapsed_mark: 0,
        }];
        while let Some(frame) = stack.last_mut() {
            steps += 1;
            if steps > budget {
                return None;
            }
            if frame.next < frame.options.len() {
                let (edge, next) = frame.options[frame.next];
                frame.next += 1;
                if on_path[next.index()] || !reaches.contains(&self.analysis.control, next) {
                    continue;
                }
                let guard = edge.and_then(|edge| analysis.edge_immutable_guard.get(&edge).copied());
                let mut guard_key = None;
                if let Some((binding, definition, polarity)) = guard {
                    let key = (binding.index(), definition);
                    match env.get(&key) {
                        Some(previous) if *previous != polarity => continue,
                        Some(_) => {}
                        None => {
                            env.insert(key, polarity);
                            guard_key = Some((key, None));
                        }
                    }
                }
                let may_prior_mark = may_prior.len();
                let collapsed_mark = collapsed.len();
                match edge {
                    Some(edge) => edges.push(edge),
                    None => {
                        let branch = *points.last().expect("current point");
                        collapsed.push(branch);
                        let hammock = self.hammocks.get(&branch).and_then(Option::as_ref);
                        may_prior.extend(hammock.expect("a collapse has a proof").calls.iter());
                    }
                }
                points.push(next);
                if next == target {
                    routes.push(OracleRoute {
                        points: points.clone(),
                        edges: edges.clone(),
                        collapsed: collapsed.clone(),
                        may_prior: may_prior.clone(),
                    });
                    points.pop();
                    if edge.is_some() {
                        edges.pop();
                    }
                    collapsed.truncate(collapsed_mark);
                    may_prior.truncate(may_prior_mark);
                    if let Some((key, _)) = guard_key {
                        env.remove(&key);
                    }
                } else {
                    on_path[next.index()] = true;
                    let options = options_at(self, next);
                    stack.push(Frame {
                        options,
                        next: 0,
                        entered_edge: edge.is_some(),
                        guard_key,
                        may_prior_mark,
                        collapsed_mark,
                    });
                }
            } else {
                let finished = stack.pop().expect("a frame");
                if let Some(point) = points.pop() {
                    on_path[point.index()] = false;
                }
                if stack.is_empty() {
                    break;
                }
                if finished.entered_edge {
                    edges.pop();
                }
                collapsed.truncate(finished.collapsed_mark);
                may_prior.truncate(finished.may_prior_mark);
                if let Some((key, _)) = finished.guard_key {
                    env.remove(&key);
                }
            }
        }
        Some(routes)
    }

    /// Compare the families of an event with the plain route enumeration:
    /// F1 (each plain route belongs to exactly one family) and K3 (that
    /// family's held entries reconstruct the route's held multiset).
    pub(in super::super) fn check_family_oracle(
        &mut self,
        event_index: usize,
        reaches: &Reachability<ProgramPointId>,
        parts: &[std::rc::Rc<PathParts>],
    ) {
        if !super::ORACLE.with(std::cell::Cell::get)
            || parts
                .iter()
                .any(|part| part.anchor || part.oracle_segment.is_none())
        {
            // A fallback family keeps its routes but has no refined held
            // entries to reconstruct, so the family oracle cannot check it.
            return;
        }
        let fwd = self
            .fwd
            .as_deref()
            .expect("the walk built its forward graph");
        for part in parts {
            if self.conditional_index.is_none() {
                break;
            }
            let segment = part.oracle_segment.as_ref().expect("oracle family segment");
            let reach = self
                .skeleton_guard_reach(segment)
                .expect("oracle is not cancelled");
            for candidate in &segment.deferred {
                if super::VALUE_FALLBACK_BRANCHES
                    .with(|branches| branches.borrow().contains(&candidate.branch))
                {
                    continue;
                }
                let Some(group) = candidate.group.upgrade() else {
                    continue;
                };
                let Some(region) = group.raw_region.as_ref() else {
                    continue;
                };
                let full = self
                    .value_hammock_full_guard_proof(segment, candidate, region, fwd, &mut 0)
                    .expect("oracle is not cancelled");
                assert!(
                    !full || reach.admits(candidate),
                    "the guard reach dropped a candidate the full proof would promote"
                );
                assert!(
                    !full,
                    "an unpromoted live candidate must not have a skeleton proof"
                );
            }
            for fold in segment.folds.iter().filter(|fold| fold.value_hammock) {
                let candidate = DeferredFold {
                    branch: fold.branch,
                    branch_index: fold.branch_index,
                    edge_index: fold.edge_index,
                    join: fold.join,
                    group: Rc::downgrade(&fold.group),
                };
                let full = self
                    .value_hammock_full_guard_proof(segment, &candidate, &fold.region, fwd, &mut 0)
                    .expect("oracle is not cancelled");
                assert!(
                    reach.admits(&candidate),
                    "the guard reach must pass a promoted candidate"
                );
                assert!(full, "a promoted candidate must have a skeleton proof");
            }
        }
        let empty = BTreeSet::new();
        let Some(base_routes) = self.oracle_routes(event_index, reaches, 400_000, &empty) else {
            return;
        };
        // A promoted hammock is still one collapsed transition in the baseline
        // DFS. Build a map from each independently enumerated baseline route to
        // the promoted branches of its owning family, then rerun plain DFS with
        // just those branches expanded. Other folds are enumerated as before.
        let has_value_fold = parts.iter().any(|part| {
            part.oracle_segment
                .as_ref()
                .is_some_and(|segment| segment.folds.iter().any(|fold| fold.value_hammock))
        });
        let routes = if has_value_fold {
            let mut owners = HashMap::default();
            let mut choices = BTreeSet::new();
            for part in parts {
                let mut pending = vec![(
                    part.oracle_segment
                        .as_ref()
                        .expect("oracle segment")
                        .clone(),
                    BTreeSet::new(),
                )];
                while let Some((mut segment, mut expanded)) = pending.pop() {
                    if let Some(fold) = segment.folds.first().cloned() {
                        if fold.value_hammock {
                            segment.folds.remove(0);
                            expanded.insert(fold.branch);
                            let at = segment
                                .collapsed
                                .iter()
                                .position(|(branch, _)| {
                                    segment
                                        .points
                                        .iter()
                                        .position(|point| point == branch)
                                        .expect("collapse on skeleton")
                                        > fold.branch_index
                                })
                                .unwrap_or(segment.collapsed.len());
                            segment.collapsed.insert(at, (fold.branch, 0));
                            pending.push((segment, expanded));
                        } else {
                            for arm in &fold.group.arms {
                                pending.push((segment.inline_fold(0, arm), expanded.clone()));
                            }
                        }
                    } else {
                        choices.insert(expanded.clone());
                        assert!(
                            owners
                                .insert((segment.points, segment.edges), expanded)
                                .is_none(),
                            "two families own one baseline route"
                        );
                    }
                }
            }
            assert_eq!(
                base_routes.len(),
                owners.len(),
                "families must partition the baseline collapsed routes"
            );
            for route in &base_routes {
                assert!(
                    owners.contains_key(&(route.points.clone(), route.edges.clone())),
                    "a baseline route has no owning family"
                );
            }
            let mut result = Vec::new();
            for expanded in choices {
                let enumerated = if expanded.is_empty() {
                    base_routes.clone()
                } else {
                    let Some(enumerated) =
                        self.oracle_routes(event_index, reaches, 400_000, &expanded)
                    else {
                        return;
                    };
                    enumerated
                };
                for route in enumerated {
                    // Project the expanded route back to the old collapsed
                    // transitions, preserving every other plain edge.
                    let mut points = Vec::new();
                    let mut edges = Vec::new();
                    let mut point = 0;
                    let mut edge = 0;
                    while point + 1 < route.points.len() {
                        let current = route.points[point];
                        points.push(current);
                        if expanded.contains(&current) {
                            let join = self
                                .hammocks
                                .get(&current)
                                .and_then(Option::as_ref)
                                .expect("promoted hammock")
                                .join;
                            while route.points[point] != join {
                                if !route.collapsed.contains(&route.points[point]) {
                                    edge += 1;
                                }
                                point += 1;
                            }
                        } else {
                            if !route.collapsed.contains(&current) {
                                edges.push(route.edges[edge]);
                                edge += 1;
                            }
                            point += 1;
                        }
                    }
                    points.push(*route.points.last().expect("a route ends"));
                    assert_eq!(edge, route.edges.len());
                    if owners.get(&(points, edges)) == Some(&expanded) {
                        result.push(route);
                    }
                }
            }
            result
        } else {
            base_routes
        };
        let counted: u64 = parts.iter().map(|part| part.route_count).sum();
        assert_eq!(
            routes.len() as u64,
            counted,
            "family route counts must equal the plain enumeration for event {event_index}"
        );
        let mut plain = HashMap::default();
        for route in routes {
            let key = (route.points.clone(), route.edges.clone());
            assert!(plain.insert(key, route).is_none(), "duplicate plain route");
        }
        for part in parts {
            let segment = part.oracle_segment.as_ref().expect("oracle family segment");
            if let Some(first) = segment.folds.first()
                && let Some((arm_index, arm)) = first
                    .group
                    .arms
                    .iter()
                    .enumerate()
                    .find(|(_, arm)| !arm.folds.is_empty())
            {
                let nested = &arm.folds[0];
                let nested_arm = nested
                    .group
                    .held_summaries
                    .iter()
                    .position(|summary| *summary != super::super::held::RawHeldSummary::default())
                    .unwrap_or(0);
                let changed = self
                    .subset_occurrence(segment, &[0, arm_index, 0], &[nested_arm])
                    .expect("oracle walk is not cancelled");
                let retained = &changed.folds[0];
                assert!(Rc::ptr_eq(&retained.region, &first.region));
                assert_eq!(self.fold_interior(retained), self.fold_interior(first));
            }
            let mut seam = vec![segment];
            while let Some(owner) = seam.pop() {
                for (index, fold) in owner.folds.iter().enumerate() {
                    assert_eq!(owner.points[fold.branch_index], fold.branch);
                    assert_eq!(owner.points[fold.branch_index + 1], fold.join);
                    assert_eq!(fold.region.branch, fold.branch);
                    assert_eq!(fold.region.join, fold.join);
                    assert!(self.fold_interior(fold).windows(2).all(|p| p[0] < p[1]));
                    for arm in &fold.group.arms {
                        for nested in &arm.folds {
                            assert!(
                                self.fold_interior(fold)
                                    .binary_search(&nested.branch)
                                    .is_ok()
                            );
                            assert!(self.fold_interior(nested).iter().all(|point| {
                                self.fold_interior(fold).binary_search(point).is_ok()
                            }));
                        }
                    }
                    if fold.group.arms.len() > 2 {
                        let subset = self.subset_fold(owner, index, &[0, 1]);
                        let retained = &subset.folds[index];
                        assert_eq!(retained.branch, fold.branch);
                        assert_eq!(retained.branch_index, fold.branch_index);
                        assert_eq!(retained.join, fold.join);
                        assert_eq!(self.fold_interior(retained), self.fold_interior(fold));
                        assert!(Rc::ptr_eq(&retained.region, &fold.region));
                    }
                    seam.extend(&fold.group.arms);
                }
            }
            let mut pending = vec![(segment.clone(), part.held.clone(), part.guards.clone())];
            let mut all_closed = true;
            while let Some((segment, represented_held, represented_guards)) = pending.pop() {
                if let Some(fold) = segment.folds.first() {
                    assert!(fold.group.arms.len() >= 2);
                    assert_eq!(fold.group.arms.len(), fold.group.alt.arms.len());
                    for (arm, rendered) in fold.group.arms.iter().zip(&fold.group.alt.arms) {
                        let mut held = represented_held.clone();
                        held.extend(rendered.held.iter().cloned());
                        let mut guards = represented_guards.clone();
                        guards.extend(rendered.guards.iter().cloned());
                        pending.push((segment.inline_fold(0, arm), held, guards));
                    }
                    continue;
                }
                let key = (segment.points, segment.edges);
                let route = plain.remove(&key).unwrap_or_else(|| {
                    panic!(
                        "family member is missing or duplicated for event {event_index}: {key:?}"
                    )
                });
                let mut calls = route.may_prior.clone();
                calls.sort_unstable_by_key(|call| {
                    let event = &self.analysis.events[*call];
                    (event.point.index(), event.index)
                });
                let Ok(member) = self.path_parts(
                    event_index,
                    &LocalPath {
                        points: &route.points,
                        edges: &route.edges,
                        collapsed_branches: &route.collapsed,
                        may_prior: &calls,
                        folds: &[],
                        identity: &[],
                    },
                    reaches,
                ) else {
                    return;
                };
                let mut remaining_guards = represented_guards;
                for guard in &member.guards {
                    let Some(index) = remaining_guards
                        .iter()
                        .position(|candidate| candidate == guard)
                    else {
                        panic!(
                            "owning family lacks member guard for event {event_index}: {guard:?}; remaining {remaining_guards:?}"
                        );
                    };
                    remaining_guards.remove(index);
                }
                assert!(
                    remaining_guards.is_empty(),
                    "owning family has extra guards for event {event_index}: {remaining_guards:?}"
                );
                all_closed &= member.open.is_empty();
                for entry in &member.open {
                    // Only the guarded-match list-detail aggregate keeps a
                    // text exemption; the omitted-predecessor aggregate is
                    // structural, so an OmittedPredecessorOpen entry is a
                    // macro-specific open and must match its detail exactly.
                    let covered = part.open.iter().any(|family_open| {
                        family_open.kind == entry.kind
                            && (matches!(entry.kind, GuardedPathOpenKind::GuardedMatchDispatchOpen)
                                || family_open.detail == entry.detail)
                    });
                    assert!(
                        covered,
                        "owning family misses member open for event {event_index}: {entry:?}; family {:?}",
                        part.open
                    );
                }
                assert!(
                    member
                        .omitted
                        .iter()
                        .all(|item| part.omitted.contains(item))
                );
                assert!(
                    member
                        .guarded_match
                        .iter()
                        .all(|item| part.guarded_match.contains(item))
                );
                let mut remaining = represented_held;
                for entry in &member.held {
                    let Some(index) = remaining.iter().position(|candidate| candidate == entry)
                    else {
                        panic!(
                            "owning family lacks held entry for event {event_index}: {entry:?}; remaining {remaining:?}"
                        );
                    };
                    remaining.remove(index);
                }
                assert!(
                    remaining.is_empty(),
                    "owning family has extra held entries for event {event_index}: {remaining:?}"
                );
            }
            assert_eq!(
                part.open.is_empty(),
                all_closed,
                "family completeness must be the conjunction of its members for event {event_index}"
            );
        }
        assert!(
            plain.is_empty(),
            "plain routes missing from families for event {event_index}: {plain:?}"
        );
    }
}

#[cfg(test)]
mod held_prewalk_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16799: held-family prewalk repeated shared nested groups"
    )]
    fn shared_nested_groups_are_visited_once() {
        let point = ProgramPointId::new(0);
        let region = Rc::new(Region {
            branch: point,
            join: point,
            interior: vec![],
            nodes: vec![],
            tested: vec![],
            after: vec![],
            words: 0,
            raw_tracked_bytes: 0,
        });
        let group = |arms| {
            Rc::new(MultiGroup {
                arms,
                held_summaries: vec![],
                raw_region: None,
                alt: GuardedPathAlternatives {
                    file: None,
                    branch: CodeQueryRange {
                        start_line: 0,
                        start_column: 0,
                        end_line: 0,
                        end_column: 0,
                    },
                    join: None,
                    after_guard: 0,
                    arms: vec![],
                },
                routes: 1,
                non_constant: 0,
                events: vec![],
                opens: vec![],
                omitted: vec![],
                guard_reads: vec![],
                delta: vec![],
                identity: vec![],
            })
        };
        let leaf = group(vec![Segment::default(), Segment::default()]);
        let fold = |group| FoldStep {
            branch: point,
            branch_index: 0,
            edge_index: 0,
            join: point,
            region: Rc::clone(&region),
            group,
            value_hammock: false,
        };
        let nested = Segment {
            folds: vec![fold(Rc::clone(&leaf))],
            ..Segment::default()
        };
        let parent = group(vec![nested; 64]);
        let root = Segment {
            folds: vec![fold(Rc::clone(&parent)); 64],
            ..Segment::default()
        };
        HELD_PREWALK_GROUPS.with(|count| count.set(0));
        let mut segments = 0;
        walk_held_segments(&root, &CancellationToken::new(), |_| segments += 1).unwrap();
        assert_eq!(HELD_PREWALK_GROUPS.with(std::cell::Cell::get), 2);
        assert_eq!(segments, 67);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            walk_held_segments(&root, &cancelled, |_| panic!(
                "cancelled prewalk visited a segment"
            )),
            Err(Truncation::Cancelled)
        );
    }
}
