//! Lazy, operation-owned hierarchy sequences. Policies choose order; this
//! module owns merge cursors, cooperative work, tail membership and retention.
use super::*;
use hierarchy_provenance::{HierarchyProvenanceId, HierarchyRequestIdentity};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct HierarchyOrderExprId(usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HierarchyOrderPolicyId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HierarchySequenceId {
    identity: HierarchyRequestIdentity,
    cursor_generation: u64,
    slot: usize,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct HierarchyOrderedBase {
    pub(super) expression: HierarchyOrderExprId,
    pub(super) reference: SemanticId,
    pub(super) kind: Option<ClassifiedSupertypeKind>,
    pub(super) ordinal: u32,
}
/// How much of a hierarchy an order covers, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HierarchyOrderCoverage {
    /// A stop, a cutoff or an inconsistent merge left classes out of place.
    Unfinished,
    /// The merge finished, but a base of a listed class names no single class.
    OpenBases,
    /// Every ancestor is listed.
    Closed,
}
#[derive(Debug)]
struct OrderExpr {
    owner: SemanticId,
    bases: Box<[HierarchyOrderedBase]>,
    provenance: HierarchyProvenanceId,
    unsearched: bool,
    /// The ordinal of the first direct base that names no single known class.
    first_open_base: Option<u32>,
    /// This class or an ancestor has an open or unsearched base, so its order
    /// can hold classes that are not listed.
    open_below: bool,
    /// This class or an ancestor lists candidates for an open base, so some
    /// listed ancestor may not be real.
    lists_candidates: bool,
}
impl OrderExpr {
    /// What this class's own bases allow; ancestors are not folded in.
    fn coverage(&self) -> HierarchyOrderCoverage {
        if self.unsearched {
            HierarchyOrderCoverage::Unfinished
        } else if self.first_open_base.is_some() {
            HierarchyOrderCoverage::OpenBases
        } else {
            HierarchyOrderCoverage::Closed
        }
    }
}
#[derive(Debug, Default)]
pub(super) struct HierarchyOrderArena {
    expressions: Vec<OrderExpr>,
}
impl HierarchyOrderArena {
    pub(super) fn owner(
        &mut self,
        owner: SemanticId,
        mut bases: Vec<HierarchyOrderedBase>,
        provenance: HierarchyProvenanceId,
        unsearched: bool,
    ) -> HierarchyOrderExprId {
        bases.sort_by_key(|base| base.ordinal);
        let id = HierarchyOrderExprId(self.expressions.len());
        let ancestor = |fact: fn(&OrderExpr) -> bool| {
            bases
                .iter()
                .any(|base| fact(&self.expressions[base.expression.0]))
        };
        let open_below = unsearched || ancestor(|base| base.open_below);
        let lists_candidates = ancestor(|base| base.lists_candidates);
        self.expressions.push(OrderExpr {
            owner,
            bases: bases.into_boxed_slice(),
            provenance,
            unsearched,
            first_open_base: None,
            open_below,
            lists_candidates,
        });
        id
    }
    /// Record that the direct base at `ordinal` names no single known class.
    pub(super) fn open_base(&mut self, id: HierarchyOrderExprId, ordinal: u32) {
        let expr = &mut self.expressions[id.0];
        expr.open_below = true;
        expr.first_open_base = Some(expr.first_open_base.map_or(ordinal, |old| old.min(ordinal)));
    }
    /// Record that an open base of this class lists its candidates.
    pub(super) fn lists_candidates(&mut self, id: HierarchyOrderExprId) {
        self.expressions[id.0].lists_candidates = true;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HierarchyOrderRequest {
    pub policy: &'static dyn HierarchyLinearizationPolicy,
    pub start_after: Option<SemanticId>,
}
#[derive(Clone, Copy, Debug)]
pub enum HierarchySequenceRole {
    Base {
        reference: SemanticId,
        kind: Option<ClassifiedSupertypeKind>,
        ordinal: u32,
    },
    DeclaredBases,
}
#[derive(Clone, Copy, Debug)]
pub struct HierarchyOrderHead {
    pub sequence: HierarchySequenceId,
    pub owner: SemanticId,
    pub role: HierarchySequenceRole,
    pub provenance: HierarchySelectionProvenance,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HierarchyTailMembership {
    Present,
    Absent,
    Unknown,
}

pub struct HierarchyOrderBudget<'a> {
    step: &'a mut dyn FnMut() -> bool,
    stopped: bool,
}
impl HierarchyOrderBudget<'_> {
    pub fn step(&mut self) -> bool {
        if self.stopped || !(self.step)() {
            self.stopped = true;
            false
        } else {
            true
        }
    }
}

pub struct HierarchyOrderFrontier<'a> {
    pub heads: &'a [HierarchyOrderHead],
    pub owner: SemanticId,
    state: &'a HierarchyOrderState,
    arena: &'a HierarchyOrderArena,
}
impl HierarchyOrderFrontier<'_> {
    /// Query membership without copying an ancestor set or expanding a row.
    /// Unknown is distinct from absent when a base was intentionally unsearched.
    pub fn tail_contains(
        &self,
        sequence: HierarchySequenceId,
        owner: SemanticId,
        budget: &mut HierarchyOrderBudget<'_>,
    ) -> HierarchyTailMembership {
        assert_eq!(sequence.identity, self.state.identity);
        assert_eq!(sequence.cursor_generation, self.state.cursor_generation);
        let mut pending = Vec::new();
        self.state.tail_items(sequence.slot, &mut pending);
        let mut seen = HashSet::default();
        let mut unknown = false;
        while let Some(item) = pending.pop() {
            if !budget.step() {
                return HierarchyTailMembership::Unknown;
            }
            if !seen.insert(item) {
                continue;
            }
            match item {
                TailItem::Children(id) => {
                    let expr = &self.arena.expressions[id.0];
                    unknown |= expr.unsearched;
                    pending.extend(
                        expr.bases
                            .iter()
                            .map(|base| TailItem::Expr(base.expression)),
                    );
                }
                TailItem::Expr(id) => {
                    let expr = &self.arena.expressions[id.0];
                    if expr.owner == owner {
                        return HierarchyTailMembership::Present;
                    }
                    unknown |= expr.unsearched;
                    pending.extend(
                        expr.bases
                            .iter()
                            .map(|base| TailItem::Expr(base.expression)),
                    );
                }
                TailItem::Cursor(id) => {
                    if self.state.cursors[id]
                        .head
                        .flatten()
                        .is_some_and(|head| head.owner == owner)
                    {
                        return HierarchyTailMembership::Present;
                    }
                    self.state.tail_items(id, &mut pending);
                }
                TailItem::Direct { expr, ordinal } => {
                    let bases = &self.arena.expressions[expr.0].bases;
                    if let Some(base) = bases.get(ordinal) {
                        if self.arena.expressions[base.expression.0].owner == owner {
                            return HierarchyTailMembership::Present;
                        }
                        pending.push(TailItem::Direct {
                            expr,
                            ordinal: ordinal + 1,
                        });
                    }
                }
                TailItem::Unknown => unknown = true,
            }
        }
        if unknown {
            HierarchyTailMembership::Unknown
        } else {
            HierarchyTailMembership::Absent
        }
    }
}

pub enum HierarchyOrderDecision {
    Emit {
        owner: SemanticId,
        advance: Box<[HierarchySequenceId]>,
        provenance: HierarchySelectionProvenance,
    },
    RequireBase {
        reference: SemanticId,
        provenance: HierarchySelectionProvenance,
    },
    Incomplete {
        completion: ResolutionCompletion,
        provenance: HierarchySelectionProvenance,
    },
    Done {
        provenance: HierarchySelectionProvenance,
    },
}
pub trait HierarchyLinearizationPolicy: std::fmt::Debug + Sync {
    fn identity(&self) -> HierarchyOrderPolicyId;
    fn next(
        &self,
        frontier: &HierarchyOrderFrontier<'_>,
        budget: &mut HierarchyOrderBudget<'_>,
    ) -> StoreResult<HierarchyOrderDecision>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum TailItem {
    Children(HierarchyOrderExprId),
    Expr(HierarchyOrderExprId),
    Cursor(usize),
    Direct {
        expr: HierarchyOrderExprId,
        ordinal: usize,
    },
    Unknown,
}
#[derive(Clone, Copy)]
struct Head {
    owner: SemanticId,
    provenance: HierarchyProvenanceId,
}
enum CursorKind {
    Owner {
        expr: HierarchyOrderExprId,
        emitted: bool,
    },
    Direct {
        expr: HierarchyOrderExprId,
        ordinal: usize,
    },
    Merge {
        expr: HierarchyOrderExprId,
        children: Vec<(usize, HierarchySequenceRole)>,
    },
    Alias(usize),
}
struct Cursor {
    kind: CursorKind,
    head: Option<Option<Head>>,
}

#[derive(Clone, Debug)]
pub struct HierarchyOrderedOwner {
    pub root: SemanticId,
    pub owner: SemanticId,
    pub provenance: HierarchySelectionProvenance,
    /// The real C3 order starts with the owners up to this one, whatever the
    /// open bases turn out to be. So this owner precedes every later one.
    /// The exact owners of a root are a prefix; in a closed order, all of it.
    ///
    /// The proof is local to each merge step, so it can miss an owner whose
    /// place is certain. It does not reason about what an unknown base may
    /// legally inherit. With candidates listed, it trusts no skipped head.
    pub exact: bool,
}
/// One requested order, not a flattened ancestor set attached to every summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct HierarchyOrderOutcomeId {
    identity: HierarchyRequestIdentity,
    slot: usize,
}
impl HierarchyOrderOutcomeId {
    pub(super) fn retain(
        hierarchy: &mut HierarchyOperationArena,
        outcome: HierarchyOrderOutcome,
    ) -> Self {
        let identity = HierarchyProvenanceView::new(hierarchy).identity();
        let slot = hierarchy.order_outcomes.len();
        hierarchy.order_outcomes.push(outcome);
        Self { identity, slot }
    }
}
/// Readers ask one of two questions, so the raw coverage stays private.
pub struct HierarchyOrderStatus<'a> {
    coverage: HierarchyOrderCoverage,
    pub completion: &'a ResolutionCompletion,
    pub cursor_scope: Option<&'a HierarchyCursorScope>,
}
impl HierarchyOrderStatus<'_> {
    /// The merge finished over every class the walk reached. An `exact` owner
    /// then precedes every later one, but a member can still be inherited from
    /// an unresolved base.
    pub fn is_merged(&self) -> bool {
        self.coverage != HierarchyOrderCoverage::Unfinished
    }
    /// The order lists every ancestor, so it can prove absence and ordinary
    /// construction.
    pub fn is_closed(&self) -> bool {
        self.coverage == HierarchyOrderCoverage::Closed
    }
}
impl HierarchyProvenanceView<'_> {
    pub fn order_status(&self, id: HierarchyOrderOutcomeId) -> HierarchyOrderStatus<'_> {
        self.assert_identity(id.identity);
        let outcome = &self.hierarchy.order_outcomes[id.slot];
        HierarchyOrderStatus {
            coverage: outcome.coverage,
            completion: &outcome.completion,
            cursor_scope: outcome.cursor_scope.as_deref(),
        }
    }
    pub fn visit_order(
        &self,
        id: HierarchyOrderOutcomeId,
        cancelled: &mut dyn FnMut() -> bool,
        visitor: &mut dyn FnMut(&HierarchyOrderedOwner) -> StoreResult<()>,
    ) -> StoreResult<bool> {
        self.assert_identity(id.identity);
        for owner in &self.hierarchy.order_outcomes[id.slot].owners {
            if cancelled() {
                return Ok(false);
            }
            visitor(owner)?;
        }
        Ok(true)
    }
}
/// The roots whose order proves which classes come after `start_after`.
#[derive(Debug)]
pub struct HierarchyCursorScope {
    pub start_after: SemanticId,
    pub roots: Box<[SemanticId]>,
}

pub struct HierarchyOrderOutcome {
    pub owners: Vec<HierarchyOrderedOwner>,
    pub coverage: HierarchyOrderCoverage,
    pub required_base: Option<SemanticId>,
    pub completion: ResolutionCompletion,
    pub cursor_scope: Option<Box<HierarchyCursorScope>>,
}

// Default-language snapshots must not acquire a new None field.
impl std::fmt::Debug for HierarchyOrderOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("HierarchyOrderOutcome");
        debug
            .field("owners", &self.owners)
            .field("coverage", &self.coverage)
            .field("required_base", &self.required_base)
            .field("completion", &self.completion);
        if let Some(scope) = &self.cursor_scope {
            debug.field("cursor_scope", scope);
        }
        debug.finish()
    }
}

/// Whether a legal order must emit `owner` here even if an open base hides it.
/// It must be the next declared base, written before any open base of this
/// class, and tried before any other free head. Then the heads tried earlier
/// are blocked, and those after its own sequence are later declared bases. If
/// `owner` were blocked too, no legal order would exist. This is C3's rule for
/// trying heads; no other policy reads `exact`.
fn only_declared_choice(
    heads: &[HierarchyOrderHead],
    owner: SemanticId,
    first_open_base: Option<u32>,
) -> bool {
    let Some((declared, bases)) = heads.split_last() else {
        return false;
    };
    if !matches!(declared.role, HierarchySequenceRole::DeclaredBases) || declared.owner != owner {
        return false;
    }
    let mut tried = bases.iter().skip_while(|head| head.owner != owner);
    let Some(own) = tried.by_ref().take_while(|head| head.owner == owner).last() else {
        return false;
    };
    let HierarchySequenceRole::Base { ordinal, .. } = own.role else {
        return false;
    };
    first_open_base.is_none_or(|open| ordinal < open) && tried.all(|head| head.owner != owner)
}

pub(super) struct HierarchyOrderState {
    request: HierarchyOrderRequest,
    policy: HierarchyOrderPolicyId,
    identity: HierarchyRequestIdentity,
    cursor_generation: u64,
    cursors: Vec<Cursor>,
    roots: Vec<(usize, SemanticId)>,
    root_index: usize,
    root_work: Vec<usize>,
    owners: Vec<HierarchyOrderedOwner>,
    emitted: HashSet<(usize, SemanticId)>,
    started: bool,
    /// The current root's owners so far start its real order.
    exact: bool,
    /// The roots, by index, whose `start_after` class was exact.
    exact_starts: Vec<usize>,
    coverage: HierarchyOrderCoverage,
    required_base: Option<SemanticId>,
    completion: ResolutionCompletion,
}
impl HierarchyOrderState {
    pub(super) fn new(request: HierarchyOrderRequest, view: HierarchyProvenanceView<'_>) -> Self {
        Self {
            request,
            policy: request.policy.identity(),
            identity: view.identity(),
            cursor_generation: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
            cursors: Vec::new(),
            roots: Vec::new(),
            root_index: 0,
            root_work: Vec::new(),
            owners: Vec::new(),
            emitted: HashSet::default(),
            started: request.start_after.is_none(),
            exact: true,
            exact_starts: Vec::new(),
            coverage: HierarchyOrderCoverage::Closed,
            required_base: None,
            completion: ResolutionCompletion::Complete,
        }
    }
    fn cursor(&mut self, kind: CursorKind) -> usize {
        let id = self.cursors.len();
        self.cursors.push(Cursor { kind, head: None });
        id
    }
    pub(super) fn root(&mut self, expression: HierarchyOrderExprId, owner: SemanticId) {
        let root = self.cursor(CursorKind::Owner {
            expr: expression,
            emitted: false,
        });
        self.roots.push((root, owner));
        self.root_work.push(0);
    }
    /// Queue what follows the cursor's head. Returns whether the cursor is
    /// merging a class whose own unknown bases can add more classes.
    fn tail_items(&self, mut cursor: usize, pending: &mut Vec<TailItem>) {
        loop {
            match &self.cursors[cursor].kind {
                CursorKind::Owner { expr, .. } => pending.push(TailItem::Children(*expr)),
                CursorKind::Direct { expr, ordinal } => pending.push(TailItem::Direct {
                    expr: *expr,
                    ordinal: ordinal + 1,
                }),
                CursorKind::Merge { children, .. } => {
                    pending.extend(children.iter().map(|(id, _)| TailItem::Cursor(*id)))
                }
                CursorKind::Alias(id) => {
                    cursor = *id;
                    continue;
                }
            }
            break;
        }
    }
    fn advance(&mut self, mut cursor: usize) {
        loop {
            assert!(
                self.cursors[cursor].head.take().flatten().is_some(),
                "only a ready head advances"
            );
            match &mut self.cursors[cursor].kind {
                CursorKind::Owner { emitted, .. } => {
                    assert!(!*emitted);
                    *emitted = true;
                    break;
                }
                CursorKind::Direct { ordinal, .. } => {
                    *ordinal += 1;
                    break;
                }
                CursorKind::Merge { .. } => break,
                CursorKind::Alias(child) => cursor = *child,
            }
        }
    }
    fn head(
        &mut self,
        root: usize,
        arena: &HierarchyOrderArena,
        view: HierarchyProvenanceView<'_>,
        budget: &mut HierarchyOrderBudget<'_>,
    ) -> StoreResult<bool> {
        let mut pending = vec![root];
        while let Some(&cursor) = pending.last() {
            if self.cursors[cursor].head.is_some() {
                pending.pop();
                continue;
            }
            if let CursorKind::Owner { expr, emitted } = self.cursors[cursor].kind {
                let node = &arena.expressions[expr.0];
                if node.bases.is_empty() {
                    self.coverage = self.coverage.min(node.coverage());
                    self.exact &= !emitted || node.coverage() == HierarchyOrderCoverage::Closed;
                    self.cursors[cursor].head = Some((!emitted).then_some(Head {
                        owner: node.owner,
                        provenance: node.provenance,
                    }));
                    pending.pop();
                    continue;
                }
            }
            if !budget.step() {
                return Ok(false);
            }
            match &self.cursors[cursor].kind {
                CursorKind::Owner {
                    expr,
                    emitted: false,
                } => {
                    let node = &arena.expressions[expr.0];
                    self.cursors[cursor].head = Some(Some(Head {
                        owner: node.owner,
                        provenance: node.provenance,
                    }));
                }
                CursorKind::Owner {
                    expr,
                    emitted: true,
                } => {
                    let expr = *expr;
                    let node = &arena.expressions[expr.0];
                    self.coverage = self.coverage.min(node.coverage());
                    let mut children = Vec::with_capacity(node.bases.len() + 1);
                    for base in &node.bases {
                        if !budget.step() {
                            return Ok(false);
                        }
                        let child = self.cursor(CursorKind::Owner {
                            expr: base.expression,
                            emitted: false,
                        });
                        children.push((
                            child,
                            HierarchySequenceRole::Base {
                                reference: base.reference,
                                kind: base.kind,
                                ordinal: base.ordinal,
                            },
                        ));
                    }
                    if !node.bases.is_empty() {
                        let direct = self.cursor(CursorKind::Direct { expr, ordinal: 0 });
                        children.push((direct, HierarchySequenceRole::DeclaredBases));
                    }
                    self.cursors[cursor].kind = CursorKind::Merge { expr, children };
                }
                CursorKind::Direct { expr, ordinal } => {
                    let node = &arena.expressions[expr.0];
                    self.cursors[cursor].head = Some(node.bases.get(*ordinal).map(|base| {
                        let child = &arena.expressions[base.expression.0];
                        Head {
                            owner: child.owner,
                            provenance: child.provenance,
                        }
                    }));
                }
                CursorKind::Alias(child) => {
                    let child = *child;
                    if let CursorKind::Alias(grandchild) = self.cursors[child].kind {
                        self.cursors[cursor].kind = CursorKind::Alias(grandchild);
                        continue;
                    }
                    if let Some(head) = self.cursors[child].head {
                        self.cursors[cursor].head = Some(head);
                    } else {
                        pending.push(child);
                    }
                }
                CursorKind::Merge { expr, children } => {
                    let expr = *expr;
                    if let Some((child, _)) = children
                        .iter()
                        .find(|(id, _)| self.cursors[*id].head.is_none())
                    {
                        pending.push(*child);
                        continue;
                    }
                    let heads = children
                        .iter()
                        .filter_map(|(id, role)| {
                            self.cursors[*id]
                                .head
                                .flatten()
                                .map(|head| HierarchyOrderHead {
                                    sequence: HierarchySequenceId {
                                        identity: self.identity,
                                        cursor_generation: self.cursor_generation,
                                        slot: *id,
                                    },
                                    owner: head.owner,
                                    role: *role,
                                    provenance: view.selection(head.provenance),
                                })
                        })
                        .collect::<Vec<_>>();
                    // With one known sequence left at most, an unknown base of
                    // this class can put its own classes anywhere from here on.
                    let node = &arena.expressions[expr.0];
                    if heads.len() < 2 {
                        self.exact &= node.coverage() == HierarchyOrderCoverage::Closed;
                    }
                    if heads.is_empty() {
                        self.cursors[cursor].head = Some(None);
                        continue;
                    }
                    // One remaining sequence has no merge decision. Aliasing it
                    // shares the suffix, keeping a deep chain linear in memory.
                    if heads.len() == 1 {
                        self.cursors[cursor].kind = CursorKind::Alias(heads[0].sequence.slot);
                        continue;
                    }
                    let frontier = HierarchyOrderFrontier {
                        heads: &heads,
                        owner: node.owner,
                        state: self,
                        arena,
                    };
                    let decision = self.request.policy.next(&frontier, budget)?;
                    match decision {
                        HierarchyOrderDecision::Emit {
                            owner,
                            advance,
                            provenance,
                        } => {
                            view.assert_selection(provenance);
                            assert!(
                                !advance.is_empty(),
                                "a linearization step advances a sequence"
                            );
                            // An open base can hide a class that blocks `owner`.
                            // No class is its own ancestor, so a sequence that
                            // `owner` heads cannot.
                            let hidden = children.iter().zip(&node.bases).any(|((id, _), base)| {
                                arena.expressions[base.expression.0].open_below
                                    && self.cursors[*id]
                                        .head
                                        .flatten()
                                        .is_some_and(|head| head.owner != owner)
                            });
                            let mut seen = HashSet::default();
                            for sequence in advance {
                                assert_eq!(sequence.identity, self.identity);
                                assert_eq!(sequence.cursor_generation, self.cursor_generation);
                                assert!(
                                    heads.iter().any(
                                        |head| head.sequence == sequence && head.owner == owner
                                    ),
                                    "order selects a current head"
                                );
                                assert!(
                                    seen.insert(sequence.slot),
                                    "a sequence advances once per order step"
                                );
                                self.advance(sequence.slot);
                            }
                            let free = !hidden && node.coverage() == HierarchyOrderCoverage::Closed
                                || only_declared_choice(&heads, owner, node.first_open_base);
                            // A listed candidate can block an earlier head that
                            // is really free, so no head may have been skipped.
                            let first = !node.lists_candidates || heads[0].owner == owner;
                            self.exact &= free && first;
                            self.cursors[cursor].head = Some(Some(Head {
                                owner,
                                provenance: provenance.root,
                            }));
                        }
                        HierarchyOrderDecision::Done { provenance } => {
                            view.assert_selection(provenance);
                            // remaining sequences were intentionally unsearched
                            self.coverage = HierarchyOrderCoverage::Unfinished;
                            self.cursors[cursor].head = Some(None);
                        }
                        HierarchyOrderDecision::RequireBase {
                            reference,
                            provenance,
                        } => {
                            view.assert_selection(provenance);
                            // Ordering is for discharge only. Never reopen a
                            // parent beyond the aggregate hierarchy's cutoff.
                            self.required_base = Some(reference);
                            self.coverage = HierarchyOrderCoverage::Unfinished;
                            self.cursors[cursor].head = Some(None);
                        }
                        HierarchyOrderDecision::Incomplete {
                            completion,
                            provenance,
                        } => {
                            view.assert_selection(provenance);
                            self.completion = self.completion.combine(&completion);
                            self.coverage = HierarchyOrderCoverage::Unfinished;
                            self.cursors[cursor].head = Some(None);
                        }
                    }
                }
            }
        }
        Ok(!budget.stopped)
    }
    pub(super) fn poll(
        &mut self,
        arena: &HierarchyOrderArena,
        view: HierarchyProvenanceView<'_>,
        _budget_owner: SemanticId,
        limit: usize,
        step: &mut dyn FnMut() -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> StoreResult<Option<HierarchyOrderOutcome>> {
        view.assert_identity(self.identity);
        assert_eq!(
            self.policy,
            self.request.policy.identity(),
            "an order cursor retains its policy identity across waits"
        );
        while let Some(&(root, root_owner)) = self.roots.get(self.root_index) {
            if cancelled() {
                return Ok(None);
            }
            let mut spent = self.root_work[self.root_index];
            let mut charge = || {
                if spent == limit || !step() {
                    return false;
                }
                spent += 1;
                true
            };
            let mut budget = HierarchyOrderBudget {
                step: &mut charge,
                stopped: false,
            };
            let ready = self.head(root, arena, view, &mut budget)?;
            self.root_work[self.root_index] = spent;
            if !ready {
                if cancelled() {
                    return Ok(None);
                }
                // Discard every provisional ordered owner/proof, not a prefix.
                self.owners.clear();
                self.coverage = HierarchyOrderCoverage::Unfinished;
                self.required_base = None;
                self.completion = self.completion.combine(&ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::ReceiverBudgetExhausted(root_owner),
                ]));
                return Ok(Some(HierarchyOrderOutcome {
                    cursor_scope: None,
                    owners: Vec::new(),
                    coverage: HierarchyOrderCoverage::Unfinished,
                    required_base: None,
                    completion: std::mem::replace(
                        &mut self.completion,
                        ResolutionCompletion::Complete,
                    ),
                }));
            }
            let Some(head) = self.cursors[root].head.flatten() else {
                if !self.started {
                    self.coverage = HierarchyOrderCoverage::Unfinished;
                }
                self.root_index += 1;
                self.started = self.request.start_after.is_none();
                self.exact = true;
                continue;
            };
            if self.started && self.emitted.insert((self.root_index, head.owner)) {
                self.owners.push(HierarchyOrderedOwner {
                    root: root_owner,
                    owner: head.owner,
                    provenance: view.selection(head.provenance),
                    exact: self.exact,
                });
            } else if self.request.start_after == Some(head.owner) {
                self.started = true;
                if self.exact {
                    self.exact_starts.push(self.root_index);
                }
            }
            self.advance(root);
        }
        if cancelled() {
            return Ok(None);
        }
        let mut cursor_scope = None;
        if self.coverage != HierarchyOrderCoverage::Unfinished
            && let Some(start_after) = self.request.start_after
        {
            let mut roots = Vec::new();
            let mut exact_starts = self.exact_starts.iter().copied().peekable();
            for (index, &(_, owner)) in self.roots.iter().enumerate() {
                if cancelled() {
                    return Ok(None);
                }
                if self.root_work[index] == limit || !step() {
                    if cancelled() {
                        return Ok(None);
                    }
                    self.owners.clear();
                    self.coverage = HierarchyOrderCoverage::Unfinished;
                    self.completion = self.completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(owner),
                    ]));
                    break;
                }
                self.root_work[index] += 1;
                if exact_starts.next_if_eq(&index).is_some() {
                    roots.push(owner);
                }
            }
            if self.coverage != HierarchyOrderCoverage::Unfinished {
                cursor_scope = Some(Box::new(HierarchyCursorScope {
                    start_after,
                    roots: roots.into_boxed_slice(),
                }));
            }
        }
        Ok(Some(HierarchyOrderOutcome {
            cursor_scope,
            owners: std::mem::take(&mut self.owners),
            coverage: self.coverage,
            required_base: self.required_base,
            completion: std::mem::replace(&mut self.completion, ResolutionCompletion::Complete),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug)]
    struct Declared;
    impl HierarchyLinearizationPolicy for Declared {
        fn identity(&self) -> HierarchyOrderPolicyId {
            HierarchyOrderPolicyId(1)
        }
        fn next(
            &self,
            frontier: &HierarchyOrderFrontier<'_>,
            budget: &mut HierarchyOrderBudget<'_>,
        ) -> StoreResult<HierarchyOrderDecision> {
            let first = frontier.heads.first().expect("a nonempty merge frontier");
            let mut advance = Vec::new();
            for head in frontier.heads {
                if !budget.step() {
                    return Ok(HierarchyOrderDecision::Done {
                        provenance: first.provenance,
                    });
                }
                if head.owner == first.owner {
                    advance.push(head.sequence);
                }
            }
            Ok(HierarchyOrderDecision::Emit {
                owner: first.owner,
                advance: advance.into_boxed_slice(),
                provenance: first.provenance,
            })
        }
    }
    static DECLARED: Declared = Declared;
    #[test]
    fn shared_closer_order_keeps_declared_ordinals_and_unknown_base_provenance() {
        let mut arena = HierarchyOperationArena::default();
        let ids = ["order-a", "order-b", "order-c", "order-root"].map(SemanticId::for_test);
        let provenance = HierarchyProvenanceId::default();
        let a = arena.order.owner(ids[0], Vec::new(), provenance, false);
        let b = arena.order.owner(
            ids[1],
            vec![HierarchyOrderedBase {
                expression: a,
                reference: ids[0],
                kind: None,
                ordinal: 0,
            }],
            provenance,
            false,
        );
        let c = arena.order.owner(
            ids[2],
            vec![HierarchyOrderedBase {
                expression: a,
                reference: ids[0],
                kind: None,
                ordinal: 0,
            }],
            provenance,
            true,
        );
        let root = arena.order.owner(
            ids[3],
            vec![
                HierarchyOrderedBase {
                    expression: c,
                    reference: ids[2],
                    kind: None,
                    ordinal: 2,
                },
                HierarchyOrderedBase {
                    expression: b,
                    reference: ids[1],
                    kind: None,
                    ordinal: 1,
                },
            ],
            provenance,
            false,
        );
        let view = HierarchyProvenanceView::new(&arena);
        let mut state = HierarchyOrderState::new(
            HierarchyOrderRequest {
                policy: &DECLARED,
                start_after: None,
            },
            view,
        );
        state.root(root, ids[3]);
        let outcome = state
            .poll(
                &arena.order,
                view,
                ids[3],
                usize::MAX,
                &mut || true,
                &mut || false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            outcome
                .owners
                .iter()
                .map(|row| row.owner)
                .collect::<Vec<_>>(),
            [ids[3], ids[1], ids[0], ids[2]]
        );
        assert!(outcome.owners.iter().all(|row| row.root == ids[3]));
        assert_eq!(
            outcome.coverage,
            HierarchyOrderCoverage::Unfinished,
            "an intentionally unsearched base is not an absence proof"
        );
        assert_eq!(
            outcome.completion,
            ResolutionCompletion::Complete,
            "order adds no aggregate reasons"
        );
    }

    /// Textbook C3 over every class, hidden or not. `None` is an illegal class.
    fn reference_c3(bases: &[Vec<usize>], class: usize) -> Option<Vec<usize>> {
        let mut sequences = bases[class]
            .iter()
            .map(|&base| reference_c3(bases, base))
            .collect::<Option<Vec<_>>>()?;
        sequences.push(bases[class].clone());
        let mut order = vec![class];
        loop {
            sequences.retain(|sequence| !sequence.is_empty());
            if sequences.is_empty() {
                return Some(order);
            }
            let next = sequences
                .iter()
                .map(|sequence| sequence[0])
                .find(|head| sequences.iter().all(|s| !s[1..].contains(head)))?;
            order.push(next);
            for sequence in &mut sequences {
                if sequence[0] == next {
                    sequence.remove(0);
                }
            }
        }
    }

    /// Build the listed part of a legal hierarchy rooted at class 0, then compare
    /// its order with the `real` one. `open` gives the listed candidates of an
    /// open base, which need not include the real base. Returns the exact owners.
    ///
    /// Whatever the unresolved bases are, the exact owners start the real order,
    /// and an exact cursor splits the known classes as the real order does. A
    /// closed order is the real order.
    fn check_exact_owners(
        // A class's bases have higher numbers than the class.
        bases: &[Vec<usize>],
        open: impl Fn(usize, usize) -> Option<Vec<usize>>,
        real: &[usize],
        cursor: usize,
    ) -> Vec<usize> {
        let classes = bases.len();
        let id = |class: usize| SemanticId::for_test(format!("c3-{class}"));
        let mut arena = HierarchyOperationArena::default();
        let mut expressions = vec![HierarchyOrderExprId::default(); classes];
        for class in (0..classes).rev() {
            let known = bases[class]
                .iter()
                .enumerate()
                .flat_map(|(ordinal, &base)| {
                    let listed = open(class, ordinal).unwrap_or_else(|| vec![base]);
                    listed.into_iter().map(move |base| (ordinal, base))
                })
                .map(|(ordinal, base)| HierarchyOrderedBase {
                    expression: expressions[base],
                    reference: id(base),
                    kind: None,
                    ordinal: ordinal as u32,
                })
                .collect();
            expressions[class] =
                arena
                    .order
                    .owner(id(class), known, HierarchyProvenanceId::default(), false);
            for ordinal in 0..bases[class].len() {
                if let Some(candidates) = open(class, ordinal) {
                    arena.order.open_base(expressions[class], ordinal as u32);
                    if !candidates.is_empty() {
                        arena.order.lists_candidates(expressions[class]);
                    }
                }
            }
        }
        let run = |start_after: Option<usize>| {
            let view = HierarchyProvenanceView::new(&arena);
            let mut state = HierarchyOrderState::new(
                HierarchyOrderRequest {
                    policy: &crate::resolution::python_hierarchy_policy::PYTHON_C3,
                    start_after: start_after.map(id),
                },
                view,
            );
            state.root(expressions[0], id(0));
            state
                .poll(
                    &arena.order,
                    view,
                    id(0),
                    usize::MAX,
                    &mut || true,
                    &mut || false,
                )
                .unwrap()
                .unwrap()
        };
        let class_of = |owner| (0..classes).find(|&class| id(class) == owner).unwrap();

        let outcome = run(None);
        // The known classes alone can conflict where the real ones do not.
        // Such an order stays unfinished and claims nothing.
        if outcome.coverage == HierarchyOrderCoverage::Unfinished {
            return Vec::new();
        }
        let exact = outcome
            .owners
            .iter()
            .take_while(|owner| owner.exact)
            .map(|owner| class_of(owner.owner))
            .collect::<Vec<_>>();
        assert!(
            outcome.owners[exact.len()..]
                .iter()
                .all(|owner| !owner.exact)
        );
        assert_eq!(&exact[..], &real[..exact.len()]);
        assert_eq!(exact[0], 0, "a class is first in its own order");
        if outcome.coverage == HierarchyOrderCoverage::Closed {
            assert_eq!(exact, real);
        }

        let after = run(Some(cursor));
        if after
            .cursor_scope
            .is_some_and(|scope| !scope.roots.is_empty())
        {
            let place = |class| real.iter().position(|&other| other == class);
            for owner in &outcome.owners {
                let class = class_of(owner.owner);
                let listed = after.owners.iter().any(|after| after.owner == owner.owner);
                // A listed candidate need not be a real ancestor.
                if place(class).is_some() {
                    assert_eq!(listed, place(class) > place(cursor));
                }
            }
        }
        exact
    }

    #[test]
    fn an_open_base_can_hide_a_declared_base_behind_an_earlier_free_head() {
        // Class 0 declares 2, 1 and 5. After them, 5 heads the sequence of 2 and
        // is the next declared base, but 1 still offers 3, and 3's unresolved
        // base 4 inherits 5. So the real order takes 3 first.
        let bases = [vec![2, 1, 5], vec![3], vec![5], vec![4], vec![5], vec![]];
        let real = reference_c3(&bases, 0).unwrap();
        assert_eq!(real, [0, 2, 1, 3, 4, 5]);
        let exact = check_exact_owners(&bases, |class, _| (class == 3).then(Vec::new), &real, 0);
        assert_eq!(exact, [0, 2, 1]);
    }

    #[test]
    fn a_base_written_before_the_open_one_keeps_its_place() {
        // Class 3 is unresolved and could inherit 1 or 2, but not legally.
        let bases = [vec![1, 2, 3], vec![], vec![], vec![4], vec![]];
        let real = reference_c3(&bases, 0).unwrap();
        let exact = check_exact_owners(
            &bases,
            |class, ordinal| ((class, ordinal) == (0, 2)).then(Vec::new),
            &real,
            0,
        );
        assert_eq!(exact, [0, 1, 2]);
    }

    #[test]
    fn shared_object_is_blocked_by_a_later_base_with_an_unresolved_base() {
        // Class 5 is object. After 1, it waits for 2, whatever 2's base 4 is.
        let bases = [vec![1, 2], vec![5], vec![3, 4], vec![5], vec![5], vec![]];
        let real = reference_c3(&bases, 0).unwrap();
        let open = |class, ordinal| ((class, ordinal) == (2, 1)).then(Vec::new);
        assert_eq!(check_exact_owners(&bases, open, &real, 2), [0, 1, 2, 3]);
    }

    #[test]
    fn a_skipped_head_does_not_make_the_next_one_inexact() {
        // After 1 and 2, the merge skips 4, which 3 inherits, and takes 5 from
        // the sequence of 2. The unresolved base 6 of 2 comes after 5.
        let bases = [
            vec![1, 2, 3],
            vec![4],
            vec![5, 6],
            vec![4],
            vec![],
            vec![],
            vec![],
        ];
        let real = reference_c3(&bases, 0).unwrap();
        assert_eq!(real, [0, 1, 2, 5, 6, 3, 4]);
        let open = |class, ordinal| ((class, ordinal) == (2, 1)).then(Vec::new);
        assert_eq!(check_exact_owners(&bases, open, &real, 5), [0, 1, 2, 5]);
    }

    #[test]
    fn a_candidate_that_is_not_the_base_cannot_make_a_later_owner_exact() {
        // Class 0 declares 1 and 2, and 1 inherits 4. The base of 2 lists 3,
        // which inherits 4, and 5. If it is 5, then 4 comes before 2.
        let bases = [vec![1, 2], vec![4], vec![5], vec![4], vec![], vec![]];
        let real = reference_c3(&bases, 0).unwrap();
        assert_eq!(real, [0, 1, 4, 2, 5]);
        let open = |class, _| (class == 2).then(|| vec![3, 5]);
        assert_eq!(check_exact_owners(&bases, open, &real, 2), [0, 1]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 4096,
            // About one random hierarchy in five is illegal.
            max_global_rejects: 8192,
            ..Default::default()
        })]
        /// Hide some classes of a legal hierarchy, leave some written bases
        /// unresolved, and list wrong candidates for some of those.
        #[test]
        fn exact_owners_start_the_real_c3_order_whatever_the_hidden_bases_are(
            picks in proptest::collection::vec(
                (
                    proptest::collection::vec(0_usize..64, 0..4),
                    0_u8..4,
                    0_usize..12,
                    proptest::collection::vec(0_usize..64, 0..3),
                ),
                2..9,
            ),
            has_object in proptest::bool::ANY,
            cursor in 0_usize..8,
        ) {
            let classes = picks.len();
            // Each class picks bases among the classes after it; class 0 is the root.
            let bases = picks
                .iter()
                .enumerate()
                .map(|(class, (raw, ..))| {
                    let mut chosen = Vec::new();
                    for pick in raw {
                        if class + 1 < classes {
                            let base = class + 1 + pick % (classes - class - 1);
                            if !chosen.contains(&base) {
                                chosen.push(base);
                            }
                        }
                    }
                    if has_object && chosen.is_empty() && class + 1 < classes {
                        chosen.push(classes - 1);
                    }
                    chosen
                })
                .collect::<Vec<_>>();
            let hidden = |class: usize| class != 0 && picks[class].1 == 0;
            let open = |class: usize, ordinal: usize| {
                let unresolved = hidden(bases[class][ordinal]) || picks[class].2 == ordinal;
                unresolved.then(|| {
                    let mut candidates = picks[class]
                        .3
                        .iter()
                        .map(|pick| class + 1 + pick % (classes - class - 1))
                        .filter(|&candidate| !hidden(candidate))
                        .collect::<Vec<_>>();
                    candidates.dedup();
                    candidates
                })
            };
            let real = reference_c3(&bases, 0);
            proptest::prop_assume!(real.is_some());
            check_exact_owners(&bases, open, &real.unwrap(), cursor % classes);
        }
    }
}
