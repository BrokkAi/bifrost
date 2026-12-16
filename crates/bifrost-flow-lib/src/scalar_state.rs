//! Procedure-local finite scalar refinement over normalized semantic IR.
//!
//! The derivation deliberately consumes only semantic values, effects, guard
//! facts, and CFG edges. It never reparses source text. The iterative worklist
//! makes loops stack safe, and explicit widening at a documented per-point
//! join limit makes the integer lattice finite, so every procedure converges.

use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;
use brokk_bifrost_analysis::analyzer::java_integral_parameter::{
    JavaIntegralDomain, JavaScalarType, java_scalar_binding_types,
};
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::ProcedureFeasibility;
use brokk_bifrost_analysis::analyzer::semantic::{
    BindingOriginIndex, CallSiteId, CaptureMode, CaptureSource, ControlContinuation, ControlEdgeId,
    GuardFact, GuardPredicate, IntegerComparison, MemoryLocationKind, ProcedureHandle, ProcedureId,
    ProcedureSemantics, ProgramPointId, SemanticCapability, SemanticEffect, SemanticGapImpact,
    SemanticGapSubject, SemanticValueKind, TransferKind, TransferOperation, ValueFlowKind, ValueId,
    ValuePreservation, ValueTransfer,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::cancellation::{
    CancellationToken, is_cancelled_at_checkpoint, optional_is_cancelled,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::VecDeque;
use std::sync::Arc;

pub use brokk_bifrost_flow_api::scalar_state::*;

/// How many times one program point may join an incoming predecessor state
/// before its integer facts widen instead.
///
/// The mathematical integer domain has no finite bounds, so a counting loop
/// would otherwise grow its interval by one value per iteration and never
/// reach a fixed point. This is the documented per-point limit: a loop that
/// settles within it keeps exact bounds, and a longer one widens and says so
/// by losing the bound. It also caps a join of many distinct constants, such
/// as a wide switch, at the same place.
const POINT_JOIN_WIDENING_LIMIT: usize = 16;

#[cfg(test)]
thread_local! {
    static SCALAR_TEST_CANCEL: std::cell::RefCell<Option<(&'static str, usize, CancellationToken)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn scalar_test_cancel(stage: &'static str) {
    SCALAR_TEST_CANCEL.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some((wanted, remaining, _)) = slot.as_mut()
            && *wanted == stage
        {
            *remaining -= 1;
            if *remaining == 0 {
                let (_, _, token) = slot.take().unwrap();
                token.cancel();
            }
        }
    });
}

fn scalar_checkpoint(cancellation: Option<&CancellationToken>, step: &mut usize) -> bool {
    let cancelled = is_cancelled_at_checkpoint(cancellation, *step);
    *step = step.wrapping_add(1);
    cancelled
}

// Binding-origin lookup is an external graph traversal. Keep it as one
// helper call between unconditional cancellation observations.
fn checked_binding_origin(
    origins: &BindingOriginIndex,
    value: ValueId,
    cancellation: Option<&CancellationToken>,
) -> Option<Option<ValueId>> {
    if optional_is_cancelled(cancellation) {
        return None;
    }
    let result = origins.unique_binding_origin(value);
    if optional_is_cancelled(cancellation) {
        return None;
    }
    Some(result)
}

const SCALAR_LEAF_WIDTH: usize = 16;
const SCALAR_BRANCH_WIDTH: usize = 32;

#[derive(Debug, Clone)]
enum ScalarNode {
    Leaf(Box<[ScalarFact]>),
    Branch(Box<[Arc<ScalarNode>]>),
}

#[derive(Debug, Clone)]
struct ScalarState {
    root: Arc<ScalarNode>,
    len: usize,
    height: usize,
    /// Whether forgetting stated truthiness is ever needed, so
    /// `truthiness_slots` is maintained.
    tracks_truthiness: bool,
    /// Sorted indices that may hold `Truthy` or `Falsy`: a superset of
    /// those that do, so forgetting stated truthiness visits only them.
    /// Shared between snapshots until one of them changes it.
    truthiness_slots: Arc<Vec<usize>>,
}

fn states_truthiness(fact: ScalarFact) -> bool {
    matches!(fact, ScalarFact::Truthy | ScalarFact::Falsy)
}

impl ScalarState {
    fn from_vec(facts: Vec<ScalarFact>, tracks_truthiness: bool) -> Self {
        let len = facts.len();
        let truthiness_slots = Arc::new(
            facts
                .iter()
                .enumerate()
                .filter(|&(_, &fact)| tracks_truthiness && states_truthiness(fact))
                .map(|(index, _)| index)
                .collect(),
        );
        let mut nodes: Vec<_> = facts
            .chunks(SCALAR_LEAF_WIDTH)
            .map(|chunk| Arc::new(ScalarNode::Leaf(chunk.into())))
            .collect();
        if nodes.is_empty() {
            nodes.push(Arc::new(ScalarNode::Leaf(Box::new([]))));
        }
        let mut height = 0_usize;
        while nodes.len() > 1 {
            nodes = nodes
                .chunks(SCALAR_BRANCH_WIDTH)
                .map(|chunk| Arc::new(ScalarNode::Branch(chunk.into())))
                .collect();
            height += 1;
        }
        assert!(
            SCALAR_BRANCH_WIDTH
                .checked_pow(height.saturating_sub(1) as u32)
                .and_then(|branches| SCALAR_LEAF_WIDTH.checked_mul(branches))
                .is_some(),
            "scalar tree branch span fits usize"
        );
        Self {
            root: nodes.pop().unwrap(),
            len,
            height,
            tracks_truthiness,
            truthiness_slots,
        }
    }

    fn get(&self, index: usize) -> Option<ScalarFact> {
        (index < self.len).then(|| self[index])
    }

    fn set(&mut self, index: usize, fact: ScalarFact) {
        assert!(index < self.len);
        if self[index] == fact {
            return;
        }
        if self.tracks_truthiness
            && states_truthiness(fact)
            && let Err(position) = self.truthiness_slots.binary_search(&index)
        {
            Arc::make_mut(&mut self.truthiness_slots).insert(position, index);
        }
        let mut span =
            SCALAR_LEAF_WIDTH * SCALAR_BRANCH_WIDTH.pow(self.height.saturating_sub(1) as u32);
        let mut node = &mut self.root;
        for _ in 0..self.height {
            let ScalarNode::Branch(children) = Arc::make_mut(node) else {
                unreachable!()
            };
            node = &mut children[index / span % SCALAR_BRANCH_WIDTH];
            span /= SCALAR_BRANCH_WIDTH;
        }
        let ScalarNode::Leaf(facts) = Arc::make_mut(node) else {
            unreachable!()
        };
        facts[index % SCALAR_LEAF_WIDTH] = fact;
    }

    /// Replace every `Truthy` and `Falsy` fact with `Unknown`.
    fn forget_truthiness(&mut self) {
        if self.truthiness_slots.is_empty() {
            return;
        }
        let slots = std::mem::take(&mut self.truthiness_slots);
        for &index in slots.iter() {
            if states_truthiness(self[index]) {
                self.set(index, ScalarFact::Unknown);
            }
        }
    }

    fn merge(&mut self, incoming: &Self, step: fn(ScalarFact, ScalarFact) -> ScalarFact) -> bool {
        assert_eq!(self.len, incoming.len);
        if !incoming.truthiness_slots.is_empty()
            && !Arc::ptr_eq(&self.truthiness_slots, &incoming.truthiness_slots)
        {
            let slots = Arc::make_mut(&mut self.truthiness_slots);
            slots.extend_from_slice(&incoming.truthiness_slots);
            slots.sort_unstable();
            slots.dedup();
        }
        fn merge_node(
            dst: &mut Arc<ScalarNode>,
            src: &Arc<ScalarNode>,
            step: fn(ScalarFact, ScalarFact) -> ScalarFact,
        ) -> bool {
            // Join and widen are idempotent: step(a, a) == a. That makes this
            // pointer shortcut and the unchanged-state equality fast path exact.
            if Arc::ptr_eq(dst, src) {
                return false;
            }
            match (&**dst, &**src) {
                (ScalarNode::Leaf(left), ScalarNode::Leaf(right)) => {
                    let changed = left
                        .iter()
                        .zip(right.iter())
                        .any(|(&a, &b)| step(a, b) != a);
                    if changed {
                        let ScalarNode::Leaf(left) = Arc::make_mut(dst) else {
                            unreachable!()
                        };
                        for (a, &b) in left.iter_mut().zip(right.iter()) {
                            *a = step(*a, b);
                        }
                    }
                    changed
                }
                (ScalarNode::Branch(left), ScalarNode::Branch(right)) => {
                    let changed = left
                        .iter()
                        .zip(right.iter())
                        .any(|(a, b)| !Arc::ptr_eq(a, b));
                    if !changed {
                        return false;
                    }
                    let ScalarNode::Branch(left) = Arc::make_mut(dst) else {
                        unreachable!()
                    };
                    left.iter_mut()
                        .zip(right.iter())
                        .fold(false, |changed, (a, b)| merge_node(a, b, step) | changed)
                }
                _ => unreachable!(),
            }
        }
        merge_node(&mut self.root, &incoming.root, step)
    }
}

impl std::ops::Index<usize> for ScalarState {
    type Output = ScalarFact;
    fn index(&self, index: usize) -> &Self::Output {
        assert!(index < self.len);
        let mut node = &*self.root;
        let mut span =
            SCALAR_LEAF_WIDTH * SCALAR_BRANCH_WIDTH.pow(self.height.saturating_sub(1) as u32);
        for _ in 0..self.height {
            let ScalarNode::Branch(children) = node else {
                unreachable!()
            };
            node = &children[index / span % SCALAR_BRANCH_WIDTH];
            span /= SCALAR_BRANCH_WIDTH;
        }
        let ScalarNode::Leaf(facts) = node else {
            unreachable!()
        };
        &facts[index % SCALAR_LEAF_WIDTH]
    }
}

impl PartialEq for ScalarState {
    fn eq(&self, other: &Self) -> bool {
        fn equal(a: &Arc<ScalarNode>, b: &Arc<ScalarNode>) -> bool {
            if Arc::ptr_eq(a, b) {
                return true;
            }
            match (&**a, &**b) {
                (ScalarNode::Leaf(a), ScalarNode::Leaf(b)) => a == b,
                (ScalarNode::Branch(a), ScalarNode::Branch(b)) => {
                    a.iter().zip(b.iter()).all(|(a, b)| equal(a, b))
                }
                _ => false,
            }
        }
        self.len == other.len && equal(&self.root, &other.root)
    }
}
impl Eq for ScalarState {}

/// A complete procedure-local scalar solution. Point states describe values
/// after the ordered effects at that point have executed.
#[derive(Debug, Clone)]
pub struct ScalarStateDerivation {
    procedure: ProcedureId,
    states: Box<[Option<ScalarState>]>,
    feasible_edges: HashSet<ControlEdgeId>,
    /// Per guard, the value whose fact its refinement reads and narrows.
    guard_operands: Box<[Option<GuardOperand>]>,
}

/// One exact caller-supplied scalar fact at procedure entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScalarEntryFact {
    pub target: ValueId,
    pub fact: ScalarFact,
}

/// Java's declared numeric types for one procedure: full-domain entry facts
/// for its primitive numeric formal parameters and a binding type for every
/// primitive or boxed numeric formal and local, so each write takes the
/// declared type.
#[derive(Debug, Clone)]
pub struct ScalarSeeds {
    pub entry_facts: Vec<ScalarEntryFact>,
    pub typing: ScalarTyping,
}

/// Derive [`ScalarSeeds`] from declarations. The source tree must be
/// acquired from the same analyzer snapshot as `procedure`; unsupported
/// declaration shapes have no seed and stay untyped and unknown.
pub fn java_scalar_seeds(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
) -> ScalarSeeds {
    let semantics = procedure.semantics();
    let mut entry_facts = Vec::new();
    let mut bindings = Vec::new();
    for binding in java_scalar_binding_types(procedure, prepared) {
        let target = binding.value;
        let (binding_type, entry) = match binding.scalar_type {
            JavaScalarType::Integral(primitive) => {
                let domain = match primitive {
                    JavaIntegralDomain::Signed(bits) => ScalarIntegerDomain::signed(bits),
                    JavaIntegralDomain::Unsigned(bits) => ScalarIntegerDomain::unsigned(bits),
                };
                let (lower, upper) = domain
                    .finite_bounds()
                    .expect("Java primitive integral domains are finite");
                (
                    ScalarBindingType::MachineInteger(domain),
                    ScalarFact::Integer(ScalarIntegerInterval::new(lower, upper, domain)),
                )
            }
            JavaScalarType::Float => (
                ScalarBindingType::Binary32,
                ScalarFact::Float(ScalarFloatRange::any()),
            ),
            JavaScalarType::Double => (
                ScalarBindingType::Binary64,
                ScalarFact::Float(ScalarFloatRange::any()),
            ),
            JavaScalarType::Boolean => (ScalarBindingType::Boolean, ScalarFact::EitherBoolean),
        };
        bindings.push((target, binding_type));
        // A boxed formal may be `null`, so only a primitive one starts in
        // its full domain.
        if !binding.boxed
            && semantics
                .value(target)
                .is_some_and(|value| matches!(value.kind, SemanticValueKind::Parameter { .. }))
        {
            entry_facts.push(ScalarEntryFact {
                target,
                fact: entry,
            });
        }
    }
    ScalarSeeds {
        entry_facts,
        typing: ScalarTyping::with_bindings(bindings),
    }
}

/// Derive [`ScalarSeeds`] from the declared types of a procedure's bindings
/// (see `brokk_bifrost_analysis::analyzer::declared_scalar`). A binding whose
/// initializer is an unsuffixed integer literal keeps an exact value that
/// every integer type can represent even though its width and signedness are
/// inferred from later uses. Every binding without an entry keeps no numeric
/// fact, because its integer width is unknown. A typed formal starts in its
/// full domain: the producer does not box a value of a type that has an
/// entry.
pub fn declared_scalar_seeds(
    procedure: &ProcedureHandle,
    declared: Vec<(ValueId, DeclaredScalarType)>,
) -> ScalarSeeds {
    let semantics = procedure.semantics();
    let mut entry_facts = Vec::new();
    let mut bindings = Vec::new();
    for (target, scalar_type) in declared {
        let binding_type = match scalar_type {
            DeclaredScalarType::UnknownInteger => ScalarBindingType::InferredInteger,
            DeclaredScalarType::Signed(bits) => {
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::signed(bits))
            }
            DeclaredScalarType::Unsigned(bits) => {
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::unsigned(bits))
            }
            DeclaredScalarType::Boolean => ScalarBindingType::Boolean,
        };
        bindings.push((target, binding_type));
        if semantics
            .value(target)
            .is_some_and(|value| matches!(value.kind, SemanticValueKind::Parameter { .. }))
        {
            entry_facts.push(ScalarEntryFact {
                target,
                fact: binding_type
                    .static_domain()
                    .expect("a typed formal has a static domain"),
            });
        }
    }
    ScalarSeeds {
        entry_facts,
        typing: ScalarTyping::with_bindings(bindings)
            .with_default(ScalarBindingType::UnknownNumeric),
    }
}

/// One outcome-sensitive scalar mutation applied while traversing a CFG edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScalarEdgeWrite {
    pub edge: ControlEdgeId,
    pub target: ValueId,
    pub fact: ScalarFact,
}

/// Exact call-side mutation facts supplied by a model-aware consumer.
///
/// Calls absent from `modeled_address_calls` conservatively invalidate each
/// local whose address is passed directly. A present call has complete
/// mutation coverage; its outcome-specific changes are represented by
/// `edge_writes`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScalarCallEffects<'a> {
    pub modeled_address_calls: &'a [CallSiteId],
    /// Query-proven receiver preparation passes the pointer value, never the
    /// pointer variable's place. Unknown member selections remain writers.
    pub reference_receiver_calls: &'a [CallSiteId],
    pub edge_writes: &'a [ScalarEdgeWrite],
    /// CFG edges whose execution is disproved by an exact call model, such as
    /// the normal continuation of a terminating procedure.
    pub infeasible_edges: &'a [ControlEdgeId],
}

impl ScalarStateDerivation {
    pub fn derive(procedure: &ProcedureHandle) -> Self {
        Self::derive_with_entry_facts(procedure, ScalarCallEffects::default(), &[])
    }

    pub fn derive_with_call_effects(
        procedure: &ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
    ) -> Self {
        Self::derive_with_entry_facts(procedure, call_effects, &[])
    }

    pub fn try_derive_with_call_effects(
        procedure: &ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Self> {
        Self::try_derive_typed(
            procedure,
            call_effects,
            &[],
            &ScalarTyping::default(),
            cancellation,
        )
    }

    pub fn derive_with_entry_facts(
        procedure: &ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
        entry_facts: &[ScalarEntryFact],
    ) -> Self {
        Self::derive_typed(
            procedure,
            call_effects,
            entry_facts,
            &ScalarTyping::default(),
        )
    }

    /// Derive with numeric binding types: every write to a typed binding
    /// takes its declared representation, and a value it cannot represent
    /// exactly becomes unknown.
    pub fn derive_typed(
        procedure: &ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
        entry_facts: &[ScalarEntryFact],
        typing: &ScalarTyping,
    ) -> Self {
        Self::try_derive_typed(procedure, call_effects, entry_facts, typing, None)
            .expect("uncancelled scalar state derivation completes")
    }

    pub fn try_derive_typed(
        procedure: &ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
        entry_facts: &[ScalarEntryFact],
        typing: &ScalarTyping,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Self> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let mut step = 0_usize;
        let semantics = procedure.semantics();
        let value_count = semantics.values().len();
        let point_count = semantics.points().len();
        let transfer_context =
            ScalarTransferContext::try_new(procedure, call_effects, typing, cancellation)?;
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut states = vec![None::<ScalarState>; point_count];
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut incoming = vec![None::<ScalarState>; point_count];
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut entry = vec![ScalarFact::Unreachable; value_count];
        if optional_is_cancelled(cancellation) {
            return None;
        }
        for value in semantics.values() {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            entry[value.id.index()] = match value.kind {
                SemanticValueKind::Parameter { .. } => ScalarFact::Unconstrained,
                SemanticValueKind::Receiver { .. } => ScalarFact::Unknown,
                _ => intrinsic_fact(semantics, value.id),
            };
        }
        let mut seeded = HashSet::default();
        for seed in entry_facts {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            let value = semantics
                .value(seed.target)
                .expect("scalar entry fact belongs to its procedure");
            assert!(
                matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                ),
                "scalar entry facts target only parameters or receivers"
            );
            assert!(
                seeded.insert(seed.target),
                "one scalar entry fact exists per formal"
            );
            entry[seed.target.index()] = seed.fact;
        }
        incoming[semantics.entry_point().index()] = Some(ScalarState::from_vec(
            entry,
            transfer_context.truth_tests == TruthTests::MutableContainers,
        ));

        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let GuardRefinements {
            by_edge: guards_by_edge,
            operands: guard_operands,
        } = guards_by_edge(
            procedure,
            &transfer_context.binding_origins,
            typing,
            cancellation,
        )?;
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let feasibility = ProcedureFeasibility::new(semantics);
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut pending = VecDeque::from([semantics.entry_point()]);
        let mut queued = HashSet::default();
        let mut feasible_edges = HashSet::default();
        queued.insert(semantics.entry_point());
        let mut joins = vec![0_usize; point_count];
        let mut updates = 0_usize;
        while let Some(point) = pending.pop_front() {
            #[cfg(test)]
            scalar_test_cancel("worklist");
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            queued.remove(&point);
            let Some(mut state) = incoming[point.index()].clone() else {
                continue;
            };
            transfer_point(&transfer_context, point, &mut state);
            if states[point.index()].as_ref() == Some(&state) {
                continue;
            }
            states[point.index()] = Some(state.clone());

            for (edge_id, edge) in semantics.successor_edges(point) {
                if scalar_checkpoint(cancellation, &mut step) {
                    return None;
                }
                let Some(successor) = edge_successor_state(
                    &transfer_context,
                    call_effects,
                    &feasibility,
                    &guards_by_edge,
                    edge_id,
                    &state,
                ) else {
                    if optional_is_cancelled(cancellation) {
                        return None;
                    }
                    continue;
                };
                feasible_edges.insert(edge_id);
                let target = edge.target_point.index();
                joins[target] = joins[target].saturating_add(1);
                let changed = if joins[target] > POINT_JOIN_WIDENING_LIMIT {
                    widen_into(&mut incoming[target], &successor)
                } else {
                    join_into(&mut incoming[target], &successor)
                };
                if changed && queued.insert(edge.target_point) {
                    pending.push_back(edge.target_point);
                }
            }
            updates = updates.saturating_add(1);
            debug_assert!(
                updates
                    <= point_count
                        .saturating_mul(value_count.saturating_add(1))
                        .saturating_mul(16),
                "finite scalar worklist exceeded its lattice-derived update bound"
            );
        }

        Some(Self {
            procedure: procedure.id(),
            states: states.into_boxed_slice(),
            feasible_edges,
            guard_operands,
        })
    }

    pub const fn procedure(&self) -> ProcedureId {
        self.procedure
    }

    #[cfg(test)]
    fn distinct_leaf_count(&self) -> usize {
        fn visit(node: &Arc<ScalarNode>, seen: &mut HashSet<usize>) {
            match &**node {
                ScalarNode::Leaf(_) => {
                    seen.insert(Arc::as_ptr(node) as usize);
                }
                ScalarNode::Branch(children) => {
                    for child in children {
                        visit(child, seen);
                    }
                }
            }
        }
        let mut seen = HashSet::default();
        for state in self.states.iter().flatten() {
            visit(&state.root, &mut seen);
        }
        seen.len()
    }

    pub fn fact_at(&self, point: ProgramPointId, value: ValueId) -> ScalarFact {
        self.states
            .get(point.index())
            .and_then(Option::as_ref)
            .and_then(|state| state.get(value.index()))
            .unwrap_or(ScalarFact::Unreachable)
    }

    pub fn is_reachable(&self, point: ProgramPointId) -> bool {
        self.states.get(point.index()).is_some_and(Option::is_some)
    }

    pub fn edge_is_feasible(&self, edge: ControlEdgeId) -> bool {
        self.feasible_edges.contains(&edge)
    }

    /// The fact a guard's refinement reads at its decision point: the fact of
    /// the binding its operand reads, or of the operand itself when no unique
    /// binding exists. `None` when the guard has no operand or its decision
    /// point is unreachable. Pair it with [`guard_decides`].
    pub fn guard_operand_fact(
        &self,
        procedure: &ProcedureHandle,
        guard: &GuardFact,
    ) -> Option<ScalarFact> {
        assert_eq!(
            procedure.id(),
            self.procedure,
            "guard belongs to the derived procedure"
        );
        let operand = self.guard_operands[guard.id.index()]?;
        let state = self.states[guard.point.index()].as_ref()?;
        Some(operand.fact(fact_of(procedure.semantics(), state, operand.binding)))
    }
}

/// Point visits one [`ScalarNilOrigins::guarantees`] query may spend before it
/// stops looking and answers `false`.
pub const NIL_ORIGIN_WORK_LIMIT: usize = 1 << 14;

/// Whether a nil fact proved on one path guarantees that a later operation
/// reads nil, answered against one completed [`ScalarStateDerivation`].
///
/// A joined `MaybeNil` fact says only that some CFG path carries a proven
/// nil. That path is real only if every branch it takes after the nil was
/// proved is feasible together with the nil, and the derivation does not
/// correlate unrelated conditions with the nil value. An origin is the nil
/// arm of the program's own nil test of the subject's binding: the test is
/// the program's evidence that the arm runs. A nil assignment is not an
/// origin, because nothing but the undecided branches leading to it says it
/// executes. An origin guarantees a target when every path leaving it is
/// acyclic, ends at the target rather than at an exit, and still holds a nil
/// subject there. Branches along the way are then irrelevant: each of their
/// arms reaches the target.
pub struct ScalarNilOrigins<'a> {
    derivation: &'a ScalarStateDerivation,
    call_effects: ScalarCallEffects<'a>,
    context: ScalarTransferContext<'a, 'a>,
    guards_by_edge: HashMap<ControlEdgeId, Vec<EdgeRefinement>>,
    feasibility: ProcedureFeasibility,
    /// The implicit edge from each call to its exceptional continuation. A
    /// callee may panic or throw anywhere; that possibility does not make
    /// the normal path after the call conditional.
    implicit_exceptional_edges: HashSet<ControlEdgeId>,
    /// Per binding, the edges on which a nil test of it proves it nil.
    nil_test_edges: HashMap<ValueId, Vec<ControlEdgeId>>,
}

impl ScalarStateDerivation {
    /// Prepare nil-origin queries. `call_effects` and `typing` must be the
    /// inputs this derivation was computed from.
    pub fn nil_origins<'a>(
        &'a self,
        procedure: &'a ProcedureHandle,
        call_effects: ScalarCallEffects<'a>,
        typing: &'a ScalarTyping,
    ) -> ScalarNilOrigins<'a> {
        self.try_nil_origins(procedure, call_effects, typing, None)
            .expect("uncancelled nil-origin setup completes")
    }

    pub fn try_nil_origins<'a>(
        &'a self,
        procedure: &'a ProcedureHandle,
        call_effects: ScalarCallEffects<'a>,
        typing: &'a ScalarTyping,
        cancellation: Option<&CancellationToken>,
    ) -> Option<ScalarNilOrigins<'a>> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        assert_eq!(
            procedure.id(),
            self.procedure,
            "nil origins query the derived procedure"
        );
        let mut step = 0_usize;
        let semantics = procedure.semantics();
        let mut implicit_exceptional_edges = HashSet::default();
        for call in semantics.call_sites() {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            if let ControlContinuation::Target(exceptional) = call.exceptional_continuation {
                for (id, edge) in semantics.successor_edges(call.point) {
                    if scalar_checkpoint(cancellation, &mut step) {
                        return None;
                    }
                    if edge.target_point == exceptional {
                        implicit_exceptional_edges.insert(id);
                    }
                }
            }
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let context =
            ScalarTransferContext::try_new(procedure, call_effects, typing, cancellation)?;
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let guards_by_edge =
            guards_by_edge(procedure, &context.binding_origins, typing, cancellation)?.by_edge;
        let mut nil_test_edges = HashMap::<ValueId, Vec<ControlEdgeId>>::default();
        for (&edge, refinements) in &guards_by_edge {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            for refinement in refinements {
                if scalar_checkpoint(cancellation, &mut step) {
                    return None;
                }
                if let GuardPredicate::NullComparison { null_on_true } = refinement.predicate
                    && refinement.truth == null_on_true
                {
                    nil_test_edges
                        .entry(refinement.guard.binding)
                        .or_default()
                        .push(edge);
                }
            }
        }
        for edges in nil_test_edges.values_mut() {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            if optional_is_cancelled(cancellation) {
                return None;
            }
            edges.sort_unstable();
            if optional_is_cancelled(cancellation) {
                return None;
            }
            edges.dedup();
            if optional_is_cancelled(cancellation) {
                return None;
            }
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let feasibility = ProcedureFeasibility::new(semantics);
        if optional_is_cancelled(cancellation) {
            return None;
        }
        Some(ScalarNilOrigins {
            derivation: self,
            call_effects,
            context,
            guards_by_edge,
            feasibility,
            implicit_exceptional_edges,
            nil_test_edges,
        })
    }
}

impl ScalarNilOrigins<'_> {
    /// Whether some nil test of `subject`'s binding, or of a binding copied
    /// into it, guarantees that `subject` is nil after `target` executes. `false` is the safe answer: it also
    /// covers loops, exits, and an exhausted `work` budget.
    pub fn guarantees(&self, subject: ValueId, target: ProgramPointId, work: &mut usize) -> bool {
        self.try_guarantees(subject, target, work, None)
            .expect("uncancellable nil-origin guarantees cannot cancel")
    }

    pub fn try_guarantees(
        &self,
        subject: ValueId,
        target: ProgramPointId,
        work: &mut usize,
        cancellation: Option<&CancellationToken>,
    ) -> Option<bool> {
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut step = 0_usize;
        let semantics = self.context.procedure.semantics();
        let binding = checked_binding_origin(&self.context.binding_origins, subject, cancellation)?
            .unwrap_or(subject);
        // A nil test of a binding whose value is copied into the subject's
        // binding is the same evidence: `if p == nil { .. }; q := p; *q`.
        let mut copied_from = vec![binding];
        let mut seen = HashSet::from_iter([binding]);
        let mut pending = vec![binding];
        while let Some(target) = pending.pop() {
            #[cfg(test)]
            scalar_test_cancel("guarantees");
            if is_cancelled_at_checkpoint(cancellation, step) {
                return None;
            }
            step = step.wrapping_add(1);
            for value in self.context.binding_origins.value_predecessors(target) {
                if is_cancelled_at_checkpoint(cancellation, step) {
                    return None;
                }
                step = step.wrapping_add(1);
                let Some(remaining) = work.checked_sub(1) else {
                    return Some(false);
                };
                *work = remaining;
                if let Some(source) =
                    checked_binding_origin(&self.context.binding_origins, value, cancellation)?
                    && seen.insert(source)
                {
                    copied_from.push(source);
                    pending.push(source);
                }
            }
        }
        let mut edges = Vec::new();
        for binding in &copied_from {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            if let Some(found) = self.nil_test_edges.get(binding) {
                for edge in found {
                    if scalar_checkpoint(cancellation, &mut step) {
                        return None;
                    }
                    edges.push(*edge);
                }
            }
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        edges.sort_unstable();
        if optional_is_cancelled(cancellation) {
            return None;
        }
        edges.dedup();
        if optional_is_cancelled(cancellation) {
            return None;
        }
        for edge in edges {
            if is_cancelled_at_checkpoint(cancellation, step) {
                return None;
            }
            step = step.wrapping_add(1);
            let Some(remaining) = work.checked_sub(1) else {
                return Some(false);
            };
            *work = remaining;
            if !self.traversable(edge) {
                continue;
            }
            let control = semantics
                .control_edge(edge)
                .expect("a guard edge belongs to its procedure");
            let Some(state) = self.derivation.states[control.source_point.index()].as_ref() else {
                continue;
            };
            let Some(incoming) = self.successor_state(edge, state) else {
                if optional_is_cancelled(cancellation) {
                    return None;
                }
                continue;
            };
            let mut any_nil = false;
            for binding in &copied_from {
                if scalar_checkpoint(cancellation, &mut step) {
                    return None;
                }
                if incoming[binding.index()] == ScalarFact::Nil {
                    any_nil = true;
                    break;
                }
            }
            if !any_nil {
                continue;
            }
            match self.nil_reaches(
                control.target_point,
                incoming,
                subject,
                target,
                work,
                cancellation,
            ) {
                Some(true) => return Some(true),
                Some(false) => {}
                None if optional_is_cancelled(cancellation) => return None,
                None => return Some(false),
            }
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        Some(false)
    }

    fn traversable(&self, edge: ControlEdgeId) -> bool {
        self.derivation.edge_is_feasible(edge) && !self.implicit_exceptional_edges.contains(&edge)
    }

    fn successor_state(&self, edge: ControlEdgeId, state: &ScalarState) -> Option<ScalarState> {
        edge_successor_state(
            &self.context,
            self.call_effects,
            &self.feasibility,
            &self.guards_by_edge,
            edge,
            state,
        )
    }

    fn successors(
        &self,
        point: ProgramPointId,
        cancellation: Option<&CancellationToken>,
        step: &mut usize,
    ) -> Option<Vec<(ControlEdgeId, ProgramPointId)>> {
        let mut result = Vec::new();
        for (edge, control) in self.context.procedure.semantics().successor_edges(point) {
            if scalar_checkpoint(cancellation, step) {
                return None;
            }
            if self.traversable(edge) {
                result.push((edge, control.target_point));
            }
        }
        Some(result)
    }

    /// Whether every path entering `start` with `incoming` reaches `target`
    /// with a nil `subject`. `None` when the work budget ran out.
    fn nil_reaches(
        &self,
        start: ProgramPointId,
        incoming: ScalarState,
        subject: ValueId,
        target: ProgramPointId,
        work: &mut usize,
        cancellation: Option<&CancellationToken>,
    ) -> Option<bool> {
        let mut step = 0_usize;
        // Order the region between `start` and `target` topologically with
        // an iterative three-color DFS. A back edge means a loop, whose
        // iteration count the scalar facts do not decide.
        let mut finished = HashMap::<ProgramPointId, bool>::default();
        let mut order = Vec::new();
        if start != target {
            let mut stack = vec![(
                start,
                self.successors(start, cancellation, &mut step)?,
                0_usize,
            )];
            finished.insert(start, false);
            while let Some(top) = stack.len().checked_sub(1) {
                if is_cancelled_at_checkpoint(cancellation, step) {
                    return None;
                }
                step = step.wrapping_add(1);
                let (point, next) = (stack[top].0, stack[top].2);
                let Some(&(_, child)) = stack[top].1.get(next) else {
                    finished.insert(point, true);
                    order.push(point);
                    stack.pop();
                    continue;
                };
                stack[top].2 += 1;
                if child == target {
                    continue;
                }
                match finished.get(&child) {
                    Some(false) => return Some(false),
                    Some(true) => continue,
                    None => {}
                }
                *work = work.checked_sub(1)?;
                finished.insert(child, false);
                stack.push((child, self.successors(child, cancellation, &mut step)?, 0));
            }
        }

        // Propagate only this origin's state through the region. A point
        // with no successor is an exit or a terminating call: a path that
        // reaches it never reaches `target`.
        let mut arriving = HashMap::<ProgramPointId, Option<ScalarState>>::default();
        arriving.insert(start, Some(incoming));
        for point in order.into_iter().rev() {
            if is_cancelled_at_checkpoint(cancellation, step) {
                return None;
            }
            step = step.wrapping_add(1);
            let Some(Some(mut state)) = arriving.remove(&point) else {
                continue;
            };
            *work = work.checked_sub(1)?;
            transfer_point(&self.context, point, &mut state);
            let successors = self.successors(point, cancellation, &mut step)?;
            if successors.is_empty() {
                return Some(false);
            }
            for (edge, child) in successors {
                if is_cancelled_at_checkpoint(cancellation, step) {
                    return None;
                }
                step = step.wrapping_add(1);
                if let Some(next) = self.successor_state(edge, &state) {
                    join_into(arriving.entry(child).or_default(), &next);
                } else if optional_is_cancelled(cancellation) {
                    return None;
                }
            }
        }
        let Some(Some(mut state)) = arriving.remove(&target) else {
            return Some(false);
        };
        transfer_point(&self.context, target, &mut state);
        Some(state[subject.index()] == ScalarFact::Nil)
    }
}

#[derive(Debug, Clone, Copy)]
struct EdgeRefinement {
    /// The value the condition tests.
    operand: ValueId,
    guard: GuardOperand,
    predicate: GuardPredicate,
    truth: bool,
}

/// The binding one guard's refinement reads, and the values its static type
/// admits when the guard tests it as that type.
#[derive(Debug, Clone, Copy)]
struct GuardOperand {
    /// The binding the guard's operand reads, or the operand itself.
    binding: ValueId,
    static_domain: Option<ScalarFact>,
}

impl GuardOperand {
    /// The fact the guard decides on. A guard that tests its operand as its
    /// static type decides only after the operand is a value of that type:
    /// in Java an unboxing comparison or condition throws on `null` before
    /// it decides. So an otherwise unknown, unconstrained, or merely non-null
    /// operand holds a value of that type there.
    fn fact(self, current: ScalarFact) -> ScalarFact {
        match (current, self.static_domain) {
            (
                ScalarFact::Unknown | ScalarFact::Unconstrained | ScalarFact::NonNil,
                Some(domain),
            ) => domain,
            (ScalarFact::Unreachable, _) | (ScalarFact::Nil, _) => current,
            (ScalarFact::NonNil, None)
            | (ScalarFact::MaybeNil, _)
            | (ScalarFact::True, _)
            | (ScalarFact::False, _)
            | (ScalarFact::EitherBoolean, _)
            | (ScalarFact::Integer(_), _)
            | (ScalarFact::NonExactInteger, _)
            | (ScalarFact::Float(_), _)
            | (ScalarFact::Truthy, _)
            | (ScalarFact::Falsy, _)
            | (ScalarFact::Unconstrained, None)
            | (ScalarFact::Unknown, None) => current,
        }
    }
}

/// The value a guard's condition tests: a truth test names its value, and
/// every other predicate tests its subject.
fn guard_operand(guard: &GuardFact) -> Option<ValueId> {
    match guard.predicate {
        GuardPredicate::Truthy { value } => Some(value),
        _ => guard.subject,
    }
}

/// Every guard's refinements keyed by the edge that applies them, and per
/// guard ID the binding its refinement reads.
struct GuardRefinements {
    by_edge: HashMap<ControlEdgeId, Vec<EdgeRefinement>>,
    operands: Box<[Option<GuardOperand>]>,
}

fn guards_by_edge(
    procedure: &ProcedureHandle,
    origins: &BindingOriginIndex,
    typing: &ScalarTyping,
    cancellation: Option<&CancellationToken>,
) -> Option<GuardRefinements> {
    let semantics = procedure.semantics();
    let mut result = HashMap::<ControlEdgeId, Vec<EdgeRefinement>>::default();
    let mut operands = Vec::with_capacity(procedure.semantics().guard_facts().len());
    for (step, guard) in procedure.semantics().guard_facts().iter().enumerate() {
        if is_cancelled_at_checkpoint(cancellation, step) {
            return None;
        }
        assert_eq!(guard.id.index(), operands.len(), "guard IDs are dense");
        let Some(operand) = guard_operand(guard) else {
            operands.push(None);
            continue;
        };
        let binding = checked_binding_origin(origins, operand, cancellation)?.unwrap_or(operand);
        let guard_operand = GuardOperand {
            binding,
            static_domain: typing
                .binding_type(semantics, binding)
                .filter(|binding_type| binding_type.tested_by(semantics, guard.predicate))
                .and_then(ScalarBindingType::static_domain),
        };
        operands.push(Some(guard_operand));
        for (edge, truth) in [(guard.true_edge, true), (guard.false_edge, false)] {
            if let Some(edge) = edge {
                result.entry(edge).or_default().push(EdgeRefinement {
                    operand,
                    guard: guard_operand,
                    predicate: guard.predicate,
                    truth,
                });
            }
        }
    }
    Some(GuardRefinements {
        by_edge: result,
        operands: operands.into_boxed_slice(),
    })
}

// An unresolved member can borrow an addressable value. A pointer operand
// already refers to separate storage and never borrows its binding cell.
fn deferred_member_borrowed_binding(
    procedure: &ProcedureHandle,
    call: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite,
    origins: &BindingOriginIndex,
) -> Option<ValueId> {
    let selection = call.member_selection.as_ref()?;
    if selection
        .receiver_pointer_depth
        .is_some_and(|depth| depth > 0)
    {
        return None;
    }
    match selection.receiver_place.as_ref()? {
        brokk_bifrost_analysis::analyzer::semantic::SemanticPlace::MemoryLocation(location) => {
            match procedure.semantics().memory_location(*location)?.kind {
                MemoryLocationKind::LexicalCell { binding } => Some(binding),
                _ => None,
            }
        }
        brokk_bifrost_analysis::analyzer::semantic::SemanticPlace::LocalBinding(_) => {
            origins.unique_binding_origin(call.receiver?)
        }
    }
}

/// Local cells can reuse the binding lattice only while their payload has no
/// writer outside this procedure's explicit assignments and stores. The check
/// is procedure-wide: an escape keeps the cell open even before publication.
fn closed_scalar_cells(
    procedure: &ProcedureHandle,
    origins: &BindingOriginIndex,
    call_effects: ScalarCallEffects<'_>,
    modeled_calls: &HashSet<CallSiteId>,
    reference_calls: &HashSet<CallSiteId>,
    writebacks: &crate::value_flow::SelfAddressedWritebacks,
    cancellation: Option<&CancellationToken>,
) -> Option<HashSet<ValueId>> {
    let modeled_address_calls = call_effects.modeled_address_calls;
    let semantics = procedure.semantics();
    let mut step = 0_usize;
    let mut deferred_borrowed_bindings = HashSet::default();
    for call in semantics.call_sites() {
        if is_cancelled_at_checkpoint(cancellation, step) {
            return None;
        }
        step = step.wrapping_add(1);
        if !reference_calls.contains(&call.id) {
            if optional_is_cancelled(cancellation) {
                return None;
            }
            let binding = deferred_member_borrowed_binding(procedure, call, origins);
            if optional_is_cancelled(cancellation) {
                return None;
            }
            if let Some(binding) = binding {
                deferred_borrowed_bindings.insert(binding);
            }
        }
    }
    let mut captured_locations = HashSet::default();
    let mut captured_values = HashSet::default();
    for capture in semantics.captures() {
        if is_cancelled_at_checkpoint(cancellation, step) {
            return None;
        }
        step = step.wrapping_add(1);
        match capture.captured {
            CaptureSource::Location(location) => {
                captured_locations.insert(location);
            }
            CaptureSource::Value(value) => {
                captured_values.insert(value);
            }
        }
    }
    let mut closed = HashSet::default();
    for location in semantics.memory_locations() {
        #[cfg(test)]
        scalar_test_cancel("closed");
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let binding =
            (|| {
                let MemoryLocationKind::LexicalCell { binding } = location.kind else {
                    return None;
                };
                if deferred_borrowed_bindings.contains(&binding)
                    || captured_locations.contains(&location.id)
                    || captured_values.contains(&binding)
                {
                    return None;
                }
                if optional_is_cancelled(cancellation) {
                    return None;
                }
                let aliases = crate::flow_state::address_alias_values_with_writebacks(
                    semantics,
                    &HashSet::from_iter([binding]),
                    writebacks,
                );
                let nested_step = std::cell::Cell::new(step);
                let poll = || {
                    let current = nested_step.get();
                    nested_step.set(current.wrapping_add(1));
                    is_cancelled_at_checkpoint(cancellation, current)
                };
                let call_names_alias = |call_site| {
                    semantics.call_site(call_site).is_none_or(|call| {
                        aliases.contains(&call.callee)
                            || call
                                .receiver
                                .is_some_and(|receiver| aliases.contains(&receiver))
                            || call
                                .arguments
                                .iter()
                                .any(|argument| poll() || aliases.contains(&argument.value))
                    })
                };
                if semantics.gaps().iter().any(|gap| {
                    if poll() {
                        return true;
                    }
                    if !gap.impacts.contains(SemanticGapImpact::HeapWrite)
                        || crate::flow_state::gap_has_exit_only_control(gap)
                    {
                        return false;
                    }
                    match gap.subject {
                        SemanticGapSubject::FutureConstruction
                        | SemanticGapSubject::FutureActivation
                        | SemanticGapSubject::Procedure
                        | SemanticGapSubject::Point
                        | SemanticGapSubject::AsyncContinuation { .. } => true,
                        SemanticGapSubject::CleanupOwners(segment) => std::iter::once(binding)
                            .chain(aliases.iter().copied())
                            .any(|value| {
                                poll() || semantics.cleanup_chains().contains_owner(segment, value)
                            }),
                        SemanticGapSubject::Value(value) => {
                            value == binding || aliases.contains(&value)
                        }
                        SemanticGapSubject::MemoryLocation(candidate) => {
                            candidate == location.id
                                || semantics
                                    .memory_location(candidate)
                                    .is_none_or(|candidate| {
                                        aliases.iter().any(|alias| {
                                            poll() || candidate.kind.uses_value(*alias)
                                        })
                                    })
                        }
                        SemanticGapSubject::Capture(capture) => semantics
                            .capture(capture)
                            .is_none_or(|capture| match capture.captured {
                                CaptureSource::Value(value) => {
                                    value == binding || aliases.contains(&value)
                                }
                                CaptureSource::Location(candidate) => candidate == location.id,
                            }),
                        SemanticGapSubject::CallSite(call_site) => {
                            !modeled_calls.contains(&call_site) && call_names_alias(call_site)
                        }
                        SemanticGapSubject::CallContinuation { call_site, .. } => {
                            !modeled_calls.contains(&call_site) && call_names_alias(call_site)
                        }
                    }
                }) {
                    return None;
                }
                crate::flow_state::address_escape_points(semantics, &aliases, modeled_address_calls)
                    .is_empty()
                    .then_some(binding)
            })();
        if optional_is_cancelled(cancellation) {
            return None;
        }
        if let Some(binding) = binding {
            closed.insert(binding);
        }
    }
    Some(closed)
}

/// Bindings whose addresses are represented in this procedure's semantic IR.
fn address_taken_bindings(
    origins: &BindingOriginIndex,
    cancellation: Option<&CancellationToken>,
) -> Option<HashSet<ValueId>> {
    if optional_is_cancelled(cancellation) {
        return None;
    }
    let values = origins.address_taken_bindings();
    if optional_is_cancelled(cancellation) {
        return None;
    }
    let mut result = HashSet::default();
    for (step, value) in values.into_iter().enumerate() {
        if is_cancelled_at_checkpoint(cancellation, step) {
            return None;
        }
        result.insert(value);
    }
    Some(result)
}

/// Address escape points grouped by their possible binding origins. Calls and
/// suspensions also release every escaped binding, because a retained writer
/// can run again there.
type AddressEscapes = (HashSet<ValueId>, HashMap<ProgramPointId, HashSet<ValueId>>);

fn address_escape_bindings(
    procedure: &ProcedureHandle,
    modeled_address_calls: &[CallSiteId],
    address_taken: &HashSet<ValueId>,
    writebacks: &crate::value_flow::SelfAddressedWritebacks,
    cancellation: Option<&CancellationToken>,
) -> Option<AddressEscapes> {
    let semantics = procedure.semantics();
    let mut step = 0_usize;
    let mut escaped_bindings = HashSet::default();
    let mut escapes_by_point = HashMap::<ProgramPointId, HashSet<ValueId>>::default();
    for &binding in address_taken {
        step = step.wrapping_add(1);
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let aliases = crate::flow_state::address_alias_values_with_writebacks(
            semantics,
            &HashSet::from_iter([binding]),
            writebacks,
        );
        if optional_is_cancelled(cancellation) {
            return None;
        }
        for point in
            crate::flow_state::address_escape_points(semantics, &aliases, modeled_address_calls)
        {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            escaped_bindings.insert(binding);
            escapes_by_point.entry(point).or_default().insert(binding);
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
    }
    Some((escaped_bindings, escapes_by_point))
}

/// Bindings a closure in this procedure shares by reference rather than by
/// copy. The closure can rebind them whenever it runs. A copying capture, such
/// as Java's effectively final one, and a captured receiver cannot rebind the
/// caller's binding.
fn shared_capture_bindings(
    procedure: &ProcedureHandle,
    cancellation: Option<&CancellationToken>,
) -> Option<HashSet<ValueId>> {
    let semantics = procedure.semantics();
    let mut step = 0_usize;
    let mut result = HashSet::default();
    for binding in crate::flow_state::rebinding_gap_bindings(semantics) {
        if scalar_checkpoint(cancellation, &mut step) {
            return None;
        }
        result.insert(binding);
    }
    for capture in semantics.captures() {
        if scalar_checkpoint(cancellation, &mut step) {
            return None;
        }
        if matches!(
            capture.mode,
            CaptureMode::Value | CaptureMode::Move | CaptureMode::Receiver
        ) {
            continue;
        }
        let binding = match capture.captured {
            CaptureSource::Value(value) => Some(value),
            CaptureSource::Location(location) => match semantics
                .memory_location(location)
                .map(|location| &location.kind)
            {
                Some(MemoryLocationKind::LexicalCell { binding }) => Some(*binding),
                _ => None,
            },
        };
        if let Some(binding) = binding {
            result.insert(binding);
        }
    }
    Some(result)
}

struct ScalarTransferContext<'procedure, 'typing> {
    procedure: &'procedure ProcedureHandle,
    binding_origins: BindingOriginIndex,
    modeled_address_calls: HashSet<CallSiteId>,
    reference_receiver_calls: HashSet<CallSiteId>,
    closed_cells: HashSet<ValueId>,
    address_taken_bindings: HashSet<ValueId>,
    escaped_address_bindings: HashSet<ValueId>,
    address_escape_bindings_by_point: HashMap<ProgramPointId, HashSet<ValueId>>,
    shared_captures: HashSet<ValueId>,
    // Language fact: Rust method adjustment can implicitly borrow a receiver
    // mutably. Java, JS/TS and Python cannot; others stay false until checked.
    method_receivers_may_be_autoborrowed_mutably: bool,
    pending_member_callees: HashSet<ValueId>,
    typing: &'typing ScalarTyping,
    truth_tests: TruthTests,
}

impl<'procedure, 'typing> ScalarTransferContext<'procedure, 'typing> {
    fn try_new(
        procedure: &'procedure ProcedureHandle,
        call_effects: ScalarCallEffects<'_>,
        typing: &'typing ScalarTyping,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Self> {
        let semantics = procedure.semantics();
        let binding_origins = BindingOriginIndex::new(procedure);
        if optional_is_cancelled(cancellation) {
            return None;
        }
        let mut modeled_calls = HashSet::default();
        let mut reference_calls = HashSet::default();
        let mut step = 0_usize;
        for call in call_effects.modeled_address_calls {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            modeled_calls.insert(*call);
        }
        for call in call_effects.reference_receiver_calls {
            if scalar_checkpoint(cancellation, &mut step) {
                return None;
            }
            reference_calls.insert(*call);
        }
        let address_taken_bindings = address_taken_bindings(&binding_origins, cancellation)?;
        let writebacks = Default::default();
        let (escaped_address_bindings, address_escape_bindings_by_point) = address_escape_bindings(
            procedure,
            call_effects.modeled_address_calls,
            &address_taken_bindings,
            &writebacks,
            cancellation,
        )?;
        let closed_cells = closed_scalar_cells(
            procedure,
            &binding_origins,
            call_effects,
            &modeled_calls,
            &reference_calls,
            &writebacks,
            cancellation,
        )?;
        let mut pending_member_callees = HashSet::default();
        for (step, call) in semantics.call_sites().iter().enumerate() {
            if is_cancelled_at_checkpoint(cancellation, step) {
                return None;
            }
            if call.member_selection.is_some() && !reference_calls.contains(&call.id) {
                pending_member_callees.insert(call.callee);
            }
        }
        Some(Self {
            procedure,
            binding_origins,
            modeled_address_calls: modeled_calls,
            reference_receiver_calls: reference_calls,
            closed_cells,
            address_taken_bindings,
            escaped_address_bindings,
            address_escape_bindings_by_point,
            shared_captures: shared_capture_bindings(procedure, cancellation)?,
            method_receivers_may_be_autoborrowed_mutably: matches!(
                semantics.locator().language(),
                brokk_bifrost_core::analyzer::model::LanguageDialect::Standard(
                    brokk_bifrost_analysis::analyzer::Language::Rust
                )
            ),
            pending_member_callees,
            typing,
            truth_tests: TruthTests::of(semantics.locator().language()),
        })
    }
}

fn transfer_point(
    context: &ScalarTransferContext<'_, '_>,
    point: ProgramPointId,
    state: &mut ScalarState,
) {
    let procedure = context.procedure;
    let binding_origins = &context.binding_origins;
    let modeled_address_calls = &context.modeled_address_calls;
    let closed_cells = &context.closed_cells;
    let address_taken_bindings = &context.address_taken_bindings;
    let escaped_address_bindings = &context.escaped_address_bindings;
    let address_escape_bindings_by_point = &context.address_escape_bindings_by_point;
    let shared_captures = &context.shared_captures;
    let typing = context.typing;
    let semantics = procedure.semantics();
    // Calls and suspensions can run closures or retained address writers.
    let release_external_writers = |state: &mut ScalarState| {
        for binding in shared_captures {
            state.set(binding.index(), ScalarFact::Unknown);
        }
        for binding in escaped_address_bindings {
            state.set(binding.index(), ScalarFact::Unknown);
        }
    };
    let write = |state: &mut ScalarState, target: ValueId, fact: ScalarFact| {
        state.set(target.index(), typing.store(semantics, target, fact));
    };
    let point = semantics
        .point(point)
        .expect("scalar worklist point belongs to its procedure");
    if let Some(bindings) = address_escape_bindings_by_point.get(&point.id) {
        for binding in bindings {
            state.set(binding.index(), ScalarFact::Unknown);
        }
    }
    for event in &point.events {
        if context.truth_tests == TruthTests::MutableContainers
            && !effect_preserves_container_truthiness(semantics, &event.effect)
        {
            state.forget_truthiness();
        }
        match event.effect {
            SemanticEffect::Assignment { target, value } => {
                write(state, target, fact_of(semantics, state, value));
            }
            SemanticEffect::ValueFlow {
                kind:
                    ValueFlowKind::Local
                    | ValueFlowKind::AddressOf
                    | ValueFlowKind::OwnershipUnknown
                    | ValueFlowKind::BackingStore { .. }
                    | ValueFlowKind::Parameter
                    | ValueFlowKind::Receiver
                    | ValueFlowKind::Return
                    | ValueFlowKind::IndexedReturn { .. },
                source,
                target,
            } => {
                write(state, target, fact_of(semantics, state, source));
            }
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::IntegerOffset { offset },
                source,
                target,
            } => {
                let result = match fact_of(semantics, state, source) {
                    ScalarFact::Integer(interval) => {
                        let offset = ScalarIntegerValue::new(offset.negative(), offset.magnitude());
                        let negative_offset = offset.negative();
                        let domain = interval.domain();
                        let result = if let ScalarIntegerDomain::Unsigned { bits } = domain {
                            let offset_magnitude = ScalarIntegerValue::unsigned(
                                unsigned_wrapped_add(offset.magnitude(), 0, bits),
                            );
                            let offset = ScalarIntegerInterval::exact(offset_magnitude, domain);
                            Some(if negative_offset {
                                interval.subtract_interval(offset)
                            } else {
                                interval.add_interval(offset)
                            })
                        } else if !domain.contains(offset) {
                            None
                        } else {
                            let offset = ScalarIntegerInterval::exact(offset, domain);
                            Some(interval.add_interval(offset))
                        };
                        match result {
                            Some(ScalarIntegerArithmetic::Interval(result)) => {
                                ScalarFact::Integer(result)
                            }
                            Some(
                                ScalarIntegerArithmetic::Overflow
                                | ScalarIntegerArithmetic::MagnitudeExceeded
                                | ScalarIntegerArithmetic::UnknownDomain,
                            )
                            | None => ScalarFact::Unknown,
                        }
                    }
                    ScalarFact::Unconstrained
                    | ScalarFact::Unknown
                    | ScalarFact::Unreachable
                    | ScalarFact::Nil
                    | ScalarFact::NonNil
                    | ScalarFact::MaybeNil
                    | ScalarFact::True
                    | ScalarFact::False
                    | ScalarFact::EitherBoolean
                    | ScalarFact::NonExactInteger
                    | ScalarFact::Float(_)
                    | ScalarFact::Truthy
                    | ScalarFact::Falsy => ScalarFact::Unknown,
                };
                write(state, target, result);
            }
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Transfer(transfer),
                source,
                target,
            } => {
                let (target_fact, invalidates_source) =
                    transferred_scalar_fact(fact_of(semantics, state, source), transfer);
                write(state, target, target_fact);
                if invalidates_source {
                    state.set(source.index(), ScalarFact::Unknown);
                }
            }
            SemanticEffect::ValueFlow {
                kind:
                    ValueFlowKind::MemoryLoad { .. }
                    | ValueFlowKind::LanguageDefined
                    | ValueFlowKind::ByValueCapture
                    | ValueFlowKind::ReferenceBoxing
                    | ValueFlowKind::ReferenceUnboxing
                    | ValueFlowKind::BackingStoreAlternative { .. },
                target,
                ..
            } => {
                release_external_writers(state);
                state.set(target.index(), ScalarFact::Unknown);
            }
            SemanticEffect::AsyncResume {
                result: Some(target),
                ..
            } => {
                state.set(target.index(), ScalarFact::Unknown);
            }
            SemanticEffect::MemoryLoad {
                location, result, ..
            } => {
                let loaded = match semantics
                    .memory_location(location)
                    .map(|location| &location.kind)
                {
                    Some(MemoryLocationKind::LexicalCell { binding })
                        if closed_cells.contains(binding) =>
                    {
                        fact_of(semantics, state, *binding)
                    }
                    Some(MemoryLocationKind::Dereference { address }) => {
                        let origins = binding_origins.addressed_binding_origins(*address);
                        if let Some(binding) = origins.unique_binding()
                            && closed_cells.contains(&binding)
                        {
                            fact_of(semantics, state, binding)
                        } else {
                            ScalarFact::Unknown
                        }
                    }
                    _ => ScalarFact::Unknown,
                };
                write(state, result, loaded);
            }
            SemanticEffect::MemoryStore {
                location, value, ..
            } => {
                if let Some(location) = semantics.memory_location(location) {
                    match &location.kind {
                        MemoryLocationKind::LexicalCell { binding }
                            if closed_cells.contains(binding) =>
                        {
                            write(state, *binding, fact_of(semantics, state, value));
                        }
                        MemoryLocationKind::Dereference { address } => {
                            let origins = binding_origins.addressed_binding_origins(*address);
                            if let Some(binding) = origins.unique_binding()
                                && closed_cells.contains(&binding)
                            {
                                write(state, binding, fact_of(semantics, state, value));
                            } else {
                                if origins.is_complete() {
                                    for &binding in origins.bindings() {
                                        state.set(binding.index(), ScalarFact::Unknown);
                                    }
                                } else {
                                    for binding in address_taken_bindings {
                                        state.set(binding.index(), ScalarFact::Unknown);
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            SemanticEffect::Allocation { allocation } => {
                let allocation = semantics
                    .allocation(allocation)
                    .expect("validated allocation effect resolves");
                state.set(allocation.result.index(), ScalarFact::NonNil);
            }
            SemanticEffect::CallableCreation { result, .. } => {
                state.set(result.index(), ScalarFact::NonNil);
            }
            SemanticEffect::CallableReference { result, .. } => {
                // An open member can be a nil function-valued field.
                state.set(
                    result.index(),
                    if context.pending_member_callees.contains(&result) {
                        ScalarFact::Unknown
                    } else {
                        ScalarFact::NonNil
                    },
                );
            }
            SemanticEffect::Invoke { call_site } => {
                release_external_writers(state);
                let call = semantics
                    .call_site(call_site)
                    .expect("validated scalar call effect resolves");
                if !context.reference_receiver_calls.contains(&call_site)
                    && let Some(binding) =
                        deferred_member_borrowed_binding(procedure, call, binding_origins)
                {
                    state.set(binding.index(), ScalarFact::Unknown);
                }
                // #6409: autoref can write a Rust local without a recorded
                // assignment, including an untyped literal-initialized local.
                // A receiver place-read temporary retains its unique binding
                // origin; Address receivers use the same origin as arguments.
                // This point transfer conservatively havocs the receiver on
                // the normal continuation too; exact model edge writes may
                // subsequently restore an outcome-specific fact.
                if context.method_receivers_may_be_autoborrowed_mutably
                    && let Some(receiver) = call.receiver
                    && let Some(binding) = binding_origins.unique_binding_origin(receiver)
                    && semantics.value(binding).is_some_and(|value| {
                        matches!(
                            value.kind,
                            SemanticValueKind::Local | SemanticValueKind::Parameter { .. }
                        )
                    })
                {
                    state.set(binding.index(), ScalarFact::Unknown);
                }
                if modeled_address_calls.contains(&call_site) {
                    continue;
                }
                for argument in &call.arguments {
                    if semantics
                        .value(argument.value)
                        .is_some_and(|value| matches!(value.kind, SemanticValueKind::Address))
                        && let Some(binding) = binding_origins.unique_binding_origin(argument.value)
                    {
                        state.set(binding.index(), ScalarFact::Unknown);
                    }
                }
            }
            SemanticEffect::Gap { gap } => {
                let gap = semantics
                    .gap(gap)
                    .expect("validated scalar gap effect resolves");
                if gap.impacts.contains(SemanticGapImpact::ValueFlow) {
                    for logical in semantics.logical_gaps_of(gap) {
                        if let SemanticGapSubject::Value(value) = logical.subject() {
                            state.set(value.index(), ScalarFact::Unknown);
                        }
                    }
                }
                // #6409: hidden calls release the same retained writers as Invoke.
                // This suffices only when address-taking for everything the
                // hidden call receives is recorded. Macros do not meet that
                // premise; their NormalControlFlow/NonLocalControl gaps must
                // continue to veto scalar proofs. Suspensions also run code.
                if gap.subject == SemanticGapSubject::Point
                    && matches!(
                        gap.capability,
                        SemanticCapability::Calls
                            | SemanticCapability::GeneratorSuspension
                            | SemanticCapability::AsyncSuspendResume
                    )
                {
                    release_external_writers(state);
                }
            }
            SemanticEffect::Entry
            | SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit
            | SemanticEffect::ValueUse { .. }
            | SemanticEffect::AggregateInitializer { .. }
            | SemanticEffect::CaptureBind { .. }
            | SemanticEffect::Synchronization { .. }
            | SemanticEffect::CallContinuation { .. }
            | SemanticEffect::ProcedureReturn { .. }
            | SemanticEffect::Throw { .. } => {}
            SemanticEffect::MemoryInterference => release_external_writers(state),
            SemanticEffect::AsyncSuspend { .. }
            | SemanticEffect::AsyncResume { result: None, .. } => {}
        }
    }
}

fn transferred_scalar_fact(source: ScalarFact, transfer: ValueTransfer) -> (ScalarFact, bool) {
    if transfer.operation == TransferOperation::Unknown {
        return (
            ScalarFact::Unknown,
            matches!(transfer.kind, TransferKind::Move { .. }),
        );
    }
    let target = match transfer.kind {
        TransferKind::Copy
        | TransferKind::Move { .. }
        | TransferKind::Conversion {
            preservation: ValuePreservation::Identity | ValuePreservation::Preserving,
        } => source,
        TransferKind::AggregateCopy
        | TransferKind::Boxing
        | TransferKind::Unboxing
        | TransferKind::Conversion {
            preservation: ValuePreservation::Changing,
        } => ScalarFact::Unknown,
    };
    (target, matches!(transfer.kind, TransferKind::Move { .. }))
}

fn fact_of(semantics: &ProcedureSemantics, state: &ScalarState, value: ValueId) -> ScalarFact {
    let intrinsic = intrinsic_fact(semantics, value);
    if intrinsic != ScalarFact::Unreachable {
        intrinsic
    } else {
        match state[value.index()] {
            // A reachable transfer that consumes a value without a supported
            // scalar origin has an unknown value. `Unreachable` is the
            // control-flow bottom; propagating it through an assignment would
            // make the assignment disappear and incorrectly preserve an older
            // binding fact across opaque call results.
            ScalarFact::Unreachable => ScalarFact::Unknown,
            ScalarFact::Unconstrained => ScalarFact::Unconstrained,
            ScalarFact::Unknown => ScalarFact::Unknown,
            ScalarFact::Nil => ScalarFact::Nil,
            ScalarFact::NonNil => ScalarFact::NonNil,
            ScalarFact::MaybeNil => ScalarFact::MaybeNil,
            ScalarFact::True => ScalarFact::True,
            ScalarFact::False => ScalarFact::False,
            ScalarFact::EitherBoolean => ScalarFact::EitherBoolean,
            ScalarFact::Integer(interval) => ScalarFact::Integer(interval),
            ScalarFact::NonExactInteger => ScalarFact::NonExactInteger,
            ScalarFact::Float(range) => ScalarFact::Float(range),
            ScalarFact::Truthy => ScalarFact::Truthy,
            ScalarFact::Falsy => ScalarFact::Falsy,
        }
    }
}

/// The state one feasible CFG edge delivers to its target, or `None` when the
/// edge is excluded or its guard refinement proves it infeasible from `state`.
fn edge_successor_state(
    context: &ScalarTransferContext<'_, '_>,
    call_effects: ScalarCallEffects<'_>,
    feasibility: &ProcedureFeasibility,
    guards_by_edge: &HashMap<ControlEdgeId, Vec<EdgeRefinement>>,
    edge: ControlEdgeId,
    state: &ScalarState,
) -> Option<ScalarState> {
    if call_effects.infeasible_edges.contains(&edge) || feasibility.excludes_edge(edge) {
        return None;
    }
    let mut successor = state.clone();
    for refinement in guards_by_edge.get(&edge).into_iter().flatten() {
        if !apply_guard_refinement(
            context.procedure.semantics(),
            refinement,
            context.typing,
            context.truth_tests,
            &mut successor,
        ) {
            return None;
        }
    }
    for write in call_effects
        .edge_writes
        .iter()
        .filter(|write| write.edge == edge)
    {
        successor.set(write.target.index(), write.fact);
    }
    Some(successor)
}

fn join_into(slot: &mut Option<ScalarState>, incoming: &ScalarState) -> bool {
    merge_into(slot, incoming, ScalarFact::join)
}

fn widen_into(slot: &mut Option<ScalarState>, incoming: &ScalarState) -> bool {
    merge_into(slot, incoming, ScalarFact::widen)
}

fn merge_into(
    slot: &mut Option<ScalarState>,
    incoming: &ScalarState,
    step: fn(ScalarFact, ScalarFact) -> ScalarFact,
) -> bool {
    let Some(current) = slot else {
        *slot = Some(incoming.clone());
        return true;
    };
    current.merge(incoming, step)
}

/// What a language's truth test of a value guarantees about testing the same
/// value again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TruthTests {
    /// The test can run user code, so an arm states nothing: Python calls
    /// `__bool__` or `__len__`, a C# condition can run `operator true`, C++
    /// `operator bool`, and a Scala condition an implicit conversion.
    MayRunUserCode,
    /// The test runs no user code and no store changes a value's truthiness:
    /// JavaScript and TypeScript objects are always truthy and primitives are
    /// immutable, Ruby treats only `nil` and `false` as falsy, and Java, Go,
    /// Rust, Kotlin and C conditions test only scalars.
    Fixed,
    /// The test runs no user code, but a store into a container can change
    /// the truthiness of every alias of it: a PHP array or `SimpleXMLElement`
    /// gains or loses elements, children or attributes, and almost any
    /// effect can run user code (destructors, magic accessors). Every effect
    /// outside [`effect_preserves_container_truthiness`] therefore forgets
    /// all stated truthiness in `transfer_point`.
    MutableContainers,
}

impl TruthTests {
    fn of(dialect: brokk_bifrost_core::analyzer::model::LanguageDialect) -> Self {
        use brokk_bifrost_analysis::analyzer::Language;
        use brokk_bifrost_core::analyzer::model::LanguageDialect;
        match (dialect, dialect.language()) {
            (_, Language::Php) => Self::MutableContainers,
            (LanguageDialect::CppC, _)
            | (
                _,
                Language::JavaScript
                | Language::TypeScript
                | Language::Ruby
                | Language::Java
                | Language::Go
                | Language::Rust
                | Language::Kotlin,
            ) => Self::Fixed,
            _ => Self::MayRunUserCode,
        }
    }
}

/// Whether `effect` can neither run user code nor write memory, so it cannot
/// change the truthiness of a mutable container: reading a binding or a
/// lexical cell into a temporary, evaluating into a temporary, and creating a
/// closure. Writing a binding can drop its previous value and run a PHP
/// destructor, a property or element access can run a magic accessor or
/// `ArrayAccess` method, and calls, allocations, stores, gaps and every other
/// effect can run arbitrary code, so each of them forgets stated truthiness.
fn effect_preserves_container_truthiness(
    semantics: &ProcedureSemantics,
    effect: &SemanticEffect,
) -> bool {
    let temporary = |value: ValueId| {
        semantics
            .value(value)
            .is_some_and(|row| row.kind == SemanticValueKind::Temporary)
    };
    match *effect {
        SemanticEffect::Entry
        | SemanticEffect::ValueUse { .. }
        | SemanticEffect::CallableCreation { .. } => true,
        SemanticEffect::Assignment { target, .. } | SemanticEffect::ValueFlow { target, .. } => {
            temporary(target)
        }
        SemanticEffect::MemoryLoad {
            location, result, ..
        } => {
            temporary(result)
                && semantics.memory_location(location).is_some_and(|location| {
                    matches!(location.kind, MemoryLocationKind::LexicalCell { .. })
                })
        }
        _ => false,
    }
}

fn apply_guard_refinement(
    semantics: &ProcedureSemantics,
    refinement: &EdgeRefinement,
    typing: &ScalarTyping,
    truth_tests: TruthTests,
    state: &mut ScalarState,
) -> bool {
    let current = refinement
        .guard
        .fact(fact_of(semantics, state, refinement.guard.binding));
    let refined =
        match decided_refinement(semantics, refinement.predicate, refinement.truth, current) {
            GuardRefinement::Refined(fact) => fact,
            GuardRefinement::Infeasible => return false,
            // An undecided arm still narrows where the arm itself names the
            // value: a null test's arm states nullness, and an equality arm
            // states the constant. Neither makes the other arm infeasible.
            GuardRefinement::Undecided => match refinement.predicate {
                GuardPredicate::NullComparison { null_on_true } => {
                    if refinement.truth == null_on_true {
                        ScalarFact::Nil
                    } else {
                        ScalarFact::NonNil
                    }
                }
                GuardPredicate::ConstantEquality { negated, constant }
                    if refinement.truth != negated && current == ScalarFact::NonExactInteger =>
                {
                    match intrinsic_fact(semantics, constant) {
                        constant @ ScalarFact::Integer(_) => constant,
                        _ => return true,
                    }
                }
                // A truth test that runs no user code states the truthiness
                // of an unconstrained input, and the same test repeated
                // later answers the same way. An unknown value is left
                // alone: it may stand for storage that an unmodeled alias
                // can rewrite, such as a PHP by-reference parameter whose
                // entry gap wrote `Unknown`.
                GuardPredicate::Truthy { .. }
                    if truth_tests != TruthTests::MayRunUserCode
                        && current == ScalarFact::Unconstrained =>
                {
                    if refinement.truth {
                        ScalarFact::Truthy
                    } else {
                        ScalarFact::Falsy
                    }
                }
                // Any other undecided arm constrains its operand in a way the
                // lattice cannot state, or through user code. An unconstrained
                // input no longer ranges over its whole domain there, and
                // keeping `Unconstrained` would let `guard_decides` call both
                // arms of a later test of the same value feasible (#17912).
                _ if current == ScalarFact::Unconstrained => ScalarFact::Unknown,
                _ => return true,
            },
        };
    for target in [refinement.operand, refinement.guard.binding] {
        state.set(target.index(), typing.store(semantics, target, refined));
    }
    true
}

/// The outcome of one guard arm for a known operand fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardRefinement {
    /// The arm is feasible and the operand holds this fact on it.
    Refined(ScalarFact),
    Infeasible,
    /// The operand's fact does not decide this predicate.
    Undecided,
}

impl GuardRefinement {
    fn from_fact(fact: Option<ScalarFact>) -> Self {
        fact.map_or(Self::Infeasible, Self::Refined)
    }
}

/// Whether a scalar guard's outcome is decided by `operand_fact`, the fact
/// [`ScalarStateDerivation::guard_operand_fact`] reports: each arm is then
/// either infeasible or narrows the operand exactly as the predicate states.
/// A constant condition is always decided. An unconstrained input also decides
/// supported scalar predicates while leaving both arms feasible: no earlier
/// guard arm has constrained it, because every arm replaces `Unconstrained`.
/// When this is false, both arms stay feasible because the fact is outside the predicate's
/// modeled vocabulary, not because the solver proved either arm possible.
pub fn guard_decides(
    semantics: &ProcedureSemantics,
    predicate: GuardPredicate,
    operand_fact: ScalarFact,
) -> bool {
    matches!(predicate, GuardPredicate::ConstantBoolean { .. })
        || (operand_fact == ScalarFact::Unconstrained
            && matches!(
                predicate,
                GuardPredicate::NullComparison { .. }
                    | GuardPredicate::ConstantEquality { .. }
                    | GuardPredicate::OrderedIntegerComparison { .. }
                    | GuardPredicate::OrderedFloatComparison { .. }
                    | GuardPredicate::NanComparison { .. }
                    | GuardPredicate::Truthy { .. }
            ))
        || decided_refinement(semantics, predicate, true, operand_fact)
            != GuardRefinement::Undecided
}

/// Refine the operand fact `current` on the arm where `predicate` has
/// `truth`. Whether the result is undecided does not depend on `truth`.
fn decided_refinement(
    semantics: &ProcedureSemantics,
    predicate: GuardPredicate,
    truth: bool,
    current: ScalarFact,
) -> GuardRefinement {
    match predicate {
        GuardPredicate::NullComparison { null_on_true } => match current {
            ScalarFact::Nil | ScalarFact::NonNil => {
                if (current == ScalarFact::Nil) == (truth == null_on_true) {
                    GuardRefinement::Refined(current)
                } else {
                    GuardRefinement::Infeasible
                }
            }
            // A known number or Boolean is never the null value (nor, in
            // JavaScript, `undefined`).
            ScalarFact::True
            | ScalarFact::False
            | ScalarFact::EitherBoolean
            | ScalarFact::Integer(_)
            | ScalarFact::NonExactInteger
            | ScalarFact::Float(_) => {
                if truth == null_on_true {
                    GuardRefinement::Infeasible
                } else {
                    GuardRefinement::Refined(current)
                }
            }
            ScalarFact::Unreachable
            | ScalarFact::MaybeNil
            | ScalarFact::Truthy
            | ScalarFact::Falsy
            | ScalarFact::Unconstrained
            | ScalarFact::Unknown => GuardRefinement::Undecided,
        },
        GuardPredicate::ConstantEquality { negated, constant } => {
            let equal = truth != negated;
            match (intrinsic_fact(semantics, constant), current) {
                (
                    constant @ (ScalarFact::True | ScalarFact::False),
                    ScalarFact::True | ScalarFact::False | ScalarFact::EitherBoolean,
                ) => {
                    let expected = if equal == (constant == ScalarFact::True) {
                        ScalarFact::True
                    } else {
                        ScalarFact::False
                    };
                    if current == expected || current == ScalarFact::EitherBoolean {
                        GuardRefinement::Refined(expected)
                    } else {
                        GuardRefinement::Infeasible
                    }
                }
                (constant @ (ScalarFact::Integer(_) | ScalarFact::Float(_)), current) => {
                    refine_numeric_equality(current, constant, equal)
                }
                // Equality with the null constant, including a loose
                // equality that `undefined` also satisfies: null equals
                // itself, and a known number or Boolean never equals null.
                // A not-null fact does not decide it, and neither arm
                // narrows an undecided subject.
                (ScalarFact::Nil, ScalarFact::Nil) => {
                    if equal {
                        GuardRefinement::Refined(current)
                    } else {
                        GuardRefinement::Infeasible
                    }
                }
                (
                    ScalarFact::Nil,
                    ScalarFact::True
                    | ScalarFact::False
                    | ScalarFact::EitherBoolean
                    | ScalarFact::Integer(_)
                    | ScalarFact::NonExactInteger
                    | ScalarFact::Float(_),
                ) => {
                    if equal {
                        GuardRefinement::Infeasible
                    } else {
                        GuardRefinement::Refined(current)
                    }
                }
                (_, ScalarFact::Unconstrained) => GuardRefinement::Undecided,
                _ => GuardRefinement::Undecided,
            }
        }
        GuardPredicate::OrderedIntegerComparison { relation, constant }
        | GuardPredicate::OrderedFloatComparison { relation, constant } => refine_numeric_order(
            current,
            intrinsic_fact(semantics, constant),
            relation,
            truth,
        ),
        GuardPredicate::NanComparison { nan_on_true } => refine_nan(current, truth == nan_on_true),
        GuardPredicate::Truthy { .. } => refine_truth(current, truth),
        GuardPredicate::ConstantBoolean { .. }
        | GuardPredicate::InstanceOf { .. }
        | GuardPredicate::ExactClass { .. }
        | GuardPredicate::HasMember { .. }
        | GuardPredicate::ValueEquality { .. }
        | GuardPredicate::ValueOrdering { .. }
        | GuardPredicate::Opaque { .. } => GuardRefinement::Undecided,
    }
}

/// Refine `current relation constant` on the arm where it has `truth`.
/// Integer and floating operands compare by exact value. A mixed comparison
/// is decided only where every language's numeric promotion keeps that
/// exact outcome; see [`binary32_exact_integer`] and
/// [`float_constant_compares_integers_exactly`].
fn refine_numeric_order(
    current: ScalarFact,
    constant: ScalarFact,
    relation: IntegerComparison,
    truth: bool,
) -> GuardRefinement {
    match (current, constant) {
        (ScalarFact::Unconstrained, _) | (_, ScalarFact::Unconstrained) => {
            GuardRefinement::Undecided
        }
        (ScalarFact::Integer(interval), ScalarFact::Integer(constant)) => {
            let constant = constant.exact_value().expect("intrinsic integer is exact");
            let relation = if truth { relation } else { relation.negate() };
            GuardRefinement::from_fact(
                refine_integer_interval(interval, relation, constant).map(ScalarFact::Integer),
            )
        }
        (ScalarFact::Float(range), ScalarFact::Integer(constant)) => {
            let constant = constant.exact_value().expect("intrinsic integer is exact");
            match binary32_exact_integer(constant) {
                Some(constant) => GuardRefinement::from_fact(
                    range
                        .refine_order(relation, constant, truth)
                        .map(ScalarFact::Float),
                ),
                None => GuardRefinement::Undecided,
            }
        }
        (ScalarFact::Float(range), ScalarFact::Float(constant)) => {
            let constant = constant.exact_value().expect("intrinsic float is exact");
            GuardRefinement::from_fact(
                range
                    .refine_order(relation, constant, truth)
                    .map(ScalarFact::Float),
            )
        }
        (ScalarFact::Integer(interval), ScalarFact::Float(constant)) => {
            let constant = constant.exact_value().expect("intrinsic float is exact");
            if !float_constant_compares_integers_exactly(constant) {
                return GuardRefinement::Undecided;
            }
            // An integer is never NaN, so the negated relation is exact.
            // Against an integer, `x < 2.5` is `x <= 2` and `x > 2.5` is
            // `x >= 3`; an integral constant keeps its relation.
            let relation = if truth { relation } else { relation.negate() };
            let (relation, bound) = if constant.fract() == 0.0 {
                (relation, constant)
            } else {
                match relation {
                    IntegerComparison::LessThan | IntegerComparison::LessThanOrEqual => {
                        (IntegerComparison::LessThanOrEqual, constant.floor())
                    }
                    IntegerComparison::GreaterThan | IntegerComparison::GreaterThanOrEqual => {
                        (IntegerComparison::GreaterThanOrEqual, constant.ceil())
                    }
                }
            };
            let bound = float_as_integer(bound).expect("an integral bound below 2^53 converts");
            GuardRefinement::from_fact(
                refine_integer_interval(interval, relation, bound).map(ScalarFact::Integer),
            )
        }
        _ => GuardRefinement::Undecided,
    }
}

/// Refine `current == constant` on its equal (`equal`) or unequal arm, under
/// the same exactness conditions as [`refine_numeric_order`].
fn refine_numeric_equality(
    current: ScalarFact,
    constant: ScalarFact,
    equal: bool,
) -> GuardRefinement {
    match (current, constant) {
        (ScalarFact::Unconstrained, _) | (_, ScalarFact::Unconstrained) => {
            GuardRefinement::Undecided
        }
        (ScalarFact::Integer(interval), ScalarFact::Integer(constant)) => {
            let constant = constant.exact_value().expect("intrinsic integer is exact");
            GuardRefinement::from_fact(
                refine_integer_equality(interval, constant, equal).map(ScalarFact::Integer),
            )
        }
        (ScalarFact::Float(range), ScalarFact::Integer(constant)) => {
            let constant = constant.exact_value().expect("intrinsic integer is exact");
            match binary32_exact_integer(constant) {
                Some(constant) => GuardRefinement::from_fact(
                    range
                        .refine_equality(constant, equal)
                        .map(ScalarFact::Float),
                ),
                None => GuardRefinement::Undecided,
            }
        }
        (ScalarFact::Float(range), ScalarFact::Float(constant)) => {
            let constant = constant.exact_value().expect("intrinsic float is exact");
            GuardRefinement::from_fact(
                range
                    .refine_equality(constant, equal)
                    .map(ScalarFact::Float),
            )
        }
        (ScalarFact::Integer(interval), ScalarFact::Float(constant)) => {
            let constant = constant.exact_value().expect("intrinsic float is exact");
            if !float_constant_compares_integers_exactly(constant) {
                return GuardRefinement::Undecided;
            }
            match float_as_integer(constant) {
                Some(constant) => GuardRefinement::from_fact(
                    refine_integer_equality(interval, constant, equal).map(ScalarFact::Integer),
                ),
                // A converted integer is integral, so it never equals a
                // fractional constant.
                None if equal => GuardRefinement::Infeasible,
                None => GuardRefinement::Refined(current),
            }
        }
        _ => GuardRefinement::Undecided,
    }
}

/// Refine a NaN test on the arm where the operand is NaN (`nan`) or not. An
/// integer is never NaN.
fn refine_nan(current: ScalarFact, nan: bool) -> GuardRefinement {
    match current {
        ScalarFact::Float(range) => {
            GuardRefinement::from_fact(range.refine_nan(nan).map(ScalarFact::Float))
        }
        ScalarFact::Integer(_) if nan => GuardRefinement::Infeasible,
        ScalarFact::Integer(_) => GuardRefinement::Refined(current),
        ScalarFact::Unreachable
        | ScalarFact::Nil
        | ScalarFact::NonNil
        | ScalarFact::MaybeNil
        | ScalarFact::True
        | ScalarFact::False
        | ScalarFact::EitherBoolean
        | ScalarFact::NonExactInteger
        | ScalarFact::Truthy
        | ScalarFact::Falsy
        | ScalarFact::Unconstrained
        | ScalarFact::Unknown => GuardRefinement::Undecided,
    }
}

/// Refine a truth test of a known scalar. Nil, Booleans, integers, and
/// floats have the same truthiness in every language that publishes a truth
/// guard, except NaN, which is falsy in JavaScript and truthy in Python; a
/// float that may be NaN therefore stays undecided. A stated truthiness
/// decides the same test again.
fn refine_truth(current: ScalarFact, truth: bool) -> GuardRefinement {
    match current {
        ScalarFact::Truthy | ScalarFact::Falsy => {
            if (current == ScalarFact::Truthy) == truth {
                GuardRefinement::Refined(current)
            } else {
                GuardRefinement::Infeasible
            }
        }
        ScalarFact::Nil if truth => GuardRefinement::Infeasible,
        ScalarFact::Nil => GuardRefinement::Refined(current),
        ScalarFact::True | ScalarFact::False => {
            if (current == ScalarFact::True) == truth {
                GuardRefinement::Refined(current)
            } else {
                GuardRefinement::Infeasible
            }
        }
        ScalarFact::EitherBoolean => GuardRefinement::Refined(if truth {
            ScalarFact::True
        } else {
            ScalarFact::False
        }),
        ScalarFact::Integer(interval) => GuardRefinement::from_fact(
            refine_integer_equality(interval, ScalarIntegerValue::unsigned(0), !truth)
                .map(ScalarFact::Integer),
        ),
        ScalarFact::Float(range) if !range.may_be_nan() => {
            GuardRefinement::from_fact(range.refine_equality(0.0, !truth).map(ScalarFact::Float))
        }
        ScalarFact::Float(_)
        | ScalarFact::Unreachable
        | ScalarFact::NonNil
        | ScalarFact::MaybeNil
        | ScalarFact::NonExactInteger
        | ScalarFact::Unconstrained
        | ScalarFact::Unknown => GuardRefinement::Undecided,
    }
}

fn refine_integer_equality(
    interval: ScalarIntegerInterval,
    constant: ScalarIntegerValue,
    equality_arm: bool,
) -> Option<ScalarIntegerInterval> {
    let inside = interval.domain().contains(constant)
        && interval.lower() <= constant
        && constant <= interval.upper();
    if equality_arm {
        return inside.then(|| ScalarIntegerInterval::exact(constant, interval.domain()));
    }
    if !inside {
        return Some(interval);
    }
    if interval.exact_value().is_some() {
        return None;
    }
    if constant == interval.lower() {
        let lower = constant.checked_add(ScalarIntegerValue::unsigned(1))?;
        return Some(ScalarIntegerInterval::new(
            lower,
            interval.upper(),
            interval.domain(),
        ));
    }
    if constant == interval.upper() {
        let upper = constant.checked_sub(ScalarIntegerValue::unsigned(1))?;
        return Some(ScalarIntegerInterval::new(
            interval.lower(),
            upper,
            interval.domain(),
        ));
    }
    // An interior exclusion is a hole, which this interval cannot represent.
    Some(interval)
}

fn refine_integer_interval(
    interval: ScalarIntegerInterval,
    relation: IntegerComparison,
    constant: ScalarIntegerValue,
) -> Option<ScalarIntegerInterval> {
    let (lower, upper) = match relation {
        IntegerComparison::LessThan => {
            if interval.lower() >= constant {
                return None;
            }
            let upper_bound = constant
                .checked_sub(ScalarIntegerValue::unsigned(1))
                .expect("subtracting one from a represented nonnegative constant fits");
            (interval.lower(), interval.upper().min(upper_bound))
        }
        IntegerComparison::LessThanOrEqual => {
            if interval.lower() > constant {
                return None;
            }
            (interval.lower(), interval.upper().min(constant))
        }
        IntegerComparison::GreaterThan => {
            if interval.upper() <= constant {
                return None;
            }
            let lower_bound = constant.checked_add(ScalarIntegerValue::unsigned(1))?;
            (interval.lower().max(lower_bound), interval.upper())
        }
        IntegerComparison::GreaterThanOrEqual => {
            if interval.upper() < constant {
                return None;
            }
            (interval.lower().max(constant), interval.upper())
        }
    };
    Some(ScalarIntegerInterval::new(lower, upper, interval.domain()))
}

pub fn unique_binding_origin(procedure: &ProcedureHandle, subject: ValueId) -> Option<ValueId> {
    BindingOriginIndex::new(procedure).unique_binding_origin(subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::{
        MemoryLocationKind, SemanticBudget, SemanticRequest, SemanticWork,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_core::analyzer::model::LanguageDialect;
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
    };
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::text_utils::compute_line_starts;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};

    #[test]
    #[hardwon("#21582: scalar worklist continued after the rule deadline")]
    fn scalar_worklist_observes_cancellation_and_preserves_uncancelled_results() {
        let fixture = Fixture::go(
            "package main\nfunc example(p *int) int { if p != nil { return *p }; return 0 }\n",
            "example",
        );
        let effects = ScalarCallEffects::default();
        let typing = ScalarTyping::default();
        let baseline =
            ScalarStateDerivation::derive_typed(&fixture.procedure, effects, &[], &typing);
        let live = CancellationToken::new();
        let actual = ScalarStateDerivation::try_derive_typed(
            &fixture.procedure,
            effects,
            &[],
            &typing,
            Some(&live),
        )
        .expect("uncancelled derivation completes");
        assert_eq!(baseline.states, actual.states);
        assert_eq!(baseline.feasible_edges, actual.feasible_edges);
        assert_eq!(
            format!("{:?}", baseline.guard_operands),
            format!("{:?}", actual.guard_operands)
        );
        assert!(!fixture.procedure.semantics().memory_locations().is_empty());
        let setup_cancelled = CancellationToken::new();
        SCALAR_TEST_CANCEL
            .with(|slot| *slot.borrow_mut() = Some(("closed", 1, setup_cancelled.clone())));
        assert!(
            closed_scalar_cells(
                &fixture.procedure,
                &BindingOriginIndex::new(&fixture.procedure),
                effects,
                &HashSet::default(),
                &HashSet::default(),
                &Default::default(),
                Some(&setup_cancelled),
            )
            .is_none()
        );
        SCALAR_TEST_CANCEL.with(|slot| assert!(slot.borrow().is_none()));

        let nil_setup_cancelled = CancellationToken::new();
        SCALAR_TEST_CANCEL
            .with(|slot| *slot.borrow_mut() = Some(("closed", 1, nil_setup_cancelled.clone())));
        assert!(
            baseline
                .try_nil_origins(
                    &fixture.procedure,
                    effects,
                    &typing,
                    Some(&nil_setup_cancelled)
                )
                .is_none()
        );
        SCALAR_TEST_CANCEL.with(|slot| assert!(slot.borrow().is_none()));

        let cancelled = CancellationToken::new();
        SCALAR_TEST_CANCEL
            .with(|slot| *slot.borrow_mut() = Some(("worklist", 2, cancelled.clone())));
        assert!(
            ScalarStateDerivation::try_derive_typed(
                &fixture.procedure,
                effects,
                &[],
                &typing,
                Some(&cancelled),
            )
            .is_none()
        );
        SCALAR_TEST_CANCEL.with(|slot| assert!(slot.borrow().is_none()));

        let origins = baseline.nil_origins(&fixture.procedure, effects, &typing);
        let semantics = fixture.procedure.semantics();
        let subject = semantics
            .values()
            .iter()
            .find(|value| matches!(value.kind, SemanticValueKind::Parameter { .. }))
            .unwrap()
            .id;
        let target = semantics.entry_point();
        let cancelled = CancellationToken::new();
        SCALAR_TEST_CANCEL
            .with(|slot| *slot.borrow_mut() = Some(("guarantees", 1, cancelled.clone())));
        let mut work = usize::MAX;
        assert_eq!(
            origins.try_guarantees(subject, target, &mut work, Some(&cancelled)),
            None
        );
        SCALAR_TEST_CANCEL.with(|slot| assert!(slot.borrow().is_none()));
    }

    #[test]
    #[hardwon("#21582: wide scalar worklists ignored cancellation")]
    fn scalar_wide_worklist_stops_during_iteration() {
        let source = format!(
            "package main\ntype node struct {{ n int }}\nfunc nop() {{}}\nfunc many(p *node) {{\n{}\n}}\n",
            "if p != nil { _ = p.n; nop() }\n".repeat(600)
        );
        let fixture = Fixture::go(&source, "many");
        let semantics = fixture.procedure.semantics();
        assert!(semantics.points().len() > 512);
        assert!(semantics.call_sites().len() > 512);
        assert!(semantics.guard_facts().len() > 512);
        let field_loads = semantics
            .points()
            .iter()
            .flat_map(|point| &point.events)
            .filter(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad {
                        kind: brokk_bifrost_analysis::analyzer::semantic::MemoryAccessKind::Field,
                        ..
                    }
                )
            })
            .count();
        assert!(field_loads > 512, "only {field_loads} field loads");
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SCALAR_TEST_CANCEL.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _reset = Reset;
        let cancellation = CancellationToken::new();
        SCALAR_TEST_CANCEL
            .with(|slot| *slot.borrow_mut() = Some(("worklist", 300, cancellation.clone())));
        assert!(
            ScalarStateDerivation::try_derive_typed(
                &fixture.procedure,
                ScalarCallEffects::default(),
                &[],
                &ScalarTyping::default(),
                Some(&cancellation)
            )
            .is_none()
        );
        SCALAR_TEST_CANCEL.with(|slot| {
            assert!(
                slot.borrow().is_none(),
                "worklist did not reach the test checkpoint"
            )
        });
    }

    fn exact_integer(value: u128) -> ScalarFact {
        ScalarFact::Integer(ScalarIntegerInterval::exact(
            ScalarIntegerValue::unsigned(value),
            ScalarIntegerDomain::Mathematical,
        ))
    }

    struct Fixture {
        _project: BuiltInlineTestProject,
        procedure: ProcedureHandle,
    }

    impl Fixture {
        fn go(source: &str, name: &str) -> Self {
            Self::source(Language::Go, "main.go", source, name)
        }

        fn java(source: &str, name: &str) -> Self {
            Self::source(Language::Java, "C.java", source, name)
        }

        /// Java declaration seeds from `source`, which built this fixture.
        fn java_seeds(&self, source: &str) -> ScalarSeeds {
            let file = self._project.file("C.java");
            let tree =
                parse_tree_for_language(&file, Language::Java, source).expect("Java source parses");
            let prepared = PreparedSyntaxTree::new(
                PreparedSyntaxSource::Exact(Arc::from(source)),
                tree,
                compute_line_starts(source),
                LanguageDialect::Standard(Language::Java),
                PreparedSourceOrigin::Disk,
            );
            java_scalar_seeds(&self.procedure, &prepared)
        }

        /// The derivation with Java's declared entry facts and binding types.
        fn java_typed(&self, source: &str) -> ScalarStateDerivation {
            let seeds = self.java_seeds(source);
            ScalarStateDerivation::derive_typed(
                &self.procedure,
                ScalarCallEffects::default(),
                &seeds.entry_facts,
                &seeds.typing,
            )
        }

        fn source(language: Language, filename: &str, source: &str, name: &str) -> Self {
            let project = InlineTestProject::with_language(language)
                .file(filename, source)
                .build();
            let file = project.file(filename);
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut budget =
                SemanticBudget::new(SemanticWork::default_limits()).expect("valid test budget");
            let outcome = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("semantics materialize");
            let artifact = outcome
                .available_value()
                .cloned()
                .unwrap_or_else(|| panic!("semantics are available: {outcome:#?}"));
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
                        == Some(name)
                })
                .map(|procedure| procedure.id())
                .and_then(|id| artifact.procedure_handle(id))
                .unwrap_or_else(|| panic!("missing procedure {name}"));
            Self {
                _project: project,
                procedure,
            }
        }

        /// The scalar facts of every call argument, in call-site order.
        ///
        /// A Go index expression is evaluated into a temporary before the
        /// memory location is built, so a call argument is the closest
        /// stand-in for the value a concurrency consumer asks about.
        fn call_argument_facts(&self) -> Vec<ScalarFact> {
            let derivation = ScalarStateDerivation::derive(&self.procedure);
            let semantics = self.procedure.semantics();
            semantics
                .call_sites()
                .iter()
                .flat_map(|call| {
                    call.arguments
                        .iter()
                        .map(|argument| derivation.fact_at(call.point, argument.value))
                        .collect::<Vec<_>>()
                })
                .collect()
        }

        fn field_base_facts(&self) -> Vec<ScalarFact> {
            let derivation = ScalarStateDerivation::derive(&self.procedure);
            self.field_base_facts_from(&derivation)
        }

        fn field_base_facts_from(&self, derivation: &ScalarStateDerivation) -> Vec<ScalarFact> {
            let semantics = self.procedure.semantics();
            semantics
                .points()
                .iter()
                .flat_map(|point| {
                    point.events.iter().filter_map(|event| match event.effect {
                        SemanticEffect::MemoryLoad { location, .. } => {
                            let (MemoryLocationKind::Field { base, .. }
                            | MemoryLocationKind::Property { base, .. }) =
                                &semantics.memory_location(location)?.kind
                            else {
                                return None;
                            };
                            Some(derivation.fact_at(point.id, *base))
                        }
                        _ => None,
                    })
                })
                .collect()
        }
    }

    #[test]
    #[hardwon("#8412: a generated table initializer made scalar states points x values")]
    fn long_straight_line_shares_scalar_leaves() {
        let mut source = String::from("package main\nfunc run() {\nvar x int\n");
        for n in 0..1024 {
            source.push_str(&format!("x = {n}\n"));
        }
        source.push_str("_ = x\n}\n");
        let fixture = Fixture::go(&source, "run");
        let derivation = ScalarStateDerivation::derive(&fixture.procedure);
        let points = derivation.states.iter().flatten().count();
        let values = fixture.procedure.semantics().values().len();
        assert!(
            points > 1000 && values > 1000,
            "{points} points, {values} values"
        );
        assert!(
            derivation.distinct_leaf_count() <= values.div_ceil(SCALAR_LEAF_WIDTH) + points * 4
        );
    }

    fn assert_equality_keeps_both_arms(fixture: &Fixture, constant: u128) {
        let semantics = fixture.procedure.semantics();
        let guard = semantics
            .guard_facts()
            .iter()
            .find(|guard| {
                matches!(
                    guard.predicate,
                    GuardPredicate::ConstantEquality {
                        negated: false,
                        constant: value,
                    } if semantics.value(value).is_some_and(|value| {
                        matches!(value.kind, SemanticValueKind::UnsignedInteger(value) if value == constant)
                    })
                )
            })
            .unwrap_or_else(|| panic!("missing equality guard against {constant}: {semantics:#?}"));
        let derivation = ScalarStateDerivation::derive(&fixture.procedure);
        assert_eq!(
            derivation.guard_operand_fact(&fixture.procedure, guard),
            Some(ScalarFact::Unknown),
            "the equality operand must stay unknown: {semantics:#?}"
        );
        assert!(derivation.is_reachable(guard.point));
        assert!(derivation.edge_is_feasible(guard.true_edge.expect("true arm")));
        assert!(derivation.edge_is_feasible(guard.false_edge.expect("false arm")));
    }

    #[test]
    #[hardwon(
        "#16101: a direct mutable call must not change how a later closure captures its binding"
    )]
    fn captured_binding_consistent_with_and_without_prior_borrow() {
        for borrow in ["", "call(&mut x);"] {
            let source = format!(
                "fn call(_: &mut i32) {{}} fn run() {{ let mut x = 0; {borrow} let c = || use_value(x); c(); }} fn use_value(_: i32) {{}}"
            );
            let fixture = Fixture::source(Language::Rust, "main.rs", &source, "run");
            let sem = fixture.procedure.semantics();
            let capture = sem.captures().first().expect("capture emitted");
            let CaptureSource::Value(binding) = capture.captured else {
                panic!("binding capture")
            };
            let aliases =
                crate::flow_state::address_alias_values(sem, &HashSet::from_iter([binding]));
            assert!(!aliases.contains(&binding));
            assert!(
                !crate::flow_state::address_escape_points(sem, &aliases, &[])
                    .contains(&capture.point)
            );
            assert!(
                shared_capture_bindings(&fixture.procedure, None)
                    .unwrap()
                    .contains(&binding)
            );
        }
    }

    #[test]
    #[hardwon("#16101: retained address carriers must remain escapes")]
    fn indirect_borrows_still_escape() {
        for source in [
            "fn call(_: &mut i32) {} fn run() { let mut x = 0; let p = &mut x; call(p); }",
            "fn call(_: &mut i32) {} fn run() { let mut x = 0; let p = &mut x; let q = p; call(q); }",
        ] {
            let fixture = Fixture::source(Language::Rust, "main.rs", source, "run");
            let semantics = fixture.procedure.semantics();
            let address = semantics
                .values()
                .iter()
                .find(|v| v.kind == SemanticValueKind::Address)
                .expect("borrow emitted")
                .id;
            let aliases = crate::value_flow::identity_alias_closure(
                semantics,
                &HashSet::from_iter([address]),
            );
            let call = semantics
                .call_sites()
                .iter()
                .find(|call| {
                    call.arguments
                        .iter()
                        .any(|arg| aliases.contains(&arg.value))
                })
                .expect("the indirect call uses the retained address");
            assert!(
                crate::flow_state::address_escape_points(semantics, &aliases, &[])
                    .contains(&call.point)
            );
        }
    }

    #[test]
    #[hardwon(
        "#16101: borrowing an address carrier and capturing it must preserve the original address"
    )]
    fn address_carrier_remains_aliased_through_borrow_and_capture() {
        let fixture = Fixture::source(
            Language::Rust,
            "main.rs",
            "fn call(_: &mut &mut i32) {} fn use_value(_: &mut i32) {} fn run() { let mut x = 0; let mut p = &mut x; call(&mut p); let c = || use_value(p); c(); }",
            "run",
        );
        let sem = fixture.procedure.semantics();
        let capture = sem.captures().first().expect("carrier capture emitted");
        let CaptureSource::Value(binding) = capture.captured else {
            panic!("carrier binding")
        };
        let address = sem
            .points()
            .iter()
            .flat_map(|p| &p.events)
            .find_map(|e| match e.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                } if target == binding
                    && sem
                        .value(source)
                        .is_some_and(|v| v.kind == SemanticValueKind::Address) =>
                {
                    Some(source)
                }
                _ => None,
            })
            .expect("mutable carrier writeback emitted");
        assert!(crate::value_flow::is_self_addressed_writeback(
            sem,
            ValueFlowKind::LanguageDefined,
            address,
            binding,
            &mut None
        ));
        let origins = BindingOriginIndex::new(&fixture.procedure);
        let referent = origins
            .addressed_binding_origins(address)
            .bindings()
            .iter()
            .next()
            .copied()
            .expect("carrier origin");
        assert_eq!(referent, binding);
        let initial_address = sem
            .values()
            .iter()
            .filter(|v| v.kind == SemanticValueKind::Address && v.id != address)
            .find(|v| {
                crate::value_flow::identity_alias_closure(sem, &HashSet::from_iter([v.id]))
                    .contains(&binding)
            })
            .expect("original borrow still reaches carrier")
            .id;
        let aliases =
            crate::value_flow::identity_alias_closure(sem, &HashSet::from_iter([initial_address]));
        assert!(
            crate::flow_state::address_escape_points(sem, &aliases, &[]).contains(&capture.point)
        );
    }

    #[test]
    #[hardwon("#16101: a call result alongside transparent flow leaves the address origin unknown")]
    fn call_result_with_transparent_origin_is_not_writeback() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            ProcedureId, ProcedureSemanticsParts, SemanticArtifact,
        };
        let fixture = Fixture::source(
            Language::Rust,
            "main.rs",
            "fn call(_: &mut i32) -> i32 { 0 } fn run() { let mut x = 0; call(&mut x); }",
            "run",
        );
        let original = &fixture.procedure;
        let sem = original.semantics();
        let (address, binding) = sem
            .points()
            .iter()
            .flat_map(|p| &p.events)
            .find_map(|e| match e.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                } if sem
                    .value(source)
                    .is_some_and(|v| v.kind == SemanticValueKind::Address) =>
                {
                    Some((source, target))
                }
                _ => None,
            })
            .expect("writeback emitted");
        assert!(crate::value_flow::is_self_addressed_writeback(
            sem,
            ValueFlowKind::LanguageDefined,
            address,
            binding,
            &mut None
        ));
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            sem.locator().clone(),
            sem.kind(),
            sem.source(),
            sem.evidence(),
            sem.properties(),
        );
        parts.values = sem.values().to_vec();
        parts.allocations = sem.allocations().to_vec();
        parts.memory_locations = sem.memory_locations().to_vec();
        parts.captures = sem.captures().to_vec();
        parts.call_sites = sem.call_sites().to_vec();
        parts
            .call_sites
            .iter_mut()
            .find(|call| call.arguments.iter().any(|arg| arg.value == address))
            .unwrap()
            .result = Some(address);
        parts.source_mappings = sem.source_mappings().to_vec();
        parts.evidence_rows = sem.evidence_rows().to_vec();
        parts.gaps = sem.gaps().to_vec();
        parts.blocks = sem.blocks().to_vec();
        parts.points = sem.points().to_vec();
        parts.control_edges = sem.control_edges().to_vec();
        let mut cyclic = parts.clone();
        cyclic.call_sites = sem.call_sites().to_vec();
        let point = cyclic.points.iter_mut().find(|p| p.events.iter().any(|e| matches!(e.effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, source, target } if source == address && target == binding))).expect("writeback point");
        let mut events = point.events.to_vec();
        let mut assignment = events.iter().find(|e| matches!(e.effect, SemanticEffect::ValueFlow { kind: ValueFlowKind::LanguageDefined, source, target } if source == address && target == binding)).unwrap().clone();
        assignment.effect = SemanticEffect::Assignment {
            target: binding,
            value: address,
        };
        events.push(assignment);
        point.events = events.into_boxed_slice();
        let cyclic = SemanticArtifact::try_new(
            original.artifact().key().clone(),
            original.artifact().capabilities().clone(),
            vec![cyclic],
        )
        .expect("cyclic assignment artifact validates");
        let aliases = crate::value_flow::identity_alias_closure(
            &cyclic.procedures()[0],
            &HashSet::from_iter([address]),
        );
        assert!(
            aliases.contains(&binding),
            "a real Assignment must remain in the closure"
        );
        let artifact = SemanticArtifact::try_new(
            original.artifact().key().clone(),
            original.artifact().capabilities().clone(),
            vec![parts],
        )
        .expect("mixed producer artifact validates");
        let mixed = &artifact.procedures()[0];
        assert!(!crate::value_flow::is_self_addressed_writeback(
            mixed,
            ValueFlowKind::LanguageDefined,
            address,
            binding,
            &mut None
        ));
    }

    #[test]
    #[hardwon("#16101: mixed and cyclic address origins must not be treated as writeback")]
    fn ambiguous_and_cyclic_origins_fail_closed() {
        let fixture = Fixture::source(
            Language::Rust,
            "main.rs",
            "fn call(_: &mut i32) {} fn run(mut x: i32, y: i32) { call(&mut x); let _ = y; }",
            "run",
        );
        let sem = fixture.procedure.semantics();
        let (address, binding) = sem
            .points()
            .iter()
            .flat_map(|p| &p.events)
            .find_map(|e| match e.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                } if sem
                    .value(source)
                    .is_some_and(|v| v.kind == SemanticValueKind::Address) =>
                {
                    Some((source, target))
                }
                _ => None,
            })
            .expect("writeback emitted");
        let other = sem
            .values()
            .iter()
            .find(|v| matches!(v.kind, SemanticValueKind::Parameter { ordinal: 1, .. }))
            .unwrap()
            .id;
        for predecessors in [
            vec![Some(binding), Some(other)],
            vec![Some(binding), None],
            vec![Some(binding), Some(address)],
            vec![],
        ] {
            let mut index = Some(HashMap::from_iter([(address, predecessors)]));
            assert!(!crate::value_flow::is_self_addressed_writeback(
                sem,
                ValueFlowKind::LanguageDefined,
                address,
                binding,
                &mut index
            ));
        }
        assert!(!crate::value_flow::is_self_addressed_writeback(
            sem,
            ValueFlowKind::LanguageDefined,
            binding,
            other,
            &mut None
        ));
        assert!(!crate::value_flow::is_self_addressed_writeback(
            sem,
            ValueFlowKind::Local,
            address,
            binding,
            &mut None
        ));
    }

    #[test]
    #[hardwon(
        "#16101: a by-value call after an overwrite cannot write through an earlier nonretained borrow"
    )]
    fn later_by_value_call_preserves_scalar_overwrite() {
        let fixture = Fixture::source(
            Language::Rust,
            "main.rs",
            "fn borrow(_: &mut i32) {} fn other(_: i32) {} fn run() -> bool { let mut x = 0; borrow(&mut x); x = 1; other(x); if x == 1 { true } else { false } }",
            "run",
        );
        let sem = fixture.procedure.semantics();
        let borrow = sem
            .call_sites()
            .iter()
            .find(|call| {
                call.arguments.iter().any(|arg| {
                    sem.value(arg.value)
                        .is_some_and(|v| v.kind == SemanticValueKind::Address)
                })
            })
            .expect("borrow call emitted");
        let result = ScalarStateDerivation::derive_with_call_effects(
            &fixture.procedure,
            ScalarCallEffects {
                modeled_address_calls: &[borrow.id],
                reference_receiver_calls: &[],
                edge_writes: &[],
                infeasible_edges: &[],
            },
        );
        let guard = sem.guard_facts().first().expect("comparison evaluated");
        assert!(result.is_reachable(guard.point));
        assert!(result.edge_is_feasible(guard.true_edge.expect("true edge")));
        assert!(!result.edge_is_feasible(guard.false_edge.expect("false edge")));
    }

    #[test]
    #[hardwon("#16101: call writeback made later by-value arguments into address escapes")]
    fn direct_writeback_is_not_an_address_alias() {
        for source in [
            "fn call(_: &mut i32) {} fn other(_: i32) {} fn run() { let mut x = 0; call(&mut x); x = 1; other(x); }",
            "fn call(_: &mut i32) {} fn other(_: i32) {} fn run(mut x: i32) { call(&mut x); x = 1; other(x); }",
            "struct S(i32); fn call(_: &mut S) {} fn other(_: S) {} impl S { fn run(mut self) { call(&mut self); other(self); } }",
        ] {
            let fixture = Fixture::source(Language::Rust, "main.rs", source, "run");
            let semantics = fixture.procedure.semantics();
            let (address, binding) = semantics
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .find_map(|event| match event.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if semantics
                        .value(source)
                        .is_some_and(|v| v.kind == SemanticValueKind::Address)
                        && semantics.value(target).is_some_and(|v| {
                            matches!(
                                v.kind,
                                SemanticValueKind::Local
                                    | SemanticValueKind::Parameter { .. }
                                    | SemanticValueKind::Receiver { .. }
                            )
                        }) =>
                    {
                        Some((source, target))
                    }
                    _ => None,
                })
                .expect("direct mutable call emits its writeback");
            let aliases = crate::value_flow::identity_alias_closure(
                semantics,
                &HashSet::from_iter([address]),
            );
            assert!(aliases.contains(&address));
            assert!(
                !aliases.contains(&binding),
                "direct call writeback must be excluded"
            );
            let escape = crate::flow_state::address_escape_points(semantics, &aliases, &[]);
            let call = semantics
                .call_sites()
                .iter()
                .find(|call| call.arguments.iter().any(|arg| arg.value == address))
                .expect("borrow passed to a call");
            assert!(
                escape.contains(&call.point),
                "the mutable call remains a writer"
            );
            let other = semantics
                .call_sites()
                .iter()
                .find(|other| other.id != call.id)
                .expect("later by-value call emitted");
            assert!(
                !escape.contains(&other.point),
                "by-value call must not become an address escape"
            );
        }
    }

    #[test]
    #[hardwon("#6409: aggregate-held mutable borrows must escape before an implicit Drop call")]
    fn destructor_borrow_is_an_escaped_scalar_writer() {
        for construction in ["Guard { value: &mut x }", "make(&mut x)"] {
            let source = format!(
                r#"
struct Guard<'a> {{ value: &'a mut u8 }}
impl Drop for Guard<'_> {{ fn drop(&mut self) {{ *self.value = 1; }} }}
fn make(value: &mut u8) -> Guard<'_> {{ Guard {{ value }} }}
fn run() -> bool {{
    let mut x = 0u8;
    {{ let _guard = {construction}; }}
    if x == 0 {{ true }} else {{ false }}
}}
"#
            );
            let fixture = Fixture::source(Language::Rust, "main.rs", &source, "run");
            let semantics = fixture.procedure.semantics();
            let guard = semantics
                .guard_facts()
                .first()
                .expect("the post-Drop scalar guard ran");
            let operand = guard_operand(guard).expect("scalar guard operand");
            let origins = BindingOriginIndex::new(&fixture.procedure);
            let binding = origins.unique_binding_origin(operand).unwrap_or(operand);
            let taken = address_taken_bindings(&origins, None).unwrap();
            let (escaped, _) =
                address_escape_bindings(&fixture.procedure, &[], &taken, &Default::default(), None)
                    .expect("uncancelled address escape analysis completes");
            assert!(
                escaped.contains(&binding),
                "borrow must escape into the guard: {semantics:#?}"
            );
            // #10879: implicit-drop omission gaps are scoped to the dropped value
            assert!(
                semantics
                    .logical_gaps()
                    .any(|gap| gap.base.capability == SemanticCapability::Calls
                        && matches!(gap.subject(), SemanticGapSubject::Value(_))),
                "implicit release point must exist"
            );
            // #6409: these real producer facts retain their cross-consumer
            // meaning. Relevance must not rely on narrowed impact rows.
            let cleanup = semantics
                .logical_gaps()
                .find(|gap| {
                    gap.base.capability == SemanticCapability::CleanupControlFlow
                        && matches!(gap.subject(), SemanticGapSubject::Value(_))
                })
                .expect("cleanup fact");
            assert!(
                cleanup.base.impacts.contains(SemanticGapImpact::ValueFlow)
                    && cleanup
                        .base
                        .impacts
                        .contains(SemanticGapImpact::ReturnTransfer)
            );
            assert!(
                semantics.logical_gaps().any(|gap| gap.base.capability
                    == SemanticCapability::ResourceManagement
                    && matches!(gap.subject(), SemanticGapSubject::Value(_))
                    && gap.base.point == cleanup.base.point
                    && gap.base.impacts.contains(SemanticGapImpact::CallEvaluation)),
                "the resource fact at cleanup must retain CallEvaluation"
            );
            let scalar = ScalarStateDerivation::derive(&fixture.procedure);
            assert_eq!(
                scalar.guard_operand_fact(&fixture.procedure, guard),
                Some(ScalarFact::Unknown)
            );
        }
    }

    #[test]
    fn scalar_state_dereference_store_with_two_branch_targets_keeps_both_arms() {
        let fixture = Fixture::go(
            r#"package sample
func run(flag bool) bool {
    value := 0
    other := 0
    pointer := &value
    if flag { pointer = &other }
    *pointer = 2
    if value == 2 { return true }
    return false
}
"#,
            "run",
        );
        assert_equality_keeps_both_arms(&fixture, 2);
    }

    #[test]
    #[hardwon(
        "a0c81b15b025: exact Boolean predicate facts must select only feasible Go branch edges"
    )]
    fn boolean_entry_facts_select_only_feasible_branches() {
        let fixture = Fixture::go(
            "package sample\nfunc yes() {}\nfunc no() {}\nfunc run(stop bool) { if stop { yes() } else { no() } }\n",
            "run",
        );
        let semantics = fixture.procedure.semantics();
        let formal = semantics
            .values()
            .iter()
            .find(|value| matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. }))
            .expect("Boolean formal")
            .id;
        let [yes, no] = semantics.call_sites() else {
            panic!("two branch calls");
        };
        for (fact, expected) in [
            (ScalarFact::True, [true, false]),
            (ScalarFact::False, [false, true]),
            (ScalarFact::Unconstrained, [true, true]),
            (ScalarFact::Unknown, [true, true]),
        ] {
            let state = ScalarStateDerivation::derive_with_entry_facts(
                &fixture.procedure,
                ScalarCallEffects::default(),
                &[ScalarEntryFact {
                    target: formal,
                    fact,
                }],
            );
            assert_eq!(
                [state.is_reachable(yes.point), state.is_reachable(no.point)],
                expected,
                "entry {fact:?}, guards {:?}",
                semantics.guard_facts()
            );
        }
    }

    #[test]
    fn integer_equality_intersects_bounds_and_keeps_unrepresentable_holes_open() {
        let domain = ScalarIntegerDomain::signed(8);
        let value = |negative, magnitude| ScalarIntegerValue::new(negative, magnitude);
        let interval = ScalarIntegerInterval::new(value(true, 2), value(false, 8), domain);
        assert_eq!(
            refine_integer_equality(interval, value(false, 3), true),
            Some(ScalarIntegerInterval::exact(value(false, 3), domain))
        );
        assert_eq!(
            refine_integer_equality(interval, value(false, 9), true),
            None
        );
        assert_eq!(
            refine_integer_equality(interval, value(false, 3), false),
            Some(interval)
        );
        assert_eq!(
            refine_integer_equality(interval, value(true, 2), false),
            Some(ScalarIntegerInterval::new(
                value(true, 1),
                value(false, 8),
                domain
            ))
        );
        assert_eq!(
            refine_integer_equality(interval, value(false, 8), false),
            Some(ScalarIntegerInterval::new(
                value(true, 2),
                value(false, 7),
                domain
            ))
        );
        assert_eq!(
            refine_integer_equality(
                ScalarIntegerInterval::exact(value(false, 3), domain),
                value(false, 3),
                false
            ),
            None
        );
        assert_eq!(
            refine_integer_equality(interval, value(false, 200), false),
            Some(interval)
        );
    }

    fn float(value: f64) -> ScalarFact {
        ScalarFact::Float(ScalarFloatRange::exact(value))
    }

    fn signed32(lower: i128, upper: i128) -> ScalarFact {
        let value = |value: i128| ScalarIntegerValue::new(value < 0, value.unsigned_abs());
        ScalarFact::Integer(ScalarIntegerInterval::new(
            value(lower),
            value(upper),
            ScalarIntegerDomain::signed(32),
        ))
    }

    fn bound(value: f64, inclusive: bool) -> ScalarFloatBound {
        ScalarFloatBound::new(value, inclusive)
    }

    #[test]
    fn float_order_keeps_exclusive_bounds_and_sends_nan_to_the_false_arm() {
        let any = ScalarFloatRange::any();
        let below = any
            .refine_order(IntegerComparison::LessThan, 3.0, true)
            .expect("x < 3 is possible");
        assert_eq!(
            below.ordered(),
            Some((bound(f64::NEG_INFINITY, true), bound(3.0, false)))
        );
        assert!(
            !below.may_be_nan(),
            "an ordered comparison with NaN is false"
        );
        let not_below = any
            .refine_order(IntegerComparison::LessThan, 3.0, false)
            .expect("!(x < 3) is possible");
        assert_eq!(
            not_below.ordered(),
            Some((bound(3.0, true), bound(f64::INFINITY, true)))
        );
        assert!(not_below.may_be_nan(), "NaN takes the false arm");

        // `x < 3` excludes 3 itself, so `x >= 3` is infeasible, while
        // `x <= 3` and `x >= 3` meet at exactly 3.
        assert_eq!(
            below.refine_order(IntegerComparison::GreaterThanOrEqual, 3.0, true),
            None
        );
        let at_most = any
            .refine_order(IntegerComparison::LessThanOrEqual, 3.0, true)
            .expect("x <= 3");
        let exact = at_most
            .refine_order(IntegerComparison::GreaterThanOrEqual, 3.0, true)
            .expect("x <= 3 && x >= 3");
        assert_eq!(exact.exact_value(), Some(3.0));
        // The false arm of `x >= 3` below 3 still admits NaN only when the
        // range did.
        assert_eq!(
            exact.refine_order(IntegerComparison::GreaterThanOrEqual, 3.0, false),
            None
        );
        assert_eq!(
            any.refine_order(IntegerComparison::GreaterThanOrEqual, 3.0, false)
                .expect("NaN or below 3")
                .refine_nan(true)
                .map(ScalarFloatRange::ordered),
            Some(None)
        );
    }

    #[test]
    fn float_equality_removes_bounds_only_and_nan_tests_split_the_range() {
        let closed = ScalarFloatRange::new(Some((bound(3.0, true), bound(5.0, true))), false)
            .expect("nonempty");
        assert_eq!(
            closed
                .refine_equality(3.0, false)
                .map(ScalarFloatRange::ordered),
            Some(Some((bound(3.0, false), bound(5.0, true))))
        );
        assert_eq!(
            closed.refine_equality(4.0, false),
            Some(closed),
            "an interior hole is not representable"
        );
        assert_eq!(closed.refine_equality(6.0, true), None);
        assert_eq!(
            ScalarFloatRange::exact(3.0).refine_equality(3.0, false),
            None
        );
        // IEEE equality does not distinguish the zeros.
        assert_eq!(
            ScalarFloatRange::exact(-0.0).refine_equality(0.0, true),
            Some(ScalarFloatRange::exact(0.0))
        );

        let any = ScalarFloatRange::any();
        let nan = any.refine_nan(true).expect("any may be NaN");
        assert!(nan.may_be_nan() && nan.ordered().is_none());
        assert_eq!(
            nan.refine_order(IntegerComparison::LessThan, 1.0, true),
            None
        );
        assert_eq!(nan.refine_equality(1.0, true), None);
        assert_eq!(nan.refine_equality(1.0, false), Some(nan));
        assert_eq!(ScalarFloatRange::exact(1.0).refine_nan(true), None);
        assert_eq!(
            any.refine_nan(false).map(ScalarFloatRange::may_be_nan),
            Some(false)
        );
    }

    #[test]
    fn float_facts_join_as_hulls_and_integers_join_only_when_exact() {
        let hull = float(1.5).join(float(-2.0));
        let ScalarFact::Float(range) = hull else {
            panic!("floats join as a range: {hull:?}");
        };
        assert_eq!(range.ordered(), Some((bound(-2.0, true), bound(1.5, true))));
        assert_eq!(hull.label(), "float_range");
        assert_eq!(float(1.5).label(), "exact_float");

        let mixed = exact_integer(3).join(float(1.5));
        assert_eq!(
            mixed,
            ScalarFact::Float(
                ScalarFloatRange::new(Some((bound(1.5, true), bound(3.0, true))), false)
                    .expect("nonempty")
            )
        );
        assert_eq!(
            exact_integer((1 << 53) + 1).join(float(1.5)),
            ScalarFact::Unknown,
            "an integer beyond 2^53 is not exactly a binary64 value"
        );
        assert_eq!(float(1.5).widen(float(2.5)), float(1.5).join(float(2.5)));

        let unconstrained = ScalarFact::Unconstrained;
        assert_eq!(unconstrained.join(exact_integer(3)), unconstrained);
        assert_eq!(exact_integer(3).join(unconstrained), unconstrained);
        assert_eq!(unconstrained.join(ScalarFact::Unknown), ScalarFact::Unknown);
        assert_eq!(ScalarFact::Unknown.join(unconstrained), ScalarFact::Unknown);
        assert_eq!(ScalarFact::Unreachable.join(unconstrained), unconstrained);
        assert_eq!(unconstrained.widen(float(1.5)), unconstrained);
    }

    #[test]
    fn typed_stores_take_the_declared_representation_or_become_unknown() {
        let byte = ScalarBindingType::MachineInteger(ScalarIntegerDomain::signed(8));
        assert_eq!(
            byte.store(exact_integer(100)),
            ScalarFact::Integer(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(100),
                ScalarIntegerDomain::signed(8),
            ))
        );
        assert_eq!(byte.store(exact_integer(200)), ScalarFact::Unknown);
        assert_eq!(byte.store(float(1.0)), ScalarFact::Unknown);
        assert_eq!(byte.store(ScalarFact::Nil), ScalarFact::Nil);

        assert_eq!(
            ScalarBindingType::Binary64.store(exact_integer(1 << 53)),
            float((1_u64 << 53) as f64)
        );
        assert_eq!(
            ScalarBindingType::Binary64.store(exact_integer((1 << 53) + 1)),
            ScalarFact::Unknown,
            "binary64 would round 2^53 + 1"
        );
        assert_eq!(
            ScalarBindingType::Binary32.store(exact_integer(1 << 24)),
            float((1_u64 << 24) as f64)
        );
        assert_eq!(
            ScalarBindingType::Binary32.store(exact_integer((1 << 24) + 1)),
            ScalarFact::Unknown,
            "binary32 would round 2^24 + 1"
        );
        assert_eq!(ScalarBindingType::Binary64.store(float(0.5)), float(0.5));

        let safe = ScalarBindingType::DynamicBinary64.store(exact_integer((1 << 53) - 1));
        assert!(
            matches!(safe, ScalarFact::Integer(interval)
                if interval.domain() == ScalarIntegerDomain::signed(54)),
            "{safe:?}"
        );
        assert_eq!(
            ScalarBindingType::DynamicBinary64.store(exact_integer(1 << 60)),
            ScalarFact::Unknown
        );
        assert_eq!(
            ScalarBindingType::DynamicBinary64.store(ScalarFact::True),
            ScalarFact::True
        );

        // Signed overflow within the declared domain is unknown; unsigned
        // arithmetic wraps in its declared machine domain.
        let ScalarFact::Integer(max) = byte.store(exact_integer(127)) else {
            panic!("127 is a byte");
        };
        assert_eq!(
            max.add_interval(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(1),
                max.domain()
            )),
            ScalarIntegerArithmetic::Overflow
        );
    }

    #[test]
    fn mixed_comparisons_decide_only_where_promotion_is_exact() {
        let x = signed32(0, 10);
        assert_eq!(
            refine_numeric_order(x, float(2.5), IntegerComparison::LessThan, true),
            GuardRefinement::Refined(signed32(0, 2))
        );
        assert_eq!(
            refine_numeric_order(x, float(2.5), IntegerComparison::LessThan, false),
            GuardRefinement::Refined(signed32(3, 10))
        );
        assert_eq!(
            refine_numeric_order(x, float(-0.5), IntegerComparison::LessThan, true),
            GuardRefinement::Infeasible
        );
        assert_eq!(
            refine_numeric_equality(x, float(2.5), true),
            GuardRefinement::Infeasible,
            "an integer never equals a fractional constant"
        );
        assert_eq!(
            refine_numeric_equality(x, float(2.5), false),
            GuardRefinement::Refined(x)
        );
        // 2^24 may be a Java float literal, to which an int operand rounds.
        let full = signed32(i128::from(i32::MIN), i128::from(i32::MAX));
        assert_eq!(
            refine_numeric_order(
                full,
                float((1_u64 << 24) as f64),
                IntegerComparison::LessThan,
                true
            ),
            GuardRefinement::Undecided
        );
        // 2^24 + 1 is not a binary32 value, so it is a binary64 constant, to
        // which every int converts exactly.
        assert_eq!(
            refine_numeric_order(
                full,
                float(((1_u64 << 24) + 1) as f64),
                IntegerComparison::GreaterThan,
                true
            ),
            GuardRefinement::Refined(signed32((1 << 24) + 2, i128::from(i32::MAX)))
        );

        let any = ScalarFact::Float(ScalarFloatRange::any());
        assert_eq!(
            refine_numeric_order(
                any,
                exact_integer((1 << 24) + 1),
                IntegerComparison::LessThan,
                true
            ),
            GuardRefinement::Undecided,
            "a binary32 operand would round the constant"
        );
        let GuardRefinement::Refined(ScalarFact::Float(below)) = refine_numeric_order(
            any,
            exact_integer(100_000_000),
            IntegerComparison::LessThan,
            true,
        ) else {
            panic!("10^8 is exactly a binary32 value");
        };
        assert_eq!(
            below.ordered().map(|(_, upper)| upper),
            Some(bound(1e8, false))
        );
        assert_eq!(
            refine_numeric_order(any, ScalarFact::Unknown, IntegerComparison::LessThan, true),
            GuardRefinement::Undecided
        );
    }

    #[test]
    fn truthiness_decides_known_scalars_and_leaves_possible_nan_open() {
        let zero = exact_integer(0);
        assert_eq!(refine_truth(zero, true), GuardRefinement::Infeasible);
        assert_eq!(refine_truth(zero, false), GuardRefinement::Refined(zero));
        assert_eq!(
            refine_truth(exact_integer(2), false),
            GuardRefinement::Infeasible
        );
        assert_eq!(
            refine_truth(ScalarFact::Nil, true),
            GuardRefinement::Infeasible
        );
        assert_eq!(
            refine_truth(ScalarFact::EitherBoolean, false),
            GuardRefinement::Refined(ScalarFact::False)
        );
        assert_eq!(refine_truth(float(0.0), true), GuardRefinement::Infeasible);
        assert_eq!(
            refine_truth(float(-0.0), false),
            GuardRefinement::Refined(float(0.0))
        );
        assert_eq!(refine_truth(float(0.5), false), GuardRefinement::Infeasible);
        // NaN is falsy in JavaScript and truthy in Python.
        assert_eq!(
            refine_truth(ScalarFact::Float(ScalarFloatRange::any()), true),
            GuardRefinement::Undecided
        );
        assert_eq!(
            refine_truth(ScalarFact::NonNil, true),
            GuardRefinement::Undecided
        );
        assert_eq!(
            refine_truth(ScalarFact::MaybeNil, false),
            GuardRefinement::Undecided
        );
        assert_eq!(
            refine_truth(ScalarFact::Unconstrained, false),
            GuardRefinement::Undecided
        );

        assert_eq!(
            refine_nan(exact_integer(1), true),
            GuardRefinement::Infeasible,
            "an integer is never NaN"
        );
        assert_eq!(
            refine_nan(ScalarFact::Unknown, true),
            GuardRefinement::Undecided
        );
        assert_eq!(
            refine_nan(ScalarFact::Unconstrained, true),
            GuardRefinement::Undecided
        );
    }

    #[test]
    #[hardwon(
        "be0eb46d6b9a: an exact Java integral write must replace the incoming interval before later guards"
    )]
    fn java_direct_integral_writes_replace_prior_interval_with_exact_literal() {
        for source in [
            "class C { boolean f(int x) { if (x > 5) { x = 1; if (x < 3) return true; } return false; } }",
            // #10905 folds a comparison over an effectively final
            // literal-initialized local to ConstantBoolean at lowering.
            // Writing the local again keeps this declaration literal feeding
            // an ordered guard, so the interval replacement stays exercised.
            "class C { boolean f() { int x = 1; if (x < 3) return true; x = 2; return false; } }",
        ] {
            let fixture = Fixture::java(source, "f");
            let semantics = fixture.procedure.semantics();
            let scalar = fixture.java_typed(source);
            let inner = semantics
                .guard_facts()
                .iter()
                .find(|guard| {
                    matches!(
                        guard.predicate,
                        GuardPredicate::OrderedIntegerComparison {
                            relation: IntegerComparison::LessThan,
                            constant,
                        } if semantics.value(constant).is_some_and(|value| value.kind == SemanticValueKind::UnsignedInteger(3))
                    )
                })
                .expect("inner comparison is normalized");
            assert!(scalar.is_reachable(inner.point), "{source}");
            assert!(
                scalar.edge_is_feasible(inner.true_edge.expect("true edge")),
                "{source}"
            );
            assert!(
                !scalar.edge_is_feasible(inner.false_edge.expect("false edge")),
                "{source}"
            );
            assert!(
                semantics
                    .values()
                    .iter()
                    .any(|value| value.kind == SemanticValueKind::UnsignedInteger(1)),
                "assignment literal retains its exact value: {source}"
            );
        }
    }

    #[test]
    fn signed_magnitude_intervals_order_and_join_without_host_casts() {
        let domain = ScalarIntegerDomain::signed(8);
        let negative_two = ScalarIntegerValue::new(true, 2);
        let positive_three = ScalarIntegerValue::unsigned(3);
        let negative_seven = ScalarIntegerValue::new(true, 7);
        assert!(negative_seven < negative_two);
        assert!(negative_two < ScalarIntegerValue::unsigned(0));
        assert!(domain.contains(ScalarIntegerValue::new(true, 128)));
        assert!(!domain.contains(ScalarIntegerValue::new(true, 129)));
        assert!(domain.contains(ScalarIntegerValue::unsigned(127)));
        assert!(!domain.contains(ScalarIntegerValue::unsigned(128)));

        let left = ScalarIntegerInterval::new(negative_two, positive_three, domain);
        let right = ScalarIntegerInterval::new(
            ScalarIntegerValue::new(true, 7),
            ScalarIntegerValue::unsigned(1),
            domain,
        );
        assert_eq!(
            left.hull(right),
            Some(ScalarIntegerInterval::new(
                negative_seven,
                positive_three,
                domain
            ))
        );
        assert_eq!(
            ScalarFact::Integer(left).join(ScalarFact::Integer(right)),
            ScalarFact::Integer(ScalarIntegerInterval::new(
                negative_seven,
                positive_three,
                domain
            ))
        );
    }

    #[test]
    fn interval_arithmetic_distinguishes_domain_overflow_from_representation_limits() {
        let mathematical = ScalarIntegerDomain::Mathematical;
        let left = ScalarIntegerInterval::new(
            ScalarIntegerValue::new(true, 2),
            ScalarIntegerValue::unsigned(3),
            mathematical,
        );
        let right = ScalarIntegerInterval::new(
            ScalarIntegerValue::unsigned(4),
            ScalarIntegerValue::unsigned(5),
            mathematical,
        );
        assert_eq!(
            left.add_interval(right),
            ScalarIntegerArithmetic::Interval(ScalarIntegerInterval::new(
                ScalarIntegerValue::unsigned(2),
                ScalarIntegerValue::unsigned(8),
                mathematical,
            ))
        );
        assert_eq!(
            left.subtract_interval(right),
            ScalarIntegerArithmetic::Interval(ScalarIntegerInterval::new(
                ScalarIntegerValue::new(true, 7),
                ScalarIntegerValue::new(true, 1),
                mathematical,
            ))
        );

        let unsigned = ScalarIntegerDomain::unsigned(8);
        assert_eq!(
            ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(255), unsigned).add_interval(
                ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(1), unsigned,)
            ),
            ScalarIntegerArithmetic::Interval(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(0),
                unsigned,
            ))
        );
        assert_eq!(
            ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(0), unsigned)
                .subtract_interval(ScalarIntegerInterval::exact(
                    ScalarIntegerValue::unsigned(1),
                    unsigned,
                )),
            ScalarIntegerArithmetic::Interval(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(255),
                unsigned,
            ))
        );
        assert_eq!(
            ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(u128::MAX), mathematical)
                .add_interval(ScalarIntegerInterval::exact(
                    ScalarIntegerValue::unsigned(1),
                    mathematical
                )),
            ScalarIntegerArithmetic::MagnitudeExceeded
        );
        assert_eq!(
            ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(1), mathematical)
                .add_interval(ScalarIntegerInterval::exact(
                    ScalarIntegerValue::unsigned(1),
                    unsigned,
                )),
            ScalarIntegerArithmetic::UnknownDomain
        );
    }

    #[test]
    fn widening_is_finite_only_when_the_integer_domain_is_finite() {
        let signed = ScalarIntegerDomain::signed(8);
        let current = ScalarIntegerInterval::new(
            ScalarIntegerValue::new(true, 2),
            ScalarIntegerValue::unsigned(3),
            signed,
        );
        let growing = ScalarIntegerInterval::new(
            ScalarIntegerValue::new(true, 4),
            ScalarIntegerValue::unsigned(5),
            signed,
        );
        assert_eq!(
            current.widen(growing),
            ScalarIntegerWidening::Interval(ScalarIntegerInterval::new(
                ScalarIntegerValue::new(true, 128),
                ScalarIntegerValue::unsigned(127),
                signed,
            ))
        );

        let mathematical = ScalarIntegerDomain::Mathematical;
        let current = ScalarIntegerInterval::exact(ScalarIntegerValue::unsigned(1), mathematical);
        let growing = ScalarIntegerInterval::new(
            ScalarIntegerValue::unsigned(1),
            ScalarIntegerValue::unsigned(2),
            mathematical,
        );
        assert_eq!(current.widen(growing), ScalarIntegerWidening::Unbounded);
        assert_eq!(
            current.widen(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(1),
                ScalarIntegerDomain::unsigned(8),
            )),
            ScalarIntegerWidening::UnknownDomain
        );
    }

    #[test]
    fn represented_integer_offset_overflow_stays_unknown() {
        let fixture = Fixture::go(
            r#"package sample
func run(value int) int { return value + 1 }
"#,
            "run",
        );
        let semantics = fixture.procedure.semantics();
        let parameter = semantics
            .values()
            .iter()
            .find_map(|value| {
                matches!(value.kind, SemanticValueKind::Parameter { .. }).then_some(value.id)
            })
            .expect("integer parameter");
        let (point, result) = semantics
            .points()
            .iter()
            .find_map(|point| {
                point.events.iter().find_map(|event| match event.effect {
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IntegerOffset { .. },
                        target,
                        ..
                    } => Some((point.id, target)),
                    _ => None,
                })
            })
            .expect("integer offset flow");
        let derivation = ScalarStateDerivation::derive_with_entry_facts(
            &fixture.procedure,
            ScalarCallEffects::default(),
            &[ScalarEntryFact {
                target: parameter,
                fact: exact_integer(u128::MAX),
            }],
        );
        assert_eq!(derivation.fact_at(point, result), ScalarFact::Unknown);
    }

    #[test]
    #[hardwon("dd52c0714f15: an opaque Go scalar assignment must invalidate an earlier nil fact")]
    fn opaque_call_result_kills_an_earlier_nil_binding() {
        let fixture = Fixture::go(
            r#"package sample
type item struct { field int }
func acquire() *item { return nil }
func run() int {
    var value *item
    value = acquire()
    return value.field
}
"#,
            "run",
        );
        assert_eq!(fixture.field_base_facts(), vec![ScalarFact::Unknown]);
    }

    #[test]
    #[hardwon("dd52c0714f15: a mutable Go closure capture must invalidate stale caller nil facts")]
    fn mutable_closure_capture_kills_an_earlier_nil_binding() {
        let fixture = Fixture::go(
            r#"package sample
type item struct { field int }
func acquire() *item { return nil }
func run() int {
    var value *item
    func() { value = acquire() }()
    return value.field
}
"#,
            "run",
        );
        assert_eq!(fixture.field_base_facts(), vec![ScalarFact::Unknown]);
    }

    #[test]
    fn address_arguments_invalidate_unmodeled_bindings_but_complete_models_preserve_them() {
        let fixture = Fixture::go(
            r#"package sample
type item struct { field int }
func mutate(value **item) {}
func run() int {
    value := &item{}
    mutate(&value)
    return value.field
}
"#,
            "run",
        );
        assert_eq!(fixture.field_base_facts(), vec![ScalarFact::Unknown]);

        let call = fixture
            .procedure
            .semantics()
            .call_sites()
            .iter()
            .find(|call| !call.arguments.is_empty())
            .expect("run contains the mutate invocation");
        let modeled = ScalarStateDerivation::derive_with_call_effects(
            &fixture.procedure,
            ScalarCallEffects {
                modeled_address_calls: &[call.id],
                reference_receiver_calls: &[],
                edge_writes: &[],
                infeasible_edges: &[],
            },
        );
        let semantics = fixture.procedure.semantics();
        let facts = semantics
            .points()
            .iter()
            .flat_map(|point| {
                point.events.iter().filter_map(|event| match event.effect {
                    SemanticEffect::MemoryLoad { location, .. } => {
                        let (MemoryLocationKind::Field { base, .. }
                        | MemoryLocationKind::Property { base, .. }) =
                            &semantics.memory_location(location)?.kind
                        else {
                            return None;
                        };
                        Some(modeled.fact_at(point.id, *base))
                    }
                    _ => None,
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(facts, vec![ScalarFact::NonNil], "{semantics:#?}");
    }

    #[test]
    #[hardwon(
        "6a89e10a863f: a model cannot close an address-taken cell that is also published or indirectly mutated"
    )]
    fn modeled_address_calls_do_not_close_published_or_indirectly_mutated_cells() {
        for (body, expected) in [
            ("mutate(&value); out <- &value", ScalarFact::Unknown),
            (
                "mutate(&value); go func() { value = nil }()",
                ScalarFact::Unknown,
            ),
            (
                "alias := &value; mutate(&value); *alias = nil",
                ScalarFact::Unknown,
            ),
            (
                "alias := &value; mutate(&value); unknown(alias)",
                ScalarFact::Unknown,
            ),
        ] {
            let fixture = Fixture::go(
                &format!(
                    r#"package sample
type item struct {{ field int }}
func mutate(value **item) {{}}
func run(out chan **item) int {{
    value := &item{{}}
    {body}
    return value.field
}}
"#
                ),
                "run",
            );
            let semantics = fixture.procedure.semantics();
            let modeled_calls = semantics
                .call_sites()
                .iter()
                .filter(|call| {
                    call.arguments.iter().any(|argument| {
                        semantics
                            .value(argument.value)
                            .is_some_and(|value| value.kind == SemanticValueKind::Address)
                    })
                })
                .map(|call| call.id)
                .collect::<Vec<_>>();
            assert_eq!(modeled_calls.len(), 1, "{body}: {semantics:#?}");
            let derivation = ScalarStateDerivation::derive_with_call_effects(
                &fixture.procedure,
                ScalarCallEffects {
                    modeled_address_calls: &modeled_calls,
                    reference_receiver_calls: &[],
                    edge_writes: &[],
                    infeasible_edges: &[],
                },
            );
            assert_eq!(
                fixture.field_base_facts_from(&derivation),
                vec![expected],
                "{body}: {semantics:#?}"
            );
        }
    }

    #[test]
    fn widening_gives_up_an_integer_bound_that_still_moves() {
        let domain = ScalarIntegerDomain::unsigned(8);
        let settled = ScalarFact::Integer(ScalarIntegerInterval::new(
            ScalarIntegerValue::unsigned(1),
            ScalarIntegerValue::unsigned(4),
            domain,
        ));
        // A join that stays inside the current bounds is not a growth signal.
        assert_eq!(
            settled.widen(ScalarFact::Integer(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(2),
                domain
            ))),
            settled
        );
        // A finite domain has a bound to jump to.
        assert_eq!(
            settled.widen(ScalarFact::Integer(ScalarIntegerInterval::exact(
                ScalarIntegerValue::unsigned(5),
                domain
            ))),
            ScalarFact::Integer(ScalarIntegerInterval::new(
                ScalarIntegerValue::unsigned(1),
                ScalarIntegerValue::unsigned(255),
                domain
            ))
        );
        // The mathematical domain has none, so the value stops being exact.
        let unbounded = ScalarFact::Integer(ScalarIntegerInterval::exact(
            ScalarIntegerValue::unsigned(0),
            ScalarIntegerDomain::Mathematical,
        ));
        assert_eq!(
            unbounded.widen(exact_integer(1)),
            ScalarFact::NonExactInteger
        );
        // Everything else in the lattice is the ordinary join.
        assert_eq!(
            ScalarFact::Nil.widen(ScalarFact::NonNil),
            ScalarFact::MaybeNil
        );
        assert_eq!(
            ScalarFact::Unreachable.widen(exact_integer(3)),
            exact_integer(3)
        );
    }

    #[test]
    fn scalar_state_call_after_pointer_escape_invalidates_the_origin_binding() {
        let fixture = Fixture::go(
            r#"package sample
func retainAndWriteLater(pointer *int) {
    go func() { *pointer = 1 }()
}
func run() bool {
    value := 0
    pointer := &value
    retainAndWriteLater(pointer)
    if value == 0 { return true }
    return false
}
"#,
            "run",
        );
        assert_equality_keeps_both_arms(&fixture, 0);
    }

    #[test]
    fn java_integral_guards_prove_a_contradictory_inner_arm() {
        let source =
            "class C { boolean f(int x) { if (x > 5) { if (x < 3) return true; } return false; } }";
        let fixture = Fixture::java(source, "f");
        let semantics = fixture.procedure.semantics();
        assert_eq!(
            fixture.java_seeds(source).entry_facts.len(),
            1,
            "exact int parameter domain"
        );
        let derivation = fixture.java_typed(source);
        let inner = semantics
            .guard_facts()
            .iter()
            .find(|guard| {
                matches!(
                    guard.predicate,
                    GuardPredicate::OrderedIntegerComparison {
                        relation: IntegerComparison::LessThan,
                        constant,
                    } if semantics.value(constant).is_some_and(|value| value.kind == SemanticValueKind::UnsignedInteger(3))
                )
            })
            .expect("inner primitive integral comparison is normalized");
        assert!(derivation.is_reachable(inner.point));
        assert!(!derivation.edge_is_feasible(inner.true_edge.expect("true arm")));
        assert!(derivation.edge_is_feasible(inner.false_edge.expect("false arm")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3683: Issue #3683 fixed typed Java primitive/boxed seed classification; the regression preserves the accepted numeric source kinds."
    )]
    fn java_scalar_seeds_type_numeric_formals_and_locals_and_seed_only_primitives() {
        let source = "class C { void f(int a, double b, float c, Integer d, int[] e, long g[]) { byte h = 1; char i = 'i'; double j = 1; var k = 1; int l[] = null; String m = null; } }";
        let fixture = Fixture::java(source, "f");
        let semantics = fixture.procedure.semantics();
        let seeds = fixture.java_seeds(source);
        let entry = seeds
            .entry_facts
            .iter()
            .map(|seed| match seed.fact {
                ScalarFact::Integer(interval) => format!("{:?}", interval.domain()),
                fact => fact.label().to_string(),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            entry,
            ["Signed { bits: 32 }", "float_range", "float_range"],
            "{:?}",
            seeds.entry_facts
        );
        let mut typed = seeds
            .typing
            .explicit_bindings()
            .iter()
            .map(|(value, binding_type)| {
                let value = semantics.value(*value).expect("typed value resolves");
                let kind = match value.kind {
                    SemanticValueKind::Parameter { ordinal, .. } => format!("parameter {ordinal}"),
                    _ => "local".to_string(),
                };
                (kind, *binding_type)
            })
            .collect::<Vec<_>>();
        typed.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
        let expected = [
            (
                "local",
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::signed(8)),
            ),
            (
                "local",
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::unsigned(16)),
            ),
            ("local", ScalarBindingType::Binary64),
            (
                "parameter 0",
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::signed(32)),
            ),
            ("parameter 1", ScalarBindingType::Binary64),
            ("parameter 2", ScalarBindingType::Binary32),
            // A boxed formal takes its primitive type but no entry fact,
            // because it may be null.
            (
                "parameter 3",
                ScalarBindingType::MachineInteger(ScalarIntegerDomain::signed(32)),
            ),
        ]
        .map(|(kind, binding_type)| (kind.to_string(), binding_type));
        let mut expected = expected.to_vec();
        expected.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
        assert_eq!(typed, expected);
    }

    #[test]
    fn java_integral_equality_and_ordered_guards_contradict_in_either_order() {
        for (source, inner_is_equality, inner_negated) in [
            (
                "class C { boolean f(int x) { if (x > 5) { if (x == 3) return true; } return false; } }",
                true,
                false,
            ),
            (
                "class C { boolean f(int x) { if (x == 3) { if (x > 5) return true; } return false; } }",
                false,
                false,
            ),
            (
                "class C { boolean f(int x) { if (x > 5) { if (x != 3) return true; } return false; } }",
                true,
                true,
            ),
        ] {
            let fixture = Fixture::java(source, "f");
            let semantics = fixture.procedure.semantics();
            let scalar = fixture.java_typed(source);
            let inner = semantics
                .guard_facts()
                .iter()
                .find(|guard| {
                    if inner_is_equality {
                        matches!(guard.predicate, GuardPredicate::ConstantEquality { negated, .. } if negated == inner_negated)
                    } else {
                        matches!(guard.predicate, GuardPredicate::OrderedIntegerComparison { .. })
                    }
                })
                .expect("inner integer guard is normalized");
            assert!(scalar.is_reachable(inner.point), "{source}");
            assert_eq!(
                scalar.edge_is_feasible(inner.true_edge.expect("inner true edge")),
                inner_negated,
                "{source}"
            );
            assert_eq!(
                scalar.edge_is_feasible(inner.false_edge.expect("inner false edge")),
                !inner_negated,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3683: Issue #3683/#3684 fixed Java scalar typing; mutable field comparisons must remain opaque without stable field evidence."
    )]
    fn java_field_comparisons_remain_opaque() {
        let source = "class C { int x; boolean f() { if (x < 3) return true; return false; } }";
        let fixture = Fixture::java(source, "f");
        assert!(
            fixture
                .procedure
                .semantics()
                .guard_facts()
                .iter()
                .all(|guard| !matches!(
                    guard.predicate,
                    GuardPredicate::OrderedIntegerComparison { .. }
                )),
            "{source}"
        );
    }

    #[test]
    fn nested_null_identity_guards_prove_the_inner_true_arm_infeasible() {
        for (language, filename, source) in [
            (
                Language::Java,
                "C.java",
                "class C { boolean f(Object x) { if (x == null) { if (x != null) return true; } return false; } }",
            ),
            (
                Language::TypeScript,
                "main.ts",
                "function f(x: unknown) { if (x === null) { if (x !== null) return true; } return false; }",
            ),
            (
                Language::JavaScript,
                "main.js",
                "function f(x) { if (x === null) { if (x !== null) return true; } return false; }",
            ),
            (
                Language::Python,
                "main.py",
                "def f(x):\n    if x is None:\n        if x is not None:\n            return True\n    return False\n",
            ),
        ] {
            let fixture = Fixture::source(language, filename, source, "f");
            let semantics = fixture.procedure.semantics();
            let mut guards = semantics
                .guard_facts()
                .iter()
                .filter(|guard| matches!(guard.predicate, GuardPredicate::NullComparison { .. }))
                .collect::<Vec<_>>();
            guards.sort_by_key(|guard| {
                semantics
                    .source_mapping(guard.source)
                    .expect("guard has source")
                    .locator
                    .anchor()
                    .span()
                    .start_byte()
            });
            assert_eq!(guards.len(), 2, "{language:?}: {guards:?}");
            let inner = guards[1];
            let scalar = ScalarStateDerivation::derive(&fixture.procedure);
            assert!(scalar.is_reachable(inner.point), "{language:?}");
            assert!(
                !scalar.edge_is_feasible(inner.true_edge.expect("inner true arm")),
                "{language:?}"
            );
            assert!(
                scalar.edge_is_feasible(inner.false_edge.expect("inner false arm")),
                "{language:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#17912: an undecided guard arm left Unconstrained, so a repeated test of the same value answered both arms feasible"
    )]
    fn repeated_undecided_guards_and_container_mutation() {
        enum Inner {
            /// A pure truth test stated truthiness, so one inner arm is infeasible.
            OneArm,
            /// The inner true arm needs the opposite of the stated falsiness.
            FalsyTrueArmInfeasible,
            /// User code or an unmodeled alias may change the value, so the
            /// operand is unknown and undecided.
            Open,
            /// A store, call or binding overwrite (which may run a
            /// destructor) discarded the stated truthiness.
            BothArms,
        }
        for (language, filename, source, expected) in [
            (
                Language::Php,
                "main.php",
                "<?php function f(array $arr) { if (!$arr) { $arr[0] = 1; if ($arr) return 1; } return 0; }",
                Inner::BothArms,
            ),
            (
                Language::Php,
                "main.php",
                "<?php function f($a) { if (!$a) { $b = $a; $b->c = 1; if ($a) return 1; } return 0; }",
                Inner::BothArms,
            ),
            (
                Language::Php,
                "main.php",
                "<?php function g($o) { $o->c = 1; } function f($a) { if (!$a) { g($a); if ($a) return 1; } return 0; }",
                Inner::BothArms,
            ),
            (
                Language::Php,
                "main.php",
                "<?php function f($a, $h) { if (!$a) { $h = null; if ($a) return 1; } return 0; }",
                Inner::BothArms,
            ),
            (
                Language::Php,
                "main.php",
                "<?php function f($x) { if ($x) { if (!$x) return 1; } return 0; }",
                Inner::OneArm,
            ),
            (
                Language::Php,
                "main.php",
                "<?php function f(&$a) { if ($a) { if (!$a) return 1; } return 0; }",
                Inner::Open,
            ),
            (
                Language::JavaScript,
                "main.js",
                "function f(x) { if (x) { return 0; } else { if (x) return 1; } return 2; }",
                Inner::FalsyTrueArmInfeasible,
            ),
            (
                Language::Python,
                "main.py",
                "def f(x):\n    if x:\n        if not x:\n            return 1\n    return 0\n",
                Inner::Open,
            ),
            (
                Language::Python,
                "main.py",
                "def f(x):\n    if x > 0:\n        if x < 0:\n            return 1\n    return 0\n",
                Inner::Open,
            ),
        ] {
            let fixture = Fixture::source(language, filename, source, "f");
            let semantics = fixture.procedure.semantics();
            let mut guards = semantics.guard_facts().iter().collect::<Vec<_>>();
            guards.sort_by_key(|guard| {
                semantics
                    .source_mapping(guard.source)
                    .expect("guard source")
                    .locator
                    .anchor()
                    .span()
                    .start_byte()
            });
            assert_eq!(guards.len(), 2, "{source}: {guards:?}");
            let inner = guards[1];
            let scalar = ScalarStateDerivation::derive(&fixture.procedure);
            assert!(scalar.is_reachable(inner.point), "{source}");
            let fact = scalar
                .guard_operand_fact(&fixture.procedure, inner)
                .expect("inner operand fact");
            let true_feasible = scalar.edge_is_feasible(inner.true_edge.expect("true edge"));
            let false_feasible = scalar.edge_is_feasible(inner.false_edge.expect("false edge"));
            match expected {
                Inner::OneArm => assert_ne!(
                    true_feasible, false_feasible,
                    "{source}: {fact:?} {guards:?}"
                ),
                Inner::Open => {
                    assert_eq!(fact, ScalarFact::Unknown, "{source}");
                    assert!(!guard_decides(semantics, inner.predicate, fact), "{source}");
                }
                Inner::FalsyTrueArmInfeasible => {
                    assert_eq!(fact, ScalarFact::Falsy, "{source}");
                    assert!(!true_feasible && false_feasible, "{source}");
                }
                Inner::BothArms => {
                    assert!(
                        !matches!(fact, ScalarFact::Truthy | ScalarFact::Falsy),
                        "{source}: {fact:?}"
                    );
                    assert!(true_feasible && false_feasible, "{source}");
                }
            }
        }
    }

    #[test]
    fn a_counted_loop_bounds_its_induction_variable() {
        let fixture = Fixture::go(
            r#"package sample
func take(value int) {}
func run() {
    for index := 0; index < 3; index++ {
        take(index)
    }
}
"#,
            "run",
        );
        assert_eq!(
            fixture.call_argument_facts(),
            vec![ScalarFact::Integer(ScalarIntegerInterval::new(
                ScalarIntegerValue::unsigned(0),
                ScalarIntegerValue::unsigned(2),
                ScalarIntegerDomain::Mathematical,
            ))],
            "an ordered guard and a structured step bound the induction variable"
        );
    }

    #[test]
    fn a_loop_longer_than_the_join_limit_widens_its_induction_variable() {
        let fixture = Fixture::go(
            &format!(
                r#"package sample
func take(value int) {{}}
func run() {{
    for index := 0; index < {limit}; index++ {{
        take(index)
    }}
}}
"#,
                limit = POINT_JOIN_WIDENING_LIMIT * 4,
            ),
            "run",
        );
        // Widening drops the bound, and the next step's offset over a value
        // with no interval is unknown. The contrast with the counted loop
        // above is what shows the limit, not the derivation, decided this.
        assert_eq!(
            fixture.call_argument_facts(),
            vec![ScalarFact::Unknown],
            "a loop past the join limit keeps no bound rather than iterating to one"
        );
    }

    #[test]
    fn an_unbounded_counting_loop_reaches_a_fixed_point() {
        let fixture = Fixture::go(
            r#"package sample
func take(value int) {}
func run() {
    index := 0
    for {
        index++
        take(index)
    }
}
"#,
            "run",
        );
        assert_eq!(
            fixture.call_argument_facts(),
            vec![ScalarFact::Unknown],
            "a loop with no bound must terminate the derivation instead of growing"
        );
    }
}

#[cfg(test)]
#[path = "scalar_join_properties.rs"]
mod scalar_join_properties;

#[cfg(test)]
#[path = "scalar_state_properties.rs"]
mod scalar_state_properties;
