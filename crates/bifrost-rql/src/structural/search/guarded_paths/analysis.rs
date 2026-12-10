//! Per-procedure precomputation for guarded-path analysis.
//!
//! One `ProcedureAnalysis` owns everything a traversal needs that does not
//! depend on the path: the classified events, the guard and loop tables, the
//! dominator tree, reaching definitions, and the value maps that held-value
//! tracking uses. Interprocedural expansion composes several of these; it
//! never needs to recompute one.

use super::control::{CallControlFacts, DivergenceKind, ProcedureControlView, StdDivergingMacro};
use super::*;
use crate::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmError, CfgAlgorithmRequest, DenseUsizeGraph, Dominators,
    GenKillFacts, LoopEntryStructure, LoopRegions, ReachingSets, dominators, loop_regions,
    reaching_definitions,
};
use crate::analyzer::semantic::{
    ActualBorrowKind, CallSiteId, ControlEdgeId, ControlEdgeKind, DropBehavior, GuardId,
    GuardPredicate, MemoryLocationKind, PointerAccessKind, ProcedureSemantics, ProgramPointId,
    SemanticEffect, SemanticValueKind, SourceMappingId, SourceMappingKind, ValueFlowKind, ValueId,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_rust::macro_matcher::{StandardMacroIdentity, StandardMacroOwner};
use brokk_bifrost_rust::ownership::{RustOwnershipClass, RustOwnershipIndex};
use std::collections::HashSet;
use std::ops::Range as ByteRange;

/// A cancelled or exhausted shared CFG computation.
#[derive(Debug)]
pub(super) enum AnalysisStop {
    Cancelled,
    Budget(String),
    Invalid(String),
}

impl<N: std::fmt::Debug> From<CfgAlgorithmError<N>> for AnalysisStop {
    fn from(error: CfgAlgorithmError<N>) -> Self {
        match error {
            CfgAlgorithmError::Cancelled { .. } => Self::Cancelled,
            CfgAlgorithmError::ExceededBudget(exceeded) => Self::Budget(format!("{exceeded:?}")),
            CfgAlgorithmError::InvalidNode(node) => Self::Invalid(format!("{node:?}")),
        }
    }
}

/// A failed selected-syntax acquisition: the reason rows name and the
/// query-level diagnostics that carry it into the completion.
pub(super) struct SyntaxGap {
    pub(super) reason: String,
    pub(super) diagnostics: Vec<CodeQueryDiagnostic>,
}

/// One classified event of the procedure.
#[derive(Debug, Clone)]
pub(super) struct Event {
    pub(super) kind: GuardedPathEventKind,
    pub(super) point: ProgramPointId,
    pub(super) index: usize,
    pub(super) call_site: Option<CallSiteId>,
    pub(super) source: SourceMappingId,
    pub(super) raise: Option<(GuardedPathRaiseCertainty, Option<&'static str>)>,
    pub(super) target_or_place: Option<String>,
    pub(super) operands: Vec<String>,
    pub(super) async_mode: Option<GuardedPathAsyncMode>,
    pub(super) exit_or_panic_origin: Option<String>,
    /// Opens that belong to the event itself rather than to a path.
    pub(super) opens: Vec<(GuardedPathOpenKind, String)>,
    /// A macro whose expansion is not modeled: later events may be preceded
    /// by calls, writes, returns or raises this analysis cannot see.
    pub(super) omitted_expansion: bool,
    /// A `?` residual exit.
    pub(super) error_propagation: bool,
    /// Synthetic body-end event, used only by contract-cases.
    pub(super) fallthrough: bool,
    /// Opens that belong to the paths after this call, not to the call: its
    /// never-return check did not finish, so the normal continuation was kept
    /// without proof. A row whose path crosses the call carries them.
    pub(super) continuation_opens: Vec<(GuardedPathOpenKind, String)>,
}

/// One definition of a binding that reaches a decision.
#[derive(Debug, Clone)]
pub(super) struct Definition {
    pub(super) binding: ValueId,
    pub(super) value: Option<ValueId>,
    pub(super) point: ProgramPointId,
    pub(super) source: SourceMappingId,
    pub(super) origin_kind: &'static str,
}

/// The first interprocedural-expansion hook: everything a call-frame needs to
/// stitch another procedure's local paths onto its own.
pub(super) struct ProcedureAnalysis<'p> {
    pub(super) procedure: &'p SemanticProcedureValue,
    // Non-topology facts only. Topology belongs to control; the other audited
    // raw boundary is procedure.handle.semantics() at provider interfaces.
    pub(super) sem: &'p ProcedureSemantics,
    pub(super) control: ProcedureControlView<'p>,
    pub(super) language: Language,
    pub(super) syntax: Option<Arc<PreparedSyntaxTree>>,
    /// Why `syntax` is `None`. Without the tree, macro frontiers and raises
    /// cannot be classified, so every row of the procedure must stay open.
    pub(super) syntax_gap: Option<SyntaxGap>,
    pub(super) events: Vec<Event>,
    /// Event indexes per program point, in effect order.
    pub(super) point_events: Vec<Vec<usize>>,
    pub(super) guard_edges: HashMap<ControlEdgeId, (GuardId, bool)>,
    /// Optional procedure-scoped index of conditional value definitions.
    pub(super) conditional_index: Option<ConditionalIndex>,
    pub(super) conditional_index_work: usize,
    pub(super) edge_immutable_guard: HashMap<ControlEdgeId, (ValueId, usize, bool)>,
    pub(super) post_doms: Option<(DenseUsizeGraph, Dominators<usize>)>,
    pub(super) doms: Dominators<ProgramPointId>,
    pub(super) regions: LoopRegions<ProgramPointId, ControlEdgeId>,
    pub(super) region_of: Vec<Option<usize>>,
    pub(super) region_effects: Vec<RegionEffects>,
    pub(super) flow_source: HashMap<ValueId, ValueId>,
    /// Values with multiple distinct sources under the #16286 flow rule.
    pub(super) ambiguous_flow: HashSet<ValueId>,
    /// Bindings with multiple definitions, including assignment-only flows.
    pub(super) reassigned_bindings: HashSet<ValueId>,
    /// All distinct incoming value flows, with their kinds.
    ///
    /// `flow_source` keeps one predecessor for ownership walks. The
    /// loop-history proof must follow every arm of a phi-like value: an
    /// `if c { 0 } else { i }` result flows from both the constant and `i`,
    /// and the carried arm decides. Keeping the kind lets each consumer
    /// follow exactly the flows it models.
    pub(super) flow_sources: HashMap<ValueId, Vec<(ValueId, ValueFlowKind)>>,
    /// The borrowed value of each address-of value (`&x`, `&mut x`).
    pub(super) address_of: HashMap<ValueId, ValueId>,
    /// The object a field-read value was loaded from, and the object a
    /// receiver value was derived from.
    pub(super) load_base: HashMap<ValueId, ValueId>,
    /// Values the procedure allocates fresh storage for. Such a value owns its
    /// contents instead of denoting another value, so it is not a reference.
    pub(super) allocated: HashSet<ValueId>,
    pub(super) call_of_result: HashMap<ValueId, CallSiteId>,
    pub(super) definitions: Vec<Definition>,
    /// Definition indexes in original order, grouped by binding.
    definitions_by_binding: HashMap<ValueId, Vec<usize>>,
    /// `None` when the dense tables did not fit resident memory.
    pub(super) reaching: Option<ReachingSets>,
    /// The point-by-definition cell count that was refused.
    pub(super) reaching_skipped: Option<usize>,
    /// Points that read each binding (a ValueFlow whose source is the binding).
    pub(super) reads_of: HashMap<ValueId, Vec<ProgramPointId>>,
    pub(super) uses: HashMap<ValueId, Vec<ValueUse>>,
    /// Handler dispatchers whose language hook proves every exception enters a
    /// handler, so the raw dispatcher's propagation edge is not live.
    pub(super) exhaustive_handler_dispatchers: crate::hash::HashSet<ProgramPointId>,
}

/// A definition's exact conditional decision and the candidate decisions.
/// The index is optional: refusal retains the old pure collapse.
pub(super) struct ConditionalIndex {
    guard_by_point: Vec<Option<GuardId>>,
    definition_decision: Vec<Option<ProgramPointId>>,
    decision_has_definition: Vec<bool>,
}

impl ConditionalIndex {
    pub(super) fn has_candidates(&self) -> bool {
        self.decision_has_definition
            .iter()
            .any(|candidate| *candidate)
    }

    pub(super) fn assignment_value_is_conditional_of(
        &self,
        definition: usize,
        decision: ProgramPointId,
    ) -> bool {
        self.guard_by_point
            .get(decision.index())
            .is_some_and(Option::is_some)
            && self.definition_decision.get(definition) == Some(&Some(decision))
    }

    pub(super) fn decision_has_conditional_definition(&self, decision: ProgramPointId) -> bool {
        self.decision_has_definition
            .get(decision.index())
            .copied()
            .unwrap_or(false)
    }

    /// The decision a definition's value is conditional on, if any.
    pub(super) fn definition_decision(&self, definition: usize) -> Option<ProgramPointId> {
        self.definition_decision.get(definition).copied().flatten()
    }
}

/// How one value is consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueUse {
    Receiver(CallSiteId),
    Argument(CallSiteId),
    Assigned {
        binding: ValueId,
        point: ProgramPointId,
    },
    Other,
}

/// What a loop region may do to state that outlives one iteration.
///
/// Every new effect variant must be classified here: failing to set a flag
/// whose effect can outlive an iteration would admit an unsound proof.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RegionEffects {
    /// An invocation, or a drop that runs a destructor.
    pub(super) has_call: bool,
    /// A store, synchronization, interference or pointer write.
    pub(super) has_memory_write: bool,
    pub(super) has_async_suspend: bool,
    /// A semantic gap. Python records a `Calls` gap at a truth test because
    /// `__bool__` or `__len__` may run, and no gap kind is proven to describe
    /// no runtime work, so every gap counts like a call.
    pub(super) has_gap: bool,
    /// A binding definition; the only source of reaching definitions inside a
    /// region besides its entry boundary.
    pub(super) has_assignment: bool,
}

pub(super) fn is_binding(sem: &ProcedureSemantics, value: ValueId) -> bool {
    sem.value(value).is_some_and(|value| {
        matches!(
            value.kind,
            SemanticValueKind::Local
                | SemanticValueKind::Parameter { .. }
                | SemanticValueKind::Receiver { .. }
        )
    })
}

impl<'p> ProcedureAnalysis<'p> {
    /// Positive Rust syntax proof; other languages have no immutability hook yet.
    pub(super) fn binding_is_immutable(&self, binding: ValueId) -> bool {
        if self.language != Language::Rust {
            return false;
        }
        let Some(syntax) = &self.syntax else {
            return false;
        };
        let Some(value) = self.sem.value(binding) else {
            return false;
        };
        let owner_kind = match value.kind {
            SemanticValueKind::Local => "let_declaration",
            SemanticValueKind::Parameter { .. } => "parameter",
            _ => return false,
        };
        if mapping_is_synthetic(self.sem, value.source) {
            return false;
        }
        let span = self.span_of(value.source);
        let Some(node) = syntax
            .tree()
            .root_node()
            .descendant_for_byte_range(span.start, span.end)
        else {
            return false;
        };
        let owner = if node.kind() == owner_kind {
            Some(node)
        } else {
            node.parent().filter(|parent| parent.kind() == owner_kind)
        };
        let Some(owner) = owner else {
            return false;
        };
        let Some(pattern) = owner.child_by_field_name("pattern") else {
            return false;
        };
        if pattern.kind() != "identifier" {
            return false;
        }
        // Rust places `mut` beside the identifier in a let/parameter node.
        let mut cursor = owner.walk();
        !owner
            .children(&mut cursor)
            .any(|child| matches!(child.kind(), "mutable_specifier" | "mut_pattern"))
    }

    /// Rust's short-circuit operators and comparisons always return primitive bool,
    /// even when comparison operands have user implementations. Unary ! does not.
    fn binding_is_immutable_bool(&self, binding: ValueId) -> bool {
        if !self.binding_is_immutable(binding) {
            return false;
        }
        let syntax = self.syntax.as_ref().expect("immutability requires syntax");
        let value = self.sem.value(binding).expect("proved binding");
        let span = self.span_of(value.source);
        let Some(node) = syntax
            .tree()
            .root_node()
            .descendant_for_byte_range(span.start, span.end)
        else {
            return false;
        };
        let owner = if matches!(node.kind(), "let_declaration" | "parameter") {
            Some(node)
        } else {
            node.parent()
        };
        let Some(owner) =
            owner.filter(|node| matches!(node.kind(), "let_declaration" | "parameter"))
        else {
            return false;
        };
        if let Some(ty) = owner.child_by_field_name("type") {
            return ty.kind() == "primitive_type"
                && self.procedure.source_text().get(ty.byte_range()) == Some("bool");
        }
        if owner.kind() != "let_declaration" {
            return false;
        }
        let Some(mut initializer) = owner.child_by_field_name("value") else {
            return false;
        };
        while initializer.kind() == "parenthesized_expression" {
            let Some(inner) = initializer.named_child(0) else {
                return false;
            };
            initializer = inner;
        }
        initializer.kind() == "boolean_literal"
            || (initializer.kind() == "binary_expression"
                && initializer
                    .child_by_field_name("operator")
                    .is_some_and(|operator| {
                        matches!(
                            operator.kind(),
                            "&&" | "||" | "==" | "!=" | "<" | "<=" | ">" | ">="
                        )
                    }))
    }

    fn immutable_guard_edges(&self) -> HashMap<ControlEdgeId, (ValueId, usize, bool)> {
        let mut result = HashMap::default();
        if self.reaching_skipped.is_some() || self.language != Language::Rust {
            return result;
        }
        let Some(syntax) = &self.syntax else {
            return result;
        };
        let reaching = self
            .reaching
            .as_ref()
            .expect("non-skipped reaching analysis owns definition sets");
        let mut direct_binding_source = HashMap::default();
        for point in self
            .sem
            .points()
            .iter()
            .filter(|point| self.control.live(point.id))
        {
            for event in point.events.iter() {
                if let SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local | ValueFlowKind::Parameter,
                    source,
                    target,
                } = event.effect
                    && self.binding_is_immutable(source)
                {
                    direct_binding_source.entry(target).or_insert(source);
                }
            }
        }
        for (&edge, &(guard, polarity)) in &self.guard_edges {
            let fact = self.sem.guard_fact(guard).expect("validated guard");
            let Some(subject) = fact.subject else {
                continue;
            };
            if !matches!(fact.predicate, GuardPredicate::Truthy { value } if value == subject)
                && !matches!(fact.predicate, GuardPredicate::Opaque { .. })
            {
                continue;
            }
            if self.call_of_result.contains_key(&subject) || self.load_base.contains_key(&subject) {
                continue;
            }
            let span = self.span_of(fact.source);
            let Some(mut node) = syntax
                .tree()
                .root_node()
                .descendant_for_byte_range(span.start, span.end)
            else {
                continue;
            };
            while node.kind() == "parenthesized_expression" {
                let Some(inner) = node.named_child(0) else {
                    break;
                };
                node = inner;
            }
            // Truthy predicates normalize boolean equality and negation in the lowerer.
            // Opaque predicates carry no such proof and require a bare identifier.
            if matches!(fact.predicate, GuardPredicate::Opaque { .. })
                && node.kind() != "identifier"
            {
                continue;
            }
            if !matches!(
                node.kind(),
                "identifier" | "binary_expression" | "unary_expression"
            ) {
                continue;
            }
            let binding = if self.binding_is_immutable(subject) {
                Some(subject)
            } else {
                direct_binding_source.get(&subject).copied()
            };
            let Some(binding) = binding else {
                continue;
            };
            if matches!(fact.predicate, GuardPredicate::Opaque { .. })
                && !self.binding_is_immutable_bool(binding)
            {
                continue;
            }
            let mut definitions = reaching.reaching_in(fact.point.index()).filter(|&index| {
                self.definitions
                    .get(index)
                    .is_some_and(|definition| definition.binding == binding)
            });
            if let Some(index) = definitions.next()
                && definitions.next().is_none()
            {
                result.insert(edge, (binding, index, polarity));
            }
        }
        result
    }

    pub(super) fn span_of(&self, mapping: SourceMappingId) -> ByteRange<usize> {
        mapping_span(self.sem, mapping)
    }

    pub(super) fn text_of(&self, mapping: SourceMappingId) -> Option<&str> {
        let span = self.span_of(mapping);
        self.procedure.source_text().get(span)
    }

    /// Whether every effect at the point is call or assignment plumbing.
    pub(super) fn point_events_are_plumbing(&self, point: ProgramPointId) -> bool {
        self.sem.point(point).is_some_and(|point| {
            point.events.iter().all(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::CallContinuation { .. }
                        | SemanticEffect::Assignment { .. }
                        | SemanticEffect::ValueFlow { .. }
                )
            })
        })
    }

    pub(super) fn point_span(&self, point: ProgramPointId) -> ByteRange<usize> {
        let point = self
            .sem
            .point(point)
            .expect("path points belong to the procedure");
        self.span_of(point.source)
    }

    /// Nodes on a value's exact source range, innermost first, without allocation.
    fn exact_value_nodes(
        &self,
        source: SourceMappingId,
    ) -> impl Iterator<Item = tree_sitter::Node<'_>> + '_ {
        let span = self.span_of(source);
        let first = self
            .syntax
            .as_ref()
            .and_then(|syntax| {
                syntax
                    .tree()
                    .root_node()
                    .descendant_for_byte_range(span.start, span.end)
            })
            .filter(|node| node.start_byte() == span.start && node.end_byte() == span.end);
        std::iter::successors(first, move |node| {
            node.parent()
                .filter(|parent| parent.start_byte() == span.start && parent.end_byte() == span.end)
        })
    }

    fn is_conditional_value_node(node: tree_sitter::Node<'_>) -> bool {
        matches!(node.kind(), "ternary_expression" | "if_expression")
            && node.child_by_field_name("condition").is_some()
    }

    /// A refusal can affect output only when a conditional-value candidate
    /// might exist. This allocation-free, cancellable scan is conservative:
    /// the admitted index later applies the exact guard and shared-temp proof.
    pub(super) fn has_possible_conditional_candidate(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Option<bool> {
        if self.syntax.is_none() || self.sem.guard_facts().is_empty() {
            return Some(false);
        }
        let mut work = 0usize;
        let mut found = false;
        'definitions: for definition in &self.definitions {
            if cancellation.is_cancelled() {
                return None;
            }
            work = work.saturating_add(1);
            if let Some(value) = definition.value.and_then(|value| self.sem.value(value)) {
                for node in self.exact_value_nodes(value.source) {
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    work = work.saturating_add(1);
                    if Self::is_conditional_value_node(node) {
                        found = true;
                        break 'definitions;
                    }
                }
            }
        }
        self.conditional_index_work = self.conditional_index_work.saturating_add(work);
        #[cfg(test)]
        super::traverse::VALUE_INDEX_WORK.with(|count| count.set(count.get().saturating_add(work)));
        Some(found)
    }

    /// Index exact conditional assignments once, rather than scanning every
    /// definition and every guard for each discovered hammock. All storage,
    /// including build scratch, is admitted for this procedure's lifetime.
    pub(super) fn build_conditional_index(
        &mut self,
        cancellation: &CancellationToken,
        admit_optional: &mut dyn FnMut(usize) -> bool,
    ) -> Option<()> {
        if self.syntax.is_none() {
            return Some(());
        }
        let sem = self.sem;
        if sem.guard_facts().is_empty() || self.definitions.is_empty() {
            return Some(());
        }
        let bytes = sem
            .points()
            .len()
            .saturating_mul(32)
            .saturating_add(sem.values().len().saturating_mul(8))
            .saturating_add(self.definitions.len().saturating_mul(16))
            .saturating_add(sem.guard_facts().len().saturating_mul(128));
        if !admit_optional(bytes) {
            return Some(());
        }
        let mut work = 0usize;
        let mut by_point = vec![None; sem.points().len()];
        let mut ambiguous_point = vec![false; sem.points().len()];
        let mut by_span = HashMap::default();
        for guard in sem.guard_facts() {
            if cancellation.is_cancelled() {
                return None;
            }
            work = work.saturating_add(1);
            let point = guard.point.index();
            if by_point[point].is_some() {
                ambiguous_point[point] = true;
            } else if !ambiguous_point[point] {
                by_point[point] = Some(guard.id);
            }
            let span = self.span_of(guard.source);
            by_span
                .entry((span.start, span.end))
                .and_modify(|previous: &mut Option<ProgramPointId>| {
                    if *previous != Some(guard.point) {
                        *previous = None;
                    }
                })
                .or_insert(Some(guard.point));
        }
        for (point, ambiguous) in ambiguous_point.into_iter().enumerate() {
            if ambiguous {
                by_point[point] = None;
            }
        }
        // Rust writes an if-expression's shared result temporary on its
        // branches. Count those writes once, within that value's source span.
        let mut result_writes = vec![0u8; sem.values().len()];
        for point in sem.points() {
            if cancellation.is_cancelled() {
                return None;
            }
            work = work.saturating_add(1);
            for event in point.events.iter() {
                work = work.saturating_add(1);
                let SemanticEffect::Assignment { target, .. } = event.effect else {
                    continue;
                };
                let Some(value) = sem.value(target) else {
                    continue;
                };
                if !matches!(value.kind, SemanticValueKind::Temporary) {
                    continue;
                }
                let value_span = self.span_of(value.source);
                let event_span = self.span_of(event.source);
                if value_span.start <= event_span.start && event_span.end <= value_span.end {
                    result_writes[target.index()] = result_writes[target.index()].saturating_add(1);
                }
            }
        }
        let mut definition_decision = vec![None; self.definitions.len()];
        let mut decision_has_definition = vec![false; sem.points().len()];
        for (index, definition) in self.definitions.iter().enumerate() {
            if cancellation.is_cancelled() {
                return None;
            }
            work = work.saturating_add(1);
            let Some(value) = definition.value.and_then(|value| sem.value(value)) else {
                continue;
            };
            for node in self.exact_value_nodes(value.source) {
                work = work.saturating_add(1);
                if !Self::is_conditional_value_node(node) {
                    continue;
                }
                let eligible = match node.kind() {
                    "ternary_expression" => true,
                    "if_expression" => result_writes[value.id.index()] >= 2,
                    _ => false,
                };
                if !eligible {
                    continue;
                }
                let Some(condition) = node.child_by_field_name("condition") else {
                    continue;
                };
                let range = condition.byte_range();
                let Some(Some(decision)) = by_span.get(&(range.start, range.end)).copied() else {
                    continue;
                };
                if by_point[decision.index()].is_some() {
                    definition_decision[index] = Some(decision);
                    decision_has_definition[decision.index()] = true;
                    break;
                }
            }
        }
        self.conditional_index_work = work;
        #[cfg(test)]
        super::traverse::VALUE_INDEX_BUILDS.with(|count| count.set(count.get() + 1));
        #[cfg(test)]
        super::traverse::VALUE_INDEX_WORK.with(|count| count.set(count.get() + work));
        self.conditional_index = Some(ConditionalIndex {
            guard_by_point: by_point,
            definition_decision,
            decision_has_definition,
        });
        Some(())
    }

    /// Follow value-preserving flow back to the binding that produced `value`.
    pub(super) fn root_binding(&self, mut value: ValueId) -> Option<ValueId> {
        for _ in 0..64 {
            if is_binding(self.sem, value) {
                return Some(value);
            }
            value = *self.flow_source.get(&value)?;
        }
        None
    }

    /// Follow flow and receiver chains back to the binding that owns the
    /// object a call chain starts from (`m` in `m.lock().unwrap()`).
    pub(super) fn chain_root_binding(&self, value: ValueId) -> Option<ValueId> {
        self.chain_origin(value).map(|(binding, _)| binding)
    }

    /// A field load alone does not transfer its owner's ownership. Call-result
    /// chains remain uncertain: call sites do not carry receiver passing modes.
    pub(super) fn receiver_chain_root_binding(&self, value: ValueId) -> Option<ValueId> {
        self.chain_origin(value)
            .and_then(|(binding, receiver_call)| receiver_call.then_some(binding))
    }

    /// Whether `call` may move or replace the value owned by `binding`
    /// through an argument or its receiver. An argument counts when its value
    /// is the binding or a call-result chain rooted at it. The receiver counts
    /// the same way: a by-value `self` moves the owner, and a `&mut self`
    /// method can `mem::replace` or `mem::take` it. Call sites carry no proof
    /// of a shared receiver borrow, so every receiver call counts, `g.len()`
    /// included. A `&mut` borrow of the binding passed on counts too (see
    /// `mut_borrow_may_move`). A bare field load does not transfer its owner. Call sites that
    /// need to treat a held place as moved (the held-value analysis and hammock
    /// admission) must share this predicate.
    pub(super) fn call_may_move_held_place(
        &self,
        call: &crate::analyzer::semantic::SemanticCallSite,
        binding: ValueId,
    ) -> bool {
        let roots_at_binding = |value: ValueId| {
            self.root_binding(value) == Some(binding)
                || self.receiver_chain_root_binding(value) == Some(binding)
                || self.mut_borrow_may_move(value, binding, call.point)
        };
        call.arguments
            .iter()
            .any(|argument| roots_at_binding(argument.value))
            || call.receiver.is_some_and(roots_at_binding)
    }

    /// The bindings among `held` that `call_may_move_held_place` accepts for
    /// `call`. The per-point change index asks only about the bindings its
    /// acquisitions introduced, so a borrow flow that is ambiguous or
    /// reassigned is refined per binding instead of opening every held value.
    pub(super) fn held_place_candidates(
        &self,
        call: &crate::analyzer::semantic::SemanticCallSite,
        held: &[ValueId],
    ) -> Vec<ValueId> {
        held.iter()
            .copied()
            .filter(|&binding| self.call_may_move_held_place(call, binding))
            .collect()
    }

    /// Preserve the #16286 single-source walk for plain values: an unrelated
    /// unclassified single source is not a new move. A non-shared borrow whose
    /// referent is a reference binding is followed through that binding's own
    /// values (`non_shared_referent_may_reach`), because the callee can write
    /// through the reference to the value behind it.
    fn mut_borrow_may_move(
        &self,
        mut value: ValueId,
        binding: ValueId,
        point: ProgramPointId,
    ) -> bool {
        if self.syntax.is_none() {
            return false;
        }
        for _ in 0..64 {
            if self.ambiguous_flow.contains(&value) || self.reassigned_bindings.contains(&value) {
                return self.ambiguous_flow_may_move(value, binding);
            }
            if let Some(borrowed) = self.address_of.get(&value) {
                let Some(borrow_value) = self.sem.value(value) else {
                    return true;
                };
                return match borrow_value.actual_borrow {
                    ActualBorrowKind::Shared => false,
                    ActualBorrowKind::Mutable
                    | ActualBorrowKind::Raw
                    | ActualBorrowKind::Unknown => {
                        let Some(root) = self.root_binding(*borrowed) else {
                            return true;
                        };
                        root == binding || self.non_shared_referent_may_reach(root, binding, point)
                    }
                };
            }
            let Some(source) = self.flow_source.get(&value) else {
                return false;
            };
            value = *source;
        }
        true
    }

    /// Whether a non-shared borrow of the binding `root` may let the callee
    /// replace the value held by `binding`. The #16286 walk stops at `root`
    /// because it is not the held binding, but a `&mut &mut Guard` can write
    /// through `root` to the reference it holds, and a chain of reference
    /// bindings reaches further still. Follow the definitions of each binding
    /// that reach the point where its value is read; a non-shared reference
    /// among them is followed to its own referent. A value whose
    /// reference-ness is not proven fails closed.
    ///
    /// `call` is the point of the call that receives the borrow. Only the
    /// borrowed binding's own address is taken there, so only its definitions
    /// are read at the call. A value copied from another binding was read at
    /// the copy, and that read point decides what the copy observed. A pointer
    /// followed to its referent reaches storage the callee writes through at
    /// the call, so the referent's definitions are read at `call`.
    fn non_shared_referent_may_reach(
        &self,
        root: ValueId,
        binding: ValueId,
        call: ProgramPointId,
    ) -> bool {
        let mut pending = vec![(root, call)];
        let mut seen = HashSet::new();
        while let Some((value, read_point)) = pending.pop() {
            if value == binding {
                return true;
            }
            if !seen.insert((value, read_point)) {
                continue;
            }
            if seen.len() > 256 {
                return true;
            }
            let Some(row) = self.sem.value(value) else {
                return true;
            };
            if is_binding(self.sem, value) {
                // Only the definitions that reach this read can be behind the
                // borrow. Later and killed definitions must not open the held
                // guard.
                let definitions = self.reaching_definitions_at(read_point, value);
                if definitions.is_empty() {
                    // Reaching facts were unavailable or no definition reaches
                    // the read: what the binding holds is unknown.
                    return true;
                }
                for definition in definitions {
                    match definition.value {
                        // The assigned value was evaluated at the definition's
                        // own point, so that is the point to read it at.
                        Some(source) => pending.push((source, definition.point)),
                        None => {
                            // A formal binds at entry. Its declared type
                            // decides whether it can hold a reference at all.
                            if !self.formal_cannot_hold_a_reference(row) {
                                return true;
                            }
                        }
                    }
                }
                continue;
            }
            if let Some(borrowed) = self.address_of.get(&value) {
                match row.actual_borrow {
                    // A shared reference cannot replace the value behind it.
                    ActualBorrowKind::Shared => continue,
                    ActualBorrowKind::Mutable
                    | ActualBorrowKind::Raw
                    | ActualBorrowKind::Unknown => {
                        // The callee writes through the pointer at the call,
                        // so the referent binding's call-time contents are what
                        // it can replace, wherever the pointer came from.
                        pending.push((*borrowed, call));
                    }
                }
                continue;
            }
            match row.kind {
                SemanticValueKind::Null
                | SemanticValueKind::Boolean(_)
                | SemanticValueKind::UnsignedInteger(_)
                | SemanticValueKind::SignedInteger(_)
                | SemanticValueKind::FloatingPoint { .. }
                | SemanticValueKind::Constant
                | SemanticValueKind::ConstantString(_) => continue,
                SemanticValueKind::Temporary if self.allocated.contains(&value) => continue,
                _ => {}
            }
            let Some(sources) = self.flow_sources.get(&value) else {
                // A call result, parameter or field load of unknown type may
                // be a reference.
                return true;
            };
            let mut pushed = false;
            for (source, kind) in sources {
                match kind {
                    ValueFlowKind::Local
                    | ValueFlowKind::Parameter
                    | ValueFlowKind::Transfer(_)
                    | ValueFlowKind::OwnershipUnknown => {
                        pending.push((*source, read_point));
                        pushed = true;
                    }
                    ValueFlowKind::IntegerOffset { .. } => {}
                    _ => return true,
                }
            }
            if !pushed {
                return true;
            }
        }
        false
    }

    /// An ambiguous flow can be excluded only when every source is proven
    /// unable to transfer or replace the held place.
    fn ambiguous_flow_may_move(&self, value: ValueId, binding: ValueId) -> bool {
        let mut pending = vec![(value, false)];
        let mut visited = 0;
        while let Some((value, ambiguous)) = pending.pop() {
            visited += 1;
            if visited > 256 || value == binding {
                return true;
            }
            let Some(row) = self.sem.value(value) else {
                return true;
            };
            if let Some(borrowed) = self.address_of.get(&value) {
                if self.flow_sources.get(&value).is_some_and(|sources| {
                    sources
                        .iter()
                        .any(|(_, kind)| *kind != ValueFlowKind::AddressOf)
                }) {
                    return true;
                }
                match row.actual_borrow {
                    ActualBorrowKind::Shared => continue,
                    ActualBorrowKind::Mutable => {
                        if ambiguous
                            || self.flow_sources.get(&value).is_some_and(|v| v.len() > 1)
                            || self.root_binding(*borrowed).is_none_or(|root| {
                                root == binding || self.reassigned_bindings.contains(&root)
                            })
                        {
                            return true;
                        }
                        continue;
                    }
                    ActualBorrowKind::Unknown | ActualBorrowKind::Raw => return true,
                }
            }
            if let Some(sources) = self.flow_sources.get(&value) {
                let ambiguous = ambiguous
                    || if is_binding(self.sem, value) {
                        self.reassigned_bindings.contains(&value)
                    } else {
                        sources.len() > 1
                    };
                for (source, kind) in sources {
                    match kind {
                        ValueFlowKind::Local
                        | ValueFlowKind::Parameter
                        | ValueFlowKind::Transfer(_)
                        | ValueFlowKind::OwnershipUnknown => pending.push((*source, ambiguous)),
                        ValueFlowKind::IntegerOffset { .. } => {}
                        ValueFlowKind::Receiver | ValueFlowKind::MemoryLoad { .. }
                            if self
                                .load_base
                                .get(&value)
                                .and_then(|base| self.root_binding(*base))
                                == Some(binding) => {}
                        _ => return true,
                    }
                }
            } else if self
                .load_base
                .get(&value)
                .and_then(|base| self.root_binding(*base))
                == Some(binding)
            {
                // Loading a field of the held place does not move its owner.
                continue;
            } else if self.parameter_is_scalar_or_shared(row) {
                continue;
            } else if !matches!(
                row.kind,
                SemanticValueKind::Null
                    | SemanticValueKind::Boolean(_)
                    | SemanticValueKind::UnsignedInteger(_)
                    | SemanticValueKind::SignedInteger(_)
                    | SemanticValueKind::FloatingPoint { .. }
                    | SemanticValueKind::ConstantString(_)
            ) {
                return true;
            }
        }
        false
    }

    /// Classify a formal from its declared type using Rust's scoped type
    /// authority. Unknown, mutable and raw reference types stay conservative.
    fn parameter_is_scalar_or_shared(
        &self,
        value: &crate::analyzer::semantic::SemanticValue,
    ) -> bool {
        matches!(
            self.formal_ownership_class(value),
            Some(RustOwnershipClass::ScalarCopy | RustOwnershipClass::SharedReference)
        )
    }

    /// A formal whose declared type is proven not to be a reference cannot
    /// hold a reference to the held place. A `&mut`, raw, generic or otherwise
    /// unclassifiable type may be one, so it stays closed.
    fn formal_cannot_hold_a_reference(
        &self,
        value: &crate::analyzer::semantic::SemanticValue,
    ) -> bool {
        matches!(
            self.formal_ownership_class(value),
            Some(
                RustOwnershipClass::ScalarCopy
                    | RustOwnershipClass::AggregateCopy
                    | RustOwnershipClass::SharedReference
                    | RustOwnershipClass::Move
            )
        )
    }

    /// The ownership class of a Rust formal's declared type, or `None` when
    /// the value is not a Rust formal or its type cannot be classified.
    fn formal_ownership_class(
        &self,
        value: &crate::analyzer::semantic::SemanticValue,
    ) -> Option<RustOwnershipClass> {
        if self.language != Language::Rust
            || !matches!(value.kind, SemanticValueKind::Parameter { .. })
        {
            return None;
        }
        let syntax = self.syntax.as_ref()?;
        let tree = syntax.tree();
        let span = self.span_of(value.source);
        let mut node = tree
            .root_node()
            .descendant_for_byte_range(span.start, span.end)?;
        while node.kind() != "parameter" {
            node = node.parent()?;
        }
        let ty = node.child_by_field_name("type")?;
        let mut work = 0usize;
        let mut charge = |amount: usize| {
            work = work.saturating_add(amount);
            if work > 100_000 { Err(()) } else { Ok(()) }
        };
        let index = RustOwnershipIndex::build(
            tree.root_node(),
            self.procedure.source_text(),
            100_000,
            &mut charge,
        )
        .ok()?;
        index.classify_type_bounded(ty, &mut charge).ok()
    }

    fn chain_origin(&self, mut value: ValueId) -> Option<(ValueId, bool)> {
        let mut receiver_call = false;
        for _ in 0..64 {
            if is_binding(self.sem, value) {
                return Some((value, receiver_call));
            }
            if let Some(source) = self.flow_source.get(&value) {
                value = *source;
            } else if let Some(base) = self.load_base.get(&value) {
                value = *base;
            } else {
                let call = self.call_of_result.get(&value)?;
                value = self.sem.call_site(*call)?.receiver?;
                receiver_call = true;
            }
        }
        None
    }

    pub(super) fn reaching_definitions_at(
        &self,
        point: ProgramPointId,
        binding: ValueId,
    ) -> Vec<&Definition> {
        let Some(reaching) = self.reaching.as_ref() else {
            return Vec::new();
        };
        #[cfg(test)]
        super::traverse::REACHING_ENTRIES.with(|count| {
            count.set(
                count.get()
                    + self
                        .definitions_by_binding
                        .get(&binding)
                        .map_or(0, Vec::len),
            );
        });
        self.definitions_by_binding
            .get(&binding)
            .into_iter()
            .flatten()
            .filter(|&&index| reaching.reaches_in(point.index(), index))
            .map(|&index| &self.definitions[index])
            .collect()
    }
}

pub(super) fn mapping_span(sem: &ProcedureSemantics, mapping: SourceMappingId) -> ByteRange<usize> {
    let span = sem
        .source_mapping(mapping)
        .expect("validated rows own their source mappings")
        .locator
        .anchor()
        .span();
    span.start_byte() as usize..span.end_byte() as usize
}

pub(super) fn mapping_is_synthetic(sem: &ProcedureSemantics, mapping: SourceMappingId) -> bool {
    sem.source_mapping(mapping)
        .is_some_and(|mapping| mapping.kind == SourceMappingKind::Synthetic)
}

#[cfg(test)]
thread_local! {
    pub(super) static PROCEDURE_ANALYSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Build the path-independent analysis of one procedure.
pub(super) fn analyze_procedure<'p>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    procedure: &'p SemanticProcedureValue,
    names: &std::cell::RefCell<super::calls::CallNameCache>,
    cancellation: &CancellationToken,
    file_identities: Option<&super::identities::FileIdentities>,
    admit: &mut dyn FnMut(super::calls::Residency, usize) -> bool,
) -> Result<ProcedureAnalysis<'p>, AnalysisStop> {
    #[cfg(test)]
    PROCEDURE_ANALYSES.with(|count| count.set(count.get() + 1));
    let sem = procedure.handle.semantics();
    let language = analyzer_language(procedure);
    let (syntax, syntax_gap) = match super::super::language_rules::selected_syntax(
        analyzer,
        procedure.file(),
        procedure.source_text(),
    ) {
        Ok(syntax) => (Some(syntax), None),
        Err(failure) => {
            assert!(
                !failure.diagnostics.is_empty(),
                "a failed syntax acquisition reports a diagnostic"
            );
            if failure.diagnostics.iter().any(|diagnostic| {
                diagnostic.incompleteness
                    == Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)
            }) {
                return Err(AnalysisStop::Cancelled);
            }
            let reason = failure
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            (
                None,
                Some(SyntaxGap {
                    reason,
                    diagnostics: failure.diagnostics,
                }),
            )
        }
    };
    let identities = super::events::macro_identities(
        analyzer,
        token,
        procedure,
        sem,
        language,
        syntax.as_ref(),
        file_identities,
    );
    let mut facts = CallControlFacts::default();
    for (&call, identity) in &identities {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if let StandardMacroIdentity::Standard {
            owner: StandardMacroOwner::Core | StandardMacroOwner::Std,
            member,
        } = identity
        {
            let kind = match member.as_str() {
                "panic" => StdDivergingMacro::Panic,
                "unreachable" => StdDivergingMacro::Unreachable,
                "todo" => StdDivergingMacro::Todo,
                "unimplemented" => StdDivergingMacro::Unimplemented,
                "assert" => {
                    let Some(syntax) = syntax.as_ref() else {
                        continue;
                    };
                    let Some(site) = sem.call_site(call) else {
                        continue;
                    };
                    let Some(invocation) = super::events::macro_invocation_node(
                        syntax.tree(),
                        &mapping_span(sem, site.source),
                    ) else {
                        continue;
                    };
                    let source = procedure.source_text();
                    let Some(operands) =
                        brokk_bifrost_rust::macro_matcher::parse_macro_operands(invocation, source)
                    else {
                        continue;
                    };
                    if !operands
                        .first()
                        .is_some_and(|operand| operand.node().kind() == "false")
                    {
                        continue;
                    }
                    StdDivergingMacro::AssertFalse
                }
                _ => continue,
            };
            facts
                .never_returns
                .insert(call, DivergenceKind::StdMacro(kind));
        }
    }
    // Function calls resolve in one batch, and only the calls that are not
    // macros: a macro cut never pays for function resolution.
    let proofs = super::calls::never_returning_calls(
        analyzer,
        token,
        procedure,
        sem,
        syntax.as_ref(),
        &identities,
        &mut names.borrow_mut(),
        &mut |entry, bytes| admit(super::calls::Residency::Optional(entry), bytes),
        cancellation,
    )?;
    for &call in &proofs.cut {
        facts
            .never_returns
            .insert(call, DivergenceKind::NeverReturningCall);
    }
    let mut budget = CfgAlgorithmBudget::default();
    let mut request = CfgAlgorithmRequest::new(&mut budget, cancellation);
    let control = ProcedureControlView::new(sem, &facts, &mut request)?;
    if !admit(super::calls::Residency::Required, control.retained_bytes()) {
        return Err(AnalysisStop::Budget(
            "procedure control view did not fit resident memory".to_owned(),
        ));
    }
    let doms = dominators(&control, control.entry_point(), &mut request)?;
    let exit = sem.points().len();
    // Post-dominance is computed over non-exceptional flow: the join of a
    // branch hammock is where its normal routes meet. Whether an exceptional
    // edge may leave the hammock is decided per event by `discover_hammock`.
    let mut reverse_edges = Vec::new();
    for point in sem.points() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !control.live(point.id) {
            continue;
        }
        let mut normal = 0usize;
        for (_, edge) in control.successor_edges(point.id) {
            if matches!(
                edge.kind,
                ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
            ) {
                continue;
            }
            normal += 1;
            reverse_edges.push((edge.target_point.index(), point.id.index()));
        }
        if normal == 0 {
            reverse_edges.push((exit, point.id.index()));
        }
    }
    let reversed = DenseUsizeGraph::new(exit + 1, reverse_edges);
    let mut post_budget = CfgAlgorithmBudget::default();
    let mut post_request = CfgAlgorithmRequest::new(&mut post_budget, cancellation);
    let post_doms = match dominators(&reversed, exit, &mut post_request) {
        Ok(doms) => Some((reversed, doms)),
        Err(CfgAlgorithmError::ExceededBudget(_)) => None,
        Err(error) => return Err(error.into()),
    };
    let mut regions = loop_regions(&control, &mut request)?;
    regions.regions = regions
        .regions
        .into_vec()
        .into_iter()
        .filter(|region| region.members.iter().all(|point| control.live(*point)))
        .map(|mut region| {
            // Dead predecessors cannot introduce a live loop entry.
            let members: HashSet<_> = region.members.iter().copied().collect();
            region.entries = region
                .members
                .iter()
                .copied()
                .filter(|member| {
                    control.predecessor_edges(*member).any(|(_, edge)| {
                        control.live(edge.source_point) && !members.contains(&edge.source_point)
                    })
                })
                .collect();
            region.entry_structure = match region.entries.len() {
                0 => LoopEntryStructure::None,
                1 => LoopEntryStructure::Single,
                _ => LoopEntryStructure::Multiple,
            };
            region
        })
        .collect();
    let mut region_of = vec![None; sem.points().len()];
    for (index, region) in regions.regions.iter().enumerate() {
        for member in region.members.iter() {
            region_of[member.index()] = Some(index);
        }
    }
    let mut region_effects = vec![RegionEffects::default(); regions.regions.len()];
    for point in sem.points() {
        let Some(region) = region_of[point.id.index()] else {
            continue;
        };
        let effects = &mut region_effects[region];
        for event in point.events.iter() {
            match event.effect {
                SemanticEffect::Invoke { .. } => effects.has_call = true,
                SemanticEffect::MemoryStore { .. }
                | SemanticEffect::Synchronization { .. }
                | SemanticEffect::MemoryInterference => effects.has_memory_write = true,
                SemanticEffect::AsyncSuspend { .. } => effects.has_async_suspend = true,
                SemanticEffect::Gap { .. } => effects.has_gap = true,
                SemanticEffect::Assignment { .. } => effects.has_assignment = true,
                _ => {}
            }
        }
    }
    for call in sem.call_sites() {
        if let Some(region) = region_of[call.point.index()] {
            region_effects[region].has_call = true;
        }
    }
    for destroyed in sem.drops() {
        if !matches!(destroyed.behavior, DropBehavior::Trivial)
            && let Some(region) = region_of[destroyed.point.index()]
        {
            region_effects[region].has_call = true;
        }
    }
    for access in sem.pointer_accesses() {
        if matches!(
            access.kind,
            PointerAccessKind::Write
                | PointerAccessKind::WriteWithoutDrop
                | PointerAccessKind::ReadWrite
        ) && let Some(region) = region_of[access.point.index()]
        {
            region_effects[region].has_memory_write = true;
        }
    }

    let mut flow_source = HashMap::default();
    let mut ambiguous_flow = HashSet::new();
    let mut flow_sources: HashMap<ValueId, Vec<(ValueId, ValueFlowKind)>> = HashMap::default();
    let mut address_of: HashMap<ValueId, ValueId> = HashMap::default();
    let mut load_base: HashMap<ValueId, ValueId> = HashMap::default();
    let allocated: HashSet<ValueId> = sem
        .allocations()
        .iter()
        .map(|allocation| allocation.result)
        .collect();
    let mut call_of_result = HashMap::default();
    let mut reads_of: HashMap<ValueId, Vec<ProgramPointId>> = HashMap::default();
    let mut uses: HashMap<ValueId, Vec<ValueUse>> = HashMap::default();
    for call in sem.call_sites() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !control.live(call.point) {
            continue;
        }
        for result in call.normal_result_values() {
            call_of_result.insert(result, call.id);
        }
        if let Some(receiver) = call.receiver {
            uses.entry(receiver)
                .or_default()
                .push(ValueUse::Receiver(call.id));
        }
        for argument in call.arguments.iter() {
            uses.entry(argument.value)
                .or_default()
                .push(ValueUse::Argument(call.id));
        }
    }
    for point in sem.points() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !control.live(point.id) {
            continue;
        }
        for event in point.events.iter() {
            match &event.effect {
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    let sources = flow_sources.entry(*target).or_default();
                    if !sources.contains(&(*source, *kind)) {
                        sources.push((*source, *kind));
                    }
                    if *kind == ValueFlowKind::Receiver {
                        load_base.entry(*target).or_insert(*source);
                    }
                    if *kind == ValueFlowKind::AddressOf {
                        address_of.entry(*target).or_insert(*source);
                    }
                    if matches!(
                        kind,
                        ValueFlowKind::Local
                            | ValueFlowKind::Parameter
                            | ValueFlowKind::Transfer(_)
                            | ValueFlowKind::OwnershipUnknown
                    ) {
                        if *flow_source.entry(*target).or_insert(*source) != *source {
                            ambiguous_flow.insert(*target);
                        }
                        reads_of.entry(*source).or_default().push(point.id);
                        uses.entry(*source).or_default().push(ValueUse::Other);
                    }
                }
                SemanticEffect::MemoryLoad {
                    location, result, ..
                } => {
                    if let Some(row) = sem.memory_location(*location)
                        && let MemoryLocationKind::Field { base, .. } = &row.kind
                    {
                        load_base.insert(*result, *base);
                    }
                }
                SemanticEffect::Assignment { target, value } => {
                    if is_binding(sem, *target) {
                        let sources = flow_sources.entry(*target).or_default();
                        if !sources.iter().any(|(source, _)| source == value) {
                            sources.push((*value, ValueFlowKind::Local));
                        }
                        uses.entry(*value).or_default().push(ValueUse::Assigned {
                            binding: *target,
                            point: point.id,
                        });
                    }
                }
                SemanticEffect::MemoryStore { value, .. }
                | SemanticEffect::AggregateInitializer { value, .. }
                | SemanticEffect::ValueUse { value, .. } => {
                    uses.entry(*value).or_default().push(ValueUse::Other);
                }
                SemanticEffect::ProcedureReturn { value: Some(value) }
                | SemanticEffect::Throw { value: Some(value) } => {
                    uses.entry(*value).or_default().push(ValueUse::Other);
                }
                _ => {}
            }
        }
    }

    // Reaching definitions of bindings: parameters define at entry; every
    // assignment to a binding defines it and kills its other definitions.
    let mut definitions = Vec::<Definition>::new();
    for value in sem.values() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if matches!(
            value.kind,
            SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
        ) {
            definitions.push(Definition {
                binding: value.id,
                value: None,
                point: control.entry_point(),
                source: value.source,
                origin_kind: "parameter",
            });
        }
    }
    for point in sem.points() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !control.live(point.id) {
            continue;
        }
        for event in point.events.iter() {
            if let SemanticEffect::Assignment { target, value } = &event.effect
                && is_binding(sem, *target)
            {
                definitions.push(Definition {
                    binding: *target,
                    value: Some(*value),
                    point: point.id,
                    source: event.source,
                    origin_kind: "assignment",
                });
            }
        }
    }
    let mut defined_bindings = HashSet::new();
    let reassigned_bindings: HashSet<_> = definitions
        .iter()
        .filter_map(|definition| {
            (!defined_bindings.insert(definition.binding)).then_some(definition.binding)
        })
        .collect();
    // The dense gen/kill and result tables hold one bit per point and
    // definition. Refuse them before allocating when they exceed the ceiling;
    // rows then report their decisions without reaching definitions.
    let cells = sem.points().len().saturating_mul(definitions.len());
    let mut definitions_by_binding: HashMap<ValueId, Vec<usize>> = HashMap::default();
    let (reaching, reaching_skipped) = if !admit(
        super::calls::Residency::Required,
        sem.points()
            .len()
            .saturating_mul(
                definitions
                    .len()
                    .div_ceil(64)
                    .saturating_mul(8)
                    .saturating_add(24),
            )
            .saturating_mul(4)
            // Hash table buckets and vectors, conservatively bounded per definition.
            .saturating_add(definitions.len().saturating_mul(128)),
    ) {
        (None, Some(cells))
    } else if request.cancellation.is_cancelled() {
        return Err(AnalysisStop::Cancelled);
    } else {
        for (index, definition) in definitions.iter().enumerate() {
            definitions_by_binding
                .entry(definition.binding)
                .or_default()
                .push(index);
        }
        let mut facts = GenKillFacts::new(sem.points().len(), definitions.len());
        for siblings in definitions_by_binding.values() {
            for &index in siblings {
                if cancellation.is_cancelled() {
                    return Err(AnalysisStop::Cancelled);
                }
                let point = definitions[index].point.index();
                facts.record_generated(point, index);
                for &other in siblings {
                    if other != index {
                        facts.record_killed(point, other);
                    }
                }
            }
        }
        (
            Some(reaching_definitions(
                &control,
                control.entry_point(),
                &facts,
                &mut request,
            )?),
            None,
        )
    };

    let mut guard_edges = HashMap::default();
    for guard in sem.guard_facts() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !control.live(guard.point) {
            continue;
        }
        if let Some(edge) = guard
            .true_edge
            .filter(|edge| control.control_edge(*edge).is_some())
        {
            guard_edges.insert(edge, (guard.id, true));
        }
        if let Some(edge) = guard
            .false_edge
            .filter(|edge| control.control_edge(*edge).is_some())
        {
            guard_edges.insert(edge, (guard.id, false));
        }
    }

    let exhaustive_handler_dispatchers = match syntax.as_deref() {
        Some(syntax) => crate::analyzer::semantic::exhaustive_handler_dispatchers(
            analyzer,
            procedure.file(),
            syntax,
            sem,
            language,
        ),
        None => crate::hash::HashSet::default(),
    };
    let mut analysis = ProcedureAnalysis {
        procedure,
        sem,
        control,
        language,
        syntax,
        syntax_gap,
        events: Vec::new(),
        point_events: vec![Vec::new(); sem.points().len()],
        guard_edges,
        conditional_index: None,
        conditional_index_work: 0,
        edge_immutable_guard: HashMap::default(),
        doms,
        post_doms,
        regions,
        region_of,
        region_effects,
        flow_source,
        ambiguous_flow,
        reassigned_bindings,
        flow_sources,
        address_of,
        load_base,
        allocated,
        call_of_result,
        definitions,
        reaching,
        definitions_by_binding,
        reaching_skipped,
        reads_of,
        uses,
        exhaustive_handler_dispatchers,
    };
    super::events::classify_events(&identities, &facts, &mut analysis, cancellation)?;
    for (call, kind, detail) in proofs.unproven {
        for event in analysis
            .events
            .iter_mut()
            .filter(|event| event.call_site == Some(call))
        {
            event.continuation_opens.push((kind, detail.clone()));
        }
    }
    analysis.edge_immutable_guard = analysis.immutable_guard_edges();
    Ok(analysis)
}

fn analyzer_language(procedure: &SemanticProcedureValue) -> Language {
    procedure.handle.artifact().key().language().language()
}
