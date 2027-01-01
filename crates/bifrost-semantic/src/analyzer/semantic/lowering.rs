//! Shared emission mechanics for language-owned semantic lowerers.
//!
//! This module deliberately knows nothing about tree-sitter node kinds or
//! language syntax. Adapters choose source anchors, evaluation order, control
//! topology, and uncertainty; the session owns dense IDs, exact provenance,
//! common call rows, and batch-level budget/cancellation semantics.

mod normal_returns;
#[doc(hidden)]
#[path = "work_queue.rs"]
mod work_queue;
pub use work_queue::{
    ContextualWork, ProvenanceCharge, WorkQueue, WorkSink, contextual_vec_bytes,
    push_contextual_work, push_with_capacity_observer,
};

pub use normal_returns::{NormalReturnDomainCertificate, certify_normal_return_domain};

use crate::analyzer::semantic::lexical_definitions::FormalVariadicKind;

use brokk_bifrost_core::analyzer::language_knowledge::GuardConditionSyntax;
use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_named_tree_preorder};
use brokk_bifrost_core::hash::HashMap;
use std::hash::Hash;
use tree_sitter::Node;

use crate::analyzer::semantic::cfg::CleanupRegionId;

use crate::analyzer::semantic::ir::{
    CleanupActionCursor, CleanupAnchorPurpose, CleanupChainNodeId,
};

use crate::analyzer::semantic::cfg::CompletionKind;

use crate::analyzer::semantic::cfg::CompletionRoute;

use crate::analyzer::semantic::cfg::DriveError;

use crate::analyzer::semantic::cfg::ProcedureCfgBuilder;

use crate::analyzer::semantic::cfg::ScopeBinding;

use crate::analyzer::semantic::cfg::ScopeFrameId;

use crate::analyzer::semantic::AllocationId;

use crate::analyzer::semantic::AllocationKind;

use crate::analyzer::semantic::AllocationSite;

use crate::analyzer::semantic::ArgumentDomain;

use crate::analyzer::semantic::AsyncResumeKind;

use crate::analyzer::semantic::CallContinuationKind;

use crate::analyzer::semantic::CallInvocationMode;

use crate::analyzer::semantic::CallSiteId;

use crate::analyzer::semantic::DeferredMemberSelection;

use crate::analyzer::semantic::CallableTargetResolution;

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::semantic::CaptureBinding;

use crate::analyzer::semantic::CaptureId;

use crate::analyzer::semantic::CaptureMode;

use crate::analyzer::semantic::CaptureSource;

use crate::analyzer::semantic::ControlContinuation;

use crate::analyzer::semantic::ControlEdge;

use crate::analyzer::semantic::ControlEdgeKind;

use crate::analyzer::semantic::Evidence;

use crate::analyzer::semantic::EvidenceCompleteness;

use crate::analyzer::semantic::EvidenceId;

use crate::analyzer::semantic::{
    CallControlBranch, CallControlDisposition, CallControlKind, CallTargetDispatch,
    CallTargetGapIndex, CallTargetObligation, FootprintClass, FootprintDisposition,
    FootprintExclusion, FootprintRefusal, ProcedureCallControlCoverage, ProcedureFootprintCoverage,
    ResidualConversionKind, ResidualConversionSite, present_footprint_classes,
};

use crate::analyzer::semantic::ExecutionTiming;

use crate::analyzer::semantic::FormalMultiplicity;

use crate::analyzer::semantic::GuardArm;

use crate::analyzer::semantic::GuardFactParts;

use crate::analyzer::semantic::GuardId;

use crate::analyzer::semantic::GuardPredicate;

use crate::analyzer::semantic::LoopSite;

use crate::analyzer::semantic::MemoryAccessKind;

use crate::analyzer::semantic::MemoryLocation;

use crate::analyzer::semantic::MemoryLocationId;

use crate::analyzer::semantic::MemoryLocationKind;

use crate::analyzer::semantic::MemoryValueCopy;

use crate::analyzer::semantic::ProcedureId;

use crate::analyzer::semantic::ProcedureSemanticsParts;

use crate::analyzer::semantic::ProgramPointId;

use crate::analyzer::semantic::ProofStatus;

use crate::analyzer::semantic::SemanticBudget;

use crate::analyzer::semantic::SemanticBudgetExceeded;

use crate::analyzer::semantic::SemanticCallArgument;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticCapability;

use crate::analyzer::semantic::SemanticEffect;

use crate::analyzer::semantic::SemanticEvent;

use crate::analyzer::semantic::SemanticGap;

use crate::analyzer::semantic::SemanticGapDischarge;

use crate::analyzer::semantic::SemanticGapId;

use crate::analyzer::semantic::SemanticGapImpact;

use crate::analyzer::semantic::SemanticGapImpacts;

use crate::analyzer::semantic::SemanticGapKind;

use crate::analyzer::semantic::SemanticGapSubject;

use crate::analyzer::semantic::{DeclarationLocator, DeclarationSegment, DeclarationSegmentKind};

use crate::analyzer::semantic::SemanticLocator;

use crate::analyzer::semantic::SemanticOutcome;

use crate::analyzer::semantic::SemanticProviderError;

use crate::analyzer::semantic::SemanticRole;

use crate::analyzer::semantic::SemanticValue;

use crate::analyzer::semantic::SemanticValueKind;

use crate::analyzer::semantic::SemanticWork;

use crate::analyzer::semantic::SourceAnchor;

use crate::analyzer::semantic::SourceMapping;

use crate::analyzer::semantic::SourceMappingId;

use crate::analyzer::semantic::SourceMappingKind;

use crate::analyzer::semantic::SourcePosition;

use crate::analyzer::semantic::SourceSpan;

use crate::analyzer::semantic::StatementEntrySite;

use crate::analyzer::semantic::StructuralNodeIdentity;

use crate::analyzer::semantic::SwitchCaseFactParts;

use crate::analyzer::semantic::SwitchEdgeParts;

use crate::analyzer::semantic::SwitchFactId;

use crate::analyzer::semantic::SwitchFactKind;

use crate::analyzer::semantic::SwitchFactParts;

use crate::analyzer::semantic::SwitchSelectorDomain;

use crate::analyzer::semantic::ValueFlowKind;

use crate::analyzer::semantic::ValueId;

/// A condition predicate and the arm on which it holds.
#[derive(Debug)]
pub struct NormalizedConditionGuard {
    pub predicate: GuardPredicate,
    pub subject: Option<ValueId>,
    pub holds_on_false_arm: bool,
}

#[cfg(test)]
mod call_control_boundary_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::language_knowledge::{LanguageKnowledge, ParserFlavor};
    use brokk_bifrost_rust::RustKnowledge;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10473: a re-registration that consumed a node did not re-check the claims nested in it"
    )]
    fn final_merged_boundary_claims_detect_contradictions() {
        let parent = FootprintBoundaryClaim {
            node_id: 1,
            start: 0,
            end: 10,
            disposition: BoundaryDisposition::Lowered,
            consumed: false,
            branch: None,
        };
        let child = FootprintBoundaryClaim {
            node_id: 2,
            start: 2,
            end: 3,
            disposition: BoundaryDisposition::ExcludedOwnedElsewhere,
            ..parent
        };
        let consumed_parent = FootprintBoundaryClaim {
            consumed: true,
            ..parent
        };
        // A zero-length claim overlaps a range only strictly inside it, as in
        // the pairwise rule `a.start < b.end && b.start < a.end`: at a parent's
        // start it touches nothing, so it must not meet same-start ancestors.
        let empty_at = |at: usize, consumed: bool| FootprintBoundaryClaim {
            node_id: 3,
            start: at,
            end: at,
            consumed,
            ..child
        };
        for (claims, expected) in [
            (vec![parent, empty_at(0, true)], false),
            (vec![consumed_parent, empty_at(0, false)], false),
            (vec![consumed_parent, empty_at(2, false)], true),
            (vec![parent, child, consumed_parent], true),
            (vec![consumed_parent, child], true),
            (vec![child, consumed_parent], true),
            (
                vec![
                    consumed_parent,
                    FootprintBoundaryClaim {
                        disposition: parent.disposition,
                        ..child
                    },
                ],
                false,
            ),
            (
                vec![
                    consumed_parent,
                    FootprintBoundaryClaim {
                        start: 10,
                        end: 12,
                        ..child
                    },
                ],
                false,
            ),
            (
                vec![
                    parent,
                    FootprintBoundaryClaim {
                        start: 9,
                        end: 12,
                        ..child
                    },
                ],
                true,
            ),
        ] {
            let mut account = FootprintBoundaryAccount::default();
            for claim in claims {
                account.register(claim);
            }
            assert_eq!(
                account.has_contradiction(),
                expected,
                "{:?}",
                account.claims
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9550: consumed outer calls hid nested call syntax from scoped enumeration"
    )]
    fn consumed_outer_call_still_enumerates_inner_call() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&RustKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse("fn f() { outer(inner()); }", None).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let mut account = FootprintBoundaryAccount::default();
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            account.register(FootprintBoundaryClaim {
                node_id: node.id(),
                start: node.start_byte(),
                end: node.end_byte(),
                disposition: BoundaryDisposition::Lowered,
                consumed: node.kind() == "call_expression",
                branch: None,
            });
            if node.kind() != "call_expression" {
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
        }
        let (_, coverage, _) = account.assemble(function, |node| {
            if node.kind() == "call_expression" {
                (
                    CallControlKind::ExplicitCall,
                    CallControlDisposition::Represented,
                )
            } else {
                (
                    CallControlKind::Syntax,
                    CallControlDisposition::AffirmativelyExcluded(
                        crate::analyzer::semantic::FootprintExclusion::NoInstance,
                    ),
                )
            }
        });
        assert_eq!(
            coverage
                .branches
                .iter()
                .filter(|b| b.kind == CallControlKind::ExplicitCall)
                .count(),
            2
        );
    }

    #[test]
    fn unvisited_branch_refuses_but_enumerated_boundary_admits() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&RustKnowledge.parser_language(ParserFlavor::Default))
            .unwrap();
        let tree = parser.parse("fn f() {}", None).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let mut account = FootprintBoundaryAccount::default();
        let mut stack = vec![function];
        while let Some(node) = stack.pop() {
            account.register(FootprintBoundaryClaim {
                node_id: node.id(),
                start: node.start_byte(),
                end: node.end_byte(),
                disposition: BoundaryDisposition::Lowered,
                consumed: false,
                branch: None,
            });
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        let refused_effect = FootprintBoundaryAccount {
            claims: account.claims.clone(),
            formal_slots: Some(Err(FootprintRefusal::FormalSlotsUnavailable)),
            ..FootprintBoundaryAccount::default()
        };
        fn classify(_: Node<'_>) -> (CallControlKind, CallControlDisposition) {
            (
                CallControlKind::Syntax,
                CallControlDisposition::AffirmativelyExcluded(
                    crate::analyzer::semantic::FootprintExclusion::NoInstance,
                ),
            )
        }
        let (_, covered, _) = account.assemble(function, classify);
        assert_eq!(covered.source_boundary, Ok(()));
        assert_eq!(covered.admission, Ok(()));
        let (_, refused, _) = refused_effect.assemble(function, classify);
        assert_eq!(refused.source_boundary, Ok(()));
        assert_eq!(refused.admission, Ok(()));

        let mut missing = FootprintBoundaryAccount::default();
        missing.register(FootprintBoundaryClaim {
            node_id: function.id(),
            start: function.start_byte(),
            end: function.end_byte(),
            disposition: BoundaryDisposition::Lowered,
            consumed: false,
            branch: None,
        });
        let (_, uncovered, _) = missing.assemble(function, classify);
        assert_eq!(
            uncovered.source_boundary,
            Err(FootprintRefusal::UnaccountedSourceNode)
        );
        assert!(uncovered.admission.is_err());
    }
}

impl NormalizedConditionGuard {
    /// The predicate already states the condition's own polarity.
    pub const fn folded(predicate: GuardPredicate, subject: Option<ValueId>) -> Self {
        Self {
            predicate,
            subject,
            holds_on_false_arm: false,
        }
    }

    /// Select the successors where the normalized predicate holds and fails.
    pub fn arms<T>(&self, when_true: T, when_false: T) -> (T, T) {
        if self.holds_on_false_arm {
            (when_false, when_true)
        } else {
            (when_true, when_false)
        }
    }
}

/// A malformed transparent wrapper; callers retain their own diagnostics.
#[derive(Debug)]
pub struct MissingGuardOperand<'tree> {
    pub node: Node<'tree>,
    pub field: &'static str,
}

/// Peel transparent parentheses and logical negation without recursion.
pub fn peel_guard_condition<'tree>(
    node: Node<'tree>,
    syntax: &GuardConditionSyntax,
) -> Result<(Node<'tree>, bool), MissingGuardOperand<'tree>> {
    peel_guard_condition_visiting(node, syntax, |_| {})
}

/// [`peel_guard_condition`] that also reports each wrapper it passes through,
/// outermost first, so a caller can account for the peeled nodes.
pub fn peel_guard_condition_visiting<'tree>(
    mut node: Node<'tree>,
    syntax: &GuardConditionSyntax,
    mut visit_wrapper: impl FnMut(Node<'tree>),
) -> Result<(Node<'tree>, bool), MissingGuardOperand<'tree>> {
    let mut negated = false;
    loop {
        if syntax.parenthesis_kinds.contains(&node.kind()) {
            let inner = match syntax.parenthesis_field {
                Some(field) => node.child_by_field_name(field),
                None => brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(
                    node,
                    |child| !brokk_bifrost_core::analyzer::tree_walk::is_comment_kind(child.kind()),
                ),
            };
            let inner = inner.ok_or(MissingGuardOperand {
                node,
                field: syntax.parenthesis_field.unwrap_or("value"),
            })?;
            visit_wrapper(node);
            node = inner;
        } else if syntax.negation_kinds.contains(&node.kind())
            && node
                .child_by_field_name(syntax.operator_field)
                .is_some_and(|operator| operator.kind() == syntax.negation_operator)
        {
            let operand =
                node.child_by_field_name(syntax.operand_field)
                    .ok_or(MissingGuardOperand {
                        node,
                        field: syntax.operand_field,
                    })?;
            visit_wrapper(node);
            node = operand;
            negated = !negated;
        } else {
            return Ok((node, negated));
        }
    }
}

/// A direct call condition tests that call's result; negation swaps its arms.
/// Other terminal kinds, including comparisons, are outside this rule.
pub fn normalize_direct_call_guard<'tree, E>(
    node: Node<'tree>,
    syntax: &GuardConditionSyntax,
    mut expression_value: impl FnMut(Node<'tree>) -> Result<ValueId, E>,
) -> Result<Option<NormalizedConditionGuard>, E> {
    let Ok((call, negated)) = peel_guard_condition(node, syntax) else {
        return Ok(None);
    };
    if !syntax.call_kinds.contains(&call.kind()) {
        return Ok(None);
    }
    let value = expression_value(call)?;
    Ok(Some(NormalizedConditionGuard {
        predicate: GuardPredicate::Truthy { value },
        subject: Some(value),
        holds_on_false_arm: negated,
    }))
}

#[doc(hidden)]
pub fn required_field_or_else<'tree, E>(
    node: Node<'tree>,
    field: &str,
    missing_field: impl FnOnce(Node<'tree>, &str) -> E,
) -> Result<Node<'tree>, E> {
    node.child_by_field_name(field)
        .ok_or_else(|| missing_field(node, field))
}

#[doc(hidden)]
pub fn missing_field(node: Node<'_>, field: &str) -> ProcedureLoweringError {
    ProcedureLoweringError::Invalid(format!(
        "{} node at bytes {}..{} is missing structured field {field}",
        node.kind(),
        node.start_byte(),
        node.end_byte()
    ))
}

#[doc(hidden)]
pub fn field_matches(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::is_field_of(parent, child, field)
}

#[doc(hidden)]
pub fn resolve_binding_value(
    local: Option<ValueId>,
    parameter: Option<ValueId>,
    receiver: Option<ValueId>,
) -> Option<(ValueId, ValueFlowKind)> {
    local
        .map(|value| (value, ValueFlowKind::Local))
        .or_else(|| {
            parameter.map(|value| {
                let kind = if Some(value) == receiver {
                    ValueFlowKind::Receiver
                } else {
                    ValueFlowKind::Parameter
                };
                (value, kind)
            })
        })
}

#[doc(hidden)]
pub fn binding_flow_kind(
    value: ValueId,
    receiver: Option<ValueId>,
    local: Option<ValueId>,
) -> ValueFlowKind {
    if Some(value) == receiver {
        ValueFlowKind::Receiver
    } else if Some(value) == local {
        ValueFlowKind::Local
    } else {
        ValueFlowKind::Parameter
    }
}

#[doc(hidden)]
pub fn unique_map_value<K, V>(map: &HashMap<K, Option<V>>, key: &K) -> Option<V>
where
    K: Eq + Hash,
    V: Clone,
{
    map.get(key)?.clone()
}

/// Language-owned operator mapping. Context holds the already-resolved operand
/// type and language rules such as the enclosing checked arithmetic context.
#[derive(Debug)]
pub struct CompoundAssignmentOperator<C> {
    pub compound: &'static str,
    pub can_throw: fn(C) -> bool,
}

/// A target selected structurally by the language adapter.
#[derive(Debug, Clone, Copy)]
pub enum CompoundAssignmentTarget {
    Binding {
        value: ValueId,
        flow: ValueFlowKind,
    },
    Memory {
        location: MemoryLocationId,
        kind: MemoryAccessKind,
    },
}

/// The read/compute half of a compound update. The adapter evaluates the old
/// target and the right operand before `operation`, in the language's
/// evaluation order (C#: left, right, then operation). For a Memory target,
/// `old` is a load the adapter emits itself. The operation and write points
/// are distinct so exceptions cannot commit the write. All state belongs to
/// the procedure currently being lowered.
#[derive(Debug, Clone, Copy)]
pub struct CompoundOperation {
    pub operation: ProgramPointId,
    pub write: ProgramPointId,
    pub old: ValueId,
    pub right: ValueId,
    pub result: ValueId,
}

/// A compound update whose write is the shared tail
/// ([`ProcedureLoweringSession::append_compound_update_write`]).
#[derive(Debug, Clone, Copy)]
pub struct CompoundAssignment {
    pub update: CompoundOperation,
    pub target: CompoundAssignmentTarget,
}

/// Default compound computation: preserve both operand dependencies without
/// claiming an exact scalar result. Languages may supply a computation hook
/// with a more precise transfer for an operation they can prove exact.
pub fn compute_language_defined_compound_assignment(
    session: &ProcedureLoweringSession<'_>,
    builder: &mut ProcedureCfgBuilder,
    operation: ProgramPointId,
    old: ValueId,
    right: ValueId,
    result: ValueId,
) -> Result<(), ProcedureLoweringError> {
    session.append_language_defined_value_flows(builder, operation, [old, right], result)
}

/// Common operational failures produced while lowering one procedure.
#[derive(Debug)]
#[doc(hidden)]
pub enum ProcedureLoweringError {
    Cancelled(Box<SemanticWork>),
    Budget(SemanticBudgetExceeded, Box<SemanticWork>),
    /// A refused execution-memory reservation (#9440): a typed memory stop,
    /// never retried and never followed by a fallback. The work observed
    /// before the stop rides along, as in `Budget`.
    Memory(
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
        Box<SemanticWork>,
    ),
    /// A dense lowering index does not fit its stored representation.
    IndexOverflow(&'static str),
    Invalid(String),
    /// A source-derived callable shape that cannot be represented.
    UnsupportedCallableShape(String),
}

impl From<crate::analyzer::semantic::cfg::BuilderAdmissionError> for ProcedureLoweringError {
    fn from(error: crate::analyzer::semantic::cfg::BuilderAdmissionError) -> Self {
        match error {
            crate::analyzer::semantic::cfg::BuilderAdmissionError::Rows(exceeded) => {
                Self::Budget(exceeded, Box::default())
            }
            crate::analyzer::semantic::cfg::BuilderAdmissionError::Memory(memory) => {
                Self::Memory(memory, Box::default())
            }
            crate::analyzer::semantic::cfg::BuilderAdmissionError::IndexOverflow(kind) => {
                Self::IndexOverflow(kind)
            }
        }
    }
}

/// Marker returned when shared adapter preparation observes cooperative
/// cancellation before procedure lowering starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct LoweringCancelled;

#[doc(hidden)]
pub fn lexical_capture_destination(
    captures_receiver: bool,
    capture_index: usize,
    _language: &str,
) -> Result<MemoryLocationId, ProcedureLoweringError> {
    let too_many_captures = || ProcedureLoweringError::IndexOverflow("lexical capture");
    let index = capture_index
        .checked_add(usize::from(captures_receiver))
        .ok_or_else(too_many_captures)?;
    let index = u32::try_from(index).map_err(|_| too_many_captures())?;
    Ok(MemoryLocationId::new(index))
}

#[doc(hidden)]
pub fn body_contains_matching_node<'tree>(
    body: Node<'tree>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    mut is_nested_execution_boundary: impl FnMut(Node<'tree>) -> bool,
    mut is_target: impl FnMut(Node<'tree>) -> bool,
) -> Result<bool, LoweringCancelled> {
    let mut found = false;
    try_walk_named_tree_preorder(body, true, |node| {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        if is_nested_execution_boundary(node) {
            return Ok(WalkControl::SkipChildren);
        }
        if is_target(node) {
            found = true;
            return Ok(WalkControl::Break);
        }
        Ok(WalkControl::Continue)
    })?;
    Ok(found)
}

/// The number of elements one array initializer stores. The elements past it
/// become one partitioned gap on the array value, so a huge literal table does
/// not grow the IR without bound.
#[doc(hidden)]
pub const ARRAY_INITIALIZER_ELEMENT_CAP: usize = 1024;

/// The language rules [`lower_array_initializer`] needs.
///
/// The shared algorithm owns the allocation, the element locations, the
/// stores and the cap. The language owns the value each element stores (its
/// conversion to the element type) and the canonical value of a constant
/// index, which must be the one its own constant-index accesses share so that
/// a later `array[0]` read finds the stored location.
#[doc(hidden)]
pub trait ArrayInitializerHooks<'targets> {
    type Element: Copy;
    type Error: From<ProcedureLoweringError>;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets>;

    /// The value the array holds at the element's position, after any
    /// conversion to the element type the language applies.
    fn element_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        element: Self::Element,
    ) -> Result<ValueId, Self::Error>;

    /// The canonical value of array position `ordinal`.
    fn ordinal_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        ordinal: usize,
    ) -> Result<ValueId, Self::Error>;
}

/// Lower a fresh array whose element `i` is initialized as if by
/// `array[i] = elements[i]`.
///
/// Everything sits on `point`, which the caller places after the elements'
/// evaluation: the `Array` allocation of `array`, then one element store per
/// element up to [`ARRAY_INITIALIZER_ELEMENT_CAP`]. Past the cap the array is
/// still complete as an allocation, but its later elements are not stored; a
/// partitioned heap-write gap on the array says so, and is discharged when
/// nothing ever reads or publishes the array.
#[doc(hidden)]
pub fn lower_array_initializer<'targets, H: ArrayInitializerHooks<'targets>>(
    hooks: &mut H,
    builder: &mut ProcedureCfgBuilder,
    point: ProgramPointId,
    array: ValueId,
    elements: &[H::Element],
) -> Result<(), H::Error> {
    hooks
        .session()
        .add_allocation(builder, point, array, AllocationKind::Array)?;
    for (ordinal, element) in elements
        .iter()
        .take(ARRAY_INITIALIZER_ELEMENT_CAP)
        .enumerate()
    {
        let value = hooks.element_value(builder, point, *element)?;
        let index = hooks.ordinal_index_value(builder, point, ordinal)?;
        let session = hooks.session();
        let location = session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Index {
                base: array,
                index: Some(index),
                constant_index: None,
                identity: crate::analyzer::semantic::IndexedLocationIdentity::Element,
            },
        )?;
        session.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Index,
                location,
                value,
            },
        )?;
    }
    if elements.len() > ARRAY_INITIALIZER_ELEMENT_CAP {
        hooks.session().add_partitioned_gap(
            builder,
            point,
            SemanticGapSubject::Value(array),
            SemanticCapability::IndexMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
            SemanticGapKind::Unsupported,
            "array initializer elements past the per-initializer cap are not stored",
        )?;
    }
    Ok(())
}

#[doc(hidden)]
pub struct ShellCommandGapDetails {
    pub call_kind: SemanticGapKind,
    pub call_detail: &'static str,
    pub exception_detail: &'static str,
    pub value_detail: &'static str,
}

#[doc(hidden)]
pub trait ShellCommandHooks<'targets> {
    type Part: Copy;
    type Error: From<ProcedureLoweringError>;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets>;
    fn terminal_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
    ) -> Result<ProgramPointId, Self::Error>;
    fn result_value(&mut self, builder: &mut ProcedureCfgBuilder) -> Result<ValueId, Self::Error>;
    fn gap_details(&self) -> ShellCommandGapDetails;
    fn schedule_parts(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        parts: &[Self::Part],
        next: ControlTarget,
    ) -> Result<(), Self::Error>;
}

#[doc(hidden)]
pub fn record_shell_command_gaps(
    session: &mut ProcedureLoweringSession<'_>,
    builder: &mut ProcedureCfgBuilder,
    point: ProgramPointId,
    result: ValueId,
    details: ShellCommandGapDetails,
) -> Result<(), ProcedureLoweringError> {
    session.record_gap(
        builder,
        point,
        SemanticGapSubject::Point,
        SemanticCapability::Calls,
        details.call_kind,
        details.call_detail,
    )?;
    session.record_gap(
        builder,
        point,
        SemanticGapSubject::Point,
        SemanticCapability::ExceptionalControlFlow,
        SemanticGapKind::Unknown,
        details.exception_detail,
    )?;
    session.record_gap(
        builder,
        point,
        SemanticGapSubject::Value(result),
        SemanticCapability::Values,
        SemanticGapKind::Unknown,
        details.value_detail,
    )
}

#[doc(hidden)]
pub fn lower_shell_command_expression<'targets, H: ShellCommandHooks<'targets>>(
    hooks: &mut H,
    builder: &mut ProcedureCfgBuilder,
    entry: ProgramPointId,
    next: ControlTarget,
    parts: &[H::Part],
) -> Result<(), H::Error> {
    let terminal = hooks.terminal_point(builder)?;
    let result = hooks.result_value(builder)?;
    let details = hooks.gap_details();
    record_shell_command_gaps(hooks.session(), builder, terminal, result, details)?;
    hooks.session().add_target_edge(builder, terminal, next)?;
    hooks.schedule_parts(builder, entry, parts, ControlTarget::normal(terminal))
}

/// Language hooks for a value the language itself builds from operands, such
/// as an interpolated string. The adapter picks the operands and records what
/// is uncertain about combining them; [`Self::derive_from_operands`] owns the
/// evaluation order and the flows.
#[doc(hidden)]
pub trait DerivedValueHooks<'tree, 'targets, Stack: ?Sized> {
    type Error: From<ProcedureLoweringError>;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets>;
    /// The value of `node`. `None` states that an operand contributes nothing
    /// to the result, as an empty block does.
    fn derived_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<ValueId>, Self::Error>;
    #[allow(clippy::too_many_arguments)]
    fn schedule_operands(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        operands: &[Node<'tree>],
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut Stack,
    ) -> Result<(), Self::Error>;

    /// Evaluate `operands` in order from `entry`, then combine them into
    /// `result` at `terminal`.
    #[allow(clippy::too_many_arguments)]
    fn derive_from_operands(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        result: ValueId,
        operands: &[Node<'tree>],
        entry: ProgramPointId,
        terminal: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut Stack,
    ) -> Result<(), Self::Error> {
        let mut sources = Vec::with_capacity(operands.len());
        for operand in operands {
            sources.extend(self.derived_value(builder, *operand)?);
        }
        let session = self.session();
        session.append_language_defined_value_flows(builder, terminal, sources, result)?;
        session.add_target_edge(builder, terminal, next)?;
        self.schedule_operands(
            builder,
            entry,
            operands,
            ControlTarget::normal(terminal),
            scope,
            stack,
        )
    }
}

/// Minimal adapter-owned view needed to relay lexical receiver demand through
/// nested lambdas without coupling shared lowering to language syntax.
#[doc(hidden)]
pub trait ReceiverCaptureSpec {
    fn lexical_parent(&self) -> Option<ProcedureId>;
    fn relays_receiver_capture(&self) -> bool;
    fn captures_receiver(&self) -> bool;
    fn captures_receiver_mut(&mut self) -> &mut bool;

    fn require_receiver_capture(&mut self) {
        *self.captures_receiver_mut() = true;
    }
}

/// Propagate receiver demand from lexical children to their immediate lambda
/// parents in one reverse pass.
///
/// Procedure enumeration publishes dense IDs in parent-before-child order.
/// Walking that order backwards means a demand copied to one parent is seen
/// when that parent is visited, so even deeply nested chains remain linear.
#[doc(hidden)]
pub fn relay_receiver_capture_demand<T: ReceiverCaptureSpec>(
    specs: &mut [T],
    cancellation: &CancellationToken,
) -> Result<(), LoweringCancelled> {
    for index in (0..specs.len()).rev() {
        if cancellation.is_cancelled() {
            return Err(LoweringCancelled);
        }
        if !specs[index].captures_receiver() {
            continue;
        }
        let Some(parent) = specs[index].lexical_parent() else {
            continue;
        };
        let parent_index = parent.index();
        assert!(
            parent_index < index,
            "lexical parent {parent} must precede child procedure index {index}"
        );
        if specs[parent_index].relays_receiver_capture() {
            specs[parent_index].require_receiver_capture();
        }
    }
    Ok(())
}

impl From<SemanticBudgetExceeded> for ProcedureLoweringError {
    fn from(error: SemanticBudgetExceeded) -> Self {
        Self::Budget(error, Box::default())
    }
}

#[doc(hidden)]
pub const fn completion_label(kind: CompletionKind) -> &'static str {
    match kind {
        CompletionKind::Normal => "normal",
        CompletionKind::Return => "return",
        CompletionKind::Throw => "throw",
        CompletionKind::Break => "break",
        CompletionKind::Continue => "continue",
        _ => "unsupported completion",
    }
}

/// Return the source slice represented by a tree-sitter node.
#[doc(hidden)]
pub fn node_text<'source>(source: &'source str, node: Node<'_>) -> Option<&'source str> {
    brokk_bifrost_core::analyzer::common::try_node_source_text(node, source)
}

/// [`node_text`] filtered to reject the empty string, so a name-bearing node
/// that spans zero bytes (or an out-of-range slice) is treated as absent.
/// Shared by every per-language semantic lowering module.
#[doc(hidden)]
pub fn nonempty_node_text<'source>(source: &'source str, node: Node<'_>) -> Option<&'source str> {
    node_text(source, node).filter(|text| !text.is_empty())
}

#[doc(hidden)]
pub fn callable_name_with_binding(
    source: &str,
    node: Node<'_>,
    enclosing_binding: impl FnOnce() -> Option<Box<str>>,
) -> Option<Box<str>> {
    node.child_by_field_name("name")
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
        .or_else(enclosing_binding)
}

/// Build a file and declaring-container path from a declaration's syntax ancestors.
/// The adapter supplies the grammar's container kind and name rules.
#[doc(hidden)]
pub fn declaring_type_chain<'tree>(
    procedure: &SemanticLocator,
    declaration: Node<'tree>,
    mut container_kind: impl FnMut(Node<'tree>) -> Option<DeclarationSegmentKind>,
    mut container_name: impl FnMut(Node<'tree>) -> Option<Box<str>>,
) -> DeclarationLocator {
    let mut ancestors = Vec::new();
    let mut parent = Some(declaration);
    while let Some(node) = parent {
        if let Some(kind) = container_kind(node) {
            let anchor = source_anchor(node, 0).expect("source-backed container anchor");
            let segment = match container_name(node) {
                Some(name) => DeclarationSegment::named(kind, name.as_ref(), anchor, 0)
                    .expect("source-backed container name is nonempty"),
                None => DeclarationSegment::anonymous(kind, anchor, 0),
            };
            ancestors.push(segment);
        }
        parent = node.parent();
    }
    let mut segments = vec![procedure.declaration().segments()[0].clone()];
    segments.extend(ancestors.into_iter().rev());
    DeclarationLocator::new(segments).expect("file and declaring container path")
}

/// Convert one tree-sitter node into the stable source anchor used throughout
/// the neutral semantic IR.
#[doc(hidden)]
pub fn source_anchor(node: Node<'_>, occurrence: u32) -> Result<SourceAnchor, String> {
    source_anchor_between_nodes(node, node, occurrence)
}

#[doc(hidden)]
pub fn source_anchor_between_nodes(
    start_node: Node<'_>,
    end_node: Node<'_>,
    occurrence: u32,
) -> Result<SourceAnchor, String> {
    source_anchor_from_positions(
        start_node.start_byte(),
        start_node.start_position(),
        end_node.end_byte(),
        end_node.end_position(),
        occurrence,
    )
}

#[doc(hidden)]
pub fn source_anchor_from_positions(
    start_byte: usize,
    start_position: tree_sitter::Point,
    end_byte: usize,
    end_position: tree_sitter::Point,
    occurrence: u32,
) -> Result<SourceAnchor, String> {
    let start = SourcePosition::new(
        u32::try_from(start_byte).map_err(|_| "source start exceeds u32")?,
        u32::try_from(start_position.row).map_err(|_| "source start line exceeds u32")?,
        u32::try_from(start_position.column).map_err(|_| "source start column exceeds u32")?,
    );
    let end = SourcePosition::new(
        u32::try_from(end_byte).map_err(|_| "source end exceeds u32")?,
        u32::try_from(end_position.row).map_err(|_| "source end line exceeds u32")?,
        u32::try_from(end_position.column).map_err(|_| "source end column exceeds u32")?,
    );
    let span = SourceSpan::new(start, end).map_err(|error| error.to_string())?;
    Ok(SourceAnchor::new(span, occurrence))
}

/// Translate syntax-level variadic classification into the neutral call-port
/// multiplicity used by semantic adapters.
#[doc(hidden)]
pub const fn formal_multiplicity(variadic: Option<FormalVariadicKind>) -> FormalMultiplicity {
    match variadic {
        None => FormalMultiplicity::One,
        Some(FormalVariadicKind::Positional) => {
            FormalMultiplicity::Rest(ArgumentDomain::Positional)
        }
        Some(FormalVariadicKind::Keyword) => FormalMultiplicity::Rest(ArgumentDomain::Keyword),
        Some(FormalVariadicKind::Both) => {
            FormalMultiplicity::Rest(ArgumentDomain::PositionalOrKeyword)
        }
    }
}

/// Lower an adapter-owned sequence of procedure specs with one consistent
/// staging, cancellation, and error-to-outcome policy.
#[doc(hidden)]
pub fn lower_procedure_batch<I, F>(
    items: I,
    initial_work: SemanticWork,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
    lower: F,
) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError>
where
    I: IntoIterator,
    F: FnMut(
        I::Item,
        &SemanticBudget,
        &CancellationToken,
    ) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError>,
{
    lower_procedure_batch_with_prepass_work(
        items,
        initial_work,
        SemanticWork::default(),
        budget,
        cancellation,
        lower,
    )
}

/// Drive one adapter's opaque work items, seal detached source regions, and
/// freeze the completed procedure.
///
/// The adapter owns the work-item type and step function. This helper owns the
/// identical cancellation, budget, and finalization policy used after syntax
/// has already been classified.
#[doc(hidden)]
pub fn drive_and_finish_procedure<I, F>(
    mut builder: ProcedureCfgBuilder,
    initial: I,
    entry: ProgramPointId,
    normal_exit: ProgramPointId,
    exceptional_exit: ProgramPointId,
    cancellation: &CancellationToken,
    step: F,
) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError>
where
    I: IntoIterator,
    F: FnMut(
        &mut ProcedureCfgBuilder,
        I::Item,
        &mut Vec<I::Item>,
    ) -> Result<(), ProcedureLoweringError>,
{
    drive_procedure_work(&mut builder, initial, cancellation, step)?;
    finish_procedure(builder, entry, normal_exit, exceptional_exit, cancellation)
}

/// Drive adapter-owned work without freezing the procedure. An adapter uses
/// this split form when it must publish a synthetic effect only after the
/// completed control graph proves that effect reachable.
#[doc(hidden)]
pub fn drive_procedure_work<I, F>(
    builder: &mut ProcedureCfgBuilder,
    initial: I,
    cancellation: &CancellationToken,
    mut step: F,
) -> Result<(), ProcedureLoweringError>
where
    I: IntoIterator,
    F: FnMut(
        &mut ProcedureCfgBuilder,
        I::Item,
        &mut Vec<I::Item>,
    ) -> Result<(), ProcedureLoweringError>,
{
    for initial in initial {
        if let Err(error) =
            builder.drive_iteratively(initial, cancellation, |builder, work, stack| {
                step(builder, work, stack)
            })
        {
            let work = Box::new(builder.prospective_work());
            return match error {
                DriveError::Cancelled | DriveError::Step(ProcedureLoweringError::Cancelled(_)) => {
                    Err(ProcedureLoweringError::Cancelled(work))
                }
                DriveError::ExceededBudget(exceeded)
                | DriveError::Step(ProcedureLoweringError::Budget(exceeded, _)) => {
                    Err(ProcedureLoweringError::Budget(exceeded, work))
                }
                DriveError::Step(ProcedureLoweringError::Memory(memory, _)) => {
                    Err(ProcedureLoweringError::Memory(memory, work))
                }
                DriveError::Step(ProcedureLoweringError::IndexOverflow(kind)) => {
                    Err(ProcedureLoweringError::IndexOverflow(kind))
                }
                DriveError::Step(ProcedureLoweringError::Invalid(detail)) => {
                    Err(ProcedureLoweringError::Invalid(detail))
                }
                DriveError::Step(ProcedureLoweringError::UnsupportedCallableShape(detail)) => {
                    Err(ProcedureLoweringError::UnsupportedCallableShape(detail))
                }
            };
        }
    }

    Ok(())
}

/// Drive borrowed contextual work using the same cancellation/budget algorithm
/// as ordinary work. The guard outlives the driver's allocation, including on
/// cancellation or unwinding; the scoped queue never exposes its backing Vec.
#[doc(hidden)]
pub fn drive_contextual_procedure_work<T, C: Copy>(
    builder: &mut ProcedureCfgBuilder,
    initial: ContextualWork<T, C>,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
    mut step: impl FnMut(
        &mut ProcedureCfgBuilder,
        T,
        &mut WorkQueue<'_, T, C>,
    ) -> Result<(), ProcedureLoweringError>,
) -> Result<(), ProcedureLoweringError> {
    let mut charge = ProvenanceCharge::new(owner);
    charge.set_bytes(contextual_vec_bytes::<T, C>(1));
    let mut observe = |bytes| charge.set_bytes(bytes);
    drive_procedure_work(builder, [initial], cancellation, |builder, work, stack| {
        let mut queue = WorkQueue::new(stack, work.context, &mut observe);
        step(builder, work.item, &mut queue)
    })
}

/// Observe cancellation and record adapter traversal before retaining work
/// outside the executable CFG. Traversal is non-refusing work telemetry;
/// retained CFG rows remain subject to the builder's resident admissions.
#[doc(hidden)]
pub fn charge_lowering_traversal_step(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
) -> Result<(), ProcedureLoweringError> {
    if cancellation.is_cancelled() {
        return Err(ProcedureLoweringError::Cancelled(Box::new(
            builder.prospective_work(),
        )));
    }
    builder.descend_nested_entry();
    Ok(())
}

#[doc(hidden)]
pub enum DecompositionStep<T, S, B> {
    Boundary(B),
    Leaf { target: T, source: S },
}

#[doc(hidden)]
pub enum DecompositionExpansion<B> {
    Leaf,
    Children { boundary: Option<B> },
}

/// Immediate children, retained in source order only after caller work is charged.
#[doc(hidden)]
pub struct DecompositionChildren<T, S> {
    items: Vec<(T, S)>,
}

impl<T, S> DecompositionChildren<T, S> {
    pub fn push(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        cancellation: &CancellationToken,
        target: T,
        source: S,
    ) -> Result<(), ProcedureLoweringError> {
        charge_lowering_traversal_step(builder, cancellation)?;
        self.items.push((target, source));
        Ok(())
    }
}

/// Plan source-ordered decomposition without interpreting a language's patterns.
/// A boundary precedes its children; children are visited left to right. The
/// adapter owns component proof and must charge auxiliary enumeration before
/// allocation. Neither expansion nor planning evaluates the source expression.
#[doc(hidden)]
pub fn ordered_decomposition_steps<T: Copy, S: Copy, B>(
    builder: &mut ProcedureCfgBuilder,
    cancellation: &CancellationToken,
    target: T,
    source: S,
    mut expand: impl FnMut(
        &mut ProcedureCfgBuilder,
        T,
        S,
        &mut DecompositionChildren<T, S>,
    ) -> Result<DecompositionExpansion<B>, ProcedureLoweringError>,
) -> Result<Vec<DecompositionStep<T, S, B>>, ProcedureLoweringError> {
    charge_lowering_traversal_step(builder, cancellation)?;
    let mut steps = Vec::new();
    drive_procedure_work(
        builder,
        [(target, source)],
        cancellation,
        |builder, (target, source), pending| {
            charge_lowering_traversal_step(builder, cancellation)?;
            let mut children = DecompositionChildren { items: Vec::new() };
            match expand(builder, target, source, &mut children)? {
                DecompositionExpansion::Leaf => {
                    assert!(
                        children.items.is_empty(),
                        "a decomposition leaf has no children"
                    );
                    charge_lowering_traversal_step(builder, cancellation)?;
                    steps.push(DecompositionStep::Leaf { target, source });
                }
                DecompositionExpansion::Children { boundary } => {
                    if let Some(boundary) = boundary {
                        charge_lowering_traversal_step(builder, cancellation)?;
                        steps.push(DecompositionStep::Boundary(boundary));
                    }
                    for child in children.items.into_iter().rev() {
                        charge_lowering_traversal_step(builder, cancellation)?;
                        pending.push(child);
                    }
                }
            }
            Ok(())
        },
    )?;
    charge_lowering_traversal_step(builder, cancellation)?;
    Ok(steps)
}

/// Seal detached control regions and freeze a procedure whose adapter work is
/// complete.
#[doc(hidden)]
pub fn finish_procedure(
    builder: ProcedureCfgBuilder,
    entry: ProgramPointId,
    normal_exit: ProgramPointId,
    exceptional_exit: ProgramPointId,
    cancellation: &CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError> {
    finish_procedure_with(
        builder,
        entry,
        normal_exit,
        exceptional_exit,
        cancellation,
        |_, _| Ok(()),
    )
}

/// Seal, run adapter post-seal work, and freeze without changing the CFG topology.
#[doc(hidden)]
pub fn finish_procedure_with<F>(
    mut builder: ProcedureCfgBuilder,
    entry: ProgramPointId,
    normal_exit: ProgramPointId,
    exceptional_exit: ProgramPointId,
    cancellation: &CancellationToken,
    after_seal: F,
) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError>
where
    F: FnOnce(&mut ProcedureCfgBuilder, &[bool]) -> Result<(), ProcedureLoweringError>,
{
    let reachable = builder
        .seal_unreachable_regions(entry, normal_exit, exceptional_exit, cancellation)
        .map_err(|_| ProcedureLoweringError::Cancelled(Box::new(builder.prospective_work())))?;
    after_seal(&mut builder, &reachable)?;
    builder.set_census_sealed_reachability(reachable);
    let work_before_freeze = builder.prospective_work();
    builder
        .finish_with_work(cancellation)
        .map_err(|error| match error {
            crate::analyzer::semantic::cfg::FinishError::Cancelled => {
                ProcedureLoweringError::Cancelled(Box::new(work_before_freeze))
            }
            crate::analyzer::semantic::cfg::FinishError::ExceededBudget(error) => {
                ProcedureLoweringError::Budget(error, Box::new(work_before_freeze))
            }
            crate::analyzer::semantic::cfg::FinishError::Memory(error) => {
                ProcedureLoweringError::Memory(error, Box::new(work_before_freeze))
            }
            crate::analyzer::semantic::cfg::FinishError::IndexOverflow(kind) => {
                ProcedureLoweringError::IndexOverflow(kind)
            }
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PointMetadata {
    #[doc(hidden)]
    pub source: SourceMappingId,
    #[doc(hidden)]
    pub evidence: EvidenceId,
}

/// Intern a stack-place origin in first-observation order. Languages supply
/// the place, extent and exact emission provenance.
pub fn intern_stack_pointer_origin(
    origins: &mut Vec<crate::analyzer::semantic::PointerOrigin>,
    by_place: &mut HashMap<
        crate::analyzer::semantic::SemanticPlace,
        crate::analyzer::semantic::PointerOriginId,
    >,
    place: crate::analyzer::semantic::SemanticPlace,
    byte_extent: Option<u128>,
    point: ProgramPointId,
    metadata: PointMetadata,
) -> crate::analyzer::semantic::PointerOriginId {
    use crate::analyzer::semantic::{PointerOrigin, PointerOriginId, PointerOriginKind};
    *by_place.entry(place.clone()).or_insert_with(|| {
        let id = PointerOriginId::try_from_index(origins.len())
            .expect("pointer origin IDs fit the validated dense-ID domain");
        origins.push(PointerOrigin {
            id,
            point,
            kind: PointerOriginKind::StackPlace { place },
            byte_extent,
            source: metadata.source,
            evidence: metadata.evidence,
        });
        id
    })
}

/// Emit one already-admitted alias, after any language-owned deduplication.
pub fn append_pointer_alias(
    aliases: &mut Vec<crate::analyzer::semantic::PointerAlias>,
    point: ProgramPointId,
    pointer: ValueId,
    origin: crate::analyzer::semantic::PointerOriginId,
    byte_offset: crate::analyzer::semantic::PointerByteOffset,
    strength: crate::analyzer::semantic::PointerRelationStrength,
    metadata: PointMetadata,
) {
    aliases.push(crate::analyzer::semantic::PointerAlias {
        point,
        pointer,
        origin,
        byte_offset,
        strength,
        source: metadata.source,
        evidence: metadata.evidence,
    });
}

/// One already-classified control-flow destination.
///
/// Language adapters decide which syntax owns the destination and which edge
/// kind applies. This shared value only carries that syntax-free decision
/// through their iterative work queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ControlTarget {
    #[doc(hidden)]
    pub point: ProgramPointId,
    #[doc(hidden)]
    pub kind: ControlEdgeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct AwaitScaffold {
    #[doc(hidden)]
    pub suspend: ProgramPointId,
    #[doc(hidden)]
    pub normal_resume: ProgramPointId,
    #[doc(hidden)]
    pub exceptional_resume: ProgramPointId,
}

pub(crate) type ScheduledControlNode<T> = (T, ProgramPointId);

/// Push the three opaque work items for a conditional choice in execution
/// order: evaluate the condition first, then only the selected arm.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn schedule_conditional_choice<T, W>(
    stack: &mut (impl WorkSink<W> + ?Sized),
    condition: ScheduledControlNode<T>,
    consequence: ScheduledControlNode<T>,
    alternative: ScheduledControlNode<T>,
    when_true: ControlTarget,
    when_false: ControlTarget,
    scope: ScopeFrameId,
    work: impl Fn(T, ProgramPointId, ControlTarget, ControlTarget, ScopeFrameId) -> W,
) where
    T: Copy,
{
    stack.push(work(
        alternative.0,
        alternative.1,
        when_true,
        when_false,
        scope,
    ));
    stack.push(work(
        consequence.0,
        consequence.1,
        when_true,
        when_false,
        scope,
    ));
    stack.push(work(
        condition.0,
        condition.1,
        ControlTarget {
            point: consequence.1,
            kind: ControlEdgeKind::ConditionalTrue,
        },
        ControlTarget {
            point: alternative.1,
            kind: ControlEdgeKind::ConditionalFalse,
        },
        scope,
    ));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ShortCircuitKind {
    And,
    Or,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct CleanupSpecialization<R> {
    #[doc(hidden)]
    pub region: R,
    #[doc(hidden)]
    pub entry: ProgramPointId,
    #[doc(hidden)]
    pub next: ControlTarget,
}

#[allow(dead_code)] // Returned to the dependent Rust producer in Lane C.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct CleanupActionSpecialization {
    #[doc(hidden)]
    pub action: CleanupActionCursor,
    #[doc(hidden)]
    pub entry: ProgramPointId,
    #[doc(hidden)]
    pub next: ControlTarget,
}

#[allow(dead_code)] // Returned to the dependent Rust producer in Lane C.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum CleanupRouteStep<R> {
    Region(CleanupSpecialization<R>),
    Action(Box<CleanupActionSpecialization>),
}

#[doc(hidden)]
pub struct CleanupRoutePlanner<'route> {
    route: &'route CompletionRoute,
    initialized: bool,
    projection_position: Option<usize>,
    stack: Vec<CleanupChainNodeId>,
    active: Option<CleanupChainNodeId>,
    chunks: Vec<CleanupChainNodeId>,
    region_pending: bool,
    chunk_index: usize,
    action_index: usize,
    pub next: ControlTarget,
}
impl<'route> CleanupRoutePlanner<'route> {
    pub fn new(route: &'route CompletionRoute) -> Self {
        Self {
            route,
            initialized: false,
            projection_position: None,
            stack: Vec::new(),
            active: None,
            chunks: Vec::new(),
            region_pending: false,
            chunk_index: 0,
            action_index: 0,
            next: ControlTarget {
                point: route.destination().target(),
                kind: route.destination().edge_kind(),
            },
        }
    }
    pub fn next<'tree, R: Copy>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        session: &mut ProcedureLoweringSession<'_>,
        regions: &[R],
        region_id: impl Fn(R) -> CleanupRegionId,
        source_node: impl Fn(R) -> Node<'tree>,
    ) -> Result<Option<CleanupSpecialization<R>>, ProcedureLoweringError> {
        self.next_with_lookup(
            builder,
            session,
            |expected| {
                regions
                    .iter()
                    .copied()
                    .find(|region| region_id(*region) == expected)
            },
            source_node,
        )
    }
    pub fn next_with_lookup<'tree, R: Copy>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        session: &mut ProcedureLoweringSession<'_>,
        lookup_region: impl FnMut(CleanupRegionId) -> Option<R>,
        source_node: impl Fn(R) -> Node<'tree>,
    ) -> Result<Option<CleanupSpecialization<R>>, ProcedureLoweringError> {
        match self.next_step_with_lookup(builder, session, lookup_region, source_node)? {
            Some(CleanupRouteStep::Region(step)) => Ok(Some(step)),
            Some(CleanupRouteStep::Action(_)) => {
                panic!("routes with lifecycle actions must use next_step_with_lookup")
            }
            None => Ok(None),
        }
    }
    pub fn next_step_with_lookup<'tree, R: Copy>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        session: &mut ProcedureLoweringSession<'_>,
        mut lookup_region: impl FnMut(CleanupRegionId) -> Option<R>,
        source_node: impl Fn(R) -> Node<'tree>,
    ) -> Result<Option<CleanupRouteStep<R>>, ProcedureLoweringError> {
        builder.note_cleanup_construction_step();
        if !self.initialized {
            self.initialized = true;
            self.projection_position = builder.cleanup_projection(self.route).map(<[_]>::len);
            let mut cursor = self.route.segment.head;
            while cursor != self.route.segment.stop {
                builder.note_cleanup_construction_step();
                let head = cursor.expect("valid cleanup segment");
                if let Some(point) = builder.cleanup_plan(self.route, head) {
                    // Parents precede children. Unplanned inner scopes' action
                    // nodes all follow this cached outer group's newest chunk;
                    // every action in its cached suffix is at or before it.
                    self.projection_position =
                        builder.cleanup_projection(self.route).map(|selected| {
                            debug_assert!(
                                selected
                                    .windows(2)
                                    .all(|pair| pair[0].node().index() > head.index()
                                        || pair[1].node().index() <= head.index()),
                                "selected-action suffix predicate must be monotone"
                            );
                            selected.partition_point(|cursor| cursor.node().index() > head.index())
                        });
                    self.next = ControlTarget {
                        point,
                        kind: ControlEdgeKind::Cleanup,
                    };
                    break;
                }
                self.stack.push(head);
                loop {
                    builder.note_cleanup_construction_step();
                    let node = builder.cleanup_node(cursor.expect("region has an oldest chunk"));
                    cursor = node.parent;
                    if node.region.is_some() || cursor == self.route.segment.stop {
                        break;
                    }
                }
            }
        }
        loop {
            if self.active.is_none() {
                let Some(head) = self.stack.pop() else {
                    debug_assert!(
                        self.projection_position
                            .is_none_or(|position| position == 0),
                        "all selected actions must be planned"
                    );
                    return Ok(None);
                };
                self.active = Some(head);
                self.chunks.clear();
                let mut cursor = Some(head);
                while cursor != self.route.segment.stop {
                    builder.note_cleanup_construction_step();
                    let id = cursor.expect("valid region chunk");
                    let node = builder.cleanup_node(id);
                    self.chunks.push(id);
                    cursor = node.parent;
                    if node.region.is_some() {
                        break;
                    }
                }
                self.region_pending = true;
                self.chunk_index = 0;
                self.action_index = builder.cleanup_node(self.chunks[0]).actions.len();
            }
            let head = self.active.expect("active cleanup group");
            if self.region_pending {
                self.region_pending = false;
                let oldest = *self.chunks.last().expect("nonempty cleanup group");
                if let Some(expected) = builder.cleanup_node(oldest).region {
                    let region = lookup_region(expected).ok_or_else(|| {
                        ProcedureLoweringError::Invalid("missing cleanup region".into())
                    })?;
                    let (entry, step) = if let Some(entry) =
                        builder.cleanup_specialization_entry(self.route, head)
                    {
                        (entry, None)
                    } else {
                        let metadata = session.add_node_mapping(builder, source_node(region))?;
                        let (entry, created) = builder.cleanup_specialization(
                            self.route,
                            head,
                            metadata.source,
                            metadata.evidence,
                        )?;
                        debug_assert!(created);
                        session.register_point(
                            entry,
                            metadata,
                            "cleanup specialization broke dense point allocation",
                        )?;
                        (
                            entry,
                            Some(CleanupSpecialization {
                                region,
                                entry,
                                next: self.next,
                            }),
                        )
                    };
                    self.next = ControlTarget {
                        point: entry,
                        kind: ControlEdgeKind::Cleanup,
                    };
                    if let Some(step) = step {
                        return Ok(Some(CleanupRouteStep::Region(step)));
                    }
                }
            }
            while self.chunk_index < self.chunks.len() {
                let node = self.chunks[self.chunk_index];
                while self.action_index > 0 {
                    builder.note_cleanup_construction_step();
                    self.action_index -= 1;
                    let cursor = builder.cleanup_action_cursor(node, self.action_index)?;
                    if let Some(position) = &mut self.projection_position {
                        let selected = builder
                            .cleanup_projection(self.route)
                            .expect("projection position has a projection");
                        if *position == 0 || selected[*position - 1] != cursor {
                            continue;
                        }
                        *position -= 1;
                    }
                    let action = &builder.cleanup_action(cursor).action;
                    let metadata = PointMetadata {
                        source: action.source(),
                        evidence: action.evidence(),
                    };
                    let entry = session.add_point(builder, metadata, Vec::new())?;
                    // This is one executable specialization, shared by memoized routes.
                    let action = builder.cleanup_action(cursor).action.clone();
                    builder.emit_cleanup_action_fact(entry, &action)?;
                    let next = self.next;
                    self.next = ControlTarget {
                        point: entry,
                        kind: ControlEdgeKind::Cleanup,
                    };
                    return Ok(Some(CleanupRouteStep::Action(Box::new(
                        CleanupActionSpecialization {
                            action: cursor,
                            entry,
                            next,
                        },
                    ))));
                }
                self.chunk_index += 1;
                if let Some(node) = self.chunks.get(self.chunk_index) {
                    self.action_index = builder.cleanup_node(*node).actions.len();
                }
            }
            builder.remember_cleanup_plan(self.route, head, self.next.point)?;
            self.active = None;
        }
    }
    pub fn target(&self) -> ControlTarget {
        debug_assert!(
            self.initialized && self.stack.is_empty() && self.active.is_none(),
            "cleanup planning is incomplete"
        );
        self.next
    }
}

/// Publish cleanup actions on the real completion point and preserve the
/// route's original control edge. Adapters use this when cleanup is represented
/// as lifecycle facts rather than executable ICFG calls.
#[doc(hidden)]
pub fn emit_cleanup_completion_route(
    builder: &mut ProcedureCfgBuilder,
    session: &mut ProcedureLoweringSession<'_>,
    from: ProgramPointId,
    route: &CompletionRoute,
) -> Result<(), ProcedureLoweringError> {
    builder.append_cleanup_anchor(
        from,
        route.segment,
        route.destination(),
        CleanupAnchorPurpose::Completion,
        route.projection(),
    )?;
    let destination = route.destination();
    session.add_target_edge(
        builder,
        from,
        ControlTarget {
            point: destination.target(),
            kind: destination.edge_kind(),
        },
    )
}

/// Schedule a boolean short-circuit pair after the adapter has identified its
/// operands and allocated the right-hand entry.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn schedule_short_circuit_condition<T, W>(
    stack: &mut (impl WorkSink<W> + ?Sized),
    kind: ShortCircuitKind,
    left: ScheduledControlNode<T>,
    right: ScheduledControlNode<T>,
    when_true: ControlTarget,
    when_false: ControlTarget,
    scope: ScopeFrameId,
    work: impl Fn(T, ProgramPointId, ControlTarget, ControlTarget, ScopeFrameId) -> W,
) where
    T: Copy,
{
    schedule_short_circuit_condition_with_completions(
        stack,
        kind,
        left,
        right,
        ConditionTargets {
            when_true,
            when_false,
        },
        ConditionTargets {
            when_true,
            when_false,
        },
        scope,
        work,
    );
}

/// Schedule a short-circuit pair with operand-specific completion targets.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn schedule_short_circuit_condition_with_completions<T, W>(
    stack: &mut (impl WorkSink<W> + ?Sized),
    kind: ShortCircuitKind,
    left: ScheduledControlNode<T>,
    right: ScheduledControlNode<T>,
    left_completion: ConditionTargets,
    right_completion: ConditionTargets,
    scope: ScopeFrameId,
    work: impl Fn(T, ProgramPointId, ControlTarget, ControlTarget, ScopeFrameId) -> W,
) where
    T: Copy,
{
    stack.push(work(
        right.0,
        right.1,
        right_completion.when_true,
        right_completion.when_false,
        scope,
    ));
    let (left_true, left_false) = match kind {
        ShortCircuitKind::And => (
            ControlTarget {
                point: right.1,
                kind: ControlEdgeKind::ConditionalTrue,
            },
            left_completion.when_false,
        ),
        ShortCircuitKind::Or => (
            left_completion.when_true,
            ControlTarget {
                point: right.1,
                kind: ControlEdgeKind::ConditionalFalse,
            },
        ),
    };
    stack.push(work(left.0, left.1, left_true, left_false, scope));
}

impl ControlTarget {
    #[doc(hidden)]
    pub const fn conditional_true(point: ProgramPointId) -> Self {
        Self {
            point,
            kind: ControlEdgeKind::ConditionalTrue,
        }
    }

    #[doc(hidden)]
    pub const fn conditional_false(point: ProgramPointId) -> Self {
        Self {
            point,
            kind: ControlEdgeKind::ConditionalFalse,
        }
    }

    #[doc(hidden)]
    pub const fn loop_back(point: ProgramPointId) -> Self {
        Self {
            point,
            kind: ControlEdgeKind::LoopBack,
        }
    }

    #[doc(hidden)]
    pub const fn exceptional(point: ProgramPointId) -> Self {
        Self {
            point,
            kind: ControlEdgeKind::Exceptional,
        }
    }

    #[doc(hidden)]
    pub const fn normal(point: ProgramPointId) -> Self {
        Self {
            point,
            kind: ControlEdgeKind::Normal,
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum ProcedureWork<'tree> {
    Statement {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
    },
    Expression {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
    },
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: ControlTarget,
        when_false: ControlTarget,
        scope: ScopeFrameId,
    },
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct ConditionTargets {
    #[doc(hidden)]
    pub when_true: ControlTarget,
    #[doc(hidden)]
    pub when_false: ControlTarget,
}

#[doc(hidden)]
pub trait ProcedureWorkHandler<'tree, C: Copy = ()> {
    fn enter_work_context(&mut self, _context: C) {}

    fn cancellation_token(&self) -> &CancellationToken;
    fn lower_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut dyn WorkSink<ProcedureWork<'tree>, Context = C>,
    ) -> Result<(), ProcedureLoweringError>;
    fn lower_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: ControlTarget,
        scope: ScopeFrameId,
        stack: &mut dyn WorkSink<ProcedureWork<'tree>, Context = C>,
    ) -> Result<(), ProcedureLoweringError>;
    fn lower_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        targets: ConditionTargets,
        scope: ScopeFrameId,
        stack: &mut dyn WorkSink<ProcedureWork<'tree>, Context = C>,
    ) -> Result<(), ProcedureLoweringError>;
}

#[doc(hidden)]
pub fn dispatch_procedure_work<'tree, C: Copy, H: ProcedureWorkHandler<'tree, C>>(
    handler: &mut H,
    builder: &mut ProcedureCfgBuilder,
    work: ProcedureWork<'tree>,
    stack: &mut dyn WorkSink<ProcedureWork<'tree>, Context = C>,
) -> Result<(), ProcedureLoweringError> {
    if handler.cancellation_token().is_cancelled() {
        return Err(ProcedureLoweringError::Cancelled(Box::default()));
    }
    handler.enter_work_context(stack.context());
    match work {
        ProcedureWork::Statement {
            node,
            entry,
            next,
            scope,
        } => handler.lower_statement(builder, node, entry, next, scope, stack),
        ProcedureWork::Expression {
            node,
            entry,
            next,
            scope,
        } => handler.lower_expression(builder, node, entry, next, scope, stack),
        ProcedureWork::Condition {
            node,
            entry,
            when_true,
            when_false,
            scope,
        } => handler.lower_condition(
            builder,
            node,
            entry,
            ConditionTargets {
                when_true,
                when_false,
            },
            scope,
            stack,
        ),
    }
}

#[doc(hidden)]
pub fn conditional_false_target(
    next_condition: Option<ProgramPointId>,
    alternative: Option<ProgramPointId>,
    next: ControlTarget,
) -> ControlTarget {
    next_condition
        .or(alternative)
        .map(|point| ControlTarget {
            point,
            kind: ControlEdgeKind::ConditionalFalse,
        })
        .unwrap_or(ControlTarget {
            point: next.point,
            kind: ControlEdgeKind::ConditionalFalse,
        })
}

/// Push a linear child sequence in reverse order, linking each child to the
/// next entry while preserving the caller's work-item type.
#[doc(hidden)]
pub fn schedule_sequential_work<T, W>(
    stack: &mut (impl WorkSink<W> + ?Sized),
    children: &[T],
    entries: &[ProgramPointId],
    next: ControlTarget,
    scope: ScopeFrameId,
    mut work: impl FnMut(usize, T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
) where
    T: Copy,
{
    debug_assert_eq!(children.len(), entries.len());
    for index in (0..children.len()).rev() {
        let child_next = entries
            .get(index + 1)
            .copied()
            .map(ControlTarget::normal)
            .unwrap_or(next);
        stack.push(work(
            index,
            children[index],
            entries[index],
            child_next,
            scope,
        ));
    }
}

/// The same sequential scheduler for children admitted in different contexts.
#[allow(clippy::too_many_arguments)]
pub fn schedule_contextual_sequential_work<T: Copy, W, C: Copy>(
    stack: &mut dyn WorkSink<W, Context = C>,
    children: &[ContextualWork<T, C>],
    entries: &[ProgramPointId],
    next: ControlTarget,
    scope: ScopeFrameId,
    mut work: impl FnMut(usize, T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
) {
    struct ContextSink<'a, W, C: Copy>(&'a mut dyn WorkSink<W, Context = C>);
    impl<W, C: Copy> WorkSink<ContextualWork<W, C>> for ContextSink<'_, W, C> {
        type Context = ();
        fn context(&self) {}
        fn push(&mut self, value: ContextualWork<W, C>) {
            self.0.push_with_context(value.item, value.context);
        }
        fn push_with_context(&mut self, value: ContextualWork<W, C>, (): ()) {
            self.push(value);
        }
        fn is_empty(&self) -> bool {
            self.0.is_empty()
        }
    }
    schedule_sequential_work(
        &mut ContextSink(stack),
        children,
        entries,
        next,
        scope,
        |index, child, entry, next, scope| ContextualWork {
            item: work(index, child.item, entry, next, scope),
            context: child.context,
        },
    );
}

/// Schedule a linear sequence whose active cleanup scope changes after
/// individual children, as for bindings initialized by sequential statements.
#[doc(hidden)]
pub fn schedule_sequential_work_with_scopes<T, W>(
    stack: &mut (impl WorkSink<W> + ?Sized),
    children: &[T],
    entries: &[ProgramPointId],
    next: ControlTarget,
    scopes: &[ScopeFrameId],
    mut work: impl FnMut(usize, T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
) where
    T: Copy,
{
    debug_assert_eq!(children.len(), entries.len());
    debug_assert_eq!(children.len(), scopes.len());
    for index in (0..children.len()).rev() {
        let child_next = entries
            .get(index + 1)
            .copied()
            .map(ControlTarget::normal)
            .unwrap_or(next);
        stack.push(work(
            index,
            children[index],
            entries[index],
            child_next,
            scopes[index],
        ));
    }
}

/// Schedule shared loop control flow after an adapter identifies and allocates
/// every syntax node.
///
/// The adapter supplies opaque payloads and constructors for its work-item
/// enum. This function owns only scope targets, edge kinds, and reverse stack
/// ordering.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn schedule_loop_flow<T, W, Initializer, Expression, Statement, Condition>(
    builder: &mut ProcedureCfgBuilder,
    session: &ProcedureLoweringSession<'_>,
    entry: ProgramPointId,
    next: ControlTarget,
    parent_scope: ScopeFrameId,
    label: Option<Box<str>>,
    initializers: &[ScheduledControlNode<T>],
    condition: Option<ScheduledControlNode<T>>,
    condition_entry: ProgramPointId,
    initial_condition_target: ControlTarget,
    body: ScheduledControlNode<T>,
    updates: &[ScheduledControlNode<T>],
    stack: &mut (impl WorkSink<W> + ?Sized),
    initializer_work: Initializer,
    expression_work: Expression,
    statement_work: Statement,
    condition_work: Condition,
) -> Result<ScopeFrameId, ProcedureLoweringError>
where
    T: Copy,
    Initializer: Fn(T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
    Expression: Fn(T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
    Statement: Fn(T, ProgramPointId, ControlTarget, ScopeFrameId) -> W,
    Condition: Fn(T, ProgramPointId, ControlTarget, ControlTarget, ScopeFrameId) -> W,
{
    let continue_target = updates.first().map_or(condition_entry, |update| update.1);
    let loop_scope = builder.push_scope(
        Some(parent_scope),
        ScopeBinding::Loop {
            label,
            break_target: next.point,
            break_edge_kind: next.kind,
            continue_target,
            continue_edge_kind: if updates.is_empty() {
                ControlEdgeKind::LoopBack
            } else {
                ControlEdgeKind::Normal
            },
        },
    )?;

    for (index, update) in updates.iter().enumerate().rev() {
        let next = updates
            .get(index + 1)
            .map(|next| ControlTarget::normal(next.1))
            .unwrap_or(ControlTarget {
                point: condition_entry,
                kind: ControlEdgeKind::LoopBack,
            });
        stack.push(expression_work(update.0, update.1, next, loop_scope));
    }
    stack.push(statement_work(
        body.0,
        body.1,
        ControlTarget {
            point: continue_target,
            kind: if updates.is_empty() {
                ControlEdgeKind::LoopBack
            } else {
                ControlEdgeKind::Normal
            },
        },
        loop_scope,
    ));
    if let Some(condition) = condition {
        stack.push(condition_work(
            condition.0,
            condition.1,
            ControlTarget {
                point: body.1,
                kind: ControlEdgeKind::ConditionalTrue,
            },
            ControlTarget {
                point: next.point,
                kind: ControlEdgeKind::ConditionalFalse,
            },
            loop_scope,
        ));
    } else {
        session.add_edge(builder, condition_entry, body.1, ControlEdgeKind::Normal)?;
    }

    if let Some(first) = initializers.first() {
        // A caller may reuse the loop entry as the first initializer entry.
        if entry != first.1 {
            session.add_edge(builder, entry, first.1, ControlEdgeKind::Normal)?;
        }
        for (index, initializer) in initializers.iter().enumerate().rev() {
            let next = initializers
                .get(index + 1)
                .map_or(initial_condition_target.point, |next| next.1);
            stack.push(initializer_work(
                initializer.0,
                initializer.1,
                ControlTarget::normal(next),
                loop_scope,
            ));
        }
    } else if entry != initial_condition_target.point {
        session.add_edge(
            builder,
            entry,
            initial_condition_target.point,
            initial_condition_target.kind,
        )?;
    }
    Ok(loop_scope)
}

/// Target-local slot reserved for the lexical receiver capture, when present.
///
/// Parent capture rows are emitted before their child procedure is lowered, so
/// both sides use this planned destination. The child-side helper below checks
/// the dense allocation rather than relying on an adapter-local magic ID.
#[doc(hidden)]
pub const RECEIVER_CAPTURE_DESTINATION: MemoryLocationId = MemoryLocationId::new(0);

/// The scoped call/control proof computed from a lowered procedure.
#[doc(hidden)]
pub struct ScopedCallControlAccounting {
    pub obligations: Vec<CallTargetObligation>,
    pub covered_gap_ids: brokk_bifrost_core::hash::HashSet<SemanticGapId>,
    pub unaccounted_gap_ids: brokk_bifrost_core::hash::HashSet<SemanticGapId>,
    pub missing_unknown_pair: bool,
}

/// Account for call target gaps in the scoped proof.
#[doc(hidden)]
pub fn scoped_call_control_accounting(
    call_sites: &[SemanticCallSite],
    gaps: &[SemanticGap],
) -> ScopedCallControlAccounting {
    let gap_index = CallTargetGapIndex::new(gaps);
    let mut covered_gap_ids = brokk_bifrost_core::hash::HashSet::default();
    let mut obligations = Vec::new();
    let mut missing_unknown_pair = false;
    let mut covered_callable_values = brokk_bifrost_core::hash::HashSet::default();
    for call in call_sites {
        if let Some((gap, callable_gap)) = gap_index.pair(call) {
            covered_gap_ids.insert(gap.id);
            covered_gap_ids.insert(callable_gap.id);
            if covered_callable_values.insert(call.callee) {
                for related_gap in gap_index.callable_gaps(call.callee) {
                    covered_gap_ids.insert(related_gap.id);
                }
            }
            obligations.push(CallTargetObligation {
                call: call.id,
                gap: gap.id,
                impacts: gap.impacts,
            });
        } else if matches!(call.declared_targets, CallableTargetResolution::Unknown) {
            missing_unknown_pair = true;
        }
        for gap in gap_index.dynamic_gaps(call.id) {
            covered_gap_ids.insert(gap.id);
            obligations.push(CallTargetObligation {
                call: call.id,
                gap: gap.id,
                impacts: gap.impacts,
            });
        }
    }
    // These cleanup rows are explicit query-time obligations. The root and
    // full-footprint consumers discharge each value, or keep the root open.
    for gap in gaps {
        if matches!(
            gap.control_flow_discharge(),
            SemanticGapDischarge::InertDropGlue
                | SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops
        ) {
            covered_gap_ids.insert(gap.id);
        }
    }
    let unaccounted_gap_ids: brokk_bifrost_core::hash::HashSet<SemanticGapId> = gaps
        .iter()
        .filter(|gap| !covered_gap_ids.contains(&gap.id))
        .map(|gap| gap.id)
        .collect();
    ScopedCallControlAccounting {
        obligations,
        covered_gap_ids,
        unaccounted_gap_ids,
        missing_unknown_pair,
    }
}

/// Adapter-supplied values needed to publish one ordinary call row and its
/// matched continuation events. Syntax evaluation and control edges remain
/// adapter-owned.
#[doc(hidden)]
pub struct CallSiteScaffold {
    #[doc(hidden)]
    pub point: ProgramPointId,
    #[doc(hidden)]
    pub callee: ValueId,
    #[doc(hidden)]
    pub receiver: Option<ValueId>,
    #[doc(hidden)]
    pub member_selection: Option<Box<DeferredMemberSelection>>,
    #[doc(hidden)]
    pub arguments: Box<[SemanticCallArgument]>,
    #[doc(hidden)]
    pub normal_results: Box<[ValueId]>,
    #[doc(hidden)]
    pub result: Option<ValueId>,
    #[doc(hidden)]
    pub thrown: Option<ValueId>,
    #[doc(hidden)]
    pub declared_targets: CallableTargetResolution,
    #[doc(hidden)]
    pub normal_continuation: ProgramPointId,
    #[doc(hidden)]
    pub exceptional_continuation: ProgramPointId,
}

/// Adapter-supplied values for an ordinary call whose declaration proves that
/// it cannot return normally. The exceptional continuation remains explicit;
/// the missing normal arm is part of the published call contract.
#[doc(hidden)]
pub struct DivergingCallSiteScaffold {
    #[doc(hidden)]
    pub point: ProgramPointId,
    #[doc(hidden)]
    pub callee: ValueId,
    #[doc(hidden)]
    pub receiver: Option<ValueId>,
    #[doc(hidden)]
    pub member_selection: Option<Box<DeferredMemberSelection>>,
    #[doc(hidden)]
    pub arguments: Box<[SemanticCallArgument]>,
    #[doc(hidden)]
    pub result: Option<ValueId>,
    #[doc(hidden)]
    pub thrown: Option<ValueId>,
    #[doc(hidden)]
    pub declared_targets: CallableTargetResolution,
    #[doc(hidden)]
    pub exceptional_continuation: ProgramPointId,
}

/// Adapter-supplied values for a call whose work starts in another task while
/// the registering procedure continues normally. The spawned work has no
/// exceptional continuation in its registering procedure.
#[doc(hidden)]
pub struct SpawnedCallSiteScaffold {
    #[doc(hidden)]
    pub point: ProgramPointId,
    #[doc(hidden)]
    pub callee: ValueId,
    #[doc(hidden)]
    pub receiver: Option<ValueId>,
    #[doc(hidden)]
    pub member_selection: Option<Box<DeferredMemberSelection>>,
    #[doc(hidden)]
    pub arguments: Box<[SemanticCallArgument]>,
    #[doc(hidden)]
    pub declared_targets: CallableTargetResolution,
    #[doc(hidden)]
    pub normal_continuation: ProgramPointId,
}

/// Adapter-supplied structure for one normalized switch fact. Source and
/// evidence metadata remain owned by the lowering session at `point`.
#[doc(hidden)]
pub struct SwitchFactScaffold {
    #[doc(hidden)]
    pub point: ProgramPointId,
    #[doc(hidden)]
    pub kind: SwitchFactKind,
    #[doc(hidden)]
    pub selector: Option<ValueId>,
    #[doc(hidden)]
    pub selector_domain: SwitchSelectorDomain,
    #[doc(hidden)]
    pub cases: Vec<SwitchCaseFactParts>,
    #[doc(hidden)]
    pub default_edge: Option<SwitchEdgeParts>,
    #[doc(hidden)]
    pub default_present: bool,
}

#[doc(hidden)]
pub struct ProcedureLoweringStart<'a> {
    #[doc(hidden)]
    pub builder: ProcedureCfgBuilder,
    #[doc(hidden)]
    pub session: ProcedureLoweringSession<'a>,
    #[doc(hidden)]
    pub entry: ProgramPointId,
    #[doc(hidden)]
    pub normal_exit: ProgramPointId,
    #[doc(hidden)]
    pub exceptional_exit: ProgramPointId,
    #[doc(hidden)]
    pub function_scope: ScopeFrameId,
}

#[doc(hidden)]
pub fn copy_scope_frames<T: Clone>(
    frames: &HashMap<ScopeFrameId, Box<[T]>>,
    parent: ScopeFrameId,
) -> Box<[T]> {
    frames.get(&parent).cloned().unwrap_or_default()
}

#[doc(hidden)]
pub fn extend_scope_frames<T: Clone>(
    frames: &HashMap<ScopeFrameId, Box<[T]>>,
    parent: ScopeFrameId,
    frame: T,
) -> Box<[T]> {
    let mut child_frames = copy_scope_frames(frames, parent).into_vec();
    child_frames.push(frame);
    child_frames.into_boxed_slice()
}

#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct CallableGapSource<'a> {
    pub resolution: &'a CallableTargetResolution,
    pub budget: Option<SemanticBudgetExceeded>,
}

impl<'a> From<&'a CallableTargetResolution> for CallableGapSource<'a> {
    fn from(resolution: &'a CallableTargetResolution) -> Self {
        Self {
            resolution,
            budget: None,
        }
    }
}

/// Source-anchor-aware emission state shared by every language adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchClass {
    Identifier,
    Literal,
    Type,
    Block,
    ExpressionStatement,
    DirectCall,
    UnitReturn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryDisposition {
    Lowered,
    ExcludedOwnedElsewhere,
    ExcludedNoEffect(BranchClass),
    Refused(FootprintRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FootprintBoundaryClaim {
    node_id: usize,
    start: usize,
    end: usize,
    disposition: BoundaryDisposition,
    consumed: bool,
    branch: Option<BranchClass>,
}

#[derive(Default, Clone)]
struct FootprintBoundaryAccount {
    claims: Vec<FootprintBoundaryClaim>,
    claim_indices: HashMap<usize, usize>,
    scoped_nodes: brokk_bifrost_core::hash::HashSet<usize>,
    classes: [Option<FootprintDisposition>; 15],
    formal_slots: Option<Result<usize, FootprintRefusal>>,
    contradiction: bool,
}

impl FootprintBoundaryAccount {
    fn register(&mut self, claim: FootprintBoundaryClaim) {
        if let Some(&index) = self.claim_indices.get(&claim.node_id) {
            let existing = &mut self.claims[index];
            if existing.disposition != claim.disposition
                || (existing.branch.is_some()
                    && claim.branch.is_some()
                    && existing.branch != claim.branch)
            {
                self.contradiction = true;
            }
            existing.consumed |= claim.consumed;
            existing.branch = existing.branch.or(claim.branch);
            return;
        }
        self.claim_indices.insert(claim.node_id, self.claims.len());
        self.claims.push(claim);
    }

    fn has_contradiction(&self) -> bool {
        if self.contradiction {
            return true;
        }
        // Sorting references preserves registration order for coverage consumers.
        let mut ordered: Vec<_> = self.claims.iter().collect();
        ordered.sort_unstable_by_key(|c| (c.start, std::cmp::Reverse(c.end), c.node_id));
        // Counts let a popped ancestor remove its value without scanning the stack.
        // The value domain is bounded by the disposition and branch enums.
        let mut values: Vec<(BoundaryDisposition, Option<BranchClass>, usize, usize)> = Vec::new();
        let mut stack: Vec<&FootprintBoundaryClaim> = Vec::new();
        let mut earlier_values = Vec::new();
        let mut current_start = None;
        for claim in ordered {
            while stack
                .last()
                .is_some_and(|ancestor| ancestor.end <= claim.start)
            {
                let ancestor = stack.pop().unwrap();
                let value = values
                    .iter_mut()
                    .find(|v| v.0 == ancestor.disposition && v.1 == ancestor.branch)
                    .unwrap();
                value.2 -= 1;
                value.3 -= usize::from(ancestor.consumed);
            }
            if current_start != Some(claim.start) {
                earlier_values.clone_from(&values);
                current_start = Some(claim.start);
            }
            if stack
                .last()
                .is_some_and(|ancestor| ancestor.end < claim.end)
            {
                return true;
            }
            // Empty intervals overlap only ancestors that started strictly earlier.
            let ancestors = if claim.start == claim.end {
                &earlier_values
            } else {
                &values
            };
            if ancestors
                .iter()
                .any(|&(disposition, branch, all, consumed)| {
                    (if claim.consumed { all } else { consumed }) > 0
                        && (disposition != claim.disposition
                            || (branch.is_some()
                                && claim.branch.is_some()
                                && branch != claim.branch))
                })
            {
                return true;
            }
            if claim.start == claim.end {
                continue;
            }
            if let Some(value) = values
                .iter_mut()
                .find(|v| v.0 == claim.disposition && v.1 == claim.branch)
            {
                value.2 += 1;
                value.3 += usize::from(claim.consumed);
            } else {
                values.push((
                    claim.disposition,
                    claim.branch,
                    1,
                    usize::from(claim.consumed),
                ));
            }
            stack.push(claim);
        }
        false
    }

    fn assemble<F>(
        self,
        boundary: Node<'_>,
        classify: F,
    ) -> (
        ProcedureFootprintCoverage,
        ProcedureCallControlCoverage,
        Vec<usize>,
    )
    where
        F: for<'tree> Fn(Node<'tree>) -> (CallControlKind, CallControlDisposition),
    {
        let mut result = ProcedureFootprintCoverage::unclassified();
        let mut call_control = ProcedureCallControlCoverage::default();
        let mut unaccounted = Vec::new();
        if self.claims.is_empty() {
            return (result, call_control, unaccounted);
        }
        result.boundary = if self.has_contradiction() {
            Err(FootprintRefusal::ContradictoryOwnership)
        } else {
            Ok(())
        };
        let mut source_boundary = result.boundary;
        if self
            .claims
            .iter()
            .any(|claim| claim.start < boundary.start_byte() || claim.end > boundary.end_byte())
        {
            result.boundary = Err(FootprintRefusal::ContradictoryOwnership);
            source_boundary = Err(FootprintRefusal::ContradictoryOwnership);
        }
        let claims: HashMap<usize, FootprintBoundaryClaim> = self
            .claims
            .iter()
            .copied()
            .map(|claim| (claim.node_id, claim))
            .collect();
        let mut stack = vec![boundary];
        while let Some(node) = stack.pop() {
            if !node.is_named() {
                continue;
            }
            let claim = claims.get(&node.id());
            if claim.is_none() {
                if !self.scoped_nodes.contains(&node.id()) {
                    unaccounted.push(node.id());
                }
                if !self.scoped_nodes.contains(&node.id()) && source_boundary.is_ok() {
                    source_boundary = Err(FootprintRefusal::UnaccountedSourceNode);
                }
                if result.boundary.is_ok() {
                    result.boundary = Err(FootprintRefusal::UnaccountedSourceNode);
                }
                if !self.scoped_nodes.contains(&node.id()) {
                    continue;
                }
            }
            let (kind, mut disposition) = classify(node);
            // The selected callable owns its own body. This exception applies
            // only to callable declarations, never to initializer fragments.
            if node.id() == boundary.id() && kind == CallControlKind::NestedCallable {
                disposition = CallControlDisposition::Represented;
            }
            call_control.branches.push(CallControlBranch {
                start: node.start_byte(),
                end: node.end_byte(),
                kind,
                disposition,
            });
            if let Some(FootprintBoundaryClaim {
                disposition: BoundaryDisposition::Refused(reason),
                ..
            }) = claim
                && result.boundary.is_ok()
            {
                result.boundary = Err(*reason);
            }
            if claim.is_some_and(|claim| {
                claim.consumed
                    || matches!(claim.disposition, BoundaryDisposition::ExcludedNoEffect(_))
                    || (matches!(
                        claim.disposition,
                        BoundaryDisposition::ExcludedOwnedElsewhere
                    ) && node.child_by_field_name("body").is_none())
            }) {
                // Lowering consumption and footprint exclusion do not prove call
                // enumeration. Inspect descendants without changing the full walk.
                let mut descendants = Vec::new();
                let mut cursor = node.walk();
                descendants.extend(node.named_children(&mut cursor));
                while let Some(descendant) = descendants.pop() {
                    let (kind, disposition) = classify(descendant);
                    call_control.branches.push(CallControlBranch {
                        start: descendant.start_byte(),
                        end: descendant.end_byte(),
                        kind,
                        disposition,
                    });
                    let mut cursor = descendant.walk();
                    descendants.extend(descendant.named_children(&mut cursor));
                }
                continue;
            }
            let owned_body = if claim.is_some_and(|claim| {
                matches!(
                    claim.disposition,
                    BoundaryDisposition::ExcludedOwnedElsewhere
                )
            }) {
                node.child_by_field_name("body").map(|body| body.id())
            } else {
                None
            };
            if claim.is_some_and(|claim| {
                matches!(
                    claim.disposition,
                    BoundaryDisposition::ExcludedOwnedElsewhere
                )
            }) && owned_body.is_none()
            {
                continue;
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if Some(child.id()) != owned_body {
                    stack.push(child);
                }
            }
        }
        if let Some(Err(reason)) = self.formal_slots
            && result.boundary.is_ok()
        {
            result.boundary = Err(reason);
        }
        for class in FootprintClass::ALL {
            if let Some(disposition) = self.classes[(class.code() - 1) as usize] {
                result.classes[(class.code() - 1) as usize] = disposition;
            }
        }
        call_control.source_boundary = source_boundary;
        call_control.admission = source_boundary;
        if call_control.admission.is_ok()
            && let Some(reason) = call_control.branches.iter().find_map(|branch| {
                if let CallControlDisposition::Refused(reason) = branch.disposition {
                    Some(reason)
                } else {
                    None
                }
            })
        {
            call_control.admission = Err(reason);
        }
        (result, call_control, unaccounted)
    }
}

/// Transient evidence for one emitted access; never persisted independently.
struct ImplicitAccessRecord {
    point: ProgramPointId,
    ordinal: usize,
    requires_abort: bool,
    abort: Option<(ProgramPointId, ProgramPointId)>,
}

fn exceptional_edge_endpoints(
    edges: &[crate::analyzer::semantic::ControlEdge],
) -> brokk_bifrost_core::hash::HashSet<(ProgramPointId, ProgramPointId)> {
    edges
        .iter()
        .filter(|edge| edge.kind == ControlEdgeKind::Exceptional)
        .map(|edge| (edge.source_point, edge.target_point))
        .collect()
}

impl ImplicitAccessRecord {
    /// `exceptional` holds every exceptional edge's (source, target) points,
    /// indexed once per procedure so verification stays linear.
    fn disposition(
        &self,
        points: &[crate::analyzer::semantic::ProgramPoint],
        exceptional: &brokk_bifrost_core::hash::HashSet<(ProgramPointId, ProgramPointId)>,
    ) -> CallControlDisposition {
        let event = points
            .get(self.point.index())
            .and_then(|point| point.events.get(self.ordinal));
        let memory = event.is_some_and(|event| {
            matches!(
                event.effect,
                SemanticEffect::MemoryLoad { .. }
                    | SemanticEffect::MemoryStore { .. }
                    | SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::MemoryLoad { .. },
                        ..
                    }
            )
        });
        let index = event.is_some_and(|event| {
            matches!(
                event.effect,
                SemanticEffect::MemoryLoad {
                    kind: crate::analyzer::semantic::MemoryAccessKind::Index,
                    ..
                } | SemanticEffect::MemoryStore {
                    kind: crate::analyzer::semantic::MemoryAccessKind::Index,
                    ..
                }
            )
        });
        let abort = !(self.requires_abort || index)
            || self
                .abort
                .is_some_and(|endpoints| exceptional.contains(&endpoints));
        if memory && abort {
            CallControlDisposition::Represented
        } else {
            CallControlDisposition::Refused(FootprintRefusal::UnclassifiedBranch)
        }
    }
}

/// Source-anchor-aware emission state shared by every language adapter.
#[doc(hidden)]
pub struct ProcedureLoweringSession<'a> {
    #[doc(hidden)]
    pub locator: SemanticLocator,
    #[doc(hidden)]
    pub point_metadata: Vec<PointMetadata>,
    next_source: usize,
    next_evidence: usize,
    next_value: usize,
    next_allocation: usize,
    next_memory_location: usize,
    next_capture: usize,
    next_call_site: usize,
    next_gap: usize,
    next_guard: usize,
    next_switch_fact: usize,
    source_occurrences: HashMap<(usize, usize), u32>,
    footprint: FootprintBoundaryAccount,
    deferred_writes: Vec<(usize, ResidualConversionSite)>,
    deferred_calls: Vec<ResidualConversionSite>,
    implicit_accesses: HashMap<usize, ImplicitAccessRecord>,
    #[doc(hidden)]
    pub cancellation: &'a CancellationToken,
}

impl<'a> ProcedureLoweringSession<'a> {
    /// Record the memory event just emitted by the adapter.
    pub fn record_implicit_access(
        &mut self,
        builder: &ProcedureCfgBuilder,
        node: Node<'_>,
        point: ProgramPointId,
        requires_abort: bool,
    ) {
        let ordinal = builder
            .event_count(point)
            .checked_sub(1)
            .expect("access event exists");
        debug_assert!(
            builder.last_event_is_memory(point),
            "implicit access must reference a memory event"
        );
        // The recorded event is also the lowering's footprint claim for the
        // access node; without it the source boundary refuses the node as
        // unaccounted before its call/control branch is classified. The
        // adapter claims the node's syntax children (a field name) itself.
        self.footprint_register(node, BoundaryDisposition::Lowered);
        self.implicit_accesses.insert(
            node.id(),
            ImplicitAccessRecord {
                point,
                ordinal,
                requires_abort,
                abort: None,
            },
        );
    }

    /// Attach an emitted exceptional edge to its access evidence. Adapters
    /// route every implicit abort through one helper, so most calls come from
    /// sites that recorded no access; those keep no evidence.
    pub fn record_implicit_access_abort(
        &mut self,
        node: Node<'_>,
        source: ProgramPointId,
        target: ProgramPointId,
    ) {
        if let Some(record) = self.implicit_accesses.get_mut(&node.id()) {
            record.abort = Some((source, target));
        }
    }

    /// Whether lowering has claimed every evaluated node in this subtree.
    pub fn footprint_subtree_claimed(&self, node: Node<'_>) -> bool {
        let mut pending = vec![node];
        while let Some(node) = pending.pop() {
            let Some(&index) = self.footprint.claim_indices.get(&node.id()) else {
                return false;
            };
            let claim = &self.footprint.claims[index];
            if matches!(claim.disposition, BoundaryDisposition::Refused(_)) {
                return false;
            }
            if !claim.consumed {
                pending.extend(node.named_children(&mut node.walk()));
            }
        }
        true
    }

    pub fn footprint_register(&mut self, node: Node<'_>, disposition: BoundaryDisposition) {
        self.footprint.register(FootprintBoundaryClaim {
            node_id: node.id(),
            start: node.start_byte(),
            end: node.end_byte(),
            disposition,
            consumed: false,
            branch: None,
        });
    }

    pub fn footprint_consume_subtree(&mut self, node: Node<'_>, branch: BranchClass) {
        self.footprint.register(FootprintBoundaryClaim {
            node_id: node.id(),
            start: node.start_byte(),
            end: node.end_byte(),
            disposition: BoundaryDisposition::Lowered,
            consumed: true,
            branch: Some(branch),
        });
    }

    /// Claim syntax visited by lowering for the scoped proof only. The full
    /// footprint retains its own independent source ownership result.
    pub fn footprint_refuse_subtree_for_scoped(&mut self, node: Node<'_>) {
        let mut stack = vec![node];
        while let Some(node) = stack.pop() {
            if node.is_named() {
                self.footprint.scoped_nodes.insert(node.id());
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
        }
    }

    /// Claim one node visited by lowering for the scoped proof only. Unlike
    /// `footprint_refuse_subtree_for_scoped`, each child still needs its own
    /// claim, so syntax that lowering did not visit stays unaccounted.
    pub fn footprint_refuse_node_for_scoped(&mut self, node: Node<'_>) {
        self.footprint.scoped_nodes.insert(node.id());
    }

    pub fn footprint_formal_slots(&mut self, outcome: Result<usize, FootprintRefusal>) {
        if let Some(previous) = self.footprint.formal_slots
            && previous != outcome
        {
            self.footprint.contradiction = true;
        }
        self.footprint.formal_slots = Some(outcome);
        self.footprint_class(
            FootprintClass::FormalSlots,
            match outcome {
                Ok(_) => FootprintDisposition::Represented,
                Err(reason) => FootprintDisposition::Refused(reason),
            },
        );
    }

    pub fn footprint_class(&mut self, class: FootprintClass, disposition: FootprintDisposition) {
        let slot = &mut self.footprint.classes[(class.code() - 1) as usize];
        if let Some(previous) = slot
            && *previous != disposition
        {
            self.footprint.contradiction = true;
        }
        *slot = Some(disposition);
    }

    /// Set each listed class from the lowered rows: `Represented` when
    /// `present_footprint_classes` finds a witnessing row, and
    /// `Excluded(NoInstance)` otherwise. Only the five classes that a row
    /// family witnesses may be listed. The exclusion is as sound as the
    /// source-boundary account: every effect of a claimed node is a row or a
    /// gap, and `assemble_footprint` refuses the boundary for any gap that is
    /// not a call-target obligation.
    pub fn footprint_classes_from_rows(
        &mut self,
        parts: &ProcedureSemanticsParts,
        classes: &[FootprintClass],
    ) {
        let present = present_footprint_classes(parts);
        for &class in classes {
            assert!(
                matches!(
                    class,
                    FootprintClass::MemoryWrite
                        | FootprintClass::MemoryRead
                        | FootprintClass::StaticGlobal
                        | FootprintClass::PublicationEscape
                        | FootprintClass::DeferredExecution
                ),
                "{class:?} is not witnessed by a row family"
            );
            self.footprint_class(
                class,
                if present.contains(&class) {
                    FootprintDisposition::Represented
                } else {
                    FootprintDisposition::Excluded(FootprintExclusion::NoInstance)
                },
            );
        }
    }

    /// Consume the transient account after the adapter finishes its CFG.
    pub fn assemble_footprint<F>(
        &mut self,
        parts: &mut ProcedureSemanticsParts,
        boundary: Node<'_>,
        classify: F,
    ) where
        F: for<'tree> Fn(Node<'tree>) -> (CallControlKind, CallControlDisposition),
    {
        let account = std::mem::take(&mut self.footprint);
        let deferred_ids: brokk_bifrost_core::hash::HashSet<_> =
            self.deferred_writes.iter().map(|(id, _)| *id).collect();
        let shadow = if deferred_ids.is_empty() {
            None
        } else {
            let mut shadow = account.clone();
            shadow
                .claims
                .retain(|claim| !deferred_ids.contains(&claim.node_id));
            shadow.claim_indices = shadow
                .claims
                .iter()
                .enumerate()
                .map(|(index, claim)| (claim.node_id, index))
                .collect();
            Some(shadow)
        };
        let exceptional = exceptional_edge_endpoints(&parts.control_edges);
        let classify_node = |node: Node<'_>| {
            let Some(record) = self.implicit_accesses.get(&node.id()) else {
                return classify(node);
            };
            (
                CallControlKind::ImplicitAccess,
                record.disposition(&parts.points, &exceptional),
            )
        };
        let shadow = shadow.map(|shadow| shadow.assemble(boundary, classify_node));
        let (footprint, call_control, _) = account.assemble(boundary, classify_node);
        parts.footprint_coverage = footprint;
        parts.call_control_coverage = call_control;
        let unrepresented_call = unrepresented_explicit_call(parts);
        if unrepresented_call && parts.call_control_coverage.admission.is_ok() {
            parts.call_control_coverage.admission = Err(FootprintRefusal::RelevantGap);
        }
        let gap_index = CallTargetGapIndex::new(&parts.gaps);
        let mut target_gap_ids = brokk_bifrost_core::hash::HashSet::default();
        for call in &parts.call_sites {
            let Some((gap, callable_gap)) = gap_index.pair(call) else {
                break;
            };
            target_gap_ids.insert(gap.id);
            target_gap_ids.insert(callable_gap.id);
            parts
                .footprint_coverage
                .call_target_obligations
                .push(CallTargetObligation {
                    call: call.id,
                    gap: gap.id,
                    impacts: gap.impacts,
                });
        }
        let scoped = scoped_call_control_accounting(&parts.call_sites, &parts.gaps);
        parts
            .call_control_coverage
            .call_target_obligations
            .extend(scoped.obligations);
        if (scoped.missing_unknown_pair || !scoped.unaccounted_gap_ids.is_empty())
            && parts.call_control_coverage.admission.is_ok()
        {
            parts.call_control_coverage.admission = Err(FootprintRefusal::RelevantGap);
        }
        let mut unaccounted_footprint_gap = false;
        for gap in &parts.gaps {
            if target_gap_ids.contains(&gap.id)
                || matches!(
                    gap.control_flow_discharge(),
                    SemanticGapDischarge::InertDropGlue
                        | SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops
                )
            {
                continue;
            }
            unaccounted_footprint_gap = true;
        }
        if unaccounted_footprint_gap && parts.footprint_coverage.boundary.is_ok() {
            parts.footprint_coverage.boundary = Err(FootprintRefusal::RelevantGap);
        }
        let mut writes: Vec<_> = self.deferred_writes.iter().map(|(_, site)| *site).collect();
        writes.sort_unstable();
        writes.dedup();
        let can_defer = !writes.is_empty() && !self.deferred_calls.is_empty();
        if let Some((mut shadow_footprint, shadow_call, missing)) = shadow {
            let current = &parts.call_control_coverage;
            let repairable = can_defer
                && shadow_call.admission == Err(FootprintRefusal::UnaccountedSourceNode)
                && !missing.is_empty()
                && missing.iter().all(|id| deferred_ids.contains(id))
                && current.admission.is_ok();
            if repairable {
                parts.call_control_coverage.admission =
                    Err(FootprintRefusal::DeferredCallResultConversion);
                parts.call_control_coverage.residual_conversions = writes.clone();
                parts
                    .call_control_coverage
                    .residual_conversions
                    .extend(self.deferred_calls.iter().copied());
                parts
                    .call_control_coverage
                    .residual_conversions
                    .sort_unstable();
                parts.call_control_coverage.residual_conversions.dedup();
            } else {
                let obligations =
                    std::mem::take(&mut parts.call_control_coverage.call_target_obligations);
                parts.call_control_coverage = shadow_call;
                parts.call_control_coverage.call_target_obligations = obligations;
                if parts.call_control_coverage.admission.is_ok()
                    && (unrepresented_call
                        || scoped.missing_unknown_pair
                        || !scoped.unaccounted_gap_ids.is_empty())
                {
                    parts.call_control_coverage.admission = Err(FootprintRefusal::RelevantGap);
                }
            }
            let coverage = &mut parts.footprint_coverage;
            if can_defer && coverage.boundary.is_ok()
                && coverage.classes.iter().all(|class| !matches!(class, FootprintDisposition::Refused(reason) if *reason != FootprintRefusal::DeferredCallResultConversion))
                && coverage.classes.iter().any(|class| matches!(class, FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion))) {
                coverage.boundary = Err(FootprintRefusal::DeferredCallResultConversion);
                coverage.residual_conversions = writes;
                coverage.residual_conversions.extend(self.deferred_calls.iter().copied());
                coverage.residual_conversions.sort_unstable();
                coverage.residual_conversions.dedup();
            } else {
                let conversion = (FootprintClass::ConversionInitialization.code() - 1) as usize;
                if matches!(shadow_footprint.classes[conversion], FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion)) {
                    shadow_footprint.classes[conversion] = FootprintDisposition::Refused(FootprintRefusal::RelevantGap);
                }
                shadow_footprint.call_target_obligations = std::mem::take(&mut coverage.call_target_obligations);
                if unaccounted_footprint_gap && shadow_footprint.boundary.is_ok() {
                    shadow_footprint.boundary = Err(FootprintRefusal::RelevantGap);
                }
                *coverage = shadow_footprint;
            }
        }
    }

    /// Record the known normal-resumption alternative for a suspended
    /// generator and connect it to the adapter's normal continuation. This
    /// does not model a complete generator lifecycle or its abrupt paths.
    #[doc(hidden)]
    pub fn add_partial_generator_normal_continuation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        next: ControlTarget,
        detail: &str,
    ) -> Result<(), ProcedureLoweringError> {
        self.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            detail,
        )?;
        self.add_target_edge(builder, point, next)
    }

    /// Seed the exact procedure provenance, entry/exit points, and function
    /// completion scope used by every production adapter.
    #[doc(hidden)]
    pub fn start(
        parts: ProcedureSemanticsParts,
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
    ) -> Result<ProcedureLoweringStart<'a>, crate::analyzer::semantic::cfg::BuilderAdmissionError>
    {
        Self::start_with_function_throw_boundary(parts, budget, cancellation, false)
            .map(|(start, _)| start)
    }

    /// Seed ordinary boundaries while keeping the procedure identity locator
    /// separate from the exact callable locator used by its base source
    /// mapping. A language needs this when declaration identity deliberately
    /// uses a prefix or other stable anchor but source proofs need the full
    /// callable node.
    #[doc(hidden)]
    pub fn start_with_source_locator(
        parts: ProcedureSemanticsParts,
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
        source_locator: SemanticLocator,
    ) -> Result<ProcedureLoweringStart<'a>, crate::analyzer::semantic::cfg::BuilderAdmissionError>
    {
        Self::start_with_function_throw_boundary_and_source_locator(
            parts,
            budget,
            cancellation,
            false,
            Some(source_locator),
        )
        .map(|(start, _)| start)
    }

    /// Seed ordinary boundaries while optionally routing function-level throws
    /// to a distinct, adapter-owned terminal point. This preserves the common
    /// setup for languages whose procedure contract has a second exceptional
    /// terminal, such as unconditional C++ `noexcept` termination.
    #[doc(hidden)]
    pub fn start_with_function_throw_boundary(
        parts: ProcedureSemanticsParts,
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
        separate_throw_boundary: bool,
    ) -> Result<
        (ProcedureLoweringStart<'a>, Option<ProgramPointId>),
        crate::analyzer::semantic::cfg::BuilderAdmissionError,
    > {
        Self::start_with_function_throw_boundary_and_source_locator(
            parts,
            budget,
            cancellation,
            separate_throw_boundary,
            None,
        )
    }

    fn start_with_function_throw_boundary_and_source_locator(
        parts: ProcedureSemanticsParts,
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
        separate_throw_boundary: bool,
        source_locator: Option<SemanticLocator>,
    ) -> Result<
        (ProcedureLoweringStart<'a>, Option<ProgramPointId>),
        crate::analyzer::semantic::cfg::BuilderAdmissionError,
    > {
        assert!(
            parts.source_mappings.is_empty() && parts.evidence_rows.is_empty(),
            "procedure lowering session requires fresh provenance tables"
        );
        assert_eq!(parts.source.index(), 0, "base source mapping must be dense");
        assert_eq!(parts.evidence.index(), 0, "base evidence row must be dense");

        let locator = parts.locator.clone();
        let base_source = parts.source;
        let base_evidence = parts.evidence;
        let mut builder = ProcedureCfgBuilder::new(parts, budget)?;
        let (next_source, next_evidence) =
            builder.initialize_provenance(&locator, source_locator, base_source, base_evidence)?;
        let entry = builder.add_point(
            vec![SemanticEvent::new(
                SemanticEffect::Entry,
                base_source,
                base_evidence,
            )],
            base_source,
            base_evidence,
        )?;
        let normal_exit = builder.add_point(
            vec![SemanticEvent::new(
                SemanticEffect::NormalExit,
                base_source,
                base_evidence,
            )],
            base_source,
            base_evidence,
        )?;
        let exceptional_exit = builder.add_point(
            vec![SemanticEvent::new(
                SemanticEffect::ExceptionalExit,
                base_source,
                base_evidence,
            )],
            base_source,
            base_evidence,
        )?;
        let separate_throw_target = separate_throw_boundary
            .then(|| builder.add_point(Vec::new(), base_source, base_evidence))
            .transpose()?;
        let function_scope = builder.push_scope(
            None,
            ScopeBinding::Function {
                return_target: normal_exit,
                throw_target: separate_throw_target.unwrap_or(exceptional_exit),
            },
        )?;
        let metadata = PointMetadata {
            source: base_source,
            evidence: base_evidence,
        };
        let session = Self {
            locator,
            point_metadata: vec![metadata; 3 + usize::from(separate_throw_target.is_some())],
            next_source,
            next_evidence,
            next_value: 0,
            next_allocation: 0,
            next_memory_location: 0,
            next_capture: 0,
            next_call_site: 0,
            next_gap: 0,
            next_guard: 0,
            next_switch_fact: 0,
            source_occurrences: HashMap::default(),
            footprint: FootprintBoundaryAccount::default(),
            deferred_writes: Vec::new(),
            deferred_calls: Vec::new(),
            implicit_accesses: HashMap::default(),
            cancellation,
        };
        Ok((
            ProcedureLoweringStart {
                builder,
                session,
                entry,
                normal_exit,
                exceptional_exit,
                function_scope,
            },
            separate_throw_target,
        ))
    }

    #[doc(hidden)]
    pub const fn cancellation(&self) -> &'a CancellationToken {
        self.cancellation
    }

    #[doc(hidden)]
    pub const fn locator(&self) -> &SemanticLocator {
        &self.locator
    }

    /// Return the next deterministic occurrence for an adapter-selected byte
    /// span. The adapter remains responsible for constructing the anchor.
    #[doc(hidden)]
    pub fn next_source_occurrence(&mut self, start: usize, end: usize) -> u32 {
        let occurrence = self.source_occurrences.entry((start, end)).or_default();
        let current = *occurrence;
        *occurrence = occurrence
            .checked_add(1)
            .expect("one source span cannot have more than u32::MAX semantic occurrences");
        current
    }

    #[doc(hidden)]
    pub fn add_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        anchor: SourceAnchor,
        kind: SourceMappingKind,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        self.add_mapping_with_ast_identity(builder, anchor, kind, None)
    }

    /// Add a source mapping with an exact producer-authored structural fact
    /// identity when the adapter has one for the same source snapshot.
    #[doc(hidden)]
    pub fn add_mapping_with_ast_identity(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        anchor: SourceAnchor,
        kind: SourceMappingKind,
        ast_identity: Option<StructuralNodeIdentity>,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        let source = SourceMappingId::try_from_index(self.next_source)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        let evidence = EvidenceId::try_from_index(self.next_evidence)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        let locator = SemanticLocator::new(
            self.locator.mount(),
            self.locator.path().clone(),
            self.locator.language(),
            self.locator.declaration().clone(),
            SemanticRole::ProgramPoint,
            anchor,
        );
        builder.add_source_mapping(SourceMapping {
            id: source,
            locator,
            kind,
            ast_identity,
        })?;
        builder.add_evidence(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([source]),
        })?;
        self.next_source += 1;
        self.next_evidence += 1;
        Ok(PointMetadata { source, evidence })
    }

    #[doc(hidden)]
    pub fn add_node_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        self.add_node_mapping_with_ast_identity(builder, node, None)
    }

    /// Add an exact node mapping that also names the node's structural fact,
    /// so `program-point-of` can select the point from a structural row.
    #[doc(hidden)]
    pub fn add_node_mapping_with_ast_identity(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        ast_identity: Option<StructuralNodeIdentity>,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        let range = node.byte_range();
        let occurrence = self.next_source_occurrence(range.start, range.end);
        let anchor = source_anchor(node, occurrence).map_err(ProcedureLoweringError::Invalid)?;
        self.add_mapping_with_ast_identity(builder, anchor, SourceMappingKind::Exact, ast_identity)
    }

    /// Add a synthetic cleanup mapping at the exact source range of its owner.
    ///
    /// The exact range keeps cleanup points selectable by their owning scope
    /// while preserving the selector behavior of ordinary node-backed points.
    pub(crate) fn add_cleanup_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        let range = node.byte_range();
        let occurrence = self.next_source_occurrence(range.start, range.end);
        let anchor = source_anchor(node, occurrence).map_err(ProcedureLoweringError::Invalid)?;
        self.add_mapping(builder, anchor, SourceMappingKind::Synthetic)
    }

    /// Add a source-backed synthetic point at the end of a cleanup scope.
    #[doc(hidden)]
    pub fn add_cleanup_boundary_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
    ) -> Result<ProgramPointId, ProcedureLoweringError> {
        let metadata = self.add_cleanup_mapping(builder, node)?;
        self.add_point(builder, metadata, Vec::new())
    }

    /// Map a value node to its source span using the adapters' shared exact
    /// value-mapping policy. Adapters with AST identities or occurrence
    /// tracking keep selecting those policies at their call sites.
    #[doc(hidden)]
    pub fn add_value_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        let anchor = source_anchor(node, 0).map_err(ProcedureLoweringError::Invalid)?;
        self.add_mapping(builder, anchor, SourceMappingKind::Exact)
    }

    #[doc(hidden)]
    pub fn add_node_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, ProcedureLoweringError> {
        let metadata = self.add_value_mapping(builder, node)?;
        self.add_value_with_metadata(builder, metadata, kind)
    }

    /// Read the receiver for a field or element addressed through the formal.
    /// Call projection recognizes the read end of a Receiver flow as a port.
    /// A synthetic mapping keeps it distinct from the accessed value at this token.
    #[doc(hidden)]
    pub fn add_receiver_read(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'_>,
        receiver: ValueId,
    ) -> Result<ValueId, ProcedureLoweringError> {
        let anchor = source_anchor(node, 0).map_err(ProcedureLoweringError::Invalid)?;
        let metadata = self.add_mapping(builder, anchor, SourceMappingKind::Synthetic)?;
        let base = self.add_value_with_metadata(builder, metadata, SemanticValueKind::Temporary)?;
        self.append_effect_with_metadata(
            builder,
            point,
            metadata,
            SemanticEffect::ValueFlow {
                kind: ValueFlowKind::Receiver,
                source: receiver,
                target: base,
            },
        )?;
        Ok(base)
    }

    /// Map one syntax node and add the program point that carries its effects.
    #[doc(hidden)]
    pub fn add_node_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, ProcedureLoweringError> {
        self.add_node_point_with_ast_identity(builder, node, effects, None)
    }

    /// Construct only the canonical execution point for a structural site.
    #[doc(hidden)]
    pub fn add_node_point_with_ast_identity(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        effects: Vec<SemanticEffect>,
        identity: Option<StructuralNodeIdentity>,
    ) -> Result<ProgramPointId, ProcedureLoweringError> {
        let metadata = self.add_node_mapping_with_ast_identity(builder, node, identity)?;
        self.add_point(builder, metadata, effects)
    }

    /// Attest another syntax site's actual execution at an existing point.
    /// The point's anchor, effects, and source occurrence remain unchanged.
    #[doc(hidden)]
    pub fn record_node_point_source(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        point: ProgramPointId,
        identity: StructuralNodeIdentity,
    ) -> Result<(), ProcedureLoweringError> {
        let existing = self.metadata(point)?;
        if builder.source_mapping(existing.source).ast_identity == Some(identity) {
            return Ok(());
        }
        // An alias describes source coordinates, not another execution.
        // Do not advance the occurrence counter: later real operations at
        // this span must keep their original anchors.
        let anchor = source_anchor(node, 0).map_err(ProcedureLoweringError::Invalid)?;
        let source = self.add_mapping_with_ast_identity(
            builder,
            anchor,
            SourceMappingKind::Exact,
            Some(identity),
        )?;
        builder.add_program_point_source(crate::analyzer::semantic::ProgramPointSourceSite {
            source: source.source,
            evidence: source.evidence,
            point,
        })?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn cleanup_next_target(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'_>,
        next: ControlTarget,
    ) -> Result<ControlTarget, ProcedureLoweringError> {
        if next.kind == ControlEdgeKind::Normal {
            return Ok(next);
        }
        let relay = self.add_node_point(builder, body, Vec::new())?;
        self.add_target_edge(builder, relay, next)?;
        Ok(ControlTarget::normal(relay))
    }

    /// Lower a condition that folded to the constant `value`: `entry` keeps
    /// exactly the taken arm's edge, and a `ConstantBoolean` guard records the
    /// fold, since nothing else in the frozen artifact says the branch was
    /// constant (#2443). The guard names only the arm `value` selects.
    ///
    /// A caller that rewrote the taken edge before emitting it passes the
    /// rewritten target as both arms.
    #[doc(hidden)]
    pub fn fold_constant_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        value: bool,
        when_true: ControlTarget,
        when_false: ControlTarget,
    ) -> Result<(), ProcedureLoweringError> {
        let taken = if value { when_true } else { when_false };
        self.add_target_edge(builder, entry, taken)?;
        self.add_guard_for_targets(
            builder,
            entry,
            GuardPredicate::ConstantBoolean { value },
            None,
            value.then_some(when_true),
            (!value).then_some(when_false),
        )?;
        Ok(())
    }

    /// Attest that lowering enters the source statement `node` at `entry`.
    ///
    /// The entry point normally carries the statement's own exact mapping. A
    /// loop body can instead enter at its loop's point, and cleanup can
    /// specialize one statement for several completion paths; in those cases a
    /// fresh exact mapping for the statement keeps its source identity. The
    /// producer, not a range search, attests the entry.
    #[doc(hidden)]
    pub fn record_statement_entry(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        entry: ProgramPointId,
    ) -> Result<(), ProcedureLoweringError> {
        let point_metadata = self.metadata(entry)?;
        let mapping = builder.source_mapping(point_metadata.source);
        let span = mapping.locator.anchor().span();
        let source = if mapping.kind == SourceMappingKind::Exact
            && span.start_byte() as usize == node.start_byte()
            && span.end_byte() as usize == node.end_byte()
        {
            point_metadata
        } else {
            self.add_node_mapping(builder, node)?
        };
        builder.add_statement_entry(StatementEntrySite {
            source: source.source,
            evidence: source.evidence,
            point: entry,
        })?;
        Ok(())
    }

    /// Attest one source loop: `header` is the point each new iteration
    /// re-enters and `body` is the body's entry. The mapping names the loop
    /// statement itself, since its entry point can be shared with a label.
    #[doc(hidden)]
    pub fn record_loop_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        header: ProgramPointId,
        body: ProgramPointId,
    ) -> Result<(), ProcedureLoweringError> {
        let source = self.add_node_mapping(builder, node)?;
        builder.add_loop_site(LoopSite {
            source: source.source,
            evidence: source.evidence,
            header,
            body,
        })?;
        Ok(())
    }

    /// Record a loop whose CFG body point deliberately retains a narrower
    /// evaluation span while the structural loop role names the full body
    /// node. The second exact mapping keeps that producer attestation
    /// available to source joins without changing the point's semantic
    /// topology.
    #[doc(hidden)]
    pub fn record_loop_site_with_body_source(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        body_node: Node<'_>,
        header: ProgramPointId,
        body: ProgramPointId,
    ) -> Result<(), ProcedureLoweringError> {
        let source = self.add_node_mapping(builder, node)?;
        let body_source = self.add_node_mapping(builder, body_node)?;
        let evidence = EvidenceId::try_from_index(self.next_evidence)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_evidence(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([source.source, body_source.source]),
        })?;
        self.next_evidence += 1;
        builder.add_loop_site(LoopSite {
            source: source.source,
            evidence,
            header,
            body,
        })?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn add_point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        metadata: PointMetadata,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, ProcedureLoweringError> {
        let events = effects
            .into_iter()
            .map(|effect| SemanticEvent::new(effect, metadata.source, metadata.evidence))
            .collect();
        let point = builder.add_point(events, metadata.source, metadata.evidence)?;
        self.register_point(point, metadata, "program-point allocation is not dense")?;
        Ok(point)
    }

    #[doc(hidden)]
    pub fn register_point(
        &mut self,
        point: ProgramPointId,
        metadata: PointMetadata,
        invalid_detail: &'static str,
    ) -> Result<(), ProcedureLoweringError> {
        if point.index() != self.point_metadata.len() {
            return Err(ProcedureLoweringError::Invalid(invalid_detail.into()));
        }
        self.point_metadata.push(metadata);
        Ok(())
    }

    #[doc(hidden)]
    pub fn metadata(&self, point: ProgramPointId) -> Result<PointMetadata, ProcedureLoweringError> {
        self.point_metadata
            .get(point.index())
            .copied()
            .ok_or_else(|| {
                ProcedureLoweringError::Invalid(format!(
                    "missing metadata for program point {point}"
                ))
            })
    }

    #[doc(hidden)]
    pub fn add_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        self.add_value_with_metadata(builder, metadata, kind)
    }

    #[doc(hidden)]
    pub fn add_value_with_metadata(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        metadata: PointMetadata,
        kind: SemanticValueKind,
    ) -> Result<ValueId, ProcedureLoweringError> {
        let id = ValueId::try_from_index(self.next_value)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_value(SemanticValue {
            actual_borrow: Default::default(),
            static_type_origin: None,
            static_type_class: Default::default(),
            id,
            kind,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_value += 1;
        Ok(id)
    }

    /// Record expression-level borrow evidence for an already allocated
    /// address. This does not derive borrowing from a declaration signature.
    #[doc(hidden)]
    pub fn record_actual_borrow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        value: ValueId,
        borrow: crate::analyzer::semantic::ActualBorrowKind,
    ) -> Result<(), ProcedureLoweringError> {
        if builder.record_actual_borrow(value, borrow) {
            Ok(())
        } else {
            Err(ProcedureLoweringError::Invalid(
                "actual borrow requires an address value in this procedure".into(),
            ))
        }
    }

    /// Retain a semantic value after the adapter has established that its
    /// syntax identity is absent from the cache.
    ///
    /// Keeping the lookup adapter-side ensures source metadata is allocated
    /// only for a new value rather than leaked on a cache hit.
    #[doc(hidden)]
    pub fn insert_cached_value_with_metadata(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        cache: &mut HashMap<usize, ValueId>,
        syntax_id: usize,
        metadata: PointMetadata,
        kind: SemanticValueKind,
    ) -> Result<ValueId, ProcedureLoweringError> {
        debug_assert!(
            !cache.contains_key(&syntax_id),
            "cached value insertion requires an adapter-side miss"
        );
        let value = self.add_value_with_metadata(builder, metadata, kind)?;
        let previous = cache.insert(syntax_id, value);
        debug_assert!(previous.is_none(), "cached value insertion replaced a row");
        Ok(value)
    }

    /// Reuse or create one value for an adapter-selected normalized syntax
    /// node. The adapter supplies the metadata policy so cache hits never
    /// allocate mappings and language-specific identities remain intact.
    #[doc(hidden)]
    pub fn cached_node_value<'tree>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        cache: &mut HashMap<usize, ValueId>,
        node: Node<'tree>,
        kind: SemanticValueKind,
        add_mapping: impl FnOnce(
            &mut Self,
            &mut ProcedureCfgBuilder,
            Node<'tree>,
        ) -> Result<PointMetadata, ProcedureLoweringError>,
    ) -> Result<ValueId, ProcedureLoweringError> {
        let syntax_id = node.id();
        if let Some(value) = cache.get(&syntax_id) {
            return Ok(*value);
        }
        let metadata = add_mapping(self, builder, node)?;
        self.insert_cached_value_with_metadata(builder, cache, syntax_id, metadata, kind)
    }

    /// Emit the language-neutral suspend and two-resume core of an await.
    ///
    /// `awaited` is the operand expression's own value and `result` the await
    /// expression's own value, so the suspend reads exactly what the operand
    /// evaluated to and the normal resume establishes exactly what the
    /// enclosing expression reads. The workspace oracle derives the
    /// awaited-to-result dependence from that pair.
    ///
    /// Operand selection, exceptional completion routing, and any
    /// runtime-specific uncertainty remain adapter-owned.
    #[doc(hidden)]
    pub fn add_await_scaffold(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        awaited: Option<ValueId>,
        result: ValueId,
        mut add_mapping: impl FnMut(
            &mut ProcedureLoweringSession<'_>,
            &mut ProcedureCfgBuilder,
        ) -> Result<PointMetadata, ProcedureLoweringError>,
    ) -> Result<AwaitScaffold, ProcedureLoweringError> {
        let suspend_metadata = add_mapping(self, builder)?;
        let suspend = self.add_point(builder, suspend_metadata, Vec::new())?;
        let normal_metadata = add_mapping(self, builder)?;
        let normal_resume = self.add_point(builder, normal_metadata, Vec::new())?;
        let exceptional_metadata = add_mapping(self, builder)?;
        let exceptional_resume = self.add_point(builder, exceptional_metadata, Vec::new())?;
        self.append_effect(builder, suspend, SemanticEffect::MemoryInterference)?;
        self.append_effect(
            builder,
            suspend,
            SemanticEffect::AsyncSuspend {
                awaited,
                normal_resume: ControlContinuation::Target(normal_resume),
                exceptional_resume: ControlContinuation::Target(exceptional_resume),
            },
        )?;
        self.append_effect(
            builder,
            normal_resume,
            SemanticEffect::AsyncResume {
                suspend,
                kind: AsyncResumeKind::Normal,
                result: Some(result),
            },
        )?;
        self.append_effect(
            builder,
            exceptional_resume,
            SemanticEffect::AsyncResume {
                suspend,
                kind: AsyncResumeKind::Exceptional,
                result: None,
            },
        )?;
        self.add_edge(
            builder,
            suspend,
            normal_resume,
            ControlEdgeKind::AsyncNormal,
        )?;
        self.add_edge(
            builder,
            suspend,
            exceptional_resume,
            ControlEdgeKind::AsyncExceptional,
        )?;
        Ok(AwaitScaffold {
            suspend,
            normal_resume,
            exceptional_resume,
        })
    }

    #[doc(hidden)]
    pub fn add_allocation(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        result: ValueId,
        kind: AllocationKind,
    ) -> Result<AllocationId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        self.add_allocation_at_mapping(builder, point, result, kind, metadata)
    }

    #[doc(hidden)]
    pub fn add_allocation_at_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        result: ValueId,
        kind: AllocationKind,
        metadata: PointMetadata,
    ) -> Result<AllocationId, ProcedureLoweringError> {
        let id = AllocationId::try_from_index(self.next_allocation)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_allocation(AllocationSite {
            id,
            point,
            result,
            kind,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_allocation += 1;
        self.append_effect_with_metadata(
            builder,
            point,
            metadata,
            SemanticEffect::Allocation { allocation: id },
        )?;
        Ok(id)
    }

    #[doc(hidden)]
    pub fn add_memory_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: MemoryLocationKind,
    ) -> Result<MemoryLocationId, ProcedureLoweringError> {
        self.add_memory_location_with_value_copy(builder, point, kind, MemoryValueCopy::Unknown)
    }

    /// Create an occurrence-scoped static whose cross-procedure identity is not modeled.
    /// Record the unsupported static-memory capability with the location.
    #[doc(hidden)]
    pub fn add_unmodeled_static_memory_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        anchor: SourceAnchor,
        detail: &str,
    ) -> Result<MemoryLocationId, ProcedureLoweringError> {
        let member = self.locator().memory_location_at(anchor);
        let location =
            self.add_memory_location(builder, point, MemoryLocationKind::Static { member })?;
        self.record_gap(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::StaticMemory,
            SemanticGapKind::Unsupported,
            detail,
        )?;
        Ok(location)
    }

    #[doc(hidden)]
    pub fn add_memory_location_with_value_copy(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: MemoryLocationKind,
        value_copy: MemoryValueCopy,
    ) -> Result<MemoryLocationId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        let id = MemoryLocationId::try_from_index(self.next_memory_location)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_memory_location(MemoryLocation {
            id,
            kind,
            value_copy,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_memory_location += 1;
        Ok(id)
    }

    /// Decide the copy mode of a lexical cell after lowering its stores.
    #[doc(hidden)]
    pub fn set_memory_location_value_copy(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        location: MemoryLocationId,
        value_copy: MemoryValueCopy,
    ) {
        builder.set_memory_location_value_copy(location, value_copy);
    }

    /// Certify a producer-proven constant indexed store after emitting its
    /// MemoryStore. The consumer still proves the receiver and singleton.
    #[doc(hidden)]
    pub fn certify_indexed_write(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        location: MemoryLocationId,
        allocation: AllocationId,
        index: u32,
    ) -> Result<(), ProcedureLoweringError> {
        builder.certify_indexed_write(location, allocation, index)
    }

    /// Reserve and load the target-local slot used to receive a lexical
    /// receiver captured from the immediate parent procedure.
    #[doc(hidden)]
    pub fn add_receiver_capture_input(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        metadata: PointMetadata,
        lexical_parent: ProcedureId,
    ) -> Result<(ValueId, MemoryLocationId), ProcedureLoweringError> {
        let value = self.add_value_with_metadata(builder, metadata, SemanticValueKind::Local)?;
        let location = self.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Capture {
                lexical_parent,
                binding: Some(value),
            },
        )?;
        if location != RECEIVER_CAPTURE_DESTINATION {
            return Err(ProcedureLoweringError::Invalid(format!(
                "receiver capture destination must be {}, allocated {location}",
                RECEIVER_CAPTURE_DESTINATION
            )));
        }
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                location,
                result: value,
            },
        )?;
        Ok((value, location))
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_capture(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callable: ValueId,
        target: ProcedureId,
        environment: AllocationId,
        captured: CaptureSource,
        destination: MemoryLocationId,
        mode: CaptureMode,
    ) -> Result<CaptureId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        let id = CaptureId::try_from_index(self.next_capture)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_capture(CaptureBinding {
            id,
            point,
            callable,
            target,
            environment,
            captured,
            destination,
            mode,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_capture += 1;
        self.append_effect(builder, point, SemanticEffect::CaptureBind { capture: id })?;
        Ok(id)
    }

    #[doc(hidden)]
    pub fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        self.append_effect_with_metadata(builder, point, metadata, effect)
    }

    #[doc(hidden)]
    pub fn append_assignment_value_flow(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: ValueFlowKind,
        source: ValueId,
        target: ValueId,
    ) -> Result<(), ProcedureLoweringError> {
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: source,
            },
        )?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            },
        )
    }

    /// Resolve a throw continuation before allocating its syntax-mapped abort
    /// point. Callers retain language-specific failure diagnostics and effects.
    #[doc(hidden)]
    pub fn prepare_implicit_abort(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        scope: ScopeFrameId,
    ) -> Result<Option<(CompletionRoute, ProgramPointId)>, ProcedureLoweringError> {
        let Some(route) = builder.resolve_completion(
            scope,
            &crate::analyzer::semantic::cfg::CompletionRequest::new(CompletionKind::Throw, None),
        )?
        else {
            return Ok(None);
        };
        let abort = self.add_node_point(builder, node, Vec::new())?;
        Ok(Some((route, abort)))
    }

    /// Emit an access fault before its effects. The adapter supplies catch
    /// binding identity and schedules its language-specific cleanup bodies.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn implicit_abort_edge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        operation: ProgramPointId,
        scope: ScopeFrameId,
        carried: Option<ValueId>,
        catch_binder: impl FnOnce(&CompletionRoute) -> Option<ValueId>,
    ) -> Result<Option<(CompletionRoute, ProgramPointId)>, ProcedureLoweringError> {
        let Some((route, abort)) = self.prepare_implicit_abort(builder, node, scope)? else {
            return Ok(None);
        };
        if let Some(binder) = catch_binder(&route) {
            let thrown = self.add_value(builder, abort, SemanticValueKind::Exception)?;
            if let Some(carried) = carried {
                self.append_effect(
                    builder,
                    abort,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local,
                        source: carried,
                        target: thrown,
                    },
                )?;
            }
            self.append_assignment_value_flow(
                builder,
                abort,
                ValueFlowKind::Local,
                thrown,
                binder,
            )?;
        }
        self.add_edge(builder, operation, abort, ControlEdgeKind::Exceptional)?;
        self.record_implicit_access_abort(node, operation, abort);
        Ok(Some((route, abort)))
    }

    #[doc(hidden)]
    pub fn append_value_flow_if_distinct(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: ValueFlowKind,
        source: ValueId,
        target: ValueId,
    ) -> Result<(), ProcedureLoweringError> {
        if source == target {
            return Ok(());
        }
        self.append_effect(
            builder,
            point,
            SemanticEffect::ValueFlow {
                kind,
                source,
                target,
            },
        )
    }

    /// Append an effect whose event anchors on its own source mapping rather
    /// than inheriting the point's. An effect that models one token of a wider
    /// evaluation -- a binding read inside a `return`, for example -- is
    /// spelled by that token, not by whichever statement-level point the
    /// evaluation happened to be scheduled at.
    #[doc(hidden)]
    pub fn append_effect_with_metadata(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        metadata: PointMetadata,
        effect: SemanticEffect,
    ) -> Result<(), ProcedureLoweringError> {
        builder.append_event(
            point,
            SemanticEvent::new(effect, metadata.source, metadata.evidence),
        )?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn append_language_defined_value_flows(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        sources: impl IntoIterator<Item = ValueId>,
        target: ValueId,
    ) -> Result<(), ProcedureLoweringError> {
        for source in sources {
            self.append_effect(
                builder,
                point,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                },
            )?;
        }
        Ok(())
    }

    /// [`Self::append_language_defined_value_flows`] for an operation that may
    /// run user code instead, such as an overloadable operator on a value of
    /// unknown class. The operands may reach `target`, but no consumer may
    /// treat that as proven. The caller still records the dispatch gap.
    #[doc(hidden)]
    pub fn append_unproven_language_defined_value_flows(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        sources: impl IntoIterator<Item = ValueId>,
        target: ValueId,
        reason: &str,
    ) -> Result<(), ProcedureLoweringError> {
        let metadata = self.add_unproven_evidence(builder, point, reason)?;
        for source in sources {
            self.append_effect_with_metadata(
                builder,
                point,
                metadata,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source,
                    target,
                },
            )?;
        }
        Ok(())
    }

    /// Evidence at `point`'s source that claims neither proof nor completeness.
    fn add_unproven_evidence(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        reason: &str,
    ) -> Result<PointMetadata, ProcedureLoweringError> {
        let source = self.metadata(point)?.source;
        let evidence = EvidenceId::try_from_index(self.next_evidence)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_evidence(Evidence {
            id: evidence,
            proof: ProofStatus::Unproven(reason.into()),
            completeness: EvidenceCompleteness::Partial(reason.into()),
            sources: Box::new([source]),
        })?;
        self.next_evidence += 1;
        Ok(PointMetadata { source, evidence })
    }

    /// Emit the shared read/compute/write shape. Adapters evaluate the old
    /// target and right operand before `operation` in the language's evaluation
    /// order (C#: left, right, then operation). For a Memory target the adapter
    /// emits the old-value load itself. The computation hook produces `result`
    /// from `old` and `right` at `operation`; the public default emits opaque
    /// language-defined flows, and languages may supply a precise transfer.
    /// Adapters route any exception from `operation` when the table entry
    /// returns true. Only its normal edge reaches `write`, where
    /// [`Self::append_compound_update_write`] commits `result`; callers
    /// connect that point to their next continuation. The default computation
    /// is deliberately opaque to scalar solvers while retaining both operand
    /// dependencies for value-flow clients.
    #[doc(hidden)]
    pub fn append_compound_assignment<C: Copy>(
        &self,
        builder: &mut ProcedureCfgBuilder,
        operators: &[CompoundAssignmentOperator<C>],
        compound: &str,
        context: C,
        assignment: CompoundAssignment,
        compute: impl FnOnce(
            &Self,
            &mut ProcedureCfgBuilder,
            ProgramPointId,
            ValueId,
            ValueId,
            ValueId,
        ) -> Result<(), ProcedureLoweringError>,
    ) -> Result<bool, ProcedureLoweringError> {
        let update = assignment.update;
        let can_throw =
            self.append_compound_operation(builder, operators, compound, context, update, compute)?;
        self.append_compound_update_write(builder, update.write, assignment.target, update.result)?;
        Ok(can_throw)
    }

    /// The read/compute half of [`Self::append_compound_assignment`] for an
    /// adapter whose write is a language rule the shared tail cannot state,
    /// such as an ownership-classified binding write. It dispatches the
    /// operator table, runs the computation hook at `operation`, and connects
    /// the operation's normal edge to `write`; the adapter commits `result`
    /// at `write` itself and returns whether `operation` can throw.
    #[doc(hidden)]
    pub fn append_compound_operation<C: Copy>(
        &self,
        builder: &mut ProcedureCfgBuilder,
        operators: &[CompoundAssignmentOperator<C>],
        compound: &str,
        context: C,
        update: CompoundOperation,
        compute: impl FnOnce(
            &Self,
            &mut ProcedureCfgBuilder,
            ProgramPointId,
            ValueId,
            ValueId,
            ValueId,
        ) -> Result<(), ProcedureLoweringError>,
    ) -> Result<bool, ProcedureLoweringError> {
        let operator = operators
            .iter()
            .find(|operator| operator.compound == compound)
            .expect("compound assignment dispatch selected a known operator");
        compute(
            self,
            builder,
            update.operation,
            update.old,
            update.right,
            update.result,
        )?;
        self.add_target_edge(
            builder,
            update.operation,
            ControlTarget::normal(update.write),
        )?;
        Ok((operator.can_throw)(context))
    }

    /// Commit the new value of a compound or increment/decrement update to its
    /// target at `write`, the point the operation's normal completion reaches.
    /// For a built-in operation that is the point after `operation`
    /// ([`Self::append_compound_assignment`]); for an operator lowered as a
    /// call it is the call's normal continuation, so an exception from the
    /// operator never commits the write. No operator table is consulted:
    /// `++`, `--` and unresolved or user-defined operators share this tail.
    /// The expression's own value is adapter-owned, because adapters publish
    /// target-specific effects (identity gaps, implicit carriers) between the
    /// write and that value.
    #[doc(hidden)]
    pub fn append_compound_update_write(
        &self,
        builder: &mut ProcedureCfgBuilder,
        write: ProgramPointId,
        target: CompoundAssignmentTarget,
        value: ValueId,
    ) -> Result<(), ProcedureLoweringError> {
        match target {
            CompoundAssignmentTarget::Binding {
                value: binding,
                flow,
            } => {
                self.append_effect(
                    builder,
                    write,
                    SemanticEffect::Assignment {
                        target: binding,
                        value,
                    },
                )?;
                self.append_value_flow_if_distinct(builder, write, flow, value, binding)
            }
            CompoundAssignmentTarget::Memory { location, kind } => self.append_effect(
                builder,
                write,
                SemanticEffect::MemoryStore {
                    location,
                    kind,
                    value,
                },
            ),
        }
    }

    #[doc(hidden)]
    pub fn add_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        self.add_gap_with_impacts(
            builder,
            point,
            subject,
            capability,
            SemanticGapImpacts::NONE,
            kind,
            detail,
        )
    }

    /// Record a gap when the caller does not need its generated identifier.
    #[doc(hidden)]
    pub fn record_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: &str,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_gap(builder, point, subject, capability, kind, detail)
            .map(|_| ())
    }

    /// Record an exceeded-budget gap with the structured measurement the IR
    /// contract requires for that outcome.
    #[doc(hidden)]
    pub fn record_exceeded_budget_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        exceeded: SemanticBudgetExceeded,
        detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            capability,
            SemanticGapImpacts::for_gap(capability, subject),
            SemanticGapKind::ExceededBudget,
            Some(exceeded),
            SemanticGapDischarge::None,
            CallTargetDispatch::Unspecified,
            detail,
        )
        .map(|_| ())
    }

    #[doc(hidden)]
    pub fn add_unhandled_control_syntax_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node_kind: &str,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        let detail = format!("{node_kind} runtime/control syntax is not yet lowered structurally");
        self.add_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unsupported,
            detail,
        )
    }

    #[doc(hidden)]
    pub fn add_unmatched_completion_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: CompletionKind,
        capability: SemanticCapability,
    ) -> Result<(), ProcedureLoweringError> {
        let detail = format!(
            "{} completion has no matching represented target",
            kind.label()
        );
        self.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            capability,
            SemanticGapKind::Unsupported,
            &detail,
        )
    }

    #[doc(hidden)]
    pub fn add_callable_reference_gap<'r>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        source: impl Into<CallableGapSource<'r>>,
        detail: impl Into<Box<str>>,
    ) -> Result<Option<SemanticGapKind>, ProcedureLoweringError> {
        let CallableGapSource { resolution, budget } = source.into();
        if matches!(resolution, CallableTargetResolution::ExceededBudget(_)) != budget.is_some() {
            return Err(ProcedureLoweringError::Invalid(
                "callable resolution requires budget details exactly for ExceededBudget".into(),
            ));
        }
        let kind = match resolution {
            CallableTargetResolution::Proven(_) => return Ok(None),
            CallableTargetResolution::Ambiguous(_) => SemanticGapKind::Ambiguous,
            CallableTargetResolution::Unknown => SemanticGapKind::Unknown,
            CallableTargetResolution::Unsupported => SemanticGapKind::Unsupported,
            CallableTargetResolution::Unproven(_) => SemanticGapKind::Unproven,
            CallableTargetResolution::ExceededBudget(_) => SemanticGapKind::ExceededBudget,
        };
        let subject = SemanticGapSubject::Value(callee);
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            SemanticCapability::CallableReferences,
            SemanticGapImpacts::for_gap(SemanticCapability::CallableReferences, subject),
            kind,
            budget,
            SemanticGapDischarge::None,
            CallTargetDispatch::Unspecified,
            detail,
        )?;
        Ok(Some(kind))
    }

    /// Publish the paired value/call-site gaps for one unresolved callable
    /// target while preserving adapter-owned diagnostics.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_callable_resolution_gaps<'r>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: impl Into<CallableGapSource<'r>>,
        callable_detail: impl Into<Box<str>>,
        call_detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_callable_resolution_gaps_with_dispatch(
            builder,
            point,
            callee,
            call_site,
            resolution,
            CallTargetDispatch::Unspecified,
            callable_detail,
            call_detail,
        )
    }

    /// Publish a target obligation with source-proven invocation semantics.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_callable_resolution_gaps_with_dispatch<'r>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: impl Into<CallableGapSource<'r>>,
        dispatch: CallTargetDispatch,
        callable_detail: impl Into<Box<str>>,
        call_detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        let source = resolution.into();
        let Some(kind) =
            self.add_callable_reference_gap(builder, point, callee, source, callable_detail)?
        else {
            return Ok(());
        };
        let subject = SemanticGapSubject::CallSite(call_site);
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            SemanticCapability::Calls,
            SemanticGapImpacts::for_gap(SemanticCapability::Calls, subject),
            kind,
            source.budget,
            SemanticGapDischarge::None,
            dispatch,
            call_detail,
        )?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn add_dispatch_resolution_gaps<'r>(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: impl Into<CallableGapSource<'r>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_callable_resolution_gaps(
            builder,
            point,
            callee,
            call_site,
            resolution,
            "callable target requires whole-program dispatch refinement",
            "call target requires whole-program dispatch refinement",
        )
    }

    /// Record capability-default impacts unioned with explicit additions.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_gap_with_impacts(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        additional_impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        self.add_gap_with_impacts_and_discharge(
            builder,
            point,
            subject,
            capability,
            additional_impacts,
            kind,
            SemanticGapDischarge::None,
            detail,
        )
    }

    #[doc(hidden)]
    pub fn add_unprojected_index_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
        detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_unprojected_index_gap_with_discharge(
            builder,
            point,
            location,
            SemanticGapDischarge::None,
            detail,
        )
    }

    /// The index-memory gap of an index location that flow state does not
    /// project, carrying the producer's discharge for consumers (value flow)
    /// that need only the location's identity.
    #[doc(hidden)]
    pub fn add_unprojected_index_gap_with_discharge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
        discharge: SemanticGapDischarge,
        detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_gap_with_impacts_and_discharge(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::IndexMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unsupported,
            discharge,
            detail,
        )?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn add_unknown_field_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
        detail: impl Into<Box<str>>,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_gap_with_impacts(
            builder,
            point,
            SemanticGapSubject::MemoryLocation(location),
            SemanticCapability::FieldMemory,
            SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                .with(SemanticGapImpact::HeapWrite)
                .with(SemanticGapImpact::Aliasing),
            SemanticGapKind::Unknown,
            detail,
        )?;
        Ok(())
    }

    /// Add a gap whose downstream impact set is already complete.
    ///
    /// Most adapter gaps use the conservative capability-derived impacts plus
    /// additions. A partitioned gap uses this entry point only when the
    /// adapter has already lowered every other effect of the operation and the
    /// retained gap deliberately describes the one remaining partition.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_partitioned_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            capability,
            impacts,
            kind,
            None,
            SemanticGapDischarge::ModeledEffectPartition,
            CallTargetDispatch::Unspecified,
            detail,
        )
    }

    /// Record the complete impact set without capability defaults. Structured
    /// evidence must prove which dimensions the remaining uncertainty affects.
    /// The modeled-partition marker preserves that explicit contract in the IR.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_gap_with_exact_impacts(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            capability,
            impacts,
            kind,
            None,
            SemanticGapDischarge::ModeledEffectPartition,
            CallTargetDispatch::Unspecified,
            detail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_gap_with_impacts_and_discharge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        additional_impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        discharge: SemanticGapDischarge,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        self.add_gap_with_exact_impacts_and_discharge(
            builder,
            point,
            subject,
            capability,
            SemanticGapImpacts::for_gap_with_discharge(capability, subject, discharge)
                .union(additional_impacts),
            kind,
            None,
            discharge,
            CallTargetDispatch::Unspecified,
            detail,
        )
    }

    /// Claim a write only for a coverage proof; ordinary gap consumers see no new gap.
    pub fn footprint_register_deferred_write(&mut self, node: Node<'_>) {
        self.footprint_register(node, BoundaryDisposition::Lowered);
        self.deferred_writes.push((
            node.id(),
            ResidualConversionSite {
                start: node.start_byte(),
                end: node.end_byte(),
                kind: ResidualConversionKind::Write,
            },
        ));
    }

    pub fn has_deferred_residual_conversion(&self) -> bool {
        !self.deferred_writes.is_empty()
    }

    pub fn footprint_defer_call(&mut self, node: Node<'_>) {
        self.deferred_calls.push(ResidualConversionSite {
            start: node.start_byte(),
            end: node.end_byte(),
            kind: ResidualConversionKind::Call,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn add_gap_with_exact_impacts_and_discharge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        budget: Option<SemanticBudgetExceeded>,
        discharge: SemanticGapDischarge,
        dispatch: CallTargetDispatch,
        detail: impl Into<Box<str>>,
    ) -> Result<SemanticGapId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        let id = SemanticGapId::try_from_index(self.next_gap)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        let gap = SemanticGap {
            id,
            point,
            subject,
            capability,
            impacts,
            kind,
            budget,
            discharge,
            dispatch,
            detail: std::sync::Arc::from(detail.into()),
            source: metadata.source,
            evidence: metadata.evidence,
        };
        // Recording an identical gap is idempotent. The builder also merges
        // only its explicitly compatible Point/StaticMemory records; every
        // other distinct record remains a second row for validation to reject.
        if let Some(recorded) = builder.recorded_gap(&gap)? {
            return Ok(recorded);
        }
        builder.add_gap(gap)?;
        self.next_gap += 1;
        self.append_effect(builder, point, SemanticEffect::Gap { gap: id })?;
        Ok(id)
    }

    #[doc(hidden)]
    pub fn add_edge(
        &self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target_point: ProgramPointId,
        kind: ControlEdgeKind,
    ) -> Result<(), ProcedureLoweringError> {
        let metadata = self.metadata(source_point)?;
        builder.add_edge(ControlEdge {
            source_point,
            target_point,
            kind,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn add_target_edge(
        &self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target: ControlTarget,
    ) -> Result<(), ProcedureLoweringError> {
        self.add_edge(builder, source_point, target.point, target.kind)
    }

    /// Add a candidate control route whose target carries the exact gap.
    #[doc(hidden)]
    pub fn add_unproven_target_edge(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target_point: ProgramPointId,
        kind: ControlEdgeKind,
        capability: SemanticCapability,
        reason: &str,
    ) -> Result<(), ProcedureLoweringError> {
        let PointMetadata { source, evidence } =
            self.add_unproven_evidence(builder, source_point, reason)?;
        builder.add_edge(ControlEdge {
            source_point,
            target_point,
            kind,
            source,
            evidence,
        })?;
        let id = SemanticGapId::try_from_index(self.next_gap)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_gap(SemanticGap {
            id,
            point: target_point,
            subject: SemanticGapSubject::Point,
            capability,
            impacts: SemanticGapImpacts::for_gap(capability, SemanticGapSubject::Point),
            kind: SemanticGapKind::Unproven,
            budget: None,
            dispatch: Default::default(),
            discharge: SemanticGapDischarge::None,
            detail: reason.into(),
            source,
            evidence,
        })?;
        self.next_gap += 1;
        self.append_effect_with_metadata(
            builder,
            target_point,
            PointMetadata { source, evidence },
            SemanticEffect::Gap { gap: id },
        )?;
        Ok(())
    }

    #[doc(hidden)]
    pub fn add_transparent_assignment(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'_>,
        source: ValueId,
        target: ValueId,
        next: ControlTarget,
    ) -> Result<ProgramPointId, ProcedureLoweringError> {
        let point = self.add_node_point(builder, node, Vec::new())?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::Assignment {
                target,
                value: source,
            },
        )?;
        self.add_target_edge(builder, point, next)?;
        Ok(point)
    }

    /// Record one normalized decision-point condition (issue #2443).
    ///
    /// The guard's provenance is the decision point's own, which is what makes
    /// a guard row anchor at the condition an author wrote. Arms must already
    /// have been added as edges; the IR validator enforces that.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn add_guard_fact(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        predicate: GuardPredicate,
        subject: Option<ValueId>,
        true_arm: Option<GuardArm>,
        false_arm: Option<GuardArm>,
    ) -> Result<GuardId, ProcedureLoweringError> {
        let metadata = self.metadata(point)?;
        let id = GuardId::try_from_index(self.next_guard)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_guard_fact(GuardFactParts {
            id,
            point,
            subject,
            predicate,
            true_arm,
            false_arm,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_guard += 1;
        Ok(id)
    }

    #[doc(hidden)]
    pub fn add_guard_for_targets(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        predicate: GuardPredicate,
        subject: Option<ValueId>,
        when_true: Option<ControlTarget>,
        when_false: Option<ControlTarget>,
    ) -> Result<GuardId, ProcedureLoweringError> {
        let arm = |target: Option<ControlTarget>| {
            target.map(|target| GuardArm {
                target_point: target.point,
                kind: target.kind,
            })
        };
        self.add_guard_fact(
            builder,
            point,
            predicate,
            subject,
            arm(when_true),
            arm(when_false),
        )
    }

    #[doc(hidden)]
    pub fn add_switch_fact(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        fact: SwitchFactScaffold,
    ) -> Result<SwitchFactId, ProcedureLoweringError> {
        let metadata = self.metadata(fact.point)?;
        let id = SwitchFactId::try_from_index(self.next_switch_fact)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))?;
        builder.add_switch_fact(SwitchFactParts {
            id,
            kind: fact.kind,
            point: fact.point,
            selector: fact.selector,
            selector_domain: fact.selector_domain,
            cases: fact.cases,
            default_edge: fact.default_edge,
            default_present: fact.default_present,
            source: metadata.source,
            evidence: metadata.evidence,
        })?;
        self.next_switch_fact += 1;
        Ok(id)
    }

    #[doc(hidden)]
    pub fn add_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        self.add_call_site_with_timing(builder, call, ExecutionTiming::SameEvaluation)
    }

    /// Attach an exact transfer after the call and its literal allocation have
    /// been emitted. The language producer proves the receiver lifetime.
    #[doc(hidden)]
    pub fn certify_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        id: CallSiteId,
        form: crate::analyzer::semantic::ClosedCallTransferForm,
        allocation: AllocationId,
        builtin: crate::analyzer::semantic::ClosedCallBuiltin,
    ) -> Result<(), ProcedureLoweringError> {
        builder.certify_call_site(id, form, allocation, builtin)
    }

    #[doc(hidden)]
    pub fn add_certified_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
        form: crate::analyzer::semantic::ClosedCallTransferForm,
        allocation: AllocationId,
        builtin: crate::analyzer::semantic::ClosedCallBuiltin,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let id = self.add_call_site(builder, call)?;
        self.certify_call_site(builder, id, form, allocation, builtin)?;
        Ok(id)
    }

    /// Publish a supported call that executes later in the same procedure
    /// invocation, such as a Go defer reached on its cleanup route.
    #[doc(hidden)]
    pub fn add_deferred_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        self.add_call_site_with_timing(builder, call, ExecutionTiming::SameInvocation)
    }

    fn next_call_site_id(&self) -> Result<CallSiteId, ProcedureLoweringError> {
        CallSiteId::try_from_index(self.next_call_site)
            .map_err(|error| ProcedureLoweringError::IndexOverflow(error.id_type()))
    }

    fn publish_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call_site: SemanticCallSite,
        continuations: &[(ProgramPointId, CallContinuationKind)],
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let id = call_site.id;
        let point = call_site.point;
        builder.add_call_site(call_site)?;
        self.next_call_site += 1;
        self.append_effect(builder, point, SemanticEffect::Invoke { call_site: id })?;
        for &(continuation_point, kind) in continuations {
            self.append_effect(
                builder,
                continuation_point,
                SemanticEffect::CallContinuation {
                    call_site: id,
                    kind,
                },
            )?;
        }
        Ok(id)
    }

    fn add_call_site_with_timing(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
        execution_timing: ExecutionTiming,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let metadata = self.metadata(call.point)?;
        self.add_call_site_with_metadata(builder, call, execution_timing, metadata)
    }

    /// Publish a synthetic call with its own source anchor while retaining
    /// the cleanup point's enclosing structural source and evidence.
    #[doc(hidden)]
    pub fn add_call_site_at_mapping(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
        metadata: PointMetadata,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        self.add_call_site_with_metadata(builder, call, ExecutionTiming::SameEvaluation, metadata)
    }

    fn add_call_site_with_metadata(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: CallSiteScaffold,
        execution_timing: ExecutionTiming,
        metadata: PointMetadata,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let id = self.next_call_site_id()?;
        self.publish_call_site(
            builder,
            SemanticCallSite {
                id,
                point: call.point,
                invocation_mode: CallInvocationMode::Ordinary,
                execution_timing,
                callee: call.callee,
                receiver: call.receiver,
                member_selection: call.member_selection,
                arguments: call.arguments,
                normal_results: call.normal_results,
                result: call.result,
                thrown: call.thrown,
                declared_targets: call.declared_targets,
                target_evidence: metadata.evidence,
                normal_continuation: ControlContinuation::Target(call.normal_continuation),
                exceptional_continuation: ControlContinuation::Target(
                    call.exceptional_continuation,
                ),
                source: metadata.source,
                evidence: metadata.evidence,
            },
            &[
                (call.normal_continuation, CallContinuationKind::Normal),
                (
                    call.exceptional_continuation,
                    CallContinuationKind::Exceptional,
                ),
            ],
        )
    }

    /// Publish an ordinary call whose declared return type proves that its
    /// normal continuation is absent.
    #[doc(hidden)]
    pub fn add_diverging_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: DivergingCallSiteScaffold,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let metadata = self.metadata(call.point)?;
        let id = self.next_call_site_id()?;
        self.publish_call_site(
            builder,
            SemanticCallSite {
                id,
                point: call.point,
                invocation_mode: CallInvocationMode::Ordinary,
                execution_timing: ExecutionTiming::SameEvaluation,
                callee: call.callee,
                receiver: call.receiver,
                member_selection: call.member_selection,
                arguments: call.arguments,
                normal_results: Box::new([]),
                result: call.result,
                thrown: call.thrown,
                declared_targets: call.declared_targets,
                target_evidence: metadata.evidence,
                normal_continuation: ControlContinuation::Absent,
                exceptional_continuation: ControlContinuation::Target(
                    call.exceptional_continuation,
                ),
                source: metadata.source,
                evidence: metadata.evidence,
            },
            &[(
                call.exceptional_continuation,
                CallContinuationKind::Exceptional,
            )],
        )
    }

    /// Publish a call started by an exact spawned-work construct. The
    /// registering activation has a normal continuation but never receives a
    /// return or panic edge from the spawned body.
    #[doc(hidden)]
    pub fn add_spawned_call_site(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        call: SpawnedCallSiteScaffold,
    ) -> Result<CallSiteId, ProcedureLoweringError> {
        let metadata = self.metadata(call.point)?;
        let id = self.next_call_site_id()?;
        self.publish_call_site(
            builder,
            SemanticCallSite {
                id,
                point: call.point,
                invocation_mode: CallInvocationMode::Detached,
                execution_timing: ExecutionTiming::DifferentTask,
                callee: call.callee,
                receiver: call.receiver,
                member_selection: call.member_selection,
                arguments: call.arguments,
                normal_results: Box::new([]),
                result: None,
                thrown: None,
                declared_targets: call.declared_targets,
                target_evidence: metadata.evidence,
                normal_continuation: ControlContinuation::Target(call.normal_continuation),
                exceptional_continuation: ControlContinuation::Absent,
                source: metadata.source,
                evidence: metadata.evidence,
            },
            &[(call.normal_continuation, CallContinuationKind::Normal)],
        )
    }
}

/// Lower a batch after an adapter's temporary binding inventory has performed
/// work that will not survive publication. Its census and work stay separate.
#[doc(hidden)]
pub fn lower_procedure_batch_with_prepass_work<I, F>(
    items: I,
    initial_admission: SemanticWork,
    prepass_work: SemanticWork,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
    lower: F,
) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError>
where
    I: IntoIterator,
    F: FnMut(
        I::Item,
        &SemanticBudget,
        &CancellationToken,
    ) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError>,
{
    lower_procedure_batch_classified(
        items,
        initial_admission,
        prepass_work,
        budget,
        cancellation,
        lower,
    )
    .map_err(|failure| failure.error)
}

/// Preserve the source-derived failure classification until the cache decides
/// whether it can retain the otherwise unchanged provider error.
#[doc(hidden)]
pub fn lower_procedure_batch_classified<I, F>(
    items: I,
    initial_admission: SemanticWork,
    prepass_work: SemanticWork,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
    mut lower: F,
) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, super::service::LoweringFailure>
where
    I: IntoIterator,
    F: FnMut(
        I::Item,
        &SemanticBudget,
        &CancellationToken,
    ) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError>,
{
    use brokk_bifrost_core::allocation_size::conservative_heap_bytes;

    // Until success, any early return or unwind must abandon just this batch.
    let mut batch = budget.construction_scope();
    let held = || {
        batch
            .lowering
            .lock()
            .expect("lowering memory poisoned")
            .held_parts_bytes()
    };
    let header = size_of::<ProcedureSemanticsParts>();
    let iterator = items.into_iter();
    let initial = iterator.size_hint().0;
    let mut backing = budget.construction_reservation();
    let mut procedures = Vec::new();
    let mut observed = initial_admission.conservative_add(prepass_work);
    let mut traversal = prepass_work;

    for item in iterator {
        if cancellation.is_cancelled() {
            return Ok(SemanticOutcome::Cancelled {
                partial: None,
                work: observed,
            });
        }
        let mut staged_budget = budget.clone();
        if let Err(exceeded) = staged_budget
            .admit(observed.saturating_sub(traversal))
            .map(|()| staged_budget.charge_work(traversal))
        {
            return Ok(SemanticOutcome::ExceededBudget {
                partial: None,
                exceeded,
                work: observed,
            });
        }
        // The iterator need not have an exact size hint. On growth keep the
        // old allocation charged until the replacement is in place.
        if procedures.len() == procedures.capacity() {
            let capacity = initial.max(procedures.len().saturating_mul(2)).max(1);
            let mut next = budget.construction_reservation();
            next.reserve(conservative_heap_bytes(header.saturating_mul(capacity)))
                .map_err(SemanticProviderError::Memory)?;
            procedures.reserve_exact(capacity - procedures.len());
            backing = next;
        }
        let item_baseline = held();
        match lower(item, &staged_budget, cancellation) {
            Ok((parts, work)) => {
                let census = crate::analyzer::semantic::ir::measure_procedure_work(&parts);
                traversal = traversal.conservative_add(work.saturating_sub(census));
                let candidate = observed.conservative_add(work);
                if let Err(exceeded) = budget.check_admission(candidate.saturating_sub(traversal)) {
                    return Ok(SemanticOutcome::ExceededBudget {
                        partial: None,
                        exceeded,
                        work: candidate,
                    });
                }
                observed = candidate;
                // Hold the builder's estimate and weighing scratch until
                // settlement finishes so any shortfall growth overlaps scratch.
                // Only live nested allocations survive alongside the vector;
                // freeze-only CFG indexes are reserved separately at freeze.
                {
                    let mut scratch = budget.construction_reservation();
                    let bytes = super::service::procedure_parts_weighing_scratch_bytes(&parts);
                    scratch
                        .reserve(usize::try_from(bytes).unwrap_or(usize::MAX))
                        .map_err(SemanticProviderError::Memory)?;
                    let weight = super::service::procedure_parts_live_nested_bytes(&parts);
                    budget
                        .settle_procedure_parts(item_baseline, weight)
                        .map_err(SemanticProviderError::Memory)?;
                }
                procedures.push(parts);
            }
            Err(ProcedureLoweringError::Cancelled(work)) => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: observed.conservative_add(*work),
                });
            }
            Err(ProcedureLoweringError::Budget(exceeded, work)) => {
                let work = observed.conservative_add(*work);
                let exceeded = budget.check_admission(work).err().unwrap_or(exceeded);
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            Err(ProcedureLoweringError::Memory(error, _)) => {
                let failure = SemanticProviderError::Memory(error);
                // dual-write: failure
                brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
                return Err(failure.into());
            }
            Err(ProcedureLoweringError::IndexOverflow(kind)) => {
                let failure = SemanticProviderError::IndexOverflow(kind.into());
                // dual-write: failure
                brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
                return Err(failure.into());
            }
            Err(ProcedureLoweringError::Invalid(detail)) => {
                return Err(SemanticProviderError::lowering(detail).into());
            }
            Err(ProcedureLoweringError::UnsupportedCallableShape(detail)) => {
                return Err(super::service::LoweringFailure::deterministic(
                    SemanticProviderError::lowering(detail),
                ));
            }
        }
    }

    backing.hand_over(budget);
    // The caller now owns the completed batch through validation and freeze.
    batch.baseline = held();
    Ok(SemanticOutcome::Complete {
        value: procedures,
        work: observed,
    })
}

fn unrepresented_explicit_call(parts: &ProcedureSemanticsParts) -> bool {
    let exact_call_spans = parts
        .call_sites
        .iter()
        .filter_map(|call| {
            let mapping = parts.source_mappings.get(call.source.index())?;
            let span = mapping.locator.anchor().span();
            (mapping.kind == SourceMappingKind::Exact)
                .then_some((span.start_byte() as usize, span.end_byte() as usize))
        })
        .collect::<brokk_bifrost_core::hash::HashSet<_>>();
    parts
        .call_control_coverage
        .branches
        .iter()
        .filter(|branch| {
            branch.kind == CallControlKind::ExplicitCall
                && branch.disposition == CallControlDisposition::Represented
        })
        .any(|branch| !exact_call_spans.contains(&(branch.start, branch.end)))
}

#[cfg(test)]
mod compatible_gap_merge_tests {
    use super::*;
    use crate::analyzer::semantic::{
        AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity, DeclarationLocator,
        DeclarationSegment, DeclarationSegmentKind, DependencyFingerprint, ProcedureKind,
        SemanticArtifact, SemanticArtifactKey, SemanticIrError, SemanticIrErrorKind,
        SemanticIrVersion, SemanticLanguage, SourceRevision, StableDigest, WorkspaceMountId,
        WorkspaceRelativePath,
    };

    fn start<'a>(
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
    ) -> ProcedureLoweringStart<'a> {
        let start = SourcePosition::new(0, 0, 0);
        let end = SourcePosition::new(1, 0, 1);
        let anchor = SourceAnchor::new(SourceSpan::new(start, end).expect("span"), 0);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "merge", anchor, 0)
                .expect("segment"),
        ])
        .expect("declaration");
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"compatible-gap-merge-test"),
            WorkspaceRelativePath::new("fixture.py").expect("path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Python),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        ProcedureLoweringSession::start(parts, budget, cancellation).expect("start")
    }

    fn record(
        start: &mut ProcedureLoweringStart<'_>,
        capability: SemanticCapability,
        kind: SemanticGapKind,
        detail: &str,
    ) {
        start
            .session
            .record_gap(
                &mut start.builder,
                start.entry,
                SemanticGapSubject::Point,
                capability,
                kind,
                detail,
            )
            .expect("record gap");
    }

    fn finish(
        start: ProcedureLoweringStart<'_>,
        cancellation: &CancellationToken,
    ) -> ProcedureSemanticsParts {
        start
            .builder
            .finish_with_work(cancellation)
            .expect("finish")
            .0
    }

    fn validation_error(
        parts: ProcedureSemanticsParts,
        capability: SemanticCapability,
    ) -> SemanticIrError {
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities()
            .partial(capability)
            .build();
        SemanticArtifact::try_new(artifact_key(), capabilities, vec![parts])
            .expect_err("non-merge-safe gaps must remain duplicates")
    }

    fn artifact_key() -> SemanticArtifactKey {
        SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"compatible-gap-merge-test"),
            WorkspaceRelativePath::new("fixture.py").expect("path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Python),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"compatible-gap-merge-test"),
            },
            AdapterSemanticsVersion::new("fixture", StableDigest::sha256(b"fixture"))
                .expect("adapter"),
            SemanticIrVersion::from_digest(StableDigest::sha256(b"fixture-schema")),
            ConfigurationFingerprint::hash_bytes(b"fixture"),
            DependencyFingerprint::hash_bytes(b"fixture"),
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23373: callable budget gaps lost the refusal required by artifact validation"
    )]
    fn callable_budget_gaps_validate() {
        use crate::analyzer::semantic::{
            SemanticBudgetDimension,
            ir::{CallableReferenceKind, CallableValue},
        };
        let cancellation = CancellationToken::default();
        let mut start = start(&SemanticBudget::default(), &cancellation);
        let session = &mut start.session;
        let builder = &mut start.builder;
        let selector = start.entry;
        let metadata = session.metadata(selector).unwrap();
        let callee = session
            .add_value(builder, selector, SemanticValueKind::Callable)
            .unwrap();
        let resolution = CallableTargetResolution::ExceededBudget(Box::default());
        session
            .append_effect(
                builder,
                selector,
                SemanticEffect::CallableReference {
                    result: callee,
                    callable: CallableValue {
                        kind: CallableReferenceKind::Function,
                        targets: resolution.clone(),
                        target_evidence: metadata.evidence,
                        bound_receiver: None,
                        environment: None,
                    },
                },
            )
            .unwrap();
        let exceeded = SemanticBudgetExceeded::new(SemanticBudgetDimension::CallSites, 1, 2);
        let source = CallableGapSource {
            resolution: &resolution,
            budget: Some(exceeded),
        };
        assert!(matches!(
            session.add_callable_reference_gap(
                builder,
                selector,
                callee,
                &resolution,
                "missing budget"
            ),
            Err(ProcedureLoweringError::Invalid(_))
        ));
        assert!(matches!(
            session.add_callable_reference_gap(
                builder,
                selector,
                callee,
                CallableGapSource {
                    resolution: &CallableTargetResolution::Unknown,
                    ..source
                },
                "extraneous budget"
            ),
            Err(ProcedureLoweringError::Invalid(_))
        ));
        session
            .add_callable_reference_gap(builder, selector, callee, source, "selector budget")
            .unwrap();
        let invoke = session.add_point(builder, metadata, Vec::new()).unwrap();
        session
            .add_edge(builder, selector, invoke, ControlEdgeKind::Normal)
            .unwrap();
        let site = session
            .add_call_site(
                builder,
                CallSiteScaffold {
                    point: invoke,
                    callee,
                    receiver: None,
                    member_selection: None,
                    arguments: Box::default(),
                    normal_results: Box::default(),
                    result: None,
                    thrown: None,
                    declared_targets: resolution.clone(),
                    normal_continuation: start.normal_exit,
                    exceptional_continuation: start.exceptional_exit,
                },
            )
            .unwrap();
        session
            .add_edge(builder, invoke, start.normal_exit, ControlEdgeKind::Normal)
            .unwrap();
        session
            .add_edge(
                builder,
                invoke,
                start.exceptional_exit,
                ControlEdgeKind::Exceptional,
            )
            .unwrap();
        session
            .add_dispatch_resolution_gaps(builder, invoke, callee, site, source)
            .unwrap();
        let parts = finish(start, &cancellation);
        assert_eq!(parts.gaps.len(), 3);
        for (point, subject) in [
            (selector, SemanticGapSubject::Value(callee)),
            (invoke, SemanticGapSubject::Value(callee)),
            (invoke, SemanticGapSubject::CallSite(site)),
        ] {
            assert!(
                parts.gaps.iter().any(|gap| gap.point == point
                    && gap.subject == subject
                    && gap.kind == SemanticGapKind::ExceededBudget
                    && gap.budget == Some(exceeded)),
                "{:?}",
                parts.gaps
            );
        }
        let capabilities = crate::analyzer::semantic::tree_sitter_adapter_capabilities()
            .partial(SemanticCapability::CallableReferences)
            .partial(SemanticCapability::Calls)
            .build();
        SemanticArtifact::try_new(artifact_key(), capabilities, vec![parts])
            .expect("valid callable budget gaps");
    }

    #[test]
    fn static_memory_merges_sorted_atoms_in_both_orders() {
        for order in [
            [
                (SemanticGapKind::Unknown, "dynamic namespace"),
                (SemanticGapKind::Unsupported, "module identity"),
                (SemanticGapKind::Unknown, "dynamic namespace"),
            ],
            [
                (SemanticGapKind::Unsupported, "module identity"),
                (SemanticGapKind::Unknown, "dynamic namespace"),
                (SemanticGapKind::Unsupported, "module identity"),
            ],
        ] {
            let budget = SemanticBudget::default();
            let cancellation = CancellationToken::default();
            let mut start = start(&budget, &cancellation);
            let entry = start.entry;
            for (kind, detail) in order {
                record(&mut start, SemanticCapability::StaticMemory, kind, detail);
            }
            let parts = finish(start, &cancellation);
            assert_eq!(parts.gaps.len(), 1, "{parts:#?}");
            assert_eq!(parts.gaps[0].kind, SemanticGapKind::Unsupported);
            assert_eq!(
                parts.gaps[0].detail.as_ref(),
                "dynamic namespace; module identity"
            );
            assert_eq!(
                parts.points[entry.index()]
                    .events
                    .iter()
                    .filter(|event| matches!(event.effect, SemanticEffect::Gap { .. }))
                    .count(),
                1,
                "{parts:#?}"
            );
        }
    }

    #[test]
    fn exceptional_unknown_and_unsupported_remain_a_gap_contract_error() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        record(
            &mut start,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unknown,
            "unknown exceptional cause",
        );
        record(
            &mut start,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "unsupported exceptional cause",
        );
        let parts = finish(start, &cancellation);
        assert_eq!(parts.gaps.len(), 2, "{parts:#?}");
        let error = validation_error(parts, SemanticCapability::ExceptionalControlFlow);
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(error.detail().contains("duplicates gap"), "{error}");
    }

    #[test]
    fn with_unproven_edge_remains_a_gap_contract_error() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let metadata = start.session.metadata(start.entry).expect("metadata");
        let target = start
            .session
            .add_point(&mut start.builder, metadata, Vec::new())
            .expect("target");
        for _ in 0..2 {
            start
                .session
                .add_unproven_target_edge(
                    &mut start.builder,
                    start.entry,
                    target,
                    ControlEdgeKind::Normal,
                    SemanticCapability::NormalControlFlow,
                    "suppression by __exit__ is not proven",
                )
                .expect("unproven with edge");
        }
        let parts = finish(start, &cancellation);
        assert_eq!(parts.gaps.len(), 2, "{parts:#?}");
        let error = validation_error(parts, SemanticCapability::NormalControlFlow);
        assert_eq!(error.kind(), SemanticIrErrorKind::GapContract);
        assert!(error.detail().contains("duplicates gap"), "{error}");
    }
}

#[cfg(test)]
mod procedure_settlement_tests {
    use super::*;
    use crate::analyzer::semantic::service;
    use crate::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, ProcedureKind,
        SemanticLanguage, WorkspaceMountId, WorkspaceRelativePath,
    };
    use brokk_bifrost_core::allocation_size::conservative_heap_bytes;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_test_macros::hardwon;

    fn lower_one(
        id: u32,
        budget: &SemanticBudget,
        cancel: &CancellationToken,
    ) -> Result<(ProcedureSemanticsParts, SemanticWork), ProcedureLoweringError> {
        let span =
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap();
        let anchor = SourceAnchor::new(span, 0);
        let segment =
            DeclarationSegment::named(DeclarationSegmentKind::Function, "f", anchor, id).unwrap();
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"settlement"),
            WorkspaceRelativePath::new("fixture.rs").unwrap(),
            SemanticLanguage::Standard(Language::Rust),
            DeclarationLocator::new(vec![segment]).unwrap(),
            SemanticRole::Procedure,
            anchor,
        );
        let parts = ProcedureSemanticsParts::new(
            ProcedureId::new(id),
            locator,
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        let start = ProcedureLoweringSession::start(parts, budget, cancel).unwrap();
        Ok(start.builder.finish_with_work(cancel).unwrap())
    }

    #[test]
    #[hardwon("#22647: completed procedures kept their builder census for the whole file")]
    fn completed_parts_keep_only_the_retained_prefix() {
        let cancel = CancellationToken::default();
        let probe = SemanticBudget::producer();
        let (part, _) = lower_one(0, &probe, &cancel).unwrap();
        let tracker = probe.lowering_memory().unwrap().lock().unwrap();
        let census = tracker.held_parts_bytes();
        let scratch = service::procedure_parts_weighing_scratch_bytes(&part) as usize;
        let active = tracker.peak().max(census + scratch);
        drop(tracker);
        let header = size_of::<ProcedureSemanticsParts>();
        let nested = service::procedure_parts_live_nested_bytes(&part);
        let frozen_diff = service::procedure_parts_retained_bytes(&part) - (nested + header);
        let expected_frozen_cfg =
            crate::analyzer::semantic::retained_weight::ProcedureRows::frozen_cfg_index_bytes(
                part.points.len(),
                part.control_edges.len(),
            ) as usize;
        assert_eq!(frozen_diff, expected_frozen_cfg);
        assert!(frozen_diff > 0);
        let count = 16;
        let parent = 73;
        let backing = conservative_heap_bytes(header * count);
        let expected = parent + backing + (count - 1) * nested + active;
        assert!(expected < count * census);
        for _ in 0..2 {
            let memory = ExecutionMemoryBudget::new(expected, None);
            let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
            let mut earlier = budget.construction_reservation();
            earlier.reserve(parent).unwrap();
            earlier.hand_over(&budget);
            {
                let _scope = budget.construction_scope();
                let result = lower_procedure_batch(
                    0..count as u32,
                    SemanticWork::default(),
                    &budget,
                    &cancel,
                    lower_one,
                )
                .unwrap();
                assert!(result.is_complete());
                let tracker = budget.lowering_memory().unwrap().lock().unwrap();
                assert_eq!(tracker.peak(), expected);
                assert_eq!(
                    tracker.held_parts_bytes(),
                    parent + backing + count * nested
                );
            }
            assert_eq!(memory.local_live_bytes(), parent);
        }
    }

    #[test]
    #[hardwon("#22647: a weighing refusal must unwind previously completed procedures")]
    fn weighing_refusal_releases_the_batch() {
        let cancel = CancellationToken::default();
        let probe = SemanticBudget::producer();
        let (part, work) = lower_one(0, &probe, &cancel).unwrap();
        let tracker = probe.lowering_memory().unwrap().lock().unwrap();
        let census = tracker.held_parts_bytes();
        let scratch = service::procedure_parts_weighing_scratch_bytes(&part) as usize;
        let active = tracker.peak().max(census + scratch);
        drop(tracker);
        let nested = service::procedure_parts_live_nested_bytes(&part);
        assert!(active >= nested && scratch > 0 && nested > 0);
        let backing_one = conservative_heap_bytes(size_of::<ProcedureSemanticsParts>());
        let backing_two = conservative_heap_bytes(2 * size_of::<ProcedureSemanticsParts>());

        // Shortfall growth overlaps the weighing scratch reservation and
        // unwinds cleanly if the combined peak exceeds the execution budget.
        let single = part.clone();
        let single_nested = service::procedure_parts_live_nested_bytes(&single);
        let single_scratch = service::procedure_parts_weighing_scratch_bytes(&single) as usize;
        assert!(single_nested > 0 && single_scratch > 0);
        let overlap_budget =
            ExecutionMemoryBudget::new(backing_one + single_nested + single_scratch - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(overlap_budget.clone());
        let mut calls = 0;
        let result = lower_procedure_batch(
            [single],
            SemanticWork::default(),
            &budget,
            &cancel,
            |item, _, _| {
                calls += 1;
                Ok((item, work))
            },
        );
        assert_eq!(calls, 1);
        match result {
            Err(SemanticProviderError::Memory(e)) => assert_eq!(e.attempted_bytes, single_nested),
            other => panic!("expected settlement memory refusal, got {other:?}"),
        }
        assert_eq!(overlap_budget.local_live_bytes(), 0);
        assert_eq!(
            budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .held_parts_bytes(),
            0
        );

        // Second item's weighing scratch refusal must release the first
        // settled procedure, second item's builder charge, and vector backing.
        let second_scratch = service::procedure_parts_weighing_scratch_bytes(&part) as usize;
        let mut second = Some(part);
        let second_budget =
            ExecutionMemoryBudget::new(backing_two + active + second_scratch - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(second_budget.clone());
        let mut calls = 0;
        let result = lower_procedure_batch(
            0..2,
            SemanticWork::default(),
            &budget,
            &cancel,
            |i, staged, cancel| {
                calls += 1;
                if i == 0 {
                    lower_one(0, staged, cancel)
                } else {
                    let mut hold = staged.construction_reservation();
                    hold.reserve(active - nested).unwrap();
                    hold.hand_over(staged);
                    Ok((second.take().unwrap(), work))
                }
            },
        );
        assert_eq!(calls, 2);
        match result {
            Err(SemanticProviderError::Memory(e)) => assert_eq!(e.attempted_bytes, second_scratch),
            other => panic!("expected weighing scratch memory refusal, got {other:?}"),
        }
        assert_eq!(second_budget.local_live_bytes(), 0);
        assert_eq!(
            budget
                .lowering_memory()
                .unwrap()
                .lock()
                .unwrap()
                .held_parts_bytes(),
            0
        );
    }
}

#[cfg(test)]
mod implicit_access_tests {
    use super::*;

    #[test]
    fn lowering_index_overflow_remains_a_typed_stop() {
        let result = lower_procedure_batch(
            [()],
            SemanticWork::default(),
            &SemanticBudget::default(),
            &CancellationToken::default(),
            |(), _, _| {
                lexical_capture_destination(true, usize::MAX, "test")?;
                unreachable!("the capture index must overflow")
            },
        );
        assert!(matches!(
            result,
            Err(SemanticProviderError::IndexOverflow(detail)) if detail.as_ref() == "lexical capture"
        ));
    }

    #[test]
    fn implicit_access_requires_memory_event_and_index_abort() {
        let point = ProgramPointId::try_from_index(0).unwrap();
        let mut record = ImplicitAccessRecord {
            point,
            ordinal: 0,
            requires_abort: false,
            abort: None,
        };
        let refused = CallControlDisposition::Refused(FootprintRefusal::UnclassifiedBranch);
        let none = brokk_bifrost_core::hash::HashSet::default();
        assert_eq!(record.disposition(&[], &none), refused);
        // Even a real memory event does not prove a bounds check was emitted.
        let source = SourceMappingId::try_from_index(0).unwrap();
        let evidence = EvidenceId::try_from_index(0).unwrap();
        let points = [crate::analyzer::semantic::ProgramPoint {
            id: point,
            block: crate::analyzer::semantic::BlockId::try_from_index(0).unwrap(),
            events: vec![SemanticEvent::new(
                SemanticEffect::MemoryStore {
                    kind: crate::analyzer::semantic::MemoryAccessKind::Index,
                    location: MemoryLocationId::try_from_index(0).unwrap(),
                    value: ValueId::try_from_index(0).unwrap(),
                },
                source,
                evidence,
            )]
            .into_boxed_slice(),
            source,
            evidence,
        }];
        assert_eq!(record.disposition(&points, &none), refused);
        record.requires_abort = true;
        assert_eq!(record.disposition(&points, &none), refused);
        // A normal edge to the recorded abort target is not the abort.
        let abort_point = ProgramPointId::try_from_index(1).unwrap();
        record.abort = Some((point, abort_point));
        let mut edge = crate::analyzer::semantic::ControlEdge {
            source_point: point,
            target_point: abort_point,
            kind: ControlEdgeKind::Normal,
            source,
            evidence,
        };
        assert_eq!(
            record.disposition(
                &points,
                &exceptional_edge_endpoints(std::slice::from_ref(&edge))
            ),
            refused
        );
        // The emitted exceptional edge completes the evidence.
        edge.kind = ControlEdgeKind::Exceptional;
        assert_eq!(
            record.disposition(
                &points,
                &exceptional_edge_endpoints(std::slice::from_ref(&edge))
            ),
            CallControlDisposition::Represented
        );
    }
}

#[cfg(test)]
mod compound_update_write_tests {
    use super::*;
    use crate::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, ProcedureKind,
        WorkspaceMountId, WorkspaceRelativePath,
    };
    use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;

    fn start<'a>(
        budget: &SemanticBudget,
        cancellation: &'a CancellationToken,
    ) -> ProcedureLoweringStart<'a> {
        let start = SourcePosition::new(0, 0, 0);
        let end = SourcePosition::new(1, 0, 1);
        let anchor = SourceAnchor::new(SourceSpan::new(start, end).expect("span"), 0);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "compound", anchor, 0)
                .expect("segment"),
        ])
        .expect("declaration");
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"compound-update-write-test"),
            WorkspaceRelativePath::new("fixture.ts").expect("path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::TypeScript),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        ProcedureLoweringSession::start(parts, budget, cancellation).expect("start")
    }

    fn point(start: &mut ProcedureLoweringStart<'_>) -> ProgramPointId {
        let metadata = start.session.metadata(start.entry).expect("entry metadata");
        start
            .session
            .add_point(&mut start.builder, metadata, Vec::new())
            .expect("point")
    }

    fn value(start: &mut ProcedureLoweringStart<'_>, at: ProgramPointId) -> ValueId {
        start
            .session
            .add_value(&mut start.builder, at, SemanticValueKind::Local)
            .expect("value")
    }

    fn points(
        start: ProcedureLoweringStart<'_>,
        cancellation: &CancellationToken,
    ) -> ProcedureSemanticsParts {
        start
            .builder
            .finish_with_work(cancellation)
            .expect("finish")
            .0
    }

    #[test]
    fn binding_write_emits_assignment_and_distinct_flow_at_write() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let write = point(&mut start);
        let binding = value(&mut start, write);
        let value = value(&mut start, write);
        let flow = ValueFlowKind::Local;
        start
            .session
            .append_compound_update_write(
                &mut start.builder,
                write,
                CompoundAssignmentTarget::Binding {
                    value: binding,
                    flow,
                },
                value,
            )
            .expect("append write");
        let ir = points(start, &cancellation);
        assert_eq!(
            ir.points[write.index()]
                .events
                .iter()
                .map(|event| event.effect.clone())
                .collect::<Vec<_>>(),
            vec![
                SemanticEffect::Assignment {
                    target: binding,
                    value
                },
                SemanticEffect::ValueFlow {
                    kind: flow,
                    source: value,
                    target: binding
                },
            ]
        );
    }

    #[test]
    fn binding_write_omits_flow_when_value_is_binding() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let write = point(&mut start);
        let binding = value(&mut start, write);
        start
            .session
            .append_compound_update_write(
                &mut start.builder,
                write,
                CompoundAssignmentTarget::Binding {
                    value: binding,
                    flow: ValueFlowKind::Local,
                },
                binding,
            )
            .expect("append write");
        let ir = points(start, &cancellation);
        assert_eq!(
            ir.points[write.index()]
                .events
                .iter()
                .map(|event| event.effect.clone())
                .collect::<Vec<_>>(),
            vec![SemanticEffect::Assignment {
                target: binding,
                value: binding
            }]
        );
    }

    #[test]
    fn memory_write_emits_one_store_at_write() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let write = point(&mut start);
        let value = value(&mut start, write);
        let location = MemoryLocationId::try_from_index(0).expect("location");
        let kind = MemoryAccessKind::Index;
        start
            .session
            .append_compound_update_write(
                &mut start.builder,
                write,
                CompoundAssignmentTarget::Memory { location, kind },
                value,
            )
            .expect("append write");
        let ir = points(start, &cancellation);
        assert_eq!(
            ir.points[write.index()]
                .events
                .iter()
                .map(|event| event.effect.clone())
                .collect::<Vec<_>>()
                .as_slice(),
            &[SemanticEffect::MemoryStore {
                location,
                kind,
                value
            }]
        );
    }

    #[test]
    fn compound_assignment_computes_at_operation_and_writes_at_normal_continuation() {
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let operation = point(&mut start);
        let write = point(&mut start);
        let old = value(&mut start, operation);
        let right = value(&mut start, operation);
        let result = value(&mut start, operation);
        let binding = value(&mut start, operation);
        let update = CompoundAssignment {
            update: CompoundOperation {
                operation,
                write,
                old,
                right,
                result,
            },
            target: CompoundAssignmentTarget::Binding {
                value: binding,
                flow: ValueFlowKind::Local,
            },
        };
        let operators = [CompoundAssignmentOperator {
            compound: "+=",
            can_throw: |context: bool| context,
        }];
        let can_throw = start
            .session
            .append_compound_assignment(
                &mut start.builder,
                &operators,
                "+=",
                true,
                update,
                compute_language_defined_compound_assignment,
            )
            .expect("append compound assignment");
        assert!(can_throw);
        let ir = points(start, &cancellation);
        let operation_effects = ir.points[operation.index()]
            .events
            .iter()
            .map(|event| event.effect.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            operation_effects,
            vec![
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source: old,
                    target: result
                },
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::LanguageDefined,
                    source: right,
                    target: result
                },
            ]
        );
        assert_eq!(
            ir.points[write.index()]
                .events
                .iter()
                .map(|event| event.effect.clone())
                .collect::<Vec<_>>(),
            vec![
                SemanticEffect::Assignment {
                    target: binding,
                    value: result
                },
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local,
                    source: result,
                    target: binding
                },
            ]
        );
        assert!(ir.control_edges.iter().any(|edge| {
            edge.source_point == operation
                && edge.target_point == write
                && edge.kind == ControlEdgeKind::Normal
        }));
    }
    #[test]
    fn shell_command_records_gaps_and_schedules_parts_without_result_flows() {
        struct Hooks<'a> {
            session: ProcedureLoweringSession<'a>,
            terminal: ProgramPointId,
            result: ValueId,
            scheduled: Vec<u8>,
            next: Option<ControlTarget>,
        }
        impl<'a> ShellCommandHooks<'a> for Hooks<'a> {
            type Part = u8;
            type Error = ProcedureLoweringError;
            fn session(&mut self) -> &mut ProcedureLoweringSession<'a> {
                &mut self.session
            }
            fn terminal_point(
                &mut self,
                _: &mut ProcedureCfgBuilder,
            ) -> Result<ProgramPointId, Self::Error> {
                Ok(self.terminal)
            }
            fn result_value(
                &mut self,
                _: &mut ProcedureCfgBuilder,
            ) -> Result<ValueId, Self::Error> {
                Ok(self.result)
            }
            fn gap_details(&self) -> ShellCommandGapDetails {
                ShellCommandGapDetails {
                    call_kind: SemanticGapKind::Unsupported,
                    call_detail: "call",
                    exception_detail: "exception",
                    value_detail: "output",
                }
            }
            fn schedule_parts(
                &mut self,
                _: &mut ProcedureCfgBuilder,
                _: ProgramPointId,
                parts: &[u8],
                next: ControlTarget,
            ) -> Result<(), Self::Error> {
                self.scheduled.extend_from_slice(parts);
                self.next = Some(next);
                Ok(())
            }
        }
        let budget = SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let mut start = start(&budget, &cancellation);
        let terminal = point(&mut start);
        let next = point(&mut start);
        let result = value(&mut start, terminal);
        let mut hooks = Hooks {
            session: start.session,
            terminal,
            result,
            scheduled: Vec::new(),
            next: None,
        };
        lower_shell_command_expression(
            &mut hooks,
            &mut start.builder,
            start.entry,
            ControlTarget::normal(next),
            &[1, 2, 3],
        )
        .unwrap();
        assert_eq!(hooks.scheduled, [1, 2, 3]);
        let scheduled_target = hooks.next.unwrap();
        assert_eq!(scheduled_target.point, terminal);
        assert_eq!(scheduled_target.kind, ControlEdgeKind::Normal);
        let ir = start.builder.finish_with_work(&cancellation).unwrap().0;
        assert_eq!(
            ir.gaps
                .iter()
                .map(|gap| (gap.subject, gap.capability, gap.kind, gap.detail.as_ref()))
                .collect::<Vec<_>>(),
            vec![
                (
                    SemanticGapSubject::Point,
                    SemanticCapability::Calls,
                    SemanticGapKind::Unsupported,
                    "call"
                ),
                (
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unknown,
                    "exception"
                ),
                (
                    SemanticGapSubject::Value(result),
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "output"
                ),
            ]
        );
        assert!(
            ir.control_edges
                .iter()
                .any(|edge| edge.source_point == terminal
                    && edge.target_point == next
                    && edge.kind == ControlEdgeKind::Normal)
        );
        assert!(ir.points.iter().flat_map(|point| &point.events).all(|event| !matches!(event.effect, SemanticEffect::ValueFlow { target, .. } if target == result)));
    }
}

/// Dispatch for a structurally identified constructor-chaining call.
#[doc(hidden)]
pub fn constructor_chaining_dispatch() -> CallTargetDispatch {
    CallTargetDispatch::Special
}
