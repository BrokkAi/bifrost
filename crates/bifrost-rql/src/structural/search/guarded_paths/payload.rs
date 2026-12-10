//! Path-sensitive exit payload facts for contract cases.
//!
//! This index retains every producer, including producers whose operation is
//! opaque. Dropping opaque producers before selecting a path would turn an
//! ambiguous value into a false proof.

use super::analysis::ProcedureAnalysis;
use super::events::exact_chain;
use super::*;
use crate::analyzer::semantic::{
    CallSiteId, MemoryLocationId, ProgramPointId, SemanticEffect, SemanticValueKind,
    SourceMappingKind, TransferKind, ValueFlowKind, ValueId,
};
use brokk_bifrost_analysis::analyzer::i_analyzer::{RustStdReturnType, RustStdVariant};
use brokk_bifrost_rql_api::structural::results::{
    ContractConstructor, ContractConstructorIdentity, ContractConstructorVariant,
    ContractErrorConversion, ContractErrorOrigin, ContractErrorOriginKind, ContractOperand,
    ContractOperandFlow, ContractOperandLeaf, ContractOperandOpenReason, ContractOperandProjection,
    ContractOutcome,
};

#[derive(Clone, Copy, Debug)]
pub(super) enum ProducerKind {
    Flow {
        source: ValueId,
        kind: ValueFlowKind,
    },
    Assignment {
        source: ValueId,
    },
    Call {
        site: CallSiteId,
    },
    Field {
        location: MemoryLocationId,
    },
    Other,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Producer {
    pub(super) point: ProgramPointId,
    pub(super) effect: usize,
    pub(super) kind: ProducerKind,
}

pub(super) struct PayloadIndex {
    pub(super) producers: HashMap<ValueId, Vec<Producer>>,
    pub(super) slice_points: HashSet<ProgramPointId>,
    predicates: HashMap<CallSiteId, Vec<PredicateOperand>>,
    /// Every non-synthetic value whose exact source mapping is `span`, grouped
    /// by that span. Both assertion predicates and `?` operands select a value
    /// by exact syntax range.
    values_by_span: HashMap<std::ops::Range<usize>, Vec<ValueId>>,
}

#[derive(Clone)]
struct PredicateOperand {
    value: Option<ValueId>,
    span: Option<std::ops::Range<usize>>,
}

pub(super) struct PayloadContext {
    pub(super) index: PayloadIndex,
    pub(super) identities: std::rc::Rc<super::identities::FileIdentities>,
    pub(super) return_type: ReturnType,
    pub(super) seed_opens: Vec<(GuardedPathOpenKind, String, std::ops::Range<usize>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReturnType {
    Unit,
    NonUnit,
    StdResult,
    StdOption,
    Unknown,
}

#[derive(Clone)]
pub(super) struct ExitPayload {
    pub(super) outcome: Option<ContractOutcome>,
    pub(super) origin: ContractErrorOrigin,
    pub(super) operands: Vec<ContractOperand>,
    pub(super) variant: Option<RustStdVariant>,
    pub(super) return_type: ReturnType,
}

impl ExitPayload {
    pub(super) fn retained_bytes(&self) -> usize {
        256 + self.outcome.as_ref().map_or(0, |outcome| {
            outcome.written.len() + outcome.operands.capacity() * 4
        }) + self
            .operands
            .iter()
            .map(|operand| {
                384 + operand.written.len()
                    + operand.file.as_ref().map_or(0, String::len)
                    + operand.base_binding.as_ref().map_or(0, String::len)
                    + operand.field_name.as_ref().map_or(0, String::len)
                    + operand
                        .reaching_defs
                        .iter()
                        .map(|definition| {
                            192 + definition.snippet.as_ref().map_or(0, String::len)
                                + definition.origin_kind.len()
                        })
                        .sum::<usize>()
            })
            .sum::<usize>()
    }
}

impl PayloadContext {
    pub(super) fn new(
        analysis: &ProcedureAnalysis<'_>,
        identities: std::rc::Rc<super::identities::FileIdentities>,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        let return_type = analysis
            .syntax
            .as_ref()
            .and_then(|syntax| {
                let span = analysis.procedure.byte_span();
                let mut node = syntax
                    .tree()
                    .root_node()
                    .descendant_for_byte_range(span.start, span.end)?;
                while !matches!(node.kind(), "function_item" | "function_signature_item") {
                    if matches!(node.kind(), "closure_expression" | "async_block") {
                        return None;
                    }
                    node = node.parent()?;
                }
                Some(match node.child_by_field_name("return_type") {
                    None => ReturnType::Unit,
                    Some(ty)
                        if ty.kind() == "unit_type"
                            || (ty.kind() == "tuple_type" && ty.named_child_count() == 0) =>
                    {
                        ReturnType::Unit
                    }
                    Some(ty)
                        if matches!(
                            ty.kind(),
                            "reference_type"
                                | "tuple_type"
                                | "array_type"
                                | "pointer_type"
                                | "function_type"
                                | "never_type"
                                | "primitive_type"
                        ) =>
                    {
                        ReturnType::NonUnit
                    }
                    Some(ty) => match identities.return_type(&ty.byte_range()) {
                        RustStdReturnType::StdResult => ReturnType::StdResult,
                        RustStdReturnType::StdOption => ReturnType::StdOption,
                        RustStdReturnType::NonAliasNominal => ReturnType::NonUnit,
                        RustStdReturnType::Unknown => ReturnType::Unknown,
                    },
                })
            })
            .unwrap_or(ReturnType::Unknown);
        let seed_opens = seed_opens(analysis, &identities, cancellation)?;
        Some(Self {
            index: PayloadIndex::new(analysis, cancellation)?,
            identities,
            return_type,
            seed_opens,
        })
    }
}

/// These standard macro identities may avoid a hidden-exit open only after
/// their operands have also passed the structured syntax check below.
const HIDDEN_EXIT_EXEMPT_MACROS: &[&str] = &[
    "format",
    "format_args",
    "print",
    "println",
    "eprint",
    "eprintln",
    "write",
    "writeln",
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "matches",
    "vec",
    "dbg",
    "concat",
    "stringify",
    "line",
    "column",
    "file",
    "module_path",
    "cfg",
    "env",
    "option_env",
];

fn seed_opens(
    analysis: &ProcedureAnalysis<'_>,
    identities: &super::identities::FileIdentities,
    cancellation: &CancellationToken,
) -> Option<Vec<(GuardedPathOpenKind, String, std::ops::Range<usize>)>> {
    use brokk_bifrost_rust::macro_matcher::{
        StandardMacroIdentity, StandardMacroOwner, parse_macro_operands,
    };
    let Some(syntax) = &analysis.syntax else {
        return Some(Vec::new());
    };
    let span = analysis.procedure.byte_span();
    let Some(mut function) = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return Some(vec![(
            GuardedPathOpenKind::HiddenExitOpen,
            "the exit set may be incomplete: procedure syntax could not be located".to_owned(),
            span,
        )]);
    };
    while !matches!(function.kind(), "function_item" | "function_signature_item") {
        if matches!(function.kind(), "closure_expression" | "async_block") {
            return Some(vec![(
                GuardedPathOpenKind::HiddenExitOpen,
                "the exit set may be incomplete: nested procedure body is not classified"
                    .to_owned(),
                function.byte_range(),
            )]);
        }
        let Some(parent) = function.parent() else {
            return Some(vec![(
                GuardedPathOpenKind::HiddenExitOpen,
                "the exit set may be incomplete: procedure syntax has no callable owner".to_owned(),
                span,
            )]);
        };
        function = parent;
    }
    let mut result = Vec::new();
    let mut cursor = function.walk();
    if function.named_children(&mut cursor).any(|node| {
        node.kind() == "function_modifiers" && {
            let mut cursor = node.walk();
            node.children(&mut cursor)
                .any(|child| child.kind() == "async")
        }
    }) {
        result.push((
            GuardedPathOpenKind::AsyncBodyFlowOpen,
            "async exits describe the future body".to_owned(),
            function.byte_range(),
        ));
    }
    let Some(body) = function.child_by_field_name("body") else {
        result.push((
            GuardedPathOpenKind::HiddenExitOpen,
            "the exit set may be incomplete: callable body is unavailable".to_owned(),
            function.byte_range(),
        ));
        return Some(result);
    };
    let source = analysis.procedure.source_text();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if cancellation.is_cancelled() {
            return None;
        }
        match node.kind() {
            "closure_expression" | "function_item" | "async_block" => continue,
            "try_block" | "const_block" => {
                let reason = if node.kind() == "try_block" {
                    "try_block_unlowered"
                } else {
                    "const_block_unlowered"
                };
                result.push((
                    GuardedPathOpenKind::HiddenExitOpen,
                    format!("the exit set may be incomplete: {reason}"),
                    node.byte_range(),
                ));
                continue;
            }
            "macro_invocation" => {
                let identity = identities.macro_identity(&node.byte_range());
                let reason = match &identity {
                    StandardMacroIdentity::Standard {
                        owner:
                            StandardMacroOwner::Std
                            | StandardMacroOwner::Core
                            | StandardMacroOwner::Alloc,
                        member,
                    } if HIDDEN_EXIT_EXEMPT_MACROS.contains(&member.as_str()) => {
                        let raise_family = matches!(
                            member.as_str(),
                            "panic"
                                | "unreachable"
                                | "todo"
                                | "unimplemented"
                                | "assert"
                                | "assert_eq"
                                | "assert_ne"
                                | "debug_assert"
                                | "debug_assert_eq"
                                | "debug_assert_ne"
                        );
                        let has_raise = !raise_family
                            || analysis.events.iter().any(|event| {
                                event.kind == GuardedPathEventKind::Raise
                                    && analysis.span_of(event.source) == node.byte_range()
                            });
                        if !has_raise {
                            Some("raise_event_missing")
                        } else if let Some(operands) = parse_macro_operands(node, source) {
                            let mut reason = None;
                            for operand in &operands {
                                let mut pending = vec![operand.node()];
                                while let Some(node) = pending.pop() {
                                    if cancellation.is_cancelled() {
                                        return None;
                                    }
                                    reason = match node.kind() {
                                        "try_expression" => Some("contains_try"),
                                        "return_expression" => Some("contains_return"),
                                        "break_expression" => Some("contains_break"),
                                        "continue_expression" => Some("contains_continue"),
                                        "await_expression" => Some("contains_await"),
                                        "call_expression" => Some("contains_call"),
                                        "macro_invocation" => Some("contains_macro"),
                                        _ => None,
                                    };
                                    if reason.is_some() {
                                        break;
                                    }
                                    let mut cursor = node.walk();
                                    pending.extend(node.named_children(&mut cursor));
                                }
                                if reason.is_some() {
                                    break;
                                }
                            }
                            reason
                        } else {
                            Some("operands_unparsed")
                        }
                    }
                    StandardMacroIdentity::Standard { .. } => Some("not_exempt"),
                    _ => Some("not_standard"),
                };
                if let Some(reason) = reason {
                    let written = node
                        .child_by_field_name("macro")
                        .map(|path| super::events::node_text(source, path))
                        .unwrap_or("<macro>");
                    result.push((GuardedPathOpenKind::HiddenExitOpen, format!("the exit set may be incomplete: {written}! at {:?}, {identity:?}: {reason}", node.byte_range()), node.byte_range()));
                }
                continue;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    result.sort_by_key(|(_, _, span)| (span.start, span.end));
    Some(result)
}

impl PayloadIndex {
    pub(super) fn new(
        analysis: &ProcedureAnalysis<'_>,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        let sem = analysis.sem;
        let mut producers: HashMap<ValueId, Vec<Producer>> = HashMap::default();
        let mut pending = Vec::new();
        for point in sem.points() {
            if cancellation.is_cancelled() {
                return None;
            }
            for (effect, event) in point.events.iter().enumerate() {
                if cancellation.is_cancelled() {
                    return None;
                }
                let producer = |kind| Producer {
                    point: point.id,
                    effect,
                    kind,
                };
                match event.effect {
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } => producers
                        .entry(target)
                        .or_default()
                        .push(producer(ProducerKind::Flow { source, kind })),
                    SemanticEffect::Assignment { target, value } => producers
                        .entry(target)
                        .or_default()
                        .push(producer(ProducerKind::Assignment { source: value })),
                    SemanticEffect::MemoryLoad {
                        result, location, ..
                    } => producers
                        .entry(result)
                        .or_default()
                        .push(producer(ProducerKind::Field { location })),
                    SemanticEffect::CallableCreation { result, .. }
                    | SemanticEffect::CallableReference { result, .. } => producers
                        .entry(result)
                        .or_default()
                        .push(producer(ProducerKind::Other)),
                    SemanticEffect::Invoke { call_site } => {
                        if let Some(call) = sem.call_site(call_site) {
                            for result in call
                                .result
                                .into_iter()
                                .chain(call.normal_results.iter().copied())
                            {
                                producers
                                    .entry(result)
                                    .or_default()
                                    .push(producer(ProducerKind::Call { site: call_site }));
                            }
                        }
                    }
                    SemanticEffect::ProcedureReturn { value } | SemanticEffect::Throw { value } => {
                        pending.extend(value);
                    }
                    _ => {}
                }
            }
        }
        // Assertion runtime call slots are formatting arguments, not source
        // predicates (crates/bifrost-rust/src/format_args.rs:154-169).
        let unavailable: HashSet<_> = sem
            .gaps()
            .iter()
            .filter_map(|gap| {
                use crate::analyzer::semantic::{
                    SemanticCapability, SemanticGapKind, SemanticGapSubject,
                };
                match (gap.subject, gap.capability, gap.kind) {
                    (
                        SemanticGapSubject::Value(value),
                        SemanticCapability::Values,
                        SemanticGapKind::Unsupported,
                    ) => Some(value),
                    _ => None,
                }
            })
            .collect();
        let mut values_by_span: HashMap<std::ops::Range<usize>, Vec<ValueId>> = HashMap::default();
        for value in sem.values() {
            if cancellation.is_cancelled() {
                return None;
            }
            if !unavailable.contains(&value.id)
                && !matches!(
                    value.kind,
                    SemanticValueKind::Address
                        | SemanticValueKind::Return
                        | SemanticValueKind::Exception
                )
                && sem
                    .source_mapping(value.source)
                    .is_some_and(|m| m.kind == SourceMappingKind::Exact)
            {
                values_by_span
                    .entry(analysis.span_of(value.source))
                    .or_default()
                    .push(value.id);
            }
        }
        let mut predicates = HashMap::default();
        for event in &analysis.events {
            if cancellation.is_cancelled() {
                return None;
            }
            let Some(origin) = event.exit_or_panic_origin.as_deref() else {
                continue;
            };
            if event.kind != GuardedPathEventKind::Raise || !origin.contains("assert") {
                continue;
            }
            let Some(site) = event.call_site else {
                continue;
            };
            let count = if origin.contains("assert_eq!") || origin.contains("assert_ne!") {
                2
            } else {
                1
            };
            let operands = analysis.syntax.as_ref().and_then(|syntax| {
                exact_chain(syntax.tree(), &analysis.span_of(event.source))
                    .into_iter()
                    .find(|node| node.kind() == "macro_invocation")
                    .and_then(|node| {
                        brokk_bifrost_rust::macro_matcher::parse_macro_operands(
                            node,
                            analysis.procedure.source_text(),
                        )
                    })
            });
            let entries = (0..count)
                .map(|i| {
                    let span = operands
                        .as_ref()
                        .and_then(|operands| operands.get(i))
                        .map(|operand| operand.node().byte_range());
                    let value = span
                        .as_ref()
                        .and_then(|span| unique_value_at(&values_by_span, span));
                    pending.extend(value);
                    PredicateOperand { value, span }
                })
                .collect();
            predicates.insert(site, entries);
        }
        let mut seen = HashSet::default();
        let mut slice_points = HashSet::default();
        while let Some(value) = pending.pop() {
            if cancellation.is_cancelled() {
                return None;
            }
            if !seen.insert(value) {
                continue;
            }
            for producer in producers.get(&value).into_iter().flatten() {
                slice_points.insert(producer.point);
                match producer.kind {
                    ProducerKind::Flow {
                        source,
                        kind: ValueFlowKind::Return,
                    } => pending.push(source),
                    ProducerKind::Flow {
                        source,
                        kind: ValueFlowKind::Transfer(transfer),
                    } if matches!(
                        transfer.kind,
                        TransferKind::Copy
                            | TransferKind::AggregateCopy
                            | TransferKind::Move { .. }
                    ) =>
                    {
                        pending.push(source)
                    }
                    ProducerKind::Flow {
                        source,
                        kind: ValueFlowKind::Local,
                    }
                    | ProducerKind::Assignment { source }
                        if identity_syntax(analysis, value) =>
                    {
                        pending.push(source)
                    }
                    ProducerKind::Call { site } => {
                        if let Some(call) = sem.call_site(site) {
                            pending.extend(call.arguments.iter().map(|argument| argument.value));
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(Self {
            producers,
            slice_points,
            predicates,
            values_by_span,
        })
    }
}

/// The unique non-synthetic semantic value mapped to exactly `span`.
///
/// More than one value on one range is not a proof, and neither is none.
fn unique_value_at(
    values_by_span: &HashMap<std::ops::Range<usize>, Vec<ValueId>>,
    span: &std::ops::Range<usize>,
) -> Option<ValueId> {
    match values_by_span.get(span)?.as_slice() {
        [value] => Some(*value),
        _ => None,
    }
}

/// An assignment is transparent only when its target is a syntax form that
/// can carry a value unchanged; operators and aggregates are not copies.
fn identity_syntax(analysis: &ProcedureAnalysis<'_>, value: ValueId) -> bool {
    let Some(syntax) = &analysis.syntax else {
        return false;
    };
    let Some(value) = analysis.sem.value(value) else {
        return false;
    };
    exact_chain(syntax.tree(), &analysis.span_of(value.source))
        .iter()
        .any(|node| {
            matches!(
                node.kind(),
                "identifier"
                    | "self"
                    | "parenthesized_expression"
                    | "block"
                    | "if_expression"
                    | "match_expression"
                    | "try_expression"
                    | "return_expression"
            )
        })
}

/// The strength and final-pass position of one possible producer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Position {
    pub(super) index: usize,
    pub(super) must: bool,
    pub(super) loop_carried: bool,
}

pub(super) fn last_region_position(
    region_of: &[Option<usize>],
    points: &[ProgramPointId],
    use_index: usize,
    region: usize,
) -> Option<usize> {
    points[..=use_index]
        .iter()
        .rposition(|point| region_of[point.index()] == Some(region))
}

fn position(
    builder: &super::traverse::RowBuilder<'_, '_>,
    path: &super::traverse::LocalPath<'_>,
    point: ProgramPointId,
    use_index: usize,
) -> Option<Position> {
    if let Some(index) = path.points[..=use_index]
        .iter()
        .rposition(|candidate| *candidate == point)
    {
        return Some(Position {
            index,
            must: true,
            loop_carried: false,
        });
    }
    let mut possible = Vec::new();
    for branch in path.collapsed_branches {
        if builder
            .collapsed_interior(*branch)
            .is_some_and(|interior| interior.contains(&point))
            && let Some(index) = path.points[..=use_index]
                .iter()
                .rposition(|candidate| candidate == branch)
        {
            possible.push(Position {
                index,
                must: false,
                loop_carried: false,
            });
        }
    }
    for fold in path.folds {
        if fold.branch_index <= use_index && builder.fold_interior(fold).contains(&point) {
            possible.push(Position {
                index: fold.branch_index,
                must: false,
                loop_carried: false,
            });
        }
    }
    if let Some(region) = builder.analysis.region_of[point.index()]
        && let Some(index) =
            last_region_position(&builder.analysis.region_of, path.points, use_index, region)
    {
        possible.push(Position {
            index,
            must: false,
            loop_carried: true,
        });
    }
    possible
        .into_iter()
        .max_by_key(|position| (position.index, position.loop_carried))
}

/// Select all alternatives up to and including the last must definition.
/// The use's own point contributes only effects earlier than that use.
fn select_producers<'a>(
    builder: &super::traverse::RowBuilder<'_, '_>,
    path: &super::traverse::LocalPath<'_>,
    use_point: ProgramPointId,
    use_effect: usize,
    candidates: &'a [Producer],
) -> Vec<(&'a Producer, Position)> {
    let Some(use_index) = path.points.iter().rposition(|point| *point == use_point) else {
        return Vec::new();
    };
    let positioned: Vec<_> = candidates
        .iter()
        .filter_map(|producer| {
            if producer.point == use_point && producer.effect >= use_effect {
                return None;
            }
            position(builder, path, producer.point, use_index).map(|at| (producer, at))
        })
        .collect();
    keep_positions(positioned)
}

pub(super) fn keep_positions(
    mut positioned: Vec<(&Producer, Position)>,
) -> Vec<(&Producer, Position)> {
    positioned.sort_by_key(|(producer, at)| {
        (
            std::cmp::Reverse(at.index),
            std::cmp::Reverse(producer.effect),
        )
    });
    let stop = positioned
        .iter()
        .find(|(_, at)| at.must)
        .map(|(_, at)| at.index);
    positioned
        .into_iter()
        .filter(|(_, at)| stop.is_none_or(|stop| at.index >= stop))
        .collect()
}

struct Resolved {
    value: ValueId,
    leaf: ContractOperandLeaf,
    reason: Option<ContractOperandOpenReason>,
    projection: ContractOperandProjection,
    formal_index: Option<u32>,
    base_binding: Option<String>,
    field_name: Option<String>,
    field_source: Option<crate::analyzer::semantic::SourceMappingId>,
    call: Option<CallSiteId>,
    variant: Option<RustStdVariant>,
    definitions: Vec<GuardedPathReachingDef>,
}

/// A field chain is proven only when each intermediate load is gap-free and
/// its only producers describe the same field read, ending at a binding.
fn field_base(
    analysis: &ProcedureAnalysis<'_>,
    context: &PayloadContext,
    mut base: ValueId,
) -> Option<ValueId> {
    use crate::analyzer::semantic::MemoryLocationKind;
    let mut visited = HashSet::default();
    while !super::analysis::is_binding(analysis.sem, base) {
        if !visited.insert(base) {
            return None;
        }
        let producers = context.index.producers.get(&base)?;
        if producers.len() != 1 {
            return None;
        }
        if let ProducerKind::Flow {
            source,
            kind: ValueFlowKind::Parameter | ValueFlowKind::Receiver,
        } = producers[0].kind
            && analysis.sem.value(source).is_some_and(|value| {
                matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
                )
            })
        {
            base = source;
            continue;
        }
        let mut location = None;
        for producer in producers {
            let current = match producer.kind {
                ProducerKind::Field { location }
                | ProducerKind::Flow {
                    kind: ValueFlowKind::MemoryLoad { location },
                    ..
                } => location,
                _ => return None,
            };
            if location.is_some_and(|old| old != current)
                || analysis
                    .sem
                    .point(producer.point)?
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Gap { .. }))
            {
                return None;
            }
            location = Some(current);
        }
        let MemoryLocationKind::Field { base: next, .. } =
            &analysis.sem.memory_location(location?)?.kind
        else {
            return None;
        };
        base = *next;
    }
    Some(base)
}

fn pattern_binding(analysis: &ProcedureAnalysis<'_>, value: ValueId) -> bool {
    let Some(syntax) = &analysis.syntax else {
        return false;
    };
    let Some(value) = analysis.sem.value(value) else {
        return false;
    };
    let span = analysis.span_of(value.source);
    let Some(mut node) = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return false;
    };
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "let_declaration" | "parameter" => {
                return parent
                    .child_by_field_name("pattern")
                    .is_some_and(|pattern| pattern.kind() != "identifier");
            }
            "match_pattern"
            | "tuple_pattern"
            | "tuple_struct_pattern"
            | "struct_pattern"
            | "slice_pattern"
            | "let_condition"
            | "match_arm"
            | "for_expression"
            | "if_let_expression"
            | "while_let_expression" => {
                return true;
            }
            "function_item" | "block" => return false,
            _ => node = parent,
        }
    }
    false
}

fn immutable_receiver(analysis: &ProcedureAnalysis<'_>, value: ValueId) -> bool {
    use crate::analyzer::semantic::{ReceiverMode, SemanticValueKind};
    let Some(row) = analysis.sem.value(value) else {
        return false;
    };
    let SemanticValueKind::Receiver { mode, .. } = &row.kind else {
        return false;
    };
    if matches!(mode, ReceiverMode::MutableBorrow | ReceiverMode::Unknown) {
        return false;
    }
    let Some(syntax) = &analysis.syntax else {
        return false;
    };
    exact_chain(syntax.tree(), &analysis.span_of(row.source))
        .iter()
        .find(|node| node.kind() == "self_parameter")
        .is_some_and(|node| {
            let mut cursor = node.walk();
            !node
                .children(&mut cursor)
                .any(|child| matches!(child.kind(), "mutable_specifier" | "mut_pattern" | "mut"))
        })
}

fn reaching_definitions(
    builder: &super::traverse::RowBuilder<'_, '_>,
    binding: ValueId,
    point: ProgramPointId,
    effect: usize,
) -> Vec<GuardedPathReachingDef> {
    let analysis = builder.analysis;
    let same_point = analysis.sem.point(point).and_then(|point| {
        point.events[..effect.min(point.events.len())].iter().rev().find(|event| {
            matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == binding)
        })
    });
    let definitions: Vec<_> = if let Some(event) = same_point {
        let SemanticEffect::Assignment { value, .. } = event.effect else {
            unreachable!("selected assignment")
        };
        vec![
            analysis
                .definitions
                .iter()
                .rev()
                .find(|definition| {
                    definition.binding == binding
                        && definition.point == point
                        && definition.source == event.source
                        && definition.value == Some(value)
                })
                .expect("a live binding assignment has an indexed definition"),
        ]
    } else {
        analysis.reaching_definitions_at(point, binding)
    };
    definitions
        .into_iter()
        .map(|definition| {
            let span = analysis.span_of(definition.source);
            GuardedPathReachingDef {
                file: Some(builder.path_string()),
                range: Some(builder.range_of(&span)),
                value_version: None,
                origin_kind: definition.origin_kind.to_owned(),
                snippet: analysis
                    .text_of(definition.source)
                    .map(super::traverse::clip),
            }
        })
        .collect()
}

fn resolve(
    builder: &super::traverse::RowBuilder<'_, '_>,
    context: &PayloadContext,
    path: &super::traverse::LocalPath<'_>,
    mut value: ValueId,
    mut point: ProgramPointId,
    mut effect: usize,
    residual: bool,
) -> Resolved {
    use crate::analyzer::semantic::SemanticValueKind;
    let analysis = builder.analysis;
    let sem = analysis.sem;
    let mut projection = ContractOperandProjection::None;
    let mut visited = HashSet::default();
    loop {
        let mut result = Resolved {
            value,
            leaf: ContractOperandLeaf::Opaque,
            reason: Some(ContractOperandOpenReason::OpaqueProducer),
            projection,
            formal_index: None,
            base_binding: None,
            field_name: None,
            field_source: None,
            call: None,
            variant: None,
            definitions: Vec::new(),
        };
        if builder.cancelled() {
            return result;
        }
        if !visited.insert((value, point, effect)) {
            return result;
        }
        let Some(row) = sem.value(value) else {
            return result;
        };
        let chain = analysis
            .syntax
            .as_ref()
            .map(|syntax| exact_chain(syntax.tree(), &analysis.span_of(row.source)))
            .unwrap_or_default();
        if chain.iter().any(|node| node.kind() == "macro_invocation") {
            result.reason = Some(ContractOperandOpenReason::MacroValue);
            return result;
        }
        if chain.iter().any(|node| node.kind() == "struct_expression") {
            result.reason = Some(ContractOperandOpenReason::AggregateLiteral);
            return result;
        }
        if let Some(node) = chain
            .iter()
            .find(|node| matches!(node.kind(), "identifier" | "scoped_identifier"))
            && let Some(variant @ RustStdVariant::None) =
                context.identities.constructor(&node.byte_range())
        {
            result.leaf = ContractOperandLeaf::Constructed;
            result.reason = None;
            result.variant = Some(variant);
            return result;
        }
        match &row.kind {
            SemanticValueKind::Null
            | SemanticValueKind::Boolean(_)
            | SemanticValueKind::UnsignedInteger(_)
            | SemanticValueKind::SignedInteger(_)
            | SemanticValueKind::FloatingPoint { .. }
            | SemanticValueKind::Constant
            | SemanticValueKind::ConstantString(_) => {
                result.leaf = ContractOperandLeaf::Literal;
                result.reason = None;
                return result;
            }
            SemanticValueKind::Parameter { ordinal, .. } => {
                result.leaf = ContractOperandLeaf::Parameter;
                result.formal_index = Some(*ordinal);
                result.reason = (!analysis.binding_is_immutable(value))
                    .then_some(ContractOperandOpenReason::MutableBinding);
                if result.reason.is_some() {
                    result.definitions = reaching_definitions(builder, value, point, effect);
                }
                return result;
            }
            SemanticValueKind::Receiver { .. } => {
                result.leaf = ContractOperandLeaf::Receiver;
                result.reason = (!immutable_receiver(analysis, value))
                    .then_some(ContractOperandOpenReason::MutableBinding);
                if result.reason.is_some() {
                    result.definitions = reaching_definitions(builder, value, point, effect);
                }
                return result;
            }
            SemanticValueKind::AwaitResult => {
                result.reason = Some(ContractOperandOpenReason::Await);
                return result;
            }
            SemanticValueKind::Callable => {
                result.reason = Some(ContractOperandOpenReason::Closure);
                return result;
            }
            _ => {}
        }
        if matches!(row.kind, SemanticValueKind::Local) && !analysis.binding_is_immutable(value) {
            result.leaf = ContractOperandLeaf::Binding;
            result.reason = Some(if pattern_binding(analysis, value) {
                ContractOperandOpenReason::PatternBinder
            } else {
                ContractOperandOpenReason::MutableBinding
            });
            result.definitions = reaching_definitions(builder, value, point, effect);
            return result;
        }
        if matches!(row.kind, SemanticValueKind::Local) && analysis.reaching.is_none() {
            result.leaf = ContractOperandLeaf::Binding;
            result.reason = Some(ContractOperandOpenReason::ReachingUnavailable);
            return result;
        }
        let mut candidates = context
            .index
            .producers
            .get(&value)
            .cloned()
            .unwrap_or_default();
        if matches!(row.kind, SemanticValueKind::Local) {
            let latest_local = candidates
                .iter()
                .filter(|candidate| {
                    candidate.point == point
                        && candidate.effect < effect
                        && matches!(candidate.kind, ProducerKind::Assignment { .. })
                })
                .map(|candidate| candidate.effect)
                .max();
            if let Some(latest) = latest_local {
                candidates.retain(|candidate| {
                    candidate.point == point
                        && candidate.effect >= latest
                        && candidate.effect < effect
                });
            } else {
                let reaching = analysis.reaching_definitions_at(point, value);
                candidates.retain(|candidate| {
                    reaching
                        .iter()
                        .any(|definition| definition.point == candidate.point)
                });
            }
        }
        let selected = select_producers(builder, path, point, effect, &candidates);
        if selected.is_empty() {
            return result;
        }
        let loop_carried = selected.iter().any(|(_, position)| position.loop_carried);
        let first_point = selected[0].0.point;
        let one_point = selected
            .iter()
            .all(|(candidate, _)| candidate.point == first_point);
        if !one_point || loop_carried || selected.iter().any(|(_, position)| !position.must) {
            result.leaf = ContractOperandLeaf::Binding;
            result.reason = Some(if loop_carried {
                ContractOperandOpenReason::LoopCarried
            } else {
                ContractOperandOpenReason::AlternativeDefinitions
            });
            result.definitions = selected
                .iter()
                .map(|(candidate, _)| {
                    let event = &sem.point(candidate.point).expect("producer point").events
                        [candidate.effect];
                    let span = analysis.span_of(event.source);
                    GuardedPathReachingDef {
                        file: Some(builder.path_string()),
                        range: Some(builder.range_of(&span)),
                        value_version: None,
                        origin_kind: event.effect.label().to_owned(),
                        snippet: analysis.text_of(event.source).map(super::traverse::clip),
                    }
                })
                .collect();
            return result;
        }
        let producer = if selected.len() == 1 {
            selected[0].0
        } else {
            // append_assignment_value_flow (semantic/lowering.rs:3700-3723)
            // publishes one operation as adjacent Assignment and ValueFlow
            // effects. Only its identity-preserving kinds are a single hop.
            let flow = selected.iter().find(|(producer, _)| {
                matches!(
                    producer.kind,
                    ProducerKind::Flow {
                        kind: ValueFlowKind::Local,
                        ..
                    }
                ) || matches!(producer.kind, ProducerKind::Flow {
                    kind: ValueFlowKind::Transfer(transfer), ..
                } if matches!(transfer.kind, TransferKind::Copy | TransferKind::AggregateCopy | TransferKind::Move { .. }))
            });
            let assignment = selected
                .iter()
                .find(|(producer, _)| matches!(producer.kind, ProducerKind::Assignment { .. }));
            match (flow, assignment) {
                (Some((flow, _)), Some((assignment, _)))
                    if selected.len() == 2
                        && flow.effect == assignment.effect + 1
                        && identity_syntax(analysis, value)
                        && matches!((flow.kind, assignment.kind), (ProducerKind::Flow { source: a, .. }, ProducerKind::Assignment { source: b }) if a == b) =>
                {
                    *flow
                }
                _ => {
                    result.reason = Some(ContractOperandOpenReason::Operator);
                    return result;
                }
            }
        };
        match producer.kind {
            ProducerKind::Call { site } => {
                let call = sem.call_site(site).expect("producer call exists");
                let variant = analysis.syntax.as_ref().and_then(|syntax| {
                    exact_chain(syntax.tree(), &analysis.span_of(call.source))
                        .into_iter()
                        .find(|node| node.kind() == "call_expression")
                        .and_then(|node| node.child_by_field_name("function"))
                        .map(brokk_bifrost_rust::structural::call_function_target)
                        .filter(|node| {
                            matches!(
                                node.kind(),
                                "identifier"
                                    | "scoped_identifier"
                                    | "type_identifier"
                                    | "scoped_type_identifier"
                            )
                        })
                        .and_then(|node| context.identities.constructor(&node.byte_range()))
                });
                result.call = Some(site);
                result.variant = variant;
                result.leaf = if variant.is_some() {
                    ContractOperandLeaf::Constructed
                } else {
                    ContractOperandLeaf::CallResult
                };
                result.reason = variant
                    .is_none()
                    .then_some(ContractOperandOpenReason::CallResultNotDescribed);
                return result;
            }
            ProducerKind::Flow {
                source,
                kind: ValueFlowKind::Return,
            } => {
                value = source;
                point = producer.point;
                effect = producer.effect;
            }
            ProducerKind::Flow {
                source,
                kind: ValueFlowKind::Transfer(transfer),
            } => match transfer.kind {
                TransferKind::Copy | TransferKind::AggregateCopy | TransferKind::Move { .. } => {
                    value = source;
                    point = producer.point;
                    effect = producer.effect;
                }
                TransferKind::Conversion { .. } | TransferKind::Boxing | TransferKind::Unboxing => {
                    result.reason = Some(ContractOperandOpenReason::Converted);
                    return result;
                }
            },
            ProducerKind::Flow {
                source,
                kind: ValueFlowKind::Local,
            }
            | ProducerKind::Assignment { source }
                if identity_syntax(analysis, value) =>
            {
                if !residual && chain.iter().any(|node| node.kind() == "try_expression") {
                    // One projection is all the row can state. A second `?`
                    // success hop would describe `x?` for a value that is `x??`.
                    if projection == ContractOperandProjection::TrySuccess {
                        result.reason = Some(ContractOperandOpenReason::NestedTrySuccess);
                        return result;
                    }
                    projection = ContractOperandProjection::TrySuccess;
                }
                value = source;
                point = producer.point;
                effect = producer.effect;
            }
            ProducerKind::Flow {
                source,
                kind: ValueFlowKind::Parameter,
            } => {
                // Rust emits formal reads as Parameter flows (rust/semantic.rs:13370-13410).
                // They identify a formal leaf; they are not general value hops.
                match sem.value(source).map(|value| &value.kind) {
                    Some(SemanticValueKind::Parameter { ordinal, .. }) => {
                        result.leaf = ContractOperandLeaf::Parameter;
                        result.formal_index = Some(*ordinal);
                        result.reason = (!analysis.binding_is_immutable(source))
                            .then_some(ContractOperandOpenReason::MutableBinding);
                        if result.reason.is_some() {
                            result.definitions = reaching_definitions(
                                builder,
                                source,
                                producer.point,
                                producer.effect,
                            );
                        }
                    }
                    Some(SemanticValueKind::Receiver { .. }) => {
                        result.leaf = ContractOperandLeaf::Receiver;
                        result.reason = (!immutable_receiver(analysis, source))
                            .then_some(ContractOperandOpenReason::MutableBinding);
                        if result.reason.is_some() {
                            result.definitions = reaching_definitions(
                                builder,
                                source,
                                producer.point,
                                producer.effect,
                            );
                        }
                    }
                    _ => {}
                }
                return result;
            }
            ProducerKind::Flow {
                source,
                kind: ValueFlowKind::Receiver,
            } => {
                result.leaf = ContractOperandLeaf::Receiver;
                result.reason = (!immutable_receiver(analysis, source))
                    .then_some(ContractOperandOpenReason::MutableBinding);
                if result.reason.is_some() {
                    result.definitions =
                        reaching_definitions(builder, source, producer.point, producer.effect);
                }
                return result;
            }
            ProducerKind::Field { location }
            | ProducerKind::Flow {
                kind: ValueFlowKind::MemoryLoad { location },
                ..
            } => {
                use crate::analyzer::semantic::MemoryLocationKind;
                let Some(location) = sem.memory_location(location) else {
                    return result;
                };
                let MemoryLocationKind::Field { base, .. } = &location.kind else {
                    return result;
                };
                let Some(load_point) = sem.point(producer.point) else {
                    return result;
                };
                if load_point
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Gap { .. }))
                {
                    return result;
                }
                let Some(base) = field_base(analysis, context, *base) else {
                    return result;
                };
                if !sem
                    .source_mapping(location.source)
                    .is_some_and(|mapping| mapping.kind == SourceMappingKind::Exact)
                {
                    return result;
                }
                let Some(binding) = sem.value(base).and_then(|value| match &value.kind {
                    SemanticValueKind::Parameter {
                        name: Some(name), ..
                    } => Some(name.to_string()),
                    SemanticValueKind::Receiver { .. } => Some("self".to_owned()),
                    _ => analysis.text_of(value.source).map(super::traverse::clip),
                }) else {
                    return result;
                };
                let Some(field_name) = analysis.syntax.as_ref().and_then(|syntax| {
                    exact_chain(syntax.tree(), &analysis.span_of(location.source))
                        .into_iter()
                        .find(|node| node.kind() == "field_expression")
                        .and_then(|node| node.child_by_field_name("field"))
                        .map(|field| {
                            super::events::node_text(analysis.procedure.source_text(), field)
                                .to_owned()
                        })
                }) else {
                    return result;
                };
                result.leaf = ContractOperandLeaf::Field;
                result.reason = None;
                result.base_binding = Some(binding);
                result.field_name = Some(field_name);
                result.field_source = Some(location.source);
                return result;
            }
            _ => {
                result.reason = Some(
                    if chain
                        .iter()
                        .any(|node| node.kind() == "reference_expression")
                    {
                        ContractOperandOpenReason::Reference
                    } else if chain.iter().any(|node| node.kind() == "index_expression") {
                        ContractOperandOpenReason::Index
                    } else if chain
                        .iter()
                        .any(|node| node.kind() == "type_cast_expression")
                    {
                        ContractOperandOpenReason::Converted
                    } else if chain.iter().any(|node| {
                        node.kind() == "unary_expression"
                            && node.child(0).is_some_and(|child| child.kind() == "*")
                    }) {
                        ContractOperandOpenReason::Deref
                    } else if chain
                        .iter()
                        .any(|node| matches!(node.kind(), "binary_expression" | "unary_expression"))
                    {
                        ContractOperandOpenReason::Operator
                    } else {
                        ContractOperandOpenReason::OpaqueProducer
                    },
                );
                return result;
            }
        }
    }
}

fn constructor(variant: Option<RustStdVariant>) -> ContractConstructor {
    ContractConstructor {
        variant: match variant {
            Some(RustStdVariant::Ok) => ContractConstructorVariant::Ok,
            Some(RustStdVariant::Err) => ContractConstructorVariant::Err,
            Some(RustStdVariant::Some) => ContractConstructorVariant::Some,
            Some(RustStdVariant::None) => ContractConstructorVariant::None,
            None => ContractConstructorVariant::Other,
        },
        identity: if variant.is_some() {
            ContractConstructorIdentity::Exact
        } else {
            ContractConstructorIdentity::Unresolved
        },
        written_callee: None,
    }
}

fn written_return(analysis: &ProcedureAnalysis<'_>, event: &super::analysis::Event) -> String {
    let Some(syntax) = &analysis.syntax else {
        return event
            .operands
            .first()
            .cloned()
            .unwrap_or_else(|| "()".to_owned());
    };
    let chain = exact_chain(syntax.tree(), &analysis.span_of(event.source));
    let node = chain
        .iter()
        .find(|node| node.kind() == "return_expression")
        .and_then(|node| node.named_child(0))
        .or_else(|| {
            chain
                .iter()
                .find(|node| node.kind() == "block")
                .and_then(|node| brokk_bifrost_rust::structural::rust_block_tail_expression(*node))
        })
        .or_else(|| {
            chain
                .iter()
                .find(|node| node.kind() == "try_expression")
                .copied()
        });
    node.map(|node| {
        super::traverse::clip(super::events::node_text(
            analysis.procedure.source_text(),
            node,
        ))
    })
    .or_else(|| event.operands.first().cloned())
    .unwrap_or_else(|| "()".to_owned())
}

/// The operand a `?` residual tested, selected from the exit's own syntax.
///
/// The lowering publishes an Assignment from the operand to a non-Option
/// residual, but an Option residual is a fresh `None` with no flow from the
/// operand (rust/semantic.rs `try_expression`). The structural range is the
/// only link the Option residual has to its operand.
struct TryOperand {
    span: std::ops::Range<usize>,
    value: Option<ValueId>,
}

fn try_operand(
    analysis: &ProcedureAnalysis<'_>,
    index: &PayloadIndex,
    event: &super::analysis::Event,
) -> Option<TryOperand> {
    let syntax = analysis.syntax.as_ref()?;
    let operand = exact_chain(syntax.tree(), &analysis.span_of(event.source))
        .iter()
        .find(|node| node.kind() == "try_expression")
        .and_then(|node| node.named_child(0))?;
    let span = operand.byte_range();
    let value = unique_value_at(&index.values_by_span, &span);
    Some(TryOperand { span, value })
}

/// Trace while the local route and its folded/collapsed interiors are live.
pub(super) fn trace(
    builder: &super::traverse::RowBuilder<'_, '_>,
    context: &PayloadContext,
    event_index: usize,
    path: &super::traverse::LocalPath<'_>,
) -> ExitPayload {
    let analysis = builder.analysis;
    let sem = analysis.sem;
    let event = &analysis.events[event_index];
    let mut payload = ExitPayload {
        outcome: None,
        origin: ContractErrorOrigin {
            kind: ContractErrorOriginKind::None,
            macro_path: None,
            try_operand: None,
            predicate: Vec::new(),
            conversion: ContractErrorConversion::None,
        },
        operands: Vec::new(),
        variant: None,
        return_type: context.return_type,
    };
    let mut root_value = None;
    let mut predicate = false;
    if event.fallthrough {
        payload.operands.push(ContractOperand {
            index: 0,
            parent: None,
            position: 0,
            written: "()".to_owned(),
            file: None,
            range: None,
            projection: ContractOperandProjection::None,
            leaf: ContractOperandLeaf::Literal,
            formal_index: None,
            base_binding: None,
            field_name: None,
            callee: None,
            reaching_defs: Vec::new(),
            flow: ContractOperandFlow::Proven,
            open_reason: None,
        });
        payload.outcome = Some(ContractOutcome {
            written: "()".to_owned(),
            constructor: ContractConstructor {
                variant: ContractConstructorVariant::Other,
                identity: ContractConstructorIdentity::Exact,
                written_callee: None,
            },
            operands: vec![0],
        });
        return payload;
    }
    if event.kind == GuardedPathEventKind::Raise {
        let origin = event.exit_or_panic_origin.as_deref().unwrap_or_default();
        payload.origin.kind = match event.raise.map(|(certainty, _)| certainty) {
            Some(GuardedPathRaiseCertainty::ExplicitThrow) => {
                ContractErrorOriginKind::UnclassifiedRaise
            }
            Some(GuardedPathRaiseCertainty::ConditionalAssertion) => {
                ContractErrorOriginKind::AssertMacro
            }
            Some(GuardedPathRaiseCertainty::ConditionalDebugAssertion) => {
                ContractErrorOriginKind::DebugAssertMacro
            }
            Some(
                GuardedPathRaiseCertainty::ConditionalOutputWriteFailure
                | GuardedPathRaiseCertainty::ConditionalCapacityOverflow,
            ) => ContractErrorOriginKind::PanicMacro,
            Some(GuardedPathRaiseCertainty::UnconditionalOnEntry) | None => {
                if origin == "never_returning_call" {
                    ContractErrorOriginKind::NeverReturningCall
                } else if origin.contains("debug_assert") {
                    ContractErrorOriginKind::DebugAssertMacro
                } else if origin.contains("assert") {
                    ContractErrorOriginKind::AssertMacro
                } else {
                    ContractErrorOriginKind::PanicMacro
                }
            }
        };
        payload.origin.macro_path =
            (!origin.is_empty() && origin != "never_returning_call").then(|| origin.to_owned());
        predicate = matches!(
            payload.origin.kind,
            ContractErrorOriginKind::AssertMacro | ContractErrorOriginKind::DebugAssertMacro
        );
        if payload.origin.kind == ContractErrorOriginKind::UnclassifiedRaise {
            root_value = sem
                .point(event.point)
                .and_then(|point| point.events.get(event.index))
                .and_then(|effect| match effect.effect {
                    SemanticEffect::Throw { value } => value,
                    _ => None,
                });
        }
    } else {
        root_value = sem
            .point(event.point)
            .and_then(|point| point.events.get(event.index))
            .and_then(|effect| match effect.effect {
                SemanticEffect::ProcedureReturn { value } => value,
                _ => None,
            });
        if event.error_propagation {
            payload.origin.kind = ContractErrorOriginKind::TryPropagation;
            match context.return_type {
                ReturnType::StdResult => {
                    payload.variant = Some(RustStdVariant::Err);
                    payload.origin.conversion =
                        ContractErrorConversion::ResidualConversionUnmodeled;
                }
                ReturnType::StdOption => {
                    payload.variant = Some(RustStdVariant::None);
                    payload.origin.conversion = ContractErrorConversion::OptionNone;
                    root_value = None;
                }
                _ => {}
            }
        }
        payload.outcome = Some(ContractOutcome {
            written: written_return(analysis, event),
            constructor: constructor(payload.variant),
            operands: Vec::new(),
        });
    }
    // A `?` residual must name the operand it tested. A non-Option residual
    // carries an Assignment from the operand, so the trace below reaches it
    // through that hop. An Option residual is a fresh `None` with no flow from
    // the operand, so the structural value on the operand's exact range is the
    // only link. When no unique value sits there, keep the operand as an open
    // opaque leaf: a complete row may not leave `try_operand` null.
    // A trace that starts at the structural `?` operand describes the value the
    // residual tested, so its own `?` success projections must be kept; only a
    // trace that starts at the residual payload skips the residual's hop.
    let mut traces_from_try_operand = false;
    if event.error_propagation && matches!(payload.return_type, ReturnType::StdOption) {
        let operand = try_operand(analysis, &context.index, event);
        match operand.as_ref().and_then(|operand| operand.value) {
            Some(value) => {
                root_value = Some(value);
                traces_from_try_operand = true;
            }
            None => {
                let span = operand.as_ref().map(|operand| operand.span.clone());
                let written = span
                    .as_ref()
                    .and_then(|span| analysis.procedure.source_text().get(span.clone()))
                    .map(super::traverse::clip)
                    .unwrap_or_else(|| "<try operand>".to_owned());
                let index = payload.operands.len() as u32;
                payload.operands.push(ContractOperand {
                    index,
                    parent: None,
                    position: 0,
                    written,
                    file: span.as_ref().map(|_| builder.path_string()),
                    range: span.as_ref().map(|span| builder.range_of(span)),
                    projection: ContractOperandProjection::None,
                    leaf: ContractOperandLeaf::Opaque,
                    formal_index: None,
                    base_binding: None,
                    field_name: None,
                    callee: None,
                    reaching_defs: Vec::new(),
                    flow: ContractOperandFlow::Open,
                    open_reason: Some(ContractOperandOpenReason::TryOperandUntraced),
                });
                payload.origin.try_operand = Some(index);
                if let Some(outcome) = &mut payload.outcome {
                    outcome.operands.push(index);
                }
            }
        }
    }
    // A missing predicate retains its position and source range as an open leaf.
    let mut work = Vec::new();
    if predicate {
        let entries = event
            .call_site
            .and_then(|site| context.index.predicates.get(&site));
        if let Some(entries) = entries {
            for (position, entry) in entries.iter().enumerate().rev() {
                work.push((
                    entry.value,
                    event.point,
                    event.index,
                    None,
                    position as u32,
                    true,
                    entry.span.clone(),
                ));
            }
        } else {
            work.push((None, event.point, event.index, None, 0, true, None));
        }
    } else if let Some(root) = root_value {
        work.push((Some(root), event.point, event.index, None, 0u32, true, None));
    }
    let mut constructed = HashSet::default();
    while let Some((value, use_point, use_effect, parent, position, is_root, missing_span)) =
        work.pop()
    {
        if builder.cancelled() {
            break;
        }
        let Some(value) = value else {
            let index = payload.operands.len() as u32;
            payload.operands.push(ContractOperand {
                index,
                parent,
                position,
                written: missing_span
                    .as_ref()
                    .and_then(|span| analysis.procedure.source_text().get(span.clone()))
                    .map(super::traverse::clip)
                    .unwrap_or_else(|| "<predicate>".to_owned()),
                file: missing_span.as_ref().map(|_| builder.path_string()),
                range: missing_span.as_ref().map(|span| builder.range_of(span)),
                projection: ContractOperandProjection::None,
                leaf: ContractOperandLeaf::Opaque,
                formal_index: None,
                base_binding: None,
                field_name: None,
                callee: None,
                reaching_defs: Vec::new(),
                flow: ContractOperandFlow::Open,
                open_reason: Some(ContractOperandOpenReason::MacroOperandUnlowered),
            });
            payload.origin.predicate.push(index);
            continue;
        };
        let resolved = resolve(
            builder,
            context,
            path,
            value,
            use_point,
            use_effect,
            event.error_propagation && !traces_from_try_operand,
        );
        let written_callee =
            if is_root && event.kind == GuardedPathEventKind::Return && !event.error_propagation {
                resolved
                    .call
                    .and_then(|site| sem.call_site(site))
                    .and_then(|call| {
                        analysis.syntax.as_ref().and_then(|syntax| {
                            exact_chain(syntax.tree(), &analysis.span_of(call.source))
                                .into_iter()
                                .find(|node| node.kind() == "call_expression")
                                .and_then(|node| node.child_by_field_name("function"))
                                .map(|node| {
                                    super::traverse::clip(super::events::node_text(
                                        analysis.procedure.source_text(),
                                        node,
                                    ))
                                })
                                .or_else(|| {
                                    if resolved.variant == Some(RustStdVariant::None) {
                                        sem.value(resolved.value)
                                            .and_then(|value| analysis.text_of(value.source))
                                            .map(super::traverse::clip)
                                    } else {
                                        None
                                    }
                                })
                        })
                    })
            } else {
                None
            };
        if let Some(outcome) = &mut payload.outcome
            && written_callee.is_some()
        {
            outcome.constructor.written_callee = written_callee.clone();
        }
        if is_root
            && !predicate
            && event.kind == GuardedPathEventKind::Return
            && !event.error_propagation
            && let Some(variant) = resolved.variant
        {
            payload.variant = Some(variant);
            if variant == RustStdVariant::Err {
                payload.origin.kind = ContractErrorOriginKind::ExplicitErr;
            }
            if let Some(outcome) = &mut payload.outcome {
                outcome.constructor = constructor(Some(variant));
                outcome.constructor.written_callee = written_callee;
            }
            if let Some(site) = resolved.call {
                constructed.insert(resolved.value);
                let call = sem.call_site(site).expect("resolved call exists");
                let call_effect = sem.point(call.point).expect("call point exists").events.iter().position(|effect| matches!(effect.effect, SemanticEffect::Invoke { call_site } if call_site == site)).unwrap_or(usize::MAX);
                for (position, argument) in call.arguments.iter().enumerate().rev() {
                    work.push((
                        Some(argument.value),
                        call.point,
                        call_effect,
                        None,
                        position as u32,
                        false,
                        None,
                    ));
                }
            }
            continue;
        }
        let index = payload.operands.len() as u32;
        let row = sem.value(value);
        let source = resolved.field_source.or_else(|| row.map(|row| row.source));
        let span = source.map(|source| analysis.span_of(source));
        let located =
            source.is_some_and(|source| !super::analysis::mapping_is_synthetic(sem, source));
        let written = row
            .and_then(|row| analysis.text_of(row.source))
            .map(super::traverse::clip)
            .unwrap_or_else(|| "<value>".to_owned());
        let mut reason = resolved.reason;
        if predicate
            && reason.is_none()
            && !event.raise.is_some_and(|(certainty, _)| {
                certainty == GuardedPathRaiseCertainty::UnconditionalOnEntry
            })
        {
            reason = Some(ContractOperandOpenReason::PredicateNotInGuards);
        }
        if event.error_propagation && payload.return_type != ReturnType::StdOption {
            reason = Some(ContractOperandOpenReason::ResidualConversion);
        }
        if payload.origin.kind == ContractErrorOriginKind::UnclassifiedRaise {
            reason = Some(ContractOperandOpenReason::OpaqueProducer);
        }
        let is_constructed = resolved.variant.is_some();
        let cyclic = is_constructed && !constructed.insert(resolved.value);
        if cyclic {
            reason = Some(ContractOperandOpenReason::OpaqueProducer);
        }
        let call = resolved.call.and_then(|site| sem.call_site(site));
        payload.operands.push(ContractOperand {
            index,
            parent,
            position,
            written,
            file: located.then(|| builder.path_string()),
            range: span
                .as_ref()
                .filter(|_| located)
                .map(|span| builder.range_of(span)),
            projection: resolved.projection,
            leaf: if cyclic {
                ContractOperandLeaf::Opaque
            } else {
                resolved.leaf
            },
            formal_index: resolved.formal_index,
            base_binding: resolved.base_binding,
            field_name: resolved.field_name,
            callee: call
                .filter(|_| !is_constructed)
                .map(|call| builder.site_ref(call.source, Some(call.id))),
            reaching_defs: resolved.definitions,
            flow: if reason.is_some() {
                ContractOperandFlow::Open
            } else {
                ContractOperandFlow::Proven
            },
            open_reason: reason,
        });
        if parent.is_none() {
            if predicate {
                payload.origin.predicate.push(index);
            } else if event.error_propagation {
                payload.origin.try_operand = Some(index);
                if let Some(outcome) = &mut payload.outcome {
                    outcome.operands.push(index);
                }
            } else if let Some(outcome) = &mut payload.outcome {
                outcome.operands.push(index);
            }
        }
        if is_constructed
            && !cyclic
            && let Some(call) = call
        {
            let call_effect = sem.point(call.point).expect("call point exists").events.iter().position(|effect| matches!(effect.effect, SemanticEffect::Invoke { call_site } if call_site == call.id)).unwrap_or(usize::MAX);
            for (position, argument) in call.arguments.iter().enumerate().rev() {
                work.push((
                    Some(argument.value),
                    call.point,
                    call_effect,
                    Some(index),
                    position as u32,
                    false,
                    None,
                ));
            }
        }
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_exit_macro_exemptions_are_pinned() {
        assert_eq!(
            HIDDEN_EXIT_EXEMPT_MACROS,
            &[
                "format",
                "format_args",
                "print",
                "println",
                "eprint",
                "eprintln",
                "write",
                "writeln",
                "panic",
                "unreachable",
                "todo",
                "unimplemented",
                "assert",
                "assert_eq",
                "assert_ne",
                "debug_assert",
                "debug_assert_eq",
                "debug_assert_ne",
                "matches",
                "vec",
                "dbg",
                "concat",
                "stringify",
                "line",
                "column",
                "file",
                "module_path",
                "cfg",
                "env",
                "option_env",
            ]
        );
    }
}
