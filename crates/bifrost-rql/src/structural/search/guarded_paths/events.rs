//! Classification of procedure effects into the four guarded-path event kinds.
//!
//! The classification is positive: an effect becomes a `write` only when its
//! source mapping aligns with a mutation node of the parsed syntax tree, and a
//! Rust macro becomes a `raise` only when the shared Rust macro-identity
//! authority proves it is a standard panic or assertion macro. Everything the
//! analysis cannot align is reported as open rather than guessed.

use super::analysis::*;
use super::control::{CallControlFacts, DivergenceKind, StdDivergingMacro};
use super::*;
use crate::analyzer::semantic::{
    CallInvocationMode, CallSiteId, ControlEdgeKind, ProgramPointId, SemanticEffect,
    SemanticValueKind, SourceMappingId, ValueId,
};
use brokk_bifrost_rust::macro_matcher::{StandardMacroIdentity, StandardMacroIdentityUnknown};
use std::ops::Range as ByteRange;
use tree_sitter::{Node, Tree};

/// Grammar node kinds that mutate an existing binding or place, across the
/// supported grammars. Declarations are deliberately absent.
const MUTATION_NODE_KINDS: &[&str] = &[
    "assignment_expression",
    "compound_assignment_expr",
    "augmented_assignment_expression",
    "augmented_assignment",
    "update_expression",
    "assignment",
    "operator_assignment",
    "assignment_statement",
    "inc_dec_statement",
    "named_expression",
    "reference_assignment_expression",
];

const ASSIGNMENT_LIKE_FRAGMENTS: &[&str] = &["assign", "increment", "decrement", "mutat"];

enum WriteClass {
    Write,
    NotWrite,
    Unclassified,
}

/// The chain of nodes that share one exact byte range, innermost first.
pub(super) fn exact_chain<'t>(tree: &'t Tree, span: &ByteRange<usize>) -> Vec<Node<'t>> {
    let Some(mut node) = tree
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return Vec::new();
    };
    if node.start_byte() != span.start || node.end_byte() != span.end {
        return Vec::new();
    }
    let mut chain = vec![node];
    while let Some(parent) = node.parent() {
        if parent.start_byte() != span.start || parent.end_byte() != span.end {
            break;
        }
        chain.push(parent);
        node = parent;
    }
    chain
}

pub(super) fn node_text<'s>(source: &'s str, node: Node<'_>) -> &'s str {
    source.get(node.byte_range()).unwrap_or_default()
}

fn clipped(text: &str) -> String {
    let text = text.trim();
    if text.len() <= 160 {
        return text.to_owned();
    }
    let mut end = 160;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn is_mutation_node(node: Node<'_>) -> bool {
    if MUTATION_NODE_KINDS.contains(&node.kind()) {
        return true;
    }
    if matches!(
        node.kind(),
        "postfix_unary_expression" | "prefix_unary_expression"
    ) {
        let mut cursor = node.walk();
        return node
            .children(&mut cursor)
            .any(|child| !child.is_named() && matches!(child.kind(), "++" | "--"));
    }
    false
}

fn classify_write(analysis: &ProcedureAnalysis<'_>, mapping: SourceMappingId) -> WriteClass {
    if mapping_is_synthetic(analysis.sem, mapping) {
        return WriteClass::NotWrite;
    }
    let Some(syntax) = analysis.syntax.as_ref() else {
        return WriteClass::Unclassified;
    };
    let chain = exact_chain(syntax.tree(), &analysis.span_of(mapping));
    if chain.is_empty() {
        return WriteClass::Unclassified;
    }
    // The write may be mapped to the assigned place (`self.view` in
    // `self.view = 1`) instead of the whole mutation.
    let is_mutation_target = chain.iter().any(|node| {
        node.parent().is_some_and(|parent| {
            is_mutation_node(parent)
                && ["left", "argument"].iter().any(|field| {
                    parent
                        .child_by_field_name(field)
                        .is_some_and(|child| child.id() == node.id())
                })
        })
    });
    if is_mutation_target || chain.iter().any(|node| is_mutation_node(*node)) {
        return WriteClass::Write;
    }
    if chain.iter().any(|node| {
        ASSIGNMENT_LIKE_FRAGMENTS
            .iter()
            .any(|fragment| node.kind().contains(fragment))
    }) {
        return WriteClass::Unclassified;
    }
    WriteClass::NotWrite
}

fn value_text(analysis: &ProcedureAnalysis<'_>, value: ValueId) -> Option<String> {
    let value = analysis.sem.value(value)?;
    if mapping_is_synthetic(analysis.sem, value.source) {
        return None;
    }
    analysis.text_of(value.source).map(clipped)
}

/// The written callee of a call: everything before its argument list, or the
/// macro path of a macro invocation.
fn callee_text(
    analysis: &ProcedureAnalysis<'_>,
    call: &crate::analyzer::semantic::SemanticCallSite,
) -> Option<String> {
    let source = analysis.procedure.source_text();
    if let Some(syntax) = analysis.syntax.as_ref() {
        for node in exact_chain(syntax.tree(), &analysis.span_of(call.source)) {
            if let Some(arguments) = node.child_by_field_name("arguments")
                && arguments.start_byte() > node.start_byte()
            {
                let text = source.get(node.start_byte()..arguments.start_byte())?;
                return Some(clipped(text));
            }
            if let Some(path) = node.child_by_field_name("macro") {
                return Some(format!("{}!", node_text(source, path).trim()));
            }
        }
    }
    value_text(analysis, call.callee)
}

pub(super) fn macro_invocation_node<'t>(
    tree: &'t Tree,
    span: &ByteRange<usize>,
) -> Option<Node<'t>> {
    exact_chain(tree, span)
        .into_iter()
        .find(|node| node.kind() == "macro_invocation")
}

/// Resolve every Rust macro invocation call through the shared identity
/// authority. Calls that are not macro invocations are absent from the map.
pub(super) fn macro_identities(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    procedure: &SemanticProcedureValue,
    sem: &crate::analyzer::semantic::ProcedureSemantics,
    language: Language,
    syntax: Option<&Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>>,
    file_identities: Option<&super::identities::FileIdentities>,
) -> HashMap<crate::analyzer::semantic::CallSiteId, StandardMacroIdentity> {
    let mut identities = HashMap::default();
    if language != Language::Rust {
        return identities;
    }
    let Some(syntax) = syntax else {
        return identities;
    };
    let source = procedure.source_text();
    let sites: Vec<_> = sem
        .call_sites()
        .iter()
        .filter_map(|call| {
            macro_invocation_node(syntax.tree(), &mapping_span(sem, call.source))
                .map(|node| (call.id, node.byte_range()))
        })
        .collect();
    if sites.is_empty() {
        return identities;
    }
    let ranges: Vec<_> = sites.iter().map(|(_, range)| range.clone()).collect();
    let resolved = if let Some(file_identities) = file_identities {
        Some(
            ranges
                .iter()
                .map(|range| file_identities.macro_identity(range))
                .collect(),
        )
    } else {
        analyzer.rust_standard_macro_identities(procedure.file(), syntax, source, &ranges, token)
    };
    let mut resolved = resolved.unwrap_or_default().into_iter();
    for (call, _) in sites {
        identities.insert(
            call,
            resolved.next().unwrap_or(StandardMacroIdentity::Unknown(
                StandardMacroIdentityUnknown::Unresolved,
            )),
        );
    }
    identities
}

/// Whether every continuation of the call at `from` passes through `through`
/// before leaving the procedure: nothing bypasses the suspension. The call's
/// own exceptional edge is its construction failing and is not a bypass;
/// every later point's exceptional edges are, whether they reach a handler
/// or the procedure's exit.
fn passes_through(
    control: &super::control::ProcedureControlView<'_>,
    sem: &crate::analyzer::semantic::ProcedureSemantics,
    from: ProgramPointId,
    through: ProgramPointId,
    cancellation: &CancellationToken,
) -> bool {
    if from == through {
        return true;
    }
    let mut seen = vec![false; sem.points().len()];
    let mut stack = vec![from];
    seen[from.index()] = true;
    while let Some(point) = stack.pop() {
        if cancellation.is_cancelled() {
            return false;
        }
        if point == control.normal_exit_point() || point == control.exceptional_exit_point() {
            return false;
        }
        for (_, edge) in control.successor_edges(point) {
            if (point == from
                && matches!(
                    edge.kind,
                    ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
                ))
                || edge.target_point == through
                || seen[edge.target_point.index()]
            {
                continue;
            }
            seen[edge.target_point.index()] = true;
            stack.push(edge.target_point);
        }
    }
    true
}

/// An await certifies activation only when it waits on exactly this call's
/// result and no normal continuation of the call can bypass it. A suspension
/// on one branch, or elsewhere, never proves the callee ran on the path.
fn async_mode_of(
    control: &super::control::ProcedureControlView<'_>,
    sem: &crate::analyzer::semantic::ProcedureSemantics,
    awaits: &[(ValueId, ProgramPointId)],
    call: &crate::analyzer::semantic::SemanticCallSite,
    cancellation: &CancellationToken,
) -> GuardedPathAsyncMode {
    let mut awaiting = awaits
        .iter()
        .filter(|(value, _)| call.normal_result_values().any(|result| result == *value))
        .peekable();
    if awaiting.peek().is_some() {
        return if awaiting
            .any(|(_, suspend)| passes_through(control, sem, call.point, *suspend, cancellation))
        {
            GuardedPathAsyncMode::Awaited
        } else {
            GuardedPathAsyncMode::DeferredUnverified
        };
    }
    if call.invocation_mode == CallInvocationMode::Ordinary
        && call.execution_timing.is_synchronous()
    {
        GuardedPathAsyncMode::Sync
    } else {
        GuardedPathAsyncMode::DeferredUnverified
    }
}

/// What a proven standard macro does, for the raise classification.
enum StandardMacroEffect {
    Raise(GuardedPathRaiseCertainty, Option<&'static str>),
    NoRaise,
    /// Not modeled: an omitted expansion that may raise.
    Unmodeled,
}

/// The one classification of standard (`std`, `core` or `alloc`) macros. It
/// covers the members the macro-identity authority certifies; every other
/// member, and any member added later, is `Unmodeled` and fails closed.
/// `matches!` and `addr_of!` are lowered as intrinsics and never reach here.
///
/// The formatting macros are `NoRaise` under the operator's general
/// assumption that standard-library code calling back into user code (here a
/// formatted value's `Display` or `Debug`, or a writer's `io::Write` or
/// `fmt::Write`) is not followed; see the module docs.
fn standard_macro_effect(
    analysis: &ProcedureAnalysis<'_>,
    call_facts: &CallControlFacts,
    call_site: &CallSiteId,
    call: &crate::analyzer::semantic::SemanticCallSite,
    member: &str,
) -> StandardMacroEffect {
    use GuardedPathRaiseCertainty::*;
    if member == "assert"
        && call_facts.never_returns.get(call_site)
            == Some(&DivergenceKind::StdMacro(StdDivergingMacro::AssertFalse))
    {
        return StandardMacroEffect::Raise(UnconditionalOnEntry, None);
    }
    match member {
        "panic" | "unreachable" | "todo" | "unimplemented" => {
            StandardMacroEffect::Raise(UnconditionalOnEntry, None)
        }
        "assert" | "assert_eq" | "assert_ne" => {
            StandardMacroEffect::Raise(ConditionalAssertion, None)
        }
        "debug_assert" | "debug_assert_eq" | "debug_assert_ne" => {
            StandardMacroEffect::Raise(ConditionalDebugAssertion, Some("debug_assertions"))
        }
        // Writing to standard output or error panics when the write fails.
        "print" | "println" | "eprint" | "eprintln" => {
            StandardMacroEffect::Raise(ConditionalOutputWriteFailure, None)
        }
        "format" | "format_args" | "write" | "writeln" => StandardMacroEffect::NoRaise,
        // `vec![x; n]` panics when the capacity overflows; the element list
        // form cannot (an allocation failure aborts, it does not panic).
        "vec" => {
            let Some(invocation) = analysis.syntax.as_ref().and_then(|syntax| {
                macro_invocation_node(syntax.tree(), &analysis.span_of(call.source))
            }) else {
                return StandardMacroEffect::Unmodeled;
            };
            match brokk_bifrost_rust::format_args::rust_vec_macro_arguments(
                invocation,
                analysis.procedure.source_text(),
            ) {
                Ok(brokk_bifrost_rust::format_args::RustVecMacroArguments::Repeated(_)) => {
                    StandardMacroEffect::Raise(ConditionalCapacityOverflow, None)
                }
                Ok(brokk_bifrost_rust::format_args::RustVecMacroArguments::Elements(_)) => {
                    StandardMacroEffect::NoRaise
                }
                Err(_) => StandardMacroEffect::Unmodeled,
            }
        }
        _ => StandardMacroEffect::Unmodeled,
    }
}

pub(super) fn classify_events(
    identities: &HashMap<crate::analyzer::semantic::CallSiteId, StandardMacroIdentity>,
    call_facts: &CallControlFacts,
    analysis: &mut ProcedureAnalysis<'_>,
    cancellation: &CancellationToken,
) -> Result<(), AnalysisStop> {
    let mut events = Vec::new();
    let mut raise_spans: Vec<ByteRange<usize>> = Vec::new();
    let sem = analysis.sem;
    let awaits: Vec<(ValueId, ProgramPointId)> = sem
        .points()
        .iter()
        .take_while(|_| !cancellation.is_cancelled())
        .filter(|point| analysis.control.live(point.id))
        .flat_map(|point| point.events.iter().map(move |event| (point.id, event)))
        .filter_map(|(point, event)| match event.effect {
            SemanticEffect::AsyncSuspend {
                awaited: Some(value),
                ..
            } => Some((value, point)),
            _ => None,
        })
        .collect();
    if cancellation.is_cancelled() {
        return Err(AnalysisStop::Cancelled);
    }
    for point in sem.points() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !analysis.control.live(point.id) {
            continue;
        }
        for (index, effect) in point.events.iter().enumerate() {
            let base = |kind| Event {
                kind,
                point: point.id,
                index,
                call_site: None,
                source: effect.source,
                raise: None,
                target_or_place: None,
                operands: Vec::new(),
                async_mode: None,
                exit_or_panic_origin: None,
                opens: Vec::new(),
                omitted_expansion: false,
                error_propagation: false,
                fallthrough: false,
                continuation_opens: Vec::new(),
            };
            match &effect.effect {
                SemanticEffect::Invoke { call_site } => {
                    let call = sem
                        .call_site(*call_site)
                        .expect("invoke names its call site");
                    let mut event = base(GuardedPathEventKind::Call);
                    event.call_site = Some(*call_site);
                    event.source = call.source;
                    event.target_or_place = callee_text(analysis, call);
                    event.operands = call
                        .arguments
                        .iter()
                        .filter_map(|argument| value_text(analysis, argument.value))
                        .collect();
                    event.async_mode = Some(async_mode_of(
                        &analysis.control,
                        sem,
                        &awaits,
                        call,
                        cancellation,
                    ));
                    if cancellation.is_cancelled() {
                        return Err(AnalysisStop::Cancelled);
                    }
                    if let Some(identity) = identities.get(call_site) {
                        let unmodeled = match identity {
                            StandardMacroIdentity::Standard { owner, member } => {
                                match standard_macro_effect(
                                    analysis, call_facts, call_site, call, member,
                                ) {
                                    StandardMacroEffect::Raise(certainty, cfg_gate) => {
                                        event.kind = GuardedPathEventKind::Raise;
                                        event.raise = Some((certainty, cfg_gate));
                                        event.async_mode = None;
                                        event.exit_or_panic_origin =
                                            Some(format!("{}::{member}!", owner.as_str()));
                                        raise_spans.push(analysis.span_of(call.source));
                                        None
                                    }
                                    StandardMacroEffect::NoRaise => None,
                                    StandardMacroEffect::Unmodeled => Some(
                                        "is a standard macro whose effects are not modeled, so it may raise",
                                    ),
                                }
                            }
                            // SourceDefinition is a user macro selected by its
                            // canonical declaration. Its expansion is not
                            // materialized and may itself raise, so, like
                            // LocallyBound, it is an omitted expansion (an
                            // open), never "no event". The flag only opens
                            // paths that cross the macro; the classification
                            // gap keeps a query that found no raise from
                            // claiming completeness.
                            StandardMacroIdentity::LocallyBound
                            | StandardMacroIdentity::NotStandard
                            | StandardMacroIdentity::SourceDefinition { .. } => Some(
                                "is not a standard macro and its expansion is not modeled, so it may raise",
                            ),
                            StandardMacroIdentity::Shadowed | StandardMacroIdentity::Unknown(_) => {
                                event.omitted_expansion = true;
                                event.opens.push((
                                    GuardedPathOpenKind::MacroIdentityUnresolved,
                                    format!(
                                        "macro {} has no proven standard identity ({identity:?})",
                                        event.target_or_place.as_deref().unwrap_or("<unknown>")
                                    ),
                                ));
                                None
                            }
                        };
                        if let Some(reason) = unmodeled {
                            event.omitted_expansion = true;
                            event.opens.push((
                                GuardedPathOpenKind::OmittedPredecessorOpen,
                                format!(
                                    "macro {} {reason} ({identity:?})",
                                    event.target_or_place.as_deref().unwrap_or("<unknown>")
                                ),
                            ));
                        }
                    }
                    events.push(event);
                }
                SemanticEffect::Throw { value } => {
                    let span = analysis.span_of(effect.source);
                    // A macro raise already owns its call-site identity; its
                    // paired exceptional exit is the same event.
                    if mapping_is_synthetic(sem, effect.source) || raise_spans.contains(&span) {
                        continue;
                    }
                    let mut event = base(GuardedPathEventKind::Raise);
                    event.raise = Some((GuardedPathRaiseCertainty::ExplicitThrow, None));
                    event.operands = value
                        .and_then(|value| value_text(analysis, value))
                        .into_iter()
                        .collect();
                    events.push(event);
                }
                SemanticEffect::ProcedureReturn { value } => {
                    let mut event = base(GuardedPathEventKind::Return);
                    event.operands = value
                        .and_then(|value| value_text(analysis, value))
                        .into_iter()
                        .collect();
                    if let Some(syntax) = analysis.syntax.as_ref() {
                        event.error_propagation =
                            exact_chain(syntax.tree(), &analysis.span_of(effect.source))
                                .iter()
                                .any(|node| node.kind() == "try_expression");
                        if event.error_propagation {
                            event.exit_or_panic_origin = Some("try_operator".to_owned());
                        }
                    }
                    events.push(event);
                }
                SemanticEffect::Assignment { target, value } => {
                    if !analysis_is_binding_write(analysis, *target) {
                        continue;
                    }
                    match classify_write(analysis, effect.source) {
                        WriteClass::NotWrite => {}
                        class => {
                            let mut event = base(GuardedPathEventKind::Write);
                            event.target_or_place = value_text(analysis, *target);
                            event.operands = value_text(analysis, *value).into_iter().collect();
                            if matches!(class, WriteClass::Unclassified) {
                                let detail = "assignment source does not align with a mutation or declaration node".to_owned();
                                event.opens.push((
                                    GuardedPathOpenKind::WriteOriginUnclassified,
                                    detail.clone(),
                                ));
                            }
                            events.push(event);
                        }
                    }
                }
                SemanticEffect::MemoryStore { value, .. } => {
                    match classify_write(analysis, effect.source) {
                        WriteClass::NotWrite => {}
                        class => {
                            let mut event = base(GuardedPathEventKind::Write);
                            event.target_or_place = analysis.syntax.as_ref().and_then(|syntax| {
                                exact_chain(syntax.tree(), &analysis.span_of(effect.source))
                                    .iter()
                                    .find_map(|node| node.child_by_field_name("left"))
                                    .map(|left| {
                                        clipped(node_text(analysis.procedure.source_text(), left))
                                    })
                            });
                            event.operands = value_text(analysis, *value).into_iter().collect();
                            if matches!(class, WriteClass::Unclassified) {
                                let detail = "memory store source does not align with a mutation or declaration node".to_owned();
                                event.opens.push((
                                    GuardedPathOpenKind::WriteOriginUnclassified,
                                    detail.clone(),
                                ));
                            }
                            events.push(event);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for (index, event) in events.iter().enumerate() {
        analysis.point_events[event.point.index()].push(index);
    }
    analysis.events = events;
    Ok(())
}

/// Only assignments into a declared binding are candidate writes; temporaries
/// and result carriers are lowering plumbing.
fn analysis_is_binding_write(analysis: &ProcedureAnalysis<'_>, target: ValueId) -> bool {
    analysis.sem.value(target).is_some_and(|value| {
        matches!(
            value.kind,
            SemanticValueKind::Local | SemanticValueKind::Parameter { .. }
        )
    })
}
