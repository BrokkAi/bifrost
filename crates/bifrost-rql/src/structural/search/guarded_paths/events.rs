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
use brokk_bifrost_rust::lexical_scope::rust_pattern_binding_identifiers;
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

/// Marks the write event of a destructuring `let`.
pub(super) const PATTERN_BINDING: &str = "pattern_binding";

/// Whether a pattern is one binding, `x` or `mut x`: a bare identifier or a
/// `mut` pattern around exactly one binder of the shared Rust pattern inventory
/// (which skips a comment, a qualified constant and a type or variant owner).
pub(super) fn single_identifier_pattern(pattern: Node<'_>) -> bool {
    pattern.kind() == "identifier"
        || (pattern.kind() == "mut_pattern" && rust_pattern_binding_identifiers(pattern).len() == 1)
}

/// The identifier the `let` around `span` (the declaration, or the binder
/// itself) binds as the local `name`, from the shared Rust pattern inventory:
/// a qualified constant such as `m::x` is not a binder. `None` when `span` is
/// in no `let` or the name is not bound exactly once.
pub(super) fn let_pattern_binder(
    analysis: &ProcedureAnalysis<'_>,
    span: &ByteRange<usize>,
    name: &str,
) -> Option<ByteRange<usize>> {
    let syntax = analysis.syntax.as_ref()?;
    let source = analysis.procedure.source_text();
    let mut node = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)?;
    while node.kind() != "let_declaration" {
        node = node.parent()?;
    }
    let mut named = rust_pattern_binding_identifiers(node.child_by_field_name("pattern")?)
        .into_iter()
        .filter(|binder| node_text(source, *binder) == name);
    let binder = named.next()?;
    named.next().is_none().then(|| binder.byte_range())
}

/// A `let` with an initializer in this procedure's own body, for classifying
/// the live effects that write its locals.
struct LetDeclaration {
    /// The whole declaration, and its pattern.
    span: ByteRange<usize>,
    pattern_span: ByteRange<usize>,
    /// The pattern binds exactly one identifier.
    simple: bool,
}

fn let_declarations(analysis: &ProcedureAnalysis<'_>) -> Vec<LetDeclaration> {
    let Some(syntax) = analysis.syntax.as_ref() else {
        return Vec::new();
    };
    let span = analysis.procedure.byte_span();
    let Some(root) = syntax
        .tree()
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return Vec::new();
    };
    let mut lets = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        // A closure or nested function is its own procedure.
        if node.id() != root.id() && matches!(node.kind(), "closure_expression" | "function_item") {
            continue;
        }
        if node.kind() == "let_declaration"
            && node.child_by_field_name("value").is_some()
            && let Some(pattern) = node.child_by_field_name("pattern")
        {
            lets.push(LetDeclaration {
                span: node.byte_range(),
                pattern_span: pattern.byte_range(),
                simple: single_identifier_pattern(pattern),
            });
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    lets
}

/// The text of the place a mutation writes, from the mutation's own syntax node
/// at `mapping` (`s` in `s = t`). `None` when the mapping is no assignment.
pub(super) fn mutation_target_text(
    analysis: &ProcedureAnalysis<'_>,
    mapping: SourceMappingId,
) -> Option<String> {
    let syntax = analysis.syntax.as_ref()?;
    let source = analysis.procedure.source_text();
    exact_chain(syntax.tree(), &analysis.span_of(mapping))
        .into_iter()
        .filter(|node| is_mutation_node(*node))
        .find_map(|node| node.child_by_field_name("left"))
        .map(|left| clipped(node_text(source, left)))
}

/// How an effect at a `let` can bind a local.
enum LetBinding {
    /// `Assignment`: the exact write of a single identifier, or one local of a
    /// destructuring pattern.
    Assigned { target: ValueId, value: ValueId },
    /// A flow into the local, or another effect that defines it: the write
    /// is open, because only an assignment is an exact one.
    Defined {
        target: ValueId,
        source: Option<ValueId>,
        reason: &'static str,
    },
}

impl LetBinding {
    fn target(&self) -> ValueId {
        match self {
            Self::Assigned { target, .. } | Self::Defined { target, .. } => *target,
        }
    }

    fn operand(&self) -> Option<ValueId> {
        match self {
            Self::Assigned { value, .. } => Some(*value),
            Self::Defined { source, .. } => *source,
        }
    }

    fn is_flow(&self) -> bool {
        matches!(self, Self::Defined { .. })
    }

    /// Why the write is open whatever the pattern, when it is.
    fn open_reason(&self) -> Option<&'static str> {
        match self {
            Self::Assigned { .. } => None,
            Self::Defined { reason, .. } => Some(reason),
        }
    }
}

/// The binding an effect makes, when it can make one. Every effect and every
/// value-flow kind is decided here with no wildcard, so a new one must be
/// classified: an assignment is the exact write; a flow or a defining effect
/// that no assignment accompanies is an open write; the rest bind nothing.
fn let_binding(effect: &SemanticEffect) -> Option<LetBinding> {
    use crate::analyzer::semantic::ValueFlowKind as Flow;
    let defined = |target, source, reason| {
        Some(LetBinding::Defined {
            target,
            source,
            reason,
        })
    };
    match effect {
        SemanticEffect::Assignment { target, value } => Some(LetBinding::Assigned {
            target: *target,
            value: *value,
        }),
        SemanticEffect::ValueFlow {
            kind,
            source,
            target,
        } => defined(
            *target,
            Some(*source),
            match kind {
                // `let ref x = e;` binds by reference with no assignment.
                Flow::LanguageDefined => "by_reference_binding",
                // The companions of an assignment: skipped when one exists.
                Flow::Local | Flow::Transfer(_) | Flow::OwnershipUnknown => "value_flow_binding",
                Flow::BackingStore { .. }
                | Flow::IntegerOffset { .. }
                | Flow::BackingStoreAlternative { .. }
                | Flow::ReferenceBoxing
                | Flow::ReferenceUnboxing
                | Flow::ByValueCapture
                | Flow::AddressOf
                | Flow::MemoryLoad { .. } => "derived_value_binding",
                Flow::Parameter | Flow::Receiver | Flow::Return | Flow::IndexedReturn { .. } => {
                    "formal_or_return_flow_binding"
                }
            },
        ),
        // Effects that define their result value directly.
        SemanticEffect::MemoryLoad { result, .. } => defined(*result, None, "memory_load_binding"),
        SemanticEffect::CallableCreation { result, .. }
        | SemanticEffect::CallableReference { result, .. } => {
            defined(*result, None, "callable_binding")
        }
        SemanticEffect::AsyncResume {
            result: Some(result),
            ..
        } => defined(*result, None, "async_result_binding"),
        // Effects that bind no local.
        SemanticEffect::AsyncResume { result: None, .. }
        | SemanticEffect::Entry
        | SemanticEffect::NormalExit
        | SemanticEffect::ExceptionalExit
        | SemanticEffect::AggregateInitializer { .. }
        | SemanticEffect::ValueUse { .. }
        | SemanticEffect::Allocation { .. }
        | SemanticEffect::MemoryStore { .. }
        | SemanticEffect::Synchronization { .. }
        | SemanticEffect::CaptureBind { .. }
        | SemanticEffect::Invoke { .. }
        | SemanticEffect::CallContinuation { .. }
        | SemanticEffect::ProcedureReturn { .. }
        | SemanticEffect::Throw { .. }
        | SemanticEffect::AsyncSuspend { .. }
        | SemanticEffect::Gap { .. }
        | SemanticEffect::MemoryInterference => None,
    }
}

/// The most live-gap frontiers one procedure reports; the rest are counted in a
/// last frontier, so a procedure with many gaps keeps its rows bounded.
pub(super) const GAP_FRONTIER_CAP: usize = 16;

/// Whether every impact of `gap` is one of `allowed`.
fn impacts_within(
    gap: &crate::analyzer::semantic::SemanticGap,
    allowed: &[crate::analyzer::semantic::SemanticGapImpact],
) -> bool {
    crate::analyzer::semantic::SemanticGapImpact::ALL
        .iter()
        .all(|impact| !gap.impacts.contains(*impact) || allowed.contains(impact))
}

/// Whether `gap` is pure dispatch refinement of a call site or callable
/// reference that exists: it also changes no call evaluation, heap access or
/// return transfer.
fn is_pure_refinement(gap: &crate::analyzer::semantic::SemanticGap) -> bool {
    use crate::analyzer::semantic::{
        SemanticCapability as C, SemanticGapImpact as I, SemanticGapSubject as Subject,
    };
    let refinement = impacts_within(gap, &[I::DispatchCoverage, I::ValueFlow, I::Aliasing]);
    match gap.subject {
        // A call site that exists keeps its Invoke, receiver and actuals in the
        // IR: only the set of targets is open, and no port, row or transfer of
        // the seed body depends on which body runs.
        Subject::CallSite(_) => {
            matches!(gap.capability, C::Calls | C::DynamicDispatch) && refinement
        }
        // The same for a callable reference: which body it selects is not
        // entered at depth 0 and is `callee_not_entered` above it.
        Subject::Value(_) => gap.capability == C::CallableReferences && refinement,
        Subject::Point
        | Subject::MemoryLocation(_)
        | Subject::Procedure
        | Subject::FutureConstruction
        | Subject::FutureActivation
        | Subject::CleanupOwners(_)
        | Subject::Capture(_)
        | Subject::CallContinuation { .. }
        | Subject::AsyncContinuation { .. } => false,
    }
}

/// The live gaps of the procedure that can hide something a selected port would
/// report: every live gap counts except an omitted implicit destructor (no call
/// port, and a drop creates no value, write or transfer a row reports) and a
/// pure call-site refinement (a callable-reference gap only when every gap on
/// its call site is pure). Each is listed with the span of its mapping, the
/// first [`GAP_FRONTIER_CAP`], then a count; `omitted` is how many the cap left
/// out.
pub(super) struct LiveGaps {
    pub(super) omitted: usize,
    pub(super) always: Vec<(String, Option<ByteRange<usize>>)>,
}

/// The gaps among `gaps` that count: every one except an omitted implicit
/// destructor and a pure call-site refinement (a callable-reference gap only
/// when every gap on its call site is pure).
pub(super) fn counted_gaps<'a>(
    sem: &crate::analyzer::semantic::ProcedureSemantics,
    gaps: &[&'a crate::analyzer::semantic::SemanticGap],
) -> Vec<&'a crate::analyzer::semantic::SemanticGap> {
    use crate::analyzer::semantic::{SemanticCapability, SemanticGapSubject as Subject};
    // A callable-reference gap is harmless only if every gap on its call site
    // is: the call sites with a gap that is not pure refinement.
    let mut impure_sites = HashSet::default();
    for gap in gaps {
        if let Subject::CallSite(site)
        | Subject::CallContinuation {
            call_site: site, ..
        } = gap.subject
            && !gap.is_implicit_drop_omission()
            && !is_pure_refinement(gap)
        {
            impure_sites.insert(site);
        }
    }
    let mut sites_of: Option<HashMap<ValueId, Vec<crate::analyzer::semantic::CallSiteId>>> = None;
    let mut counted = Vec::new();
    for gap in gaps {
        let harmless = gap.is_implicit_drop_omission()
            || (is_pure_refinement(gap)
                && match gap.subject {
                    Subject::Value(callee)
                        if gap.capability == SemanticCapability::CallableReferences =>
                    {
                        let sites = sites_of.get_or_insert_with(|| {
                            let mut map: HashMap<ValueId, Vec<_>> = HashMap::default();
                            for site in sem.call_sites() {
                                map.entry(site.callee).or_default().push(site.id);
                            }
                            map
                        });
                        !sites
                            .get(&callee)
                            .is_some_and(|sites| sites.iter().any(|s| impure_sites.contains(s)))
                    }
                    _ => true,
                });
        if !harmless {
            counted.push(*gap);
        }
    }
    counted
}

pub(super) fn live_gaps(analysis: &ProcedureAnalysis<'_>) -> LiveGaps {
    let sem = analysis.sem;
    let live: Vec<_> = sem
        .gaps()
        .iter()
        .filter(|gap| analysis.control.live(gap.point))
        .collect();
    let mut always = Vec::new();
    for gap in counted_gaps(sem, &live) {
        always.push((
            format!("semantic_gap: {}: {}", gap.capability.label(), gap.detail),
            (!mapping_is_synthetic(sem, gap.source)).then(|| analysis.span_of(gap.source)),
        ));
    }
    always.sort_by_key(|(detail, span)| (span.as_ref().map(|s| (s.start, s.end)), detail.clone()));
    always.dedup();
    let mut omitted = 0;
    if always.len() > GAP_FRONTIER_CAP {
        let more = always.len() - GAP_FRONTIER_CAP;
        omitted = more;
        always.truncate(GAP_FRONTIER_CAP);
        always.push((
            format!("semantic_gap: {more} more live gaps are not listed"),
            None,
        ));
    }
    LiveGaps { omitted, always }
}

/// The write events of a value transfer's `write` port: the `let` writes added
/// by [`add_declaration_writes`], without the stores that only expand a
/// whole-binding assignment.
pub(super) fn shape_write_port_events(
    analysis: &mut ProcedureAnalysis<'_>,
    cancellation: &CancellationToken,
) -> Result<(), AnalysisStop> {
    add_declaration_writes(analysis, cancellation)?;
    drop_aggregate_copy_stores(analysis);
    // The added events are in source order again, so a row limit keeps a
    // stable prefix of the unlimited answer.
    analysis
        .events
        .sort_by_key(|event| (event.point.index(), event.index));
    for indices in &mut analysis.point_events {
        indices.clear();
    }
    for (position, event) in analysis.events.iter().enumerate() {
        analysis.point_events[event.point.index()].push(position);
    }
    Ok(())
}

/// Drop the stores the lowering emits, at the source mapping of a binding
/// assignment, for the by-value copy of an aggregate: `s = t;` stores each
/// field of `t` into `s`, and `a = [x, y];` each element. The assignment's own
/// event is the write: a store per field or element repeats it with nothing
/// named at that site, as rows that cannot be told apart. Whatever the
/// location kind (field, index, dereference), a store written as itself
/// (`s.n = 1;`, `a[0] = x;`) has its own mapping and is kept.
fn drop_aggregate_copy_stores(analysis: &mut ProcedureAnalysis<'_>) {
    let sem = analysis.sem;
    // The mappings of the binding assignments of each point with a candidate.
    let mut assigned: HashMap<ProgramPointId, HashSet<SourceMappingId>> = HashMap::default();
    let mut drop = vec![false; analysis.events.len()];
    for (position, event) in analysis.events.iter().enumerate() {
        if event.kind != GuardedPathEventKind::Write {
            continue;
        }
        let Some(effect) = sem
            .point(event.point)
            .and_then(|point| point.events.get(event.index))
        else {
            continue;
        };
        if !matches!(effect.effect, SemanticEffect::MemoryStore { .. }) {
            continue;
        }
        let mappings = assigned.entry(event.point).or_insert_with(|| {
            sem.point(event.point)
                .into_iter()
                .flat_map(|point| point.events.iter())
                .filter_map(|effect| match effect.effect {
                    SemanticEffect::Assignment { target, .. }
                        if analysis_is_binding_write(analysis, target) =>
                    {
                        Some(effect.source)
                    }
                    _ => None,
                })
                .collect()
        });
        drop[position] = mappings.contains(&effect.source);
    }
    if !drop.contains(&true) {
        return;
    }
    let mut kept = drop.iter().map(|dropped| !dropped);
    analysis.events.retain(|_| kept.next().unwrap_or(true));
    for indices in &mut analysis.point_events {
        indices.clear();
    }
    for (position, event) in analysis.events.iter().enumerate() {
        analysis.point_events[event.point.index()].push(position);
    }
}

/// Add a write event for each live `let` write: an Assignment into a named
/// local that the syntax maps to a `let` declaration. Guarded paths leave
/// declarations out of their `write` events; a value transfer's `write` port
/// includes them, so only that operator calls this, after the shared
/// classification, and only for the `write` port.
///
/// The declaration index only classifies effects that already exist, so no event
/// or row is made from syntax alone. A `let` that binds one identifier writes it
/// at the assignment mapped to the whole declaration. A destructuring `let`
/// writes each local its pattern binds, at the assignment the lowering emits
/// after the pattern succeeds (mapped to the identifier or to the whole
/// declaration, so a let-else binds on its success route); each is marked
/// [`PATTERN_BINDING`], an open port. A pattern that binds no local writes no
/// lexical place and has no write port. Code another procedure owns (a closure
/// or async body) and unreachable code have no live effect here.
pub(super) fn add_declaration_writes(
    analysis: &mut ProcedureAnalysis<'_>,
    cancellation: &CancellationToken,
) -> Result<(), AnalysisStop> {
    let sem = analysis.sem;
    let lets = let_declarations(analysis);
    // One index for the whole procedure: exact declaration spans, and the
    // disjoint pattern spans of destructuring lets sorted by start.
    let simple: HashSet<(usize, usize)> = lets
        .iter()
        .filter(|declaration| declaration.simple)
        .map(|declaration| (declaration.span.start, declaration.span.end))
        .collect();
    let destructuring: HashSet<(usize, usize)> = lets
        .iter()
        .filter(|declaration| !declaration.simple)
        .map(|declaration| (declaration.span.start, declaration.span.end))
        .collect();
    let mut patterns: Vec<ByteRange<usize>> = lets
        .iter()
        .filter(|declaration| !declaration.simple)
        .map(|declaration| declaration.pattern_span.clone())
        .collect();
    patterns.sort_by_key(|span| span.start);
    let mut added = Vec::new();
    for point in sem.points() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        if !analysis.control.live(point.id) {
            continue;
        }
        // A flow into a local that an assignment at the same mapping also
        // makes is that assignment's companion, not another write.
        let assigned: HashSet<(ValueId, SourceMappingId)> = point
            .events
            .iter()
            .filter_map(|effect| match effect.effect {
                SemanticEffect::Assignment { target, .. } => Some((target, effect.source)),
                _ => None,
            })
            .collect();
        for (index, effect) in point.events.iter().enumerate() {
            let Some(binding) = let_binding(&effect.effect) else {
                continue;
            };
            let (target, operand) = (binding.target(), binding.operand());
            if mapping_is_synthetic(sem, effect.source)
                || !analysis_is_binding_write(analysis, target)
                || (binding.is_flow() && assigned.contains(&(target, effect.source)))
            {
                continue;
            }
            let span = analysis.span_of(effect.source);
            let key = (span.start, span.end);
            let at = patterns.partition_point(|pattern| pattern.start <= span.start);
            let in_pattern = at
                .checked_sub(1)
                .map(|at| &patterns[at])
                .is_some_and(|pattern| span.end <= pattern.end);
            let bound_by = binding.open_reason();
            let opens = if simple.contains(&key)
                && bound_by.is_none()
                && matches!(
                    classify_write(analysis, effect.source),
                    WriteClass::NotWrite
                ) {
                Vec::new()
            } else if destructuring.contains(&key)
                || in_pattern
                || (simple.contains(&key) && bound_by.is_some())
            {
                vec![(
                    GuardedPathOpenKind::WriteOriginUnclassified,
                    match bound_by {
                        Some(reason) => format!(
                            "{PATTERN_BINDING}: {reason}: the local is bound by a {} effect, not an assignment",
                            effect.effect.label()
                        ),
                        None => format!(
                            "{PATTERN_BINDING}: a destructuring `let` binds no single identifier"
                        ),
                    },
                )]
            } else {
                continue;
            };
            added.push(Event {
                kind: GuardedPathEventKind::Write,
                point: point.id,
                index,
                call_site: None,
                source: effect.source,
                raise: None,
                target_or_place: value_text(analysis, target),
                operands: operand
                    .and_then(|operand| value_text(analysis, operand))
                    .into_iter()
                    .collect(),
                async_mode: None,
                exit_or_panic_origin: None,
                opens,
                omitted_expansion: false,
                error_propagation: false,
                fallthrough: false,
                continuation_opens: Vec::new(),
            });
        }
    }
    for event in added {
        analysis.point_events[event.point.index()].push(analysis.events.len());
        analysis.events.push(event);
    }
    Ok(())
}
