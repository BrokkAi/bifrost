//! Query-local summaries for small Python guard helpers.
//!
//! The summary deliberately has a small, structural language.  It is useful
//! for helpers such as `callable(getattr(obj, "member", None))` while keeping
//! unresolved calls, rebinding, control flow, and dynamic expressions
//! conservative.  All syntax access is through the prepared tree-sitter tree;
//! there is no source-text parser here.

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelNamespace;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::python::conditional_special_form_semantics;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::python::narrowing_annotation;
use std::collections::HashMap;

use brokk_bifrost_core::analyzer::common::try_node_source_text as node_text;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_python::bindings::{
    PythonLexicalNameResolution, python_comprehension_binds_name_at,
    python_direct_scope_bindings_bounded, python_executable_scope_children,
    python_type_parameter_binds_name_at,
};
use brokk_bifrost_python::syntax::python_plain_string_literal;
use tree_sitter::Node;

use crate::analyzer::python::lexical_scope::python_lexical_scope_inventory_bounded;

use crate::analyzer::python::type_flow::PythonTypeFlowAdapter;

use crate::analyzer::python::type_flow::builtin_base_is_unshadowed;

use crate::analyzer::python::type_flow::current_indexed_prepared;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::node_at_span;

use crate::analyzer::python::type_flow::prepared_for_procedure;

use crate::analyzer::python::type_flow::python_analyzer;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::CallGuardOutcome;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassIdentity;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassSeed;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ExternalClassCache;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::MemberLookup;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::NarrowingVerdict;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::UnknownReason;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::external_class_identity;

use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;
use brokk_bifrost_analysis::analyzer::semantic::type_flow::{CallActual, GuardCallActuals};
use brokk_bifrost_analysis::analyzer::semantic::{
    ArgumentDomain, CallArgumentExpansion, CallInvocationMode, GuardFact, GuardPredicate,
    ProcedureHandle, ProgramPointId, SemanticCallSite, SourceMappingKind, SourceSpan, ValueId,
};

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiConditionalTypeOutcome;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiConditionalTypeSemantics;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiConditionalTypeSubject;

use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiTypeExpression;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelArgumentBinding;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallApplication;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::bind_semantic_model_arguments;

use brokk_bifrost_analysis::analyzer::semantic_model::semantic_model_callable_family_id;

use crate::analyzer::python::NativeImportedSymbol;

use crate::analyzer::python::python_native_imported_symbol;

use crate::analyzer::usages::get_definition::python::PythonDefinitionBatchOperation;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::capabilities::Cancelled;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_python::diagnostics::is_python_builtin_or_constant;

const MAX_BODY_NODES: usize = 512;
const MAX_EXPRESSION_DEPTH: usize = 64;
const MAX_BINDING_NODES: usize = 32_768;

/// Classify an opaque guard call: a modeled workspace helper narrows its
/// argument, and a predicate call whose callee cannot be modeled reports that
/// the argument is constrained in a way the class-set domain cannot name.
pub(crate) fn call_guard_narrowing(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    guard: &GuardFact,
    atoms: &[&ClassIdentity],
    member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
    cancellation: &CancellationToken,
) -> CallGuardOutcome {
    guard_call_outcome(
        adapter,
        workspace,
        procedure,
        guard,
        atoms,
        member_lookup,
        cancellation,
    )
    .unwrap_or(CallGuardOutcome::NoConstraint)
}

/// Run one guard-summary hook under `cancellation`. This boundary decides
/// whether the answer stands: it polls before the body and again after it,
/// so a body that returns early, or whose lookup the token stopped and that
/// then answered as if nothing were available, still reports `Cancelled`.
/// Polls inside a body only stop work early. They sit at the top of each
/// loop that reads syntax, the value index or another polled helper, and
/// before each lookup outside the procedure's own facts; a pass that only
/// compares, copies or sorts facts already in memory is not polled.
pub(crate) fn unless_cancelled<T>(
    cancellation: &CancellationToken,
    body: impl FnOnce() -> Result<T, Cancelled>,
) -> Result<T, Cancelled> {
    poll(cancellation)?;
    let answer = body()?;
    poll(cancellation)?;
    Ok(answer)
}

/// The procedure's own prepared syntax, or `None` when it is unavailable.
fn procedure_syntax(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: &CancellationToken,
) -> Result<Option<std::sync::Arc<PreparedSyntaxTree>>, Cancelled> {
    poll(cancellation)?;
    let Some(file) = file_for_locator(workspace, procedure.semantics().locator()) else {
        return Ok(None);
    };
    poll(cancellation)?;
    Ok(prepared_for_procedure(workspace, procedure, &file).ok())
}

fn poll(cancellation: &CancellationToken) -> Result<(), Cancelled> {
    if cancellation.is_cancelled() {
        Err(Cancelled)
    } else {
        Ok(())
    }
}

fn ordinary_calls<'a>(
    procedure: &'a ProcedureHandle,
    cancellation: &CancellationToken,
) -> Result<Vec<(usize, usize, &'a SemanticCallSite)>, Cancelled> {
    let semantics = procedure.semantics();
    let locator = semantics.locator();
    let exact_span = |source| {
        let mapping = semantics.source_mapping(source)?;
        (mapping.kind == SourceMappingKind::Exact && mapping.locator.path() == locator.path())
            .then(|| mapping.locator.anchor().span())
    };
    let mut calls = Vec::new();
    for call in semantics.call_sites() {
        poll(cancellation)?;
        if !matches!(call.invocation_mode, CallInvocationMode::Ordinary) {
            continue;
        }
        let Some(span) = call
            .result
            .and_then(|result| exact_span(semantics.value(result)?.source))
        else {
            continue;
        };
        calls.push((span.start_byte() as usize, span.end_byte() as usize, call));
    }
    calls.sort_unstable_by_key(|&(start, end, _)| (start, end));

    Ok(calls)
}

fn tested_extent<'a>(
    procedure: &'a ProcedureHandle,
    prepared: &'a PreparedSyntaxTree,
) -> impl FnMut(&GuardFact) -> Option<(usize, usize)> + 'a {
    let semantics = procedure.semantics();
    let mut extent = source_extent(procedure, prepared);
    move |guard: &GuardFact| {
        let source = match guard.predicate {
            GuardPredicate::InstanceOf { value, .. }
            | GuardPredicate::HasMember { value, .. }
            | GuardPredicate::ExactClass { value, .. } => semantics.value(value)?.source,
            _ => guard.source,
        };
        extent(source)
    }
}

fn source_extent<'a>(
    procedure: &'a ProcedureHandle,
    prepared: &'a PreparedSyntaxTree,
) -> impl FnMut(brokk_bifrost_analysis::analyzer::semantic::SourceMappingId) -> Option<(usize, usize)> + 'a
{
    let semantics = procedure.semantics();
    let locator = semantics.locator();
    let exact_span = move |source| {
        let mapping = semantics.source_mapping(source)?;
        (mapping.kind == SourceMappingKind::Exact && mapping.locator.path() == locator.path())
            .then(|| mapping.locator.anchor().span())
    };
    // The operand extents of each comparison, collected once: a chain makes
    // one decision per adjacent operand pair.
    let mut comparisons = HashMap::<usize, Vec<(usize, usize)>>::new();
    move |source| {
        let span = exact_span(source)?;
        let start = span.start_byte() as usize;
        let end = span.end_byte() as usize;
        let node = node_at_span(prepared, span)?;
        if node.kind() == "comparison_operator"
            && node.start_byte() < start
            && end < node.end_byte()
        {
            let operands = comparisons.entry(node.id()).or_insert_with(|| {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .filter(|operand| !operand.is_extra())
                    .map(|operand| (operand.start_byte(), operand.end_byte()))
                    .collect()
            });
            let right = operands.partition_point(|&(_, stop)| stop <= start);
            let (left, _) = *operands.get(right.checked_sub(1)?)?;
            let &(next, stop) = operands.get(right)?;
            return (next >= end).then_some((left, stop));
        }
        Some((start, end))
    }
}

pub(crate) fn saved_result_sites(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<
    brokk_bifrost_analysis::analyzer::semantic::type_flow::SavedResultSites,
    brokk_bifrost_core::analyzer::capabilities::Cancelled,
> {
    use brokk_bifrost_analysis::analyzer::semantic::type_flow::{
        SavedResultRead, SavedResultRow, SavedResultSites,
    };
    let poll = || poll(cancellation);
    let semantics = procedure.semantics();
    let mut out = SavedResultSites::default();
    if semantics.guard_facts().is_empty() {
        return Ok(out);
    }
    let calls = ordinary_calls(procedure, cancellation)?;
    if calls.is_empty() {
        return Ok(out);
    }
    let Some(prepared) = procedure_syntax(workspace, procedure, cancellation)? else {
        return Ok(out);
    };
    let exact_span = |source| {
        let mapping = semantics.source_mapping(source)?;
        (mapping.kind == SourceMappingKind::Exact
            && mapping.locator.path() == semantics.locator().path())
        .then(|| mapping.locator.anchor().span())
    };
    let value_extent = |value| {
        let span = exact_span(semantics.value(value)?.source)?;
        Some((span.start_byte() as usize, span.end_byte() as usize))
    };
    let mut reads = Vec::new();
    let mut assignments = Vec::new();
    for point in semantics.points() {
        poll()?;
        for (i, event) in point.events.iter().enumerate() {
            poll()?;
            if let Some((read, temp)) = SavedResultRead::at(semantics, point.id, i)
                && let Some((start, end)) = value_extent(temp)
            {
                reads.push((start, end, read.binding));
            }
            if let brokk_bifrost_analysis::analyzer::semantic::SemanticEffect::Assignment {
                target,
                value,
            } = event.effect
                && semantics
                    .value(target)
                    .expect("assignment target exists")
                    .kind
                    .is_binding()
            {
                assignments.push((exact_span(point.source), target, value));
            }
        }
    }
    // Visit the first target of a chain first. Cache all target extents,
    // including those of nested assignment nodes, in one descent.
    assignments.sort_unstable_by_key(|(span, _, _)| span.map(|s| s.start_byte()));
    let mut inputs = HashMap::new();
    let mut by_extent = HashMap::new();
    for (span, target, value) in assignments {
        poll()?;
        let mut rhs = None;
        let mut augmented = false;
        if let Some(span) = span {
            let key = (span.start_byte() as usize, span.end_byte() as usize);
            if let Some(&cached) = inputs.get(&key) {
                (rhs, augmented) = cached;
            } else if let Some(mut node) = node_at_span(&prepared, span) {
                while matches!(
                    node.kind(),
                    "identifier"
                        | "pattern_list"
                        | "tuple_pattern"
                        | "list_pattern"
                        | "list_splat_pattern"
                        | "parenthesized_expression"
                        | "tuple"
                        | "list"
                ) {
                    let Some(parent) = node.parent() else {
                        break;
                    };
                    node = parent;
                }
                augmented = node.kind() == "augmented_assignment";
                match node.kind() {
                    "assignment" | "augmented_assignment" => {
                        let (targets, input) =
                            brokk_bifrost_python::imports::python_assignment_chain(node);
                        rhs = input.map(|n| (n.start_byte(), n.end_byte()));
                        for left in targets {
                            poll()?;
                            inputs.insert((left.start_byte(), left.end_byte()), (rhs, augmented));
                            inputs.insert((left.start_byte(), node.end_byte()), (rhs, augmented));
                        }
                    }
                    "named_expression" => {
                        rhs = node
                            .child_by_field_name("value")
                            .map(|n| (n.start_byte(), n.end_byte()))
                    }
                    _ => {}
                }
                inputs.insert(key, (rhs, augmented));
            }
        }
        let extent = value_extent(value)
            .filter(|&(start, end)| rhs.is_none_or(|(left, right)| left <= start && end <= right))
            .or(rhs);
        let i = *by_extent.entry(extent).or_insert_with(|| {
            out.rows.push(SavedResultRow {
                unlocated: extent.is_none(),
                ..Default::default()
            });
            out.rows.len() - 1
        });
        out.rows[i].targets.push(target);
        if augmented {
            out.rows[i].reads.push(target);
        }
    }
    if out.rows.is_empty() {
        return Ok(out);
    }
    // Process enclosing expressions before their contents. Only the nearest
    // row owns a call or read. Its parent depends on its targets instead.
    enum Item<'a> {
        Row(usize),
        Read(ValueId),
        Call(&'a SemanticCallSite),
    }
    let mut items = Vec::new();
    for (&extent, &i) in &by_extent {
        if let Some((start, end)) = extent {
            items.push((start, end, Item::Row(i)));
        }
    }
    reads.sort_unstable();
    for &(start, end, binding) in &reads {
        items.push((start, end, Item::Read(binding)));
    }
    for (start, end, call) in calls {
        items.push((start, end, Item::Call(call)));
    }
    items.sort_by_key(|(start, end, item)| {
        (
            *start,
            std::cmp::Reverse(*end),
            !matches!(item, Item::Row(_)),
        )
    });
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut values = ExtentValues::new(procedure, Some(&prepared), cancellation);
    for (start, end, item) in items {
        poll()?;
        while stack
            .last()
            .is_some_and(|&(stop, _)| start >= stop || end > stop)
        {
            stack.pop();
        }
        let owner = stack.last().map(|&(_, i)| i);
        match item {
            Item::Row(i) => {
                if let Some(parent) = owner {
                    let targets = out.rows[i].targets.clone();
                    out.rows[parent].reads.extend(targets);
                }
                stack.push((end, i));
            }
            Item::Read(binding) => {
                if let Some(i) = owner {
                    out.rows[i].reads.push(binding);
                }
            }
            Item::Call(call) => {
                if let Some(i) = owner.or_else(|| by_extent.get(&None).copied()) {
                    let handed = handed_values(call, &mut values)?;
                    out.rows[i].actuals.extend(handed.direct);
                    out.rows[i].actuals.extend(handed.listed);
                    // A call that never returns normally saves no result.
                    if handed.open
                        && let Some(continuation) = call.normal_continuation.target()
                    {
                        out.rows[i].open.push(continuation);
                    }
                }
            }
        }
    }
    let mut extent = source_extent(procedure, &prepared);
    for guard in semantics.guard_facts() {
        poll()?;
        out.guard_reads
            .push(extent(guard.source).map(|(start, end)| {
                reads[reads.partition_point(|&(pos, _, _)| pos < start)..]
                    .iter()
                    .take_while(|&&(pos, _, _)| pos < end)
                    .filter_map(|&(_, stop, binding)| (stop <= end).then_some(binding))
                    .collect()
            }));
    }
    Ok(out)
}

/// The call whose result an opaque decision tests, with the point where it
/// returns. It is the call that continues into the decision. A `finally`
/// body is lowered once per way out of its `try`, so the result alone names
/// every copy of the call.
fn tested_call<'a>(
    procedure: &'a ProcedureHandle,
    guard: &GuardFact,
) -> Option<(&'a SemanticCallSite, ProgramPointId)> {
    let semantics = procedure.semantics();
    let subject = guard.subject?;
    let (call, continuation) = semantics
        .predecessor_edges(guard.point)
        .find_map(|(_, edge)| {
            Some((
                semantics.call_result_site_ids(subject, edge.source_point)?,
                edge.source_point,
            ))
        })?;
    let [call] = call else {
        panic!("one call produces a result at one continuation");
    };
    let call = semantics
        .call_site(*call)
        .expect("the call-result index names a live call site");
    matches!(call.invocation_mode, CallInvocationMode::Ordinary).then_some((call, continuation))
}

/// The values the procedure maps exactly to a source extent in its own file,
/// indexed on first use. Only a spread written as a literal display needs
/// the index.
struct ExtentValues<'a> {
    procedure: &'a ProcedureHandle,
    prepared: Option<&'a PreparedSyntaxTree>,
    cancellation: &'a CancellationToken,
    index: Option<HashMap<(usize, usize), Vec<ValueId>>>,
}

impl<'a> ExtentValues<'a> {
    fn new(
        procedure: &'a ProcedureHandle,
        prepared: Option<&'a PreparedSyntaxTree>,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self {
            procedure,
            prepared,
            cancellation,
            index: None,
        }
    }

    fn span(&self, value: ValueId) -> Option<SourceSpan> {
        let semantics = self.procedure.semantics();
        let mapping = semantics.source_mapping(semantics.value(value)?.source)?;
        (mapping.kind == SourceMappingKind::Exact
            && mapping.locator.path() == semantics.locator().path())
        .then(|| mapping.locator.anchor().span())
    }

    /// The syntax node a value maps to exactly.
    fn node(&self, value: ValueId) -> Option<Node<'a>> {
        let span = self.span(value)?;
        node_at_span(self.prepared?, span).filter(|node| {
            node.start_byte() == span.start_byte() as usize
                && node.end_byte() == span.end_byte() as usize
        })
    }

    /// The values, other than bindings, that evaluate exactly `node`.
    fn values_of(&mut self, node: Node<'_>) -> Result<&[ValueId], Cancelled> {
        if self.index.is_none() {
            let mut index = HashMap::<(usize, usize), Vec<ValueId>>::new();
            for value in self.procedure.semantics().values() {
                poll(self.cancellation)?;
                if value.kind.is_binding() {
                    continue;
                }
                if let Some(span) = self.span(value.id) {
                    index
                        .entry((span.start_byte() as usize, span.end_byte() as usize))
                        .or_default()
                        .push(value.id);
                }
            }
            self.index = Some(index);
        }
        Ok(self
            .index
            .as_ref()
            .expect("the index was just built")
            .get(&(node.start_byte(), node.end_byte()))
            .map_or(&[], Vec::as_slice))
    }
}

/// The values one call was handed: its direct arguments, the contents its
/// spreads list, and whether a spread hands over contents the syntax cannot
/// list.
#[derive(Default)]
struct Handed {
    direct: Vec<ValueId>,
    listed: Vec<ValueId>,
    open: bool,
}

/// The values a call was handed: each direct argument, and the contents of
/// each spread written as a literal display. `*` over a tuple, list or set
/// display hands over its elements and over a dict display its keys; `**`
/// over a dict display hands over its values. A spread nested in such a
/// display is unpacked the same way. Any other spread, such as `*args`, or
/// a display element no value evaluates, leaves the call open.
fn handed_values(
    call: &SemanticCallSite,
    extents: &mut ExtentValues<'_>,
) -> Result<Handed, Cancelled> {
    let mut handed = Handed::default();
    let mut leaves = Vec::new();
    for argument in &call.arguments {
        poll(extents.cancellation)?;
        match argument.expansion {
            CallArgumentExpansion::Direct(_) => handed.direct.push(argument.value),
            CallArgumentExpansion::Spread(ref domain) => {
                let listed = match (extents.node(argument.value), extents.prepared) {
                    (Some(operand), Some(prepared)) => display_contents(
                        operand,
                        domain.clone(),
                        prepared.source(),
                        &mut leaves,
                        extents.cancellation,
                    )?,
                    _ => false,
                };
                handed.open |= !listed;
            }
            CallArgumentExpansion::Unclassified | CallArgumentExpansion::LastFormal => {
                handed.open = true;
            }
        }
    }
    for leaf in leaves {
        poll(extents.cancellation)?;
        let values = extents.values_of(leaf)?;
        handed.open |= values.is_empty();
        handed.listed.extend_from_slice(values);
    }
    Ok(handed)
}

/// Add the expressions one spread over `operand` hands over to `leaves`, or
/// return false when the operand is not a literal display. A display can be
/// as large as the file, so the walk polls `cancellation`. Walks nested
/// spreads in source order with an explicit stack, so that for `**` a later
/// entry with the same plain string key replaces an earlier one, as in
/// `**{"k": v, **{"k": w}}`. Any other key may or may not collide, so the
/// earlier value is kept.
fn display_contents<'tree, 'source>(
    operand: Node<'tree>,
    domain: ArgumentDomain,
    source: &'source str,
    leaves: &mut Vec<Node<'tree>>,
    cancellation: &CancellationToken,
) -> Result<bool, Cancelled> {
    enum Work<'tree> {
        /// The operand of a spread, which must be a literal display.
        Display(Node<'tree>, ArgumentDomain),
        /// An element of a tuple, list or set display.
        Element(Node<'tree>),
        /// An entry of a dict display.
        Entry(Node<'tree>, ArgumentDomain),
    }
    let splat_operand = |splat: Node<'tree>| {
        let mut cursor = splat.walk();
        splat
            .named_children(&mut cursor)
            .find(|child| child.kind() != "comment")
    };
    // A flat display can hold as many entries as the file, so listing them
    // polls too.
    let runtime_children = |node: Node<'tree>| {
        let mut cursor = node.walk();
        let mut children = Vec::new();
        for child in node.named_children(&mut cursor) {
            poll(cancellation)?;
            if child.kind() != "comment" {
                children.push(child);
            }
        }
        Ok::<_, Cancelled>(children)
    };
    // The values a `**` spread passes, with their plain string keys.
    // A replaced value leaves `None` in its slot; `latest` indexes the slot
    // of each plain string key's current value.
    let mut keyword_values = Vec::<Option<Node<'tree>>>::new();
    let mut latest = HashMap::<&'source str, usize>::new();
    let mut stack = vec![Work::Display(operand, domain)];
    while let Some(work) = stack.pop() {
        poll(cancellation)?;
        match work {
            Work::Display(node, domain) => {
                let node = brokk_bifrost_python::structural::python_unwrap_parenthesized(node);
                match (node.kind(), &domain) {
                    ("tuple" | "list" | "set", ArgumentDomain::Positional) => {
                        stack.extend(runtime_children(node)?.into_iter().rev().map(Work::Element))
                    }
                    ("dictionary", ArgumentDomain::Positional | ArgumentDomain::Keyword) => stack
                        .extend(
                            runtime_children(node)?
                                .into_iter()
                                .rev()
                                .map(|child| Work::Entry(child, domain.clone())),
                        ),
                    _ => return Ok(false),
                }
            }
            Work::Element(node) => match node.kind() {
                "list_splat" => match splat_operand(node) {
                    Some(inner) => stack.push(Work::Display(inner, ArgumentDomain::Positional)),
                    None => return Ok(false),
                },
                _ => leaves.push(node),
            },
            Work::Entry(node, domain) => match (node.kind(), &domain) {
                ("pair", ArgumentDomain::Keyword) => {
                    let Some(value) = node.child_by_field_name("value") else {
                        return Ok(false);
                    };
                    let key = node.child_by_field_name("key").and_then(|key| {
                        python_plain_string_literal(
                            brokk_bifrost_python::structural::python_unwrap_parenthesized(key),
                            source,
                        )
                    });
                    if let Some(key) = key
                        && let Some(earlier) = latest.insert(key, keyword_values.len())
                    {
                        keyword_values[earlier] = None;
                    }
                    keyword_values.push(Some(value));
                }
                ("pair", _) => match node.child_by_field_name("key") {
                    Some(key) => leaves.push(key),
                    None => return Ok(false),
                },
                ("dictionary_splat", _) => match splat_operand(node) {
                    Some(inner) => stack.push(Work::Display(inner, domain)),
                    None => return Ok(false),
                },
                _ => return Ok(false),
            },
        }
    }
    leaves.extend(keyword_values.into_iter().flatten());
    Ok(true)
}

/// The values handed to the ordinary calls nested in each decision's tested
/// expression, each with the point where its call returns, and those handed
/// to the call the decision tests directly. Every call copy counts, including
/// each lowering of a finally block.
pub(crate) fn condition_actuals(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    cancellation: &CancellationToken,
) -> Result<Vec<GuardCallActuals>, Cancelled> {
    let semantics = procedure.semantics();
    if semantics.guard_facts().is_empty() || semantics.call_sites().is_empty() {
        return Ok(Vec::new());
    }
    let calls = ordinary_calls(procedure, cancellation)?;
    // Python assigns exact node sources to truth tests and operator sources
    // to comparisons. Without matching syntax retain the original guard
    // behavior: this hook adds uncertainty only and never proves a class.
    let prepared = procedure_syntax(workspace, procedure, cancellation)?;
    let mut extent = prepared
        .as_ref()
        .map(|prepared| tested_extent(procedure, prepared));
    let mut values = ExtentValues::new(procedure, prepared.as_deref(), cancellation);
    semantics
        .guard_facts()
        .iter()
        .map(|guard| {
            poll(cancellation)?;
            let mut handed = GuardCallActuals::default();
            if matches!(guard.predicate, GuardPredicate::Opaque { .. })
                && let Some((call, continuation)) = tested_call(procedure, guard)
            {
                let call = handed_values(call, &mut values)?;
                let actual = |value| CallActual {
                    value,
                    continuation: Some(continuation),
                };
                handed.tested = call.direct.into_iter().map(actual).collect();
                handed.tested_spread = call.listed.into_iter().map(actual).collect();
                handed.tested_open = call.open.then_some(continuation);
            }
            if let Some((start, end)) = extent.as_mut().and_then(|extent| extent(guard)) {
                let first = calls.partition_point(|&(pos, _, _)| pos < start);
                for &(_, stop, call) in calls[first..].iter().take_while(|&&(pos, _, _)| pos < end)
                {
                    // One tested expression can hold any number of calls.
                    poll(cancellation)?;
                    // The direct opaque call belongs to call_guard_narrowing.
                    if stop > end
                        || (matches!(guard.predicate, GuardPredicate::Opaque { .. })
                            && call.result == guard.subject)
                    {
                        continue;
                    }
                    let continuation = call.normal_continuation.target();
                    let call = handed_values(call, &mut values)?;
                    handed
                        .nested
                        .extend(call.direct.into_iter().chain(call.listed).map(|value| {
                            CallActual {
                                value,
                                continuation,
                            }
                        }));
                    // A call that never returns normally hands nothing on.
                    if call.open
                        && let Some(continuation) = continuation
                    {
                        handed.nested_open.push(continuation);
                    }
                }
            }
            Ok(handed)
        })
        .collect()
}

/// `None` here is `NoConstraint`: the condition is not a predicate call on a
/// value this adapter recognizes.
fn guard_call_outcome(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    guard: &GuardFact,
    atoms: &[&ClassIdentity],
    member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
    cancellation: &CancellationToken,
) -> Option<CallGuardOutcome> {
    if !matches!(guard.predicate, GuardPredicate::Opaque { .. }) {
        return None;
    }
    let semantics = procedure.semantics();
    let subject = guard.subject?;
    let subject_value = semantics.value(subject)?;
    let subject_mapping = semantics.source_mapping(subject_value.source)?;
    if subject_mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let file = file_for_locator(workspace, &subject_mapping.locator)?;
    let prepared = prepared_for_procedure(workspace, procedure, &file).ok()?;
    let call_node = node_at_span(&prepared, subject_mapping.locator.anchor().span())?;
    if call_node.kind() != "call" {
        return None;
    }
    let (call, _) = tested_call(procedure, guard)?;
    // A call the engine cannot model constrains each value it was handed, so
    // every directly passed argument is a subject. What a spread hands over
    // reaches the engine through `condition_actuals` instead, which lists it
    // once per procedure.
    let values = call
        .arguments
        .iter()
        .filter(|argument| matches!(argument.expansion, CallArgumentExpansion::Direct(_)))
        .map(|argument| argument.value)
        .collect::<Vec<_>>();
    if values.is_empty()
        && call
            .arguments
            .iter()
            .all(|argument| matches!(argument.expansion, CallArgumentExpansion::Direct(_)))
    {
        return None;
    }
    // A modeled predicate classifies its first argument, which must be the
    // first one written and passed positionally.
    let narrowed = call.arguments.first().filter(|argument| {
        argument.keyword.is_none()
            && matches!(
                argument.expansion,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional)
            )
    });

    let function = call_node.child_by_field_name("function")?;
    // One native operation serves every lookup this guard needs: the callee,
    // and the annotation head of a workspace helper in another file.
    let python = python_analyzer(workspace);
    let _scope = AnalyzerQueryScope::with_cancellation(python, cancellation);
    let mut operation =
        PythonDefinitionBatchOperation::new(python).with_cancellation(Some(cancellation.clone()));
    // Resolving the callee scans bindings before the operation first checks
    // its token. A stopped request answers anything here; the hook boundary
    // reports it as cancelled.
    if cancellation.is_cancelled() {
        return None;
    }
    match exact_callee(workspace, &mut operation, &file, &prepared, function) {
        GuardCallee::Unmodeled => return Some(CallGuardOutcome::Unmodeled { values }),
        GuardCallee::Workspace(target) => {
            assert!(
                call.receiver.is_none(),
                "a workspace-name callee is an identifier, which has no receiver"
            );
            // A return annotation that names a predicate form is the function's
            // own contract, so it decides the call even without a body summary.
            match workspace_annotation_target(adapter, workspace, &mut operation, &target) {
                AnnotationContract::Open => return Some(CallGuardOutcome::Unmodeled { values }),
                AnnotationContract::Form(semantics, class) => {
                    return Some(match single_positional_value(call) {
                        Some(value) => predicate_refinement_outcome(
                            adapter, workspace, atoms, value, semantics, class,
                        ),
                        None => CallGuardOutcome::Unmodeled { values },
                    });
                }
                AnnotationContract::Absent => {}
            }
            if let Some(argument) = narrowed
                && let Some(verdicts) =
                    workspace_summary_verdicts(workspace, &target, call, atoms, member_lookup)
            {
                return Some(CallGuardOutcome::Narrowed {
                    value: argument.value,
                    verdicts,
                });
            }
        }
        GuardCallee::External { module, member } => {
            if let Some(outcome) = external_predicate_refinement(
                adapter,
                workspace,
                &format!("{module}.{member}"),
                call,
                atoms,
            ) {
                return Some(outcome);
            }
        }
    }
    Some(CallGuardOutcome::Unmodeled { values })
}

/// What a guard condition's callee names.
enum GuardCallee {
    /// An exactly bound external callable: an imported symbol this file's
    /// import binder places, or an unshadowed builtin.
    External { module: String, member: String },
    /// The uniquely bound workspace declaration the native lookup selected.
    /// The workspace summary may still read its body.
    Workspace(CodeUnit),
    /// Any other callee: a method, a local or rebound name, a computed callee,
    /// or a reference the native lookup left open. Which function runs is not
    /// proven, but the call was still handed its arguments, so it constrains
    /// them in a way this adapter cannot name.
    Unmodeled,
}

/// The callee a guard condition names, when the engine can say which callable
/// the reference is, and `Unmodeled` when it cannot.
fn exact_callee(
    workspace: &WorkspaceAnalyzer,
    operation: &mut PythonDefinitionBatchOperation<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    prepared: &PreparedSyntaxTree,
    function: Node<'_>,
) -> GuardCallee {
    let source = prepared.source();
    let root = prepared.tree().root_node();
    let is_name = function.kind() == "identifier";
    // For `module.predicate(value)` the name that must not be rebound is the
    // module's.
    let binder = if is_name {
        Some(function)
    } else {
        function
            .child_by_field_name("object")
            .filter(|object| function.kind() == "attribute" && object.kind() == "identifier")
    };
    let Some((binder, binder_name)) =
        binder.and_then(|binder| Some((binder, node_text(binder, source)?)))
    else {
        return GuardCallee::Unmodeled;
    };
    if unbound_at_reference(binder, source, MAX_BINDING_NODES) == Some(true)
        && unique_module_binding(root, binder_name, source).is_some()
    {
        return match python_native_imported_symbol(
            workspace.analyzer(),
            file,
            source,
            prepared.tree(),
            function,
            operation,
        ) {
            NativeImportedSymbol::External { module, member, .. } => {
                GuardCallee::External { module, member }
            }
            // An attribute callee names a workspace function only through a
            // module qualifier, which this guard does not summarize.
            NativeImportedSymbol::Workspace(target) if is_name => GuardCallee::Workspace(target),
            NativeImportedSymbol::Workspace(_)
            | NativeImportedSymbol::Open(_)
            | NativeImportedSymbol::NotBound => GuardCallee::Unmodeled,
        };
    }
    // A builtin needs no module binding: the name resolves to `builtins` when
    // no enclosing scope binds it.
    if is_name
        && is_python_builtin_or_constant(binder_name)
        && builtin_base_is_unshadowed(function, source) == Some(true)
    {
        return GuardCallee::External {
            module: "builtins".to_owned(),
            member: binder_name.to_owned(),
        };
    }
    GuardCallee::Unmodeled
}

/// Summarize a uniquely resolved single-parameter workspace helper.
fn workspace_summary_verdicts(
    workspace: &WorkspaceAnalyzer,
    target: &CodeUnit,
    call: &SemanticCallSite,
    atoms: &[&ClassIdentity],
    member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
) -> Option<Vec<NarrowingVerdict>> {
    if call.arguments.len() != 1 {
        return None;
    }
    let python = python_analyzer(workspace);
    let target_prepared = current_indexed_prepared(python, target.source())?;
    let target_function = target_function_node(python, &target_prepared, target)?;
    if !ordinary_workspace_function(target, target_function) {
        return None;
    }
    let target_name = target_function.child_by_field_name("name")?;
    if unique_module_binding(
        target_prepared.tree().root_node(),
        node_text(target_name, target_prepared.source())?,
        target_prepared.source(),
    )? != target_name
    {
        return None;
    }
    let parameter = single_positional_parameter(target_function, target_prepared.source())?;
    let expression = summarize_body(target_function, target_prepared.source(), &parameter)?;
    if !expression.depends_on_member() {
        return None;
    }
    Some(
        atoms
            .iter()
            .map(|atom| expression.evaluate(atom, member_lookup))
            .map(verdict_from_truth)
            .collect(),
    )
}

/// Both annotation and standardized evidence enter the same exact binding and
/// branch-semantics path. Unsupported targets keep their source structure and
/// yield explicit uncertainty; the class domain never erases type arguments.
fn external_predicate_refinement(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    canonical: &str,
    call: &SemanticCallSite,
    atoms: &[&ClassIdentity],
) -> Option<CallGuardOutcome> {
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published()?;
    let symbols = overlay.symbols_named_for(canonical, "python");
    if semantic_model_callable_family_id(&symbols.records).is_none()
        || symbols.records.iter().any(|symbol| {
            symbol.qualified_name != canonical
                || symbol.language != Language::Python.config_label()
                || symbol.kind != SemanticModelSymbolKind::Function
                || symbol.has_receiver()
                || symbol.provenance.ambiguous
                || (symbol.provenance.completeness != SemanticModelCompleteness::Complete
                    && !symbol.callable_family_complete)
        })
    {
        return None;
    }
    let mut positional = Vec::new();
    let mut named = Vec::new();
    let mut labels = Vec::new();
    for argument in &call.arguments {
        match (&argument.expansion, &argument.keyword) {
            (CallArgumentExpansion::Direct(ArgumentDomain::Positional), None) => {
                positional.push(argument.value)
            }
            (CallArgumentExpansion::Direct(ArgumentDomain::Keyword), Some(label)) => {
                named.push(argument.value);
                labels.push(label.to_string());
            }
            _ => return None,
        }
    }
    let application = SemanticModelCallApplication::structured(positional.len(), labels, false);
    let values = positional.into_iter().chain(named).collect::<Vec<_>>();
    let mut agreed = None;
    for symbol in &symbols.records {
        // A missing shape could hide an applicable overload.
        let signature = symbol.structured_signature()?;
        let parameter_ordinals = match bind_semantic_model_arguments(signature, &application) {
            SemanticModelArgumentBinding::Exact { parameter_ordinals } => parameter_ordinals,
            SemanticModelArgumentBinding::Mismatch => continue,
            SemanticModelArgumentBinding::PossibleSpread => return None,
        };
        let mut evidence = Vec::new();
        if let Some((semantics, target)) = signature.returns.as_ref().and_then(narrowing_annotation)
        {
            evidence.push((0usize, semantics, PredicateTarget::Annotation(target)));
        }
        let facts = overlay
            .conditional_type_refinements_for(symbol)
            .collect::<Vec<_>>();
        for fact in &facts {
            if !fact.is_complete() {
                return None;
            }
            let CsmiConditionalTypeSubject::Parameter { position } = fact.payload.subject;
            let CsmiConditionalTypeOutcome::Supported { semantics, target } = &fact.payload.outcome
            else {
                return None;
            };
            evidence.push((
                position as usize,
                *semantics,
                PredicateTarget::Standard(target),
            ));
        }
        if evidence.is_empty() {
            return None;
        }
        for (ordinal, semantics, target) in evidence {
            let parameter = signature.parameters.get(ordinal)?;
            if parameter.variadic {
                return None;
            }
            let mut arguments = parameter_ordinals
                .iter()
                .enumerate()
                .filter(|(_, parameter)| **parameter == ordinal);
            let (argument, _) = arguments.next()?;
            if arguments.next().is_some() {
                return None;
            }
            let value = values[argument];
            let class = predicate_target_class(&overlay, symbol, target);
            let current = (value, semantics, class);
            if let Some(previous) = &agreed {
                if previous != &current {
                    return None;
                }
            } else {
                agreed = Some(current);
            }
        }
    }
    let (value, semantics, class) = agreed?;
    Some(predicate_refinement_outcome(
        adapter, workspace, atoms, value, semantics, class,
    ))
}

/// The branch outcome of one resolved predicate. Native annotations and
/// standardized facts both reach this point, so they cannot disagree about what
/// a branch means. `TypeIs` intersects the candidates on true and excludes
/// them on false. `TypeGuard` replaces them on true and leaves false unchanged.
/// A target the class domain cannot decide is explicit uncertainty.
fn predicate_refinement_outcome(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    atoms: &[&ClassIdentity],
    value: ValueId,
    semantics: CsmiConditionalTypeSemantics,
    class: Option<ClassIdentity>,
) -> CallGuardOutcome {
    let overlay = workspace
        .analyzer()
        .semantic_model_overlay_read()
        .published();
    let class = class.filter(|class| {
        adapter.guard_classes_have_supported_instance_checks(
            workspace,
            std::slice::from_ref(class),
            overlay.as_deref(),
        )
    });
    match semantics {
        CsmiConditionalTypeSemantics::PositiveOnly => CallGuardOutcome::Replaced {
            value,
            target: class
                .map(ClassSeed::ClassWithOpenBound)
                .unwrap_or(ClassSeed::Unknown(UnknownReason::UnmodeledPredicate)),
        },
        CsmiConditionalTypeSemantics::Biconditional => {
            let Some(class) = class else {
                return CallGuardOutcome::Unmodeled {
                    values: vec![value],
                };
            };
            let verdicts = atoms
                .iter()
                .map(|atom| {
                    match adapter.instance_relation(workspace, atom, std::slice::from_ref(&class)) {
                        Some(true) => NarrowingVerdict::Keep,
                        Some(false) => NarrowingVerdict::Drop,
                        None => NarrowingVerdict::Incomplete(UnknownReason::UnmodeledGuard {
                            class: class.qualified_name().into(),
                        }),
                    }
                })
                .collect();
            CallGuardOutcome::Intersected {
                value,
                verdicts,
                target: ClassSeed::ClassWithOpenBound(class),
            }
        }
    }
}

/// A workspace predicate states its outcome in its own return annotation,
/// `-> TypeIs[C]` or `-> TypeGuard[C]`, where the special form is the one this
/// file's import binder proves. `Absent` means the callee has no such
/// annotation. Otherwise the annotation is the contract: a target the class
/// domain cannot decide yields `None` for the class, which the caller reports
/// as unmodeled. A head the native lookup leaves open may be such a form, so
/// it is `Open`, never `Absent`.
enum AnnotationContract {
    Form(CsmiConditionalTypeSemantics, Option<ClassIdentity>),
    Absent,
    Open,
}

fn workspace_annotation_target(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    operation: &mut PythonDefinitionBatchOperation<'_>,
    target: &CodeUnit,
) -> AnnotationContract {
    let python = python_analyzer(workspace);
    let Some(target_prepared) = current_indexed_prepared(python, target.source()) else {
        return AnnotationContract::Absent;
    };
    let Some(target_function) = target_function_node(python, &target_prepared, target) else {
        return AnnotationContract::Absent;
    };
    let Some((head, argument)) = target_function
        .child_by_field_name("return_type")
        .and_then(subscripted_return_annotation)
    else {
        return AnnotationContract::Absent;
    };
    let (module, member) = match python_native_imported_symbol(
        workspace.analyzer(),
        target.source(),
        target_prepared.source(),
        target_prepared.tree(),
        head,
        operation,
    ) {
        NativeImportedSymbol::External { module, member, .. } => (module, member),
        NativeImportedSymbol::Open(_) => return AnnotationContract::Open,
        NativeImportedSymbol::Workspace(_) | NativeImportedSymbol::NotBound => {
            return AnnotationContract::Absent;
        }
    };
    let Some(semantics) = conditional_special_form_semantics(&format!("{module}.{member}")) else {
        return AnnotationContract::Absent;
    };
    let class = predicate_annotation_class(
        adapter,
        workspace,
        target,
        &target_prepared,
        target_function,
        argument,
    );
    AnnotationContract::Form(semantics, class)
}

/// The class a workspace predicate annotation names. The annotation is a
/// contract only for an ordinary module-level function with one binding, and
/// only for a plain class name: a subscript, a tuple, or `Callable[...]` names
/// no single nominal class. Any failure to name the class leaves the target
/// unmodeled, which the caller reports for it.
fn predicate_annotation_class(
    adapter: &PythonTypeFlowAdapter,
    workspace: &WorkspaceAnalyzer,
    target: &CodeUnit,
    prepared: &PreparedSyntaxTree,
    function: Node<'_>,
    argument: Node<'_>,
) -> Option<ClassIdentity> {
    if !module_level_plain_function(target, function)
        || !matches!(argument.kind(), "identifier" | "attribute")
    {
        return None;
    }
    let name = function.child_by_field_name("name")?;
    if unique_module_binding(
        prepared.tree().root_node(),
        node_text(name, prepared.source())?,
        prepared.source(),
    )? != name
    {
        return None;
    }
    adapter
        .guard_class_expression(workspace, target.source(), prepared, argument)
        .ok()
}

/// The head and the type argument of a subscripted return annotation, such as
/// `TypeIs[C]`. A tuple of arguments comes back as its own node, which names no
/// single class.
fn subscripted_return_annotation(returns: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let annotation = if returns.kind() == "type" {
        returns.named_child(0)?
    } else {
        returns
    };
    let (head, argument) = match annotation.kind() {
        "subscript" => (
            annotation.child_by_field_name("value")?,
            annotation.child_by_field_name("subscript")?,
        ),
        // The bracketed arguments of a `generic_type` follow its name as one
        // `type_parameter` list.
        "generic_type" => {
            let parameters = annotation.named_child(1)?;
            let argument = if parameters.named_child_count() == 1 {
                parameters.named_child(0)?
            } else {
                parameters
            };
            (annotation.named_child(0)?, argument)
        }
        _ => return None,
    };
    let argument = if argument.kind() == "type" {
        argument.named_child(0)?
    } else {
        argument
    };
    Some((head, argument))
}

/// The subject of a predicate call that passes exactly one argument, by position.
fn single_positional_value(call: &SemanticCallSite) -> Option<ValueId> {
    match &call.arguments[..] {
        [argument]
            if argument.keyword.is_none()
                && matches!(
                    argument.expansion,
                    CallArgumentExpansion::Direct(ArgumentDomain::Positional)
                ) =>
        {
            Some(argument.value)
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum PredicateTarget<'a> {
    Annotation(&'a TypeRef),
    Standard(&'a CsmiTypeExpression),
}

#[derive(Clone, Copy)]
enum PredicateArguments<'a> {
    Annotation(&'a [TypeRef]),
    Standard(&'a [CsmiTypeExpression]),
}

impl<'a> PredicateArguments<'a> {
    fn is_empty(self) -> bool {
        match self {
            Self::Annotation(args) => args.is_empty(),
            Self::Standard(args) => args.is_empty(),
        }
    }
    fn single(self) -> Option<PredicateTarget<'a>> {
        match self {
            Self::Annotation([target]) => Some(PredicateTarget::Annotation(target)),
            Self::Standard([target]) => Some(PredicateTarget::Standard(target)),
            _ => None,
        }
    }
}

fn predicate_target_class(
    overlay: &SemanticModelOverlay,
    callable: &SemanticModelSymbol,
    target: PredicateTarget<'_>,
) -> Option<ClassIdentity> {
    let (symbol, arguments) = predicate_target_symbol(overlay, callable, target)?;
    if !arguments.is_empty() {
        // type[object] denotes all class objects: object is Python's universal
        // nominal bound and type is covariant. This exact specialization is
        // representable by the class-object domain. Other type arguments are
        // not erased: list[object], type[int], and structural targets remain
        // unsupported until a domain can preserve their additional constraint.
        if symbol.qualified_name != "builtins.type" {
            return None;
        }
        let (bound, nested) = predicate_target_symbol(overlay, callable, arguments.single()?)?;
        if bound.qualified_name != "builtins.object" || !nested.is_empty() {
            return None;
        }
    }
    external_class_identity(
        Some(overlay),
        Language::Python,
        &symbol.qualified_name,
        Some(&symbol.id),
        &mut ExternalClassCache::default(),
    )
}

fn predicate_target_symbol<'target>(
    overlay: &SemanticModelOverlay,
    callable: &SemanticModelSymbol,
    target: PredicateTarget<'target>,
) -> Option<(
    std::sync::Arc<SemanticModelSymbol>,
    PredicateArguments<'target>,
)> {
    let (name, id, arguments) = match target {
        PredicateTarget::Annotation(reference) if reference.contains_unknown() => return None,
        PredicateTarget::Annotation(TypeRef::Named {
            name,
            arguments,
            nullable: false,
        }) => (
            Some(name.as_str()),
            None,
            PredicateArguments::Annotation(arguments),
        ),
        PredicateTarget::Annotation(TypeRef::Declared {
            id,
            arguments,
            nullable: false,
        }) => (
            None,
            Some(id.as_str()),
            PredicateArguments::Annotation(arguments),
        ),
        PredicateTarget::Standard(CsmiTypeExpression::Reference(reference)) => (
            None,
            Some(reference.symbol.as_str()),
            PredicateArguments::Standard(&reference.arguments),
        ),
        _ => return None,
    };
    let records = match id {
        Some(id) => {
            let active = overlay.active_models()?;
            let reference = brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelSymbolRef {
                symbol_id: id.to_owned(),
                provider: brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelProvider::from(&callable.provenance),
            };
            let cancellation =
                brokk_bifrost_analysis::analyzer::i_analyzer::current_query_cancellation()
                    .unwrap_or_default();
            let brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(
                reference,
            ) = overlay
                .model_canonical_ref(
                    &reference,
                    &active.model_provider_selection(),
                    &cancellation,
                )
                .ok()?
            else {
                return None;
            };
            overlay
                .symbols_with_id_in_family(&reference.symbol_id, "python")
                .records
                .into_iter()
                .filter(|symbol| {
                    brokk_bifrost_analysis::analyzer::semantic_model::overlay::ModelProvider::from(
                        &symbol.provenance,
                    ) == reference.provider
                })
                .collect::<Vec<_>>()
        }
        None => overlay
            .symbols_named_in_family(name?, "python", SemanticModelNamespace::Unknown)
            .records
            .into_iter()
            .filter(|symbol| Some(symbol.qualified_name.as_str()) == name)
            .collect::<Vec<_>>(),
    };
    let [symbol] = records.as_slice() else {
        return None;
    };
    if symbol.kind != SemanticModelSymbolKind::Class || symbol.provenance.ambiguous {
        return None;
    }
    Some((std::sync::Arc::clone(symbol), arguments))
}

fn ordinary_workspace_function(target: &CodeUnit, node: Node<'_>) -> bool {
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    module_level_plain_function(target, node) && body_is_small_and_valid(body)
}

/// A synchronous, undecorated `def` at module level: the declaration a call
/// reaches, with no class, wrapper, or nesting in between.
fn module_level_plain_function(target: &CodeUnit, node: Node<'_>) -> bool {
    target.is_function()
        && !target.is_synthetic()
        && !target.owner_is_type_scope()
        && node.kind() == "function_definition"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "module")
        && !has_direct_token(node, "async")
}

fn target_function_node<'tree>(
    python: &crate::analyzer::python::PythonAnalyzer,
    prepared: &'tree PreparedSyntaxTree,
    target: &CodeUnit,
) -> Option<Node<'tree>> {
    let mut found = None;
    let mut seen = Vec::new();
    for range in python.ranges(target) {
        let Some(node) = prepared
            .tree()
            .root_node()
            .named_descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            continue;
        };
        if node.kind() != "function_definition"
            || node.start_byte() != range.start_byte
            || node.end_byte() != range.end_byte
            || seen.contains(&node.id())
        {
            continue;
        }
        seen.push(node.id());
        if found.replace(node).is_some() {
            return None;
        }
    }
    found
}

fn single_positional_parameter(function: Node<'_>, source: &str) -> Option<String> {
    let layout = formal_parameter_slots_for_owner(Language::Python, function, source)?;
    let [slot] = layout.slots.as_slice() else {
        return None;
    };
    if slot.receiver || slot.variadic.is_some() || !slot.passing_mode.accepts_positional() {
        return None;
    }
    slot.unique_name().map(str::to_owned)
}

/// A module binding must have exactly one structured declaration. This also
/// rejects import-plus-assignment and duplicate helper definitions.
fn unique_module_binding<'tree>(
    root: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let mut remaining = MAX_BINDING_NODES;
    let mut step = || {
        remaining = remaining.saturating_sub(1);
        remaining > 0
    };
    let mut found = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !step() || node.kind() == "wildcard_import" {
            return None;
        }
        for binding in python_direct_scope_bindings_bounded(node, source, &mut step)? {
            if node_text(binding.declaration, source) == Some(name)
                && found.replace(binding.declaration).is_some()
            {
                return None;
            }
        }
        stack.extend(python_executable_scope_children(node));
    }
    found
}

fn summarize_body(function: Node<'_>, source: &str, parameter: &str) -> Option<GuardSummary> {
    let body = function.child_by_field_name("body")?;
    let mut expressions = ExpressionBuilder {
        source,
        parameter,
        aliases: HashMap::new(),
        nodes: Vec::new(),
    };
    let mut result = None;
    for (index, statement) in runtime_children(body).into_iter().enumerate() {
        // A return must be the last statement, including otherwise unreachable
        // code: this summary's contract is one straight-line return.
        if result.is_some() {
            return None;
        }
        match statement.kind() {
            "expression_statement" => {
                let expression = only_runtime_child(statement)?;
                if index == 0 && matches!(expression.kind(), "string" | "concatenated_string") {
                    continue;
                }
                if expression.kind() != "assignment"
                    || expression.child_by_field_name("type").is_some()
                {
                    return None;
                }
                let left = expression.child_by_field_name("left")?;
                if left.kind() != "identifier" {
                    return None;
                }
                let name = node_text(left, source)?;
                if name == parameter {
                    return None;
                }
                let right = expression.child_by_field_name("right")?;
                let value = expressions.lower(right, MAX_EXPRESSION_DEPTH)?;
                expressions.aliases.insert(name, value);
            }
            "return_statement" => {
                result =
                    Some(expressions.lower(only_runtime_child(statement)?, MAX_EXPRESSION_DEPTH)?);
            }
            _ => return None,
        }
    }
    Some(GuardSummary {
        nodes: expressions.nodes,
        result: result?,
    })
}

/// Aliases retain arena IDs rather than copying expression trees. Repeated
/// `guard = guard and guard` stays linear in the size of the helper body.
struct ExpressionBuilder<'source> {
    source: &'source str,
    parameter: &'source str,
    aliases: HashMap<&'source str, usize>,
    nodes: Vec<GuardExpr>,
}

impl ExpressionBuilder<'_> {
    fn lower(&mut self, node: Node<'_>, depth: usize) -> Option<usize> {
        if depth == 0 || self.nodes.len() >= MAX_BODY_NODES {
            return None;
        }
        let expression = match node.kind() {
            "identifier" => {
                let name = node_text(node, self.source)?;
                if name == self.parameter {
                    GuardExpr::Parameter
                } else {
                    return self.aliases.get(name).copied();
                }
            }
            "true" => GuardExpr::Constant(true),
            "false" | "none" => GuardExpr::Constant(false),
            "parenthesized_expression" => return self.lower(only_runtime_child(node)?, depth - 1),
            "not_operator" => {
                GuardExpr::Not(self.lower(node.child_by_field_name("argument")?, depth - 1)?)
            }
            "boolean_operator" => {
                let left = self.lower(node.child_by_field_name("left")?, depth - 1)?;
                let right = self.lower(node.child_by_field_name("right")?, depth - 1)?;
                match node.child_by_field_name("operator")?.kind() {
                    "and" => GuardExpr::And(left, right),
                    "or" => GuardExpr::Or(left, right),
                    _ => return None,
                }
            }
            "call" => self.lower_call(node, depth - 1)?,
            _ => return None,
        };
        let id = self.nodes.len();
        self.nodes.push(expression);
        Some(id)
    }

    fn lower_call(&mut self, node: Node<'_>, depth: usize) -> Option<GuardExpr> {
        let function = node.child_by_field_name("function")?;
        if function.kind() != "identifier"
            || builtin_base_is_unshadowed(function, self.source) != Some(true)
        {
            return None;
        }
        let name = node_text(function, self.source)?;
        let arguments = runtime_children(node.child_by_field_name("arguments")?);
        if arguments.iter().any(|argument| {
            matches!(
                argument.kind(),
                "keyword_argument" | "list_splat" | "dictionary_splat"
            )
        }) {
            return None;
        }
        match (name, arguments.as_slice()) {
            ("getattr", [object, member, default]) => {
                let object = self.lower(*object, depth)?;
                if !matches!(self.nodes[object], GuardExpr::Parameter) || default.kind() != "none" {
                    return None;
                }
                Some(GuardExpr::Member(
                    python_plain_string_literal(*member, self.source)?.into(),
                ))
            }
            ("hasattr", [object, member]) => {
                let object = self.lower(*object, depth)?;
                if !matches!(self.nodes[object], GuardExpr::Parameter) {
                    return None;
                }
                Some(GuardExpr::HasMember(
                    python_plain_string_literal(*member, self.source)?.into(),
                ))
            }
            ("callable", [value]) => {
                let value = self.lower(*value, depth)?;
                let GuardExpr::Member(member) = &self.nodes[value] else {
                    return None;
                };
                Some(GuardExpr::CallableMember(member.clone()))
            }
            ("isinstance", [object, class]) => {
                let object = self.lower(*object, depth)?;
                if !matches!(self.nodes[object], GuardExpr::Parameter)
                    || class.kind() != "identifier"
                    || node_text(*class, self.source) != Some("type")
                    || builtin_base_is_unshadowed(*class, self.source) != Some(true)
                {
                    return None;
                }
                Some(GuardExpr::IsClassObject)
            }
            _ => None,
        }
    }
}

fn runtime_children(node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node)
        .filter(|child| !child.is_extra())
        .collect()
}

fn only_runtime_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::single_named_child_matching(node, |child| {
        !child.is_extra()
    })
}

use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;

/// Validate a small body before the bounded recursive expression lowerer.
/// Evaluation, alias expansion and destruction of the resulting arena are
/// iterative; only AST expression descent uses a fixed 64-level expression depth cap.
fn body_is_small_and_valid(body: Node<'_>) -> bool {
    let mut stack = vec![body];
    let mut seen = 0;
    while let Some(node) = stack.pop() {
        seen += 1;
        if seen > MAX_BODY_NODES || node.has_error() {
            return false;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    true
}

fn unbound_at_reference(reference: Node<'_>, source: &str, max_nodes: usize) -> Option<bool> {
    let name = node_text(reference, source)?;
    if python_comprehension_binds_name_at(name, reference, source)
        || python_type_parameter_binds_name_at(name, reference, source)
    {
        return Some(false);
    }
    let mut current = reference;
    let mut remaining = max_nodes;
    while let Some(parent) = current.parent() {
        remaining = remaining.checked_sub(1)?;
        if matches!(parent.kind(), "function_definition" | "lambda")
            && parent.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= reference.start_byte()
                    && reference.end_byte() <= body.end_byte()
            })
        {
            let inventory = python_lexical_scope_inventory_bounded(parent, source, || {
                remaining = remaining.saturating_sub(1);
                remaining > 0
            })?;
            if inventory.name_resolution_at(name, reference) != PythonLexicalNameResolution::Unbound
            {
                return Some(false);
            }
        }
        current = parent;
    }
    Some(true)
}

enum GuardExpr {
    Parameter,
    Member(Box<str>),
    HasMember(Box<str>),
    CallableMember(Box<str>),
    IsClassObject,
    Constant(bool),
    Not(usize),
    And(usize, usize),
    Or(usize, usize),
}

struct GuardSummary {
    nodes: Vec<GuardExpr>,
    result: usize,
}

impl GuardSummary {
    fn depends_on_member(&self) -> bool {
        let mut dependent = Vec::with_capacity(self.nodes.len());
        for expression in &self.nodes {
            dependent.push(match expression {
                GuardExpr::Parameter | GuardExpr::IsClassObject | GuardExpr::Constant(_) => false,
                GuardExpr::Member(_) | GuardExpr::HasMember(_) | GuardExpr::CallableMember(_) => {
                    true
                }
                GuardExpr::Not(value) => dependent[*value],
                GuardExpr::And(left, right) | GuardExpr::Or(left, right) => {
                    dependent[*left] || dependent[*right]
                }
            });
        }
        dependent[self.result]
    }

    fn evaluate(
        &self,
        atom: &ClassIdentity,
        member_lookup: &dyn Fn(&ClassIdentity, &str) -> MemberLookup,
    ) -> Truth {
        let mut values: Vec<Truth> = Vec::with_capacity(self.nodes.len());
        for expression in &self.nodes {
            values.push(match expression {
                // The class domain does not establish whether a value is a
                // class object. Retain both outcomes of isinstance(obj, type).
                GuardExpr::Parameter | GuardExpr::IsClassObject => Truth::Unknown,
                GuardExpr::Member(member) | GuardExpr::CallableMember(member) => {
                    match member_lookup(atom, member) {
                        MemberLookup::Absent => Truth::False,
                        _ => Truth::Unknown,
                    }
                }
                GuardExpr::HasMember(member) => match member_lookup(atom, member) {
                    MemberLookup::Absent => Truth::False,
                    MemberLookup::Present(_) => Truth::True,
                    _ => Truth::Unknown,
                },
                GuardExpr::Constant(value) => {
                    if *value {
                        Truth::True
                    } else {
                        Truth::False
                    }
                }
                GuardExpr::Not(value) => values[*value].not(),
                GuardExpr::And(left, right) => values[*left].and(values[*right]),
                GuardExpr::Or(left, right) => values[*left].or(values[*right]),
            });
        }
        values[self.result]
    }
}

#[derive(Clone, Copy)]
enum Truth {
    True,
    False,
    Unknown,
}

impl Truth {
    const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

fn verdict_from_truth(truth: Truth) -> NarrowingVerdict {
    match truth {
        Truth::True => NarrowingVerdict::Keep,
        Truth::False => NarrowingVerdict::Drop,
        Truth::Unknown => NarrowingVerdict::Unknown,
    }
}
