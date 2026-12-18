//! TypeScript receiver-owner and type-text property-owner resolution.
//!
//! `ts_resolve_type_text_to_property_owners` and the mutually recursive cluster
//! around it (`ts_expression_property_owners`, `ts_call_expression_callees`,
//! `ts_receiver_owner_candidates_at_byte_with_resolution`, and the
//! `TsReceiverResolution` recursion guard) answer one question: given a receiver
//! spelling or a type-text at a byte, which declarations own the properties it
//! exposes? The JS/TS usage graph (`js_ts_graph/{extractor,receiver_analysis}`)
//! and both definition routes ask it, so it lives beside the rest of the JS/TS
//! language logic rather than inside `usages/get_definition/js_ts.rs`, which the
//! graph would otherwise have to import (issue: the js_ts crate extraction,
//! Js-1b).
//!
//! Analyzer access is on [`JsTsSource`] wherever the cluster reaches a
//! JS/TS-only capability (the type-vs-value candidate spaces, which read
//! `is_type_alias`, and the import-candidate resolvers, which reach the
//! per-language usage index through the host's memo caches). The three helpers
//! that only read declaration ranges take `&dyn CodeUnitIndex` instead, so their
//! framework callers need no downcast at all.

use crate::compatible_source::read_compatible_source_or_incomplete;
use crate::imports::{
    resolve_js_ts_direct_import_candidates, resolve_js_ts_module_binding_candidates,
};
use crate::providers::JsTsSource;
use crate::source_facts::JsTsFileSourceFacts;
#[cfg(test)]
use crate::syntax::compute_import_binder as compute_jsts_import_binder;
use crate::syntax::{
    JsTsImportBinder, nested_type_identifier_parts, parse_js_ts_tree, slice,
    ts_type_wrapper_operand, ts_type_wrapper_type,
};
use crate::tsconfig::AliasResolver;
use crate::type_text::{
    jsts_strict_type_space_candidates, jsts_strict_value_space_candidates,
    jsts_type_space_candidates, jsts_unit_is_type_only, jsts_value_space_candidates,
    ts_clean_type_text,
};
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::js_ts_facts::{
    JsTsDeclarationFact, JsTsSourceTypeId, JsTsTypeShape,
};
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
use brokk_bifrost_core::analyzer::usages::model::{ImportBinding, ImportKind};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome,
};
use brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering;
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, CodeUnitIndex, Language, ProjectFile,
};
use brokk_bifrost_core::hash::HashSet;
use std::cell::{Cell, RefCell};
use tree_sitter::Node;

const MAX_TS_RECEIVER_RESOLUTION_DEPTH: usize = 64;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct TsReceiverResolutionKey {
    scope_id: usize,
    receiver: String,
    byte: usize,
}

#[derive(Default)]
pub struct TsReceiverResolution {
    active: RefCell<HashSet<TsReceiverResolutionKey>>,
    depth: Cell<usize>,
}

struct TsReceiverResolutionGuard<'a> {
    resolution: &'a TsReceiverResolution,
    key: TsReceiverResolutionKey,
}

impl TsReceiverResolution {
    fn enter(&self, key: TsReceiverResolutionKey) -> Option<TsReceiverResolutionGuard<'_>> {
        let depth = self.depth.get();
        if depth >= MAX_TS_RECEIVER_RESOLUTION_DEPTH
            || !self.active.borrow_mut().insert(key.clone())
        {
            return None;
        }
        self.depth.set(depth + 1);
        Some(TsReceiverResolutionGuard {
            resolution: self,
            key,
        })
    }
}

impl Drop for TsReceiverResolutionGuard<'_> {
    fn drop(&mut self) {
        self.resolution.active.borrow_mut().remove(&self.key);
        self.resolution
            .depth
            .set(self.resolution.depth.get().saturating_sub(1));
    }
}

pub fn jsts_member_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    receiver_candidates: Vec<CodeUnit>,
    member: &str,
    value_position: bool,
) -> Vec<CodeUnit> {
    let mut candidates = Vec::new();
    for receiver in receiver_candidates {
        candidates.extend(support.fqn(&format!("{}.{}", receiver.fq_name(), member)));
    }
    if value_position {
        jsts_strict_value_space_candidates(host, candidates)
    } else {
        jsts_strict_type_space_candidates(host, candidates)
    }
}

pub(crate) fn ts_return_expression(node: Node<'_>) -> Option<Node<'_>> {
    debug_assert_eq!(node.kind(), "return_statement");
    node.named_children(&mut node.walk())
        .find(|child| !child.is_extra())
}

pub fn ts_direct_object_literal_value(node: Node<'_>) -> Option<Node<'_>> {
    crate::syntax::js_ts_object_literal_value(node)
}

/// The expression inside parentheses and the erased TypeScript wrappers: `as`,
/// `satisfies`, `<T>` type assertions, `!` and `<T>` instantiation. `None` when
/// a recovered wrapper has no operand.
pub fn ts_unwrap_expression(mut node: Node<'_>) -> Option<Node<'_>> {
    while is_ts_expression_wrapper(node) {
        node = ts_wrapper_operand(node)?;
    }
    Some(node)
}

/// Whether `node` is one of the wrappers `ts_unwrap_expression` removes.
fn is_ts_expression_wrapper(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "non_null_expression"
            | "instantiation_expression"
            | "parenthesized_expression"
    )
}

/// Whether the call `call` may be a direct eval, which reads and writes the
/// caller's local bindings. Erased wrappers around the callee keep a direct
/// eval: ECMAScript groups `(eval)(x)` without dereferencing the reference and
/// TypeScript emits `eval!(x)` and `(eval<T>)(x)` as `eval(x)`. A sequence
/// callee `(0, eval)(x)` is indirect and not reported. An escaped identifier
/// spelling such as `\u0065val` is decoded with `decoded_identifier`; valid
/// spellings that decode to `eval` and malformed escapes that cannot be decoded
/// both count, while valid non-`eval` escapes such as `f\u006fo` do not. An
/// optional call `eval?.(x)` is an indirect eval that still runs in the global
/// environment and can rebind global and `var` bindings, so it stays in this
/// fail-closed set.
pub fn ts_call_may_be_direct_eval(call: Node<'_>, source: &str) -> bool {
    call.kind() == "call_expression"
        && call.child_by_field_name("function").is_some_and(|callee| {
            let callee = ts_unwrap_expression(callee).unwrap_or(callee);
            callee.kind() == "identifier"
                && source.get(callee.byte_range()).is_some_and(|text| {
                    crate::syntax::decoded_identifier(text)
                        .is_none_or(|name| name.as_ref() == "eval")
                })
        })
}

/// The immediate operand of one wrapper `ts_unwrap_expression` removes. `None`
/// for any other node or a recovered wrapper without an operand.
pub fn ts_wrapper_operand(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "as_expression"
        | "satisfies_expression"
        | "type_assertion"
        | "non_null_expression"
        | "instantiation_expression" => ts_type_wrapper_operand(node),
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| !child.is_extra())
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ts_receiver_owner_candidates_at_byte(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    receiver: &str,
    byte: usize,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    ts_receiver_owner_candidates_at_byte_with_resolution(
        host,
        support,
        file,
        source,
        root,
        imports,
        aliases,
        receiver,
        byte,
        0,
        &TsReceiverResolution::default(),
    )
}

/// `depth` is the caller's accumulated budget in the mutually recursive owner
/// cluster, not a fresh count. Restarting it here would let a cycle that passes
/// through this hop run forever: the cluster's only per-turn progress is the
/// depth increment, and the `TsReceiverResolution` visited set cannot stand in
/// for it because a self-recursive function called from distinct byte offsets
/// produces a distinct key every turn (#2744).
#[allow(clippy::too_many_arguments)]
fn ts_receiver_owner_candidates_at_byte_with_resolution(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    receiver: &str,
    byte: usize,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if smallest_named_node_covering(root, byte, byte).is_some_and(|focus| {
        crate::syntax::reads_uninitialized_enclosing_binder(focus, source, receiver)
    }) {
        return Ok(Vec::new());
    }
    if receiver == "this"
        && let Some(owner) = jsts_enclosing_class(host, file, byte)
    {
        return Ok(vec![owner]);
    }
    let Some(scope) = jsts_enclosing_function_scope(root, byte) else {
        return Ok(Vec::new());
    };
    let key = TsReceiverResolutionKey {
        scope_id: scope.id(),
        receiver: receiver.to_string(),
        byte,
    };
    let Some(_guard) = resolution.enter(key) else {
        return Ok(Vec::new());
    };

    // Parameter and callback annotations seed the same conservative history
    // as visible writes. Unknown or conflicting writes must invalidate that
    // evidence instead of disappearing when candidate vectors are joined
    // (#2495). A conditional write may leave the initial value in use.
    let mut initial_owners = ts_receiver_owners_from_parameters(
        host, support, file, source, imports, aliases, scope, receiver,
    );
    if initial_owners.is_empty() {
        initial_owners.extend(ts_receiver_owners_from_contextual_callback(
            host, support, file, source, root, imports, aliases, scope, receiver, resolution,
        )?);
    }
    let mut candidates = ts_receiver_owners_from_local_bindings(
        host,
        support,
        file,
        source,
        root,
        imports,
        aliases,
        scope,
        receiver,
        byte,
        depth,
        initial_owners,
        resolution,
    )?;
    sort_units(&mut candidates);
    candidates.dedup();
    Ok(candidates)
}

fn jsts_enclosing_class(
    unit_index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    byte: usize,
) -> Option<CodeUnit> {
    unit_index
        .class_range_index(file)
        .enclosing_unit(byte)
        .cloned()
}

pub fn jsts_enclosing_function_scope(root: Node<'_>, byte: usize) -> Option<Node<'_>> {
    let node = smallest_named_node_covering(root, byte, byte)?;
    crate::graph::common::enclosing_function_scope(node)
}

/// Whether a simple receiver binding has a visible assignment before one use.
///
/// TypeScript annotations are structural, so an assignment can preserve the
/// declared type while changing the nominal owner. Annotation-only owner
/// recovery must yield to the structured write fold whenever such a write is
/// present (#2495).
pub fn ts_binding_is_assigned_before(
    scope: Node<'_>,
    source: &str,
    receiver: &str,
    before_byte: usize,
) -> bool {
    let mut stack = vec![scope];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= before_byte {
            continue;
        }
        if node.id() != scope.id()
            && matches!(
                node.kind(),
                "function_declaration"
                    | "function_expression"
                    | "arrow_function"
                    | "method_definition"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "interface_declaration"
            )
        {
            continue;
        }
        if node.kind() == "assignment_expression"
            && let Some(left) = node.child_by_field_name("left")
            && node_text_matches(left, source, receiver)
        {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn ts_receiver_owners_from_parameters(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    scope: Node<'_>,
    receiver: &str,
) -> Vec<CodeUnit> {
    let Some(parameters) = scope
        .child_by_field_name("parameters")
        .or_else(|| scope.child_by_field_name("parameter"))
    else {
        return Vec::new();
    };
    let mut owners = Vec::new();
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if !matches!(
            parameter.kind(),
            "required_parameter" | "optional_parameter"
        ) {
            continue;
        }
        let Some(type_node) = parameter.child_by_field_name("type") else {
            continue;
        };
        if ts_parameter_name_node(parameter)
            .is_some_and(|name| node_text_matches(name, source, receiver))
        {
            owners.extend(
                ts_resolve_type_node_to_property_owner_outcome(
                    host,
                    support,
                    file,
                    source,
                    imports,
                    aliases,
                    type_node,
                    0,
                    ReceiverAnalysisBudget::default(),
                )
                .values()
                .into_iter()
                .flatten()
                .cloned(),
            );
            continue;
        }
        if let Some(property) = parameter
            .child_by_field_name("pattern")
            .and_then(|pattern| ts_object_pattern_property(pattern, source, receiver))
        {
            let container_owners = ts_resolve_type_node_to_property_owner_outcome(
                host,
                support,
                file,
                source,
                imports,
                aliases,
                type_node,
                0,
                ReceiverAnalysisBudget::default(),
            )
            .values()
            .map(|values| values.to_vec())
            .unwrap_or_default();
            let fields = jsts_member_candidates(host, support, container_owners, &property, true);
            for field in fields {
                owners.extend(ts_field_signature_type_owners(host, support, &field, 0));
            }
        }
    }
    owners
}

#[allow(clippy::too_many_arguments)]
fn ts_receiver_owners_from_contextual_callback(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    scope: Node<'_>,
    receiver: &str,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    let Some(callback_parameter_index) = ts_callback_parameter_index(scope, source, receiver)
    else {
        return Ok(Vec::new());
    };
    let Some((call, argument_index)) = ts_callback_argument_context(scope) else {
        return Ok(Vec::new());
    };
    let Some(function) = call.child_by_field_name("function") else {
        return Ok(Vec::new());
    };
    let callees = ts_call_expression_callees(
        host, support, file, source, root, imports, aliases, function, 0, resolution,
    )?;

    let mut owners = Vec::new();
    for callee in callees {
        owners.extend(ts_callback_parameter_owners_from_callee(
            host,
            support,
            &callee,
            argument_index,
            callback_parameter_index,
            0,
        ));
    }
    Ok(owners)
}

fn ts_callback_parameter_index(scope: Node<'_>, source: &str, receiver: &str) -> Option<usize> {
    let parameters = scope
        .child_by_field_name("parameters")
        .or_else(|| scope.child_by_field_name("parameter"))?;
    if parameters.kind() == "identifier" {
        return node_text_matches(parameters, source, receiver).then_some(0);
    }
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .filter_map(|parameter| ts_parameter_name_node(parameter))
        .position(|name| node_text_matches(name, source, receiver))
}

pub fn ts_parameter_name_node(parameter: Node<'_>) -> Option<Node<'_>> {
    match parameter.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => Some(parameter),
        "required_parameter" | "optional_parameter" => parameter
            .child_by_field_name("pattern")
            .or_else(|| parameter.child_by_field_name("name")),
        _ => None,
    }
}

fn ts_callback_argument_context(scope: Node<'_>) -> Option<(Node<'_>, usize)> {
    let mut current = scope;
    while let Some(parent) = current.parent() {
        if parent.kind() == "arguments" {
            let mut cursor = parent.walk();
            let argument_index = parent
                .named_children(&mut cursor)
                .position(|child| child.id() == current.id())?;
            let call = parent
                .parent()
                .filter(|node| node.kind() == "call_expression")?;
            return Some((call, argument_index));
        }
        current = parent;
    }
    None
}

fn ts_callback_parameter_owners_from_callee(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    callee: &CodeUnit,
    argument_index: usize,
    callback_parameter_index: usize,
    depth: usize,
) -> Vec<CodeUnit> {
    if depth > 8 {
        return Vec::new();
    }
    let Some(facts) = host.source_facts(callee.source()) else {
        return Vec::new();
    };
    let mut owners = Vec::new();
    for declaration in source_declarations_for_unit(&facts, callee) {
        let Some(Some(mut callback_type)) = declaration
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.get(argument_index))
            .copied()
        else {
            continue;
        };
        while let JsTsTypeShape::Wrapped(child) = &facts.facts.types[callback_type.index()].shape {
            callback_type = *child;
        }
        let JsTsTypeShape::Function { parameters, .. } =
            &facts.facts.types[callback_type.index()].shape
        else {
            continue;
        };
        let Some(Some(parameter_type)) = parameters.get(callback_parameter_index).copied() else {
            continue;
        };
        owners.extend(
            ts_resolve_source_type_to_property_owner_outcome(
                host,
                support,
                callee.source(),
                &facts,
                parameter_type,
                depth + 1,
                ReceiverAnalysisBudget::default(),
            )
            .values()
            .map(|values| values.to_vec())
            .unwrap_or_default(),
        );
    }
    owners
}

#[allow(clippy::too_many_arguments)]
fn ts_receiver_owners_from_local_bindings(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    scope: Node<'_>,
    receiver: &str,
    before_byte: usize,
    depth: usize,
    initial_owners: Vec<CodeUnit>,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    let mut owners = ReceiverOwnerWrites::Unseen;
    if !initial_owners.is_empty() {
        owners.record(initial_owners);
    }
    ts_collect_receiver_owners_from_bindings(
        host,
        support,
        file,
        source,
        root,
        imports,
        aliases,
        scope,
        scope.id(),
        receiver,
        before_byte,
        depth,
        &mut owners,
        resolution,
    )?;
    Ok(match owners {
        ReceiverOwnerWrites::Owners(owners) => owners,
        ReceiverOwnerWrites::Unseen
        | ReceiverOwnerWrites::Unknown
        | ReceiverOwnerWrites::Conflicted => Vec::new(),
    })
}

enum ReceiverOwnerWrites {
    Unseen,
    Owners(Vec<CodeUnit>),
    Unknown,
    Conflicted,
}

impl ReceiverOwnerWrites {
    fn record(&mut self, mut owners: Vec<CodeUnit>) {
        sort_units(&mut owners);
        owners.dedup();
        if owners.is_empty() {
            if !matches!(self, ReceiverOwnerWrites::Conflicted) {
                *self = ReceiverOwnerWrites::Unknown;
            }
            return;
        }
        match self {
            ReceiverOwnerWrites::Unseen => *self = ReceiverOwnerWrites::Owners(owners),
            ReceiverOwnerWrites::Owners(previous) if *previous == owners => {}
            ReceiverOwnerWrites::Owners(_) => *self = ReceiverOwnerWrites::Conflicted,
            ReceiverOwnerWrites::Unknown | ReceiverOwnerWrites::Conflicted => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ts_collect_receiver_owners_from_bindings(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    node: Node<'_>,
    root_id: usize,
    receiver: &str,
    before_byte: usize,
    depth: usize,
    out: &mut ReceiverOwnerWrites,
    resolution: &TsReceiverResolution,
) -> Result<(), QueryReadIncomplete> {
    // A write whose value could not be examined leaves the receiver's owner
    // unknown, so the first such gap fails the whole collection instead of
    // letting the writes that did resolve stand for the receiver.
    let mut gap: Option<QueryReadIncomplete> = None;
    visit_local_receiver_binding_writes(node, root_id, source, receiver, before_byte, |node| {
        if gap.is_some() {
            return;
        }
        if node.kind() == "variable_declarator" {
            if let Some(value) = node.child_by_field_name("value") {
                let initialized = match ts_expression_property_owners(
                    host,
                    support,
                    file,
                    source,
                    root,
                    imports,
                    aliases,
                    value,
                    depth + 1,
                    resolution,
                ) {
                    Ok(owners) => owners,
                    Err(reason) => {
                        gap = Some(reason);
                        return;
                    }
                };
                // An annotation is a structural contract, not a second
                // nominal runtime owner. When an initializer exists, its
                // structured value evidence is authoritative; an unresolved
                // initializer remains Unknown instead of borrowing the
                // annotation's owner (#2495).
                out.record(initialized);
            } else if let Some(type_node) = node.child_by_field_name("type") {
                let annotated = match ts_resolve_type_node_to_property_owner_outcome(
                    host,
                    support,
                    file,
                    source,
                    imports,
                    aliases,
                    type_node,
                    depth + 1,
                    ReceiverAnalysisBudget::default(),
                ) {
                    ReceiverAnalysisOutcome::Precise(values)
                    | ReceiverAnalysisOutcome::Ambiguous(values) => values,
                    ReceiverAnalysisOutcome::Unknown
                    | ReceiverAnalysisOutcome::Incomplete { .. }
                    | ReceiverAnalysisOutcome::Unsupported { .. }
                    | ReceiverAnalysisOutcome::Stopped { .. }
                    | ReceiverAnalysisOutcome::ExceededBudget { .. } => Vec::new(),
                };
                out.record(annotated);
            }
        }

        if node.kind() == "assignment_expression" {
            let latest = match node.child_by_field_name("right") {
                Some(value) => match ts_expression_property_owners(
                    host,
                    support,
                    file,
                    source,
                    root,
                    imports,
                    aliases,
                    value,
                    depth + 1,
                    resolution,
                ) {
                    Ok(owners) => owners,
                    Err(reason) => {
                        gap = Some(reason);
                        return;
                    }
                },
                None => Vec::new(),
            };
            out.record(latest);
        }
    });
    gap.map_or(Ok(()), Err)
}

fn is_nested_local_receiver_scope(node: Node<'_>, root_id: usize) -> bool {
    node.id() != root_id
        && matches!(
            node.kind(),
            "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration"
        )
}

/// Visit local declarations and assignments to `receiver` before a source cutoff.
/// Nested functions and types are outside the current receiver binding scope.
pub fn visit_local_receiver_binding_writes<'tree>(
    node: Node<'tree>,
    root_id: usize,
    source: &str,
    receiver: &str,
    before_byte: usize,
    mut visit: impl FnMut(Node<'tree>),
) {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= before_byte || is_nested_local_receiver_scope(node, root_id) {
            continue;
        }
        let is_receiver_declaration = node.kind() == "variable_declarator"
            && node
                .child_by_field_name("name")
                .is_some_and(|name| node_text_matches(name, source, receiver));
        let is_receiver_assignment = node.kind() == "assignment_expression"
            && node.child_by_field_name("left").is_some_and(|left| {
                matches!(left.kind(), "identifier" | "type_identifier")
                    && node_text_matches(left, source, receiver)
            });
        if is_receiver_declaration || is_receiver_assignment {
            visit(node);
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
}

#[allow(clippy::too_many_arguments)]
fn ts_expression_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    expression: Node<'_>,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    match expression.kind() {
        "call_expression" => {
            let Some(function) = expression.child_by_field_name("function") else {
                return Ok(Vec::new());
            };
            let callees = ts_call_expression_callees(
                host,
                support,
                file,
                source,
                root,
                imports,
                aliases,
                function,
                depth + 1,
                resolution,
            )?;
            ts_expand_call_return_property_owners_with_resolution(
                host,
                support,
                callees,
                depth + 1,
                resolution,
            )
        }
        "await_expression" => {
            let mut cursor = expression.walk();
            let Some(child) = expression.named_children(&mut cursor).next() else {
                return Ok(Vec::new());
            };
            ts_expression_property_owners(
                host,
                support,
                file,
                source,
                root,
                imports,
                aliases,
                child,
                depth + 1,
                resolution,
            )
        }
        "new_expression" => Ok(expression
            .child_by_field_name("constructor")
            .map(|constructor| {
                jsts_constructor_owner_candidates(
                    host,
                    support,
                    file,
                    Language::TypeScript,
                    source,
                    imports,
                    aliases,
                    constructor,
                    false,
                )
            })
            .unwrap_or_default()),
        "as_expression" | "satisfies_expression" | "type_assertion" => {
            if let Some(type_node) = ts_type_wrapper_type(expression) {
                return Ok(ts_resolve_type_node_to_property_owner_outcome(
                    host,
                    support,
                    file,
                    source,
                    imports,
                    aliases,
                    type_node,
                    depth + 1,
                    ReceiverAnalysisBudget::default(),
                )
                .values()
                .map(|values| values.to_vec())
                .unwrap_or_default());
            }
            match ts_type_wrapper_operand(expression) {
                Some(child) => ts_expression_property_owners(
                    host,
                    support,
                    file,
                    source,
                    root,
                    imports,
                    aliases,
                    child,
                    depth + 1,
                    resolution,
                ),
                None => Ok(Vec::new()),
            }
        }
        _ => Ok(Vec::new()),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn jsts_constructor_owner_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    language: Language,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    constructor: Node<'_>,
    value_position: bool,
) -> Vec<CodeUnit> {
    let Some(name) = jsts_constructor_name(constructor, source) else {
        return Vec::new();
    };
    let mut candidates = resolve_js_ts_direct_import_candidates(
        host,
        support,
        language,
        file,
        imports,
        name,
        Some(aliases),
        value_position,
    )
    .unwrap_or_else(|gap| {
        host.record_read_gap(gap);
        Some(Vec::new())
    })
    .unwrap_or_else(|| {
        if imports.binding(name).is_some() {
            Vec::new()
        } else {
            support.file_identifier(file, name)
        }
    });
    candidates.retain(|unit| unit.is_class());
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

fn jsts_constructor_name<'a>(constructor: Node<'_>, source: &'a str) -> Option<&'a str> {
    match constructor.kind() {
        "identifier" | "type_identifier" => source
            .get(constructor.start_byte()..constructor.end_byte())
            .map(str::trim)
            .filter(|name| !name.is_empty()),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ts_call_expression_callees(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    function: Node<'_>,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    if function.kind() == "member_expression" {
        let Some(object) = function.child_by_field_name("object") else {
            return Ok(Vec::new());
        };
        let Some(property) = function
            .child_by_field_name("property")
            .and_then(|property| ts_simple_call_reference_name(property, source))
        else {
            return Ok(Vec::new());
        };
        if let Some(namespace) = source
            .get(object.start_byte()..object.end_byte())
            .map(str::trim)
            .filter(|namespace| !namespace.is_empty())
            && let Some(binding) = imports.binding(namespace)
            && matches!(
                binding.kind,
                ImportKind::Namespace | ImportKind::CommonJsRequire
            )
        {
            return resolve_js_ts_module_binding_candidates(
                host,
                support,
                Language::TypeScript,
                file,
                &binding.module_specifier,
                &property,
                Some(aliases),
                true,
            )
            .into_result(file, &binding.module_specifier);
        }
        let receiver_owners = ts_expression_receiver_owners(
            host,
            support,
            file,
            source,
            root,
            imports,
            aliases,
            object,
            depth + 1,
            resolution,
        )?;
        return Ok(jsts_member_candidates(
            host,
            support,
            receiver_owners,
            &property,
            true,
        ));
    }

    Ok(ts_simple_call_reference_name(function, source)
        .map(|name| {
            ts_identifier_candidates(host, support, file, source, imports, aliases, &name, true)
        })
        .unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
fn ts_expression_receiver_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    expression: Node<'_>,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    match expression.kind() {
        "identifier" | "this" => {
            let Some(receiver) = source
                .get(expression.start_byte()..expression.end_byte())
                .map(str::trim)
            else {
                return Ok(Vec::new());
            };
            ts_receiver_owner_candidates_at_byte_with_resolution(
                host,
                support,
                file,
                source,
                root,
                imports,
                aliases,
                receiver,
                expression.start_byte(),
                depth,
                resolution,
            )
        }
        _ => ts_expression_property_owners(
            host,
            support,
            file,
            source,
            root,
            imports,
            aliases,
            expression,
            depth + 1,
            resolution,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn ts_identifier_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    name: &str,
    value_position: bool,
) -> Vec<CodeUnit> {
    jsts_identifier_candidates(
        host,
        support,
        Language::TypeScript,
        file,
        source,
        imports,
        aliases,
        name,
        value_position,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn jsts_identifier_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    file: &ProjectFile,
    _source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    name: &str,
    value_position: bool,
) -> Vec<CodeUnit> {
    let mut candidates = jsts_identifier_candidates_unfiltered(
        host,
        support,
        language,
        file,
        imports,
        aliases,
        name,
        value_position,
    );
    if value_position {
        candidates = jsts_value_space_candidates(host, candidates);
    } else {
        candidates = jsts_type_space_candidates(host, candidates);
    }
    candidates
}

#[allow(clippy::too_many_arguments)]
pub fn jsts_identifier_candidates_unfiltered(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    file: &ProjectFile,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    name: &str,
    value_position: bool,
) -> Vec<CodeUnit> {
    resolve_js_ts_direct_import_candidates(
        host,
        support,
        language,
        file,
        imports,
        name,
        Some(aliases),
        value_position,
    )
    .unwrap_or_else(|gap| {
        host.record_read_gap(gap);
        Some(Vec::new())
    })
    .unwrap_or_else(|| {
        if imports.binding(name).is_some() {
            Vec::new()
        } else {
            support.file_identifier(file, name)
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub fn ts_resolve_type_text_to_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    _source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    type_text: &str,
    depth: usize,
) -> Vec<CodeUnit> {
    if depth > 8 {
        return Vec::new();
    }
    let type_text = ts_clean_type_text(type_text);
    if type_text.is_empty() {
        return Vec::new();
    }

    // Parse textual type fragments back into the TypeScript AST before
    // resolving them. The callers that only have text (for example type-alias
    // metadata) still get the same entry point, while unions and intersections
    // are handled by their actual syntax nodes instead of a leading-token
    // approximation.
    let synthetic_source = format!("type __BifrostType = {type_text};");
    let Some(tree) = parse_js_ts_tree(file, &synthetic_source, Language::TypeScript) else {
        return Vec::new();
    };
    let Some(type_node) = tree
        .root_node()
        .named_child(0)
        .and_then(|declaration| declaration.child_by_field_name("value"))
    else {
        return Vec::new();
    };
    ts_type_node_property_owners(
        host,
        support,
        file,
        &synthetic_source,
        imports,
        aliases,
        type_node,
        depth,
    )
}

/// Resolve a TypeScript type node into the declarations that can own the
/// receiver's members. Every union/intersection arm is visited structurally.
/// An arm with no indexed owner contributes `Unknown`, so one resolved arm
/// plus one open arm remains ambiguous instead of becoming falsely precise.
/// Known non-object arms (`null`, `undefined`, and `never`) contribute no
/// receiver evidence and therefore do not make a nullable receiver open.
///
/// A return-property expansion of an alias or function candidate whose source
/// the selected view cannot supply is a gap: it is recorded on the request and
/// the whole answer is `Incomplete`, never a closed owner set.
#[allow(clippy::too_many_arguments)]
pub fn ts_resolve_type_node_to_property_owner_outcome(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    type_node: Node<'_>,
    depth: usize,
    budget: ReceiverAnalysisBudget,
) -> ReceiverAnalysisOutcome<CodeUnit> {
    ts_resolve_type_node_to_owner_outcome_checked(
        host, support, file, source, imports, aliases, type_node, depth, budget,
    )
    .unwrap_or_else(|gap| incomplete_owner_outcome(host, gap))
}

/// A gap met while expanding owners: report it on the request and leave the
/// answer open.
fn incomplete_owner_outcome(
    host: &dyn JsTsSource,
    gap: QueryReadIncomplete,
) -> ReceiverAnalysisOutcome<CodeUnit> {
    host.record_read_gap(gap);
    ReceiverAnalysisOutcome::Incomplete {
        candidates: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn ts_resolve_type_node_to_owner_outcome_checked(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    type_node: Node<'_>,
    depth: usize,
    budget: ReceiverAnalysisBudget,
) -> Result<ReceiverAnalysisOutcome<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(ReceiverAnalysisOutcome::ExceededBudget {
            limit: "type_resolution_depth",
        });
    }

    let mut stack = vec![(type_node, depth)];
    let mut outcomes = Vec::new();
    while let Some((node, node_depth)) = stack.pop() {
        if node_depth > 8 {
            outcomes.push(ReceiverAnalysisOutcome::ExceededBudget {
                limit: "type_resolution_depth",
            });
            continue;
        }

        match node.kind() {
            "type_annotation" | "parenthesized_type" | "readonly_type" => {
                let Some(child) = node.named_child(0) else {
                    outcomes.push(ReceiverAnalysisOutcome::Unknown);
                    continue;
                };
                stack.push((child, node_depth + 1));
            }
            "union_type" | "intersection_type" => {
                let mut cursor = node.walk();
                let children = node.named_children(&mut cursor).collect::<Vec<_>>();
                if children.is_empty() {
                    outcomes.push(ReceiverAnalysisOutcome::Unknown);
                } else {
                    for child in children.into_iter().rev() {
                        stack.push((child, node_depth + 1));
                    }
                }
            }
            "generic_type" => {
                let Some(name) = node.child_by_field_name("name") else {
                    outcomes.push(ReceiverAnalysisOutcome::Unknown);
                    continue;
                };
                let terminal =
                    type_identifier_terminal(name).map(|terminal| slice(terminal, source).trim());
                let is_inner_type_wrapper = terminal.is_some_and(|terminal| {
                    (name.kind() == "type_identifier"
                        && matches!(terminal, "Promise" | "ReturnType"))
                        || (name.kind() == "nested_type_identifier"
                            && matches!(terminal, "infer" | "Infer"))
                });
                if is_inner_type_wrapper {
                    let Some(argument) = node
                        .child_by_field_name("type_arguments")
                        .and_then(|arguments| arguments.named_child(0))
                    else {
                        outcomes.push(ReceiverAnalysisOutcome::Unknown);
                        continue;
                    };
                    stack.push((argument, node_depth + 1));
                } else {
                    outcomes.push(ts_resolve_named_type_node(
                        host, support, file, source, imports, aliases, name, node_depth, budget,
                    )?);
                }
            }
            "type_query" => {
                let Some(target) = node.named_child(0) else {
                    outcomes.push(ReceiverAnalysisOutcome::Unknown);
                    continue;
                };
                let candidates = ts_named_type_candidates(
                    host, support, file, source, imports, aliases, target, true,
                );
                outcomes.push(ReceiverAnalysisOutcome::single_precise_or_ambiguous(
                    ts_expand_property_owners(host, support, candidates, node_depth + 1)?,
                    budget,
                ));
            }
            "type_identifier" | "nested_type_identifier" => {
                outcomes.push(ts_resolve_named_type_node(
                    host, support, file, source, imports, aliases, node, node_depth, budget,
                )?);
            }
            "predefined_type" | "literal_type" if known_non_receiver_type(node, source) => {}
            _ => outcomes.push(ReceiverAnalysisOutcome::Unknown),
        }
    }

    Ok(ReceiverAnalysisOutcome::merge_branch_outcomes(
        outcomes, budget,
    ))
}

#[allow(clippy::too_many_arguments)]
fn ts_resolve_named_type_node(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    node: Node<'_>,
    depth: usize,
    budget: ReceiverAnalysisBudget,
) -> Result<ReceiverAnalysisOutcome<CodeUnit>, QueryReadIncomplete> {
    let candidates =
        ts_named_type_candidates(host, support, file, source, imports, aliases, node, false);
    let owners = ts_expand_property_owners(host, support, candidates, depth + 1)?;
    Ok(ReceiverAnalysisOutcome::single_precise_or_ambiguous(
        owners, budget,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn ts_named_type_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    node: Node<'_>,
    value_position: bool,
) -> Vec<CodeUnit> {
    let mut segments = Vec::new();
    let mut current = node;
    while let Some((module, name)) = nested_type_identifier_parts(current) {
        segments.push(name);
        current = module;
    }
    segments.push(current);
    segments.reverse();

    let segments = segments
        .into_iter()
        .map(|node| slice(node, source).trim().to_string())
        .collect::<Vec<_>>();
    ts_named_type_path_candidates(
        host,
        support,
        file,
        imports,
        aliases,
        &segments,
        value_position,
    )
}

#[allow(clippy::too_many_arguments)]
fn ts_named_type_path_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    segments: &[String],
    value_position: bool,
) -> Vec<CodeUnit> {
    let Some(root_name) = segments.first() else {
        return Vec::new();
    };
    let mut remaining = segments.iter().skip(1);
    let has_qualified_tail = remaining.len() != 0;
    let mut candidates = if let Some(binding) = imports.binding(root_name).filter(|binding| {
        matches!(
            binding.kind,
            ImportKind::Namespace | ImportKind::CommonJsRequire
        )
    }) {
        let Some(segment) = remaining.next() else {
            return Vec::new();
        };
        let member = segment.as_str();
        ts_namespace_import_member_candidates(
            host,
            support,
            file,
            binding,
            aliases,
            member,
            value_position,
        )
        .unwrap_or_else(|gap| {
            host.record_read_gap(gap);
            Some(Vec::new())
        })
        .expect("the namespace import was checked above")
    } else if has_qualified_tail {
        // A namespace/module qualifier is neither purely a type nor purely a
        // value. Preserve its raw declaration candidates until the terminal
        // segment is selected, then let `jsts_member_candidates` apply the
        // requested namespace filtering to the declared type itself.
        support.file_identifier(file, root_name)
    } else {
        ts_identifier_candidates(
            host,
            support,
            file,
            "",
            imports,
            aliases,
            root_name,
            value_position,
        )
    };
    for segment in remaining {
        let member = segment.as_str();
        if member.is_empty() {
            return Vec::new();
        }
        candidates = jsts_member_candidates(host, support, candidates, member, value_position);
    }
    candidates
}

/// Resolve one member selected from a TypeScript namespace or CommonJS import.
/// Both the type-reference path and the multi-segment owner path use this same
/// module-binding query.
pub fn ts_namespace_import_member_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    binding: &ImportBinding,
    aliases: &AliasResolver,
    member: &str,
    value_position: bool,
) -> Result<Option<Vec<CodeUnit>>, QueryReadIncomplete> {
    if !matches!(
        binding.kind,
        ImportKind::Namespace | ImportKind::CommonJsRequire
    ) {
        return Ok(None);
    }
    resolve_js_ts_module_binding_candidates(
        host,
        support,
        Language::TypeScript,
        file,
        &binding.module_specifier,
        member,
        Some(aliases),
        value_position,
    )
    .into_result(file, &binding.module_specifier)
    .map(Some)
}

fn source_declarations_for_unit<'a>(
    facts: &'a JsTsFileSourceFacts,
    unit: &'a CodeUnit,
) -> impl Iterator<Item = &'a JsTsDeclarationFact> {
    brokk_bifrost_core::analyzer::source_facts::declarations_for_unit(
        &facts.facts.declarations,
        &facts.declaration_units,
        unit,
        |fact| fact.declaration,
    )
}

/// Resolve already captured declaration type syntax without reparsing a
/// foreign file or synthesizing a type-alias source fragment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ts_resolve_source_type_to_property_owner_outcome(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    facts: &JsTsFileSourceFacts,
    type_id: JsTsSourceTypeId,
    depth: usize,
    budget: ReceiverAnalysisBudget,
) -> ReceiverAnalysisOutcome<CodeUnit> {
    ts_resolve_source_type_to_owner_outcome_checked(
        host, support, file, facts, type_id, depth, budget,
    )
    .unwrap_or_else(|gap| incomplete_owner_outcome(host, gap))
}

fn ts_resolve_source_type_to_owner_outcome_checked(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    facts: &JsTsFileSourceFacts,
    type_id: JsTsSourceTypeId,
    depth: usize,
    budget: ReceiverAnalysisBudget,
) -> Result<ReceiverAnalysisOutcome<CodeUnit>, QueryReadIncomplete> {
    let imports = JsTsImportBinder::from_source_facts(&facts.facts, &facts.imports, &facts.source);
    let aliases = host.alias_resolver().as_ref();
    let mut pending = vec![(type_id, depth, false)];
    let mut outcomes = Vec::new();
    while let Some((id, depth, value_position)) = pending.pop() {
        if depth > 8 {
            outcomes.push(ReceiverAnalysisOutcome::ExceededBudget {
                limit: "type_resolution_depth",
            });
            continue;
        }
        match &facts.facts.types[id.index()].shape {
            JsTsTypeShape::Wrapped(child) => pending.push((*child, depth + 1, value_position)),
            JsTsTypeShape::Query(child) => pending.push((*child, depth + 1, true)),
            JsTsTypeShape::Union(children) | JsTsTypeShape::Intersection(children) => {
                if children.is_empty() {
                    outcomes.push(ReceiverAnalysisOutcome::Unknown);
                }
                pending.extend(
                    children
                        .iter()
                        .rev()
                        .map(|id| (*id, depth + 1, value_position)),
                );
            }
            JsTsTypeShape::Generic { base, arguments } => {
                let unwrap = match &facts.facts.types[base.index()].shape {
                    JsTsTypeShape::Named(path) => path.last().is_some_and(|terminal| {
                        (path.len() == 1 && matches!(terminal.as_str(), "Promise" | "ReturnType"))
                            || (path.len() > 1 && matches!(terminal.as_str(), "infer" | "Infer"))
                    }),
                    _ => false,
                };
                if unwrap {
                    if let Some(argument) = arguments.first() {
                        pending.push((*argument, depth + 1, value_position));
                    } else {
                        outcomes.push(ReceiverAnalysisOutcome::Unknown);
                    }
                } else {
                    pending.push((*base, depth, value_position));
                }
            }
            JsTsTypeShape::Named(path) => {
                let candidates = ts_named_type_path_candidates(
                    host,
                    support,
                    file,
                    &imports,
                    aliases,
                    path,
                    value_position,
                );
                let owners = ts_expand_property_owners(host, support, candidates, depth + 1)?;
                outcomes.push(ReceiverAnalysisOutcome::single_precise_or_ambiguous(
                    owners, budget,
                ));
            }
            JsTsTypeShape::NoReceiver => {}
            _ => outcomes.push(ReceiverAnalysisOutcome::Unknown),
        }
    }
    Ok(ReceiverAnalysisOutcome::merge_branch_outcomes(
        outcomes, budget,
    ))
}

pub(crate) fn ts_source_type_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    facts: &JsTsFileSourceFacts,
    type_id: JsTsSourceTypeId,
    depth: usize,
) -> Vec<CodeUnit> {
    ts_resolve_source_type_to_property_owner_outcome(
        host,
        support,
        file,
        facts,
        type_id,
        depth,
        ReceiverAnalysisBudget::default(),
    )
    .values()
    .map(|values| values.to_vec())
    .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ts_type_node_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    type_node: Node<'_>,
    depth: usize,
) -> Vec<CodeUnit> {
    ts_resolve_type_node_to_property_owner_outcome(
        host,
        support,
        file,
        source,
        imports,
        aliases,
        type_node,
        depth,
        ReceiverAnalysisBudget::default(),
    )
    .values()
    .map(|values| values.to_vec())
    .unwrap_or_default()
}

fn known_non_receiver_type(node: Node<'_>, source: &str) -> bool {
    matches!(slice(node, source).trim(), "null" | "undefined" | "never")
}

fn type_identifier_terminal(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "type_identifier" => return Some(node),
            "nested_type_identifier" => node = nested_type_identifier_parts(node)?.1,
            _ => return None,
        }
    }
}

fn ts_expand_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    candidates: Vec<CodeUnit>,
    depth: usize,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    let mut owners = Vec::new();
    for candidate in candidates {
        if jsts_unit_is_type_only(host, &candidate) {
            // The aliased type comes from the declaration's AST `value` field;
            // the signature string cannot be split at `=` without hitting a
            // type-parameter default (#2227).
            let Some(facts) = host.source_facts(candidate.source()) else {
                continue;
            };
            let mut expanded = Vec::new();
            for type_id in source_declarations_for_unit(&facts, &candidate)
                .filter_map(|declaration| declaration.alias_type)
            {
                // A gap in the alias expansion must not leave the alias itself
                // standing as the owner, so it fails the expansion.
                let outcome = ts_resolve_source_type_to_owner_outcome_checked(
                    host,
                    support,
                    candidate.source(),
                    &facts,
                    type_id,
                    depth + 1,
                    ReceiverAnalysisBudget::default(),
                )?;
                if let Some(values) = outcome.values() {
                    expanded.extend(values.iter().cloned());
                }
            }
            if expanded.is_empty() {
                owners.push(candidate);
            } else {
                owners.extend(expanded);
            }
        } else if candidate.is_function() {
            owners.push(candidate.clone());
            owners.extend(ts_function_return_property_owners(
                host,
                support,
                &candidate,
                depth + 1,
            )?);
        } else {
            owners.push(candidate);
        }
    }
    sort_units(&mut owners);
    owners.dedup();
    Ok(owners)
}

/// Entry point for a caller outside the recursive cluster, which starts a fresh
/// receiver resolution. A caller already inside the cluster must use
/// [`ts_expand_call_return_property_owners_with_resolution`] and pass its live
/// resolution instead (#2744).
pub fn ts_expand_call_return_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    callees: Vec<CodeUnit>,
    depth: usize,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    ts_expand_call_return_property_owners_with_resolution(
        host,
        support,
        callees,
        depth,
        &TsReceiverResolution::default(),
    )
}

fn ts_expand_call_return_property_owners_with_resolution(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    callees: Vec<CodeUnit>,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    let mut owners = Vec::new();
    for callee in callees.into_iter().filter(|callee| callee.is_function()) {
        if jsts_function_returns_direct_object_literal(host, &callee)? {
            owners.push(callee.clone());
        }
        owners.extend(ts_function_return_property_owners_with_resolution(
            host,
            support,
            &callee,
            depth + 1,
            resolution,
        )?);
    }
    sort_units(&mut owners);
    owners.dedup();
    Ok(owners)
}

/// Whether the function directly returns an object literal.
///
/// `Ok(false)` is a negative shape decision, so only a compatible source that
/// was read and parsed can establish it. A source the selected view cannot
/// supply, one that is not the indexed source, or one that does not parse is
/// `StructureUnavailable`. A file this analyzer does not own never had indexed
/// evidence to pair with a source and answers `Ok(false)`.
fn jsts_function_returns_direct_object_literal(
    unit_index: &dyn CodeUnitIndex,
    function: &CodeUnit,
) -> Result<bool, QueryReadIncomplete> {
    if !unit_index.owns_source_file(function.source()) {
        return Ok(false);
    }
    let source = read_compatible_source_or_incomplete(unit_index, function.source())?;
    let language = brokk_bifrost_core::analyzer::common::language_for_file(function.source());
    let Some(tree) = parse_js_ts_tree(function.source(), &source, language) else {
        return Err(QueryReadIncomplete::StructureUnavailable(
            function.source().clone(),
        ));
    };
    for indexed_node in ts_nodes_for_code_unit(unit_index, function, tree.root_node()) {
        let function_node = jsts_indexed_callable_node(indexed_node).unwrap_or(indexed_node);
        if function_node.kind() == "arrow_function"
            && function_node
                .child_by_field_name("body")
                .and_then(ts_direct_object_literal_value)
                .is_some()
        {
            return Ok(true);
        }
        let mut stack = vec![function_node];
        while let Some(node) = stack.pop() {
            if node.id() != function_node.id()
                && matches!(
                    node.kind(),
                    "function_declaration"
                        | "function_expression"
                        | "arrow_function"
                        | "method_definition"
                        | "class_declaration"
                        | "abstract_class_declaration"
                        | "interface_declaration"
                )
            {
                continue;
            }
            if node.kind() == "return_statement" {
                if ts_return_expression(node)
                    .and_then(ts_direct_object_literal_value)
                    .is_some()
                {
                    return Ok(true);
                }
                continue;
            }
            push_named_children_reversed(node, &mut stack);
        }
    }
    Ok(false)
}

/// The callable an indexed declaration node wraps.
///
/// A `function` declaration IS the callable; `const f = () => ...` indexes the
/// `lexical_declaration` that binds it, so every question about the callable --
/// its return type, its returns -- has to step through the declarator first.
pub(crate) fn jsts_indexed_callable_node(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if matches!(
            node.kind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        ) {
            return Some(node);
        }
        node = match node.kind() {
            "export_statement" => node.child_by_field_name("declaration")?,
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .find(|child| child.kind() == "variable_declarator")?
            }
            "variable_declarator" => node.child_by_field_name("value")?,
            "assignment_expression" => node.child_by_field_name("right")?,
            _ => return None,
        };
    }
}

/// Entry point for a caller outside the recursive cluster, which starts a fresh
/// receiver resolution. A caller already inside the cluster must use
/// [`ts_function_return_property_owners_with_resolution`] and pass its live
/// resolution instead (#2744).
pub fn ts_function_return_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    function: &CodeUnit,
    depth: usize,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    ts_function_return_property_owners_with_resolution(
        host,
        support,
        function,
        depth,
        &TsReceiverResolution::default(),
    )
}

/// The owners a function's declared return type and its `return` expressions
/// expose.
///
/// The compatible source is acquired before the facts check: a function whose
/// body cannot be examined has no body evidence, and its declared return type
/// alone must not stand in for the body (the annotation is structural, the
/// body decides the nominal owner). A file this analyzer does not own has no
/// indexed evidence and answers no owners. Missing facts or a failed parse of
/// an owned file are `StructureUnavailable`.
fn ts_function_return_property_owners_with_resolution(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    function: &CodeUnit,
    depth: usize,
    resolution: &TsReceiverResolution,
) -> Result<Vec<CodeUnit>, QueryReadIncomplete> {
    if depth > 8 {
        return Ok(Vec::new());
    }
    if !host.owns_source_file(function.source()) {
        return Ok(Vec::new());
    }
    let source = read_compatible_source_or_incomplete(host, function.source())?;
    let Some(facts) = host.source_facts(function.source()) else {
        return Err(QueryReadIncomplete::StructureUnavailable(
            function.source().clone(),
        ));
    };
    let mut owners = Vec::new();
    for type_id in source_declarations_for_unit(&facts, function)
        .filter_map(|declaration| declaration.return_type)
    {
        let outcome = ts_resolve_source_type_to_owner_outcome_checked(
            host,
            support,
            function.source(),
            &facts,
            type_id,
            depth + 1,
            ReceiverAnalysisBudget::default(),
        )?;
        if let Some(values) = outcome.values() {
            owners.extend(values.iter().cloned());
        }
    }
    sort_units(&mut owners);
    owners.dedup();
    let Some(tree) = parse_js_ts_tree(function.source(), &source, Language::TypeScript) else {
        return Err(QueryReadIncomplete::StructureUnavailable(
            function.source().clone(),
        ));
    };
    let imports = JsTsImportBinder::from_source_facts(&facts.facts, &facts.imports, &facts.source);
    // The analyzer's shared resolver, so this route reuses its warm config and
    // workspace-package memos instead of building cold ones per call.
    let aliases = host.alias_resolver().as_ref();
    for node in ts_nodes_for_code_unit(host, function, tree.root_node()) {
        let node = jsts_indexed_callable_node(node).unwrap_or(node);
        ts_collect_return_property_owners(
            host,
            support,
            function.source(),
            &source,
            tree.root_node(),
            &imports,
            aliases,
            node,
            node.id(),
            depth + 1,
            resolution,
            &mut owners,
        )?;
    }
    sort_units(&mut owners);
    owners.dedup();
    Ok(owners)
}

pub fn ts_nodes_for_code_unit<'tree>(
    unit_index: &dyn CodeUnitIndex,
    unit: &CodeUnit,
    root: Node<'tree>,
) -> Vec<Node<'tree>> {
    let ranges = unit_index.ranges(unit);
    let mut nodes = Vec::new();
    for range in ranges {
        if let Some(node) = smallest_named_node_covering(root, range.start_byte, range.end_byte) {
            nodes.push(
                node.child_by_field_name("declaration")
                    .filter(|_| node.kind() == "export_statement")
                    .unwrap_or(node),
            );
        }
    }
    nodes
}

#[allow(clippy::too_many_arguments)]
fn ts_collect_return_property_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    imports: &JsTsImportBinder,
    aliases: &AliasResolver,
    node: Node<'_>,
    root_id: usize,
    depth: usize,
    // The caller's live resolution. Constructing a fresh one here would clear
    // both the visited-key set and the `MAX_TS_RECEIVER_RESOLUTION_DEPTH`
    // counter once per cycle turn, so neither guard could ever accumulate
    // (#2744).
    resolution: &TsReceiverResolution,
    out: &mut Vec<CodeUnit>,
) -> Result<(), QueryReadIncomplete> {
    if depth > 8 {
        return Ok(());
    }
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if is_nested_local_receiver_scope(node, root_id) {
            continue;
        }
        if node.kind() == "return_statement" {
            if let Some(expression) = ts_return_expression(node) {
                out.extend(ts_expression_property_owners(
                    host,
                    support,
                    file,
                    source,
                    root,
                    imports,
                    aliases,
                    expression,
                    depth + 1,
                    resolution,
                )?);
            }
            continue;
        }

        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
    Ok(())
}

fn ts_field_signature_type_owners(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    field: &CodeUnit,
    depth: usize,
) -> Vec<CodeUnit> {
    let Some(facts) = host.source_facts(field.source()) else {
        return Vec::new();
    };
    source_declarations_for_unit(&facts, field)
        .filter_map(|declaration| declaration.member_type)
        .flat_map(|type_id| {
            ts_source_type_property_owners(
                host,
                support,
                field.source(),
                &facts,
                type_id,
                depth + 1,
            )
        })
        .collect()
}

fn ts_object_pattern_property(pattern: Node<'_>, source: &str, receiver: &str) -> Option<String> {
    if pattern.kind() != "object_pattern" {
        return None;
    }
    crate::syntax::object_pattern_entries(pattern)
        .into_iter()
        .find(|entry| {
            entry
                .binder
                .is_some_and(|binder| node_text_matches(binder, source, receiver))
        })
        .and_then(|entry| {
            if entry.key.kind() == "shorthand_property_identifier_pattern" {
                Some(slice(entry.key, source).to_string())
            } else {
                crate::syntax::static_property_name(entry.key, source).map(|(_, name)| name)
            }
        })
}

pub fn node_text_matches(node: Node<'_>, source: &str, expected: &str) -> bool {
    source
        .get(node.start_byte()..node.end_byte())
        .is_some_and(|text| text.trim() == expected)
}

pub fn ts_simple_call_reference_name(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" | "property_identifier" => source
            .get(node.start_byte()..node.end_byte())
            .map(|text| text.trim().to_string()),
        _ => None,
    }
}

pub fn ts_contextual_object_literal_type_node<'tree>(object: Node<'tree>) -> Option<Node<'tree>> {
    if let Some(variable) = object
        .parent()
        .filter(|parent| parent.kind() == "variable_declarator")
        && variable
            .child_by_field_name("value")
            .is_some_and(|value| value.id() == object.id())
    {
        return variable.child_by_field_name("type");
    }

    let return_statement = object
        .parent()
        .filter(|parent| parent.kind() == "return_statement")?;
    if ts_return_expression(return_statement).is_none_or(|value| value.id() != object.id()) {
        return None;
    }
    crate::graph::common::enclosing_function_scope(object)?.child_by_field_name("return_type")
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::capabilities::{
        ImportAnalysisProvider, TypeHierarchyProvider,
    };
    use brokk_bifrost_core::analyzer::model::{ImportInfo, Range};
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use brokk_bifrost_core::analyzer::query_token::QueryToken;
    use brokk_bifrost_core::hash::HashMap;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    /// A self-recursive function whose declared return type is a union of a
    /// generic-wrapped type and a plain one, and which calls itself from four
    /// distinct byte offsets. Two of those calls initialize a local binding
    /// whose member call (`.then`) sends the resolver back through
    /// `ts_receiver_owner_candidates_at_byte_with_resolution` for the same
    /// receiver, closing the owner cluster's mutual-recursion cycle (#2744).
    const RECURSIVE_UNION_SOURCE: &str = r#"
interface Wrapped<T> {
  then(handler: (value: T) => T): Wrapped<T>
}

function unroll(items: string[], acc: string, start: number): Wrapped<string> | string {
  if (start < 0) {
    return acc
  }

  const first = unroll(items, acc, 0)
  if (start === 0) {
    return first.then(next => unroll(items, next, 1))
  }

  const second = unroll(items, acc, start)
  return second.then(next => unroll(items, '', start))
}

export function caller(items: string[]): Wrapped<string> | string {
  const rolled = unroll(items, '', 0)
  return rolled.then(next => next)
}
"#;

    struct FakeJsTsSource {
        project: Arc<TestProject>,
        aliases: Arc<AliasResolver>,
        file: ProjectFile,
        source: String,
        declarations: Vec<(CodeUnit, Range)>,
        source_facts: Arc<JsTsFileSourceFacts>,
        source_facts_available: bool,
        source_inventory_complete: bool,
        /// The blob identity the fake generation indexed for `file`; `None`
        /// leaves the file without indexed evidence.
        indexed_blob: Option<git2::Oid>,
        incomplete: std::sync::Mutex<Vec<QueryReadIncomplete>>,
    }

    impl FakeJsTsSource {
        fn new(root: &std::path::Path, source: &str) -> Self {
            let file = ProjectFile::new(root, "unroll.ts");
            std::fs::write(file.abs_path(), source).expect("write fixture");
            let project = Arc::new(TestProject::new(root, Language::TypeScript));
            let aliases = Arc::new(AliasResolver::new(project.clone() as Arc<dyn Project>));

            let tree = parse_js_ts_tree(&file, source, Language::TypeScript).expect("parse");
            let parsed = crate::typescript::parse_typescript_file(&file, source, &tree);
            let declarations = parsed
                .ranges
                .iter()
                .flat_map(|(unit, ranges)| ranges.iter().map(|range| (unit.clone(), *range)))
                .collect();
            let mut declaration_units: HashMap<_, Vec<_>> = HashMap::default();
            for (declaration, unit) in parsed.source_declaration_units {
                declaration_units.entry(declaration).or_default().push(unit);
            }
            let publication = parsed.source_facts.expect("primary source publication");
            let source_facts = Arc::new(JsTsFileSourceFacts {
                source: publication.occurrences,
                imports: publication.imports,
                facts: publication.js_ts.expect("JS/TS source family"),
                declaration_units,
            });
            Self {
                project,
                aliases,
                file,
                source: source.to_string(),
                declarations,
                source_facts,
                source_facts_available: true,
                source_inventory_complete: true,
                indexed_blob: Some(
                    git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                        .expect("hash fixture"),
                ),
                incomplete: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl CodeUnitIndex for FakeJsTsSource {
        fn project(&self) -> &dyn Project {
            self.project.as_ref()
        }

        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([Language::TypeScript])
        }

        fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<git2::Oid> {
            self.indexed_blob.filter(|_| file == &self.file)
        }

        fn analyzed_files(&self) -> Vec<ProjectFile> {
            if self.source_facts_available {
                vec![self.file.clone()]
            } else {
                Vec::new()
            }
        }

        fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
            self.declarations
                .iter()
                .filter(|(unit, _)| unit.source() == file)
                .map(|(unit, _)| unit.clone())
                .collect()
        }

        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
            self.declarations(file)
                .into_iter()
                .filter(|unit| unit.package_name().is_empty())
                .collect()
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(self.declarations.iter().map(|(unit, _)| unit.clone()))
        }

        fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
            self.declarations
                .iter()
                .filter(|(unit, _)| unit == code_unit)
                .map(|(_, range)| *range)
                .collect()
        }

        // The cycle under test never reaches these; a fake that answered them
        // would only add setup the regression does not exercise.
        fn search_definitions(&self, _pattern: &str, _case_sensitive: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }

        fn enclosing_code_unit(&self, _file: &ProjectFile, _range: &Range) -> Option<CodeUnit> {
            unimplemented!()
        }

        fn enclosing_code_unit_for_lines(
            &self,
            _file: &ProjectFile,
            _start_line: usize,
            _end_line: usize,
        ) -> Option<CodeUnit> {
            unimplemented!()
        }

        fn get_skeleton(&self, _code_unit: &CodeUnit) -> Option<String> {
            unimplemented!()
        }

        fn get_skeleton_header(&self, _code_unit: &CodeUnit) -> Option<String> {
            unimplemented!()
        }

        fn get_source(&self, _code_unit: &CodeUnit, _include_comments: bool) -> Option<String> {
            unimplemented!()
        }

        fn get_sources(&self, _code_unit: &CodeUnit, _include_comments: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }

    impl ImportAnalysisProvider for FakeJsTsSource {
        fn imported_code_units_of(
            &self,
            _file: &ProjectFile,
        ) -> Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                brokk_bifrost_core::hash::HashSet<CodeUnit>,
            >,
        > {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> brokk_bifrost_core::hash::HashSet<CodeUnit> {
                    brokk_bifrost_core::hash::HashSet::default()
                },
            )
        }

        fn referencing_files_of(
            &self,
            _file: &ProjectFile,
        ) -> brokk_bifrost_core::hash::HashSet<ProjectFile> {
            brokk_bifrost_core::hash::HashSet::default()
        }
    }

    impl TypeHierarchyProvider for FakeJsTsSource {
        fn get_direct_ancestors(
            &self,
            _code_unit: &CodeUnit,
        ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
            let edges: Vec<CodeUnit> = { Vec::new() };
            brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(edges)
        }

        fn get_direct_descendants(
            &self,
            _code_unit: &CodeUnit,
        ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
            let edges: brokk_bifrost_core::hash::HashSet<CodeUnit> =
                { brokk_bifrost_core::hash::HashSet::default() };
            {
                let mut edges: Vec<_> = edges.into_iter().collect();
                edges.sort();
                brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer::complete(edges)
            }
        }
    }

    impl JsTsSource for FakeJsTsSource {
        fn source_file_inventory(
            &self,
        ) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
            let files = vec![self.file.clone()];
            if self.source_inventory_complete {
                brokk_bifrost_core::analyzer::query_batch::QueryBatch::complete(files, 1)
            } else {
                brokk_bifrost_core::analyzer::query_batch::QueryBatch::incomplete(files, 1)
            }
        }

        fn source_facts(
            &self,
            file: &ProjectFile,
        ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<JsTsFileSourceFacts>>>
        {
            (self.source_facts_available && file == &self.file).then(|| {
                Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                    (*self.source_facts).clone(),
                ))
            })
        }
        fn alias_resolver(&self) -> &Arc<AliasResolver> {
            &self.aliases
        }

        fn language(&self) -> Language {
            Language::TypeScript
        }

        fn all_files(&self) -> Vec<ProjectFile> {
            vec![self.file.clone()]
        }

        fn import_statements(&self, _file: &ProjectFile) -> Vec<String> {
            Vec::new()
        }

        fn bulk_import_infos(
            &self,
            _files: &[ProjectFile],
        ) -> HashMap<ProjectFile, Vec<ImportInfo>> {
            HashMap::default()
        }

        fn declared_raw_supertypes(&self, _code_unit: &CodeUnit) -> Option<Vec<String>> {
            Some(Vec::new())
        }

        fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
            source_declarations_for_unit(&self.source_facts, code_unit)
                .any(|declaration| declaration.alias_type.is_some())
        }

        fn raw_signatures(&self, _code_unit: &CodeUnit) -> Vec<String> {
            Vec::new()
        }

        fn with_usage_definitions(
            &self,
            _token: QueryToken<'_>,
            read: &mut dyn FnMut(&dyn BoundedDefinitionLookup),
        ) {
            read(self);
        }

        fn usage_index(
            &self,
            _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> Option<
            Arc<
                brokk_bifrost_core::retention_budget::Accounted<
                    crate::graph::resolver::JsTsUsageIndex,
                >,
            >,
        > {
            crate::graph::resolver::build_jsts_usage_index(
                self,
                &self.aliases,
                Language::TypeScript,
                false,
            )
            .map(|index| {
                Arc::new(brokk_bifrost_core::retention_budget::Accounted::uncharged(
                    index,
                ))
            })
        }

        fn record_read_gap(&self, reason: QueryReadIncomplete) {
            self.incomplete.lock().expect("incomplete log").push(reason);
        }
    }

    impl BoundedDefinitionLookup for FakeJsTsSource {
        fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
            self.declarations
                .iter()
                .filter(|(unit, _)| unit.fq_name() == fqn)
                .map(|(unit, _)| unit.clone())
                .collect()
        }

        fn fqn_in_language(&self, fqn: &str, _language: Language) -> Vec<CodeUnit> {
            self.fqn(fqn)
        }

        fn file_identifier(&self, file: &ProjectFile, ident: &str) -> Vec<CodeUnit> {
            if file != &self.file {
                return Vec::new();
            }
            self.declarations
                .iter()
                .filter(|(unit, _)| unit.identifier() == ident)
                .map(|(unit, _)| unit.clone())
                .collect()
        }

        fn package_exists(&self, _package: &str) -> bool {
            false
        }

        fn package_exists_in_language(&self, _package: &str, _language: Language) -> bool {
            false
        }

        fn fqn_prefix_exists(&self, _prefix: &str) -> bool {
            false
        }

        fn fqn_direct_children(&self, _fqn: &str) -> Vec<CodeUnit> {
            Vec::new()
        }
    }

    /// Before #2744, the receiver-owner cluster reset both of its bounded
    /// recursion guards once per cycle turn: the accumulated `depth` budget was
    /// replaced with a literal `0` on the local-bindings hop, and
    /// `ts_collect_return_property_owners` built a fresh `TsReceiverResolution`,
    /// clearing both the visited-key set and the
    /// `MAX_TS_RECEIVER_RESOLUTION_DEPTH` counter. This fixture drove that cycle
    /// until the process aborted on a stack overflow, which no in-process
    /// harness could contain. Completing at all is the assertion.
    #[test]
    #[hardwon("#2744: self-recursive union returns caused unbounded owner resolution")]
    fn self_recursive_union_return_terminates() {
        let root = tempfile::tempdir().expect("tempdir");
        let host = FakeJsTsSource::new(root.path(), RECURSIVE_UNION_SOURCE);
        let tree = parse_js_ts_tree(&host.file, &host.source, Language::TypeScript).expect("parse");
        let imports = compute_jsts_import_binder(&host.source, &tree);

        // `rolled` is bound to the self-recursive call, so resolving its owner
        // enters the cluster the same way `resolve_one` does.
        let byte = host
            .source
            .find("return rolled.then")
            .expect("caller return site")
            + "return ".len();

        let owners = ts_receiver_owner_candidates_at_byte(
            &host,
            &host,
            &host.file,
            &host.source,
            tree.root_node(),
            &imports,
            host.aliases.as_ref(),
            "rolled",
            byte,
        )
        .expect("owners resolve over a compatible source");

        // The budgets bound the walk; the answer itself is whatever the bounded
        // walk reaches, so only termination is pinned here.
        assert!(owners.len() < 64, "unexpected owner explosion: {owners:?}");
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: comments hid returned expressions"
    )]
    fn commented_factory_returns_keep_owners() {
        let source = "class A {} function plain() { return new A(); } function leading() { return /* why */ new A(); } function trailing() { return new A() /* why */; } function both() { return /* before */ new A() /* after */; } function object() { return /* before */ { work() {} } /* after */; }";
        let root = tempfile::tempdir().unwrap();
        let host = FakeJsTsSource::new(root.path(), source);
        let tree = parse_js_ts_tree(&host.file, source, Language::TypeScript).unwrap();
        let imports = compute_jsts_import_binder(source, &tree);
        let resolution = TsReceiverResolution::default();
        for name in ["plain", "leading", "trailing", "both"] {
            let unit = host.file_identifier(&host.file, name).pop().unwrap();
            let node = ts_nodes_for_code_unit(&host, &unit, tree.root_node())[0];
            let mut owners = Vec::new();
            ts_collect_return_property_owners(
                &host,
                &host,
                &host.file,
                source,
                tree.root_node(),
                &imports,
                &host.aliases,
                node,
                node.id(),
                0,
                &resolution,
                &mut owners,
            )
            .expect("owners resolve over a compatible source");
            assert_eq!(
                owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                ["A"],
                "{name}"
            );
        }
        let object = host.file_identifier(&host.file, "object").pop().unwrap();
        assert!(
            jsts_function_returns_direct_object_literal(&host, &object)
                .expect("shape is decided over a compatible source")
        );
        let object_node = ts_nodes_for_code_unit(&host, &object, tree.root_node())[0];
        let mut stack = vec![object_node];
        let mut saw_return = false;
        while let Some(node) = stack.pop() {
            if node.kind() == "return_statement" {
                let children = node.named_children(&mut node.walk()).collect::<Vec<_>>();
                assert!(children.first().unwrap().is_extra());
                assert!(children.last().unwrap().is_extra());
                assert_eq!(ts_return_expression(node).unwrap().kind(), "object");
                saw_return = true;
            }
            stack.extend(node.named_children(&mut node.walk()));
        }
        assert!(saw_return);
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: destructured receiver lookup used the binder instead of its property"
    )]
    fn destructured_receiver_renaming_preserves_property_owner() {
        for (pattern, receiver) in [
            ("original", "original"),
            ("original: renamed", "renamed"),
            ("original: renamed = fallback", "renamed"),
            ("original = fallback", "original"),
        ] {
            let source = format!(
                "class A {{ work() {{}} }} interface Container {{ left: unknown; original: A }} declare const fallback: A; function use({{ left, {pattern} }}: Container) {{ {receiver}.work(); }}"
            );
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            let imports = compute_jsts_import_binder(&source, &tree);
            let byte = source.rfind(&format!("{receiver}.work")).unwrap();
            let owners = ts_receiver_owner_candidates_at_byte(
                &host,
                &host,
                &host.file,
                &source,
                tree.root_node(),
                &imports,
                &host.aliases,
                receiver,
                byte,
            )
            .expect("owners resolve over a compatible source");
            assert_eq!(
                owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                ["A"],
                "{pattern}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: local namespace heritage lost its qualified declaration"
    )]
    fn local_namespace_heritage_resolves_qualified_base() {
        for (source, raw, expected) in [
            (
                "namespace N { export class Base {} } class Child extends N.Base {}",
                "N.Base",
                "N.Base",
            ),
            (
                "import * as ns from './unroll'; export class Base {} class Child extends ns.Base {}",
                "ns.Base",
                "Base",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), source);
            let index = crate::graph::resolver::build_jsts_usage_index(
                &host,
                &host.aliases,
                Language::TypeScript,
                false,
            )
            .unwrap();
            let child = host.file_identifier(&host.file, "Child").pop().unwrap();
            let ancestors = crate::hierarchy::resolve_direct_ancestors(
                &host,
                &index,
                Language::TypeScript,
                &host.aliases,
                &child,
                &[raw.to_string()],
            );
            assert_eq!(
                ancestors
                    .iter()
                    .map(CodeUnit::fq_name_str)
                    .collect::<Vec<_>>(),
                [expected]
            );
        }
    }

    // Each transformation preserves the receiver's declared structural owner.
    // Conflicting nominal writes intentionally withhold a vector-only answer;
    // they must never be narrowed to whichever write the walk sees first.
    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: annotated parameter binders live in the pattern field"
    )]
    fn receiver_owner_equivalences_preserve_binding_and_return_evidence() {
        for (body, receiver, expected) in [
            ("function use(r: A) { r.work(); }", "r", vec!["A"]),
            (
                "function use(r: A, cond: boolean) { if (cond) { r = new B(); } r.work(); }",
                "r",
                vec![],
            ),
            ("function use(r: A) { r = new B(); r.work(); }", "r", vec![]),
            (
                "declare function dynamic(): unknown; function use(r: A) { r = dynamic(); r.work(); }",
                "r",
                vec![],
            ),
            (
                "function use(r: A) { r = new B(); r = new A(); r.work(); }",
                "r",
                vec![],
            ),
            (
                "function use(r: A) { function inner() { r = new B(); } r.work(); }",
                "r",
                vec!["A"],
            ),
            ("function use(r?: A) { r?.work(); }", "r", vec!["A"]),
            (
                "function use() { let r; r = new A(); r.work(); }",
                "r",
                vec!["A"],
            ),
            (
                "function use() { let r = new A(); r = new A(); r.work(); }",
                "r",
                vec!["A"],
            ),
            (
                "function use() { let r = new A(); r = new B(); r.work(); }",
                "r",
                vec![],
            ),
            (
                "function use() { let r = new A(); function inner() { r = new B(); } r.work(); }",
                "r",
                vec!["A"],
            ),
            ("class C { use(r: A) { r.work(); } }", "r", vec!["A"]),
            (
                "class C { use(r: A) { this.work(); } work() {} }",
                "this",
                vec!["C"],
            ),
            (
                "function make() { return new A(); } function use() { let r = make(); r.work(); }",
                "r",
                vec!["A"],
            ),
        ] {
            let source = format!("class A {{ work() {{}} }} class B {{ work() {{}} }} {body}");
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            let imports = compute_jsts_import_binder(&source, &tree);
            let byte = source
                .rfind(&format!("{receiver}."))
                .or_else(|| source.rfind(&format!("{receiver}?.")))
                .unwrap();
            let owners = ts_receiver_owner_candidates_at_byte(
                &host,
                &host,
                &host.file,
                &source,
                tree.root_node(),
                &imports,
                &host.aliases,
                receiver,
                byte,
            )
            .expect("owners resolve over a compatible source");
            assert_eq!(
                owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                expected,
                "{body}"
            );
        }
    }

    #[test]
    fn captured_type_and_ast_resolution_agree_at_budget_and_union_boundaries() {
        for (ty, depth, expected) in [
            ("A", 0, "precise"),
            ("A", 7, "precise"),
            ("A", 8, "unknown"),
            ("A", 9, "budget"),
            ("(A)", 6, "precise"),
            ("(A)", 7, "unknown"),
            ("(A)", 8, "budget"),
            ("A | never", 0, "precise"),
            ("A | null", 0, "precise"),
            ("A | undefined", 0, "precise"),
            ("A & A", 0, "precise"),
        ] {
            let source = format!("class A {{ work() {{}} }} type Shape = {ty};");
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            let imports = compute_jsts_import_binder(&source, &tree);
            let alias = tree.root_node().named_child(1).unwrap();
            let value = alias.child_by_field_name("value").unwrap();
            let unit = host.file_identifier(&host.file, "Shape").pop().unwrap();
            let type_id = source_declarations_for_unit(&host.source_facts, &unit)
                .find_map(|declaration| declaration.alias_type)
                .unwrap();
            match value.kind() {
                "union_type" => assert!(matches!(
                    host.source_facts.facts.types[type_id.index()].shape,
                    JsTsTypeShape::Union(_)
                )),
                "intersection_type" => assert!(matches!(
                    host.source_facts.facts.types[type_id.index()].shape,
                    JsTsTypeShape::Intersection(_)
                )),
                _ => {}
            }
            let budget = ReceiverAnalysisBudget::default();
            let ast = ts_resolve_type_node_to_property_owner_outcome(
                &host,
                &host,
                &host.file,
                &source,
                &imports,
                &host.aliases,
                value,
                depth,
                budget,
            );
            let captured = ts_resolve_source_type_to_property_owner_outcome(
                &host,
                &host,
                &host.file,
                &host.source_facts,
                type_id,
                depth,
                budget,
            );
            for outcome in [ast, captured] {
                match expected {
                    "precise" => assert!(
                        matches!(outcome, ReceiverAnalysisOutcome::Precise(ref units) if units.iter().map(CodeUnit::identifier).collect::<Vec<_>>() == ["A"]),
                        "{ty}@{depth}: {outcome:?}"
                    ),
                    "unknown" => assert!(
                        matches!(outcome, ReceiverAnalysisOutcome::Unknown),
                        "{ty}@{depth}: {outcome:?}"
                    ),
                    "budget" => assert!(
                        matches!(outcome, ReceiverAnalysisOutcome::ExceededBudget { .. }),
                        "{ty}@{depth}: {outcome:?}"
                    ),
                    _ => unreachable!(),
                }
            }
            if depth == 0 {
                let text_owners = ts_resolve_type_text_to_property_owners(
                    &host,
                    &host,
                    &host.file,
                    &source,
                    &imports,
                    &host.aliases,
                    ty,
                    depth,
                );
                assert_eq!(
                    text_owners
                        .iter()
                        .map(CodeUnit::identifier)
                        .collect::<Vec<_>>(),
                    ["A"],
                    "text {ty}"
                );
            }
        }
    }

    #[test]
    fn declaration_space_selection_matches_grammar_binders() {
        let source = "interface A { work(): void } function A() {} namespace N { export interface B { work(): void } export function B() {} }";
        let root = tempfile::tempdir().unwrap();
        let host = FakeJsTsSource::new(root.path(), source);
        let tree = parse_js_ts_tree(&host.file, source, Language::TypeScript).unwrap();
        let imports = compute_jsts_import_binder(source, &tree);
        for value_position in [false, true] {
            let check = |units: Vec<CodeUnit>| {
                assert_eq!(units.len(), 1, "{units:?}");
                assert_eq!(units[0].is_function(), value_position, "{units:?}");
            };
            check(jsts_identifier_candidates(
                &host,
                &host,
                Language::TypeScript,
                &host.file,
                source,
                &imports,
                &host.aliases,
                "A",
                value_position,
            ));
            check(ts_identifier_candidates(
                &host,
                &host,
                &host.file,
                source,
                &imports,
                &host.aliases,
                "A",
                value_position,
            ));
            check(jsts_member_candidates(
                &host,
                &host,
                host.file_identifier(&host.file, "N"),
                "B",
                value_position,
            ));
        }
    }

    #[test]
    fn contextual_callback_budget_is_nested_and_balanced_across_siblings() {
        for count in [62, 63, 64, 65] {
            let mut source = String::from(
                "class A { step(callback: (value: A) => void) {} work() {} } function use(root: A) {",
            );
            for index in 0..count {
                let previous = if index == 0 {
                    "root".to_string()
                } else {
                    format!("r{}", index - 1)
                };
                source.push_str(&format!("{previous}.step(r{index} => {{"));
            }
            let receiver = format!("r{}", count - 1);
            let byte = source.len();
            source.push_str(&format!("{receiver}.work();"));
            for _ in 0..count {
                source.push_str("});");
            }
            let shallow_byte = source.len();
            source.push_str("root.work(); }");
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            assert!(!tree.root_node().has_error());
            let imports = compute_jsts_import_binder(&source, &tree);
            let resolution = TsReceiverResolution::default();
            let owners = ts_receiver_owner_candidates_at_byte_with_resolution(
                &host,
                &host,
                &host.file,
                &source,
                tree.root_node(),
                &imports,
                &host.aliases,
                &receiver,
                byte,
                0,
                &resolution,
            )
            .expect("owners resolve over a compatible source");
            assert_eq!(
                owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                if count < 64 { vec!["A"] } else { vec![] },
                "callback count {count}"
            );
            // Repeat siblings against the same live resolution, which must
            // count simultaneous contexts rather than completed contexts.
            for _ in 0..80 {
                let owners = ts_receiver_owner_candidates_at_byte_with_resolution(
                    &host,
                    &host,
                    &host.file,
                    &source,
                    tree.root_node(),
                    &imports,
                    &host.aliases,
                    "root",
                    shallow_byte,
                    0,
                    &resolution,
                )
                .expect("owners resolve over a compatible source");
                assert_eq!(
                    owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                    ["A"]
                );
            }
        }
    }

    #[test]
    fn owner_budget_preserves_terminal_constructors_and_factory_returns() {
        for (factory, expression, terminal, last_depth) in [
            ("", "new A()", "A", 7),
            (
                "function make() { return { work() {} }; }",
                "make()",
                "make",
                6,
            ),
            ("const make = () => ({ work() {} });", "make()", "make", 6),
            ("", "input.build()", "build", 5),
        ] {
            for depth in 0..=9 {
                let source = format!(
                    "class A {{ work() {{}} build() {{ return {{ work() {{}} }}; }} }} {factory} async function use(input: A) {{ let r = {}{expression}; r.work(); }}",
                    "await ".repeat(depth)
                );
                let root = tempfile::tempdir().unwrap();
                let host = FakeJsTsSource::new(root.path(), &source);
                let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
                assert!(!tree.root_node().has_error());
                let imports = compute_jsts_import_binder(&source, &tree);
                let byte = source.rfind("r.work").unwrap();
                let owners = ts_receiver_owner_candidates_at_byte(
                    &host,
                    &host,
                    &host.file,
                    &source,
                    tree.root_node(),
                    &imports,
                    &host.aliases,
                    "r",
                    byte,
                )
                .expect("owners resolve over a compatible source");
                assert_eq!(
                    owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                    if depth <= last_depth {
                        vec![terminal]
                    } else {
                        vec![]
                    },
                    "{expression} at await depth {depth}"
                );
            }
        }
        for depth in 0..=9 {
            let source = format!(
                "class A {{ work() {{}} }} interface Container {{ left: unknown; original: {}A{} }} function use({{left, original}}: Container) {{ original.work(); }}",
                "(".repeat(depth),
                ")".repeat(depth)
            );
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            let imports = compute_jsts_import_binder(&source, &tree);
            let byte = source.rfind("original.work").unwrap();
            let owners = ts_receiver_owner_candidates_at_byte(
                &host,
                &host,
                &host.file,
                &source,
                tree.root_node(),
                &imports,
                &host.aliases,
                "original",
                byte,
            )
            .expect("owners resolve over a compatible source");
            assert_eq!(
                owners.iter().map(CodeUnit::identifier).collect::<Vec<_>>(),
                if depth <= 5 { vec!["A"] } else { vec![] },
                "destructured field wrapper depth {depth}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: competing namespace import projection chooses one recovery owner"
    )]
    fn competing_namespace_import_recovery_is_permutation_invariant() {
        for imports in [
            "import * as ns from './unroll'; import { missing as ns } from './unroll';",
            "import { missing as ns } from './unroll'; import * as ns from './unroll';",
        ] {
            let source = format!(
                "{imports} export function make() {{ return {{ work() {{}} }}; }} function use() {{ let r = ns.make(); r.work(); }}"
            );
            let root = tempfile::tempdir().unwrap();
            let host = FakeJsTsSource::new(root.path(), &source);
            let tree = parse_js_ts_tree(&host.file, &source, Language::TypeScript).unwrap();
            let binder = compute_jsts_import_binder(&source, &tree);
            assert!(binder.has_competing_static_imports("ns"));
            let owners = ts_receiver_owner_candidates_at_byte(
                &host,
                &host,
                &host.file,
                &source,
                tree.root_node(),
                &binder,
                &host.aliases,
                "r",
                source.rfind("r.work").unwrap(),
            )
            .expect("owners resolve over a compatible source");
            assert!(
                owners.is_empty(),
                "competing imports must not select one owner: {owners:?}; {imports}"
            );
        }
    }

    #[test]
    fn usage_graph_requires_every_source_publication() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut host = FakeJsTsSource::new(root.path(), "");
        for parallel in [false, true] {
            assert!(
                crate::graph::resolver::build_jsts_usage_index(
                    &host,
                    host.aliases.as_ref(),
                    Language::TypeScript,
                    parallel
                )
                .is_some()
            );
        }
        host.source_facts_available = false;
        assert!(host.analyzed_files().is_empty());
        for parallel in [false, true] {
            assert!(
                crate::graph::resolver::build_jsts_usage_index(
                    &host,
                    host.aliases.as_ref(),
                    Language::TypeScript,
                    parallel
                )
                .is_none()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2744: Issue #2744 fixed graph construction that accepted an incomplete source inventory."
    )]
    fn usage_graph_rejects_incomplete_source_inventory() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut host = FakeJsTsSource::new(root.path(), "");
        host.source_inventory_complete = false;
        // The defect #2744 fixed is in graph construction, so the pin moved there:
        // the graph builder reads `complete_usage_index` and refuses an index built
        // over an incomplete inventory. The index itself builds and resolves what
        // the inventory lists.
        assert!(host.complete_usage_index(None).is_none());
        for parallel in [false, true] {
            let index = crate::graph::resolver::build_jsts_usage_index(
                &host,
                host.aliases.as_ref(),
                Language::TypeScript,
                parallel,
            )
            .expect("an incomplete inventory still builds the index");
            assert!(index.binders_by_file.contains_key(&host.file));
            assert!(matches!(
                index.inventory,
                crate::graph::resolver::IndexInventory::Incomplete(_)
            ));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2744: Issue #2744 fixed declaration type resolution remaining stale after its source file was removed."
    )]
    fn declaration_types_resolve_after_source_file_is_removed() {
        let root = tempfile::tempdir().expect("tempdir");
        let host = FakeJsTsSource::new(
            root.path(),
            "interface Props { title: string } type Alias<T = string> = Props; function run(cb: (props: Alias) => void): Props { throw 0; }",
        );
        let run = host
            .declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "run")
            .expect("run")
            .0
            .clone();
        let props = host
            .declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "Props")
            .expect("Props")
            .0
            .clone();
        std::fs::remove_file(host.file.abs_path()).expect("remove declaring source");
        assert_eq!(
            ts_callback_parameter_owners_from_callee(&host, &host, &run, 0, 0, 0),
            vec![props.clone()]
        );
        let declaration = source_declarations_for_unit(&host.source_facts, &run)
            .next()
            .expect("source declaration");
        let outcome = ts_resolve_source_type_to_property_owner_outcome(
            &host,
            &host,
            &host.file,
            &host.source_facts,
            declaration.return_type.expect("return type"),
            0,
            ReceiverAnalysisBudget::default(),
        );
        assert_eq!(outcome.values(), Some([props].as_slice()));
    }

    fn other_blob() -> git2::Oid {
        git2::Oid::hash_object(
            git2::ObjectType::Blob,
            b"bytes the generation never indexed",
        )
        .expect("hash")
    }

    #[test]
    #[hardwon(
        "#14923: a direct-object shape read from a source that was not the indexed one answered no shape"
    )]
    fn direct_object_shape_is_decided_only_over_the_compatible_source() {
        let source = "function shaped() { return { work() {} }; } function plain() { return 1; }";
        let root = tempfile::tempdir().unwrap();
        let mut host = FakeJsTsSource::new(root.path(), source);
        let shaped = host.file_identifier(&host.file, "shaped").pop().unwrap();
        let plain = host.file_identifier(&host.file, "plain").pop().unwrap();

        // The compatible source decides both ways.
        assert!(jsts_function_returns_direct_object_literal(&host, &shaped).unwrap());
        assert!(!jsts_function_returns_direct_object_literal(&host, &plain).unwrap());

        // Other indexed bytes, or none: the negative decision is withheld.
        for indexed in [Some(other_blob()), None] {
            host.indexed_blob = indexed;
            let gap = jsts_function_returns_direct_object_literal(&host, &plain)
                .expect_err("a source that is not the indexed one cannot decide the shape");
            assert!(
                matches!(&gap, QueryReadIncomplete::StructureUnavailable(file) if file == &host.file),
                "{gap:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14923: an annotated factory whose body could not be examined still reported its annotation owner"
    )]
    fn body_derived_owners_report_incomplete_instead_of_the_annotation_alone() {
        let source = "class Annotated { work() {} } class Body { work() {} } function make(): Annotated { return new Body(); } function caller() { const r = make(); return r.work(); }";
        let root = tempfile::tempdir().unwrap();
        let mut host = FakeJsTsSource::new(root.path(), source);
        let tree = parse_js_ts_tree(&host.file, source, Language::TypeScript).unwrap();
        let imports = compute_jsts_import_binder(source, &tree);
        let make = host.file_identifier(&host.file, "make").pop().unwrap();
        let byte = source.rfind("r.work").unwrap();
        let receiver_owners = |host: &FakeJsTsSource| {
            ts_receiver_owner_candidates_at_byte(
                host,
                host,
                &host.file,
                source,
                tree.root_node(),
                &imports,
                &host.aliases,
                "r",
                byte,
            )
        };

        // Control: the body contributes `Body` beside the annotation.
        let function_owners = ts_function_return_property_owners(&host, &host, &make, 0).unwrap();
        assert!(
            function_owners
                .iter()
                .any(|owner| owner.identifier() == "Body"),
            "{function_owners:?}"
        );
        let local_owners = receiver_owners(&host).unwrap();
        assert!(
            local_owners
                .iter()
                .any(|owner| owner.identifier() == "Body"),
            "{local_owners:?}"
        );

        // The indexed generation holds other bytes: no owner of any kind is
        // certified, including the one the annotation alone would name.
        host.indexed_blob = Some(other_blob());
        for failed in [
            ts_function_return_property_owners(&host, &host, &make, 0),
            ts_expand_call_return_property_owners(&host, &host, vec![make.clone()], 0),
            receiver_owners(&host),
        ] {
            let gap = failed.expect_err("an unexamined body must not certify owners");
            assert!(
                matches!(&gap, QueryReadIncomplete::StructureUnavailable(file) if file == &host.file),
                "{gap:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14923: a failed alias or factory expansion left the alias itself standing as the exact owner"
    )]
    fn failed_owner_expansion_is_incomplete_and_recorded_on_the_request() {
        let source = "class Body { work() {} } function make() { return new Body(); } type Made = ReturnType<typeof make>; function use_it(r: Made) { return r.work(); }";
        let root = tempfile::tempdir().unwrap();
        let mut host = FakeJsTsSource::new(root.path(), source);
        host.indexed_blob = Some(other_blob());
        let tree = parse_js_ts_tree(&host.file, source, Language::TypeScript).unwrap();
        let imports = compute_jsts_import_binder(source, &tree);
        let type_node = tree
            .root_node()
            .named_child(2)
            .and_then(|declaration| declaration.child_by_field_name("value"))
            .expect("alias value");

        let outcome = ts_resolve_type_node_to_property_owner_outcome(
            &host,
            &host,
            &host.file,
            source,
            &imports,
            &host.aliases,
            type_node,
            0,
            ReceiverAnalysisBudget::default(),
        );

        assert!(
            !outcome.is_precise() && outcome.values().is_none(),
            "an unexamined factory cannot close the owner set: {outcome:?}"
        );
        let recorded = host.incomplete.lock().unwrap();
        assert!(
            !recorded.is_empty()
                && recorded
                    .iter()
                    .all(|reason| matches!(reason, QueryReadIncomplete::StructureUnavailable(file) if file == &host.file)),
            "the gap must reach the request: {recorded:?}"
        );
    }
}

#[cfg(test)]
mod pattern_binding_tests {
    use super::ts_object_pattern_property;
    use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
    use tree_sitter::Parser;

    #[test]
    fn pattern_binding_reads_binding_nodes_through_defaults_and_shadowed_scopes() {
        let source = "function read({ direct: receiver = fallback, nested: { selected: nested = fallback }, list: [arrayReceiver = fallback, ...rest], ...outerRest }: Input) { { const receiver = shadow; receiver; } }";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut parameter_pattern = None;
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "required_parameter" {
                parameter_pattern = node.child_by_field_name("pattern");
                break;
            }
            push_named_children_reversed(node, &mut stack);
        }
        let pattern = parameter_pattern.expect("parameter destructuring pattern");
        let mut grammar_kinds = std::collections::BTreeSet::new();
        let mut stack = vec![pattern];
        while let Some(node) = stack.pop() {
            if matches!(
                node.kind(),
                "object_pattern" | "array_pattern" | "rest_pattern" | "assignment_pattern"
            ) {
                grammar_kinds.insert(node.kind());
            }
            push_named_children_reversed(node, &mut stack);
        }
        assert_eq!(
            grammar_kinds,
            [
                "array_pattern",
                "assignment_pattern",
                "object_pattern",
                "rest_pattern"
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            ts_object_pattern_property(pattern, source, "receiver").as_deref(),
            Some("direct")
        );

        let mut assignments = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "assignment_pattern"
                && node
                    .child_by_field_name("left")
                    .is_some_and(|left| source[left.start_byte()..left.end_byte()] == *"receiver")
            {
                assignments.push(node);
            }
            push_named_children_reversed(node, &mut stack);
        }
        assert_eq!(assignments.len(), 1);
        assert!(crate::syntax::direct_pattern_binding(assignments[0]).is_some());
        assert_eq!(ts_object_pattern_property(pattern, source, "shadow"), None);
    }
}

#[cfg(test)]
mod parameter_grammar_tests {
    use super::*;

    #[test]
    fn optional_and_default_parameter_fields_preserve_callback_positions() {
        for (source, expected) in [
            (
                "function use(first: A, receiver?: B) {}",
                vec!["first", "receiver"],
            ),
            (
                "function use(first = fallback, receiver?: B) {}",
                vec!["first", "receiver"],
            ),
            (
                "const use = (first: A, receiver?: B) => {};",
                vec!["first", "receiver"],
            ),
        ] {
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let mut stack = vec![tree.root_node()];
            let mut found = false;
            while let Some(node) = stack.pop() {
                if node.kind() == "formal_parameters" {
                    let names = node
                        .named_children(&mut node.walk())
                        .filter_map(ts_parameter_name_node)
                        .map(|name| slice(name, source))
                        .collect::<Vec<_>>();
                    assert_eq!(names, expected, "{source}");
                    assert_eq!(
                        ts_callback_parameter_index(node.parent().unwrap(), source, "receiver"),
                        Some(1)
                    );
                    found = true;
                }
                stack.extend(node.named_children(&mut node.walk()));
            }
            assert!(found);
        }
    }
}

#[cfg(test)]
mod resolution_guard_tests {
    use super::*;

    #[test]
    fn receiver_resolution_guards_release_active_keys() {
        let resolution = TsReceiverResolution::default();
        let key = TsReceiverResolutionKey {
            scope_id: 1,
            receiver: "owner".to_owned(),
            byte: 0,
        };
        let guard = resolution.enter(key.clone()).unwrap();
        assert!(resolution.enter(key.clone()).is_none());
        drop(guard);
        assert!(resolution.active.borrow().is_empty());
        assert_eq!(resolution.depth.get(), 0);
        assert!(resolution.enter(key).is_some());
    }
}

/// Syntax proof for a direct field on a parameter with a named npm type import.
/// Type-space shadows anywhere in the file fail closed; the lexical index only
/// certifies the value-space parameter binding, not the type import.
pub fn ts_imported_parameter_field<'tree, 'src>(
    root: Node<'tree>,
    source: &'src str,
    member: Node<'tree>,
    imports: &JsTsImportBinder,
    lexical: &crate::syntax::JsTsLexicalBindingIndex,
) -> Option<(&'src str, &'src str, String, String)> {
    if member.kind() != "member_expression" {
        return None;
    }
    let property = member.child_by_field_name("property")?;
    if property.kind() != "property_identifier" {
        return None;
    }
    let mut cursor = member.walk();
    if member
        .children(&mut cursor)
        .any(|node| node.kind() == "optional_chain")
    {
        return None;
    }
    let receiver = member.child_by_field_name("object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let receiver_name = source.get(receiver.byte_range())?;
    let function = jsts_enclosing_function_scope(root, receiver.start_byte())?;
    if imports.function_has_escaped_identifier(root, source, function) {
        return None;
    }
    let parameters = function.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    let parameter = parameters.named_children(&mut cursor).find(|parameter| {
        ts_parameter_name_node(*parameter)
            .is_some_and(|name| source.get(name.byte_range()) == Some(receiver_name))
    })?;
    if parameter.kind() == "optional_parameter"
        || lexical.is_binding_reassigned_at(receiver_name, receiver.start_byte())
    {
        return None;
    }
    let name = ts_parameter_name_node(parameter)?;
    let ranges = lexical.binding_identifier_ranges_at(receiver_name, receiver.start_byte());
    if ranges.len() != 1
        || ranges[0].start_byte != name.start_byte()
        || ranges[0].end_byte != name.end_byte()
    {
        return None;
    }
    let wrapper = parameter.child_by_field_name("type")?;
    let annotation = if wrapper.kind() == "type_annotation" {
        wrapper.named_child(0)?
    } else {
        wrapper
    };
    if !matches!(annotation.kind(), "type_identifier" | "identifier") {
        return None;
    }
    let local_type = source.get(annotation.byte_range())?;
    let binding = imports.binding(local_type)?;
    if binding.kind != ImportKind::Named {
        return None;
    }
    let imported = binding.imported_name.as_deref()?;
    let module = crate::imports::js_ts_module_identity(&binding.module_specifier)?;
    if module.package != binding.module_specifier
        || !imports.unique_type_import(root, source, local_type)
    {
        return None;
    }
    Some((
        receiver_name,
        source.get(property.byte_range())?,
        binding.module_specifier.clone(),
        imported.to_owned(),
    ))
}

#[cfg(test)]
mod erased_wrapper_tests {
    use super::{ts_call_may_be_direct_eval, ts_unwrap_expression};
    use crate::structural::callee_spine_step;
    use crate::test_support::parse_typescript;
    use brokk_bifrost_core::analyzer::structural::adapter_helpers::terminal_callee_leaf;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Node;

    fn first_call(root: Node<'_>) -> Node<'_> {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                return node;
            }
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            stack.extend(children.into_iter().rev());
        }
        panic!("no call in {}", root.to_sexp());
    }

    #[test]
    #[hardwon("#21899: erased TypeScript wrappers hid a direct eval callee")]
    fn erased_wrappers_keep_direct_eval_and_comma_form_stays_indirect() {
        for (source, direct) in [
            ("eval(x);", true),
            ("(eval)(x);", true),
            ("eval!(x);", true),
            ("(eval<string>)(x);", true),
            ("(eval as any)(x);", true),
            (r"\u0065val(x);", true),
            (r"\u{65}val!(x);", true),
            (r"f\u006fo(x);", false),
            ("(0, eval)(x);", false),
            ("foo!(x);", false),
        ] {
            let tree = parse_typescript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let call = first_call(tree.root_node());
            assert_eq!(ts_call_may_be_direct_eval(call, source), direct, "{source}");
        }
    }

    #[test]
    #[hardwon(
        "#21899: non-null and runtime instantiation wrappers stopped callee and receiver lookup"
    )]
    fn non_null_and_instantiation_wrappers_reach_the_callee() {
        for (source, leaf) in [
            ("obj.m!();", "m"),
            ("(obj.m<string>)();", "m"),
            ("f!();", "f"),
            ("(f<string>)();", "f"),
        ] {
            let tree = parse_typescript(source);
            assert!(!tree.root_node().has_error(), "{source}");
            let function = first_call(tree.root_node())
                .child_by_field_name("function")
                .unwrap();
            let leaf_node = terminal_callee_leaf(function, callee_spine_step)
                .unwrap_or_else(|| panic!("{source}: {}", tree.root_node().to_sexp()));
            assert_eq!(&source[leaf_node.byte_range()], leaf, "{source}");
            let unwrapped = ts_unwrap_expression(function).unwrap();
            assert!(
                matches!(unwrapped.kind(), "member_expression" | "identifier"),
                "{source}: {}",
                unwrapped.kind()
            );
        }
    }
}
