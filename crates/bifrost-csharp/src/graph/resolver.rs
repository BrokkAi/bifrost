use crate::declarations::csharp_callable_parameter_type_nodes;
use crate::graph::CSharpGraphSource;
use crate::graph::extractor::member_access_name;
use crate::graph_support::{self, CSharpSource};
use crate::hierarchy;
use crate::namespace_regions::CSharpFileScopedNamespaces;
pub use crate::syntax::csharp_identifier_text as node_text;
use crate::syntax::{
    CSharpMemberName, CSharpRelationalGenericCall, csharp_arity_preserving_full_name,
    csharp_attribute_type_names, csharp_callable_arity, csharp_callable_arity_from_metadata,
    csharp_conditional_member_access, csharp_is_member_variable_owner_kind,
    csharp_is_write_accessor, csharp_member_name, csharp_normalize_full_name,
    csharp_parameter_name_and_type, csharp_source_identifier, csharp_type_leftmost_identifier,
    csharp_type_node_identity, csharp_type_reference_root, csharp_using_directive_is_global,
    csharp_using_directive_is_static, csharp_using_directive_namespace,
    csharp_using_directive_target, map_csharp_type_arguments,
};
use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use brokk_bifrost_core::analyzer::model::{
    CallableArity, ClassLikeKind, SignatureMetadata, StructuredTypeIdentity, StructuredTypeName,
};
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::semantic_diagnostics::contains_node as node_covers;
use brokk_bifrost_core::analyzer::tree_walk::{
    child_by_field_or_named_child_of_kinds, first_named_child_of_kind, named_children_iter,
    node_for_exact_range, push_named_children_reversed, single_named_child_matching,
};
pub(super) use brokk_bifrost_core::analyzer::usages::common::same_node;

use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceEngine, SymbolResolution,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::Node;

fn resolution_scope_step(session: Option<&ResolutionSession>) -> bool {
    ResolutionSession::scope_step_with_optional_session(session)
}

fn resolution_query<T>(
    session: Option<&ResolutionSession>,
    query: impl FnOnce() -> T,
) -> Option<T> {
    ResolutionSession::query_with_optional_session(session, query)
}

fn resolution_query_rows<T>(
    session: Option<&ResolutionSession>,
    query: impl FnOnce() -> Vec<T>,
) -> Vec<T> {
    match session {
        Some(session) => session.query_rows(query),
        None => query(),
    }
}

fn resolution_query_limited_rows<T>(
    session: Option<&ResolutionSession>,
    limited_query: impl FnOnce(usize) -> LimitedQueryRows<T>,
    unbounded_query: impl FnOnce() -> Vec<T>,
) -> Vec<T> {
    ResolutionSession::query_limited_rows_with_optional_session(
        session,
        limited_query,
        unbounded_query,
    )
}

fn resolution_summary_rows<T>(
    session: Option<&ResolutionSession>,
    query: impl FnOnce() -> Vec<T>,
) -> Vec<T> {
    match session {
        Some(session) => session.summary_rows(query),
        None => query(),
    }
}

/// Return one generic arity only when every metadata alternative publishes the
/// same type-parameter count. An absent or conflicting row is unknown, so a
/// caller filtering an explicit generic invocation fails closed.
fn unique_metadata_type_parameter_arity(metadata: &[SignatureMetadata]) -> Option<usize> {
    let mut arity = None;
    for metadata in metadata {
        let candidate = metadata.type_parameters().len();
        if arity.is_some_and(|existing| existing != candidate) {
            return None;
        }
        arity = Some(candidate);
    }
    arity
}

/// Return one declared type spelling only when every metadata alternative has
/// that same spelling. Selecting the first row would turn overload or overlay
/// disagreement into a false proof.
fn unique_metadata_return_type_text(metadata: &[SignatureMetadata]) -> Option<String> {
    let mut return_type = None;
    for metadata in metadata {
        let candidate = metadata.return_type_text()?.to_string();
        if return_type
            .as_deref()
            .is_some_and(|existing| existing != candidate.as_str())
        {
            return None;
        }
        return_type = Some(candidate);
    }
    return_type
}

/// Resolve every metadata alternative and return a result only when all rows
/// resolve to the same type. This keeps bounded lookup ambiguity visible to
/// callers instead of allowing `find_map` to select an arbitrary row.
fn unique_resolved_metadata_type(
    metadata: &[SignatureMetadata],
    mut resolve: impl FnMut(&SignatureMetadata) -> Option<String>,
) -> Option<String> {
    let mut resolved = None;
    for metadata in metadata {
        let candidate = resolve(metadata)?;
        if resolved
            .as_deref()
            .is_some_and(|existing| existing != candidate.as_str())
        {
            return None;
        }
        resolved = Some(candidate);
    }
    resolved
}

fn signature_metadata_for_unit(
    csharp: &dyn CSharpSource,
    unit: &CodeUnit,
    session: Option<&ResolutionSession>,
) -> Vec<SignatureMetadata> {
    resolution_query_limited_rows(
        session,
        |limit| csharp.signature_metadata_limited(unit, limit),
        || csharp.signature_metadata(unit),
    )
}

pub(super) fn method_generic_arity_for_unit(
    csharp: &dyn CSharpSource,
    unit: &CodeUnit,
    session: Option<&ResolutionSession>,
) -> Option<usize> {
    let metadata = signature_metadata_for_unit(csharp, unit, session);
    unique_metadata_type_parameter_arity(&metadata)
}

pub(super) fn callable_arity_for_unit(
    csharp: &dyn CSharpSource,
    unit: &CodeUnit,
    session: Option<&ResolutionSession>,
) -> Option<CallableArity> {
    let metadata = signature_metadata_for_unit(csharp, unit, session);
    csharp_callable_arity_from_metadata(&metadata)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Type,
    Constructor,
    Method,
    Field,
}

pub struct TargetSpec {
    pub target: CodeUnit,
    pub(super) kind: TargetKind,
    pub(super) owner: CodeUnit,
    pub(super) member_name: String,
    pub(super) callable_arity: Option<CallableArity>,
    pub(super) generic_arity: Option<usize>,
    pub(super) is_extension_method: bool,
}

impl TargetSpec {
    pub fn from_target(graph: &CSharpGraphSource<'_>, target: &CodeUnit) -> Option<Self> {
        if target.is_class() {
            return Some(Self {
                target: target.clone(),
                kind: TargetKind::Type,
                owner: target.clone(),
                member_name: csharp_source_identifier(target).to_string(),
                callable_arity: None,
                generic_arity: None,
                is_extension_method: false,
            });
        }

        let owner = graph.index.parent_of(target)?;
        let kind = if target.is_field() {
            TargetKind::Field
        } else if target.identifier() == csharp_source_identifier(&owner) {
            TargetKind::Constructor
        } else {
            TargetKind::Method
        };

        Some(Self {
            target: target.clone(),
            kind,
            owner,
            member_name: target.identifier().to_string(),
            callable_arity: (kind == TargetKind::Method || kind == TargetKind::Constructor)
                .then(|| csharp_callable_arity(graph.index, target))
                .flatten(),
            generic_arity: (kind == TargetKind::Method)
                .then(|| {
                    unique_metadata_type_parameter_arity(&graph.index.signature_metadata(target))
                })
                .flatten(),
            is_extension_method: kind == TargetKind::Method && is_extension_method(graph, target),
        })
    }

    pub(super) fn is_extension_method(&self) -> bool {
        self.is_extension_method
    }

    pub(super) fn accepts_explicit_generic_arity(&self, arity: Option<usize>) -> bool {
        arity.is_none_or(|arity| self.generic_arity == Some(arity))
    }
}

pub fn seed_visible_bindings_at(
    scope: Node<'_>,
    target: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let class_ranges = csharp.class_range_index(file);
    let context = CSharpTypeReferenceContext {
        file,
        source,
        class_ranges: &class_ranges,
    };
    seed_visible_bindings_inner(scope, target, csharp, token, &context, bindings);
}

pub fn seed_bindings_before(
    node: Node<'_>,
    cutoff_start: usize,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
) {
    let class_ranges = csharp.class_range_index(file);
    let context = CSharpTypeReferenceContext {
        file,
        source,
        class_ranges: &class_ranges,
    };
    walk_named_nodes_before(node, cutoff_start, |current| {
        match current.kind() {
            "parameter" => seed_parameter(current, csharp, &context, bindings),
            "variable_declaration" => {
                seed_variable_declaration(current, csharp, token, &context, bindings)
            }
            _ => {}
        }
        NamedNodeWalk::Descend
    });
}

#[allow(clippy::too_many_arguments)]
pub fn seed_bindings_before_in_session(
    node: Node<'_>,
    cutoff_start: usize,
    csharp: &dyn CSharpSource,
    _token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
    session: &ResolutionSession,
) {
    walk_named_nodes_before(node, cutoff_start, |current| {
        if !session.scope_step() {
            return NamedNodeWalk::SkipChildren;
        }
        match current.kind() {
            "parameter" => {
                seed_parameter_in_session(current, csharp, file, source, bindings, session);
                if !session.observe_cancellation() {
                    return NamedNodeWalk::Stop;
                }
            }
            "variable_declaration" => {
                seed_variable_declaration_in_session(
                    current, csharp, file, source, bindings, session,
                );
                if !session.observe_cancellation() {
                    return NamedNodeWalk::Stop;
                }
            }
            _ => {}
        }
        NamedNodeWalk::Descend
    });
}

enum NamedNodeWalk {
    Descend,
    SkipChildren,
    Stop,
}

fn walk_named_nodes_before(
    node: Node<'_>,
    cutoff_start: usize,
    mut visit: impl FnMut(Node<'_>) -> NamedNodeWalk,
) {
    let mut stack = vec![(node, 0usize)];
    while let Some((current, next_child)) = stack.pop() {
        if next_child == 0 {
            if current.start_byte() >= cutoff_start {
                continue;
            }
            // Only the path containing the reference contributes lexical bindings.
            // In particular, a completed initializer's lambdas are sibling scopes.
            if SCOPE_NODES.contains(&current.kind()) && cutoff_start >= current.end_byte() {
                continue;
            }
            match visit(current) {
                NamedNodeWalk::Stop => return,
                NamedNodeWalk::SkipChildren => continue,
                NamedNodeWalk::Descend => {}
            }
        }
        let Some(child) = current.named_child(next_child) else {
            continue;
        };
        if child.start_byte() < cutoff_start {
            stack.push((current, next_child + 1));
            stack.push((child, 0));
        } else {
            stack.push((current, next_child + 1));
        }
    }
}

const SCOPE_NODES: &[&str] = &[
    "method_declaration",
    "constructor_declaration",
    "destructor_declaration",
    "operator_declaration",
    "property_declaration",
    "accessor_declaration",
    "local_function_statement",
    "lambda_expression",
    "anonymous_method_expression",
    "block",
    "for_statement",
    "for_each_statement",
    "using_statement",
    "catch_clause",
];

struct CSharpTypeReferenceContext<'a> {
    file: &'a ProjectFile,
    source: &'a str,
    class_ranges: &'a ClassRangeIndex,
}

fn seed_visible_bindings_inner(
    node: Node<'_>,
    target: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if node.start_byte() >= target.start_byte() {
            continue;
        }
        let enters_scope = SCOPE_NODES.contains(&node.kind());
        if enters_scope && !node_covers(node, target) {
            continue;
        }
        if enters_scope {
            bindings.enter_scope();
            if csharp_is_write_accessor(node) {
                bindings.declare_shadow("value");
            }
        }
        match node.kind() {
            "parameter" => seed_usage_parameter(node, csharp, token, context, bindings),
            "variable_declaration" => {
                seed_usage_variable_declaration(node, csharp, token, context, bindings)
            }
            _ => {}
        }
        push_named_children_reversed(node, &mut pending);
    }
}

fn seed_usage_parameter(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let Some((name_node, type_node)) = csharp_parameter_name_and_type(node) else {
        return;
    };
    seed_usage_symbol_for_type(name_node, type_node, csharp, token, context, bindings);
}

pub(super) fn for_local_variable_declarators<'tree>(
    node: Node<'tree>,
    source: &str,
    mut visit: impl FnMut(Node<'tree>, &str, Node<'tree>),
) {
    if is_member_variable_declaration(node) {
        return;
    }
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let type_text = reference_type_text(type_node, source);
    for declarator in named_children_iter(node) {
        if declarator.kind() == "variable_declarator" {
            visit(type_node, &type_text, declarator);
        }
    }
}

fn seed_parameter(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
) {
    let Some((name_node, type_node)) = csharp_parameter_name_and_type(node) else {
        return;
    };
    seed_symbol_for_type(name_node, type_node, csharp, context, bindings);
}

fn seed_parameter_in_session(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
    session: &ResolutionSession,
) {
    let Some((name_node, type_node)) = csharp_parameter_name_and_type(node) else {
        return;
    };
    seed_symbol_for_type_in_session(
        name_node, type_node, csharp, file, source, bindings, session,
    );
}

fn seed_usage_variable_declaration(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    for_local_variable_declarators(node, context.source, |type_node, type_text, child| {
        let Some(name_node) = child.child_by_field_name("name") else {
            return;
        };
        if type_text == "var" {
            if let Some(initializer_type) = object_created_type(child)
                && let Some(target) = resolve_type_fq_name_at(
                    csharp,
                    token,
                    context.file,
                    context.class_ranges,
                    &reference_type_text(initializer_type, context.source),
                    initializer_type,
                    context.source,
                )
            {
                bindings.seed_symbol(node_text(name_node, context.source), target);
            } else if let Some(target) =
                var_initializer_member_type(child, csharp, token, context, bindings, true)
            {
                bindings.seed_symbol(node_text(name_node, context.source), target);
            } else {
                bindings.declare_shadow(node_text(name_node, context.source));
            }
        } else {
            seed_usage_symbol_for_type(name_node, type_node, csharp, token, context, bindings);
        }
    });
}

fn seed_variable_declaration(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
) {
    for_local_variable_declarators(node, context.source, |type_node, type_text, child| {
        let Some(name_node) = child.child_by_field_name("name") else {
            return;
        };
        if type_text == "var" {
            if let Some(initializer_type) = object_created_type(child)
                && let Some(target) = resolve_declared_type_fq_name_at(
                    csharp,
                    &reference_type_text(initializer_type, context.source),
                    initializer_type,
                    context,
                )
            {
                bindings.seed_symbol(
                    node_text(name_node, context.source),
                    CSharpDeclaredType::resolved(target),
                );
            } else if let Some(target) =
                var_initializer_member_type(child, csharp, token, context, bindings, false)
            {
                bindings.seed_symbol(
                    node_text(name_node, context.source),
                    CSharpDeclaredType::resolved(target),
                );
            } else {
                bindings.declare_shadow(node_text(name_node, context.source));
            }
        } else {
            seed_symbol_for_type(name_node, type_node, csharp, context, bindings);
        }
    });
}

fn seed_variable_declaration_in_session(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
    session: &ResolutionSession,
) {
    if is_member_variable_declaration(node) {
        return;
    }
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let type_text = reference_type_text(type_node, source);

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" || !session.scope_step() {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if type_text == "var" {
            if let Some(initializer_type) = object_created_type(child) {
                if let Some(target) = resolve_declared_type_fq_name_at_in_session(
                    csharp,
                    &reference_type_text(initializer_type, source),
                    initializer_type,
                    file,
                    source,
                    session,
                ) {
                    bindings.seed_symbol(
                        node_text(name_node, source),
                        CSharpDeclaredType::resolved(target),
                    );
                } else {
                    bindings.declare_shadow(node_text(name_node, source));
                }
            } else if variable_declarator_initializer(child).is_some() {
                session.mark_unavailable("csharp_unseeded_variable_declarator");
                return;
            } else {
                bindings.declare_shadow(node_text(name_node, source));
            }
        } else {
            seed_symbol_for_type_in_session(
                name_node, type_node, csharp, file, source, bindings, session,
            );
        }
    }
}

pub(super) fn is_member_variable_declaration(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| csharp_is_member_variable_owner_kind(parent.kind()))
}

fn var_initializer_member_type<T: DeclaredTypeName>(
    declarator: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &LocalInferenceEngine<T>,
    usage: bool,
) -> Option<String> {
    let initializer = variable_declarator_initializer(declarator)?;
    expression_type_fq_name_inner(initializer, csharp, token, context, bindings, usage)
}

use crate::syntax::variable_declarator_initializer;

fn expression_type_fq_name<T: DeclaredTypeName>(
    expression: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &LocalInferenceEngine<T>,
) -> Option<String> {
    let class_ranges = csharp.class_range_index(file);
    let context = CSharpTypeReferenceContext {
        file,
        source,
        class_ranges: &class_ranges,
    };
    expression_type_fq_name_inner(expression, csharp, token, &context, bindings, true)
}

fn expression_type_fq_name_inner<T: DeclaredTypeName>(
    expression: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &LocalInferenceEngine<T>,
    usage: bool,
) -> Option<String> {
    let mut expression = expression;
    while matches!(
        expression.kind(),
        "parenthesized_expression" | "checked_expression"
    ) {
        expression = single_named_child_matching(expression, |child| !child.is_extra())?;
    }
    match expression.kind() {
        "identifier" => {
            let name = node_text(expression, context.source);
            unique_precise_binding(bindings, name).or_else(|| {
                let owner = enclosing_declared_type(
                    expression,
                    csharp,
                    token,
                    context.file,
                    context.source,
                )?;
                member_declared_type_fq_name_for_scope(csharp, token, &owner, name, usage)
            })
        }
        "member_access_expression" | "conditional_access_expression" => {
            let (receiver, name_node) = match expression.kind() {
                "member_access_expression" => (
                    member_access_receiver(expression)?,
                    member_access_name(expression)?,
                ),
                _ => {
                    let access = csharp_conditional_member_access(expression)?;
                    (access.receiver, access.name)
                }
            };
            let name = csharp_member_name(name_node)?;
            let owners = receiver_type_units(receiver, csharp, token, context, bindings);
            owners.into_iter().find_map(|owner| {
                member_declared_type_fq_name_for_scope(
                    csharp,
                    token,
                    &owner,
                    node_text(name.identifier, context.source),
                    usage,
                )
            })
        }
        "invocation_expression" => invocation_expression_return_type_fq_name(
            expression, csharp, token, context, bindings, usage,
        ),
        "cast_expression" | "as_expression" => expression
            .child_by_field_name(if expression.kind() == "cast_expression" {
                "type"
            } else {
                "right"
            })
            .and_then(|type_node| {
                let reference = reference_type_text(type_node, context.source);
                if usage {
                    resolve_type_fq_name_at(
                        csharp,
                        token,
                        context.file,
                        context.class_ranges,
                        &reference,
                        type_node,
                        context.source,
                    )
                } else {
                    resolve_declared_type_fq_name_at(csharp, &reference, type_node, context)
                }
            }),
        _ => None,
    }
}

fn invocation_expression_return_type_fq_name<T: DeclaredTypeName>(
    invocation: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &LocalInferenceEngine<T>,
    usage: bool,
) -> Option<String> {
    let file = context.file;
    let source = context.source;
    let function = invocation.child_by_field_name("function")?;
    let arity = argument_count(invocation, source);
    match function.kind() {
        "identifier" => {
            let owner = enclosing_declared_type(function, csharp, token, file, source)?;
            method_return_type_fq_name_for_arity_inner(
                csharp,
                token,
                &owner,
                node_text(function, source),
                Some(arity),
                None,
                None,
                usage,
                None,
            )
        }
        "generic_name" => {
            let name = csharp_member_name(function)?;
            let type_arguments = resolved_type_arguments(name, csharp, token, file, source, usage);
            let owner = enclosing_declared_type(function, csharp, token, file, source)?;
            method_return_type_fq_name_for_arity_inner(
                csharp,
                token,
                &owner,
                node_text(name.identifier, source),
                Some(arity),
                name.explicit_generic_arity,
                type_arguments.as_deref(),
                usage,
                None,
            )
        }
        "member_access_expression" | "conditional_access_expression" => {
            let (receiver, name_node) = match function.kind() {
                "member_access_expression" => (
                    member_access_receiver(function)?,
                    member_access_name(function)?,
                ),
                _ => {
                    let access = csharp_conditional_member_access(function)?;
                    (access.receiver, access.name)
                }
            };
            let name = csharp_member_name(name_node)?;
            let type_arguments = resolved_type_arguments(name, csharp, token, file, source, usage);
            let owners = receiver_type_units(receiver, csharp, token, context, bindings);
            owners.into_iter().find_map(|owner| {
                method_return_type_fq_name_for_arity_inner(
                    csharp,
                    token,
                    &owner,
                    node_text(name.identifier, source),
                    Some(arity),
                    name.explicit_generic_arity,
                    type_arguments.as_deref(),
                    usage,
                    None,
                )
            })
        }
        _ => None,
    }
}

fn receiver_type_units<T: DeclaredTypeName>(
    receiver: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &LocalInferenceEngine<T>,
) -> Vec<CodeUnit> {
    match receiver.kind() {
        "identifier" => {
            let name = node_text(receiver, context.source);
            if let Some(target) = unique_precise_binding(bindings, name) {
                return usage_type_declarations_for_fq_name(csharp, token, &target);
            }
            if bindings.is_shadowed(name) {
                Vec::new()
            } else {
                enclosing_declared_type(receiver, csharp, token, context.file, context.source)
                    .and_then(|owner| {
                        usage_member_declared_type_fq_name(csharp, token, &owner, name)
                    })
                    .or_else(|| {
                        resolve_type_fq_name_at(
                            csharp,
                            token,
                            context.file,
                            context.class_ranges,
                            name,
                            receiver,
                            context.source,
                        )
                    })
                    .into_iter()
                    .flat_map(|fq_name| {
                        usage_type_declarations_for_fq_name(csharp, token, &fq_name)
                    })
                    .collect()
            }
        }
        "this" => enclosing_declared_type(receiver, csharp, token, context.file, context.source)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// The one type name a symbol binds, as text.
///
/// Both engine flavours answer the same way here: this walk consumes the name
/// as a lookup key, which is what a written spelling still needs and what a
/// proved identity already is.
fn unique_precise_binding<T: DeclaredTypeName>(
    bindings: &LocalInferenceEngine<T>,
    name: &str,
) -> Option<String> {
    brokk_bifrost_core::analyzer::usages::inverted_edges::unique_precise(bindings, name)
        .map(|target| target.type_name().to_string())
}

fn member_access_receiver(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("expression")
        .or_else(|| node.child_by_field_name("object"))
        .or_else(|| node.child_by_field_name("receiver"))
        .or_else(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|child| child.kind() != "identifier")
        })
}

pub(super) fn enclosing_declared_type(
    node: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    _source: &str,
) -> Option<CodeUnit> {
    let byte = node.start_byte();
    let class_ranges = ClassRangeIndex::build(csharp, file);
    let fqn = class_ranges.enclosing(byte)?;
    class_unit_for_fq_name(csharp, token, fqn)
}

pub(super) fn class_unit_for_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    fqn: &str,
) -> Option<CodeUnit> {
    let candidates = usage_type_declarations_for_fq_name(csharp, token, fqn);
    unique_type_candidate(candidates)
}

pub fn usage_direct_base(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
) -> Option<CodeUnit> {
    let mut candidates = hierarchy::usage_direct_ancestors(csharp, token, owner)
        .into_iter()
        .filter(|candidate| csharp_is_class_base_declaration(graph, candidate))
        .collect::<Vec<_>>();
    graph_support::sort_dedup_type_candidates(&mut candidates);
    (graph_support::logical_type_count(&candidates) == 1)
        .then(|| candidates.into_iter().next())
        .flatten()
}

fn csharp_is_class_base_declaration(graph: &CSharpGraphSource<'_>, candidate: &CodeUnit) -> bool {
    let metadata = graph.index.signature_metadata(candidate);
    !metadata.is_empty()
        && metadata
            .iter()
            .all(|metadata| metadata.class_like_kind() == Some(ClassLikeKind::Class))
}

fn forward_class_unit_for_fq_name(csharp: &dyn CSharpSource, fqn: &str) -> Option<CodeUnit> {
    let mut candidates = forward_type_declarations_for_fq_name(csharp, fqn);
    graph_support::sort_dedup_type_candidates(&mut candidates);
    unique_type_candidate(candidates)
}

fn unique_type_candidate(mut candidates: Vec<CodeUnit>) -> Option<CodeUnit> {
    (candidates.len() == 1).then(|| candidates.remove(0))
}

fn unique_type_name(mut names: Vec<String>) -> Option<String> {
    names.sort();
    names.dedup();
    (names.len() == 1).then(|| names.remove(0))
}

fn usage_type_declarations_for_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    fqn: &str,
) -> Vec<CodeUnit> {
    let mut candidates = graph_support::usage_type_candidates_by_fqn(csharp, token, fqn);
    graph_support::sort_dedup_type_candidates(&mut candidates);
    candidates
}

fn forward_type_declarations_for_fq_name_with(
    mut candidates_by_match: impl FnMut(bool) -> Vec<CodeUnit>,
) -> Vec<CodeUnit> {
    let mut candidates = candidates_by_match(false)
        .into_iter()
        .filter(|unit| unit.is_class())
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        candidates = candidates_by_match(true)
            .into_iter()
            .filter(|unit| unit.is_class())
            .collect();
    }
    graph_support::sort_dedup_type_candidates(&mut candidates);
    candidates
}

fn forward_type_declarations_for_fq_name(csharp: &dyn CSharpSource, fqn: &str) -> Vec<CodeUnit> {
    forward_type_declarations_for_fq_name_with(|relaxed| {
        graph_support::declaration_candidates_by_fqn(csharp, fqn, relaxed)
            .into_iter()
            .collect()
    })
}

fn forward_type_declarations_for_fq_name_in_session(
    csharp: &dyn CSharpSource,
    fqn: &str,
    session: &ResolutionSession,
) -> Vec<CodeUnit> {
    forward_type_declarations_for_fq_name_with(|relaxed| {
        session.query_limited_rows(|limit| {
            graph_support::declaration_candidates_by_fqn_limited(
                csharp,
                fqn,
                relaxed,
                limit,
                || session.observe_cancellation(),
            )
        })
    })
}

fn using_aliases_for_file_in_session(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    session: &ResolutionSession,
) -> HashMap<String, String> {
    session
        .query_limited_rows(|limit| {
            csharp.using_aliases_of_limited(file, limit, &mut || session.observe_cancellation())
        })
        .into_iter()
        .collect()
}

fn file_using_namespaces_for_file_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    session: &ResolutionSession,
) -> Vec<String> {
    session.query_limited_rows(|limit| {
        graph_support::file_using_namespaces_limited(csharp, token, file, limit)
    })
}

fn visible_type_candidates_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &str,
    resolve_aliases: bool,
    session: &ResolutionSession,
) -> Vec<CodeUnit> {
    let mut using_aliases = || {
        let aliases = Arc::new(using_aliases_for_file_in_session(csharp, file, session));
        session.observe_cancellation().then_some(aliases)
    };
    let mut namespace_of_file = || {
        session
            .query_limited_rows(|limit| csharp.namespace_of_file_limited(file, limit))
            .into_iter()
            .next()
    };
    let mut file_using_namespaces = || {
        let namespaces = file_using_namespaces_for_file_in_session(csharp, token, file, session);
        session.observe_cancellation().then_some(namespaces)
    };
    let mut global_using_namespaces = || {
        let mut namespaces: Vec<_> = session.query_limited_rows(|limit| {
            csharp.global_using_namespaces_limited(limit, &mut || session.observe_cancellation())
        });
        namespaces.sort();
        session.observe_cancellation().then_some(namespaces)
    };
    // No budget of its own: a namespace this cannot decide answers `true`, which
    // leaves the probe in place and the search exactly as wide as before.
    let mut namespace_exists = |namespace: &str| {
        session
            .query(|| csharp.workspace_namespace_exists(namespace))
            .unwrap_or(true)
    };
    let mut type_candidates_by_fqn = |fqn: &str| {
        let candidates = forward_type_declarations_for_fq_name_in_session(csharp, fqn, session);
        session.observe_cancellation().then_some(candidates)
    };
    graph_support::visible_type_candidates_with_lookups(
        name,
        resolve_aliases,
        &mut using_aliases,
        &mut namespace_of_file,
        &mut file_using_namespaces,
        &mut global_using_namespaces,
        &mut namespace_exists,
        &mut type_candidates_by_fqn,
    )
}

/// The bounded fork of [`graph_support::supertype_candidates`]: the enclosing
/// type chain of `part` first, then the file-keyed search (#1801).
fn supertype_candidates_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    part: &CodeUnit,
    raw: &str,
    session: &ResolutionSession,
) -> Vec<CodeUnit> {
    graph_support::supertype_candidates_with_lookups(
        &part.fq_name(),
        raw,
        &mut |fqn| {
            let candidates = forward_type_declarations_for_fq_name_in_session(csharp, fqn, session);
            session.observe_cancellation().then_some(candidates)
        },
        &mut |name| {
            visible_type_candidates_in_session(csharp, token, part.source(), name, true, session)
        },
    )
}

fn forward_direct_ancestors_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    session: &ResolutionSession,
) -> Vec<CodeUnit> {
    if !session.summary_step() {
        return Vec::new();
    }
    let mut parts = session.query_limited_rows(|limit| {
        graph_support::partial_type_parts_limited(csharp, owner, limit, || {
            session.observe_cancellation()
        })
    });
    if !session.observe_cancellation() {
        return Vec::new();
    }
    if parts.is_empty() {
        if !session.scope_step() {
            return Vec::new();
        }
        parts.push(owner.clone());
    }

    graph_support::logical_direct_ancestors(
        parts,
        |part| {
            if !session.scope_step() {
                return None;
            }
            let raw =
                session.query_limited_rows(|limit| csharp.raw_supertypes_limited(part, limit));
            session.observe_cancellation().then_some(Some(raw))
        },
        |part, raw| {
            if !session.scope_step() {
                return None;
            }
            let candidates = supertype_candidates_in_session(csharp, token, part, raw, session);
            session.observe_cancellation().then_some(candidates)
        },
        |_| session.scope_step().then_some(()),
    )
    .map(|ancestors| ancestors.resolved)
    .unwrap_or_default()
}

pub fn member_declared_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    _file: &ProjectFile,
    owner: &CodeUnit,
    member_name: &str,
) -> Option<String> {
    member_declared_type_fq_name_inner(csharp, token, owner, member_name, false, None)
}

pub fn member_declared_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    _file: &ProjectFile,
    owner: &CodeUnit,
    member_name: &str,
    session: &ResolutionSession,
) -> Option<String> {
    member_declared_type_fq_name_inner(csharp, token, owner, member_name, false, Some(session))
}

/// Resolve the unique element type of a field or property declaration.
///
/// Arrays project their element node. A generic declaration projects its sole
/// structured type argument; declarations with zero or several arguments fail
/// closed. Keeping this on `StructuredTypeIdentity` avoids reconstructing type
/// arguments from normalized signature text (#2231).
pub fn member_declared_collection_element_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member_name: &str,
    session: &ResolutionSession,
) -> Option<String> {
    let member_fqn = format!("{}.{}", owner.fq_name(), member_name);
    let candidates = session.query_limited_rows(|limit| {
        csharp.member_candidates_for_owner_limited(
            owner.fq_name().as_str(),
            member_name,
            limit,
            &mut || session.observe_cancellation(),
        )
    });
    if !session.observe_cancellation() {
        return None;
    }

    let mut resolved_types = Vec::new();
    for unit in candidates {
        if !session.scope_step() {
            return None;
        }
        if !unit.is_field() || unit.fq_name() != member_fqn {
            continue;
        }
        let metadata =
            session.query_limited_rows(|limit| csharp.signature_metadata_limited(&unit, limit));
        if !session.observe_cancellation() {
            return None;
        }
        for metadata in metadata {
            if !session.scope_step() {
                return None;
            }
            let Some(identity) = metadata.return_type_identity().cloned() else {
                continue;
            };
            let Some(element) =
                member_collection_element_identity(identity, || session.scope_step())
            else {
                continue;
            };
            if let Some(resolved) = resolve_structured_member_type_fq_name_in_session(
                csharp,
                token,
                unit.source(),
                owner,
                &element,
                session,
            ) {
                resolved_types.push(resolved);
            }
        }
    }
    unique_type_name(resolved_types)
}

pub fn member_declared_collection_element_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member_name: &str,
) -> Option<String> {
    let member_fqn = format!("{}.{}", owner.fq_name(), member_name);
    let resolved_types = csharp
        .member_candidates_for_owner(owner.fq_name().as_str(), member_name)
        .into_iter()
        .filter(|unit| unit.is_field() && unit.fq_name() == member_fqn)
        .flat_map(|unit| {
            csharp
                .signature_metadata(&unit)
                .into_iter()
                .filter_map(move |metadata| {
                    let identity = metadata.return_type_identity()?.clone();
                    let element = member_collection_element_identity(identity, || true)?;
                    resolve_structured_member_type_fq_name(
                        csharp,
                        token,
                        unit.source(),
                        owner,
                        &element,
                    )
                })
        })
        .collect::<Vec<_>>();
    unique_type_name(resolved_types)
}

fn member_collection_element_identity(
    identity: StructuredTypeIdentity,
    scope_step: impl FnMut() -> bool,
) -> Option<StructuredTypeIdentity> {
    if identity.is_array() {
        identity.into_container_element_with(scope_step)
    } else {
        identity.into_single_generic_argument_with(scope_step)
    }
}

pub(super) fn usage_member_declared_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member_name: &str,
) -> Option<String> {
    member_declared_type_fq_name_for_scope(csharp, token, owner, member_name, true)
}

fn member_declared_type_fq_name_for_scope(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member_name: &str,
    usage: bool,
) -> Option<String> {
    member_declared_type_fq_name_inner(csharp, token, owner, member_name, usage, None)
}

fn member_declared_type_fq_name_inner(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    member_name: &str,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Option<String> {
    // A member named by an unqualified identifier can be declared by the owner
    // itself or inherited from an ancestor, so take the same nearest-member walk
    // the call and shadowing paths use. Asking only the owner's own members left
    // an inherited field's declared type unknown, and the caller then mistook the
    // field name for a visible type of the same name.
    let graph = CSharpGraphSource::from_source(csharp);
    let candidates = nearest_member_candidates_for_owner_inner(
        &graph,
        csharp,
        token,
        owner,
        member_name,
        None,
        None,
        usage,
        session,
    );
    let mut resolved_types = Vec::new();
    for unit in candidates {
        if !resolution_scope_step(session) {
            return None;
        }
        if !unit.is_field() {
            continue;
        }
        // The declared type text is written in the declaring type's scope, so a
        // type nested in that ancestor must be resolved against it, not against
        // the type the member was reached through.
        let declaring = resolution_query(session, || graph.index.parent_of(&unit))
            .flatten()
            .unwrap_or_else(|| owner.clone());
        let metadata = resolution_query_limited_rows(
            session,
            |limit| csharp.signature_metadata_limited(&unit, limit),
            || csharp.signature_metadata(&unit),
        );
        let resolved = if let Some(session) = session {
            let resolved = unique_resolved_metadata_type(&metadata, |metadata| {
                let identity = metadata.return_type_identity()?;
                resolve_structured_member_type_fq_name_in_session(
                    csharp,
                    token,
                    unit.source(),
                    &declaring,
                    identity,
                    session,
                )
            })?;
            Some(resolved)
        } else {
            let declared_type = unique_metadata_return_type_text(&metadata);
            declared_type.and_then(|declared_type| {
                resolve_member_type_fq_name(
                    csharp,
                    token,
                    unit.source(),
                    &declaring,
                    &declared_type,
                    usage,
                )
            })
        };
        if let Some(resolved) = resolved {
            resolved_types.push(resolved);
        }
    }
    resolved_types.sort();
    resolved_types.dedup();
    (resolved_types.len() == 1).then(|| resolved_types.remove(0))
}

/// Resolve the type named by a method's declared return type, so a call
/// receiver (`GetFoo().Member`) can be typed by the callee. The declaration
/// metadata carries both the written return type and its structured identity;
/// every metadata alternative must resolve to the same type.
#[allow(clippy::too_many_arguments)]
pub fn method_return_type_fq_name_for_arity(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    _file: &ProjectFile,
    owner: &CodeUnit,
    method_name: &str,
    arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
) -> Option<String> {
    method_return_type_fq_name_for_arity_inner(
        csharp,
        token,
        owner,
        method_name,
        arity,
        explicit_generic_arity,
        explicit_type_arguments,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn method_return_type_fq_name_for_arity_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    _file: &ProjectFile,
    owner: &CodeUnit,
    method_name: &str,
    arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
    session: &ResolutionSession,
) -> Option<String> {
    method_return_type_fq_name_for_arity_inner(
        csharp,
        token,
        owner,
        method_name,
        arity,
        explicit_generic_arity,
        explicit_type_arguments,
        false,
        Some(session),
    )
}

pub(super) fn usage_method_return_type_fq_name_for_arity(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    method_name: &str,
    arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
) -> Option<String> {
    method_return_type_fq_name_for_arity_inner(
        csharp,
        token,
        owner,
        method_name,
        arity,
        explicit_generic_arity,
        explicit_type_arguments,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn method_return_type_fq_name_for_arity_inner(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    method_name: &str,
    arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Option<String> {
    let candidates = nearest_member_candidates_for_owner_inner(
        &CSharpGraphSource::from_source(csharp),
        csharp,
        token,
        owner,
        method_name,
        explicit_generic_arity,
        arity,
        usage,
        session,
    );
    unique_candidate_return_type(candidates, session, |unit| {
        if !unit.is_function() {
            return CandidateReturnType::Skip;
        }
        let Some(callable_arity) = callable_arity_for_unit(csharp, unit, session) else {
            return CandidateReturnType::Abort;
        };
        if arity.is_some_and(|call_arity| !callable_arity.accepts(call_arity)) {
            return CandidateReturnType::Skip;
        }
        CandidateReturnType::Resolved(callable_return_type_fq_name(
            csharp,
            token,
            unit,
            owner,
            explicit_type_arguments,
            usage,
            session,
        ))
    })
}

enum CandidateReturnType {
    Skip,
    Abort,
    Resolved(Option<String>),
}

fn unique_candidate_return_type(
    candidates: impl IntoIterator<Item = CodeUnit>,
    session: Option<&ResolutionSession>,
    mut resolve: impl FnMut(&CodeUnit) -> CandidateReturnType,
) -> Option<String> {
    let mut resolved = Vec::new();
    for unit in candidates {
        if !resolution_scope_step(session) {
            return None;
        }
        match resolve(&unit) {
            CandidateReturnType::Skip => {}
            CandidateReturnType::Abort => return None,
            CandidateReturnType::Resolved(Some(resolved_type)) => resolved.push(resolved_type),
            CandidateReturnType::Resolved(None) if session.is_some() => return None,
            CandidateReturnType::Resolved(None) => {}
        }
    }
    unique_type_name(resolved)
}

/// Resolve a callable's declared return type to a fully-qualified type name,
/// applying explicit type-argument substitution when the return is a bare method
/// type parameter. `owner_fallback` supplies the declaring owner only when the
/// unit's own parent is unavailable. Shared between ordinary member return typing
/// and extension-method return typing so both derive the return FQN identically.
fn callable_return_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    owner_fallback: &CodeUnit,
    explicit_type_arguments: Option<&[String]>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Option<String> {
    if !unit.is_function() {
        return None;
    }
    let metadata = resolution_query_limited_rows(
        session,
        |limit| csharp.signature_metadata_limited(unit, limit),
        || csharp.signature_metadata(unit),
    );
    let declaring_owner = resolution_query(session, || csharp.parent_of(unit))
        .flatten()
        .unwrap_or_else(|| owner_fallback.clone());
    if let Some(session) = session {
        return unique_resolved_metadata_type(&metadata, |metadata| {
            resolve_structured_method_return_type_fq_name_in_session(
                csharp,
                token,
                unit.source(),
                &declaring_owner,
                metadata,
                explicit_type_arguments,
                session,
            )
        });
    }
    if let Some(substituted) = substituted_method_type_parameter(&metadata, explicit_type_arguments)
    {
        return Some(substituted);
    }
    let declared_type = unique_metadata_return_type_text(&metadata)?;
    resolve_member_type_fq_name(
        csharp,
        token,
        unit.source(),
        &declaring_owner,
        &declared_type,
        usage,
    )
}

/// Type an invocation whose callee is an extension method by that extension's
/// declared return type. Mirrors `method_return_type_fq_name_for_arity` for the
/// case the invoked name is not an ordinary member of the receiver type but a
/// visible extension method — the piece that lets chained receivers such as
/// `handler.Handle("Ada").Tag()` be typed when `Handle` is itself an extension.
/// Reuses the shared extension-candidate matcher (so the same visibility scoping
/// and `this`-parameter compatibility gate apply) and the shared return-type
/// derivation. Returns a type FQN only when the matching extensions agree on one.
#[allow(clippy::too_many_arguments)]
pub fn extension_invocation_return_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    method: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
    usage: bool,
) -> Option<String> {
    extension_invocation_return_type_fq_name_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        method,
        call_arity,
        explicit_generic_arity,
        explicit_type_arguments,
        usage,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extension_invocation_return_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    method: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
    usage: bool,
    session: &ResolutionSession,
) -> Option<String> {
    extension_invocation_return_type_fq_name_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        method,
        call_arity,
        explicit_generic_arity,
        explicit_type_arguments,
        usage,
        Some(session),
    )
}

#[allow(clippy::too_many_arguments)]
fn extension_invocation_return_type_fq_name_inner(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    method: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Option<String> {
    if receiver_type_names.is_empty() {
        return None;
    }
    let candidates = visible_extension_method_candidates_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        method,
        call_arity,
        explicit_generic_arity,
        usage,
        session,
    );
    if let Some(reason) = candidates.open {
        csharp.record_pack_open(reason);
        return None;
    }
    unique_candidate_return_type(candidates.candidates, session, |unit| {
        CandidateReturnType::Resolved(callable_return_type_fq_name(
            csharp,
            token,
            unit,
            unit,
            explicit_type_arguments,
            usage,
            session,
        ))
    })
}

fn resolved_type_arguments(
    name: CSharpMemberName<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    usage: bool,
) -> Option<Vec<String>> {
    map_csharp_type_arguments(name.type_arguments, |argument| {
        resolve_type_fq_name_for_scope(
            csharp,
            token,
            file,
            &reference_type_text(argument, source),
            usage,
        )
    })
}

fn substituted_method_type_parameter(
    metadata: &[SignatureMetadata],
    explicit_type_arguments: Option<&[String]>,
) -> Option<String> {
    let arguments = explicit_type_arguments?;
    unique_resolved_metadata_type(metadata, |metadata| {
        let return_type = metadata.bare_return_type_parameter()?;
        metadata
            .type_parameters()
            .iter()
            .position(|parameter| parameter == return_type)
            .and_then(|index| arguments.get(index).cloned())
    })
}

fn resolve_member_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    owner: &CodeUnit,
    type_text: &str,
    usage: bool,
) -> Option<String> {
    let nested_fq_name = if owner.package_name().is_empty() {
        format!("{}${type_text}", owner.short_name())
    } else {
        format!(
            "{}.{}${type_text}",
            owner.package_name(),
            owner.short_name()
        )
    };
    let nested = if usage {
        class_unit_for_fq_name(csharp, token, &nested_fq_name)
    } else {
        forward_class_unit_for_fq_name(csharp, &nested_fq_name)
    };
    nested.map(|unit| unit.fq_name()).or_else(|| {
        if usage {
            resolve_usage_type_fq_name(csharp, token, file, type_text)
        } else {
            resolve_type_fq_name(csharp, token, file, type_text)
        }
    })
}

/// The member invoked by a C# invocation and its structured receiver.
#[derive(Clone, Copy)]
pub struct CSharpInvocationMember<'tree> {
    pub name: CSharpMemberName<'tree>,
    pub receiver: Option<Node<'tree>>,
}

/// Read the invoked member and its structured receiver from an invocation's
/// function node. Both forward and inverse call-argument owner probes use this
/// so conditional access, generic names, and ordinary member access have one
/// syntax interpretation.
pub fn csharp_invocation_member<'tree>(
    function: Node<'tree>,
    source: &str,
) -> Option<CSharpInvocationMember<'tree>> {
    let (name_node, receiver) = match function.kind() {
        "member_access_expression" => (
            member_access_name(function)?,
            member_access_receiver(function),
        ),
        "conditional_access_expression" => {
            let access = csharp_conditional_member_access(function)?;
            (access.name, Some(access.receiver))
        }
        "identifier" | "generic_name" => (function, None),
        _ => return None,
    };
    let name = csharp_member_name(name_node)?;
    if receiver.is_none() && unqualified_member_has_structured_shadow(name.identifier, source) {
        return None;
    }
    Some(CSharpInvocationMember { name, receiver })
}

pub fn call_argument_node(call: Node<'_>, index: usize) -> Option<Node<'_>> {
    let arguments = child_by_field_or_named_child_of_kinds(call, "arguments", &["argument_list"])?;
    if arguments.kind() != "argument_list" {
        return None;
    }
    named_children_iter(arguments)
        .filter(|argument| argument.kind() == "argument")
        .nth(index)
}

/// Map a call argument to the declared parameter it names. Positional
/// arguments preserve their argument-list index; a named argument uses the
/// declaration metadata's parameter label. This keeps target typing correct
/// for `Call(options: new())` and for omitted/reordered named arguments.
pub fn call_argument_parameter_index(
    call: Node<'_>,
    index: usize,
    metadata: &SignatureMetadata,
    source: &str,
) -> Option<usize> {
    let argument = call_argument_node(call, index)?;
    let Some(name) = argument.child_by_field_name("name") else {
        return Some(index);
    };
    let name = node_text(name, source);
    metadata
        .parameters()
        .iter()
        .position(|parameter| parameter.label() == name)
}

/// Map a unique call candidate and argument to its declared parameter owners.
/// Callers supply direction-specific candidate and type lookup operations.
pub fn resolve_call_argument_owners(
    call: Node<'_>,
    index: usize,
    source: &str,
    method_candidates: Vec<CodeUnit>,
    mut signature_metadata: impl FnMut(&CodeUnit) -> Vec<SignatureMetadata>,
    mut parameter_owners: impl FnMut(&CodeUnit, usize) -> Vec<CodeUnit>,
) -> CSharpCallArgumentOwners {
    if method_candidates.len() != 1 {
        return CSharpCallArgumentOwners {
            owners: Vec::new(),
            ambiguous_call_candidates: method_candidates,
        };
    }
    let method = &method_candidates[0];
    let metadata = signature_metadata(method);
    let Some(metadata) = metadata.first() else {
        return CSharpCallArgumentOwners {
            owners: Vec::new(),
            ambiguous_call_candidates: Vec::new(),
        };
    };
    let Some(parameter_index) = call_argument_parameter_index(call, index, metadata, source) else {
        return CSharpCallArgumentOwners {
            owners: Vec::new(),
            ambiguous_call_candidates: Vec::new(),
        };
    };
    CSharpCallArgumentOwners {
        owners: parameter_owners(method, parameter_index),
        ambiguous_call_candidates: Vec::new(),
    }
}

/// Run `read` on the written type of each parameter of the callable `method`,
/// indexed as the persisted parameter facts are, with the source text of the
/// file that declares it.
///
/// A parameter's type is a name written in the scope of its own declaration:
/// the namespaces around it and the `using` directives of each. The persisted
/// parameter facts keep only the spelling, so the scope is read back from the
/// declaring file's tree. The text is the one the analyzer indexed, which is
/// the text `method`'s recorded ranges refer to. All parameters share one parse
/// because a caller that checks several arguments would otherwise parse the
/// file once per argument. `None` when that file cannot be read or parsed, or
/// no recorded range of `method` is a declaration in it.
pub fn with_callable_parameter_type_nodes<R>(
    csharp: &dyn CSharpSource,
    method: &CodeUnit,
    read: impl FnOnce(&str, &[Option<Node<'_>>]) -> R,
) -> Option<R> {
    with_declaration_node(csharp, method, |source, declaration| {
        read(source, &csharp_callable_parameter_type_nodes(declaration))
    })
}

/// Run `read` on the declaration node of `unit` in the tree of the file that
/// declares it, with that file's indexed source text. `None` when the file
/// cannot be read or parsed, or no recorded range of `unit` is a declaration
/// in it. A `partial` type has one range per part; this reads the first part
/// whose range is a declaration.
pub fn with_declaration_node<R>(
    csharp: &dyn CSharpSource,
    unit: &CodeUnit,
    read: impl FnOnce(&str, Node<'_>) -> R,
) -> Option<R> {
    let source = csharp.indexed_source(unit.source())?;
    let tree = crate::preprocessor::parse_csharp(&source)?;
    let root = tree.root_node();
    let declaration = csharp
        .ranges_of(unit)
        .iter()
        .find_map(|range| node_for_exact_range(root, range))?;
    Some(read(&source, declaration))
}

/// Resolve a callable's parameter type for the usage scan, in the scope of the
/// callee's own declaration. The caller has already chosen the method
/// candidate. The type is looked up the way a type written at that declaration
/// is looked up everywhere else (see [`resolve_type_fq_name_at`]), so a global
/// type outranks a compilation-unit `using` and a type of unproven compilation
/// membership is not a resolution (#6472).
pub fn callable_parameter_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    method: &CodeUnit,
    parameter_index: usize,
) -> Option<String> {
    with_callable_parameter_type_nodes(csharp, method, |source, type_nodes| {
        let type_node = type_nodes.get(parameter_index).copied().flatten()?;
        let class_ranges = ClassRangeIndex::build(csharp, method.source());
        resolve_type_fq_name_at(
            csharp,
            token,
            method.source(),
            &class_ranges,
            &reference_type_text(type_node, source),
            type_node,
            source,
        )
    })
    .flatten()
}

fn resolve_structured_method_return_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    owner: &CodeUnit,
    metadata: &SignatureMetadata,
    explicit_type_arguments: Option<&[String]>,
    session: &ResolutionSession,
) -> Option<String> {
    let identity = metadata.return_type_identity()?;
    let name = identity.nominal_name_with(|| session.scope_step())?;
    if csharp_structured_name_is_method_type_parameter(name, metadata) {
        if identity.is_pointer()
            || identity.is_reference()
            || identity.generic_argument_count().is_some()
        {
            return None;
        }
        let arguments = explicit_type_arguments?;
        let parameter = name.path().first()?;
        return metadata
            .type_parameters()
            .iter()
            .position(|candidate| candidate == parameter)
            .and_then(|index| arguments.get(index).cloned());
    }
    resolve_structured_member_type_fq_name_in_session(csharp, token, file, owner, identity, session)
}

fn resolve_structured_member_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    owner: &CodeUnit,
    identity: &StructuredTypeIdentity,
    session: &ResolutionSession,
) -> Option<String> {
    let name = identity.nominal_name_with(|| session.scope_step())?;
    resolve_structured_member_type_fq_name_with(
        || csharp_owner_chain_declares_type_parameter_in_session(csharp, owner, name, session),
        || resolve_structured_type_fq_name_in_session(csharp, token, file, name, session),
    )
}

fn resolve_structured_member_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    owner: &CodeUnit,
    identity: &StructuredTypeIdentity,
) -> Option<String> {
    let name = identity.nominal_name()?;
    resolve_structured_member_type_fq_name_with(
        || csharp_owner_chain_declares_type_parameter(csharp, owner, name),
        || resolve_structured_type_fq_name(csharp, token, file, name),
    )
}

fn resolve_structured_member_type_fq_name_with(
    is_shadowed: impl FnOnce() -> bool,
    resolve: impl FnOnce() -> Option<String>,
) -> Option<String> {
    if is_shadowed() { None } else { resolve() }
}

fn csharp_owner_chain_declares_type_parameter(
    csharp: &dyn CSharpSource,
    owner: &CodeUnit,
    name: &StructuredTypeName,
) -> bool {
    csharp_owner_chain_declares_type_parameter_with(
        owner,
        name,
        |unit, candidate| {
            Some(csharp.signature_metadata(unit).iter().any(|metadata| {
                metadata
                    .type_parameters()
                    .iter()
                    .any(|parameter| parameter == candidate)
            }))
        },
        |unit| Some(csharp.parent_of(unit)),
    )
}

fn csharp_owner_chain_declares_type_parameter_with(
    owner: &CodeUnit,
    name: &StructuredTypeName,
    mut declares_parameter: impl FnMut(&CodeUnit, &str) -> Option<bool>,
    mut parent_of: impl FnMut(&CodeUnit) -> Option<Option<CodeUnit>>,
) -> bool {
    let [candidate] = name.path() else {
        return false;
    };
    if name.is_absolute() {
        return false;
    }
    let mut current = Some(owner.clone());
    while let Some(unit) = current {
        if !unit.is_class() {
            return false;
        }
        match declares_parameter(&unit, candidate) {
            Some(true) => return true,
            Some(false) => {}
            None => return false,
        }
        current = match parent_of(&unit) {
            Some(parent) => parent,
            None => return false,
        };
    }
    false
}

fn csharp_structured_name_is_method_type_parameter(
    name: &StructuredTypeName,
    metadata: &SignatureMetadata,
) -> bool {
    !name.is_absolute()
        && matches!(name.path(), [parameter] if metadata.type_parameters().contains(parameter))
}

fn csharp_owner_chain_declares_type_parameter_in_session(
    csharp: &dyn CSharpSource,
    owner: &CodeUnit,
    name: &StructuredTypeName,
    session: &ResolutionSession,
) -> bool {
    csharp_owner_chain_declares_type_parameter_with(
        owner,
        name,
        |unit, candidate| {
            if !session.scope_step() {
                return None;
            }
            let metadata =
                session.query_limited_rows(|limit| csharp.signature_metadata_limited(unit, limit));
            session.observe_cancellation().then(|| {
                metadata.iter().any(|metadata| {
                    metadata
                        .type_parameters()
                        .iter()
                        .any(|parameter| parameter == candidate)
                })
            })
        },
        |unit| {
            let parent = session.query(|| csharp.parent_of(unit)).flatten();
            session.observe_cancellation().then_some(parent)
        },
    )
}

fn resolve_structured_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &StructuredTypeName,
    session: &ResolutionSession,
) -> Option<String> {
    let path = name.path();
    let [builtin] = path else {
        return resolve_non_builtin_structured_type_fq_name_in_session(
            csharp, token, file, name, session,
        );
    };
    if let Some(canonical) = canonical_builtin_type_identity(builtin) {
        return Some(canonical.to_string());
    }
    resolve_non_builtin_structured_type_fq_name_in_session(csharp, token, file, name, session)
}

fn resolve_structured_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &StructuredTypeName,
) -> Option<String> {
    if let [builtin] = name.path()
        && let Some(canonical) = canonical_builtin_type_identity(builtin)
    {
        return Some(canonical.to_string());
    }
    let path = name.path();
    if path.is_empty() {
        return None;
    }
    let alias_qualified = path
        .first()
        .and_then(|component| component.strip_suffix("::"));
    if !name.is_absolute() && alias_qualified.is_none() {
        for prefix_len in (0..=name.lexical_scope().len()).rev() {
            let candidate =
                render_csharp_structured_path(&name.lexical_scope()[..prefix_len], path, false);
            let candidates = forward_type_declarations_for_fq_name(csharp, &candidate);
            if !candidates.is_empty() {
                return graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name());
            }
        }
    }
    let rendered = render_structured_type_lookup_name(name);
    let candidates = if name.is_absolute() {
        forward_type_declarations_for_fq_name(csharp, &rendered)
    } else {
        graph_support::visible_type_candidates(csharp, token, file, &rendered)
    };
    graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name())
}

fn resolve_non_builtin_structured_type_fq_name_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &StructuredTypeName,
    session: &ResolutionSession,
) -> Option<String> {
    let path = name.path();
    if path.is_empty() {
        return None;
    }

    let alias_qualified = path
        .first()
        .and_then(|component| component.strip_suffix("::"));
    if !name.is_absolute() && alias_qualified.is_none() {
        for prefix_len in (0..=name.lexical_scope().len()).rev() {
            if !session.scope_step() {
                return None;
            }
            let candidate =
                render_csharp_structured_path(&name.lexical_scope()[..prefix_len], path, false);
            let candidates =
                forward_type_declarations_for_fq_name_in_session(csharp, &candidate, session);
            if !session.observe_cancellation() {
                return None;
            }
            if !candidates.is_empty() {
                return unique_logical_type_fq_name(&candidates, session);
            }
        }
    }

    let rendered = render_structured_type_lookup_name(name);
    let candidates = if name.is_absolute() {
        forward_type_declarations_for_fq_name_in_session(csharp, &rendered, session)
    } else {
        visible_type_candidates_in_session(csharp, token, file, &rendered, true, session)
    };
    if !session.observe_cancellation() || candidates.is_empty() {
        return None;
    }
    unique_logical_type_fq_name(&candidates, session)
}

fn render_structured_type_lookup_name(name: &StructuredTypeName) -> String {
    let path = name.path();
    if let Some(alias) = path
        .first()
        .and_then(|component| component.strip_suffix("::"))
    {
        let suffix = render_csharp_structured_path(&[], &path[1..], false);
        if suffix.is_empty() {
            alias.to_string()
        } else {
            format!("{alias}::{suffix}")
        }
    } else {
        render_csharp_structured_path(&[], path, name.is_absolute())
    }
}

fn render_csharp_structured_path(prefix: &[String], path: &[String], absolute: bool) -> String {
    let mut rendered = String::new();
    if absolute {
        rendered.push_str("global::");
    }
    for component in prefix.iter().chain(path) {
        if !rendered.is_empty() && !rendered.ends_with("::") {
            rendered.push('.');
        }
        rendered.push_str(component);
    }
    rendered
}

fn unique_logical_type_fq_name(
    candidates: &[CodeUnit],
    session: &ResolutionSession,
) -> Option<String> {
    if !session.scope_step() || graph_support::logical_type_count(candidates) != 1 {
        return None;
    }
    graph_support::first_logical_type_fqn(candidates)
}

/// What the binding seeder settled about a local's or parameter's declared
/// type.
///
/// The two variants are not interchangeable spellings of one string. A
/// `Resolved` identity is one this seeder already proved against the workspace
/// in the caller's own request and analyzer generation, so a consumer looks it
/// up absolutely and never re-reads it as written source text. A `Spelling` is
/// written type text the seeder could not settle, which still has to go through
/// the visible-name ladder -- and through external-type resolution behind it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum CSharpDeclaredType {
    Resolved { fqn: String },
    Spelling(String),
}

impl CSharpDeclaredType {
    /// The seeded form of a type reference the resolver answered with `fqn`.
    ///
    /// `resolve_type_fq_name` answers a canonical builtin identity such as
    /// `System.Int32` for a keyword type. That names a declaration the
    /// workspace does not hold, so it stays a spelling for the consumer's own
    /// lookup -- workspace first, then the external index -- to settle. Every
    /// other success is a workspace fq name the seeder proved.
    pub(crate) fn resolved(fqn: String) -> Self {
        if canonical_builtin_type_identity(&fqn).is_some() {
            Self::Spelling(fqn)
        } else {
            Self::Resolved { fqn }
        }
    }

    /// The type text this binding carries, for a consumer that treats a proved
    /// identity and a written spelling the same way.
    pub fn as_type_name(&self) -> &str {
        match self {
            Self::Resolved { fqn } => fqn,
            Self::Spelling(spelling) => spelling,
        }
    }
}

/// The type text a seeded binding carries, so the expression-typing walk below
/// reads a raw-fq-name engine and a [`CSharpDeclaredType`] engine alike.
trait DeclaredTypeName: Clone + Eq + std::hash::Hash {
    fn type_name(&self) -> &str;
}

impl DeclaredTypeName for String {
    fn type_name(&self) -> &str {
        self
    }
}

impl DeclaredTypeName for CSharpDeclaredType {
    fn type_name(&self) -> &str {
        self.as_type_name()
    }
}

fn seed_usage_symbol_for_type(
    name_node: Node<'_>,
    type_node: Node<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let reference = reference_type_text(type_node, context.source);
    match resolve_type_fq_name_at(
        csharp,
        token,
        context.file,
        context.class_ranges,
        &reference,
        type_node,
        context.source,
    ) {
        Some(target) => bindings.seed_symbol(node_text(name_node, context.source), target),
        None => bindings.declare_shadow(node_text(name_node, context.source)),
    }
}

fn seed_symbol_for_type(
    name_node: Node<'_>,
    type_node: Node<'_>,
    csharp: &dyn CSharpSource,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
) {
    let reference = reference_type_text(type_node, context.source);
    if let Some(target) = resolve_declared_type_fq_name_at(csharp, &reference, type_node, context) {
        bindings.seed_symbol(
            node_text(name_node, context.source),
            CSharpDeclaredType::resolved(target),
        );
        return;
    }
    let identity = csharp_arity_preserving_full_name(&reference);
    seed_unresolved_symbol(name_node, context.source, identity, bindings);
}

fn seed_symbol_for_type_in_session(
    name_node: Node<'_>,
    type_node: Node<'_>,
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    source: &str,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
    session: &ResolutionSession,
) {
    let reference = reference_type_text(type_node, source);
    if let Some(target) = resolve_declared_type_fq_name_at_in_session(
        csharp, &reference, type_node, file, source, session,
    ) {
        bindings.seed_symbol(
            node_text(name_node, source),
            CSharpDeclaredType::resolved(target),
        );
        return;
    }
    if !session.observe_cancellation() {
        return;
    }
    let identity = csharp_arity_preserving_full_name(&reference);
    seed_unresolved_symbol(name_node, source, identity, bindings);
}

fn seed_unresolved_symbol(
    name_node: Node<'_>,
    source: &str,
    raw_type: String,
    bindings: &mut LocalInferenceEngine<CSharpDeclaredType>,
) {
    if raw_type.is_empty() || raw_type == "var" {
        bindings.declare_shadow(node_text(name_node, source));
    } else {
        bindings.seed_symbol(
            node_text(name_node, source),
            CSharpDeclaredType::Spelling(raw_type),
        );
    }
}

fn explicit_object_created_type(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("type")
        .or_else(|| first_type_child(node))
}

pub fn object_created_type(node: Node<'_>) -> Option<Node<'_>> {
    let mut expression = if node.kind() == "variable_declarator" {
        variable_declarator_initializer(node)?
    } else {
        node
    };
    loop {
        match expression.kind() {
            "object_creation_expression" => return explicit_object_created_type(expression),
            "parenthesized_expression" | "checked_expression" => {
                expression = single_named_child_matching(expression, |child| !child.is_extra())?;
            }
            _ => return None,
        }
    }
}

pub(super) fn resolves_to_target(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
    target: &CodeUnit,
) -> bool {
    let normalized = normalize_type_text(reference);
    graph_support::resolve_usage_visible_type(csharp, token, file, &normalized)
        .is_some_and(|resolved| resolved == *target)
        || reference_matches_target_fq_name(&normalized, target)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolves_to_target_at(
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    reference: &str,
    node: Node<'_>,
    source: &str,
    target: &CodeUnit,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
) -> bool {
    resolve_type_fq_name_at(csharp, token, file, class_ranges, reference, node, source)
        .is_some_and(|resolved| type_identity_matches(&resolved, &target.fq_name()))
}

pub(super) fn resolve_type_fq_name_at(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    reference: &str,
    node: Node<'_>,
    source: &str,
) -> Option<String> {
    let normalized = normalize_type_text(reference);
    if normalized.is_empty() || type_parameter_shadows_reference(node, source, &normalized) {
        return None;
    }
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }

    if let Some(unit) = resolve_in_enclosing_nested_type_scopes(
        csharp,
        token,
        class_ranges,
        &normalized,
        node.start_byte(),
    ) {
        return Some(unit.fq_name());
    }

    let context = graph_support::CSharpLookupContext::at(source, node, || true)?;
    let mut type_candidates = |fqn: &str| {
        Some(graph_support::usage_type_candidates_by_fqn(
            csharp, token, fqn,
        ))
    };
    let candidates = usage_visible_type_candidates_at_with_lookups(
        csharp,
        token,
        file,
        &context,
        &normalized,
        &mut type_candidates,
    )?;
    graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name())
}

/// Resolve a type name in a grammar-proven context that permits omitted
/// generic arity, such as `nameof(Box)` (#2209). Each lexical scope still
/// probes the exact arity-zero identity first; only an exact miss in that same
/// scope widens to generic declarations with the normalized name.
pub(super) fn resolve_arity_free_type_fq_name_at(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    reference: &str,
    node: Node<'_>,
    source: &str,
) -> Option<String> {
    let normalized = normalize_type_text(reference);
    if normalized.is_empty() || type_parameter_shadows_reference(node, source, &normalized) {
        return None;
    }
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }

    let nested = class_ranges
        .enclosing(node.start_byte())
        .and_then(|declaring_type_fqn| {
            let candidates = graph_support::enclosing_type_candidates_with_lookups(
                declaring_type_fqn,
                &normalized,
                &mut |fqn| {
                    Some(graph_support::usage_arity_free_type_candidates_by_fqn(
                        csharp, token, fqn,
                    ))
                },
            )?;
            graph_support::unique_logical_type(candidates)
        });
    if let Some(unit) = nested {
        return Some(unit.fq_name());
    }

    let context = graph_support::CSharpLookupContext::at(source, node, || true)?;
    let mut type_candidates = |fqn: &str| {
        Some(graph_support::usage_arity_free_type_candidates_by_fqn(
            csharp, token, fqn,
        ))
    };
    let candidates = usage_visible_type_candidates_at_with_lookups(
        csharp,
        token,
        file,
        &context,
        &normalized,
        &mut type_candidates,
    )?;
    graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name())
}

#[cfg(test)]
mod initializer_grammar_and_metadata_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn creation_types_and_generic_call_names_follow_grammar_fields() {
        // Grammar boundary: predefined types have a `type` field, but are not
        // identifier children. Implicit creations have no explicit type.
        for (creation, expected) in [
            ("new Widget()", Some("Widget")),
            ("new Box<int>()", Some("Box<int>")),
            ("new global::N.Widget()", Some("global::N.Widget")),
            ("new int()", Some("int")),
            ("new string('x', 1)", Some("string")),
            ("new()", None),
        ] {
            let source = format!("class C {{ void M() {{ var x = {creation}; }} }}");
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            let mut pending = vec![tree.root_node()];
            let declarator = loop {
                let node = pending.pop().expect("variable declarator");
                if node.kind() == "variable_declarator" {
                    break node;
                }
                push_named_children_reversed(node, &mut pending);
            };
            let expression = variable_declarator_initializer(declarator).unwrap();
            let grammar_type = expression.child_by_field_name("type");
            assert_eq!(grammar_type.map(|node| node_text(node, &source)), expected);
            assert_eq!(object_created_type(declarator), grammar_type, "{creation}");
        }
        for (creation, expected) in [
            ("(/* leading */ new int())", "int"),
            ("checked(/* leading */ new Widget())", "Widget"),
            ("unchecked((new Box<int>()))", "Box<int>"),
        ] {
            let source = format!("class C {{ void M() {{ var x = {creation}; }} }}");
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            let mut pending = vec![tree.root_node()];
            let declarator = loop {
                let node = pending.pop().expect("variable declarator");
                if node.kind() == "variable_declarator" {
                    break node;
                }
                push_named_children_reversed(node, &mut pending);
            };
            assert_eq!(
                object_created_type(declarator).map(|node| node_text(node, &source)),
                Some(expected),
                "{creation}"
            );
        }
        let source = "class C { void Accept<T>(Widget w) {} void M() { Accept<int>(new() { Value = 1 }); } }";
        let tree = crate::preprocessor::parse_csharp(source).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut seen = 0;
        while let Some(node) = pending.pop() {
            if node.kind() == "invocation_expression" {
                let function = node.child_by_field_name("function").unwrap();
                assert_eq!(function.kind(), "generic_name");
                let member =
                    csharp_invocation_member(function, source).expect("generic invocation");
                assert_eq!(node_text(member.name.identifier, source), "Accept");
                assert_eq!(member.name.explicit_generic_arity, Some(1));
                seen += 1;
            }
            push_named_children_reversed(node, &mut pending);
        }
        assert_eq!(seen, 1);
    }

    #[test]
    #[hardwon(
        "ae2a8d00737b: quicksilver round 8 on brokk-bifrost-csharp: nested creations do not type their containing initializer"
    )]
    fn nested_creations_are_not_initializer_roots() {
        for initializer in ["Factory(new Foo())", "() => new Foo()", "(Bar)new Foo()"] {
            let source = format!("class C {{ void M() {{ var x = {initializer}; }} }}");
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            let mut pending = vec![tree.root_node()];
            let mut seen = 0;
            while let Some(node) = pending.pop() {
                if node.kind() == "variable_declarator" {
                    assert!(object_created_type(node).is_none(), "{initializer}");
                    seen += 1;
                }
                push_named_children_reversed(node, &mut pending);
            }
            assert_eq!(seen, 1);
        }
    }

    #[test]
    fn metadata_alternatives_agree_independently_of_order_and_multiplicity() {
        // Parse actual signatures, then exhaust the finite product of published
        // alternatives. The oracle is the cardinality of independently collected
        // arity and return-identity sets, including absent return information.
        let source =
            "class C { Widget A<T>() => null; Widget B<T>() => null; Decoy D<T,U>() => null; }";
        let tree = crate::preprocessor::parse_csharp(source).unwrap();
        let file = ProjectFile::new(std::env::temp_dir(), "Metadata.cs");
        let parsed = crate::declarations::parse_csharp_file(&file, source, &tree);
        let rows: Vec<_> = ["A", "B", "D"]
            .iter()
            .map(|name| {
                let unit = parsed
                    .declarations()
                    .iter()
                    .find(|unit| unit.identifier() == *name)
                    .unwrap();
                assert_eq!(parsed.signature_metadata[unit].len(), 1);
                parsed.signature_metadata[unit][0].clone()
            })
            .collect();
        for first in &rows {
            for second in &rows {
                let alternatives = [first.clone(), second.clone()];
                let arities: HashSet<_> = alternatives
                    .iter()
                    .map(|row| row.type_parameters().len())
                    .collect();
                let returns: HashSet<_> = alternatives
                    .iter()
                    .map(|row| row.return_type_text().unwrap().to_string())
                    .collect();
                let expected_arity = (arities.len() == 1).then(|| *arities.iter().next().unwrap());
                let expected_return =
                    (returns.len() == 1).then(|| returns.iter().next().unwrap().clone());
                assert_eq!(
                    unique_metadata_type_parameter_arity(&alternatives),
                    expected_arity
                );
                assert_eq!(
                    unique_metadata_return_type_text(&alternatives),
                    expected_return
                );
                assert_eq!(
                    unique_resolved_metadata_type(&alternatives, |row| {
                        row.return_type_identity()?
                            .nominal_name()
                            .map(|name| name.path().join("."))
                    }),
                    expected_return
                );
            }
        }
    }

    #[test]
    fn forward_type_lookup_filters_exact_non_types_before_normalized_fallback() {
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        let file = ProjectFile::new(std::env::temp_dir(), "Types.cs");
        let field = CodeUnit::new(file.clone(), CodeUnitType::Field, "", "Outer.Inner");
        let ty = CodeUnit::new(file, CodeUnitType::Class, "Outer", "Inner");
        let mut probes = Vec::new();
        let result = forward_type_declarations_for_fq_name_with(|normalized| {
            probes.push(normalized);
            if normalized {
                vec![ty.clone()]
            } else {
                vec![field.clone()]
            }
        });
        assert_eq!(probes, [false, true]);
        assert_eq!(result, [ty]);
    }
}

#[cfg(test)]
mod bounded_provider_contract_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
        ReceiverAnalysisBudget, ReceiverBudgetLimit,
    };
    use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::cell::Cell;

    #[test]
    fn provider_rows_and_summary_work_obey_independent_budgets_and_cancellation() {
        let rows = ["Root", "Left", "Right"];
        let calls = Cell::new(0);
        let limited =
            ResolutionSession::bounded_with_total_work(ReceiverAnalysisBudget::default(), 2, None);
        let result = resolution_query_rows(Some(&limited), || {
            calls.set(calls.get() + 1);
            rows.to_vec()
        });
        assert_eq!(calls.get(), 1, "the row-producing provider must run");
        assert!(result.is_empty(), "partial rows cannot prove a receiver");
        assert!(matches!(
            limited.finish(result),
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::TotalWork,
                ..
            }
        ));

        let limited = ResolutionSession::bounded(
            ReceiverAnalysisBudget {
                max_summary_expansions: 0,
                ..ReceiverAnalysisBudget::default()
            },
            None,
        );
        let result = resolution_summary_rows(Some(&limited), || {
            calls.set(calls.get() + 1);
            rows.to_vec()
        });
        assert_eq!(
            calls.get(),
            1,
            "an exhausted summary budget stops before reading the provider"
        );
        assert!(result.is_empty());
        assert!(matches!(
            limited.finish(result),
            BoundedResolution::Exceeded {
                limit: ReceiverBudgetLimit::SummaryExpansions,
                ..
            }
        ));

        let cancellation = CancellationToken::new();
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let result = resolution_query_rows(Some(&session), || {
            calls.set(calls.get() + 1);
            cancellation.cancel();
            rows.to_vec()
        });
        assert_eq!(calls.get(), 2);
        assert!(result.is_empty());
        assert!(matches!(
            session.finish(result),
            BoundedResolution::Cancelled { .. }
        ));
    }
}

fn usage_visible_type_candidates_at_with_lookups<Candidates>(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    context: &graph_support::CSharpLookupContext,
    name: &str,
    type_candidates_by_fqn: &mut Candidates,
) -> Option<Vec<CodeUnit>>
where
    Candidates: FnMut(&str) -> Option<Vec<CodeUnit>>,
{
    let mut global_alias_target =
        |alias: &str| Some(csharp.global_using_aliases().get(alias).cloned());
    let mut global_using_namespaces = || Some(csharp.sorted_global_using_namespaces());
    let mut namespace_exists = |namespace: &str| {
        Some(graph_support::usage_workspace_namespace_exists(
            csharp, token, namespace,
        ))
    };
    graph_support::visible_type_candidates_at_with_lookups(
        name,
        context,
        &mut global_alias_target,
        &mut global_using_namespaces,
        &mut namespace_exists,
        type_candidates_by_fqn,
        &mut |candidate: &CodeUnit| csharp.compilation_visibility(file, candidate.source()),
        &mut || true,
    )
    // An answer that depends on unproven compilation membership is not a
    // resolved type; the receiver stays unresolved and its sites unproven.
    .and_then(graph_support::VisibleTypes::proven)
}

fn declared_visible_type_candidates_at_with_lookups<Candidates>(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    context: &graph_support::CSharpLookupContext,
    name: &str,
    type_candidates_by_fqn: &mut Candidates,
) -> Option<Vec<CodeUnit>>
where
    Candidates: FnMut(&str) -> Option<Vec<CodeUnit>>,
{
    let mut global_alias_target =
        |alias: &str| Some(csharp.global_using_aliases().get(alias).cloned());
    let mut global_using_namespaces = || Some(csharp.sorted_global_using_namespaces());
    let mut namespace_exists = |namespace: &str| Some(csharp.workspace_namespace_exists(namespace));
    graph_support::visible_type_candidates_at_with_lookups(
        name,
        context,
        &mut global_alias_target,
        &mut global_using_namespaces,
        &mut namespace_exists,
        type_candidates_by_fqn,
        &mut |candidate: &CodeUnit| csharp.compilation_visibility(file, candidate.source()),
        &mut || true,
    )
    // An answer that depends on unproven compilation membership is not a
    // resolved type; the receiver stays unresolved and its sites unproven.
    .and_then(graph_support::VisibleTypes::proven)
}

fn visible_type_candidates_at_in_session<Candidates, NamespaceExists>(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    context: &graph_support::CSharpLookupContext,
    name: &str,
    namespace_exists: &mut NamespaceExists,
    type_candidates_by_fqn: &mut Candidates,
    session: &ResolutionSession,
) -> Option<Vec<CodeUnit>>
where
    Candidates: FnMut(&str) -> Option<Vec<CodeUnit>>,
    NamespaceExists: FnMut(&str) -> Option<bool>,
{
    let mut global_alias_target = |alias: &str| {
        let aliases = session.query_limited_rows(|limit| {
            csharp.global_using_aliases_limited(limit, &mut || session.observe_cancellation())
        });
        session.observe_cancellation().then(|| {
            aliases
                .into_iter()
                .find(|(candidate, _)| candidate == alias)
                .map(|(_, target)| target)
        })
    };
    let mut global_using_namespaces = || {
        let mut namespaces = session.query_limited_rows(|limit| {
            csharp.global_using_namespaces_limited(limit, &mut || session.observe_cancellation())
        });
        namespaces.sort();
        session.observe_cancellation().then_some(namespaces)
    };
    graph_support::visible_type_candidates_at_with_lookups(
        name,
        context,
        &mut global_alias_target,
        &mut global_using_namespaces,
        namespace_exists,
        type_candidates_by_fqn,
        &mut |candidate: &CodeUnit| csharp.compilation_visibility(file, candidate.source()),
        &mut || session.scope_step(),
    )
    // An answer that depends on unproven compilation membership is not a
    // resolved type; the receiver stays unresolved and its sites unproven.
    .and_then(graph_support::VisibleTypes::proven)
}

fn declared_visible_type_candidates_at_in_session(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    context: &graph_support::CSharpLookupContext,
    name: &str,
    session: &ResolutionSession,
) -> Option<Vec<CodeUnit>> {
    let mut namespace_exists =
        |namespace: &str| session.query(|| csharp.workspace_namespace_exists(namespace));
    let mut type_candidates = |fqn: &str| {
        let candidates = forward_type_declarations_for_fq_name_in_session(csharp, fqn, session);
        session.observe_cancellation().then_some(candidates)
    };
    visible_type_candidates_at_in_session(
        csharp,
        file,
        context,
        name,
        &mut namespace_exists,
        &mut type_candidates,
        session,
    )
}

fn resolve_declared_type_fq_name_at(
    csharp: &dyn CSharpSource,
    reference: &str,
    node: Node<'_>,
    site: &CSharpTypeReferenceContext<'_>,
) -> Option<String> {
    let normalized = csharp_type_node_identity(node, site.source);
    debug_assert_eq!(normalized, reference);
    if normalized.is_empty() || type_parameter_shadows_reference(node, site.source, &normalized) {
        return None;
    }
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }
    if let Some(declaring_type) = site.class_ranges.enclosing(node.start_byte()) {
        let nested = graph_support::enclosing_type_candidates_with_lookups(
            declaring_type,
            &normalized,
            &mut |fqn| Some(forward_type_declarations_for_fq_name(csharp, fqn)),
        )?;
        if let Some(unit) = graph_support::unique_logical_type(nested) {
            return Some(unit.fq_name());
        }
    }
    let lookup_context = graph_support::CSharpLookupContext::at(site.source, node, || true)?;
    let mut type_candidates = |fqn: &str| Some(forward_type_declarations_for_fq_name(csharp, fqn));
    let candidates = declared_visible_type_candidates_at_with_lookups(
        csharp,
        site.file,
        &lookup_context,
        &normalized,
        &mut type_candidates,
    )?;
    graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name())
}

fn resolve_declared_type_fq_name_at_in_session(
    csharp: &dyn CSharpSource,
    reference: &str,
    node: Node<'_>,
    file: &ProjectFile,
    source: &str,
    session: &ResolutionSession,
) -> Option<String> {
    let normalized = csharp_type_node_identity(node, source);
    debug_assert_eq!(normalized, reference);
    if normalized.is_empty() || type_parameter_shadows_reference(node, source, &normalized) {
        return None;
    }
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }
    let context = graph_support::CSharpLookupContext::at(source, node, || session.scope_step())?;
    let candidates = declared_visible_type_candidates_at_in_session(
        csharp,
        file,
        &context,
        &normalized,
        session,
    )?;
    graph_support::unique_logical_type(candidates).map(|unit| unit.fq_name())
}

/// Resolve the type a type node names where it is written: its enclosing
/// types, then each enclosing namespace declaration with its own `using`
/// directives, then the compilation unit. Unlike [`resolve_type_fq_name`],
/// a type declared in a sibling namespace body of the same file is not
/// visible unqualified (#7569).
pub fn resolve_type_fq_name_of_node(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    source: &str,
    type_node: Node<'_>,
) -> Option<String> {
    let type_node = reference_type_node(type_node);
    let class_ranges = csharp.class_range_index(file);
    let context = CSharpTypeReferenceContext {
        file,
        source,
        class_ranges: &class_ranges,
    };
    let reference = csharp_type_node_identity(type_node, source);
    resolve_declared_type_fq_name_at(csharp, &reference, type_node, &context)
}

pub fn resolve_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
) -> Option<String> {
    let normalized = normalize_and_expand_type_reference(csharp, file, reference);
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }
    if let Some(target) = resolve_visible_type_fq_name(csharp, token, file, &normalized) {
        return Some(target);
    }
    forward_class_unit_for_fq_name(csharp, &normalized).map(|unit| unit.fq_name())
}

fn resolve_usage_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
) -> Option<String> {
    let normalized = normalize_and_expand_type_reference(csharp, file, reference);
    if let Some(canonical) = canonical_builtin_type_identity(&normalized) {
        return Some(canonical.to_string());
    }
    // Visible lookup can fail because imports are ambiguous or membership is
    // unproven. Retrying the raw name would discard that evidence and could
    // prove an unrelated global type.
    resolve_usage_visible_type_fq_name(csharp, token, file, &normalized)
}

fn resolve_type_fq_name_for_scope(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
    usage: bool,
) -> Option<String> {
    if usage {
        resolve_usage_type_fq_name(csharp, token, file, reference)
    } else {
        resolve_type_fq_name(csharp, token, file, reference)
    }
}

fn expand_alias_qualified_type(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    reference: &str,
) -> String {
    let Some((alias, suffix)) = reference.split_once("::") else {
        return reference.to_string();
    };
    if alias == "global" {
        return reference.to_string();
    }
    csharp
        .using_aliases_of(file)
        .get(alias)
        .map(|target| {
            if suffix.is_empty() {
                target.clone()
            } else {
                format!("{target}.{suffix}")
            }
        })
        .unwrap_or_else(|| reference.to_string())
}

fn resolve_visible_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
) -> Option<String> {
    graph_support::resolve_visible_type(csharp, token, file, reference).map(|unit| unit.fq_name())
}

fn resolve_usage_visible_type_fq_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    reference: &str,
) -> Option<String> {
    graph_support::resolve_usage_visible_type(csharp, token, file, reference)
        .map(|unit| unit.fq_name())
}

/// The attribute classes an attribute's `name` node names, on the usage side.
///
/// An attribute name is a type reference the grammar spells outside the type
/// roles, so each of its two spellings takes the same ladder
/// [`resolve_type_fq_name_at`] gives an ordinary type reference: the site's
/// enclosing type scopes and the namespace around them first, then the file's
/// namespace and `using` scopes. Only the last of the three ran here, so a
/// `[Mark]` naming a `MarkAttribute` nested in the class that writes it proved
/// no usage at all (#3300).
pub(super) fn usage_attribute_type_candidates(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    name: Node<'_>,
    source: &str,
) -> Vec<CodeUnit> {
    let names = csharp_attribute_type_names(name, source);
    let Some(context) = graph_support::CSharpLookupContext::at(source, name, || true) else {
        return Vec::new();
    };
    let mut type_candidates = |spelling: &str| {
        attribute_spelling_candidates(csharp, token, file, class_ranges, &context, name, spelling)
    };
    hierarchy::usage_unambiguous_attribute_type_candidates(
        csharp,
        token,
        &names,
        &mut type_candidates,
    )
}

/// The workspace attribute classes an attribute's `name` node can denote, and
/// whether more than one logical class remains.
///
/// This is the usage-side ladder of [`usage_attribute_type_candidates`], but an
/// ambiguous answer stays distinguishable from no workspace answer, so a caller
/// can fall back to external declarations only when the workspace has none.
pub fn attribute_type_candidates_of_name(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: Node<'_>,
    source: &str,
) -> (Vec<CodeUnit>, bool) {
    let names = csharp_attribute_type_names(name, source);
    let Some(context) = graph_support::CSharpLookupContext::at(source, name, || true) else {
        return (Vec::new(), false);
    };
    let class_ranges = csharp.class_range_index(file);
    let mut type_candidates = |spelling: &str| {
        attribute_spelling_candidates(csharp, token, file, &class_ranges, &context, name, spelling)
    };
    let mut attribute_class_is_applicable = |candidate: &CodeUnit| {
        Some(hierarchy::usage_attribute_class_is_applicable(
            csharp, token, candidate,
        ))
    };
    hierarchy::attribute_type_candidates_with_lookups(
        &names,
        &mut type_candidates,
        &mut attribute_class_is_applicable,
    )
    .unwrap_or((Vec::new(), false))
}

fn attribute_spelling_candidates(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    context: &graph_support::CSharpLookupContext,
    name: Node<'_>,
    spelling: &str,
) -> Option<Vec<CodeUnit>> {
    if let Some(unit) = resolve_in_enclosing_nested_type_scopes(
        csharp,
        token,
        class_ranges,
        spelling,
        name.start_byte(),
    ) {
        return Some(vec![unit]);
    }
    let mut declaration_candidates = |fqn: &str| {
        Some(graph_support::usage_type_candidates_by_fqn(
            csharp, token, fqn,
        ))
    };
    usage_visible_type_candidates_at_with_lookups(
        csharp,
        token,
        file,
        context,
        spelling,
        &mut declaration_candidates,
    )
}

fn resolve_in_enclosing_nested_type_scopes(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    class_ranges: &ClassRangeIndex,
    name: &str,
    byte: usize,
) -> Option<CodeUnit> {
    if name.is_empty() {
        return None;
    }
    // A qualified spelling (`Outer.Inner`, #972) resolves the way C# reads it:
    // the first segment is a simple name found on this same enclosing-class
    // walk, and every later segment is a nested type of the type the previous
    // segment named. Without this, the inverse scan omits a nested-class
    // construction (`new Outer.Inner(...)`) written where the outer is visible
    // only through the site's enclosing classes -- a reference the forward side
    // resolves (#2232).
    let (prefix, suffix) = match name.split_once('.') {
        Some((prefix, suffix)) if !prefix.is_empty() && !suffix.is_empty() => {
            (prefix, Some(suffix))
        }
        Some(_) => return None,
        None => (name, None),
    };

    let mut scope = class_ranges.enclosing_unit(byte)?.clone();
    loop {
        let mut candidates =
            nested_class_children_named_or_inherited(csharp, token, &scope, prefix);
        if !candidates.is_empty() {
            graph_support::sort_dedup_type_candidates(&mut candidates);
            let resolved = (graph_support::logical_type_count(&candidates) == 1)
                .then(|| candidates.into_iter().next())
                .flatten();
            // The first scope that binds the prefix decides: C# simple-name
            // lookup stops there, so a missing nested suffix is unresolved
            // rather than an invitation to bind a further-out type of the same
            // spelling.
            return resolved.and_then(|unit| match suffix {
                None => Some(unit),
                Some(suffix) => resolve_nested_type_suffix(csharp, token, &unit, suffix),
            });
        }

        let parent = csharp.parent_of(&scope)?;
        scope = parent;
    }
}

/// Every nested class spelled `name` that `scope`'s partial parts declare.
fn nested_class_children_named(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    scope: &CodeUnit,
    name: &str,
) -> Vec<CodeUnit> {
    let mut parts = graph_support::usage_partial_type_parts(csharp, token, scope);
    if parts.is_empty() {
        parts.push(scope.clone());
    }
    parts
        .into_iter()
        .flat_map(|part| {
            csharp.direct_children_where(&part, &|child| {
                child.is_class() && child.identifier() == name
            })
        })
        .collect()
}

/// Every class spelled `name` that `scope` declares itself or inherits.
///
/// C# looks a simple type name up among the members of the enclosing type, and
/// a type nested in a base class is one of those members, so `new Options { .. }`
/// written inside `class Derived : Base` names `Base`'s nested `Options`. The
/// enclosing-scope walk climbed lexical nesting only, so that spelling proved
/// no declaration at all and the object initializer's label had no owner
/// (#2173). A type the scope declares itself hides the inherited one, so the
/// base walk runs only after the scope's own declarations miss, and it is
/// breadth first so the nearest base answers. Ancestors are read as the
/// hierarchy states them, interfaces included, the same way every other member
/// walk here reads them.
fn nested_class_children_named_or_inherited(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    scope: &CodeUnit,
    name: &str,
) -> Vec<CodeUnit> {
    let declared = nested_class_children_named(csharp, token, scope, name);
    if !declared.is_empty() {
        return declared;
    }
    let mut seen = HashSet::default();
    seen.insert(scope.clone());
    let mut pending: std::collections::VecDeque<CodeUnit> =
        hierarchy::usage_direct_ancestors(csharp, token, scope)
            .into_iter()
            .filter(|ancestor| seen.insert(ancestor.clone()))
            .collect();
    while let Some(ancestor) = pending.pop_front() {
        let inherited = nested_class_children_named(csharp, token, &ancestor, name);
        if !inherited.is_empty() {
            return inherited;
        }
        pending.extend(
            hierarchy::usage_direct_ancestors(csharp, token, &ancestor)
                .into_iter()
                .filter(|next| seen.insert(next.clone())),
        );
    }
    Vec::new()
}

/// The nested type `suffix` names below `owner`, one segment at a time, or
/// `None` when any segment is missing or ambiguous (#972).
fn resolve_nested_type_suffix(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    suffix: &str,
) -> Option<CodeUnit> {
    let mut owner = owner.clone();
    for segment in suffix.split('.') {
        let mut candidates = nested_class_children_named(csharp, token, &owner, segment);
        graph_support::sort_dedup_type_candidates(&mut candidates);
        owner = (graph_support::logical_type_count(&candidates) == 1)
            .then(|| candidates.into_iter().next())
            .flatten()?;
    }
    Some(owner)
}

pub fn type_parameter_shadows_reference(node: Node<'_>, source: &str, reference: &str) -> bool {
    if reference.contains('.') {
        return false;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if declaration_type_parameters_shadow(parent, source, reference) {
            return true;
        }
        current = parent;
    }
    false
}

fn declaration_type_parameters_shadow(
    declaration: Node<'_>,
    source: &str,
    reference: &str,
) -> bool {
    if !matches!(
        declaration.kind(),
        "class_declaration"
            | "interface_declaration"
            | "struct_declaration"
            | "record_declaration"
            | "record_struct_declaration"
            | "method_declaration"
            | "constructor_declaration"
            | "operator_declaration"
            | "delegate_declaration"
            | "local_function_statement"
    ) {
        return false;
    }
    declaration
        .child_by_field_name("type_parameters")
        .or_else(|| first_named_child_of_kind(declaration, "type_parameter_list"))
        .is_some_and(|parameters| type_parameter_list_contains(parameters, source, reference))
}

/// The type constraints on the type parameter spelled `reference`, when an
/// enclosing declaration declares one.
///
/// `Some` says the spelling names a type parameter rather than a type, which is
/// what decides how the rest of the resolution reads it: C# resolves everything
/// written on a type parameter against its constraints, so `new T { Member = 1 }`
/// under `where T : Base, new()` writes a member of `Base` (#2173). An empty
/// vector is the honest answer for a parameter constrained to nothing but
/// `object`, and it is a different fact from `None`, which says the spelling
/// names an ordinary type the index can look up.
pub fn type_parameter_constraint_types<'tree>(
    node: Node<'tree>,
    source: &str,
    reference: &str,
) -> Option<Vec<Node<'tree>>> {
    if reference.contains('.') {
        return None;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        if declaration_type_parameters_shadow(parent, source, reference) {
            return Some(declaration_type_parameter_constraints(
                parent, source, reference,
            ));
        }
        current = parent;
    }
    None
}

/// The constraint clause `declaration` writes for the type parameter
/// `reference`, reduced to the types it names. `class`, `struct`, `notnull` and
/// `new()` name no type and so contribute nothing to a member lookup.
fn declaration_type_parameter_constraints<'tree>(
    declaration: Node<'tree>,
    source: &str,
    reference: &str,
) -> Vec<Node<'tree>> {
    let mut constraints = Vec::new();
    let mut cursor = declaration.walk();
    let clauses: Vec<Node<'tree>> = declaration
        .named_children(&mut cursor)
        .filter(|clause| clause.kind() == "type_parameter_constraints_clause")
        .collect();
    for clause in clauses {
        let target = clause
            .named_child(0)
            .filter(|target| target.kind() == "identifier");
        if target.map(|target| node_text(target, source)) != Some(reference) {
            continue;
        }
        let mut clause_cursor = clause.walk();
        constraints.extend(
            clause
                .named_children(&mut clause_cursor)
                .filter(|constraint| constraint.kind() == "type_parameter_constraint")
                .filter_map(|constraint| constraint.child_by_field_name("type")),
        );
    }
    constraints
}

fn type_parameter_list_contains(parameters: Node<'_>, source: &str, reference: &str) -> bool {
    let mut cursor = parameters.walk();
    parameters.named_children(&mut cursor).any(|parameter| {
        parameter.kind() == "type_parameter" && type_parameter_name(parameter, source) == reference
    })
}

fn type_parameter_name<'a>(parameter: Node<'_>, source: &'a str) -> &'a str {
    parameter
        .child_by_field_name("name")
        .map(|name| node_text(name, source))
        .unwrap_or_else(|| node_text(parameter, source))
        .trim()
}

pub(super) fn type_identity_matches(left: &str, right: &str) -> bool {
    left == right
        || canonical_builtin_type_identity(left).is_some_and(|left| {
            canonical_builtin_type_identity(right).is_some_and(|right| left == right)
        })
}

pub fn canonical_builtin_type_identity(reference: &str) -> Option<&'static str> {
    match reference.strip_prefix("global::").unwrap_or(reference) {
        "bool" | "System.Boolean" => Some("System.Boolean"),
        "byte" | "System.Byte" => Some("System.Byte"),
        "sbyte" | "System.SByte" => Some("System.SByte"),
        "char" | "System.Char" => Some("System.Char"),
        "decimal" | "System.Decimal" => Some("System.Decimal"),
        "double" | "System.Double" => Some("System.Double"),
        "float" | "System.Single" => Some("System.Single"),
        "int" | "System.Int32" => Some("System.Int32"),
        "uint" | "System.UInt32" => Some("System.UInt32"),
        "nint" | "System.IntPtr" => Some("System.IntPtr"),
        "nuint" | "System.UIntPtr" => Some("System.UIntPtr"),
        "long" | "System.Int64" => Some("System.Int64"),
        "ulong" | "System.UInt64" => Some("System.UInt64"),
        "short" | "System.Int16" => Some("System.Int16"),
        "ushort" | "System.UInt16" => Some("System.UInt16"),
        "string" | "System.String" => Some("System.String"),
        "object" | "System.Object" => Some("System.Object"),
        _ => None,
    }
}

pub fn is_extension_method(graph: &CSharpGraphSource<'_>, unit: &CodeUnit) -> bool {
    unit.is_function()
        && graph.index.signature_metadata(unit).iter().any(|metadata| {
            metadata.extension_receiver_type_identity().is_some()
                || metadata.extension_receiver_type().is_some()
        })
}

pub fn extension_method_receiver_type(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
) -> Option<CSharpExtensionReceiver> {
    extension_method_receiver_type_inner(graph, csharp, token, unit, false, None)
}

fn usage_extension_method_receiver_type(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
) -> Option<CSharpExtensionReceiver> {
    extension_method_receiver_type_inner(graph, csharp, token, unit, true, None)
}

fn extension_method_receiver_type_in_session(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    session: &ResolutionSession,
) -> Option<CSharpExtensionReceiver> {
    extension_method_receiver_type_inner(graph, csharp, token, unit, false, Some(session))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CSharpExtensionReceiver {
    Any,
    Exact(String),
}

/// The C# source arrives as a parameter rather than from a downcast of the
/// dispatching analyzer, which is what this body did before the move. Every
/// caller already holds the same source -- the graph entry points are reached
/// only after `resolve_analyzer::<CSharpAnalyzer>` succeeded in the shim -- so
/// the resolved value is identical and the `?` this replaces could not fail on
/// any of them.
fn extension_method_receiver_type_inner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Option<CSharpExtensionReceiver> {
    if !unit.is_function() {
        return None;
    }
    let owner = resolution_query(session, || graph.index.parent_of(unit)).flatten()?;
    let metadata = resolution_query_limited_rows(
        session,
        |limit| csharp.signature_metadata_limited(unit, limit),
        || csharp.signature_metadata(unit),
    );
    match session {
        Some(session) => metadata.iter().find_map(|metadata| {
            if metadata.extension_receiver_is_unconstrained_type_parameter() {
                return Some(CSharpExtensionReceiver::Any);
            }
            let identity = metadata.extension_receiver_type_identity()?;
            let name = identity.nominal_name_with(|| session.scope_step())?;
            if csharp_structured_name_is_method_type_parameter(name, metadata) {
                return None;
            }
            resolve_structured_member_type_fq_name_in_session(
                csharp,
                token,
                unit.source(),
                &owner,
                identity,
                session,
            )
            .map(CSharpExtensionReceiver::Exact)
        }),
        None => {
            if metadata
                .iter()
                .any(SignatureMetadata::extension_receiver_is_unconstrained_type_parameter)
            {
                return Some(CSharpExtensionReceiver::Any);
            }
            let receiver_type = metadata
                .iter()
                .find_map(|metadata| metadata.extension_receiver_type())?;
            let resolved = resolve_member_type_fq_name(
                csharp,
                token,
                unit.source(),
                &owner,
                receiver_type,
                usage,
            );
            resolved
                .or_else(|| Some(normalize_type_text(receiver_type)))
                .map(CSharpExtensionReceiver::Exact)
        }
    }
}

#[derive(Default)]
struct CSharpExtensionScope {
    namespaces: HashSet<String>,
    static_owner_fqns: HashSet<String>,
}

pub(super) fn extension_visibility_site_key(site: Node<'_>) -> (usize, usize) {
    let mut root = site;
    while let Some(parent) = root.parent() {
        if parent.kind() == "namespace_declaration" {
            return (parent.start_byte(), parent.end_byte());
        }
        root = parent;
    }
    CSharpFileScopedNamespaces::from_root(root, || true)
        .expect("an unbounded walk completes")
        .first()
        .map_or((root.start_byte(), root.end_byte()), |namespace| {
            (namespace.start_byte(), namespace.end_byte())
        })
}

/// The canonical identity of a C# builtin *value* type.
///
/// [`canonical_builtin_type_identity`] also answers for `string` and `object`,
/// which are builtin but are reference types. The argument refutation below is
/// only sound for value types, so it asks this narrower question.
fn canonical_builtin_value_type_identity(reference: &str) -> Option<&'static str> {
    canonical_builtin_type_identity(reference)
        .filter(|identity| !matches!(*identity, "System.String" | "System.Object"))
}

/// Which of a call's positional arguments are proven to be of a builtin value
/// type.
///
/// This is the call-site half of the extension-argument refutation. It is a
/// pure function of the site node and the file source, so the callers that
/// cache an extension scan can put it in their cache key and get the same
/// answer the scan itself derives.
///
/// Positions past the 64th are never recorded. A longer argument list simply
/// proves nothing about its tail, which is the safe direction for a refutation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CSharpBuiltinValueArguments {
    positions: u64,
}

impl CSharpBuiltinValueArguments {
    /// Reads the argument list of the invocation whose callee name is `site`.
    ///
    /// Proves nothing for a site that is not an invocation's callee, and
    /// nothing for a call that writes a named argument: a named argument binds
    /// by parameter name, so position stops deciding which parameter an
    /// argument fills.
    pub(super) fn at_site(site: Node<'_>, source: &str) -> Self {
        let Some(arguments) = invocation_arguments_for_callee_name(site) else {
            return Self::default();
        };
        let mut positions = 0u64;
        let mut cursor = arguments.walk();
        for (index, argument) in arguments
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "argument")
            .enumerate()
        {
            if argument.child_by_field_name("name").is_some() {
                return Self::default();
            }
            if index >= u64::BITS as usize {
                break;
            }
            if argument
                .named_child(0)
                .is_some_and(|value| argument_is_builtin_value_type(value, source))
            {
                positions |= 1 << index;
            }
        }
        Self { positions }
    }

    fn is_empty(self) -> bool {
        self.positions == 0
    }

    fn contains(self, index: usize) -> bool {
        index < u64::BITS as usize && self.positions & (1 << index) != 0
    }
}

/// The argument list of the invocation that `site` names as its callee.
///
/// `site` is the member name the extension scan was asked about, which the
/// grammar wraps in a `generic_name` for an explicit type-argument list and in
/// a member access or member binding for a qualified call.
fn invocation_arguments_for_callee_name(site: Node<'_>) -> Option<Node<'_>> {
    let mut callee = site;
    loop {
        let parent = callee.parent()?;
        let name = parent
            .child_by_field_name("name")
            .or_else(|| parent.named_child(0));
        match parent.kind() {
            "generic_name" | "member_access_expression" | "member_binding_expression"
                if name == Some(callee) =>
            {
                callee = parent;
            }
            "invocation_expression" if parent.child_by_field_name("function") == Some(callee) => {
                return parent.child_by_field_name("arguments");
            }
            _ => return None,
        }
    }
}

/// Whether an argument expression is proven to evaluate to a builtin value
/// type.
///
/// Three shapes prove it without resolving anything: a numeric, character or
/// boolean literal; an explicit cast to a value-type keyword; and an identifier
/// whose visible declaration writes a value-type keyword. C# reserves those
/// keywords and no declaration can rebind them, so a `predefined_type` spelling
/// is an identity rather than a name still waiting for a scope.
///
/// Every other shape answers false and so proves nothing: a call, a `default`
/// expression, `null`, a lambda, a string or interpolated string, a `var` local,
/// and any name this file does not declare.
fn argument_is_builtin_value_type(argument: Node<'_>, source: &str) -> bool {
    let mut value = argument;
    loop {
        match value.kind() {
            "integer_literal" | "real_literal" | "character_literal" | "boolean_literal" => {
                return true;
            }
            "parenthesized_expression" => {
                let Some(inner) = value.named_child(0) else {
                    return false;
                };
                value = inner;
            }
            "cast_expression" => {
                return value
                    .child_by_field_name("type")
                    .is_some_and(|type_node| predefined_value_type(type_node, source));
            }
            "identifier" => {
                let name = node_text(value, source);
                return visible_declared_type_node(value, source, name)
                    .is_some_and(|type_node| predefined_value_type(type_node, source));
            }
            _ => return false,
        }
    }
}

/// Whether a written type node is one of C#'s builtin value-type keywords.
///
/// The node kind carries the answer: only the reserved keywords parse as
/// `predefined_type`, so a workspace type named `Int32` cannot reach here and a
/// `ulong[]` or `Nullable<ulong>` spelling, which is a different type, is a
/// different node.
fn predefined_value_type(type_node: Node<'_>, source: &str) -> bool {
    type_node.kind() == "predefined_type"
        && canonical_builtin_value_type_identity(node_text(type_node, source)).is_some()
}

/// The written type of the nearest declaration of `name` visible at `node`: a
/// parameter of an enclosing callable or lambda, a local variable declared
/// earlier in an enclosing block, or a field or property of an enclosing type
/// declaration in this file.
///
/// Answers `None` for a `var` local, whose type comes from an initializer this
/// walk does not evaluate, and for every name this file does not declare, which
/// includes an inherited field.
pub(crate) fn visible_declared_type_node<'tree>(
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if let Some(type_node) = declared_type_in_scope(parent, current, source, name) {
            return Some(type_node);
        }
        current = parent;
    }
    None
}

/// The written type `scope` gives `name`, searching only the declarations that
/// precede `before` when `scope` is a statement scope.
fn declared_type_in_scope<'tree>(
    scope: Node<'tree>,
    before: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    if let Some(parameters) = scope.child_by_field_name("parameters") {
        let mut cursor = parameters.walk();
        let declared = parameters
            .named_children(&mut cursor)
            .filter(|parameter| parameter.kind() == "parameter")
            .find(|parameter| {
                parameter
                    .child_by_field_name("name")
                    .is_some_and(|declared| node_text(declared, source) == name)
            })
            .and_then(|parameter| parameter.child_by_field_name("type"));
        if declared.is_some() {
            return declared;
        }
    }
    match scope.kind() {
        "block" | "switch_section" => {
            declared_variable_type(scope, Some(before.start_byte()), source, name)
        }
        "class_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "record_struct_declaration"
        | "interface_declaration" => scope
            .child_by_field_name("body")
            .and_then(|body| declared_variable_type(body, None, source, name)),
        _ => None,
    }
}

/// The written type a container's own local, field or property declarations
/// give `name`. `limit`, when set, stops the scan at the first declaration that
/// does not precede that byte, which is what makes a statement scope's search
/// respect declaration order.
fn declared_variable_type<'tree>(
    container: Node<'tree>,
    limit: Option<usize>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if limit.is_some_and(|limit| child.start_byte() >= limit) {
            break;
        }
        if child.kind() == "property_declaration" {
            if child
                .child_by_field_name("name")
                .is_some_and(|declared| node_text(declared, source) == name)
            {
                return child.child_by_field_name("type");
            }
            continue;
        }
        if !matches!(
            child.kind(),
            "local_declaration_statement" | "field_declaration"
        ) {
            continue;
        }
        let Some(declaration) = first_named_child_of_kind(child, "variable_declaration") else {
            continue;
        };
        let Some(type_node) = declaration.child_by_field_name("type") else {
            continue;
        };
        let mut declarator_cursor = declaration.walk();
        if declaration
            .named_children(&mut declarator_cursor)
            .any(|declarator| {
                declarator.kind() == "variable_declarator"
                    && declarator
                        .child_by_field_name("name")
                        .is_some_and(|declared| node_text(declared, source) == name)
            })
        {
            return Some(type_node);
        }
    }
    None
}

/// Whether an actual argument's proven type refutes this extension candidate.
///
/// The rule is one-directional. A candidate is dropped only when an argument is
/// *proven* to be of a builtin value type and the candidate's parameter in that
/// position is a workspace-declared interface. No workspace declaration can add
/// an interface to `System.UInt64`, so that pair is structurally impossible
/// however the names line up. This is never a positive applicability check: a
/// candidate the rule cannot refute stays, and the caller decides the site as it
/// did before.
///
/// These must not refute, and none of them does:
/// - an argument whose type the AST does not prove, which is every shape
///   [`argument_is_builtin_value_type`] answers false for;
/// - a `string` or `object` argument, which are reference types the rule says
///   nothing about;
/// - a parameter whose type is one of the candidate's own type parameters, or
///   any spelling that does not resolve to a workspace declaration;
/// - a parameter whose workspace declaration is a class, struct or record: a
///   user-defined implicit conversion operator can make a builtin value convert
///   to one, and C# conversion operators are not indexed declarations, so their
///   absence cannot be proven;
/// - a `params` candidate, whose trailing parameter's written type is the array,
///   not the element type each extra argument binds to;
/// - a call with a named argument, which unbinds position from parameter order
///   before this function is reached;
/// - a candidate whose adapter recorded no parameter types, which a warm row
///   written before #2225 has.
#[allow(clippy::too_many_arguments)]
fn extension_argument_types_refute_candidate(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    unit: &CodeUnit,
    builtin_value_arguments: CSharpBuiltinValueArguments,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> bool {
    if builtin_value_arguments.is_empty() {
        return false;
    }
    let Some(owner) = resolution_query(session, || graph.index.parent_of(unit)).flatten() else {
        return false;
    };
    let metadata = resolution_query_limited_rows(
        session,
        |limit| csharp.signature_metadata_limited(unit, limit),
        || csharp.signature_metadata(unit),
    );
    // A declaration can carry more than one recorded signature -- a C# partial
    // method records its declaring and implementing halves -- and refuting on
    // one of them would disclaim the whole declaration. Every recorded
    // signature has to agree.
    !metadata.is_empty()
        && metadata.iter().all(|metadata| {
            if metadata
                .callable_arity()
                .is_some_and(CallableArity::is_repeated)
            {
                return false;
            }
            let Some(parameter_types) = metadata.callable_parameter_types() else {
                return false;
            };
            // Parameter zero is the extension receiver, which
            // `compatible_receiver_type_names` has already decided.
            let Some((_, value_parameters)) = parameter_types.split_first() else {
                return false;
            };
            value_parameters
                .iter()
                .enumerate()
                .any(|(index, parameter_type)| {
                    builtin_value_arguments.contains(index)
                        && parameter_type_is_workspace_interface(
                            csharp,
                            token,
                            unit,
                            &owner,
                            metadata,
                            parameter_type,
                            usage,
                            session,
                        )
                })
        })
}

/// Whether a candidate's written parameter type names an interface this
/// workspace declares.
///
/// Resolved in the declaring file's scope through the same ladder the extension
/// receiver type uses, so a spelling that names an external or unindexed type
/// answers false. Interface-ness is read from the declaration's published
/// signature metadata rather than by reparsing the declaring file.
#[allow(clippy::too_many_arguments)]
fn parameter_type_is_workspace_interface(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    unit: &CodeUnit,
    owner: &CodeUnit,
    metadata: &SignatureMetadata,
    parameter_type: &str,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> bool {
    if parameter_type.is_empty()
        || canonical_builtin_type_identity(parameter_type).is_some()
        || metadata
            .type_parameters()
            .iter()
            .any(|type_parameter| type_parameter == parameter_type)
    {
        return false;
    }
    // The whole resolution is charged as one session step. It is reached only
    // for a candidate that already passed the receiver and generic-arity gates
    // and that has a builtin-typed argument in this position, so it runs at
    // most once per surviving candidate per site.
    resolution_query(session, || {
        let fq_name = resolve_member_type_fq_name(
            csharp,
            token,
            unit.source(),
            owner,
            parameter_type,
            usage,
        )?;
        let declaration = if usage {
            class_unit_for_fq_name(csharp, token, &fq_name)
        } else {
            forward_class_unit_for_fq_name(csharp, &fq_name)
        }?;
        Some(
            csharp
                .signature_metadata(&declaration)
                .iter()
                .any(SignatureMetadata::class_like_is_interface),
        )
    })
    .flatten()
    .unwrap_or(false)
}

/// Extension candidates and a deterministic open pack-family reason, if any.
///
/// `model_owners` names, sorted, the declaring static classes of applicable
/// extension methods that an active semantic model declares in the same
/// nearest scope as `candidates`. A model method has no workspace
/// declaration, so its owner is the identity the caller can publish.
#[derive(Debug)]
pub struct ExtensionCandidates {
    pub candidates: Vec<CodeUnit>,
    pub model_owners: Vec<String>,
    pub open: Option<&'static str>,
}

/// One static extension method that an active C# semantic model declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSharpModelExtensionMethod {
    /// The declaring static class.
    pub owner_fqn: String,
    /// The type of the `this` parameter.
    pub receiver: CSharpExtensionReceiver,
    /// Declared parameters, the receiver included, that a call must supply.
    pub required_parameters: usize,
    /// Declared parameters, the receiver included; `None` with a `params` array.
    pub max_parameters: Option<usize>,
    pub generic_arity: usize,
}

/// The model extension methods of one name, and why the model read could not
/// enumerate them all, if it could not.
#[derive(Debug, Default)]
pub struct CSharpModelExtensionMethods {
    pub methods: Vec<CSharpModelExtensionMethod>,
    pub open: Option<&'static str>,
}

#[allow(clippy::too_many_arguments)]
pub fn visible_extension_method_candidates(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    _file: &ProjectFile,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    member: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
) -> ExtensionCandidates {
    visible_extension_method_candidates_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        member,
        call_arity,
        explicit_generic_arity,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn visible_extension_method_candidates_in_session(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    _file: &ProjectFile,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    member: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    session: &ResolutionSession,
) -> ExtensionCandidates {
    visible_extension_method_candidates_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        member,
        call_arity,
        explicit_generic_arity,
        false,
        Some(session),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn usage_visible_extension_method_candidates(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    member: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
) -> ExtensionCandidates {
    visible_extension_method_candidates_inner(
        csharp,
        token,
        graph,
        source,
        site,
        receiver_type_names,
        member,
        call_arity,
        explicit_generic_arity,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn visible_extension_method_candidates_inner(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    receiver_type_names: &[String],
    member: &str,
    call_arity: Option<usize>,
    explicit_generic_arity: Option<usize>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> ExtensionCandidates {
    let mut open = None;
    let compatible_receiver_types =
        compatible_receiver_type_names(csharp, token, graph, receiver_type_names, usage, session);
    if !usage && compatible_receiver_types.is_empty() {
        return ExtensionCandidates {
            candidates: Vec::new(),
            model_owners: Vec::new(),
            open,
        };
    }
    let builtin_value_arguments = CSharpBuiltinValueArguments::at_site(site, source);
    let scopes = extension_visibility_scopes(csharp, token, source, site, usage, session);
    let mut named_candidates = Vec::new();
    let named = if usage {
        resolution_query_rows(session, || {
            graph_support::usage_declaration_candidates_by_identifier(csharp, token, member)
                .to_vec()
        })
    } else {
        resolution_query_limited_rows(
            session,
            |limit| {
                csharp.declaration_candidates_by_identifier_limited(member, limit, &mut || {
                    session.is_none_or(ResolutionSession::observe_cancellation)
                })
            },
            || {
                csharp
                    .declaration_candidates_by_identifier(member)
                    .into_iter()
                    .collect()
            },
        )
    };
    for unit in named {
        if !resolution_scope_step(session) {
            return ExtensionCandidates {
                candidates: Vec::new(),
                model_owners: Vec::new(),
                open,
            };
        }
        if unit.is_function() && unit.identifier() == member {
            named_candidates.push(unit);
        }
    }
    // Extension lookup normally stops at the nearest enclosing scope that offers
    // an applicable declaration, which is what C# does: a `using`-imported
    // extension loses to one declared in an enclosing namespace. Applicability
    // is decided by the receiver type, so that ordering is only meaningful when
    // the scan knows it. A usage-mode site whose receiver never typed --
    // an external or open-generic receiver, or a capture the local binder cannot
    // see -- has no receiver to decide with, and stopping at the nearest scope
    // there names one same-spelled declaration and silently disclaims every
    // other one. In ILSpy that made `typeHint.GetStackType()` answer
    // `IL.ILTypeExtensions.GetStackType(this PrimitiveType)` from the enclosing
    // namespace and report the actual `TypeSystem.TypeUtils.GetStackType(this
    // IType)` target as verified-absent (#1261). Untyped, every visible scope's
    // candidates are equally possible, so they are all returned and the caller
    // records the site as unproven rather than proving or disclaiming one.
    let receiver_is_untyped = usage && compatible_receiver_types.is_empty();
    let mut untyped_receiver_candidates = Vec::new();
    // Every scope set includes the global namespace, and no index answers which static classes
    // of a namespace have an open surface. While a Fenced pack is active, namespace-visible
    // extension lookup is therefore open (#10291 restores precision).
    if csharp.fenced_pack_active() {
        open = open.or(Some(
            "csharp fenced pack is active, so namespace-visible extension owners are not enumerable",
        ));
    }
    // A semantic model can declare an extension method that no workspace
    // declaration backs (#8297). Only an invocation can apply one, and only
    // the forward walk can name it, so the usage walk reads none.
    let model_extensions = if usage || call_arity.is_none() {
        CSharpModelExtensionMethods::default()
    } else {
        csharp.model_extension_methods(member)
    };
    open = open.or(model_extensions.open);
    for scope in scopes {
        if !resolution_scope_step(session) {
            return ExtensionCandidates {
                candidates: Vec::new(),
                model_owners: Vec::new(),
                open,
            };
        }
        let mut candidates = Vec::new();
        for unit in &named_candidates {
            if !resolution_scope_step(session) {
                return ExtensionCandidates {
                    candidates: Vec::new(),
                    model_owners: Vec::new(),
                    open,
                };
            }
            if scope.namespaces.contains(unit.package_name()) {
                let mut path = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                    Language::CSharp,
                    &unit.fq_name(),
                );
                path.pop();
                open = open.or(csharp.pack_open_reason(&path.join("."), Some(member)));
                candidates.push(unit.clone());
            }
        }
        for owner_fqn in &scope.static_owner_fqns {
            let owner_open = csharp.pack_open_reason(owner_fqn, Some(member));
            open = open.or(owner_open);
            if !resolution_scope_step(session) {
                return ExtensionCandidates {
                    candidates: Vec::new(),
                    model_owners: Vec::new(),
                    open,
                };
            }
            let static_candidates = if usage {
                resolution_query_rows(session, || {
                    graph_support::usage_member_candidates_for_owner(
                        csharp, token, owner_fqn, member,
                    )
                })
            } else {
                resolution_query_limited_rows(
                    session,
                    |limit| {
                        csharp.member_candidates_for_owner_limited(
                            owner_fqn,
                            member,
                            limit,
                            &mut || session.is_none_or(ResolutionSession::observe_cancellation),
                        )
                    },
                    || {
                        csharp
                            .member_candidates_for_owner(owner_fqn, member)
                            .into_iter()
                            .collect()
                    },
                )
            };
            for unit in static_candidates {
                if !resolution_scope_step(session) {
                    return ExtensionCandidates {
                        candidates: Vec::new(),
                        model_owners: Vec::new(),
                        open,
                    };
                }
                if unit.is_function() && unit.identifier() == member {
                    candidates.push(unit);
                }
            }
        }
        candidates.sort();
        candidates.dedup();
        let mut filtered = Vec::new();
        for unit in candidates {
            if !resolution_scope_step(session) {
                return ExtensionCandidates {
                    candidates: Vec::new(),
                    model_owners: Vec::new(),
                    open,
                };
            }
            if explicit_generic_arity.is_some_and(|arity| {
                method_generic_arity_for_unit(csharp, &unit, session) != Some(arity)
            }) {
                continue;
            }
            let receiver = if usage {
                usage_extension_method_receiver_type(graph, csharp, token, &unit)
            } else if let Some(session) = session {
                extension_method_receiver_type_in_session(graph, csharp, token, &unit, session)
            } else {
                extension_method_receiver_type(graph, csharp, token, &unit)
            };
            if session.is_some_and(|session| !session.observe_cancellation()) {
                return ExtensionCandidates {
                    candidates: Vec::new(),
                    model_owners: Vec::new(),
                    open,
                };
            }
            let Some(receiver) = receiver else {
                continue;
            };
            let matches_receiver = |receiver: &str| {
                let receiver = csharp_normalize_full_name(receiver);
                compatible_receiver_types
                    .iter()
                    .any(|candidate| type_identity_matches(candidate, &receiver))
            };
            let compatible = match receiver {
                CSharpExtensionReceiver::Any => true,
                CSharpExtensionReceiver::Exact(receiver) => {
                    (usage && compatible_receiver_types.is_empty()) || matches_receiver(&receiver)
                }
            };
            if !compatible {
                continue;
            }
            // An argument whose type the AST proves can refute a candidate the
            // receiver and arity gates both accept: neo's
            // `writer.Write(_value1)` passes a `ulong`, which no workspace
            // declaration can make implement `ISerializable` (#2225).
            if extension_argument_types_refute_candidate(
                csharp,
                token,
                graph,
                &unit,
                builtin_value_arguments,
                usage,
                session,
            ) {
                continue;
            }
            if session.is_some_and(|session| !session.observe_cancellation()) {
                return ExtensionCandidates {
                    candidates: Vec::new(),
                    model_owners: Vec::new(),
                    open,
                };
            }
            filtered.push(unit);
        }
        let candidates = filtered;
        let Some(call_arity) = call_arity else {
            if !candidates.is_empty() {
                if receiver_is_untyped {
                    untyped_receiver_candidates.extend(candidates);
                    continue;
                }
                return ExtensionCandidates {
                    candidates,
                    model_owners: Vec::new(),
                    open,
                };
            }
            continue;
        };
        let Some(declared_arity) = call_arity.checked_add(1) else {
            return ExtensionCandidates {
                candidates: Vec::new(),
                model_owners: Vec::new(),
                open,
            };
        };
        let applicable = candidates
            .iter()
            .filter(|candidate| {
                resolution_scope_step(session)
                    && callable_arity_for_unit(csharp, candidate, session)
                        .is_none_or(|arity| arity.accepts(declared_arity))
            })
            .cloned()
            .collect::<Vec<_>>();
        let model_owners = applicable_model_extension_owners(
            &model_extensions.methods,
            &scope,
            &compatible_receiver_types,
            declared_arity,
            explicit_generic_arity,
        );
        if !applicable.is_empty() || !model_owners.is_empty() {
            if receiver_is_untyped {
                debug_assert!(model_owners.is_empty(), "the usage walk reads no models");
                untyped_receiver_candidates.extend(applicable);
                continue;
            }
            return ExtensionCandidates {
                candidates: applicable,
                model_owners,
                open,
            };
        }
        // A declaration whose parameter list cannot accept this argument list is
        // not the target -- the same verdict #1797 made the ordinary member walk
        // give, and the one every other caller of this scan has always taken.
        // Only the forward member branch asked for the rejected set back, which
        // is how jellyfin's one-argument `typeFilter.Contains(e.Type)` answered
        // the three-parameter `EnumerableExtensions.Contains` and the MCP SDK's
        // `options.GetTypeInfo(typeof(T))` answered a receiver-only extension
        // (#1266). Neither the inverse scan nor extension return typing ever
        // saw those bindings, which is exactly why they surfaced as
        // forward/inverse disagreements.
    }
    untyped_receiver_candidates.sort();
    untyped_receiver_candidates.dedup();
    ExtensionCandidates {
        candidates: untyped_receiver_candidates,
        model_owners: Vec::new(),
        open,
    }
}

/// The owners of the model extension methods that this scope makes visible
/// and that accept the receiver and `declared_arity` arguments, the receiver
/// included. These are the same visibility, receiver and arity gates the
/// workspace candidates of the scope pass.
fn applicable_model_extension_owners(
    methods: &[CSharpModelExtensionMethod],
    scope: &CSharpExtensionScope,
    compatible_receiver_types: &HashSet<String>,
    declared_arity: usize,
    explicit_generic_arity: Option<usize>,
) -> Vec<String> {
    let mut owners = methods
        .iter()
        .filter(|method| {
            let mut namespace = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                Language::CSharp,
                &method.owner_fqn,
            );
            namespace.pop();
            (scope.namespaces.contains(&namespace.join("."))
                || scope.static_owner_fqns.contains(&method.owner_fqn))
                && explicit_generic_arity.is_none_or(|arity| arity == method.generic_arity)
                && method.required_parameters <= declared_arity
                && method
                    .max_parameters
                    .is_none_or(|max| declared_arity <= max)
                && match &method.receiver {
                    CSharpExtensionReceiver::Any => true,
                    CSharpExtensionReceiver::Exact(receiver) => {
                        let receiver = csharp_normalize_full_name(receiver);
                        compatible_receiver_types
                            .iter()
                            .any(|candidate| type_identity_matches(candidate, &receiver))
                    }
                }
        })
        .map(|method| method.owner_fqn.clone())
        .collect::<Vec<_>>();
    owners.sort();
    owners.dedup();
    owners
}

pub(super) fn usage_visible_extension_competitor(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    source: &str,
    site: Node<'_>,
    candidates: &[CodeUnit],
    target: &CodeUnit,
) -> bool {
    let scopes = extension_visibility_scopes(csharp, token, source, site, true, None);
    candidates.iter().any(|candidate| {
        if candidate == target
            || (candidate.fq_name() == target.fq_name()
                && candidate
                    .signature()
                    .is_some_and(|signature| Some(signature) == target.signature()))
        {
            return false;
        }
        let Some(owner) = csharp.parent_of(candidate) else {
            return true;
        };
        scopes.iter().any(|scope| {
            scope.namespaces.contains(candidate.package_name())
                || scope.static_owner_fqns.contains(&owner.fq_name())
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn usage_extension_unknown_competitor(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    site: Node<'_>,
    candidates: &[CodeUnit],
    target: &CodeUnit,
    receiver_types: &[String],
    generic_arity: Option<usize>,
) -> bool {
    let compatible =
        compatible_receiver_type_names(csharp, token, graph, receiver_types, true, None);
    candidates.iter().any(|candidate| {
        if !usage_visible_extension_competitor(
            csharp,
            token,
            source,
            site,
            std::slice::from_ref(candidate),
            target,
        ) {
            return false;
        }
        let metadata = csharp.signature_metadata(candidate);
        let Some(owner) = csharp.parent_of(candidate) else {
            return true;
        };
        let unknown_arity = generic_arity.is_some()
            && method_generic_arity_for_unit(csharp, candidate, None).is_none();
        if metadata
            .iter()
            .any(SignatureMetadata::extension_receiver_is_unconstrained_type_parameter)
        {
            return unknown_arity;
        }
        let Some(receiver) = metadata
            .iter()
            .find_map(|item| item.extension_receiver_type())
        else {
            return true;
        };
        let Some(resolved) =
            resolve_member_type_fq_name(csharp, token, candidate.source(), &owner, receiver, true)
        else {
            return true;
        };
        if !compatible
            .iter()
            .any(|name| type_identity_matches(name, &resolved))
        {
            return false;
        }
        unknown_arity
    })
}

pub(super) fn usage_static_import_has_competitor(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    source: &str,
    site: Node<'_>,
    spec: &TargetSpec,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
) -> bool {
    extension_visibility_scopes(csharp, token, source, site, true, None)
        .into_iter()
        .flat_map(|scope| scope.static_owner_fqns)
        .any(|owner| {
            let owners = graph_support::usage_type_candidates_by_fqn(csharp, token, &owner);
            graph_support::usage_member_candidates_for_owner(
                csharp,
                token,
                &owner,
                &spec.member_name,
            )
            .iter()
            .any(|candidate| {
                owners
                    .iter()
                    .any(|owner| candidate.fq().parent().as_ref() == Some(owner.fq()))
                    && candidate != &spec.target
                    && (candidate.fq_name() != spec.target.fq_name()
                        || !candidate
                            .signature()
                            .is_some_and(|signature| Some(signature) == spec.target.signature()))
                    && (candidate.is_function() || generic_arity.is_none())
                    && generic_arity.is_none_or(|count| {
                        method_generic_arity_for_unit(csharp, candidate, None)
                            .is_none_or(|arity| arity == count)
                    })
                    && (!candidate.is_function()
                        || call_arity.is_none_or(|count| {
                            callable_arity_for_unit(csharp, candidate, None)
                                .is_none_or(|arity| arity.accepts(count))
                        }))
            })
        })
}

fn extension_visibility_scopes(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    source: &str,
    site: Node<'_>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Vec<CSharpExtensionScope> {
    let mut root = site;
    let mut namespace_nodes = Vec::new();
    while let Some(parent) = root.parent() {
        if !resolution_scope_step(session) {
            return Vec::new();
        }
        if parent.kind() == "namespace_declaration" {
            namespace_nodes.push(parent);
        }
        root = parent;
    }

    let mut namespace_declarations = Vec::with_capacity(namespace_nodes.len());
    let mut namespace = String::new();
    for declaration in namespace_nodes.iter().rev() {
        if !resolution_scope_step(session) {
            return Vec::new();
        }
        let Some(name) = declaration.child_by_field_name("name") else {
            continue;
        };
        let segment = csharp_type_node_identity(name, source);
        if segment.is_empty() {
            continue;
        }
        let parent_namespace = namespace.clone();
        namespace = if parent_namespace.is_empty() {
            segment
        } else {
            format!("{parent_namespace}.{segment}")
        };
        namespace_declarations.push((*declaration, parent_namespace, namespace.clone()));
    }

    let mut scopes = Vec::new();
    for (declaration, parent_namespace, namespace) in namespace_declarations.iter().rev() {
        if !resolution_scope_step(session) {
            return Vec::new();
        }
        push_namespace_scopes(
            csharp,
            token,
            source,
            &mut scopes,
            namespace,
            parent_namespace,
            declaration.child_by_field_name("body"),
            0,
            usize::MAX,
            usage,
            session,
        );
    }

    let file_scoped_declaration = if namespace_nodes.is_empty() {
        CSharpFileScopedNamespaces::from_root(root, || true)
            .expect("an unbounded walk completes")
            .first()
    } else {
        None
    };
    if let Some(declaration) = file_scoped_declaration
        && let Some(namespace) = declaration
            .child_by_field_name("name")
            .map(|name| csharp_type_node_identity(name, source))
            .filter(|namespace| !namespace.is_empty())
    {
        push_namespace_scopes(
            csharp,
            token,
            source,
            &mut scopes,
            &namespace,
            "",
            Some(root),
            declaration.end_byte(),
            usize::MAX,
            usage,
            session,
        );
    }

    let mut global_namespace = CSharpExtensionScope::default();
    global_namespace.namespaces.insert(String::new());
    scopes.push(global_namespace);
    let mut compilation_scope = CSharpExtensionScope::default();
    collect_scope_using_directives(
        csharp,
        token,
        source,
        root,
        "",
        0,
        file_scoped_declaration.map_or(usize::MAX, |declaration| declaration.start_byte()),
        &mut compilation_scope,
        usage,
        session,
    );
    compilation_scope
        .namespaces
        .extend(resolution_query_limited_rows(
            session,
            |limit| {
                csharp.global_using_namespaces_limited(limit, &mut || {
                    session.is_none_or(ResolutionSession::observe_cancellation)
                })
            },
            || csharp.global_using_namespaces().iter().cloned().collect(),
        ));
    let global_static_owner_fqns = resolution_query_limited_rows(
        session,
        |limit| {
            csharp.global_static_using_type_names_limited(limit, &mut || {
                session.is_none_or(ResolutionSession::observe_cancellation)
            })
        },
        || {
            let mut owners: Vec<String> = if usage {
                csharp
                    .usage_global_static_using_types()
                    .iter()
                    .map(CodeUnit::fq_name)
                    .collect()
            } else {
                csharp
                    .global_static_using_types()
                    .iter()
                    .map(CodeUnit::fq_name)
                    .collect()
            };
            // The resolved units omit a pack-only owner. The unresolved names (the bounded
            // path above returns them as-is) keep it, so its fence is still checked.
            owners.extend(
                csharp
                    .global_static_using_type_names()
                    .iter()
                    .filter(|name| csharp.fenced_pack_owner_exists(name))
                    .cloned(),
            );
            owners
        },
    );
    compilation_scope
        .static_owner_fqns
        .extend(global_static_owner_fqns);
    scopes.push(compilation_scope);
    scopes
}

#[allow(clippy::too_many_arguments)]
fn push_namespace_scopes(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    source: &str,
    scopes: &mut Vec<CSharpExtensionScope>,
    namespace: &str,
    parent_namespace: &str,
    using_scope_node: Option<Node<'_>>,
    using_start: usize,
    using_end: usize,
    usage: bool,
    session: Option<&ResolutionSession>,
) {
    let mut current = namespace.to_string();
    let mut include_usings = true;
    while !current.is_empty() && current != parent_namespace {
        if !resolution_scope_step(session) {
            return;
        }
        // C# tries extensions declared in the namespace before extensions
        // imported by that namespace's using directives.
        let mut namespace_scope = CSharpExtensionScope::default();
        namespace_scope.namespaces.insert(current.clone());
        scopes.push(namespace_scope);
        let mut scope = CSharpExtensionScope::default();
        if include_usings && let Some(scope_node) = using_scope_node {
            collect_scope_using_directives(
                csharp,
                token,
                source,
                scope_node,
                &current,
                using_start,
                using_end,
                &mut scope,
                usage,
                session,
            );
        }
        if !scope.namespaces.is_empty() || !scope.static_owner_fqns.is_empty() {
            scopes.push(scope);
        }
        include_usings = false;
        let Some(parent) = csharp_namespace_parent(&current) else {
            break;
        };
        current = parent;
    }
}

/// The namespace one level outward from `current` (its dotted prefix with the
/// innermost component dropped), or `None` if `current` is already a single
/// component. A C# namespace path is `.`-joined with no embedded delimiters in
/// any single identifier segment, so re-tokenizing it with the shared
/// structured splitter and dropping the innermost component reproduces
/// `rsplit_once('.')`'s outward walk exactly (mirrors the cpp namespace-chain
/// walk in `cpp_qualifier_lookup_tiers`).
fn csharp_namespace_parent(current: &str) -> Option<String> {
    let mut parts =
        brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::CSharp, current);
    if parts.len() <= 1 {
        return None;
    }
    parts.pop();
    Some(parts.join("."))
}

#[allow(clippy::too_many_arguments)]
fn collect_scope_using_directives(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    source: &str,
    scope_node: Node<'_>,
    resolution_namespace: &str,
    using_start: usize,
    using_end: usize,
    scope: &mut CSharpExtensionScope,
    usage: bool,
    session: Option<&ResolutionSession>,
) {
    let mut cursor = scope_node.walk();
    for directive in scope_node.named_children(&mut cursor).filter(|child| {
        child.kind() == "using_directive"
            && !csharp_using_directive_is_global(*child)
            && using_start <= child.start_byte()
            && child.end_byte() <= using_end
    }) {
        if !resolution_scope_step(session) {
            return;
        }
        if csharp_using_directive_is_static(directive) {
            if let Some(target) = csharp_using_directive_target(directive, source)
                && let Some(owner_fqn) = namespace_relative_names(resolution_namespace, &target)
                    .into_iter()
                    .find_map(|candidate| {
                        if !resolution_scope_step(session) {
                            return None;
                        }
                        if usage {
                            resolution_query(session, || {
                                class_unit_for_fq_name(csharp, token, &candidate)
                            })
                            .flatten()
                            .map(|owner| owner.fq_name())
                        } else {
                            resolution_query(session, || {
                                forward_class_unit_for_fq_name(csharp, &candidate)
                            })
                            .flatten()
                            .map(|owner| owner.fq_name())
                        }
                        .or_else(|| {
                            csharp
                                .fenced_pack_owner_exists(&candidate)
                                .then_some(candidate)
                        })
                    })
            {
                scope.static_owner_fqns.insert(owner_fqn);
            }
        } else if let Some(target) = csharp_using_directive_namespace(directive, source) {
            let namespace = namespace_relative_names(resolution_namespace, &target)
                .into_iter()
                .find(|candidate| {
                    if !resolution_scope_step(session) {
                        return false;
                    }
                    if usage {
                        resolution_query(session, || {
                            graph_support::usage_workspace_namespace_exists(
                                csharp, token, candidate,
                            )
                        })
                        .unwrap_or(false)
                    } else {
                        resolution_query(session, || csharp.workspace_namespace_exists(candidate))
                            .unwrap_or(false)
                    }
                })
                .unwrap_or_else(|| normalize_type_text(&target));
            if !namespace.is_empty() {
                scope.namespaces.insert(namespace);
            }
        }
    }
}

fn namespace_relative_names(namespace: &str, target: &str) -> Vec<String> {
    let target = normalize_type_text(target);
    if target.is_empty() {
        return Vec::new();
    }
    if target.starts_with("global::") {
        return vec![target.trim_start_matches("global::").to_string()];
    }
    let mut names = Vec::new();
    let mut prefix = namespace.to_string();
    while !prefix.is_empty() {
        names.push(format!("{prefix}.{target}"));
        prefix = csharp_namespace_parent(&prefix).unwrap_or_default();
    }
    names.push(target);
    names
}

pub fn compatible_receiver_type_names(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    receiver_type_names: &[String],
    usage: bool,
    session: Option<&ResolutionSession>,
) -> HashSet<String> {
    let mut compatible = HashSet::default();
    for receiver_type in receiver_type_names {
        if !resolution_scope_step(session) {
            return HashSet::default();
        }
        compatible.insert(csharp_normalize_full_name(receiver_type));
        let owners = if usage {
            resolution_query_rows(session, || {
                graph_support::usage_type_candidates_by_fqn(csharp, token, receiver_type)
            })
        } else if let Some(session) = session {
            forward_type_declarations_for_fq_name_in_session(csharp, receiver_type, session)
        } else {
            forward_type_declarations_for_fq_name(csharp, receiver_type)
        };
        for owner in owners {
            if !resolution_scope_step(session) {
                return HashSet::default();
            }
            if usage {
                let mut stack = resolution_summary_rows(session, || {
                    hierarchy::usage_direct_ancestors(csharp, token, &owner)
                });
                let mut seen = HashSet::default();
                while let Some(ancestor) = stack.pop() {
                    if !resolution_scope_step(session) {
                        return HashSet::default();
                    }
                    if !seen.insert(ancestor.clone()) {
                        continue;
                    }
                    compatible.insert(csharp_normalize_full_name(&ancestor.fq_name()));
                    stack.extend(resolution_summary_rows(session, || {
                        hierarchy::usage_direct_ancestors(csharp, token, &ancestor)
                    }));
                }
            } else if let Some(session) = session {
                let mut stack = forward_direct_ancestors_in_session(csharp, token, &owner, session);
                if !session.observe_cancellation() {
                    return HashSet::default();
                }
                let mut seen = HashSet::default();
                while let Some(ancestor) = stack.pop() {
                    if !resolution_scope_step(Some(session)) {
                        return HashSet::default();
                    }
                    if !seen.insert(ancestor.clone()) {
                        continue;
                    }
                    compatible.insert(csharp_normalize_full_name(&ancestor.fq_name()));
                    let direct =
                        forward_direct_ancestors_in_session(csharp, token, &ancestor, session);
                    if !session.observe_cancellation() {
                        return HashSet::default();
                    }
                    stack.extend(direct);
                }
            } else if graph.hierarchy.is_some() {
                // Through the reference's own source: a membership view
                // derives each base contribution by its part's membership.
                let provider: &dyn TypeHierarchyProvider = csharp;
                let mut stack = provider.get_direct_ancestors(&owner).definite().to_vec();
                let mut seen = HashSet::default();
                while let Some(ancestor) = stack.pop() {
                    if !seen.insert(ancestor.clone()) {
                        continue;
                    }
                    compatible.insert(csharp_normalize_full_name(&ancestor.fq_name()));
                    stack.extend(provider.get_direct_ancestors(&ancestor).definite().to_vec());
                }
            }
        }
    }
    compatible
}

fn reference_matches_target_fq_name(reference: &str, target: &CodeUnit) -> bool {
    reference == target.fq_name() || reference == target.fq_name().replace('$', ".")
}

fn normalize_and_expand_type_reference(
    csharp: &dyn CSharpSource,
    file: &ProjectFile,
    reference: &str,
) -> String {
    expand_alias_qualified_type(csharp, file, &normalize_type_text(reference))
}

pub(super) fn normalize_type_text(reference: &str) -> String {
    let mut normalized = reference.trim();
    loop {
        let without_nullable = normalized.trim_end_matches('?').trim();
        let without_arrays = without_nullable.trim_end_matches("[]").trim();
        if without_arrays == normalized {
            break;
        }
        normalized = without_arrays;
    }
    normalized
        .split('<')
        .next()
        .unwrap_or(normalized)
        .trim()
        .to_string()
}

pub fn reference_type_node(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "qualified_name" | "generic_name" | "nullable_type" | "array_type"
        ) {
            node = parent;
            continue;
        }
        break;
    }
    node
}

pub fn reference_type_text(node: Node<'_>, source: &str) -> String {
    csharp_type_node_identity(reference_type_node(node), source)
}

/// The outermost node whose locals and parameters are lexically visible at
/// `node`: the enclosing member declaration.
///
/// The walk deliberately passes *through* `local_function_statement` and
/// `lambda_expression`. C# name lookup inside a local function continues into
/// the enclosing method, so a local function body sees that method's parameters
/// and its locals declared before the local function (#2172). Capturing does
/// not change visibility: a `static` local function that names an enclosing
/// local is rejected as CS8421, "a static local function cannot contain a
/// reference to 'x'", which is a capture error naming the binding lookup found,
/// not a lookup failure. Stopping at the local function instead made every
/// receiver inside one untyped.
///
/// `seed_visible_bindings_at` walks down from here and opens one binding scope
/// per nested scope it enters, so a local function's own parameters and locals
/// still shadow the enclosing ones by nearest-scope-wins, and its textual
/// position rule already matches C#'s CS0841, "cannot use local variable before
/// it is declared".
pub fn binding_scope_node(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "property_declaration"
                | "accessor_declaration"
        ) {
            return parent;
        }
        node = parent;
    }
    node
}

pub(super) fn receiver_targets_owner(
    receiver_node: Node<'_>,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &LocalInferenceEngine<String>,
) -> SymbolResolution<String> {
    let class_ranges = csharp.class_range_index(file);
    let context = CSharpTypeReferenceContext {
        file,
        source,
        class_ranges: &class_ranges,
    };
    receiver_type_fq_names(receiver_node, graph, csharp, token, &context, bindings)
}

fn receiver_type_fq_names(
    mut receiver_node: Node<'_>,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    context: &CSharpTypeReferenceContext<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> SymbolResolution<String> {
    while matches!(
        receiver_node.kind(),
        "parenthesized_expression" | "checked_expression"
    ) {
        let Some(inner) = receiver_node.named_child(0) else {
            return SymbolResolution::Unknown;
        };
        receiver_node = inner;
    }
    match receiver_node.kind() {
        "identifier" => {
            let receiver = node_text(receiver_node, context.source);
            match bindings.resolve_symbol(receiver) {
                SymbolResolution::Precise(targets) => SymbolResolution::Precise(targets),
                SymbolResolution::Unknown if !bindings.is_shadowed(receiver) => {
                    usage_class_field_receiver_type(
                        receiver_node,
                        receiver,
                        graph,
                        csharp,
                        token,
                        context.file,
                        context.source,
                    )
                }
                resolution => resolution,
            }
        }
        "member_access_expression" | "conditional_access_expression" => expression_type_fq_name(
            receiver_node,
            csharp,
            token,
            context.file,
            context.source,
            bindings,
        )
        .map(|fq_name| SymbolResolution::Precise(std::iter::once(fq_name).collect()))
        .unwrap_or(SymbolResolution::Unknown),
        "invocation_expression" => expression_type_fq_name(
            receiver_node,
            csharp,
            token,
            context.file,
            context.source,
            bindings,
        )
        .map(|fq_name| SymbolResolution::Precise(std::iter::once(fq_name).collect()))
        .unwrap_or(SymbolResolution::Unknown),
        "object_creation_expression" => object_created_type(receiver_node)
            .and_then(|type_node| {
                resolve_type_fq_name_at(
                    csharp,
                    token,
                    context.file,
                    context.class_ranges,
                    &reference_type_text(type_node, context.source),
                    type_node,
                    context.source,
                )
            })
            .map(|fq_name| SymbolResolution::Precise(std::iter::once(fq_name).collect()))
            .unwrap_or(SymbolResolution::Unknown),
        "cast_expression" | "as_expression" => receiver_node
            .child_by_field_name(if receiver_node.kind() == "cast_expression" {
                "type"
            } else {
                "right"
            })
            .and_then(|type_node| {
                resolve_type_fq_name_at(
                    csharp,
                    token,
                    context.file,
                    context.class_ranges,
                    &reference_type_text(type_node, context.source),
                    type_node,
                    context.source,
                )
            })
            .map(|fq_name| SymbolResolution::Precise(std::iter::once(fq_name).collect()))
            .unwrap_or(SymbolResolution::Unknown),
        "this" => {
            enclosing_declared_type(receiver_node, csharp, token, context.file, context.source)
                .map(|owner| SymbolResolution::Precise(std::iter::once(owner.fq_name()).collect()))
                .unwrap_or(SymbolResolution::Unknown)
        }
        "base" => {
            enclosing_declared_type(receiver_node, csharp, token, context.file, context.source)
                .and_then(|owner| usage_direct_base(graph, csharp, token, &owner))
                .map(|owner| SymbolResolution::Precise(std::iter::once(owner.fq_name()).collect()))
                .unwrap_or(SymbolResolution::Unknown)
        }
        _ => SymbolResolution::Unknown,
    }
}

pub(super) fn usage_class_field_receiver_type(
    receiver_node: Node<'_>,
    receiver: &str,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
) -> SymbolResolution<String> {
    let Some(enclosing) = enclosing_declared_type(receiver_node, csharp, token, file, source)
    else {
        return SymbolResolution::Unknown;
    };
    let candidates =
        nearest_member_candidates_for_owner(graph, csharp, token, &enclosing, receiver, None)
            .into_iter()
            .filter(|candidate| {
                !(candidate.is_function()
                    && graph.index.parent_of(candidate).is_some_and(|owner| {
                        candidate.identifier() == csharp_source_identifier(&owner)
                    }))
            })
            .collect::<Vec<_>>();
    if candidates.is_empty() {
        return SymbolResolution::Unknown;
    }
    let mut resolved_types = candidates
        .iter()
        .filter(|candidate| candidate.is_field())
        .filter_map(|candidate| graph.index.parent_of(candidate))
        .filter_map(|owner| usage_member_declared_type_fq_name(csharp, token, &owner, receiver))
        .collect::<Vec<_>>();
    resolved_types.sort();
    resolved_types.dedup();
    if resolved_types.len() == 1 {
        SymbolResolution::Precise(resolved_types.into_iter().collect())
    } else {
        SymbolResolution::Ambiguous
    }
}

/// Whether an unqualified identifier binds to a value member on the enclosing
/// type or its nearest declaring ancestor. This is deliberately independent of
/// declared-type inference: constants and other value members still shadow a
/// visible type with the same name even when their type cannot be resolved.
pub(super) fn usage_unqualified_value_member_shadows_type(
    node: Node<'_>,
    name: &str,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
) -> bool {
    let Some(enclosing) = enclosing_declared_type(node, csharp, token, file, source) else {
        return false;
    };
    nearest_member_candidates_for_owner(graph, csharp, token, &enclosing, name, None)
        .iter()
        .any(CodeUnit::is_field)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn usage_relational_generic_call_has_type_argument(
    call: CSharpRelationalGenericCall<'_>,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    class_ranges: &ClassRangeIndex,
    source: &str,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    let Some(leftmost) = csharp_type_leftmost_identifier(call.type_argument) else {
        return false;
    };
    let name = node_text(leftmost, source);
    if member_name_is_locally_bound(name, bindings)
        || unqualified_member_has_structured_shadow(leftmost, source)
        || usage_unqualified_value_member_shadows_type(
            leftmost, name, graph, csharp, token, file, source,
        )
    {
        return false;
    }
    let reference = reference_type_text(call.type_argument, source);
    resolve_type_fq_name_at(
        csharp,
        token,
        file,
        class_ranges,
        &reference,
        call.type_argument,
        source,
    )
    .is_some()
}

/// Whether an unqualified `member_name` is bound by a local (parameter or local
/// variable) of the same name in scope — in which case it is provably *not* the
/// field, so the occurrence should be skipped rather than treated as an ambiguous
/// (fallback-forcing) match.
pub(super) fn member_name_is_locally_bound(
    member_name: &str,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    !matches!(
        bindings.resolve_symbol(member_name),
        SymbolResolution::Unknown
    ) || bindings.is_shadowed(member_name)
}

#[derive(Clone)]
pub(super) enum UnqualifiedMethodGroupResolution {
    Unique(CodeUnit),
    Ambiguous(Vec<CodeUnit>),
    NoMember,
}

pub(super) fn nearest_member_candidates_for_owner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
    explicit_generic_arity: Option<usize>,
) -> Vec<CodeUnit> {
    nearest_member_candidates_for_owner_inner(
        graph,
        csharp,
        token,
        owner,
        name,
        explicit_generic_arity,
        None,
        true,
        None,
    )
}

pub(super) fn applicable_member_candidates_for_owner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
    explicit_generic_arity: Option<usize>,
    call_arity: usize,
) -> Vec<CodeUnit> {
    nearest_member_candidates_for_owner_inner(
        graph,
        csharp,
        token,
        owner,
        name,
        explicit_generic_arity,
        Some(call_arity),
        true,
        None,
    )
}

/// Keep call-argument target typing at the method-name/arity stage only. This
/// deliberately does not inspect argument types: overload resolution is outside
/// the owner ladder's contract, and callers must refuse when more than one
/// method remains.
pub fn filter_call_argument_method_candidates(
    csharp: &dyn CSharpSource,
    candidates: impl IntoIterator<Item = CodeUnit>,
    call_arity: usize,
    explicit_generic_arity: Option<usize>,
) -> Vec<CodeUnit> {
    filter_call_argument_method_candidates_with_metadata(
        candidates,
        call_arity,
        explicit_generic_arity,
        |candidate| csharp.signature_metadata(candidate),
    )
}

pub fn filter_call_argument_method_candidates_with_metadata(
    candidates: impl IntoIterator<Item = CodeUnit>,
    call_arity: usize,
    explicit_generic_arity: Option<usize>,
    signature_metadata: impl Fn(&CodeUnit) -> Vec<SignatureMetadata>,
) -> Vec<CodeUnit> {
    let mut methods = candidates
        .into_iter()
        .filter(|candidate| {
            if !candidate.is_function() {
                return false;
            }
            let metadata = signature_metadata(candidate);
            explicit_generic_arity
                .is_none_or(|arity| unique_metadata_type_parameter_arity(&metadata) == Some(arity))
                && csharp_callable_arity_from_metadata(&metadata)
                    .is_some_and(|arity| arity.accepts(call_arity))
        })
        .collect::<Vec<_>>();
    methods.sort();
    methods.dedup();
    methods
}

/// Resolve the callable selected by invocation syntax. The invocation may call
/// either a method or the delegate value read from a field/property, so only
/// method candidates are constrained by the outer argument list.
pub(super) fn invocation_member_candidates_for_owner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
    explicit_generic_arity: Option<usize>,
    call_arity: usize,
) -> Vec<CodeUnit> {
    let mut candidates = applicable_member_candidates_for_owner(
        graph,
        csharp,
        token,
        owner,
        name,
        explicit_generic_arity,
        call_arity,
    );
    if explicit_generic_arity.is_none() {
        candidates.extend(
            nearest_member_candidates_for_owner(graph, csharp, token, owner, name, None)
                .into_iter()
                .filter(|candidate| !candidate.is_function()),
        );
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

#[allow(clippy::too_many_arguments)]
pub fn nearest_member_candidates_for_owner_inner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
    explicit_generic_arity: Option<usize>,
    call_arity: Option<usize>,
    usage: bool,
    session: Option<&ResolutionSession>,
) -> Vec<CodeUnit> {
    let mut hierarchy = None;
    let mut seen = HashSet::default();
    let mut level = if usage {
        resolution_query_rows(session, || {
            graph_support::usage_partial_type_parts(csharp, token, owner)
        })
    } else {
        resolution_query_limited_rows(
            session,
            |limit| {
                graph_support::partial_type_parts_limited(csharp, owner, limit, || {
                    session.is_none_or(ResolutionSession::observe_cancellation)
                })
            },
            || graph_support::partial_type_parts(csharp, owner),
        )
    };
    if level.is_empty() {
        if !resolution_scope_step(session) {
            return Vec::new();
        }
        level.push(owner.clone());
    }
    while !level.is_empty() {
        if !resolution_scope_step(session) {
            return Vec::new();
        }
        let mut members = Vec::new();
        let mut current_level = Vec::new();
        for current in level {
            if !resolution_scope_step(session) {
                return Vec::new();
            }
            if !seen.insert(current.clone()) {
                continue;
            }
            let candidates = if usage {
                resolution_query_rows(session, || {
                    graph_support::usage_member_candidates_for_owner(
                        csharp,
                        token,
                        &current.fq_name(),
                        name,
                    )
                })
            } else {
                resolution_query_limited_rows(
                    session,
                    |limit| {
                        csharp.member_candidates_for_owner_limited(
                            &current.fq_name(),
                            name,
                            limit,
                            &mut || session.is_none_or(ResolutionSession::observe_cancellation),
                        )
                    },
                    || {
                        csharp
                            .member_candidates_for_owner(&current.fq_name(), name)
                            .into_iter()
                            .collect()
                    },
                )
            };
            for candidate in candidates {
                if !resolution_scope_step(session) {
                    return Vec::new();
                }
                if candidate.identifier() != name {
                    continue;
                }
                let parent_matches = candidate.fq().parent().as_ref() == Some(current.fq());
                if !parent_matches {
                    continue;
                }
                if !explicit_generic_arity.is_none_or(|arity| {
                    candidate.is_function()
                        && method_generic_arity_for_unit(csharp, &candidate, session) == Some(arity)
                }) {
                    continue;
                }
                let accepts_arity = call_arity.is_none_or(|arity| {
                    candidate.is_function()
                        && callable_arity_for_unit(csharp, &candidate, session)
                            .is_none_or(|declared| declared.accepts(arity))
                });
                if accepts_arity {
                    members.push(candidate);
                }
            }
            current_level.push(current);
        }
        members.sort();
        members.dedup();
        if !members.is_empty() {
            return members;
        }
        if !usage && session.is_none() && hierarchy.is_none() {
            // Through the reference's own source, as in
            // compatible_receiver_type_names.
            hierarchy = graph
                .hierarchy
                .map(|_| csharp as &dyn TypeHierarchyProvider);
        }
        let mut next_level = Vec::new();
        if usage {
            for current in current_level {
                if !resolution_scope_step(session) {
                    return Vec::new();
                }
                for ancestor in resolution_summary_rows(session, || {
                    hierarchy::usage_direct_ancestors(csharp, token, &current)
                }) {
                    if !resolution_scope_step(session) {
                        return Vec::new();
                    }
                    let mut parts = resolution_query_rows(session, || {
                        graph_support::usage_partial_type_parts(csharp, token, &ancestor)
                    });
                    if parts.is_empty() {
                        if !resolution_scope_step(session) {
                            return Vec::new();
                        }
                        parts.push(ancestor);
                    }
                    next_level.extend(parts);
                }
            }
        } else if let Some(session) = session {
            for current in current_level {
                if !session.scope_step() {
                    return Vec::new();
                }
                for ancestor in
                    forward_direct_ancestors_in_session(csharp, token, &current, session)
                {
                    if !session.scope_step() {
                        return Vec::new();
                    }
                    let mut parts = session.query_limited_rows(|limit| {
                        graph_support::partial_type_parts_limited(csharp, &ancestor, limit, || {
                            session.observe_cancellation()
                        })
                    });
                    if !session.observe_cancellation() {
                        return Vec::new();
                    }
                    if parts.is_empty() {
                        if !session.scope_step() {
                            return Vec::new();
                        }
                        parts.push(ancestor);
                    }
                    next_level.extend(parts);
                }
            }
        } else if let Some(hierarchy) = hierarchy {
            for current in current_level {
                for ancestor in hierarchy.get_direct_ancestors(&current).definite().to_vec() {
                    let mut parts = graph_support::partial_type_parts(csharp, &ancestor);
                    if parts.is_empty() {
                        parts.push(ancestor);
                    }
                    next_level.extend(parts);
                }
            }
        }
        level = next_level;
    }
    Vec::new()
}

pub(super) fn unqualified_member_has_local_binding(
    node: Node<'_>,
    source: &str,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    member_name_is_locally_bound(node_text(node, source), bindings)
}

pub(super) fn unqualified_member_has_structured_shadow(node: Node<'_>, source: &str) -> bool {
    let name = node_text(node, source);
    local_function_name_is_in_scope(node, source, name)
        || structured_local_name_is_in_scope(node, source, name)
}

pub(super) fn resolve_unqualified_method_group_for_owner(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    name: &str,
) -> UnqualifiedMethodGroupResolution {
    let members = nearest_member_candidates_for_owner(graph, csharp, token, owner, name, None);
    if members.is_empty() {
        return UnqualifiedMethodGroupResolution::NoMember;
    }
    let mut candidates = members
        .iter()
        .filter(|candidate| {
            candidate.is_function()
                && graph
                    .index
                    .parent_of(candidate)
                    .is_some_and(|declaring_owner| {
                        candidate.identifier() != csharp_source_identifier(&declaring_owner)
                    })
        })
        .cloned()
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    if candidates.len() != members.len() {
        return UnqualifiedMethodGroupResolution::NoMember;
    }
    if candidates.len() == 1 {
        return UnqualifiedMethodGroupResolution::Unique(candidates.remove(0));
    }
    UnqualifiedMethodGroupResolution::Ambiguous(candidates)
}

fn local_function_name_is_in_scope(node: Node<'_>, source: &str, name: &str) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "block" | "switch_section") {
            let mut cursor = parent.walk();
            if parent.named_children(&mut cursor).any(|child| {
                child.kind() == "local_function_statement"
                    && child
                        .child_by_field_name("name")
                        .is_some_and(|candidate| node_text(candidate, source) == name)
            }) {
                return true;
            }
        }
        current = parent;
    }
    false
}

fn structured_local_name_is_in_scope(node: Node<'_>, source: &str, name: &str) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "foreach_statement"
            && parent
                .child_by_field_name("body")
                .is_some_and(|body| node_covers(body, node))
            && parent
                .child_by_field_name("left")
                .is_some_and(|left| binding_container_has_name(left, source, name))
        {
            return true;
        }

        let mut cursor = parent.walk();
        for sibling in parent.named_children(&mut cursor) {
            if same_node(sibling, current) || sibling.start_byte() >= current.start_byte() {
                break;
            }
            if prior_node_declares_local_name(sibling, source, name) {
                return true;
            }
        }
        current = parent;
    }
    false
}

fn prior_node_declares_local_name(root: Node<'_>, source: &str, name: &str) -> bool {
    if LOCAL_BINDING_SCOPE_BARRIERS.contains(&root.kind()) {
        return false;
    }
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        if !same_node(current, root) && LOCAL_BINDING_SCOPE_BARRIERS.contains(&current.kind()) {
            continue;
        }
        if matches!(
            current.kind(),
            "variable_declarator"
                | "declaration_expression"
                | "declaration_pattern"
                | "catch_declaration"
                | "tuple_pattern"
                | "parenthesized_variable_designation"
        ) && binding_container_has_name(current, source, name)
        {
            return true;
        }
        let mut cursor = current.walk();
        let mut children = current.named_children(&mut cursor).collect::<Vec<_>>();
        children.reverse();
        stack.extend(children);
    }
    false
}

const LOCAL_BINDING_SCOPE_BARRIERS: &[&str] = &[
    "block",
    "method_declaration",
    "constructor_declaration",
    "destructor_declaration",
    "operator_declaration",
    "property_declaration",
    "accessor_declaration",
    "local_function_statement",
    "lambda_expression",
    "anonymous_method_expression",
    "field_declaration",
    "event_field_declaration",
    "class_declaration",
    "interface_declaration",
    "struct_declaration",
    "record_declaration",
    "record_struct_declaration",
    "for_statement",
    "foreach_statement",
    "using_statement",
    "catch_clause",
];

fn binding_container_has_name(node: Node<'_>, source: &str, name: &str) -> bool {
    if node.kind() == "identifier" {
        return node_text(node, source) == name;
    }
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        for index in 0..current.child_count() {
            let Some(child) = current.child(index) else {
                continue;
            };
            if !child.is_named() {
                continue;
            }
            if current.field_name_for_child(index as u32) == Some("name")
                && child.kind() == "identifier"
                && node_text(child, source) == name
            {
                return true;
            }
            if matches!(
                child.kind(),
                "tuple_pattern" | "parenthesized_variable_designation"
            ) {
                stack.push(child);
            }
        }
    }
    false
}

/// An unqualified identifier (no receiver) that matches a field/property name resolves to
/// that field only when it appears inside the owning type and is not shadowed by a local
/// binding (parameter or local variable) of the same name. This proves self-references such
/// as `Last = value` inside a method of the field's own class.
#[allow(clippy::too_many_arguments)]
pub(super) fn unqualified_member_resolves_to_owner(
    node: Node<'_>,
    member_name: &str,
    owner: &CodeUnit,
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    if member_name_is_locally_bound(member_name, bindings) {
        return false;
    }
    enclosing_declared_type(node, csharp, token, file, source).is_some_and(|enclosing| {
        let candidates = nearest_member_candidates_for_owner(
            graph,
            csharp,
            token,
            &enclosing,
            member_name,
            None,
        );
        candidates.iter().any(|candidate| {
            graph
                .index
                .parent_of(candidate)
                .is_some_and(|declaring_owner| declaring_owner.fq_name() == owner.fq_name())
        })
    })
}

pub fn is_type_reference_node(node: Node<'_>) -> bool {
    csharp_type_reference_root(node).is_some()
}

pub fn argument_count(node: Node<'_>, _source: &str) -> usize {
    let Some(arguments) = node
        .child_by_field_name("arguments")
        .or_else(|| first_named_child_of_kind(node, "argument_list"))
    else {
        return 0;
    };
    count_named_children_of_kind(arguments, "argument")
}

pub fn object_initializer_for_label(node: Node<'_>) -> Option<Node<'_>> {
    match crate::structural::csharp_initializer_label(node)? {
        crate::structural::CSharpInitializerLabel::Object { initializer, .. }
        | crate::structural::CSharpInitializerLabel::Nested { initializer, .. } => {
            Some(initializer)
        }
        crate::structural::CSharpInitializerLabel::With { .. } => None,
    }
}

pub fn object_initializer_owner_type_node(initializer: Node<'_>) -> Option<Node<'_>> {
    let object_creation = initializer.parent()?;
    match object_creation.kind() {
        "object_creation_expression" => explicit_object_created_type(object_creation)
            .or_else(|| implicit_object_creation_target_type(object_creation)),
        "implicit_object_creation_expression" => {
            implicit_object_creation_target_type(object_creation)
        }
        _ => None,
    }
}

/// The expression a target-typed `new()` must take its type from when the tree
/// does not write that type: the left side of the assignment it initializes.
pub fn object_creation_assignment_target(initializer: Node<'_>) -> Option<Node<'_>> {
    let object_creation = initializer.parent()?;
    if object_creation.kind() != "implicit_object_creation_expression" {
        return None;
    }
    let assignment = implicit_object_creation_assignment(object_creation)?;
    assignment.child_by_field_name("left")
}

/// The invocation and argument position that target-types an implicit object
/// creation. The walk follows the grammar's argument wrappers instead of
/// reading source text, so named arguments and parenthesized values retain the
/// call node and their actual argument-list position.
pub fn object_creation_call_argument(initializer: Node<'_>) -> Option<(Node<'_>, usize)> {
    let object_creation = initializer.parent()?;
    if object_creation.kind() != "implicit_object_creation_expression" {
        return None;
    }

    let mut current = object_creation;
    loop {
        let parent = current.parent()?;
        match parent.kind() {
            "parenthesized_expression" | "checked_expression" => {
                current = parent;
            }
            "argument" => {
                let argument_list = parent.parent()?;
                if argument_list.kind() != "argument_list" {
                    return None;
                }
                let mut cursor = argument_list.walk();
                let index = argument_list
                    .named_children(&mut cursor)
                    .filter(|argument| argument.kind() == "argument")
                    .position(|argument| argument == parent)?;
                let call = argument_list.parent()?;
                return (call.kind() == "invocation_expression").then_some((call, index));
            }
            _ => return None,
        }
    }
}

/// The collection expression whose element target-types this initializer's
/// implicit `new()`.
///
/// This covers both forms from #2231: an implicit creation nested beneath a
/// collection expression assigned to a collection value, and an implicit
/// creation assigned directly through an element access. The returned node is
/// the collection value (`items` in both `items = [new()]` and
/// `items[index] = new()`), not the element access itself.
pub fn object_creation_collection_target(initializer: Node<'_>) -> Option<Node<'_>> {
    let object_creation = initializer.parent()?;
    if object_creation.kind() != "implicit_object_creation_expression" {
        return None;
    }

    if let Some(assignment) = implicit_object_creation_assignment(object_creation) {
        let left = assignment.child_by_field_name("left")?;
        if left.kind() == "element_access_expression" {
            return left
                .child_by_field_name("expression")
                .or_else(|| left.named_child(0));
        }
    }

    let current = object_creation_parent_skipping_collection_elements(object_creation)?;
    if current.kind() != "collection_expression" {
        return None;
    }
    let assignment = current.parent()?;
    if assignment.kind() != "assignment_expression"
        || assignment.child_by_field_name("right") != Some(current)
    {
        return None;
    }
    assignment.child_by_field_name("left")
}

fn implicit_object_creation_assignment(object_creation: Node<'_>) -> Option<Node<'_>> {
    let assignment = object_creation.parent()?;
    (assignment.kind() == "assignment_expression"
        && assignment.child_by_field_name("right") == Some(object_creation))
    .then_some(assignment)
}

fn object_creation_parent_skipping_collection_elements(
    object_creation: Node<'_>,
) -> Option<Node<'_>> {
    let mut parent = object_creation.parent()?;
    while matches!(parent.kind(), "expression_element" | "collection_element") {
        parent = parent.parent()?;
    }
    Some(parent)
}

/// Where the owner type of a C# object initializer comes from.
///
/// The forward definition lookup and the inverse usage scan used to decide this
/// separately, and drifted: forward answered an assignment target that inverse
/// did not, and neither read `new A { B = new() { .. } }` as anything but a
/// plain assignment to a variable named `B` (#2173). The decision is made once,
/// here, so the two directions cannot disagree about which construct they are
/// looking at.
pub enum CSharpInitializerOwnerSource<'tree> {
    /// The tree writes the constructed type, either directly (`new Foo { .. }`)
    /// or on the target a `new()` takes its type from.
    WrittenType(Node<'tree>),
    /// A `new()` whose argument position supplies its target type from the
    /// invoked method's declared parameter.
    CallArgument { call: Node<'tree>, index: usize },
    /// A `new()` whose target is an element of the collection value this node
    /// names.
    CollectionTarget(Node<'tree>),
    /// A `new()` assigned to an expression whose type only the index proves.
    AssignmentTarget(Node<'tree>),
    /// A `new()` written into an enclosing initializer's member, as the inner
    /// creation of `new A { B = new() { .. } }`. Its type is the declared type
    /// of the member `label` names on the owner of `enclosing`, so this arm is
    /// the one that depends on resolving another initializer first.
    EnclosingInitializerMember {
        label: Node<'tree>,
        enclosing: Node<'tree>,
    },
    /// A `new()` written into an ELEMENT of an enclosing initializer's member,
    /// as the inner creation of `new A { B = [new() { .. }] }`. Its type is the
    /// element type of the collection the member `label` names, so it descends
    /// the same chain as [`Self::EnclosingInitializerMember`] and reads the
    /// member's element type at the last hop.
    EnclosingInitializerElement {
        label: Node<'tree>,
        enclosing: Node<'tree>,
    },
}

pub fn object_initializer_owner_source(
    initializer: Node<'_>,
) -> Option<CSharpInitializerOwnerSource<'_>> {
    if let Some(type_node) = object_initializer_owner_type_node(initializer) {
        return Some(CSharpInitializerOwnerSource::WrittenType(type_node));
    }
    if let Some((call, index)) = object_creation_call_argument(initializer) {
        return Some(CSharpInitializerOwnerSource::CallArgument { call, index });
    }
    if let Some(target) = object_creation_collection_target(initializer) {
        // A collection whose assignment target is an initializer label writes a
        // member of the enclosing constructed type, not a variable, the same
        // way a plain label does. Reading it as a variable is what left
        // `new A { B = [new() { .. }] }` without an owner.
        if target.kind() == "identifier"
            && let Some(enclosing) = object_initializer_for_label(target)
        {
            return Some(CSharpInitializerOwnerSource::EnclosingInitializerElement {
                label: target,
                enclosing,
            });
        }
        return Some(CSharpInitializerOwnerSource::CollectionTarget(target));
    }
    let target = object_creation_assignment_target(initializer)?;
    // An assignment whose left side is itself an initializer label writes a
    // member of the enclosing constructed type, not a variable: the grammar
    // gives both the same `assignment_expression`, and only the parent tells
    // them apart. An indexer element (`{ ["k"] = new() { .. } }`) sits in the
    // same position but names no member, so only an identifier qualifies.
    if target.kind() == "identifier"
        && let Some(enclosing) = object_initializer_for_label(target)
    {
        return Some(CSharpInitializerOwnerSource::EnclosingInitializerMember {
            label: target,
            enclosing,
        });
    }
    Some(CSharpInitializerOwnerSource::AssignmentTarget(target))
}

/// The index lookups [`object_initializer_owners`] needs.
///
/// The ladder is one function; only these probes differ between the
/// forward definition provider and the inverse usage scan, because the two
/// reach different index facades.
pub trait CSharpInitializerOwnerLookups {
    /// Every declaration the written type spelling `reference` at `type_node`
    /// can name, in C# lookup order.
    fn written_type_owners(&mut self, reference: &str, type_node: Node<'_>) -> Vec<CodeUnit>;
    /// The type of a target-typed `new()` passed at `index` to `call`, plus any
    /// method candidates that make the target ambiguous without overload
    /// resolution.
    fn call_argument_owners(&mut self, call: Node<'_>, index: usize) -> CSharpCallArgumentOwners;
    /// The element type of the collection value `target` names.
    fn collection_target_owners(&mut self, target: Node<'_>) -> Vec<CodeUnit>;
    /// Every type the expression `target` can have.
    fn expression_owners(&mut self, target: Node<'_>) -> Vec<CodeUnit>;
    /// The declared type of `member` on `owner`, including inherited members.
    fn member_type_owners(&mut self, owner: &CodeUnit, member: &str) -> Vec<CodeUnit>;
    /// The element type of the collection `member` declares on `owner`.
    fn member_element_type_owners(&mut self, owner: &CodeUnit, member: &str) -> Vec<CodeUnit>;
}

/// The owner declarations an object initializer's target proved.
pub struct CSharpInitializerOwners {
    /// Zero declarations is a refusal, one is the answer, several is an
    /// ambiguity the caller must report with its candidates named.
    pub owners: Vec<CodeUnit>,
    /// What the owners were derived from, for the caller's refusal message.
    pub target: CSharpInitializerOwnerTarget,
    /// Method candidates that prevented the call-argument target from being
    /// selected. These stay separate from `owners` because two overloads can
    /// declare the same parameter type.
    pub ambiguous_call_candidates: Vec<CodeUnit>,
}

/// Result of the call-argument owner probe. `owners` contains parameter types
/// only for a unique method candidate; `ambiguous_call_candidates` preserves
/// all same-name, same-arity methods when overload resolution is deliberately
/// out of scope.
pub struct CSharpCallArgumentOwners {
    pub owners: Vec<CodeUnit>,
    pub ambiguous_call_candidates: Vec<CodeUnit>,
}

/// The target text a refusal must name, tagged with the kind of target it was.
/// A written type that resolved to nothing is a different fact from a target
/// whose type could not be inferred at all.
pub enum CSharpInitializerOwnerTarget {
    WrittenType(String),
    CallArgument(String),
    CollectionTarget(String),
    AssignmentTarget(String),
    InitializerMember(String),
}

impl CSharpInitializerOwnerTarget {
    pub fn text(&self) -> &str {
        match self {
            Self::WrittenType(text)
            | Self::CallArgument(text)
            | Self::CollectionTarget(text)
            | Self::AssignmentTarget(text)
            | Self::InitializerMember(text) => text,
        }
    }
}

/// One hop of the label chain [`object_initializer_owners`] descends: which
/// member of the owner resolved so far the initializer sits in, and whether it
/// sits in that member's value or in one of its elements.
enum CSharpInitializerLabelHop<'tree> {
    MemberValue(Node<'tree>),
    MemberElement(Node<'tree>),
}

/// The owner ladder for an object initializer, shared by forward definition
/// lookup and the inverse usage scan.
///
/// `None` means no arm of [`CSharpInitializerOwnerSource`] applies: the tree
/// writes no type and names no target at all.
pub fn object_initializer_owners(
    initializer: Node<'_>,
    source: &str,
    lookups: &mut dyn CSharpInitializerOwnerLookups,
) -> Option<CSharpInitializerOwners> {
    // Nested target-typed initializers chain outward an unbounded number of
    // levels, so collect the labels to descend through and then descend, rather
    // than recursing once per level.
    let mut labels = Vec::new();
    let mut current = initializer;
    let base = loop {
        match object_initializer_owner_source(current)? {
            CSharpInitializerOwnerSource::EnclosingInitializerMember { label, enclosing } => {
                labels.push(CSharpInitializerLabelHop::MemberValue(label));
                current = enclosing;
            }
            CSharpInitializerOwnerSource::EnclosingInitializerElement { label, enclosing } => {
                labels.push(CSharpInitializerLabelHop::MemberElement(label));
                current = enclosing;
            }
            base => break base,
        }
    };
    let (mut owners, mut target, ambiguous_call_candidates) = match base {
        CSharpInitializerOwnerSource::WrittenType(type_node) => {
            let reference = reference_type_text(type_node, source);
            // `new T { .. }`, and a `new()` whose target is declared `T`,
            // construct the type argument. C# resolves the initializer's
            // members against the type parameter's constraints, so the
            // constraint types are the owners and the spelling itself names no
            // declaration to look up (#2173).
            let owners = match type_parameter_constraint_types(type_node, source, &reference) {
                Some(constraints) => constraints
                    .into_iter()
                    .flat_map(|constraint| {
                        lookups.written_type_owners(
                            &reference_type_text(constraint, source),
                            constraint,
                        )
                    })
                    .collect(),
                None => lookups.written_type_owners(&reference, type_node),
            };
            (
                owners,
                CSharpInitializerOwnerTarget::WrittenType(reference),
                Vec::new(),
            )
        }
        CSharpInitializerOwnerSource::CallArgument { call, index } => {
            let resolved = lookups.call_argument_owners(call, index);
            (
                resolved.owners,
                CSharpInitializerOwnerTarget::CallArgument(format!(
                    "{} argument {}",
                    node_text(call, source),
                    index + 1
                )),
                resolved.ambiguous_call_candidates,
            )
        }
        CSharpInitializerOwnerSource::CollectionTarget(node) => (
            lookups.collection_target_owners(node),
            CSharpInitializerOwnerTarget::CollectionTarget(node_text(node, source).to_string()),
            Vec::new(),
        ),
        CSharpInitializerOwnerSource::AssignmentTarget(node) => (
            lookups.expression_owners(node),
            CSharpInitializerOwnerTarget::AssignmentTarget(node_text(node, source).to_string()),
            Vec::new(),
        ),
        CSharpInitializerOwnerSource::EnclosingInitializerMember { .. }
        | CSharpInitializerOwnerSource::EnclosingInitializerElement { .. } => {
            unreachable!("the walk above breaks only on a source that needs no enclosing owner")
        }
    };
    // Outermost label first: the chain was collected inside out.
    for hop in labels.into_iter().rev() {
        let [owner] = owners.as_slice() else {
            // Nothing to descend from, or an ambiguity the caller reports with
            // the candidates it already has.
            return Some(CSharpInitializerOwners {
                owners,
                target,
                ambiguous_call_candidates,
            });
        };
        let (member, descended) = match hop {
            CSharpInitializerLabelHop::MemberValue(label) => {
                let member = node_text(label, source);
                (member, lookups.member_type_owners(owner, member))
            }
            CSharpInitializerLabelHop::MemberElement(label) => {
                let member = node_text(label, source);
                (member, lookups.member_element_type_owners(owner, member))
            }
        };
        target = CSharpInitializerOwnerTarget::InitializerMember(member.to_string());
        owners = descended;
    }
    Some(CSharpInitializerOwners {
        owners,
        target,
        ambiguous_call_candidates,
    })
}

/// The written type a target-typed `new()` takes its type from.
///
/// C# gives `new()` the type of the expression's *target*, so this is a walk to
/// that target rather than a lookup on the creation itself. Every position
/// answered here is one where the target's type is written in the tree and can
/// be read off it: an initialized declarator, property or parameter, and a
/// `return` statement or expression body, whose target is the enclosing
/// function's declared return type.
///
/// Collection elements are the one nested target handled here. An array type
/// or a collection type with exactly one structured generic argument states a
/// unique element type in the tree. Multi-argument collections remain refused:
/// choosing a key or value argument would be a guess. Other targets whose type
/// the tree does not write are deliberately not answered: the left side of an
/// assignment, a call argument, or a switch arm. Each of those needs the
/// target's own declaration resolved through the index, which is the resolver's
/// work, not this syntax walk's.
///
/// The `= <value>` clause is transparent because the grammar does not always
/// build one: a `variable_declarator` can carry the value in its own `value`
/// field, which is why the declarator is matched here rather than through the
/// clause.
fn implicit_object_creation_target_type(object_creation: Node<'_>) -> Option<Node<'_>> {
    if let Some(parent) = object_creation_parent_skipping_collection_elements(object_creation) {
        match parent.kind() {
            // `T[] values = [new() { ... }]`: the collection expression takes
            // its target from the outer declaration, while the implicit object
            // creation takes the element of that target.
            "collection_expression" => {
                let collection_type = expression_target_type(parent)?;
                return collection_element_type_node(collection_type);
            }
            // `new List<T> { new() { ... } }` and `new T[] { new() { ... } }`:
            // the containing creation states the collection type. The
            // initializer expression is the structured bridge between both
            // creations, and an array creation reaches it the same way an
            // object creation does -- reading only the object creations left
            // every element of an array initializer without an owner (#2173).
            "initializer_expression" => {
                let collection_creation = parent.parent()?;
                let collection_type = match collection_creation.kind() {
                    "object_creation_expression" | "array_creation_expression" => {
                        collection_creation
                            .child_by_field_name("type")
                            .or_else(|| first_type_child(collection_creation))
                    }
                    // `new() { new() { ... } }` states no type of its own, so
                    // the collection type is whatever target-types it.
                    "implicit_object_creation_expression" => {
                        expression_target_type(collection_creation)
                    }
                    _ => return None,
                }?;
                return collection_element_type_node(collection_type);
            }
            _ => {}
        }
    }

    expression_target_type(object_creation)
}

/// The target type written by the syntax surrounding `expression`.
fn expression_target_type(expression: Node<'_>) -> Option<Node<'_>> {
    let mut current = expression;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "equals_value_clause" | "parenthesized_expression" | "checked_expression" => {
                current = parent;
            }
            "variable_declarator" => {
                let initializer = variable_declarator_initializer(parent)?;
                if initializer.start_byte() > expression.start_byte()
                    || expression.end_byte() > initializer.end_byte()
                {
                    return None;
                }
                let declaration = parent.parent()?;
                return declaration
                    .child_by_field_name("type")
                    .or_else(|| first_type_child(declaration));
            }
            // A property initializer and a parameter default both state the
            // target type on the declaration itself.
            "property_declaration" | "indexer_declaration" | "parameter" => {
                return crate::declarations::csharp_declared_type_node(parent);
            }
            "lambda_expression" | "arrow_expression_clause" | "return_statement" => {
                return enclosing_function_return_type(current);
            }
            "ERROR" => {
                if let Some(type_node) = error_recovered_implicit_declarator_type(parent, current) {
                    return Some(type_node);
                }
                current = parent;
            }
            _ => return None,
        }
    }
    None
}

/// Project the unique element type written by a collection type syntax node.
///
/// This is deliberately AST-only. An array owns one element type, and a generic
/// name with exactly one type argument has one possible element projection. A
/// qualified type delegates to its terminal name. Multi-argument generic names
/// and non-generic collection spellings do not prove an element type.
pub fn collection_element_type_node(mut collection_type: Node<'_>) -> Option<Node<'_>> {
    loop {
        match collection_type.kind() {
            "type" | "nullable_type" => {
                collection_type = collection_type
                    .child_by_field_name("type")
                    .or_else(|| collection_type.named_child(0))?;
            }
            "array_type" => {
                return collection_type
                    .child_by_field_name("type")
                    .or_else(|| collection_type.named_child(0));
            }
            "qualified_name" | "alias_qualified_name" => {
                collection_type = collection_type.child_by_field_name("name").or_else(|| {
                    collection_type.named_child(collection_type.named_child_count().checked_sub(1)?)
                })?;
            }
            "generic_name" => {
                let arguments = collection_type
                    .child_by_field_name("type_arguments")
                    .or_else(|| first_named_child_of_kind(collection_type, "type_argument_list"))?;
                return (arguments.named_child_count() == 1)
                    .then(|| arguments.named_child(0))
                    .flatten();
            }
            _ => return None,
        }
    }
}

/// The element type written for a local, parameter, same-file field, or
/// same-file property used as `collection_target`.
///
/// The local walk follows only the lexical scope path containing the target and
/// uses the same nearest-scope binding engine as ordinary receiver inference.
/// A non-collection local shadows a same-named field and therefore returns no
/// type instead of falling through. Cross-file and inherited members require
/// index metadata and remain the caller's fallback.
pub fn collection_target_element_type_node<'tree>(
    collection_target: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if collection_target.kind() != "identifier" {
        return None;
    }
    let target_name = node_text(collection_target, source);
    let mut root = collection_target;
    while let Some(parent) = root.parent() {
        root = parent;
    }

    if let Some(local_elements) = local_collection_element_type_nodes(
        root,
        collection_target.start_byte(),
        target_name,
        source,
    ) {
        return (local_elements.len() == 1).then(|| local_elements[0]);
    }
    same_file_member_collection_element_type_node(collection_target, target_name, source)
}

/// `None` means no local declaration shadows `target_name`; `Some([])` means a
/// local exists but does not prove exactly one element type.
fn local_collection_element_type_nodes<'tree>(
    root: Node<'tree>,
    cutoff_start: usize,
    target_name: &str,
    source: &str,
) -> Option<Vec<Node<'tree>>> {
    let mut bindings = LocalInferenceEngine::new(Default::default());
    let mut stack = vec![(root, 0usize)];
    while let Some((node, next_child)) = stack.pop() {
        if next_child == 0 {
            if node.start_byte() >= cutoff_start {
                continue;
            }
            let enters_scope = SCOPE_NODES.contains(&node.kind());
            if enters_scope
                && !(node.start_byte() <= cutoff_start && cutoff_start < node.end_byte())
            {
                continue;
            }
            if enters_scope {
                bindings.enter_scope();
            }
            if node.kind() == "parameter" && node.end_byte() <= cutoff_start {
                seed_collection_element_binding(node, source, &mut bindings);
            } else if node.kind() == "variable_declaration"
                && !is_member_variable_declaration(node)
                && node.end_byte() <= cutoff_start
            {
                let Some(type_node) = node.child_by_field_name("type") else {
                    continue;
                };
                let mut cursor = node.walk();
                for declarator in node
                    .named_children(&mut cursor)
                    .filter(|child| child.kind() == "variable_declarator")
                {
                    let Some(name_node) = declarator.child_by_field_name("name") else {
                        continue;
                    };
                    seed_collection_element_name(name_node, type_node, source, &mut bindings);
                }
            }
        }
        let Some(child) = node.named_child(next_child) else {
            continue;
        };
        if child.start_byte() >= cutoff_start {
            continue;
        }
        stack.push((node, next_child + 1));
        stack.push((child, 0));
    }

    match bindings.resolve_symbol(target_name) {
        SymbolResolution::Precise(nodes) => Some(nodes.into_iter().collect()),
        SymbolResolution::Ambiguous => Some(Vec::new()),
        SymbolResolution::Unknown if bindings.is_shadowed(target_name) => Some(Vec::new()),
        SymbolResolution::Unknown => None,
    }
}

fn seed_collection_element_binding<'tree>(
    declaration: Node<'tree>,
    source: &str,
    bindings: &mut LocalInferenceEngine<Node<'tree>>,
) {
    let Some(name_node) = declaration.child_by_field_name("name") else {
        return;
    };
    let Some(type_node) = declaration.child_by_field_name("type") else {
        return;
    };
    seed_collection_element_name(name_node, type_node, source, bindings);
}

fn seed_collection_element_name<'tree>(
    name_node: Node<'tree>,
    type_node: Node<'tree>,
    source: &str,
    bindings: &mut LocalInferenceEngine<Node<'tree>>,
) {
    let name = node_text(name_node, source);
    if let Some(element) = collection_element_type_node(type_node) {
        bindings.seed_symbol(name, element);
    } else {
        bindings.declare_shadow(name);
    }
}

fn same_file_member_collection_element_type_node<'tree>(
    target: Node<'tree>,
    target_name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let mut owner = target;
    loop {
        owner = owner.parent()?;
        if matches!(
            owner.kind(),
            "class_declaration" | "struct_declaration" | "record_declaration"
        ) {
            break;
        }
    }
    let body = owner
        .child_by_field_name("body")
        .or_else(|| owner.named_child(owner.named_child_count().checked_sub(1)?))?;
    let mut cursor = body.walk();
    for declaration in body.named_children(&mut cursor) {
        match declaration.kind() {
            "field_declaration" | "event_field_declaration" => {
                let variable = declaration.child_by_field_name("declaration").or_else(|| {
                    let mut declaration_cursor = declaration.walk();
                    declaration
                        .named_children(&mut declaration_cursor)
                        .find(|child| child.kind() == "variable_declaration")
                })?;
                let type_node = variable.child_by_field_name("type")?;
                let mut variable_cursor = variable.walk();
                if variable
                    .named_children(&mut variable_cursor)
                    .filter(|child| child.kind() == "variable_declarator")
                    .filter_map(|declarator| declarator.child_by_field_name("name"))
                    .any(|name| node_text(name, source) == target_name)
                {
                    return collection_element_type_node(type_node);
                }
            }
            "property_declaration" => {
                let name_node = declaration.child_by_field_name("name")?;
                if node_text(name_node, source) == target_name {
                    return declaration
                        .child_by_field_name("type")
                        .and_then(collection_element_type_node);
                }
            }
            _ => {}
        }
    }
    None
}

/// The declared return type of the function whose body produces `node`.
///
/// The walk refuses rather than guesses wherever the enclosing declaration does
/// not state the type of this value: an implicitly typed lambda or anonymous
/// method does not write its return type, constructors and destructors declare
/// none, and a `set`,
/// `init`, `add` or `remove` accessor produces no value at all.
fn enclosing_function_return_type(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "lambda_expression" => return crate::declarations::csharp_declared_type_node(parent),
            "anonymous_method_expression"
            | "constructor_declaration"
            | "destructor_declaration" => return None,
            "accessor_declaration" => {
                let name = parent.child_by_field_name("name")?;
                if name.kind() != "get" {
                    return None;
                }
                current = parent;
            }
            "method_declaration"
            | "local_function_statement"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "property_declaration"
            | "indexer_declaration" => {
                return crate::declarations::csharp_declared_type_node(parent);
            }
            _ => current = parent,
        }
    }
    None
}

fn error_recovered_implicit_declarator_type<'tree>(
    error: Node<'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut cursor = error.walk();
    let children = error.named_children(&mut cursor).collect::<Vec<_>>();
    let value_index = children.iter().position(|child| same_node(*child, value))?;
    let name = value_index
        .checked_sub(1)
        .and_then(|index| children.get(index))?;
    if !matches!(name.kind(), "identifier" | "implicit_parameter") {
        return None;
    }
    let type_node = value_index
        .checked_sub(2)
        .and_then(|index| children.get(index))?;
    is_type_syntax_kind(type_node.kind()).then_some(*type_node)
}

fn count_named_children_of_kind(node: Node<'_>, kind: &str) -> usize {
    named_children_iter(node)
        .filter(|child| child.kind() == kind)
        .count()
}

pub fn first_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| is_type_syntax_kind(child.kind()))
}

fn is_type_syntax_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "qualified_name" | "generic_name" | "nullable_type" | "array_type" | "type"
    )
}

#[cfg(test)]
mod declarator_recovery_grammar_tests {
    use super::error_recovered_implicit_declarator_type;
    use crate::preprocessor::parse_csharp;

    #[test]
    fn recovered_declarator_keeps_its_structured_type_sibling() {
        // Only the arrow recovery exposes the three siblings this helper
        // consumes. The remaining shapes are negative grammar controls.
        let variants = [
            ("Widget value = ;", 0),
            ("return Widget value = new Widget();", 0),
            ("Widget value new Widget();", 0),
            ("Widget value => new Widget();", 1),
            ("Widget value = new Widget() => new Widget();", 0),
            ("Widget value = (Widget x) => new Widget();", 0),
            ("Widget value = (x) => new Widget();", 0),
            ("Widget value Widget = new Widget();", 0),
        ];
        for (declaration, expected) in variants {
            let source = format!("class C {{ void M() {{ {declaration} }} }}");
            let tree = parse_csharp(&source).expect("C# parser");
            let mut pending = vec![tree.root_node()];
            let mut recovered = Vec::new();
            while let Some(node) = pending.pop() {
                if node.kind() == "ERROR" {
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        if let Some(type_node) =
                            error_recovered_implicit_declarator_type(node, child)
                        {
                            recovered.push(type_node.utf8_text(source.as_bytes()).unwrap());
                        }
                    }
                }
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            assert_eq!(
                recovered,
                vec!["Widget"; expected],
                "{declaration}: {}",
                tree.root_node().to_sexp()
            );
        }
    }
}

#[cfg(test)]
mod return_target_grammar_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "ae2a8d00737b: quicksilver round 8 on brokk-bifrost-csharp: explicit lambda return types were discarded"
    )]
    fn lambda_return_targets_follow_the_declared_type_field() {
        // Released grammar lambda_expression.type carries an explicit return
        // type. An implicit lambda must not borrow the enclosing method's type.
        for (expression, expected) in [
            (
                "Widget () => { return new() { Label = 1 }; }",
                Some("Widget"),
            ),
            ("() => { return new() { Label = 1 }; }", None),
            ("Widget () => new() { Label = 1 }", Some("Widget")),
            ("() => new() { Label = 1 }", None),
            ("delegate() { return new() { Label = 1 }; }", None),
        ] {
            let source = format!("class C {{ Other M() {{ var f = {expression}; }} }}");
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            let mut pending = vec![tree.root_node()];
            let mut targets = Vec::new();
            while let Some(node) = pending.pop() {
                if node.kind() == "implicit_object_creation_expression" {
                    targets.push(
                        implicit_object_creation_target_type(node).map(|n| node_text(n, &source)),
                    );
                }
                pending.extend(named_children_iter(node));
            }
            assert_eq!(
                targets,
                vec![expected],
                "{expression}: {}",
                tree.root_node().to_sexp()
            );
        }
    }
}

#[cfg(test)]
mod type_target_grammar_tests {
    use super::*;

    #[test]
    fn attributed_type_parameters_keep_the_identifier_name() {
        for parameters in ["T", "[A] T", "[A, B] T"] {
            for declaration in [
                format!("class C {{ void M<{parameters}>() {{}} }}"),
                format!("delegate void D<{parameters}>();"),
            ] {
                let tree = crate::preprocessor::parse_csharp(&declaration).unwrap();
                assert!(!tree.root_node().has_error(), "{declaration}");
                let mut pending = vec![tree.root_node()];
                let mut names = Vec::new();
                while let Some(node) = pending.pop() {
                    if node.kind() == "type_parameter" {
                        let name = node
                            .child_by_field_name("name")
                            .expect("grammar name field");
                        assert_eq!(name.kind(), "identifier");
                        names.push(type_parameter_name(node, &declaration));
                    }
                    pending.extend(named_children_iter(node));
                }
                assert_eq!(names, ["T"], "{declaration}");
            }
        }
    }

    #[test]
    fn collection_element_targets_follow_the_declared_field_and_element() {
        for (declarations, field, element) in [
            ("List<Left> left; List<Right> right;", "left", "Left"),
            ("List<Left> left; List<Right> right;", "right", "Right"),
            ("Left[] left, other; Right[] right;", "other", "Left"),
            ("Left[] left, other; Right[] right;", "right", "Right"),
            (
                "List<Left> Lefts { get; set; } Right[] Rights { get; set; }",
                "Rights",
                "Right",
            ),
        ] {
            let source = format!(
                "class C {{ {declarations} void M() {{ {field}[0] = new() {{ Label = 1 }}; }} }}"
            );
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let mut pending = vec![tree.root_node()];
            let mut targets = Vec::new();
            while let Some(node) = pending.pop() {
                if node.kind() == "implicit_object_creation_expression" {
                    targets.push(
                        same_file_member_collection_element_type_node(node, field, &source)
                            .map(|n| node_text(n, &source)),
                    );
                }
                pending.extend(named_children_iter(node));
            }
            assert_eq!(targets, [Some(element)], "{source}");
        }
        for collection in ["Widget[]", "List<Widget>"] {
            let source = format!(
                "class C {{ void M() {{ {collection} values = [new() {{ Label = 1 }}]; }} }}"
            );
            let tree = crate::preprocessor::parse_csharp(&source).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let mut pending = vec![tree.root_node()];
            let mut targets = Vec::new();
            while let Some(node) = pending.pop() {
                if node.kind() == "implicit_object_creation_expression" {
                    targets.push(
                        implicit_object_creation_target_type(node).map(|n| node_text(n, &source)),
                    );
                }
                pending.extend(named_children_iter(node));
            }
            assert_eq!(targets, [Some("Widget")], "{source}");
        }
    }

    #[test]
    fn builtin_argument_evidence_stops_at_its_capacity() {
        // A literal at each boundary and a reference argument next to the
        // boundary distinguish absence of evidence from a shifted bit zero.
        let arguments = (0..66)
            .map(|index| if index == 62 { "new Ref()" } else { "1" })
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("class C {{ void M() {{ receiver.Extend({arguments}); }} }}");
        let tree = crate::preprocessor::parse_csharp(&source).unwrap();
        let mut pending = vec![tree.root_node()];
        let mut sites = 0;
        while let Some(node) = pending.pop() {
            if node.kind() == "identifier" && node_text(node, &source) == "Extend" {
                sites += 1;
                let evidence = CSharpBuiltinValueArguments::at_site(node, &source);
                assert!(!evidence.is_empty());
                for index in [0, 61, 63] {
                    assert!(evidence.contains(index), "literal argument {index}");
                }
                for index in [62, 64, 65, usize::MAX] {
                    assert!(!evidence.contains(index), "unproven argument {index}");
                }
            }
            pending.extend(named_children_iter(node));
        }
        assert_eq!(sites, 1);
    }
}
