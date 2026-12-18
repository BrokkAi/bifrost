//! The deferred conversion of a Java method-call result (#14261).
//!
//! `Resource r = ResourceApi.openResource();` stores a call result into a
//! reference target. The per-file lowering cannot resolve the callee, so it
//! records the write as a coverage obligation instead of admitting it (#14259).
//! At query time this module resolves the selected source declaration with the
//! workspace resolver, reads its declared return type and discharges the gap
//! only when the conversion to the target is identity or reference widening
//! with no erasure-induced caller-side `checkcast`.
//!
//! The proof is deliberately limited to what the declared type itself proves.
//! A non-generic reified return type is compared with the target directly. A
//! generic method, a return type that names a type parameter in scope, an
//! array, and an external-only callee all fail closed: for `List<String>.get()`
//! javac erases the return type to `Object` and inserts a `checkcast String`,
//! so the substituted `String` is never evidence about caller-side casts. The
//! one generic case that is safe by erasure is a type variable stored into
//! `Object`, whose erasure is the type variable's (reference) bound.

use std::sync::Arc;

use brokk_bifrost_analysis::CodeUnitIndex;
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::lexical_definitions::{
    LexicalBindingResolution, formal_parameter_slots_for_owner_with_nodes,
    parameter_owner_for_range, resolve_lexical_binding,
};
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::usages::call_conversion::{
    ConversionKind, ResolvedConversionType,
};
use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;
use brokk_bifrost_core::analyzer::common::node_source_text;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::tree_walk::{
    named_children, root_node as root_of, unwrap_parenthesized_expression,
};
use tree_sitter::Node;

use crate::analyzer::java::JavaAnalyzer;
use crate::analyzer::java::call_conversion::{
    JavaConversionType, a2_resolve_source_invocation_type, classify_java_conversion_with_hierarchy,
    resolve_type_node, source_field_is_own, source_receiver_is_type,
};

/// A simple field of the method's own class cannot require an erasure cast.
/// The caller must also resolve the selected field and account for shadowing.
pub(super) fn own_plain_field_operand<'tree>(
    operand: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let operand = unwrap_parenthesized_expression(operand);
    let name = match operand.kind() {
        "identifier" => operand,
        "field_access" if operand.child_by_field_name("object")?.kind() == "this" => {
            operand.child_by_field_name("field")?
        }
        _ => return None,
    };
    if name.kind() != "identifier" {
        return None;
    }
    let method = enclosing_executable(operand)?;
    if method.kind() != "method_declaration" {
        return None;
    }
    let mut owner = method.parent()?;
    loop {
        if owner.kind() == "class_body"
            && owner
                .parent()
                .is_some_and(|p| p.kind() == "object_creation_expression")
        {
            return None;
        }
        if matches!(
            owner.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ) {
            break;
        }
        owner = owner.parent()?;
    }
    let body = owner.child_by_field_name("body")?;
    let spelling = node_source_text(name, source);
    let mut found = None;
    for field in named_children(body)
        .into_iter()
        .filter(|n| n.kind() == "field_declaration")
    {
        if field.has_error() {
            return None;
        }
        let ty = field.child_by_field_name("type")?;
        for declarator in named_children(field)
            .into_iter()
            .filter(|n| n.kind() == "variable_declarator")
        {
            if declarator
                .child_by_field_name("name")
                .is_some_and(|n| node_source_text(n, source) == spelling)
            {
                if found.is_some() || declarator.child_by_field_name("dimensions").is_some() {
                    return None;
                }
                if !matches!(
                    ty.kind(),
                    "type_identifier"
                        | "scoped_type_identifier"
                        | "integral_type"
                        | "floating_point_type"
                        | "boolean_type"
                ) {
                    return None;
                }
                if matches!(ty.kind(), "type_identifier" | "scoped_type_identifier")
                    && brokk_bifrost_jvm::java::graph::return_type::java_type_name_components(ty, source)
                        .is_none_or(|names| names.is_empty() || names.iter().any(|name| name == "var" || brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(operand, source, name).is_some()))
                { return None; }
                found = Some(declarator);
            }
        }
    }
    found
}

/// The only operand forms whose evaluation may be covered by this proof.
/// Binding and nested return-type checks are supplied by the caller.
pub(super) fn call_operand_allowed<'tree>(
    operand: Node<'tree>,
    identifier: impl FnOnce(Node<'tree>) -> bool,
    field: impl FnOnce(Node<'tree>) -> bool,
    nested_call: impl FnOnce(Node<'tree>) -> bool,
) -> bool {
    let operand = unwrap_parenthesized_expression(operand);
    match operand.kind() {
        "identifier" => identifier(operand),
        "field_access" => field(operand),
        "method_invocation" => nested_call(operand),
        "string_literal" => !named_children(operand)
            .iter()
            .any(|child| child.kind() == "string_interpolation"),
        "this"
        | "super"
        | "null_literal"
        | "character_literal"
        | "true"
        | "false"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal" => true,
        _ => false,
    }
}

/// Whether the conversion at `conversion` in `exact_source` is a call result
/// stored into a reference target whose declared conversion needs no caller
/// code and no runtime cast.
pub(crate) fn call_result_conversion_runs_no_user_code(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    exact_source: &Arc<str>,
    conversion: std::ops::Range<usize>,
) -> bool {
    call_result_conversion_for_kind(analyzer, file, exact_source, conversion, None)
}

pub(crate) fn coverage_conversion_runs_no_user_code(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    exact_source: &Arc<str>,
    site: brokk_bifrost_analysis::analyzer::semantic::ResidualConversionSite,
) -> bool {
    call_result_conversion_for_kind(
        analyzer,
        file,
        exact_source,
        site.start..site.end,
        Some(site.kind),
    )
}

fn call_result_conversion_for_kind(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    exact_source: &Arc<str>,
    conversion: std::ops::Range<usize>,
    expected: Option<brokk_bifrost_analysis::analyzer::semantic::ResidualConversionKind>,
) -> bool {
    if file.language() != Language::Java || !analyzer.indexed_source_matches(file, exact_source) {
        return false;
    }
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return false;
    };
    let Some(tree) = parse_tree_for_language(file, Language::Java, exact_source) else {
        return false;
    };
    let root = tree.root_node();
    let Some(write) = root
        .named_descendant_for_byte_range(conversion.start, conversion.end)
        .filter(|node| node.start_byte() == conversion.start && node.end_byte() == conversion.end)
    else {
        return false;
    };
    use brokk_bifrost_analysis::analyzer::semantic::ResidualConversionKind;
    if expected.is_some_and(|kind| match kind {
        ResidualConversionKind::Call => write.kind() != "method_invocation",
        ResidualConversionKind::Write => write.kind() == "method_invocation",
    }) {
        return false;
    }
    if write.kind() == "method_invocation" {
        let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
        let scope =
            AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
        let mut value = write;
        while let Some(parent) = value
            .parent()
            .filter(|p| p.kind() == "parenthesized_expression")
        {
            value = parent;
        }
        let nested = value.parent().is_some_and(|parent| {
            parent.kind() == "argument_list"
                || (parent.kind() == "method_invocation"
                    && parent.child_by_field_name("object") == Some(value))
        });
        // Erasure can insert a caller-side checkcast even for a reference
        // receiver or argument. A discarded result needs no such conversion.
        if nested
            && !matches!(
                a2_resolve_source_invocation_type(
                    java,
                    scope.token(),
                    packs,
                    file,
                    write,
                    exact_source
                ),
                Some(Ok(_))
            )
        {
            return false;
        }
        return invocation_runs_no_conversion_or_initialization(
            java,
            scope.token(),
            file,
            exact_source,
            write,
        );
    }
    let Some((target_node, call)) = write_conversion(write, exact_source) else {
        return false;
    };
    if call.kind() != "method_invocation" || call.has_error() || call.is_missing() {
        return false;
    }
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let token = scope.token();
    // The target is a declared Java type; a primitive, array, generic, `var`
    // or unresolved target is never a reference conversion this proof admits.
    // An unresolved target is retried by the scoping proof below.
    let target = resolve_type_node(
        java,
        token,
        packs.clone(),
        file,
        target_node,
        exact_source,
        &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
    )
    .ok();
    // A source declaration's own return type is the only safe source of
    // erasure evidence. `a2_resolve_source_invocation_type` rejects generic
    // methods, type parameters in scope and arrays; an external-only callee
    // returns `None`, so its substituted return type is never used.
    let source = match a2_resolve_source_invocation_type(
        java,
        token,
        packs.clone(),
        file,
        call,
        exact_source,
    ) {
        Some(Ok(source)) => Some(source),
        _ => None,
    };
    if let (Some(source), Some(target)) = (source, target)
        && matches!(
            source,
            JavaConversionType::Value(
                ResolvedConversionType::Declaration(_) | ResolvedConversionType::External { .. }
            )
        )
        && matches!(
            target,
            ResolvedConversionType::Declaration(_) | ResolvedConversionType::External { .. }
        )
    {
        // Two workspace declarations are proved by the workspace hierarchy:
        // the shared classifier only walks external model declarations, so a
        // subtype return stored into a workspace supertype target would stay
        // open.
        if let (
            JavaConversionType::Value(ResolvedConversionType::Declaration(source_unit)),
            ResolvedConversionType::Declaration(target_unit),
        ) = (&source, &target)
        {
            return workspace_reference_widening(analyzer, source_unit, target_unit);
        }
        let Ok(conversion) = classify_java_conversion_with_hierarchy(
            java,
            packs.as_deref(),
            source,
            JavaConversionType::Value(target),
        ) else {
            return false;
        };
        if !matches!(
            conversion.kind,
            ConversionKind::JavaIdentity | ConversionKind::JavaReferenceWidening
        ) {
            return false;
        }
        // A widening answer that still reports an incomplete hierarchy step is
        // not a complete proof; an identity answer carries no hierarchy at all.
        return !conversion
            .hierarchy
            .as_ref()
            .is_some_and(|hierarchy| !hierarchy.incomplete.is_empty());
    }
    // Without an external JDK surface both sides can be unresolvable. The
    // scoping proof still establishes identity for two unshadowed `java.lang`
    // names, and the erasure of a type variable for an `Object` target.
    crate::analyzer::java::call_conversion::source_invocation_return_matches_unresolved_java_lang_target(
        java,
        token,
        packs,
        file,
        call,
        exact_source,
        target_node,
        exact_source,
    )
}

fn invocation_runs_no_conversion_or_initialization(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
) -> bool {
    let Some(Ok((declaration, range))) =
        crate::analyzer::java::call_conversion::a2_source_invocation_declaration(
            java, token, file, source, call,
        )
    else {
        return false;
    };
    let Some(declaration_source) = java.indexed_source(declaration.source()) else {
        return false;
    };
    let Some(tree) =
        parse_tree_for_language(declaration.source(), Language::Java, &declaration_source)
    else {
        return false;
    };
    let Some(method) = parameter_owner_for_range(Language::Java, tree.root_node(), &range) else {
        return false;
    };
    if method.kind() != "method_declaration" || method.has_error() {
        return false;
    }
    let is_static = named_children(method)
        .into_iter()
        .find(|n| n.kind() == "modifiers")
        .is_some_and(|modifiers| {
            (0..modifiers.child_count())
                .any(|i| modifiers.child(i).is_some_and(|n| n.kind() == "static"))
        });
    let allowed = |operand: Node<'_>, receiver: bool| {
        let own_field = |field| {
            own_plain_field_operand(field, source).is_some_and(|declarator| {
                source_field_is_own(
                    java,
                    file,
                    source,
                    field,
                    declarator,
                    &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
                )
            })
        };
        call_operand_allowed(
            operand,
            |identifier| {
                lexical_argument_declaration(identifier, source).is_some()
                    || own_field(identifier)
                    || (receiver
                        && is_static
                        && source_receiver_is_type(java, token, file, source, identifier))
            },
            own_field,
            |nested| {
                let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(java);
                matches!(
                    a2_resolve_source_invocation_type(java, token, packs, file, nested, source),
                    Some(Ok(_))
                )
            },
        )
    };
    if call
        .child_by_field_name("object")
        .is_some_and(|receiver| !allowed(receiver, true))
    {
        return false;
    }
    if is_static {
        let enclosing_class = |mut node: Node<'_>| {
            while let Some(parent) = node.parent() {
                if matches!(
                    parent.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                ) {
                    return Some((parent.start_byte(), parent.end_byte()));
                }
                node = parent;
            }
            None
        };
        if declaration.source() != file
            || enclosing_class(method) != enclosing_class(call)
            || enclosing_class(method).is_none()
        {
            return false;
        }
    }
    let Some(parameters) =
        formal_parameter_slots_for_owner_with_nodes(Language::Java, method, &declaration_source)
    else {
        return false;
    };
    let parameters = parameters
        .into_iter()
        .filter(|(slot, _)| !slot.receiver)
        .map(|(_, node)| node)
        .collect::<Vec<_>>();
    if parameters
        .iter()
        .any(|p| !matches!(p.kind(), "formal_parameter" | "spread_parameter"))
    {
        return false;
    }
    let Some(arguments) =
        crate::analyzer::usages::get_definition::java::java_invocation_arguments(call)
    else {
        return false;
    };
    if arguments.iter().any(|argument| !allowed(*argument, false)) {
        return false;
    }
    let variadic = parameters
        .last()
        .is_some_and(|p| p.kind() == "spread_parameter");
    if (!variadic && arguments.len() != parameters.len())
        || (variadic && arguments.len() < parameters.len() - 1)
    {
        return false;
    }
    for (index, argument) in arguments.into_iter().enumerate() {
        let Some(last) = parameters.len().checked_sub(1) else {
            return false;
        };
        let Some(parameter) = parameters.get(index.min(last)) else {
            return false;
        };
        let Some(ty) = parameter.child_by_field_name("type").or_else(|| {
            brokk_bifrost_jvm::java::declarations::spread_parameter_type_node(*parameter)
        }) else {
            return false;
        };
        if matches!(
            ty.kind(),
            "integral_type" | "floating_point_type" | "boolean_type"
        ) && !primitive_argument(argument, source)
        {
            return false;
        }
    }
    true
}

fn primitive_argument(argument: Node<'_>, source: &str) -> bool {
    let argument = unwrap_parenthesized_expression(argument);
    if matches!(
        argument.kind(),
        "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            | "character_literal"
            | "true"
            | "false"
    ) {
        return true;
    }
    let Some(declaration) = lexical_argument_declaration(argument, source) else {
        return false;
    };
    let owner = if declaration.kind() == "variable_declarator" {
        if declaration.child_by_field_name("dimensions").is_some() {
            return false;
        }
        let Some(parent) = declaration
            .parent()
            .filter(|p| p.kind() == "local_variable_declaration")
        else {
            return false;
        };
        parent
    } else if declaration.kind() == "formal_parameter"
        && declaration.child_by_field_name("dimensions").is_none()
    {
        declaration
    } else {
        return false;
    };
    owner.child_by_field_name("type").is_some_and(|ty| {
        matches!(
            ty.kind(),
            "integral_type" | "floating_point_type" | "boolean_type"
        )
    })
}

fn lexical_argument_declaration<'tree>(argument: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if argument.kind() != "identifier" {
        return None;
    }
    let root = root_of(argument);
    let binding = resolve_lexical_binding(
        Language::Java,
        root,
        source,
        argument.start_byte(),
        argument.end_byte(),
        node_source_text(argument, source),
    )?;
    let binding = match binding {
        LexicalBindingResolution::Parameter(b) | LexicalBindingResolution::OtherLocal(b) => b,
    };
    if binding.name_range.start_byte >= argument.start_byte() {
        return None;
    }
    let declaration = root.named_descendant_for_byte_range(
        binding.declaration_range.start_byte,
        binding.declaration_range.end_byte,
    )?;
    let declaration = declaration
        .parent()
        .filter(|parent| {
            parent.kind() == "variable_declarator"
                && parent.child_by_field_name("name") == Some(declaration)
        })
        .unwrap_or(declaration);
    if enclosing_executable(argument).map(|n| n.id())
        != enclosing_executable(declaration).map(|n| n.id())
    {
        return None;
    }
    Some(declaration)
}

/// Whether `source` is `target` or an indexed workspace subtype of it.
///
/// Both declarations were resolved exactly and are non-generic, so erasure
/// cannot change the relation and a widening needs no caller-side `checkcast`.
/// An incomplete hierarchy answer proves nothing.
pub(super) fn workspace_reference_widening(
    analyzer: &dyn IAnalyzer,
    source: &CodeUnit,
    target: &CodeUnit,
) -> bool {
    if source == target {
        return true;
    }
    let Some(provider) = analyzer.type_hierarchy_provider() else {
        return false;
    };
    let cancellation = analyzer.active_query_cancellation();
    let mut visited = brokk_bifrost_core::hash::HashSet::default();
    let mut pending = std::collections::VecDeque::from([source.clone()]);
    while let Some(current) = pending.pop_front() {
        if cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            return false;
        }
        if !visited.insert(current.clone()) {
            continue;
        }
        // A parent walk that does not close is not a proof; the bound matches
        // the bounded hierarchy walks the conversion classifier uses.
        if visited.len() > 256 {
            return false;
        }
        let ancestors = provider.get_direct_ancestors(&current);
        if !ancestors.is_complete() {
            return false;
        }
        for ancestor in ancestors.edges {
            if &ancestor == target {
                return true;
            }
            pending.push_back(ancestor);
        }
    }
    false
}

/// The declared target type and the stored expression of one write.
///
/// Only the three shapes the lowering defers are accepted: a local
/// declarator initializer, an assignment to a lexical local, and a return
/// statement. Field and element stores keep their ordinary refusal.
pub(super) fn write_conversion<'tree>(
    write: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    match write.kind() {
        "variable_declarator" => {
            let declaration = write.parent()?;
            if declaration.kind() != "local_variable_declaration" {
                return None;
            }
            let target = declaration.child_by_field_name("type")?;
            let value = unwrap_parenthesized_expression(write.child_by_field_name("value")?);
            Some((target, value))
        }
        "assignment_expression" => {
            if write.child_by_field_name("operator")?.kind() != "=" {
                return None;
            }
            let left = unwrap_parenthesized_expression(write.child_by_field_name("left")?);
            if left.kind() != "identifier" {
                return None;
            }
            let root = root_of(write);
            let binding = resolve_lexical_binding(
                Language::Java,
                root,
                source,
                left.start_byte(),
                left.end_byte(),
                node_source_text(left, source),
            )?;
            let LexicalBindingResolution::OtherLocal(binding) = binding else {
                return None;
            };
            if binding.name_range.start_byte >= left.start_byte() {
                return None;
            }
            let declaration = root.named_descendant_for_byte_range(
                binding.declaration_range.start_byte,
                binding.declaration_range.end_byte,
            )?;
            if declaration.kind() != "variable_declarator"
                || declaration
                    .parent()
                    .is_none_or(|parent| parent.kind() != "local_variable_declaration")
            {
                return None;
            }
            if enclosing_executable(write)?.id() != enclosing_executable(declaration)?.id() {
                return None;
            }
            let declaration_parent = declaration.parent()?;
            let target = declaration_parent.child_by_field_name("type")?;
            let value = unwrap_parenthesized_expression(write.child_by_field_name("right")?);
            Some((target, value))
        }
        "return_statement" => {
            let value = unwrap_parenthesized_expression(write.named_child(0)?);
            let owner = enclosing_executable(write)?;
            // A constructor or lambda has no declared return type, and a
            // method with a trailing array dimension returns an array.
            if owner.kind() != "method_declaration"
                || owner.child_by_field_name("dimensions").is_some()
            {
                return None;
            }
            let target = owner.child_by_field_name("type")?;
            Some((target, value))
        }
        _ => None,
    }
}

/// The nearest enclosing executable declaration of `node`: a method, a
/// constructor, a lambda or a static initializer. A write and its declaration
/// must share one of these, so a capture or a nested class does not make one
/// stand for the other.
fn enclosing_executable(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if matches!(
            node.kind(),
            "method_declaration"
                | "constructor_declaration"
                | "lambda_expression"
                | "static_initializer"
        ) {
            return Some(node);
        }
        node = node.parent()?;
    }
}
