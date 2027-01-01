//! Scala structural spec for `query_code`.

use crate::scala::ambient_use::scala_declaration_ambient_use;
use crate::scala::declarations::{SCALA_ANONYMOUS_KIND, SCALA_ROOT_FILE_MARKER};
use brokk_bifrost_core::analyzer::model::AmbientUseRole;
use brokk_bifrost_core::analyzer::model::DECLARATION_ID_PREFIX;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{
    attach_argument_role_with_derived_name, attach_operator_role, attach_role_with_derived_name,
    attach_terminal_callee, chain_name_child, field_name_in_parent, first_named_child,
    nearest_ancestor,
};
use brokk_bifrost_core::analyzer::structural::callable::{
    CallKind, CallSiteContext, CallSiteFacts,
};
use brokk_bifrost_core::analyzer::structural::edges::{
    INVERSE_REFERENCE_EDGE_SUPPORT, ReferenceEdgeSupport,
};
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};
use brokk_bifrost_core::analyzer::structural::materialization::{
    DeclarationMaterializationSupport, NO_MATERIALIZATION_SUPPORT,
};
use brokk_bifrost_core::analyzer::structural::occurrences::{
    OccurrenceRole, OccurrenceRoleSupport,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingActivation, BindingKind, EnvironmentAxis, HoistingClass, ImportActivation,
    LexicalEnvironmentSupport,
};
use brokk_bifrost_core::analyzer::structural::routes::{
    CuratedExportSurface, IdentityRouteSupport, NO_IDENTITY_ROUTE_SUPPORT, RouteHopKind,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    LoopChildFrequency, RoleSink, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::OWNER_SCOPE_MARKER;
use brokk_bifrost_core::analyzer::tree_walk::non_comment_named_children;
use brokk_bifrost_core::analyzer::{Language, Range};
use tree_sitter::Node;

/// The left-nested qualified-name chains of the Scala grammar, paired with the
/// field that names each link's own segment.
///
/// Neither chain node carries grammar fields at all: `stable_identifier` is
/// `seq(choice(_identifier, stable_identifier), ".", _identifier)` and
/// `stable_type_identifier` ends in a `type_identifier`, so both spell their
/// own segment positionally as the last named child. `None` is what selects
/// that reading in `chain_name_child`; a field lookup would be false for every
/// child and would classify a whole qualified type as path segments (#1644).
const SCALA_PATH_CHAIN: &[(&str, Option<&str>)] = &[
    ("stable_identifier", None),
    ("stable_type_identifier", None),
];

/// The declaration heads whose `name` field is the declared symbol itself.
const SCALA_DECLARATION_HEADS: &[&str] = &[
    "class_definition",
    "object_definition",
    "trait_definition",
    "enum_definition",
    "package_object",
    "given_definition",
    "function_definition",
    "function_declaration",
    "type_definition",
    "val_declaration",
    "var_declaration",
    "simple_enum_case",
    "full_enum_case",
    "type_parameters",
    "covariant_type_parameter",
    "contravariant_type_parameter",
    "type_lambda",
];

/// The binding forms whose `name` field introduces a fresh local binding.
///
/// `binding` is a parenthesized lambda parameter (`(a: Int, b: Int) => ...`),
/// `context_bound` is the Scala 3 named context bound (`[T: Ord as ord]`).
const SCALA_BINDER_HEADS: &[&str] = &["parameter", "class_parameter", "binding", "context_bound"];

#[derive(Debug, Default)]
pub struct ScalaStructuralSpec;

pub static SCALA_STRUCTURAL_SPEC: ScalaStructuralSpec = ScalaStructuralSpec;

pub const SCALA_KIND_TABLE: &[(&str, NormalizedKind)] = &[
    ("comment", NormalizedKind::Comment),
    ("block_comment", NormalizedKind::Comment),
    ("call_expression", NormalizedKind::Call),
    ("infix_expression", NormalizedKind::Call),
    ("postfix_expression", NormalizedKind::Call),
    // `new T(args)` applies T's constructor, as Java's
    // `object_creation_expression` does (#1478, #9324).
    ("instance_expression", NormalizedKind::Call),
    ("field_expression", NormalizedKind::FieldAccess),
    ("function_definition", NormalizedKind::Function),
    ("function_declaration", NormalizedKind::Function),
    // A `given` is a definition with its own parameter clauses and its own
    // body, so it scopes the parameters written in it exactly as a `def`
    // does. Without it the given's parameters sat directly in the enclosing
    // template's scope and the shared class-scope rule excluded them as
    // members (#2925). `refine_kind` turns a given written in a template into
    // a method, which is what a given member is.
    ("given_definition", NormalizedKind::Function),
    ("lambda_expression", NormalizedKind::Lambda),
    ("class_definition", NormalizedKind::Class),
    ("object_definition", NormalizedKind::Class),
    ("trait_definition", NormalizedKind::Class),
    ("enum_definition", NormalizedKind::Class),
    // A package object is an object whose members the package reaches bare.
    // As a class-kind fact it is a scope, so its members are members rather
    // than file-scope locals (#1597).
    ("package_object", NormalizedKind::Class),
    // A `type` alias declares a type, so its fact is a type-namespace
    // declaration and its name inherits `Namespace::Type` through
    // `declared_fact_kind`. Absent from the table, the alias name had no
    // declaring fact at all and landed in the value namespace (#2878).
    ("type_definition", NormalizedKind::Class),
    // The statement lists that form lexical scopes of their own (#1597). A
    // braced `block` and a Scala 3 `indented_block` are the same construct in
    // two spellings. A `case_clause` scopes its pattern binders: without it, a
    // binder inside a member initializer's `match` would sit directly in the
    // class scope and be mistaken for a member. A `template_body` is
    // deliberately absent: what it holds are members, and the class-kind fact
    // around it is the scope that says so.
    ("block", NormalizedKind::Block),
    ("indented_block", NormalizedKind::Block),
    ("case_clause", NormalizedKind::Block),
    // An `extension` group has no name of its own: it is a definition list
    // that scopes the extension parameter over every method written in it,
    // which is the block kind's own description. As with a `case_clause`,
    // without the fact the extension parameter sat in the enclosing template's
    // scope and read as a member (#2925).
    ("extension_definition", NormalizedKind::Block),
    ("val_declaration", NormalizedKind::Declaration),
    ("var_declaration", NormalizedKind::Declaration),
    ("val_definition", NormalizedKind::Assignment),
    ("var_definition", NormalizedKind::Assignment),
    ("assignment_expression", NormalizedKind::Assignment),
    ("import_declaration", NormalizedKind::Import),
    ("annotation", NormalizedKind::Decorator),
    ("identifier", NormalizedKind::Identifier),
    ("operator_identifier", NormalizedKind::Identifier),
    ("type_identifier", NormalizedKind::Identifier),
    ("stable_type_identifier", NormalizedKind::Identifier),
    ("string", NormalizedKind::StringLiteral),
    (
        "interpolated_string_expression",
        NormalizedKind::StringLiteral,
    ),
    ("character_literal", NormalizedKind::StringLiteral),
    ("prefix_expression", NormalizedKind::NumericLiteral),
    ("integer_literal", NormalizedKind::NumericLiteral),
    ("floating_point_literal", NormalizedKind::NumericLiteral),
    ("boolean_literal", NormalizedKind::BooleanLiteral),
    ("null_literal", NormalizedKind::NullLiteral),
    ("return_expression", NormalizedKind::Return),
    ("throw_expression", NormalizedKind::Throw),
    ("catch_clause", NormalizedKind::Catch),
    ("if_expression", NormalizedKind::If),
    ("for_expression", NormalizedKind::ForLoop),
    ("while_expression", NormalizedKind::WhileLoop),
    ("do_while_expression", NormalizedKind::WhileLoop),
];

use brokk_bifrost_core::analyzer::tree_walk::{
    expression_target_node, last_named_child, single_named_child_matching,
};

pub fn expression_name_node<'tree>(expression: Node<'tree>) -> Option<Node<'tree>> {
    let mut current = expression_target_node(expression);
    loop {
        match current.kind() {
            "identifier" | "operator_identifier" | "type_identifier" => return Some(current),
            "stable_type_identifier" => current = last_named_child(current)?,
            "call_expression" => current = current.child_by_field_name("function")?,
            "generic_function" => current = current.child_by_field_name("function")?,
            "field_expression" => current = current.child_by_field_name("field")?,
            "assignment_expression" => current = current.child_by_field_name("left")?,
            "binding" => current = current.child_by_field_name("name")?,
            _ => return None,
        }
    }
}

/// The applied method of a postfix application (`rows toList`).
///
/// The grammar spells neither operand of a `postfix_expression` in a field, so
/// the method is read positionally: it is the last identifier of the
/// expression, and everything before it is the receiver.
pub(super) fn postfix_operator_node(node: Node<'_>) -> Option<Node<'_>> {
    (0..node.named_child_count())
        .filter_map(|index| node.named_child(index))
        .rfind(|child| matches!(child.kind(), "identifier" | "operator_identifier"))
}

/// The method named by a Scala call, including infix and postfix syntax.
pub fn scala_call_function_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "infix_expression" => node.child_by_field_name("operator"),
        "postfix_expression" => postfix_operator_node(node),
        "instance_expression" => constructed_type_node(node),
        _ => node
            .child_by_field_name("function")
            .map(expression_target_node),
    }
}

/// The member leaf of a selection that Scala applies exactly when the member
/// resolves to a method (`entry.getName`, `"a+".r`, `Process(cmd).!`).
///
/// Uniform access means a selection written without arguments calls a
/// parameterless method and reads a `val` or a Java field, so this names only
/// the syntactic candidate: a `field_expression` that no enclosing call,
/// generic application or assignment already consumes as its callee or
/// target. Whether it is a call is the resolved declaration's answer.
pub fn scala_selection_application_member(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "field_expression" {
        return None;
    }
    let member = node.child_by_field_name("field")?;
    if !matches!(member.kind(), "identifier" | "operator_identifier") {
        return None;
    }
    let mut written = node;
    while let Some(parent) = written.parent()
        && parent.kind() == "parenthesized_expression"
    {
        written = parent;
    }
    let consumed_by = |parent: Node<'_>, field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|child| child.id() == written.id())
    };
    let consumed = written.parent().is_some_and(|parent| match parent.kind() {
        "call_expression" | "generic_function" => consumed_by(parent, "function"),
        "assignment_expression" => consumed_by(parent, "left"),
        _ => false,
    });
    (!consumed).then_some(member)
}

/// The constructed type of `new T(args)`: its one type child, read through
/// its type arguments (`new Box[Int](1)` constructs `Box`). An anonymous
/// `new T { ... }` has its template body beside it.
fn constructed_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let written = node.named_children(&mut cursor).find(|child| {
        !matches!(
            child.kind(),
            "arguments" | "template_body" | "early_defs" | "end_marker"
        )
    })?;
    Some(if written.kind() == "generic_type" {
        written.child_by_field_name("type")?
    } else {
        written
    })
}

pub fn callable_target_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = expression_target_node(node);
    while current.kind() == "generic_function" {
        current = current
            .child_by_field_name("function")
            .map(expression_target_node)?;
    }
    Some(current)
}

fn is_numeric_literal_node(node: Node<'_>) -> bool {
    matches!(node.kind(), "integer_literal" | "floating_point_literal")
}

fn prefix_argument(node: Node<'_>) -> Option<Node<'_>> {
    last_named_child(node).map(expression_target_node)
}

pub(super) fn is_signed_numeric_prefix(node: Node<'_>) -> bool {
    if node.kind() != "prefix_expression" {
        return false;
    }
    let operator = (0..node.child_count())
        .filter_map(|index| node.child(index))
        .find(|child| !child.is_named() && matches!(child.kind(), "+" | "-"))
        .map(|child| child.kind());
    brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_operand(
        prefix_argument(node),
        operator,
        is_numeric_literal_node,
    )
}

fn is_inside_signed_numeric_wrapper(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    is_signed_numeric_prefix(parent)
}

pub(super) fn is_named_argument_assignment(node: Node<'_>) -> bool {
    node.kind() == "assignment_expression"
        && node
            .parent()
            .is_some_and(|parent| parent.kind() == "arguments")
}

fn attach_argument_roles(sink: &mut RoleSink<'_>, arguments: Node<'_>) {
    match arguments.kind() {
        "arguments" => {
            brokk_bifrost_core::analyzer::structural::adapter_helpers::for_each_argument(
                arguments,
                |argument| {
                    if !sink.should_continue() {
                        return false;
                    }
                    if argument.is_extra() {
                        return true;
                    }
                    let argument = expression_target_node(argument);
                    if let Some((keyword, value)) = named_argument_parts(argument) {
                        sink.kwarg(keyword, value);
                    } else {
                        attach_argument_role_with_derived_name(
                            sink,
                            argument,
                            expression_name_node,
                        );
                    }
                    true
                },
            );
        }
        "block" | "case_block" => {
            let argument = single_named_child_matching(arguments, |_| true)
                .map(expression_target_node)
                .unwrap_or(arguments);
            attach_role_with_derived_name(sink, Role::Arg, argument, expression_name_node);
        }
        "colon_argument" => {
            if let Some(argument) = last_named_child(arguments).map(expression_target_node) {
                let argument = single_named_child_matching(argument, |_| true)
                    .map(expression_target_node)
                    .unwrap_or(argument);
                attach_role_with_derived_name(sink, Role::Arg, argument, expression_name_node);
            }
        }
        _ => {}
    }
}

/// The keyword name node and the value node of a Scala named argument.
///
/// Scala spells `f(name = value)` as an `assignment_expression` whose `left`
/// names a parameter of the callee, so every consumer that must separate the
/// label from the passed value reads the same two fields here. The caller
/// establishes that the assignment really sits in an invocation's argument
/// list; see `is_scala_named_argument_assignment`.
pub fn named_argument_parts(argument: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if argument.kind() != "assignment_expression" {
        return None;
    }
    let keyword = argument
        .child_by_field_name("left")
        .map(expression_target_node)?;
    if !matches!(keyword.kind(), "identifier" | "operator_identifier") {
        return None;
    }
    let value = argument
        .child_by_field_name("right")
        .map(expression_target_node)?;
    Some((keyword, value))
}

fn pattern_name_node<'tree>(pattern: Node<'tree>) -> Option<Node<'tree>> {
    let current = expression_target_node(pattern);
    match current.kind() {
        "identifier" | "operator_identifier" => Some(current),
        "identifiers" => first_named_child(current),
        "binding" => current.child_by_field_name("name"),
        _ => expression_name_node(current).or_else(|| first_named_child(current)),
    }
}

/// Collect every bound identifier introduced by a Scala `val`/`var` binding
/// pattern or declaration name list in source order, excluding wildcards,
/// extractor/type heads, infix operators, named-pattern field labels, and
/// stable-identifier constant matches inside compound patterns.
fn scala_pattern_binding_names<'tree>(
    root: Node<'tree>,
    source: &str,
    allow_uppercase_top: bool,
) -> Vec<Node<'tree>> {
    let mut seen_names = Vec::<&str>::new();
    let mut names = Vec::new();
    let mut stack = vec![(expression_target_node(root), allow_uppercase_top)];
    while let Some((current, allow_uppercase)) = stack.pop() {
        let current = expression_target_node(current);
        match current.kind() {
            "identifier" | "operator_identifier" => {
                if let Ok(text) = current.utf8_text(source.as_bytes()) {
                    let text = text.trim();
                    let is_variable_pattern = allow_uppercase
                        || text
                            .chars()
                            .next()
                            .is_none_or(|first| !first.is_uppercase() && first != '`');
                    if !text.is_empty()
                        && text != "_"
                        && is_variable_pattern
                        && !seen_names.contains(&text)
                    {
                        seen_names.push(text);
                        names.push(current);
                    }
                }
            }
            "identifiers" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current.named_children(&mut cursor).collect();
                children.reverse();
                for child in children {
                    stack.push((child, allow_uppercase));
                }
            }
            "binding" => {
                if let Some(name) = current.child_by_field_name("name") {
                    stack.push((name, true));
                }
            }
            "typed_pattern" | "repeat_pattern" => {
                if let Some(pattern) = current.child_by_field_name("pattern") {
                    stack.push((pattern, false));
                }
            }
            "capture_pattern" => {
                if let Some(pattern) = current.child_by_field_name("pattern") {
                    stack.push((pattern, false));
                }
                if let Some(name) = current.child_by_field_name("name") {
                    stack.push((name, true));
                }
            }
            "case_class_pattern" => {
                let mut cursor = current.walk();
                let mut patterns: Vec<_> = current
                    .children_by_field_name("pattern", &mut cursor)
                    .collect();
                patterns.reverse();
                for pattern in patterns {
                    stack.push((pattern, false));
                }
            }
            "infix_pattern" => {
                if let Some(right) = current.child_by_field_name("right") {
                    stack.push((right, false));
                }
                if let Some(left) = current.child_by_field_name("left") {
                    stack.push((left, false));
                }
            }
            "named_pattern" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current.named_children(&mut cursor).skip(1).collect();
                children.reverse();
                for child in children {
                    stack.push((child, false));
                }
            }
            "tuple_pattern" | "alternative_pattern" | "named_tuple_pattern" => {
                let mut cursor = current.walk();
                let mut children: Vec<_> = current.named_children(&mut cursor).collect();
                children.reverse();
                for child in children {
                    stack.push((child, false));
                }
            }
            _ => {}
        }
    }
    names
}

/// Binding names of a Scala val/var declaration or definition, in source order.
pub fn scala_declaration_binding_names<'tree>(node: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    match node.kind() {
        "val_declaration" | "var_declaration" => {
            let mut cursor = node.walk();
            node.children_by_field_name("name", &mut cursor)
                .flat_map(|name| scala_pattern_binding_names(name, source, true))
                .collect()
        }
        "val_definition" | "var_definition" => {
            let mut cursor = node.walk();
            node.children_by_field_name("pattern", &mut cursor)
                .flat_map(|pattern| scala_pattern_binding_names(pattern, source, true))
                .collect()
        }
        _ => node.child_by_field_name("name").into_iter().collect(),
    }
}

fn attach_decorators(sink: &mut RoleSink<'_>, declaration: Node<'_>) {
    for index in 0..declaration.named_child_count() {
        let Some(child) = declaration.named_child(index) else {
            continue;
        };
        if child.kind() == "annotation" {
            attach_role_with_derived_name(sink, Role::Decorator, child, expression_name_node);
        }
    }
}

#[doc(hidden)]
pub fn is_case_class(node: Node<'_>) -> bool {
    node.kind() == "class_definition"
        && (0..node.child_count())
            .filter_map(|index| node.child(index))
            .any(|child| !child.is_named() && child.kind() == "case")
}

fn attach_class_parameters(sink: &mut RoleSink<'_>, declaration: Node<'_>) {
    let mut cursor = declaration.walk();
    for parameters in declaration.children_by_field_name("class_parameters", &mut cursor) {
        for index in 0..parameters.named_child_count() {
            let Some(parameter) = parameters.named_child(index) else {
                continue;
            };
            if parameter.kind() != "class_parameter" {
                continue;
            }
            if let Some(name) = parameter.child_by_field_name("name") {
                sink.role_named(Role::Arg, parameter, name);
            }
        }
    }
}

fn annotation_name(node: Node<'_>) -> Option<Node<'_>> {
    for index in 0..node.named_child_count() {
        let child = node.named_child(index)?;
        if child.kind() == "arguments" {
            continue;
        }
        return expression_name_node(child).or(Some(child));
    }
    None
}

fn path_field_nodes(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.children_by_field_name("path", &mut cursor)
        .filter(|child| matches!(child.kind(), "identifier" | "operator_identifier"))
        .collect()
}

fn attach_path_module(sink: &mut RoleSink<'_>, target: Node<'_>, path: &[Node<'_>]) {
    let Some(last) = path.last().copied() else {
        return;
    };
    if path.len() > 1 {
        sink.role_named_between_nodes(Role::Module, target, path[0], last);
    } else {
        sink.role_named(Role::Module, target, last);
    }
}

fn attach_selector_module(sink: &mut RoleSink<'_>, selector: Node<'_>) {
    match selector.kind() {
        "identifier" | "operator_identifier" => {
            sink.role_named(Role::Module, selector, selector);
        }
        "as_renamed_identifier" | "arrow_renamed_identifier" => {
            let Some(alias) = selector.child_by_field_name("alias") else {
                return;
            };
            if alias.kind() != "wildcard" {
                sink.role_named(Role::Module, selector, alias);
            }
        }
        _ => {}
    }
}

/// Whether an import or export names what it brings in with a selector list, a
/// rename, or a wildcard rather than with the tail of its `path`.
///
/// Both the module-role edges and occurrence classification need the same
/// answer: with a selector present every `path` child is a scope segment, and
/// without one the last `path` child is the imported name itself.
fn has_namespace_selectors(node: Node<'_>) -> bool {
    (0..node.named_child_count())
        .filter_map(|index| node.named_child(index))
        .any(|child| {
            matches!(
                child.kind(),
                "namespace_selectors"
                    | "namespace_wildcard"
                    | "as_renamed_identifier"
                    | "arrow_renamed_identifier"
            )
        })
}

fn attach_import_modules(sink: &mut RoleSink<'_>, node: Node<'_>) {
    for index in 0..node.named_child_count() {
        let Some(child) = node.named_child(index) else {
            continue;
        };
        match child.kind() {
            "namespace_selectors" => {
                for selector_index in 0..child.named_child_count() {
                    if let Some(selector) = child.named_child(selector_index) {
                        attach_selector_module(sink, selector);
                    }
                }
            }
            "as_renamed_identifier" | "arrow_renamed_identifier" => {
                attach_selector_module(sink, child)
            }
            _ => {}
        }
    }
    if !has_namespace_selectors(node) {
        attach_path_module(sink, node, &path_field_nodes(node));
    }
}

static SCALA_OCCURRENCE_ROLE_SUPPORT: OccurrenceRoleSupport = OccurrenceRoleSupport::NONE
    .supported(OccurrenceRole::DeclarationName)
    .supported(OccurrenceRole::Binder)
    .supported(OccurrenceRole::LabelOrKey)
    .supported(OccurrenceRole::TypeOperand)
    .supported(OccurrenceRole::PathSegment)
    .supported(OccurrenceRole::ImportAlias)
    .supported(OccurrenceRole::ImportTarget)
    .supported(OccurrenceRole::ReceiverPosition)
    .supported(OccurrenceRole::MemberPosition)
    .supported(OccurrenceRole::PatternPosition)
    .supported(OccurrenceRole::ValueReference);

/// What a pattern slot does with the token that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatternSlot {
    /// A bare identifier here introduces a fresh binding.
    Binds,
    /// The slot names something declared elsewhere: an extractor, an infix
    /// extractor's operator, or a matched constant.
    Matches,
}

/// The pattern slot `anchor` occupies in `parent`, or `None` when `parent` is
/// not a pattern position at all.
///
/// Scala spells a pattern with the same node kinds as an expression, so the
/// slot determines whether a name can bind; the caller distinguishes variable
/// patterns from stable identifiers and qualified chains.
fn scala_pattern_slot(parent: Node<'_>, anchor: Node<'_>) -> Option<PatternSlot> {
    let field = field_name_in_parent(parent, anchor);
    match parent.kind() {
        "case_clause" | "catch_clause" | "val_definition" | "var_definition" | "typed_pattern"
        | "repeat_pattern"
            if field == Some("pattern") =>
        {
            Some(PatternSlot::Binds)
        }
        // `case whole @ Some(inner)` binds through both of its fields.
        "capture_pattern" => Some(PatternSlot::Binds),
        // `val a, b = 1` and the tuple, alternative and named pattern forms
        // hold their sub-patterns positionally.
        "identifiers"
        | "tuple_pattern"
        | "alternative_pattern"
        | "named_pattern"
        | "named_tuple_pattern" => Some(PatternSlot::Binds),
        // `case Widget(a, b)`: the `type` field names the extractor.
        "case_class_pattern" => Some(match field {
            Some("type") => PatternSlot::Matches,
            _ => PatternSlot::Binds,
        }),
        // `case a :: rest`: the operator names the infix extractor.
        "infix_pattern" => Some(match field {
            Some("operator") => PatternSlot::Matches,
            _ => PatternSlot::Binds,
        }),
        // A `for` enumerator has no fields at all; its grammar rule is
        // `_pattern ("<-" | "=") expression guard?`, so the pattern is
        // positionally the first named child.
        "enumerator" if first_named_child(parent).map(|first| first.id()) == Some(anchor.id()) => {
            Some(PatternSlot::Binds)
        }
        _ => None,
    }
}

/// Preserve backquoted pattern references until native name identity is fixed (#18786).
pub fn scala_binder_is_backquoted_pattern(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    !matches!(parent.kind(), "val_definition" | "var_definition")
        && node.grammar_name() == "_backquoted_id"
        && scala_pattern_slot(parent, node) == Some(PatternSlot::Binds)
}

/// Classify one Scala identifier token by its AST position.
///
/// `operator_identifier` is classified alongside `identifier` and
/// `type_identifier` because it is a name token of the same standing in this
/// grammar: `def +(other: Int)` declares a method with it and `case a :: rest`
/// matches an extractor with it, and leaving it out would silently drop those
/// occurrences.
///
/// Compound `stable_identifier`/`stable_type_identifier` nodes are *not*
/// classified: an occurrence is a token, so the chain contributes its segments
/// (`PathSegment`) and its tail (the role the whole chain plays in context),
/// never a third row spanning both.
pub fn scala_occurrence_role(node: Node<'_>, source: &str) -> Option<OccurrenceRole> {
    if !matches!(
        node.kind(),
        "identifier" | "operator_identifier" | "type_identifier"
    ) {
        return None;
    }

    // Climb out of any qualified-name chain this token terminates. A token in
    // a scope position is a path segment however deep the chain runs; which
    // child spells the chain node's own segment comes from `SCALA_PATH_CHAIN`.
    if crate::type_parameters::is_name(node, brokk_bifrost_core::analyzer::Language::Scala) {
        return Some(OccurrenceRole::DeclarationName);
    }

    let mut anchor = node;
    let mut parent = anchor.parent()?;
    while let Some(&(_, name_field)) = SCALA_PATH_CHAIN
        .iter()
        .find(|(kind, _)| *kind == parent.kind())
    {
        if chain_name_child(parent, name_field).map(|name| name.id()) != Some(anchor.id()) {
            return Some(OccurrenceRole::PathSegment);
        }
        anchor = parent;
        parent = anchor.parent()?;
    }
    let chain_tail = anchor.id() != node.id();

    if let Some(slot) = scala_pattern_slot(parent, anchor) {
        // A chain in a binding slot still matches something declared
        // elsewhere: `case Colors.Red =>` names a constant where
        // `case other =>` introduces a binding.
        let declaration_name = matches!(parent.kind(), "val_definition" | "var_definition")
            || (parent.kind() == "identifiers"
                && parent.parent().is_some_and(|owner| {
                    matches!(owner.kind(), "val_definition" | "var_definition")
                }));
        // The first child of a named pattern is its label, not a pattern.
        // Preserve its existing classification independently of its spelling.
        let named_pattern_label = parent.kind() == "named_pattern"
            && first_named_child(parent).is_some_and(|first| first.id() == anchor.id());
        return Some(
            if slot == PatternSlot::Binds
                && !chain_tail
                && (declaration_name
                    || named_pattern_label
                    // Backquoted lookup identity remains unresolved (#18786).
                    || node.grammar_name() == "_backquoted_id"
                    || crate::scala::graph::syntax::is_scala_variable_pattern_name(node, source))
            {
                OccurrenceRole::Binder
            } else {
                OccurrenceRole::PatternPosition
            },
        );
    }

    let field = field_name_in_parent(parent, anchor);
    let parent_kind = parent.kind();
    let role = match parent_kind {
        // `package app.model` declares `model` inside `app`; the leading
        // segments are its scope, exactly as a Java package clause's are.
        "package_identifier" => {
            if last_named_child(parent).map(|last| last.id()) == Some(anchor.id()) {
                OccurrenceRole::DeclarationName
            } else {
                OccurrenceRole::PathSegment
            }
        }
        // `import a.b.C` names its target with the last `path` child. With a
        // selector list, a rename or a wildcard the target is spelled in the
        // selector instead and every path child is a scope segment. `export`
        // has the identical shape.
        "import_declaration" | "export_declaration" => {
            if !has_namespace_selectors(parent)
                && path_field_nodes(parent).last().map(|last| last.id()) == Some(anchor.id())
            {
                OccurrenceRole::ImportTarget
            } else {
                OccurrenceRole::PathSegment
            }
        }
        "namespace_selectors" => OccurrenceRole::ImportTarget,
        "as_renamed_identifier" | "arrow_renamed_identifier" => match field {
            Some("alias") => OccurrenceRole::ImportAlias,
            _ => OccurrenceRole::ImportTarget,
        },
        "field_expression" => match field {
            Some("field") => OccurrenceRole::MemberPosition,
            Some("value") => OccurrenceRole::ReceiverPosition,
            _ => OccurrenceRole::ValueReference,
        },
        // `a + b` applies `+` to `a`, so the operator is the member and the
        // left operand the receiver; the right operand is an argument. A
        // `:`-ending operator is a member of its right operand instead.
        "infix_expression" => match field {
            Some("operator") => OccurrenceRole::MemberPosition,
            _ if crate::scala::graph::syntax::infix_receiver_and_argument(source, parent)
                .is_some_and(|(receiver, _)| receiver.id() == anchor.id()) =>
            {
                OccurrenceRole::ReceiverPosition
            }
            _ => OccurrenceRole::ValueReference,
        },
        "postfix_expression" => {
            if postfix_operator_node(parent).map(|operator| operator.id()) == Some(anchor.id()) {
                OccurrenceRole::MemberPosition
            } else {
                OccurrenceRole::ReceiverPosition
            }
        }
        // A named argument is an `assignment_expression` inside `arguments`,
        // which is also why `should_extract` keeps it from becoming an
        // assignment fact.
        "assignment_expression"
            if field == Some("left") && is_named_argument_assignment(parent) =>
        {
            OccurrenceRole::LabelOrKey
        }
        "named_type_argument" if field == Some("name") => OccurrenceRole::LabelOrKey,
        // `xs.map(item => item.trim)` binds its single parameter directly in
        // the lambda's `parameters` field; a parenthesized list binds through
        // `bindings`, whose `binding` children are in SCALA_BINDER_HEADS.
        "lambda_expression" if field == Some("parameters") => OccurrenceRole::Binder,
        _ if field == Some("name") && SCALA_DECLARATION_HEADS.contains(&parent_kind) => {
            OccurrenceRole::DeclarationName
        }
        _ if field == Some("name") && SCALA_BINDER_HEADS.contains(&parent_kind) => {
            OccurrenceRole::Binder
        }
        // Every remaining `type_identifier` position is a type operand
        // (extends and with clauses, type arguments, bounds, ascriptions,
        // annotations, `new` targets); every remaining identifier is a read.
        _ if node.kind() == "type_identifier" => OccurrenceRole::TypeOperand,
        _ => OccurrenceRole::ValueReference,
    };
    Some(role)
}

/// The binding one Scala binder token introduces, and the interval it is in
/// effect over.
///
/// Scala has four shapes and they differ only in that interval:
///
/// - A parameter -- method, class, given or lambda -- is in effect over all
///   subsequent parameter clauses, the return type and the body, but not its
///   own clause or type (SLS 2.13 4.6, 5.3). It is therefore `SourceOrder`
///   from the end of its own clause to the end of the callable. Starting after
///   the clause is what keeps `def f(other: other.Utility.type)` reading the
///   `other` package rather than the parameter being declared.
/// - A `val`/`var` local is in effect from the end of its definition to the
///   end of its scope (`SourceOrder`), which is why a read above it reaches
///   nothing. A `val`/`var` written directly in a template body, an enum body,
///   a braced package or at the top level of a Scala 3 file is a member, and
///   Scala members are visible before their definition, so it is `ScopeWide`
///   over its scope instead. (Inside a class the environment layer then
///   excludes it as a member; at file level it is the file's binding.)
/// - A pattern binder is in effect from the end of the pattern to the end of
///   its `case` clause (`DeclaredHead`), which is a named sub-range of the
///   declaring scope rather than a suffix of it. The guard is inside that
///   range because `case x if x > 0 =>` reads the binder in it. A `catch`
///   binder is the same shape and gets the same answer: Scala's catch is a
///   pattern match, and its braced form nests the case clause in a
///   `case_block` while Scala 3's braceless `try x catch case e: E => e`
///   inlines the same case pattern into the `catch_clause` itself.
/// - A `for` binder -- a generator or a `=` definition -- is in effect from
///   the end of the enumerator's own right-hand side to the end of the whole
///   `for` expression, so it covers its own guard, the remaining enumerators
///   and the yield or body, and not the expression it is generated from.
fn scala_binding_activation(binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
    let form = nearest_ancestor(binder, |kind| {
        matches!(
            kind,
            "parameter"
                | "class_parameter"
                | "binding"
                | "context_bound"
                | "lambda_expression"
                | "val_definition"
                | "var_definition"
                | "case_clause"
                | "catch_clause"
                | "enumerator"
        )
    })?;
    match form.kind() {
        // A named context bound (`[T: Ord as ord]`) is a given parameter of
        // the callable that declares the type parameter, so it binds the way
        // a value parameter does.
        "context_bound" => Some(BindingActivation {
            kind: BindingKind::Parameter,
            hoisting: HoistingClass::ScopeWide,
            activation: scope,
        }),
        // A value parameter's own clause is the `parameters`, `class_parameters`
        // or `bindings` node that directly contains it. Curried definitions
        // have one such node per clause, so the end of this one is exactly the
        // point where the parameter enters scope.
        "parameter" | "class_parameter" | "binding" => {
            // Parser recovery can place a binder under an ERROR node instead
            // of its clause. Leave the activation unknown so callers report an
            // incomplete lexical environment rather than panicking.
            let clause = form.parent().filter(|clause| {
                matches!(
                    clause.kind(),
                    "parameters" | "class_parameters" | "bindings" | "given_conditional"
                )
            })?;
            Some(BindingActivation {
                kind: BindingKind::Parameter,
                hoisting: HoistingClass::SourceOrder,
                activation: Range {
                    start_byte: clause.end_byte(),
                    end_byte: scope.end_byte,
                    start_line: clause.end_position().row + 1,
                    end_line: scope.end_line,
                },
            })
        }
        // An unparenthesized single lambda parameter is itself the clause.
        "lambda_expression" => Some(BindingActivation {
            kind: BindingKind::Parameter,
            hoisting: HoistingClass::SourceOrder,
            activation: Range {
                start_byte: binder.end_byte(),
                end_byte: scope.end_byte,
                start_line: binder.end_position().row + 1,
                end_line: scope.end_line,
            },
        }),
        "case_clause" | "catch_clause" => {
            let pattern = form.child_by_field_name("pattern")?;
            Some(BindingActivation {
                kind: BindingKind::PatternBinder,
                hoisting: HoistingClass::DeclaredHead,
                activation: Range {
                    start_byte: pattern.end_byte(),
                    end_byte: form.end_byte(),
                    start_line: pattern.end_position().row + 1,
                    end_line: form.end_position().row + 1,
                },
            })
        }
        "enumerator" => {
            let generated_from = non_comment_named_children(form).nth(1)?;
            let for_expression = nearest_ancestor(form, |kind| kind == "for_expression")?;
            Some(BindingActivation {
                kind: BindingKind::LoopVariable,
                hoisting: HoistingClass::DeclaredHead,
                activation: Range {
                    start_byte: generated_from.end_byte(),
                    end_byte: for_expression.end_byte(),
                    start_line: generated_from.end_position().row + 1,
                    end_line: for_expression.end_position().row + 1,
                },
            })
        }
        _ => {
            debug_assert!(matches!(form.kind(), "val_definition" | "var_definition"));
            if form.parent().is_some_and(is_member_body) {
                return Some(BindingActivation {
                    kind: BindingKind::Local,
                    hoisting: HoistingClass::ScopeWide,
                    activation: scope,
                });
            }
            Some(BindingActivation {
                kind: BindingKind::Local,
                hoisting: HoistingClass::SourceOrder,
                activation: Range {
                    start_byte: form.end_byte(),
                    end_byte: scope.end_byte,
                    start_line: form.end_position().row + 1,
                    end_line: scope.end_line,
                },
            })
        }
    }
}

/// Whether a definition is written in a class-like template body, which is
/// what makes a `def` a method rather than a free function.
///
/// The nearest enclosing fact answers this for a definition written directly
/// in a template, which is what `refine_kind` reads first. An `extension`
/// group is a lexical scope of its own (#2925), so it is the nearest fact
/// around its methods while those methods are still members of the template
/// the group is written in; the group is transparent here for exactly that
/// reason. Anything else ends the walk: a `def` inside a block is a local
/// function whatever encloses the block.
fn is_template_member(node: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        match ancestor.kind() {
            "extension_definition" => current = ancestor.parent(),
            "template_body" | "with_template_body" | "enum_body" => return true,
            _ => return false,
        }
    }
    false
}

/// The interval a Scala `import` puts its local name in effect over.
///
/// Scala's `import` is a statement, not a header: the names it introduces are
/// in effect from the import clause to the end of the statement sequence it is
/// written in. That sequence is a `block` or an `indented_block`, which is
/// exactly the block-kind scope the derivation layer hands over here, so a
/// block-local import is `SourceOrder` from the end of its own declaration.
/// Every other scope an import can be written in -- the file, a package
/// clause, a template body -- holds definitions whose order does not decide
/// visibility, so the import stays scope-wide there (#2925).
fn scala_import_binder_activation(
    declaration: Range,
    scope: Range,
    scope_kind: Option<NormalizedKind>,
) -> ImportActivation {
    if scope_kind == Some(NormalizedKind::Block) {
        ImportActivation::from_declaration(declaration, scope)
    } else {
        ImportActivation::scope_wide(scope)
    }
}

/// Whether a node holds members rather than statements: the body of a class,
/// object, trait, enum, given or package object, a braced package's body, or
/// the top level of a Scala 3 file. A definition written directly in one of
/// these is visible throughout it, whatever its position.
fn is_member_body(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "template_body" | "with_template_body" | "enum_body" | "compilation_unit"
    )
}

/// Scala derives every environment axis this producer owns: its scope tree
/// comes from the class-kind, callable, loop, catch and block facts in
/// `SCALA_KIND_TABLE`; every binder it classifies states an interval through
/// `scala_binding_activation`; its imports always carry a parser-derived
/// structured path, so every import binder names its target; and it spells its
/// package. The two candidate axes stay unsupported: the resolver records no
/// considered set for Scala. `scala_filter_callable_units` reports per-candidate
/// callable applicability (#1478 M3).
static SCALA_LEXICAL_ENVIRONMENT_SUPPORT: LexicalEnvironmentSupport =
    LexicalEnvironmentSupport::NONE
        .supported(EnvironmentAxis::Scopes)
        .supported(EnvironmentAxis::BindingIntervals)
        .supported(EnvironmentAxis::ImportBinders)
        .supported(EnvironmentAxis::PackageClause)
        .supported(EnvironmentAxis::CallableApplicability);

impl StructuralSpec for ScalaStructuralSpec {
    /// Names Scala resolves or declares without a source token naming them
    /// (#21856): the case-class and companion members, the `$`-suffixed module
    /// form, and anonymous owners (`$file$<digest>$anon$0`).
    fn is_synthesized_name(&self, terminal: &str) -> bool {
        matches!(terminal, "apply" | "unapply" | "unapplySeq" | "copy")
            || terminal.ends_with('$')
            || (terminal.contains('$')
                && terminal.split('$').any(|part| {
                    [
                        SCALA_ANONYMOUS_KIND,
                        SCALA_ROOT_FILE_MARKER,
                        OWNER_SCOPE_MARKER,
                    ]
                    .contains(&part)
                }))
    }

    /// Every fixed word of a generated Scala identity, taken from the
    /// generators' own constants, plus the case-class and companion helpers.
    fn synthesized_name_vocabulary(&self) -> &'static [&'static str] {
        &[
            "apply",
            "unapply",
            "unapplySeq",
            "copy",
            SCALA_ANONYMOUS_KIND,
            SCALA_ROOT_FILE_MARKER,
            OWNER_SCOPE_MARKER,
            DECLARATION_ID_PREFIX,
        ]
    }

    fn boolean_literal_is_reserved(&self) -> bool {
        true
    }

    fn null_literal_is_reserved(&self) -> bool {
        true
    }

    fn language(&self) -> Language {
        Language::Scala
    }

    fn loop_child_frequency(&self, loop_node: Node<'_>, child: Node<'_>) -> LoopChildFrequency {
        use LoopChildFrequency::{Descend, OncePerEntry, PerIteration, Unknown};
        let is_field = |field| loop_node.child_by_field_name(field) == Some(child);
        match loop_node.kind() {
            "while_expression" | "do_while_expression"
                if is_field("condition") || is_field("body") =>
            {
                PerIteration
            }
            "for_expression" if is_field("body") => PerIteration,
            "for_expression"
                if child.kind() == "enumerators" && child.parent() == Some(loop_node) =>
            {
                Descend
            }
            "for_expression" if child.kind() == "enumerator" => {
                // Enumerators are ordered: only the first mixes the source, which
                // runs once, with the per-iteration binding and possible guard.
                match child.parent() {
                    Some(parent)
                        if parent.kind() == "enumerators" && parent.parent() == Some(loop_node) =>
                    {
                        let first = parent
                            .named_children(&mut parent.walk())
                            .find(|node| node.kind() == "enumerator");
                        if first.is_some() && first != Some(child) {
                            PerIteration
                        } else if first == Some(child) {
                            Descend
                        } else {
                            Unknown
                        }
                    }
                    _ => Unknown,
                }
            }
            "for_expression"
                if child.parent().is_some_and(|parent| {
                    parent.kind() == "enumerator"
                        && parent.parent().is_some_and(|enumerators| {
                            enumerators.kind() == "enumerators"
                                && enumerators.parent() == Some(loop_node)
                        })
                }) =>
            {
                if child.kind() == "guard" {
                    return PerIteration;
                }
                let parent = child.parent().expect("checked above");
                let mut cursor = parent.walk();
                let operator = parent
                    .children(&mut cursor)
                    .find(|node| matches!(node.kind(), "<-" | "\u{2190}" | "="));
                match operator {
                    Some(operator)
                        if std::iter::successors(operator.prev_named_sibling(), |n| {
                            n.prev_named_sibling()
                        })
                        .find(|n| !n.is_extra())
                            == Some(child) =>
                    {
                        PerIteration
                    }
                    Some(operator)
                        if std::iter::successors(operator.next_named_sibling(), |n| {
                            n.next_named_sibling()
                        })
                        .find(|n| !n.is_extra())
                            == Some(child) =>
                    {
                        OncePerEntry
                    }
                    _ => Unknown,
                }
            }
            _ => Unknown,
        }
    }

    fn supports_boolean_literal_value(&self) -> bool {
        true
    }

    fn extra_emitted_kinds(&self) -> &'static [NormalizedKind] {
        // Refinement and embedded-leaf outputs beyond the grammar kind table.
        &[NormalizedKind::Method]
    }

    fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
        SCALA_KIND_TABLE
    }

    fn generator_construct(
        &self,
        node: Node<'_>,
        _kind: NormalizedKind,
        _source: &str,
    ) -> Option<&'static str> {
        is_case_class(node).then_some("scala_case_class")
    }

    fn refine_kind(
        &self,
        node: Node<'_>,
        kind: NormalizedKind,
        enclosing: Option<NormalizedKind>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> NormalizedKind {
        if kind == NormalizedKind::Function
            && (enclosing == Some(NormalizedKind::Class) || is_template_member(node))
        {
            NormalizedKind::Method
        } else {
            kind
        }
    }

    fn secondary_kind(
        &self,
        node: Node<'_>,
        primary_kind: NormalizedKind,
    ) -> Option<NormalizedKind> {
        // Initialized Scala `val_definition` and `var_definition` nodes keep
        // primary kind `Assignment` for `:left`/`:right` queries and also
        // satisfy `Declaration` (#15165). Abstract `val_declaration` and
        // `var_declaration` nodes emit `Declaration` alone, and
        // `assignment_expression` stays `Assignment` alone.
        (primary_kind == NormalizedKind::Assignment
            && matches!(node.kind(), "val_definition" | "var_definition"))
        .then_some(NormalizedKind::Declaration)
    }

    fn should_extract(&self, node: Node<'_>, kind: NormalizedKind) -> bool {
        if kind == NormalizedKind::NumericLiteral {
            if node.kind() == "prefix_expression" {
                return is_signed_numeric_prefix(node);
            }
            if is_numeric_literal_node(node) && is_inside_signed_numeric_wrapper(node) {
                return false;
            }
        }

        kind != NormalizedKind::Assignment || !is_named_argument_assignment(node)
    }

    /// Scala's grammar names two call shapes the shared arena cannot: an
    /// `infix_expression` is an infix application (an `operator_identifier`
    /// operator makes it a symbolic operator application), and a
    /// `call_expression` whose own function is another `call_expression` is
    /// one more argument list of a curried application, not a call of the
    /// inner call's result. `new Foo(1)`, an `instance_expression`, is a
    /// constructor application.
    fn call_site_facts(
        &self,
        node: Node<'_>,
        _source: &str,
        _context: &CallSiteContext,
    ) -> Option<CallSiteFacts> {
        match node.kind() {
            "infix_expression" => {
                let operator = node.child_by_field_name("operator")?;
                Some(CallSiteFacts::of_kind(
                    if operator.kind() == "operator_identifier" {
                        CallKind::Operator
                    } else {
                        CallKind::Infix
                    },
                ))
            }
            "instance_expression" => Some(CallSiteFacts::of_kind(CallKind::Constructor)),
            "call_expression" => {
                let function = callable_target_node(
                    node.child_by_field_name("function")
                        .map(expression_target_node)?,
                )?;
                (function.kind() == "call_expression")
                    .then(|| CallSiteFacts::unrefined().continuing())
            }
            _ => None,
        }
    }

    fn supports_kind(&self, kind: NormalizedKind) -> bool {
        brokk_bifrost_core::analyzer::structural::spec::supports_kind_from_table(
            kind,
            &[NormalizedKind::Method, NormalizedKind::SyntaxError],
            self.kind_table(),
        )
    }

    fn supported_kind_operator_values(&self) -> &'static [(NormalizedKind, &'static str)] {
        &[(NormalizedKind::Assignment, "=")]
    }

    fn supported_kind_roles(&self) -> &'static [(NormalizedKind, Role)] {
        // Compound assignment is an infix call, so assignment/operator is incomplete.
        &[]
    }

    fn supports_role(&self, role: Role) -> bool {
        // #2647: not yet extracted by this adapter.
        role != Role::Block
            && brokk_bifrost_core::analyzer::structural::spec::supports_role_without_iterable_or_element(
                role,
            )
    }

    fn occurrence_role_support(&self) -> &OccurrenceRoleSupport {
        &SCALA_OCCURRENCE_ROLE_SUPPORT
    }

    fn lexical_environment_support(&self) -> &LexicalEnvironmentSupport {
        &SCALA_LEXICAL_ENVIRONMENT_SUPPORT
    }

    fn materialization_support(&self) -> &DeclarationMaterializationSupport {
        &NO_MATERIALIZATION_SUPPORT
    }

    fn reference_edge_support(&self) -> &ReferenceEdgeSupport {
        &INVERSE_REFERENCE_EDGE_SUPPORT
    }

    fn identity_route_support(&self) -> &IdentityRouteSupport {
        &NO_IDENTITY_ROUTE_SUPPORT
    }

    fn type_parameter_owner<'tree>(&self, name: Node<'tree>) -> Option<Node<'tree>> {
        crate::type_parameters::owner(name, brokk_bifrost_core::analyzer::Language::Scala)
    }

    fn type_parameter_scope_barrier(&self, owner: Node<'_>) -> bool {
        crate::type_parameters::barrier(owner, brokk_bifrost_core::analyzer::Language::Scala)
    }

    fn binding_activation(&self, binder: Node<'_>, scope: Range) -> Option<BindingActivation> {
        scala_binding_activation(binder, scope)
    }

    fn import_binder_activation(
        &self,
        declaration: Range,
        scope: Range,
        scope_kind: Option<NormalizedKind>,
    ) -> ImportActivation {
        scala_import_binder_activation(declaration, scope, scope_kind)
    }

    /// Scala spells the two hops with two keywords: `import` brings a name
    /// into this file, and Scala 3's `export` re-publishes it as a member of
    /// the enclosing template, which makes it reachable from other files.
    /// Scala's two contextual forms, read by the shared classifier every Scala
    /// consumer of this question uses. See
    /// [`crate::scala::ambient_use::scala_declaration_ambient_use`].
    fn declaration_ambient_use(&self, node: Node<'_>) -> Option<AmbientUseRole> {
        scala_declaration_ambient_use(node)
    }

    fn indirection_relation(
        &self,
        token: Node<'_>,
        _source: &str,
        _surface: &CuratedExportSurface,
    ) -> Option<RouteHopKind> {
        let declaration = nearest_ancestor(token, |kind| {
            matches!(kind, "import_declaration" | "export_declaration")
        })?;
        Some(if declaration.kind() == "export_declaration" {
            RouteHopKind::ReExport
        } else {
            RouteHopKind::Import
        })
    }

    fn extract(&self, node: Node<'_>, kind: NormalizedKind, sink: &mut RoleSink<'_>) {
        if let Some(role) = scala_occurrence_role(node, sink.source()) {
            sink.occurrence_role(node, role);
        }
        // `left op right` is `left.op(right)`, or `right.op(left)` for a
        // `:`-ending operator.
        let infix_operands = (node.kind() == "infix_expression")
            .then(|| crate::scala::graph::syntax::infix_receiver_and_argument(sink.source(), node))
            .flatten();
        match kind {
            NormalizedKind::Call => {
                if let Some(function) = scala_call_function_node(node) {
                    attach_terminal_callee(sink, function, expression_name_node(function));
                    if let Some((receiver, _)) = infix_operands {
                        attach_role_with_derived_name(
                            sink,
                            Role::Receiver,
                            receiver,
                            expression_name_node,
                        );
                    }
                    if node.kind() == "postfix_expression"
                        && let Some(receiver) = node.named_child(0)
                        && receiver.end_byte() <= function.start_byte()
                    {
                        attach_role_with_derived_name(
                            sink,
                            Role::Receiver,
                            receiver,
                            expression_name_node,
                        );
                    }
                    if let Some(target) = callable_target_node(function)
                        && target.kind() == "field_expression"
                        && let Some(receiver) = target.child_by_field_name("value")
                    {
                        attach_role_with_derived_name(
                            sink,
                            Role::Receiver,
                            receiver,
                            expression_name_node,
                        );
                    }
                }
                if let Some(infix) =
                    crate::scala::graph::syntax::infix_arguments(sink.source(), node)
                {
                    for argument in infix.arguments {
                        attach_argument_role_with_derived_name(
                            sink,
                            argument,
                            expression_name_node,
                        );
                    }
                }
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::FieldAccess => {
                if let Some(field) = node.child_by_field_name("field") {
                    sink.role_named(Role::Field, field, field);
                    sink.set_name(field);
                }
                if let Some(object) = node.child_by_field_name("value") {
                    attach_role_with_derived_name(sink, Role::Object, object, expression_name_node);
                }
            }
            NormalizedKind::Function
            | NormalizedKind::Method
            | NormalizedKind::Constructor
            | NormalizedKind::Class
            | NormalizedKind::Declaration => {
                if matches!(node.kind(), "val_declaration" | "var_declaration") {
                    for name in scala_declaration_binding_names(node, sink.source()) {
                        sink.add_name(name);
                    }
                } else if let Some(name) = node.child_by_field_name("name") {
                    sink.set_name(name);
                }
                attach_decorators(sink, node);
                if is_case_class(node) {
                    attach_class_parameters(sink, node);
                }
            }
            NormalizedKind::Assignment => {
                attach_operator_role(sink, node, &["="], Some);
                match node.kind() {
                    "val_definition" | "var_definition" => {
                        if let Some(pattern) = node.child_by_field_name("pattern") {
                            attach_role_with_derived_name(
                                sink,
                                Role::Left,
                                pattern,
                                pattern_name_node,
                            );
                            for name in scala_declaration_binding_names(node, sink.source()) {
                                sink.add_name(name);
                            }
                        }
                        if let Some(value) = node.child_by_field_name("value") {
                            let value = expression_target_node(value);
                            attach_role_with_derived_name(
                                sink,
                                Role::Right,
                                value,
                                expression_name_node,
                            );
                        }
                        attach_decorators(sink, node);
                    }
                    _ => {
                        if let Some(left) = node.child_by_field_name("left") {
                            let left = expression_target_node(left);
                            attach_role_with_derived_name(
                                sink,
                                Role::Left,
                                left,
                                expression_name_node,
                            );
                            if let Some(name) = expression_name_node(left) {
                                sink.set_name(name);
                            }
                        }
                        if let Some(right) = node.child_by_field_name("right") {
                            let right = expression_target_node(right);
                            attach_role_with_derived_name(
                                sink,
                                Role::Right,
                                right,
                                expression_name_node,
                            );
                        }
                    }
                }
            }
            NormalizedKind::Import => attach_import_modules(sink, node),
            NormalizedKind::Decorator => {
                if let Some(name) = annotation_name(node) {
                    attach_terminal_callee(sink, name, expression_name_node(name).or(Some(name)));
                }
                let mut cursor = node.walk();
                for arguments in node.children_by_field_name("arguments", &mut cursor) {
                    attach_argument_roles(sink, arguments);
                }
            }
            NormalizedKind::Identifier => match expression_name_node(node) {
                Some(name) => sink.set_name(name),
                None => sink.set_name(node),
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SCALA_STRUCTURAL_SPEC, scala_occurrence_role};
    use brokk_bifrost_core::analyzer::Range;
    use brokk_bifrost_core::analyzer::structural::adapter_helpers::{nearest_ancestor, node_range};
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
    use brokk_bifrost_core::analyzer::structural::resolution::{BindingKind, HoistingClass};
    use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#18802: Scala vararg splices (xs: _*, xs*) were lowered as one direct positional argument, a false complete for position-aligned rules"
    )]
    fn scala_vararg_roles_target_inner_expression() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::structural::kinds::Role;
        let source = "object O { def f(xs: Seq[Int]) = { g(xs: _*); g(xs*); g(/* before */ xs /* after */ : _*) } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "Roles.scala");
        let parsed = crate::scala::declarations::parse_scala_file(&file, source, &tree);
        let facts = parsed.source_facts.as_ref().unwrap();
        let text = |id| {
            let range = facts.occurrences.occurrence(id).range;
            &source[range.start_byte..range.end_byte]
        };
        let roles: Vec<_> = facts
            .structural
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, node)| node.kind == NormalizedKind::Call)
            .flat_map(|(index, _)| facts.structural.roles(index as u32))
            .filter(|role| role.role == Role::Arg && role.mode.is_spread())
            .collect();
        assert_eq!(roles.len(), 3);
        for role in roles {
            assert_eq!(text(role.occurrence), "xs");
            assert_eq!(role.name.map(text), Some("xs"));
        }
    }

    /// `left op right` is `left.op(right)`; a `:`-ending operator is a member
    /// of its right operand (SLS 6.12.3), so `1 +: a` is `a.+:(1)` and
    /// `x :: xs` is `xs.::(x)`. The call's receiver and argument roles, and
    /// the operands' occurrence roles, follow that choice.
    #[test]
    #[hardwon("#15745: a `:`-ending infix operator took its left operand as receiver")]
    fn scala_infix_receiver_and_argument_follow_operator_associativity() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::structural::kinds::Role;
        let source = "object O { def f(a: V, b: V, x: Int, xs: L) = { a + b; 1 +: a; x :: xs } }\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("load Bifrost Scala grammar");
        let tree = parser.parse(source, None).expect("parse Scala");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let file = ProjectFile::new(
            std::env::current_dir().expect("test current directory"),
            "src/Roles.scala",
        );
        let parsed = crate::scala::declarations::parse_scala_file(&file, source, &tree);
        let source_facts = parsed.source_facts.as_ref().expect("source facts");
        let text = |id| {
            let range = source_facts.occurrences.occurrence(id).range;
            &source[range.start_byte..range.end_byte]
        };
        let facts = &source_facts.structural;
        let mut roles = Vec::new();
        for (index, node) in facts.nodes().iter().enumerate() {
            if node.kind != NormalizedKind::Call {
                continue;
            }
            for role in facts.roles(index as u32) {
                if matches!(role.role, Role::Receiver | Role::Arg) {
                    roles.push((text(node.occurrence), role.role, text(role.occurrence)));
                }
            }
        }
        assert_eq!(
            roles,
            [
                ("a + b", Role::Receiver, "a"),
                ("a + b", Role::Arg, "b"),
                ("1 +: a", Role::Receiver, "a"),
                ("1 +: a", Role::Arg, "1"),
                ("x :: xs", Role::Receiver, "xs"),
                ("x :: xs", Role::Arg, "x"),
            ]
        );

        let mut operands = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
            if node.kind() != "infix_expression" {
                continue;
            }
            for field in ["left", "right"] {
                let operand = node.child_by_field_name(field).expect("infix operand");
                operands.push((
                    &source[operand.byte_range()],
                    scala_occurrence_role(operand, source),
                ));
            }
        }
        assert_eq!(
            operands,
            [
                ("a", Some(OccurrenceRole::ReceiverPosition)),
                ("b", Some(OccurrenceRole::ValueReference)),
                ("1", None),
                ("a", Some(OccurrenceRole::ReceiverPosition)),
                ("x", Some(OccurrenceRole::ValueReference)),
                ("xs", Some(OccurrenceRole::ReceiverPosition)),
            ]
        );
    }

    #[test]
    #[hardwon("#15754: Scala infix call with a tuple right operand was published as one argument")]
    fn scala_infix_argument_roles_keep_tuple_boundaries() {
        use brokk_bifrost_core::analyzer::model::ProjectFile;
        use brokk_bifrost_core::analyzer::structural::kinds::Role;
        let source = "object O { def f(a: V, b: V, c: V, xs: L) = { a combine (b, c); a op (b); a op ((b, c)); (b, c) +: xs } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "Roles.scala");
        let parsed = crate::scala::declarations::parse_scala_file(&file, source, &tree);
        let facts = parsed.source_facts.as_ref().unwrap();
        let text = |id| {
            let range = facts.occurrences.occurrence(id).range;
            &source[range.start_byte..range.end_byte]
        };
        let roles: Vec<_> = facts
            .structural
            .nodes()
            .iter()
            .enumerate()
            .filter(|(_, node)| node.kind == NormalizedKind::Call)
            .flat_map(|(index, node)| {
                facts
                    .structural
                    .roles(index as u32)
                    .iter()
                    .filter(|role| matches!(role.role, Role::Receiver | Role::Arg))
                    .map(move |role| (text(node.occurrence), role.role, text(role.occurrence)))
            })
            .collect();
        assert_eq!(
            roles,
            [
                ("a combine (b, c)", Role::Receiver, "a"),
                ("a combine (b, c)", Role::Arg, "b"),
                ("a combine (b, c)", Role::Arg, "c"),
                ("a op (b)", Role::Receiver, "a"),
                ("a op (b)", Role::Arg, "b"),
                ("a op ((b, c))", Role::Receiver, "a"),
                ("a op ((b, c))", Role::Arg, "(b, c)"),
                ("(b, c) +: xs", Role::Receiver, "xs"),
                ("(b, c) +: xs", Role::Arg, "(b, c)"),
            ]
        );
    }

    /// Every binder token of `source` with the binding the spec states for it,
    /// as `(token, kind, hoisting class, activation text)` in source order.
    ///
    /// The declaring scope passed in is the nearest enclosing callable, lambda
    /// or template. The environment layer hands the adapter the nearest
    /// scope-forming fact instead, which can be a block inside the callable;
    /// the intervals asserted here are the adapter's own answer for the wider
    /// scope, and the environment tests cover the production pairing.
    fn binding_activations(source: &str) -> Vec<(&str, BindingKind, HoistingClass, &str)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("load Bifrost Scala grammar");
        let tree = parser.parse(source, None).expect("parse Scala");
        assert!(
            !tree.root_node().has_error(),
            "fixture must parse without recovery:\n{}",
            tree.root_node().to_sexp()
        );

        let mut found = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
            if scala_occurrence_role(node, source) != Some(OccurrenceRole::Binder) {
                continue;
            }
            let scope = nearest_ancestor(node, |kind| {
                matches!(
                    kind,
                    "function_definition"
                        | "lambda_expression"
                        | "given_definition"
                        | "extension_definition"
                        | "class_definition"
                        | "object_definition"
                        | "trait_definition"
                )
            })
            .expect(
                "every fixture binder sits in a callable, lambda, given, extension or template",
            );
            let binding = SCALA_STRUCTURAL_SPEC
                .binding_activation(node, node_range(scope))
                .expect("every classified binder states an interval");
            found.push((
                brokk_bifrost_core::analyzer::common::try_node_source_text(node, source)
                    .expect("Scala syntax test node ranges must be valid UTF-8"),
                binding.kind,
                binding.hoisting,
                &source[binding.activation.start_byte..binding.activation.end_byte],
            ));
        }
        found
    }

    #[test]
    #[hardwon("f50adbd457f2: malformed Scala parameter recovery panicked binding activation")]
    fn malformed_parameter_recovery_leaves_activation_unknown() {
        let source = "object O { def f(x: Int, y:";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("load Bifrost Scala grammar");
        let tree = parser.parse(source, None).expect("parse truncated Scala");
        assert!(
            tree.root_node().has_error(),
            "fixture must exercise recovery"
        );

        let mut binders = 0;
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
            if scala_occurrence_role(node, source) != Some(OccurrenceRole::Binder) {
                continue;
            }
            let Some(form) = nearest_ancestor(node, |kind| {
                matches!(kind, "parameter" | "class_parameter" | "binding")
            }) else {
                continue;
            };
            binders += 1;
            assert_eq!(
                SCALA_STRUCTURAL_SPEC.binding_activation(node, node_range(tree.root_node())),
                None,
                "recovered {form:?} must leave its activation unknown"
            );
        }
        assert_eq!(binders, 1, "{:?}", tree.root_node().to_sexp());
    }

    /// The four binder shapes Scala has, and the interval each is in effect
    /// over. The shapes differ only in that interval, so the interval is what
    /// the assertions are about.
    #[test]
    #[hardwon("#1644: This fix preserves an activation interval for every Scala binder shape.")]
    fn scala_states_a_binding_interval_for_every_binder_shape() {
        let source = concat!(
            "object Host {\n",
            "  def run(rows: List[String], seed: Int): Int = {\n",
            "    val total = seed\n",
            "    val sizes = for (row <- rows if row.nonEmpty) yield row.length\n",
            "    rows.foreach { case entry => entry }\n",
            "    rows.map(item => item.length)\n",
            "    total\n",
            "  }\n",
            "}\n",
        );
        let found = binding_activations(source);
        assert_eq!(
            found
                .iter()
                .map(|(token, kind, hoisting, _)| (*token, *kind, *hoisting))
                .collect::<Vec<_>>(),
            vec![
                ("rows", BindingKind::Parameter, HoistingClass::SourceOrder),
                ("seed", BindingKind::Parameter, HoistingClass::SourceOrder),
                ("total", BindingKind::Local, HoistingClass::SourceOrder),
                ("sizes", BindingKind::Local, HoistingClass::SourceOrder),
                (
                    "row",
                    BindingKind::LoopVariable,
                    HoistingClass::DeclaredHead
                ),
                (
                    "entry",
                    BindingKind::PatternBinder,
                    HoistingClass::DeclaredHead
                ),
                ("item", BindingKind::Parameter, HoistingClass::SourceOrder),
            ],
            "{found:#?}"
        );

        let activation = |name: &str| {
            found
                .iter()
                .find(|(token, _, _, _)| *token == name)
                .unwrap_or_else(|| panic!("no binder named {name} in {found:#?}"))
                .3
        };

        // A parameter begins after its own clause, so the return type and body
        // can read it while a type in the clause cannot.
        assert!(
            activation("rows").starts_with(": Int = {"),
            "{:?}",
            activation("rows")
        );
        assert_eq!(activation("seed"), activation("rows"));
        // A local is in effect only below its own definition, which is why a
        // read above it reaches nothing.
        assert!(
            activation("total").starts_with("\n    val sizes"),
            "{:?}",
            activation("total")
        );
        // A generator covers its own guard, the remaining enumerators and the
        // yield -- and not the expression it is generated from.
        assert_eq!(activation("row"), " if row.nonEmpty) yield row.length");
        // A pattern binder covers the guard and the body of its own case.
        assert_eq!(activation("entry"), " => entry");
        // A lambda parameter begins after the parameter itself.
        assert_eq!(activation("item"), " => item.length");
    }

    /// Scala 3's braceless `catch` inlines its case pattern into the
    /// `catch_clause` itself, where the braced form nests a `case_clause` in a
    /// `case_block`. Both spellings are the same construct, so both must state
    /// the same interval rather than let the binder climb to an outer form.
    #[test]
    #[hardwon(
        "#1644: It prevents a catch binder in a braceless Scala clause from leaking beyond that clause."
    )]
    fn a_braceless_catch_binder_is_scoped_to_its_own_clause() {
        let source = concat!(
            "object Host {\n",
            "  val outcome = try compute() catch case failure: RuntimeException => failure\n",
            "}\n",
        );
        let found = binding_activations(source);
        let failure = found
            .iter()
            .find(|(token, _, _, _)| *token == "failure")
            .unwrap_or_else(|| panic!("the catch pattern binds: {found:#?}"));
        assert_eq!(
            (failure.1, failure.2),
            (BindingKind::PatternBinder, HoistingClass::DeclaredHead)
        );
        assert_eq!(failure.3, " => failure");
    }

    #[test]
    fn given_and_extension_parameters_begin_after_their_own_clause() {
        let source = concat!(
            "object Host {\n",
            "  given ordering(using base: Int): Ord[Int] = build(base)\n",
            "\n",
            "  extension (value: String) {\n",
            "    def twice(sep: String): String = value + sep + value\n",
            "  }\n",
            "}\n",
        );
        let found = binding_activations(source);
        assert_eq!(
            found
                .iter()
                .map(|(token, kind, hoisting, _)| (*token, *kind, *hoisting))
                .collect::<Vec<_>>(),
            vec![
                ("base", BindingKind::Parameter, HoistingClass::SourceOrder),
                ("value", BindingKind::Parameter, HoistingClass::SourceOrder),
                ("sep", BindingKind::Parameter, HoistingClass::SourceOrder),
            ],
            "{found:#?}"
        );

        let activation = |name: &str| {
            found
                .iter()
                .find(|(token, _, _, _)| *token == name)
                .unwrap_or_else(|| panic!("no binder named {name} in {found:#?}"))
                .3
        };
        assert_eq!(activation("base"), ": Ord[Int] = build(base)");
        assert_eq!(
            activation("value"),
            " {\n    def twice(sep: String): String = value + sep + value\n  }"
        );
        assert_eq!(activation("sep"), ": String = value + sep + value");
    }

    #[test]
    fn a_block_scoped_import_activates_at_its_own_declaration() {
        let declaration = Range {
            start_byte: 20,
            end_byte: 41,
            start_line: 3,
            end_line: 3,
        };
        let scope = Range {
            start_byte: 10,
            end_byte: 80,
            start_line: 2,
            end_line: 6,
        };

        let in_block =
            super::scala_import_binder_activation(declaration, scope, Some(NormalizedKind::Block));
        assert_eq!(in_block.hoisting, HoistingClass::SourceOrder);
        assert_eq!(in_block.activation.start_byte, declaration.end_byte);
        assert_eq!(in_block.activation.end_byte, scope.end_byte);

        for scope_kind in [
            None,
            Some(NormalizedKind::Class),
            Some(NormalizedKind::Method),
        ] {
            let elsewhere = super::scala_import_binder_activation(declaration, scope, scope_kind);
            assert_eq!(
                elsewhere.hoisting,
                HoistingClass::ScopeWide,
                "an import in {scope_kind:?} is in effect over its whole scope"
            );
            assert_eq!(elsewhere.activation, scope);
        }
    }
}
