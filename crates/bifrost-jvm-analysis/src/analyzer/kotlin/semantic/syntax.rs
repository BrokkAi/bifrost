//! Structured reads of the Kotlin syntax tree needed by semantic lowering.
//!
//! The Kotlin grammar is field-poor: only `if_expression` names its
//! condition/consequence/alternative, and only `function_declaration`,
//! `property_declaration`, and `function_type` name a `receiver`. Everything
//! else — the callee of a call, the operand of a postfix operator, the binding
//! of a `for`, the arms of a `when` — is recovered positionally from named
//! children, or from the anonymous operator tokens the grammar keeps as
//! ordinary children.
//!
//! Reads that are already shared with definition navigation and the usage
//! graphs live in [`brokk_bifrost_jvm::kotlin::syntax`] and are reused from here
//! rather than duplicated.

use crate::analyzer::kotlin::semantic::*;

use brokk_bifrost_analysis::analyzer::common::is_comment_kind;
/// Whether a Kotlin node carries an anonymous operator token as a direct child.
pub(super) use brokk_bifrost_core::analyzer::tree_walk::has_token_child as has_token;

pub(super) use brokk_bifrost_jvm::kotlin::declarations::kotlin_has_modifier as has_modifier;
pub(super) use brokk_bifrost_jvm::kotlin::syntax::{
    KotlinIntegerSuffix, kotlin_binding_name_nodes as binding_names,
    kotlin_binding_node as binding_node, kotlin_binding_type_node, kotlin_call_arity,
    kotlin_call_trailing_lambda_body as trailing_lambda, kotlin_callee,
    kotlin_declared_return_type_node, kotlin_declared_scalar_type,
    kotlin_first_token as first_token, kotlin_integer_literal_value, kotlin_literal_scalar_type,
    kotlin_named_argument_label_from_children, kotlin_navigation_member as navigation_member,
    kotlin_navigation_receiver,
    kotlin_property_delegate_expression as property_delegate_expression, kotlin_unwrap_receiver,
    kotlin_value_arguments,
};

/// Named children with comments removed.
pub(in crate::analyzer::kotlin::semantic) fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_iter(node)
        .filter(|child| !is_comment_kind(child.kind()))
        .collect()
}

pub(in crate::analyzer::kotlin::semantic) fn first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        !is_comment_kind(child.kind())
    })
}

pub(in crate::analyzer::kotlin::semantic) fn child_of_kind<'tree>(
    node: Node<'tree>,
    kind: &str,
) -> Option<Node<'tree>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        !is_comment_kind(child.kind()) && child.kind() == kind
    })
}

/// The value-producing expression a `property_declaration` initializes with,
/// using this module's comment-filtered named-child policy.
pub(in crate::analyzer::kotlin::semantic) fn property_initializer(
    node: Node<'_>,
) -> Option<Node<'_>> {
    brokk_bifrost_jvm::kotlin::syntax::kotlin_property_initializer(named_children(node))
}

/// Syntax that owns its own executable boundary, and therefore terminates a
/// body-local scan such as the free-`this` or local-binding walks.
pub(in crate::analyzer::kotlin::semantic) fn is_kotlin_nested_execution_boundary(
    node: Node<'_>,
) -> bool {
    matches!(
        node.kind(),
        "function_declaration"
            | "secondary_constructor"
            | "anonymous_function"
            | "lambda_literal"
            | "class_declaration"
            | "object_declaration"
            | "companion_object"
            | "class_body"
            | "enum_class_body"
            | "getter"
            | "setter"
            | "anonymous_initializer"
    )
}

/// Whether a nested callable body reads the lexical receiver directly.
pub(in crate::analyzer::kotlin::semantic) fn body_contains_free_this(
    body: Node<'_>,
    cancellation: &CancellationToken,
) -> Result<bool, LoweringCancelled> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::body_contains_matching_node(
        body,
        cancellation,
        |node| node.id() != body.id() && is_kotlin_nested_execution_boundary(node),
        |node| node.kind() == "this_expression",
    )
}

/// The declaration container a node opens, if any.
pub(crate) fn declaration_container_kind(node: Node<'_>) -> Option<DeclarationSegmentKind> {
    match node.kind() {
        "class_declaration" | "object_declaration" | "companion_object" => {
            Some(DeclarationSegmentKind::Type)
        }
        "class_body"
            if node
                .parent()
                .is_some_and(|parent| matches!(parent.kind(), "object_literal" | "enum_entry")) =>
        {
            Some(DeclarationSegmentKind::Type)
        }
        _ => None,
    }
}

/// A container's name: the first `type_identifier` child. Kotlin names no
/// declaration with a field, and an anonymous `object : Base()` has no name at
/// all.
pub(in crate::analyzer::kotlin::semantic) fn declaration_container_name(
    source: &str,
    node: Node<'_>,
) -> Option<Box<str>> {
    child_of_kind(node, "type_identifier")
        .and_then(|name| nonempty_node_text(source, name))
        .map(Box::<str>::from)
}

/// Whether a declaration sits at a declaration site (a type body or the file)
/// rather than inside an executable body.
///
/// Kotlin reuses `property_declaration`, `getter`, and `setter` for both, so
/// the enclosing syntax is what separates a member from an ordinary statement.
pub(in crate::analyzer::kotlin::semantic) fn is_declaration_site(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "class_body" | "enum_class_body" | "source_file"
        )
    })
}

/// Unwrap a `control_structure_body` to the syntax that actually executes: the
/// `statements` list of a block, or the single statement of a bodyless arm.
pub(in crate::analyzer::kotlin::semantic) fn control_structure_body_content(
    node: Node<'_>,
) -> Option<Node<'_>> {
    if node.kind() != "control_structure_body" {
        return Some(node);
    }
    child_of_kind(node, "statements").or_else(|| first_named_child(node))
}

/// Whether a modifier keyword is present on a declaration.
///
/// The grammar groups modifiers by category (`inheritance_modifier`,
/// `member_modifier`, …) rather than naming each keyword, so the keyword is
/// read from the modifier leaf's own text.
/// The type declaration a member belongs to, stopping at the first enclosing
/// body so a nested class does not answer for its outer class.
pub(in crate::analyzer::kotlin::semantic) fn enclosing_type_declaration(
    node: Node<'_>,
) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "class_declaration" | "object_declaration" | "companion_object" | "object_literal"
        ) {
            return Some(parent);
        }
        if parent.kind() == "source_file" {
            return None;
        }
        current = parent.parent();
    }
    None
}

/// Whether a member of `declaration` can be overridden.
///
/// Kotlin classes and members are final unless opened, which inverts Java's
/// default: only `open`/`abstract`/`sealed` declarations, and interfaces,
/// admit an override.
pub(in crate::analyzer::kotlin::semantic) fn type_admits_overrides(declaration: Node<'_>) -> bool {
    if declaration.kind() != "class_declaration" {
        // `object`, `companion object`, and anonymous object literals cannot be
        // subclassed, so their members are never overridden.
        return false;
    }
    has_token(declaration, "interface")
        || has_modifier(declaration, "open")
        || has_modifier(declaration, "abstract")
        || has_modifier(declaration, "sealed")
}

/// Whether a `navigation_expression` selects through the null-safe `?.`
/// operator rather than the ordinary `.`.
pub(in crate::analyzer::kotlin::semantic) fn is_safe_navigation(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "navigation_expression" | "directly_assignable_expression"
    ) && child_of_kind(node, "navigation_suffix").is_some_and(|suffix| has_token(suffix, "?."))
}

/// The member selected by a `navigation_expression`.
/// The operand of a `postfix_expression` or `prefix_expression`.
pub(in crate::analyzer::kotlin::semantic) fn unary_operand_from_named<'tree>(
    named: &[Node<'tree>],
) -> Option<Node<'tree>> {
    named
        .iter()
        .copied()
        .find(|child| !matches!(child.kind(), "annotation" | "label"))
}

pub(in crate::analyzer::kotlin::semantic) fn unary_operand(node: Node<'_>) -> Option<Node<'_>> {
    unary_operand_from_named(&named_children(node))
}

#[cfg(test)]
thread_local! { static GROUPED_UNWRAP_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

#[cfg(test)]
pub(super) fn reset_grouped_unwrap_steps() {
    GROUPED_UNWRAP_STEPS.with(|value| value.set(0));
}
#[cfg(test)]
pub(super) fn grouped_unwrap_steps() -> usize {
    GROUPED_UNWRAP_STEPS.with(std::cell::Cell::get)
}

pub(in crate::analyzer::kotlin::semantic) fn single_parenthesized_child<'tree>(
    children: &[Node<'tree>],
) -> Option<Node<'tree>> {
    #[cfg(test)]
    GROUPED_UNWRAP_STEPS.with(|value| value.set(value.get() + 1));
    let mut named = children
        .iter()
        .copied()
        .filter(|child| child.is_named() && !child.is_extra() && !is_comment_kind(child.kind()));
    let first = named.next()?;
    named.next().is_none().then_some(first)
}

pub(in crate::analyzer::kotlin::semantic) fn is_integer_update_children<'tree>(
    children: impl IntoIterator<Item = Node<'tree>>,
) -> bool {
    children
        .into_iter()
        .any(|child| !child.is_named() && matches!(child.kind(), "++" | "--"))
}

/// A local binder takes effect after its initializer or loop iterable.
pub(in crate::analyzer::kotlin::semantic) fn variable_declaration_visible_from(
    node: Node<'_>,
) -> usize {
    let parent = node.parent();
    let owner = parent.and_then(|parent| {
        if parent.kind() == "multi_variable_declaration" {
            parent.parent()
        } else {
            Some(parent)
        }
    });
    match owner {
        Some(owner)
            if matches!(
                owner.kind(),
                "property_declaration" | "destructuring_declaration"
            ) =>
        {
            owner.end_byte()
        }
        Some(owner) if owner.kind() == "for_statement" => {
            child_of_kind(owner, "control_structure_body")
                .map_or(owner.end_byte(), |body| body.start_byte())
        }
        _ => node.end_byte(),
    }
}

/// Whether a local declaration, including a destructured entry, is mutable.
pub(in crate::analyzer::kotlin::semantic) fn variable_declaration_is_mutable(
    node: Node<'_>,
    source: &str,
) -> bool {
    if child_of_kind(node, "binding_pattern_kind").and_then(|kind| node_text(source, kind))
        == Some("var")
    {
        return true;
    }
    let owner = node.parent().and_then(|parent| {
        if parent.kind() == "multi_variable_declaration" {
            parent.parent()
        } else {
            Some(parent)
        }
    });
    owner
        .and_then(|owner| child_of_kind(owner, "binding_pattern_kind"))
        .and_then(|kind| node_text(source, kind))
        == Some("var")
}

/// The identifier inside any structurally transparent parentheses.
pub(in crate::analyzer::kotlin::semantic) fn grouped_simple_identifier(
    mut node: Node<'_>,
) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        node = single_parenthesized_child(&children)?;
    }
    (node.kind() == "simple_identifier").then_some(node)
}

pub(in crate::analyzer::kotlin::semantic) fn is_integer_update_node(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    matches!(node.kind(), "prefix_expression" | "postfix_expression")
        && is_integer_update_children(node.children(&mut cursor))
}

/// The two operands of a binary-shaped node, in source order.
pub(in crate::analyzer::kotlin::semantic) fn binary_operands(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| !is_type_syntax(child.kind()) && child.kind() != "annotation")
        .collect()
}

pub(in crate::analyzer::kotlin::semantic) fn is_type_syntax(kind: &str) -> bool {
    matches!(
        kind,
        "user_type"
            | "nullable_type"
            | "not_nullable_type"
            | "parenthesized_type"
            | "function_type"
            | "type_arguments"
            | "type_parameters"
            | "type_constraints"
            | "type_modifiers"
            | "receiver_type"
            | "type_identifier"
            | "type_test"
    )
}

/// The runtime sub-expressions of an opaque operation.
pub(in crate::analyzer::kotlin::semantic) fn runtime_expression_children(
    node: Node<'_>,
) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| {
            !is_type_syntax(child.kind())
                && !matches!(
                    child.kind(),
                    "annotation" | "modifiers" | "label" | "class_body" | "binding_pattern_kind"
                )
        })
        .collect()
}

/// The `label` a statement, loop, or lambda carries.
///
/// A declaring label spells its trailing `@` inside the token (`outer@`); a
/// `jump_expression`'s label does not, because the `@` belongs to the
/// `break@`/`continue@`/`return@` keyword.
pub(in crate::analyzer::kotlin::semantic) fn label_text<'source>(
    source: &'source str,
    label: Node<'_>,
) -> Option<&'source str> {
    let text = nonempty_node_text(source, label)?;
    Some(text.strip_suffix('@').unwrap_or(text))
}

/// The label a `jump_expression` names, if it names one.
pub(in crate::analyzer::kotlin::semantic) fn jump_label<'tree>(
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    child_of_kind(node, "label")
}

/// The value a `jump_expression` carries, if it carries one.
pub(in crate::analyzer::kotlin::semantic) fn jump_operand<'tree>(
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() != "label")
}

/// The subject a `when` switches on.
pub(in crate::analyzer::kotlin::semantic) fn when_subject_expression(
    node: Node<'_>,
) -> Option<Node<'_>> {
    child_of_kind(node, "when_subject").and_then(|subject| {
        named_children(subject)
            .into_iter()
            .find(|child| child.kind() != "annotation")
    })
}

pub(in crate::analyzer::kotlin::semantic) fn when_entries(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "when_entry")
        .collect()
}

pub(in crate::analyzer::kotlin::semantic) fn when_entry_conditions(
    entry: Node<'_>,
) -> Vec<Node<'_>> {
    named_children(entry)
        .into_iter()
        .filter(|child| child.kind() == "when_condition")
        .collect()
}

pub(in crate::analyzer::kotlin::semantic) fn when_entry_guard(entry: Node<'_>) -> Option<Node<'_>> {
    child_of_kind(entry, "guard_condition").and_then(first_named_child)
}

pub(in crate::analyzer::kotlin::semantic) fn when_entry_body(entry: Node<'_>) -> Option<Node<'_>> {
    child_of_kind(entry, "control_structure_body")
}

/// The runtime expression a `when` condition evaluates, if it has one.
///
/// `is T` carries only type syntax, so it has no operand; `in a..b` evaluates
/// the range it tests against.
pub(in crate::analyzer::kotlin::semantic) fn when_condition_operand(
    condition: Node<'_>,
) -> Option<Node<'_>> {
    let inner = first_named_child(condition)?;
    match inner.kind() {
        "type_test" => None,
        "range_test" => first_named_child(inner),
        _ => Some(inner),
    }
}

/// The three positional slots of a `for (binding in iterable) body`.
pub(in crate::analyzer::kotlin::semantic) fn for_statement_parts_from_named<'tree>(
    named: &[Node<'tree>],
) -> Option<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)> {
    let mut children = named
        .iter()
        .copied()
        .filter(|child| child.kind() != "annotation");
    let binding = children.next()?;
    let iterable = children.next()?;
    let body = children
        .next()
        .filter(|child| child.kind() == "control_structure_body");
    Some((binding, iterable, body))
}

pub(in crate::analyzer::kotlin::semantic) fn for_statement_parts<'tree>(
    node: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>, Option<Node<'tree>>)> {
    for_statement_parts_from_named(&named_children(node))
}

/// The condition and optional body of a `while`.
pub(in crate::analyzer::kotlin::semantic) fn while_statement_parts<'tree>(
    node: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    loop_statement_condition_and_body(node)
}

/// The optional body and condition of a `do … while`.
pub(in crate::analyzer::kotlin::semantic) fn do_while_statement_parts<'tree>(
    node: Node<'tree>,
) -> Option<(Option<Node<'tree>>, Node<'tree>)> {
    let (condition, body) = loop_statement_condition_and_body(node)?;
    Some((body, condition))
}

fn loop_statement_condition_and_body<'tree>(
    node: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let children = named_children(node);
    let condition = children
        .iter()
        .copied()
        .find(|child| child.kind() != "control_structure_body")?;
    let body = children
        .into_iter()
        .find(|child| child.kind() == "control_structure_body");
    Some((condition, body))
}

/// The target and value of an `assignment`.
pub(in crate::analyzer::kotlin::semantic) fn assignment_parts_from_named<'tree>(
    named: &[Node<'tree>],
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    Some((*named.first()?, named.get(1).copied()))
}

pub(in crate::analyzer::kotlin::semantic) fn assignment_parts<'tree>(
    node: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    assignment_parts_from_named(&named_children(node))
}

pub(in crate::analyzer::kotlin::semantic) fn has_compound_assignment_operator<'tree>(
    children: impl IntoIterator<Item = Node<'tree>>,
) -> bool {
    children
        .into_iter()
        .any(|child| !child.is_named() && matches!(child.kind(), "+=" | "-=" | "*=" | "/=" | "%="))
}

pub(in crate::analyzer::kotlin::semantic) fn is_compound_assignment(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    has_compound_assignment_operator(node.children(&mut cursor))
}

/// The source-ordered operations of a writable expression.
#[derive(Debug, Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) enum AssignmentAccessStep<'tree> {
    Navigation {
        suffix: Node<'tree>,
        member: Node<'tree>,
        safe: bool,
    },
    Index {
        suffix: Node<'tree>,
    },
    Assert {
        token: Node<'tree>,
    },
    PostfixUpdate {
        token: Node<'tree>,
    },
}

#[derive(Debug, Clone)]
pub(in crate::analyzer::kotlin::semantic) struct SteppedAssignmentTarget<'tree> {
    pub base: Node<'tree>,
    pub steps: Vec<AssignmentAccessStep<'tree>>,
    pub anchors: Vec<Option<Node<'tree>>>,
}

#[derive(Debug, Clone)]
pub(in crate::analyzer::kotlin::semantic) enum AssignmentTarget<'tree> {
    Name(Node<'tree>),
    Stepped(SteppedAssignmentTarget<'tree>),
    Opaque(Node<'tree>),
}

fn assignment_suffix(node: Node<'_>) -> Option<AssignmentAccessStep<'_>> {
    match node.kind() {
        "navigation_suffix" => Some(AssignmentAccessStep::Navigation {
            suffix: node,
            member: child_of_kind(node, "simple_identifier")?,
            safe: has_token(node, "?."),
        }),
        "indexing_suffix" => Some(AssignmentAccessStep::Index { suffix: node }),
        "!!" => Some(AssignmentAccessStep::Assert { token: node }),
        "++" | "--" => Some(AssignmentAccessStep::PostfixUpdate { token: node }),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) enum DirectAssignmentHead<'tree> {
    Name(Node<'tree>),
    Parenthesized(Node<'tree>),
    PostfixUpdate(Node<'tree>),
    Other,
}

pub(in crate::analyzer::kotlin::semantic) fn direct_assignment_head<'tree>(
    node: Node<'tree>,
    children: &[Node<'tree>],
) -> DirectAssignmentHead<'tree> {
    if node.kind() != "directly_assignable_expression" {
        return DirectAssignmentHead::Other;
    }
    let mut iter = children
        .iter()
        .copied()
        .filter(|child| !child.is_extra() && !is_comment_kind(child.kind()));
    let Some(head) = iter.next().filter(|child| child.is_named()) else {
        return DirectAssignmentHead::Other;
    };
    match iter.next() {
        None if head.kind() == "simple_identifier" => DirectAssignmentHead::Name(head),
        None if head.kind() == "parenthesized_expression" => {
            DirectAssignmentHead::Parenthesized(head)
        }
        Some(step)
            if matches!(step.kind(), "++" | "--")
                && matches!(
                    head.kind(),
                    "simple_identifier" | "parenthesized_expression"
                ) =>
        {
            DirectAssignmentHead::PostfixUpdate(head)
        }
        _ => DirectAssignmentHead::Other,
    }
}

pub(in crate::analyzer::kotlin::semantic) fn assignment_target(
    node: Node<'_>,
) -> AssignmentTarget<'_> {
    if node.kind() != "directly_assignable_expression" {
        return AssignmentTarget::Opaque(node);
    }
    let mut cursor = node.walk();
    let children: Vec<_> = node.children(&mut cursor).collect();
    let direct_head = direct_assignment_head(node, &children);
    if let DirectAssignmentHead::Name(name) = direct_head {
        return AssignmentTarget::Name(name);
    }
    let mut head = None;
    let mut steps = Vec::new();
    let mut anchors = Vec::new();
    for child in children
        .into_iter()
        .filter(|child| !child.is_extra() && !is_comment_kind(child.kind()))
    {
        if head.is_none() && child.is_named() {
            head = Some(child);
        } else if let Some(step) = assignment_suffix(child) {
            steps.push(step);
            anchors.push(None);
        } else {
            return AssignmentTarget::Opaque(node);
        }
    }
    let Some(head) = head else {
        return AssignmentTarget::Opaque(node);
    };
    if steps.is_empty() {
        if head.kind() == "simple_identifier" {
            return AssignmentTarget::Name(head);
        }
        let DirectAssignmentHead::Parenthesized(paren) = direct_head else {
            return AssignmentTarget::Opaque(head);
        };
        let mut inner = paren;
        while inner.kind() == "parenthesized_expression" {
            let mut cursor = inner.walk();
            let children: Vec<_> = inner.children(&mut cursor).collect();
            let Some(child) = single_parenthesized_child(&children) else {
                return AssignmentTarget::Opaque(node);
            };
            inner = child;
        }
        let mut reverse = Vec::new();
        let mut reverse_anchors = Vec::new();
        loop {
            if !(matches!(
                inner.kind(),
                "navigation_expression" | "indexing_expression"
            ) || (inner.kind() == "postfix_expression"
                && (has_token(inner, "!!") || has_token(inner, "++") || has_token(inner, "--"))))
            {
                break;
            }
            let mut base = None;
            let mut suffix = None;
            let mut cursor = inner.walk();
            for child in inner
                .children(&mut cursor)
                .filter(|child| !child.is_extra())
            {
                if base.is_none() && child.is_named() {
                    base = Some(child);
                } else if let Some(step) = assignment_suffix(child) {
                    if suffix.replace(step).is_some() {
                        return AssignmentTarget::Opaque(node);
                    }
                } else {
                    return AssignmentTarget::Opaque(node);
                }
            }
            let (Some(next), Some(step)) = (base, suffix) else {
                return AssignmentTarget::Opaque(node);
            };
            reverse.push(step);
            reverse_anchors.push(
                matches!(inner.kind(), "navigation_expression" | "postfix_expression")
                    .then_some(inner),
            );
            inner = next;
        }
        reverse.reverse();
        reverse_anchors.reverse();
        steps = reverse;
        anchors = reverse_anchors;
        if !matches!(
            steps.last(),
            Some(AssignmentAccessStep::Navigation { .. } | AssignmentAccessStep::Index { .. })
        ) {
            return AssignmentTarget::Opaque(node);
        }
        return AssignmentTarget::Stepped(SteppedAssignmentTarget {
            base: inner,
            steps,
            anchors,
        });
    }
    if !matches!(
        steps.last(),
        Some(AssignmentAccessStep::Navigation { .. } | AssignmentAccessStep::Index { .. })
    ) {
        return AssignmentTarget::Opaque(node);
    }
    AssignmentTarget::Stepped(SteppedAssignmentTarget {
        base: head,
        steps,
        anchors,
    })
}

/// The property a `getter`/`setter` belongs to.
///
/// The grammar admits both nestings: an accessor written on the same line is a
/// child of the `property_declaration`, while one written on the following line
/// becomes its next sibling in the class body.
pub(in crate::analyzer::kotlin::semantic) fn accessor_property<'tree>(
    accessor: Node<'tree>,
) -> Option<Node<'tree>> {
    let parent = accessor.parent()?;
    if parent.kind() == "property_declaration" {
        return Some(parent);
    }
    let mut previous = accessor.prev_named_sibling();
    while let Some(candidate) = previous {
        match candidate.kind() {
            "property_declaration" => return Some(candidate),
            kind if matches!(kind, "getter" | "setter") || is_comment_kind(kind) => {
                previous = candidate.prev_named_sibling();
            }
            _ => return None,
        }
    }
    None
}

/// Prove a local backing-field store without resolving another receiver's type.
pub(in crate::analyzer::kotlin::semantic) fn direct_backing_field_write(
    source: &str,
    member: Node<'_>,
) -> bool {
    if node_text(source, member) == Some("field")
        && member
            .parent()
            .is_some_and(|target| matches!(assignment_target(target), AssignmentTarget::Name(_)))
    {
        let mut ancestor = member.parent();
        while let Some(node) = ancestor {
            if matches!(node.kind(), "getter" | "setter") {
                return accessor_property(node).is_some_and(|property| {
                    child_of_kind(property, "binding_pattern_kind")
                        .and_then(|keyword| node_text(source, keyword))
                        == Some("var")
                });
            }
            if matches!(
                node.kind(),
                "function_declaration" | "class_body" | "lambda_literal"
            ) {
                return false;
            }
            ancestor = node.parent();
        }
        return false;
    }
    let Some(property) = enclosing_property(source, member) else {
        return false;
    };
    if property_delegate_expression(property).is_some() {
        return false;
    }
    let class =
        enclosing_type_declaration(property).expect("member property has an enclosing class");
    // This helper proves direct backing-field writes independently of the
    // navigation property's default-setter proof. Public lateinit writes can
    // invoke a setter unless that separate proof succeeds.
    let setter = child_of_kind(property, "setter").or_else(|| {
        let mut sibling = property.next_named_sibling();
        while let Some(accessor) = sibling {
            match accessor.kind() {
                "setter" => return Some(accessor),
                kind if kind == "getter" || is_comment_kind(kind) => {
                    sibling = accessor.next_named_sibling();
                }
                _ => break,
            }
        }
        None
    });
    let custom = setter.is_some_and(|setter| child_of_kind(setter, "function_body").is_some());
    !custom
        && (has_modifier(property, "private")
            || (!type_admits_overrides(class)
                && setter.is_some_and(|setter| has_modifier(setter, "private"))))
}

/// Resolve a property on the lexical class receiver, without source-text parsing.
pub(in crate::analyzer::kotlin::semantic) fn enclosing_property<'tree>(
    source: &str,
    member: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut ancestor = member.parent();
    while let Some(node) = ancestor {
        if matches!(node.kind(), "class_body" | "enum_class_body") {
            break;
        }
        if node.kind() == "lambda_literal" || node.child_by_field_name("receiver").is_some() {
            return None;
        }
        ancestor = node.parent();
    }
    let class = enclosing_type_declaration(member)?;
    let body = child_of_kind(class, "class_body")?;
    named_children(body).into_iter().find(|property| {
        property.kind() == "property_declaration"
            && binding_node(*property).is_some_and(|binding| {
                binding_names(binding)
                    .into_iter()
                    .any(|name| node_text(source, name) == node_text(source, member))
            })
    })
}

/// The runtime indices written in a bracket suffix, in source order.
pub(in crate::analyzer::kotlin::semantic) fn indexing_suffix_expressions<'tree>(
    suffix: Node<'tree>,
) -> Vec<Node<'tree>> {
    named_children(suffix)
        .into_iter()
        .filter(|child| !child.is_extra())
        .collect()
}

/// The base and all indices of an `indexing_expression`.
pub(in crate::analyzer::kotlin::semantic) fn indexing_parts<'tree>(
    node: Node<'tree>,
) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
    let children = named_children(node);
    let base = *children.first()?;
    let suffix = children
        .into_iter()
        .find(|child| child.kind() == "indexing_suffix")?;
    Some((base, indexing_suffix_expressions(suffix)))
}

/// The trailing lambda a call passes outside its parentheses.
/// One argument of a call, with the expansion and domain its syntax proves.
#[derive(Debug, Clone, Copy)]
pub(in crate::analyzer::kotlin::semantic) struct CallArgumentNode<'tree> {
    /// The expression evaluated for the argument. For a spread this is the
    /// spread operand, because `*` itself produces no value of its own.
    pub(in crate::analyzer::kotlin::semantic) value: Node<'tree>,
    /// The structured label node, when Kotlin binds this argument by keyword.
    pub(in crate::analyzer::kotlin::semantic) keyword: Option<Node<'tree>>,
    /// Whether the source spread an array into the positional tail.
    pub(in crate::analyzer::kotlin::semantic) spread: bool,
    pub(in crate::analyzer::kotlin::semantic) last_formal: bool,
}

impl CallArgumentNode<'_> {
    pub(in crate::analyzer::kotlin::semantic) fn expansion(self) -> CallArgumentExpansion {
        if self.last_formal {
            return CallArgumentExpansion::LastFormal;
        }
        let domain = if self.keyword.is_some() {
            ArgumentDomain::Keyword
        } else {
            ArgumentDomain::Positional
        };
        if self.spread {
            CallArgumentExpansion::Spread(domain)
        } else {
            CallArgumentExpansion::Direct(domain)
        }
    }
}

/// One `value_argument`, classified by the two things its syntax settles: the
/// label that makes it a keyword argument, and the `*` that makes it a spread.
///
/// A named argument spells its label as the first of two named children, so the
/// value is the last one either way; the label reader is consulted so this and
/// the shared usage readers cannot drift about which child is the label.
pub(in crate::analyzer::kotlin::semantic) fn value_argument_keyword_from_children<'tree>(
    children: &[Node<'tree>],
) -> Option<Node<'tree>> {
    let mut named = children.iter().copied().filter(|child| {
        child.is_named() && !is_comment_kind(child.kind()) && child.kind() != "annotation"
    });
    let first = named.next()?;
    (named.next().is_some()
        && kotlin_named_argument_label_from_children(children.iter().copied(), first))
    .then_some(first)
}

pub(in crate::analyzer::kotlin::semantic) fn value_argument_parts(
    argument: Node<'_>,
) -> Option<CallArgumentNode<'_>> {
    let mut cursor = argument.walk();
    let all_children: Vec<_> = argument.children(&mut cursor).collect();
    let children: Vec<_> = all_children
        .iter()
        .copied()
        .filter(|child| {
            child.is_named() && !is_comment_kind(child.kind()) && child.kind() != "annotation"
        })
        .collect();
    let value = children.last().copied()?;
    let keyword = value_argument_keyword_from_children(&all_children);
    debug_assert!(
        children.len() < 2 || keyword.is_some(),
        "a two-child value_argument is a named argument"
    );
    if value.kind() == "spread_expression" {
        return Some(CallArgumentNode {
            value: first_named_child(value).unwrap_or(value),
            keyword,
            spread: true,
            last_formal: false,
        });
    }
    Some(CallArgumentNode {
        value,
        keyword,
        spread: false,
        last_formal: false,
    })
}

/// The value half of one `value_argument`.
pub(in crate::analyzer::kotlin::semantic) fn value_argument_value(
    argument: Node<'_>,
) -> Option<Node<'_>> {
    value_argument_parts(argument).map(|argument| argument.value)
}

/// Argument expressions of a call, trailing lambda included.
///
/// A trailing lambda binds to the callee's last ordinary parameter.
pub(in crate::analyzer::kotlin::semantic) fn call_arguments(
    call: Node<'_>,
) -> Vec<CallArgumentNode<'_>> {
    let mut arguments = kotlin_value_arguments(call)
        .map(|list| {
            named_children(list)
                .into_iter()
                .filter(|child| child.kind() == "value_argument")
                .filter_map(value_argument_parts)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    arguments.extend(trailing_lambda(call).map(|lambda| CallArgumentNode {
        value: lambda,
        keyword: None,
        spread: false,
        last_formal: true,
    }));
    arguments
}

/// The `annotated_lambda` label a `return@label` inside a trailing lambda can
/// name: an explicit `forEach lbl@{ … }`, or the implicit label formed from the
/// callee's simple name.
pub(in crate::analyzer::kotlin::semantic) fn lambda_boundary_label<'source>(
    source: &'source str,
    lambda: Node<'_>,
) -> Option<&'source str> {
    let annotated = lambda
        .parent()
        .filter(|parent| parent.kind() == "annotated_lambda")?;
    if let Some(label) = child_of_kind(annotated, "label") {
        return label_text(source, label);
    }
    let call = annotated
        .parent()
        .filter(|parent| parent.kind() == "call_suffix")
        .and_then(|suffix| suffix.parent())
        .filter(|parent| parent.kind() == "call_expression")?;
    let callee = kotlin_callee(call)?;
    let name = match callee.kind() {
        "navigation_expression" => navigation_member(callee)?,
        _ => callee,
    };
    nonempty_node_text(source, name)
}

/// Whether the value an expression produces is consumed.
///
/// Kotlin has no statement/expression split in its grammar, so this walks the
/// enclosing syntax: a child of `statements` is evaluated for effect unless it
/// is the tail expression of a lambda, and an arm inherits the position of the
/// `if`/`when` it belongs to.
pub(in crate::analyzer::kotlin::semantic) fn value_is_used(node: Node<'_>) -> bool {
    let mut current = node;
    loop {
        let Some(parent) = current.parent() else {
            return false;
        };
        match parent.kind() {
            "statements" => {
                return parent
                    .parent()
                    .is_some_and(|owner| owner.kind() == "lambda_literal")
                    && named_children(parent)
                        .last()
                        .is_some_and(|last| last.id() == current.id());
            }
            "control_structure_body"
            | "parenthesized_expression"
            | "when_entry"
            | "if_expression"
            | "when_expression"
            | "try_expression" => current = parent,
            "while_statement" | "do_while_statement" | "for_statement" | "source_file" => {
                return false;
            }
            _ => return true,
        }
    }
}

/// The expression whose value a block or arm produces, if the shape makes one
/// syntactically identifiable.
pub(in crate::analyzer::kotlin::semantic) fn result_expression(node: Node<'_>) -> Option<Node<'_>> {
    let content = control_structure_body_content(node)?;
    if content.kind() == "statements" {
        return named_children(content).last().copied();
    }
    Some(content)
}

/// The scope a local binding is visible in.
///
/// A binder that a `for` or `when` header declares is in effect over the
/// construct's body only, as `kotlin_binding_activation` states:
/// - a `for` variable over the loop body, so neither its own iterable
///   (`for (x in x)`) nor code after the loop sees it; a loop without a body
///   gives `None`;
/// - a `when (val x = ..)` subject from the end of the subject to the end of
///   the `when`, so neither its own initializer nor code after the `when`
///   sees it.
///
/// Every other binder is in effect to the end of its nearest enclosing block,
/// arm, catch or callable.
pub(in crate::analyzer::kotlin::semantic) fn kotlin_local_scope(
    node: Node<'_>,
) -> Option<(usize, usize)> {
    if let Some(declaration) = node
        .parent()
        .filter(|parent| parent.kind() == "variable_declaration")
    {
        let mut owner = declaration.parent()?;
        if owner.kind() == "multi_variable_declaration" {
            owner = owner.parent()?;
        }
        match owner.kind() {
            "for_statement" => {
                return for_statement_parts(owner)
                    .and_then(|(_, _, body)| body)
                    .map(|body| (body.start_byte(), body.end_byte()));
            }
            "when_subject" => {
                let when = owner.parent()?;
                return Some((owner.end_byte(), when.end_byte()));
            }
            _ => {}
        }
    }
    brokk_bifrost_core::analyzer::tree_walk::find_ancestor(node, |parent| {
        matches!(
            parent.kind(),
            "statements"
                | "control_structure_body"
                | "when_entry"
                | "catch_block"
                | "for_statement"
        ) || is_kotlin_nested_execution_boundary(parent)
    })
    .map(|scope| (scope.start_byte(), scope.end_byte()))
}

pub(in crate::analyzer::kotlin::semantic) fn expression_value_kind(
    node: Node<'_>,
) -> SemanticValueKind {
    match node.kind() {
        "conjunction_expression" | "disjunction_expression" => {
            SemanticValueKind::LanguageDefined("kotlin.logical_result".into())
        }
        "lambda_literal" | "anonymous_function" | "callable_reference" => {
            SemanticValueKind::Callable
        }
        "integer_literal" | "long_literal" | "hex_literal" | "bin_literal" | "unsigned_literal"
        | "real_literal" | "boolean_literal" | "character_literal" | "null_literal"
        | "string_literal" => SemanticValueKind::Constant,
        _ => SemanticValueKind::Temporary,
    }
}

/// Refine a generic expression value with the exact constants Kotlin's
/// grammar represents structurally. A literal inferred through a non-literal
/// expression is deliberately left generic; callers must have a declaration
/// type or one of these literal nodes before publishing scalar facts.
pub(in crate::analyzer::kotlin::semantic) fn typed_expression_value_kind(
    source: &str,
    node: Node<'_>,
) -> SemanticValueKind {
    if let Some((value, suffix)) = kotlin_integer_literal_value(node, source)
        && (!suffix.is_unsigned() || (0..=u64::MAX as i128).contains(&value))
    {
        return if value < 0 {
            SemanticValueKind::SignedInteger(value)
        } else {
            SemanticValueKind::UnsignedInteger(value as u128)
        };
    }
    if node.kind() == "boolean_literal"
        && let Some(value) = node_text(source, node).and_then(|text| match text {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        })
    {
        return SemanticValueKind::Boolean(value);
    }
    expression_value_kind(node)
}

pub(in crate::analyzer::kotlin::semantic) fn is_identifier_read(kind: &str) -> bool {
    matches!(kind, "simple_identifier" | "interpolated_identifier")
}

/// Leaves with no further runtime structure to schedule.
pub(in crate::analyzer::kotlin::semantic) fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "simple_identifier"
            | "this_expression"
            | "super_expression"
            | "integer_literal"
            | "long_literal"
            | "hex_literal"
            | "bin_literal"
            | "unsigned_literal"
            | "real_literal"
            | "boolean_literal"
            | "character_literal"
            | "null_literal"
            | "string_content"
            | "interpolated_identifier"
            | "interpolation_identifier_start"
            | "interpolation_expression_start"
            | "interpolation_expression_end"
            | "character_escape_seq"
            | "line_comment"
            | "multiline_comment"
            | "label"
            | "type_identifier"
            | "binding_pattern_kind"
    )
}

/// Declarations that occupy a statement slot but execute nothing there.
pub(in crate::analyzer::kotlin::semantic) fn is_inert_statement(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "object_declaration"
            | "companion_object"
            | "function_declaration"
            | "secondary_constructor"
            | "anonymous_initializer"
            | "type_alias"
            | "getter"
            | "setter"
            | "import_list"
            | "import_header"
            | "package_header"
            | "file_annotation"
            | "shebang_line"
            | "annotation"
    )
}

pub(in crate::analyzer::kotlin::semantic) fn required_child<'tree>(
    node: Node<'tree>,
    slot: &str,
) -> Result<Node<'tree>, KotlinLoweringError> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::required_field_or_else(
        node,
        slot,
        missing_slot,
    )
}

pub(in crate::analyzer::kotlin::semantic) fn missing_slot(
    node: Node<'_>,
    slot: &str,
) -> KotlinLoweringError {
    KotlinLoweringError::Invalid(format!(
        "{} node at bytes {}..{} is missing structured {slot}",
        node.kind(),
        node.start_byte(),
        node.end_byte()
    ))
}

/// Procedure syntax roles for the Kotlin lowering. Every child of a
/// `statements` block, and a non-block loop or branch body, is a statement;
/// statement labels are siblings peeled off before lowering. `for` iterates
/// and is not a conditional loop.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: kotlin_statement_kind,
        loop_site: |node| {
            use brokk_bifrost_analysis::analyzer::loop_facts::LoopKind;

            use brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax;
            match node.kind() {
                "while_statement" => {
                    let (condition, body) = while_statement_parts(node)?;
                    Some(LoopSyntax {
                        kind: LoopKind::While,
                        body,
                        condition: Some(condition),
                    })
                }
                "do_while_statement" => {
                    let (body, condition) = do_while_statement_parts(node)?;
                    Some(LoopSyntax {
                        kind: LoopKind::Do,
                        body,
                        condition: Some(condition),
                    })
                }
                _ => None,
            }
        },
        loop_site_with_source: None,
        // Initializer procedures (class properties, primary-constructor
        // defaults, enum entries) have expression bodies and no statements.
        procedure_matches: |_, node| {
            matches!(
                node.kind(),
                "function_declaration"
                    | "secondary_constructor"
                    | "anonymous_initializer"
                    | "getter"
                    | "setter"
                    | "lambda_literal"
                    | "anonymous_function"
                    | "property_declaration"
                    | "class_parameter"
                    | "enum_entry"
            )
        },
        nested_procedure: |node| {
            matches!(
                node.kind(),
                "function_declaration"
                    | "secondary_constructor"
                    | "anonymous_initializer"
                    | "getter"
                    | "setter"
                    | "lambda_literal"
                    | "anonymous_function"
                    | "class_declaration"
                    | "object_declaration"
                    | "object_literal"
                    | "class_body"
            )
        },
    };

fn kotlin_statement_kind(node: Node<'_>) -> Option<&'static str> {
    let parent = node.parent()?;
    let in_block = parent.kind() == "statements";
    let single_body = parent.kind() == "control_structure_body" && node.kind() != "statements";
    if !(in_block || single_body)
        || is_inert_statement(node.kind())
        || matches!(node.kind(), "label" | "line_comment" | "multiline_comment")
    {
        return None;
    }
    Some(match node.kind() {
        "jump_expression" => {
            let keyword = node.child(0)?.kind();
            if keyword.starts_with("return") {
                "return"
            } else if keyword.starts_with("throw") {
                "throw"
            } else if keyword.starts_with("break") {
                "break"
            } else if keyword.starts_with("continue") {
                "continue"
            } else {
                "expression"
            }
        }
        "property_declaration" | "destructuring_declaration" => "local_declaration",
        "while_statement" => "while",
        "do_while_statement" => "do",
        "for_statement" => "enhanced_for",
        "if_expression" => "if",
        "when_expression" => "switch",
        "try_expression" => "try",
        _ => "expression",
    })
}
