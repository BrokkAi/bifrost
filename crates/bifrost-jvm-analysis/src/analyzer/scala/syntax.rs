use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::{
    CallSignatureContext, is_call_expression_node, scala_constructor_type_node,
    scala_terminal_callee_leaf,
};
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use brokk_bifrost_core::analyzer::usages::reference_site::node_range;
use brokk_bifrost_jvm::scala::graph::inverted::scala_postfix_operator_node as scala_postfix_method_node;
use tree_sitter::Node;

pub(crate) fn compilation_unit(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        if node.kind() == "compilation_unit" {
            return Some(node);
        }
        node = node.parent()?;
    }
}

/// Classify only declarations that introduce a Scala template.
pub(crate) fn template_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "class_definition" => Some("class_definition"),
        "object_definition" => Some("object_definition"),
        "trait_definition" => Some("trait_definition"),
        "enum_definition" => Some("enum_definition"),
        _ => None,
    }
}

/// Find the nearest template strictly above the supplied node.
pub(crate) fn enclosing_template(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::nearest_ancestor(node, |kind| {
        template_kind(kind).is_some()
    })
}

/// Search root and named descendants in the callers' bounded stack order.
pub(crate) fn subtree_has_kind(node: Node<'_>, kind: &str, budget: usize) -> bool {
    let mut stack = vec![node];
    let mut examined = 0_usize;
    while let Some(current) = stack.pop() {
        examined += 1;
        if examined > budget {
            return false;
        }
        if current.kind() == kind {
            return true;
        }
        stack.extend(named_children(current));
    }
    false
}

pub(crate) fn scala_call_reference_candidate(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if is_call_expression_node(parent, Language::Scala)
            && scala_callee_node_for_call(parent).and_then(scala_terminal_callee_leaf) == Some(node)
        {
            return true;
        }
        current = parent;
    }
    false
}

pub(crate) fn scala_callee_node_for_call(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "call_expression" => node.child_by_field_name("function"),
        "instance_expression" => scala_constructor_type_node(node),
        "infix_expression" | "postfix_expression" => {
            brokk_bifrost_jvm::scala::structural::scala_call_function_node(node)
        }
        _ => None,
    }
}

pub(crate) fn scala_call_signature_context_for_node(
    node: Node<'_>,
    byte_offset: usize,
) -> Option<CallSignatureContext> {
    match node.kind() {
        "infix_expression" => {
            let operator = node.child_by_field_name("operator")?;
            let right = node.child_by_field_name("right")?;
            if byte_offset < right.start_byte() || byte_offset > right.end_byte() {
                return None;
            }
            Some(CallSignatureContext {
                callee_range: node_range(operator),
                active_parameter: 0,
            })
        }
        "postfix_expression" => {
            let method = scala_postfix_method_node(node)?;
            if byte_offset < method.start_byte() || byte_offset > method.end_byte() {
                return None;
            }
            Some(CallSignatureContext {
                callee_range: node_range(method),
                active_parameter: 0,
            })
        }
        _ => None,
    }
}
