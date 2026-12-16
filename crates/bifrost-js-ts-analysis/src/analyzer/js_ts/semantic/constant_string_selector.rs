//! Exact string indexing facts shared by JS/TS value lowering and switch
//! feasibility. The supported selector is deliberately limited to a direct
//! string literal and a direct, in-range, non-negative safe integer literal.

use super::syntax::integer_literal_value;
use brokk_bifrost_analysis::analyzer::semantic::{
    ControlEdgeId, ControlEdgeKind, ProcedureSemantics, ProgramPointId, SourceMapping,
    SourceMappingId, SourceMappingKind,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_js_ts::syntax::js_ts_string_literal_code_units;
use tree_sitter::Node;

struct DirectStringIndex {
    selected: u16,
}

fn direct_string_index(node: Node<'_>, source: &str) -> Option<DirectStringIndex> {
    let node = unwrap_parenthesized(node)?;
    if node.kind() != "subscript_expression" {
        return None;
    }
    let object = unwrap_parenthesized(node.child_by_field_name("object")?)?;
    let index = unwrap_parenthesized(node.child_by_field_name("index")?)?;
    let index = usize::try_from(integer_literal_value(source, index)?).ok()?;
    let selected = *strict_string_literal_code_units(object, source)?.get(index)?;
    Some(DirectStringIndex { selected })
}

/// The value exposed by an exact direct string index when it is the direct
/// discriminant of a switch and that one UTF-16 code unit can be represented
/// as valid UTF-8. A lone surrogate remains unknown to the shared semantic
/// value model.
pub(in crate::analyzer::js_ts) fn switch_selector_string_value(
    node: Node<'_>,
    source: &str,
) -> Option<Box<str>> {
    let mut wrapped = node;
    loop {
        let parent = wrapped.parent()?;
        if parent.kind() == "parenthesized_expression" {
            if parent.has_error() || parent.is_missing() {
                return None;
            }
            let mut cursor = parent.walk();
            let mut operands = parent
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra());
            if operands.next()?.id() != wrapped.id() || operands.next().is_some() {
                return None;
            }
            wrapped = parent;
            continue;
        }
        if parent.kind() != "switch_statement" {
            return None;
        }
        let value = unwrap_parenthesized(parent.child_by_field_name("value")?)?;
        if value.id() != node.id() {
            return None;
        }
        break;
    }
    let selected = direct_string_index(node, source)?.selected;
    String::from_utf16(&[selected])
        .ok()
        .map(String::into_boxed_str)
}

pub(in crate::analyzer::js_ts) fn has_switch_case_candidate(
    semantics: &ProcedureSemantics,
) -> bool {
    semantics
        .control_edges()
        .iter()
        .any(|edge| edge.kind == ControlEdgeKind::SwitchCase)
}

/// Switch predicate pruning derived only from exact source mappings and
/// direct literal syntax. Unsupported cases keep both outcomes.
pub(in crate::analyzer::js_ts) fn infeasible_switch_edges(
    syntax: &PreparedSyntaxTree,
    semantics: &ProcedureSemantics,
) -> Vec<ControlEdgeId> {
    infeasible_switch_edges_from_rows(
        syntax,
        semantics.control_edges(),
        semantics.source_mappings(),
    )
}

pub(in crate::analyzer::js_ts::semantic) fn infeasible_switch_edges_from_rows(
    syntax: &PreparedSyntaxTree,
    edges: &[brokk_bifrost_analysis::analyzer::semantic::ControlEdge],
    source_mappings: &[SourceMapping],
) -> Vec<ControlEdgeId> {
    let root = syntax.tree().root_node();
    let source = syntax.source();
    let mut comparisons: HashMap<ProgramPointId, ComparisonEdges> = HashMap::default();
    for (edge_index, edge) in edges.iter().enumerate() {
        let edge_id = ControlEdgeId::try_from_index(edge_index)
            .expect("validated control edge index fits the semantic ID");
        match edge.kind {
            ControlEdgeKind::SwitchCase => {
                comparisons
                    .entry(edge.source_point)
                    .or_default()
                    .set_switch_case(edge_id);
            }
            ControlEdgeKind::ConditionalFalse => {
                comparisons
                    .entry(edge.source_point)
                    .or_default()
                    .set_conditional_false(edge_id);
            }
            _ => {}
        }
    }
    let mut excluded = Vec::new();
    let mut selector_units = HashMap::default();

    for (comparison_point, comparison_edges) in comparisons {
        let Some((switch_case_edge, conditional_false_edge)) = comparison_edges.unique_edges()
        else {
            continue;
        };
        let edge = &edges[switch_case_edge.index()];
        debug_assert_eq!(edge.source_point, comparison_point);
        let Some(case) = exact_node_for_mapping(root, source_mappings, edge.source) else {
            continue;
        };
        if case.kind() != "switch_case" {
            continue;
        }
        let Some(switch) = enclosing_switch(case) else {
            continue;
        };
        let selector = *selector_units.entry(switch.id()).or_insert_with(|| {
            switch
                .child_by_field_name("value")
                .and_then(|discriminant| direct_string_index(discriminant, source))
                .map(|selector| selector.selected)
        });
        let Some(selector) = selector else {
            continue;
        };
        let Some(case_value) = case
            .child_by_field_name("value")
            .and_then(unwrap_parenthesized)
        else {
            continue;
        };
        let Some(case_units) = strict_string_literal_code_units(case_value, source) else {
            continue;
        };
        let matches = case_units.as_slice() == [selector];

        if matches {
            excluded.push(conditional_false_edge);
        } else {
            excluded.push(switch_case_edge);
        }
    }

    excluded.sort_unstable();
    excluded.dedup();
    excluded
}

fn strict_string_literal_code_units(node: Node<'_>, source: &str) -> Option<Vec<u16>> {
    if has_context_dependent_numeric_escape(node, source) {
        return None;
    }
    js_ts_string_literal_code_units(node, source)
}

/// Remove only complete single-expression parenthesis wrappers. Recovery or
/// a malformed wrapper leaves the selector undecided.
fn unwrap_parenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        if node.has_error() || node.is_missing() {
            return None;
        }
        let mut cursor = node.walk();
        let mut operands = node
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra());
        node = operands.next()?;
        if operands.next().is_some() {
            return None;
        }
    }
    (!node.has_error() && !node.is_missing()).then_some(node)
}

/// The existing decoder also handles Annex B numeric escapes in ordinary
/// scripts. Their validity and value can depend on strict-mode context, so
/// switch proofs leave those literal nodes open.
fn has_context_dependent_numeric_escape(node: Node<'_>, source: &str) -> bool {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "escape_sequence" {
            let Some(text) = source.get(current.start_byte()..current.end_byte()) else {
                return true;
            };
            let bytes = text.as_bytes();
            if bytes.first() == Some(&b'\\') && bytes.get(1).is_some_and(u8::is_ascii_digit) {
                return true;
            }
        }
        let mut cursor = current.walk();
        pending.extend(current.named_children(&mut cursor));
    }
    false
}

#[derive(Default)]
struct ComparisonEdges {
    switch_case: Option<ControlEdgeId>,
    conditional_false: Option<ControlEdgeId>,
    duplicate_kind: bool,
}

impl ComparisonEdges {
    fn set_switch_case(&mut self, id: ControlEdgeId) {
        self.duplicate_kind |= self.switch_case.replace(id).is_some();
    }

    fn set_conditional_false(&mut self, id: ControlEdgeId) {
        self.duplicate_kind |= self.conditional_false.replace(id).is_some();
    }

    fn unique_edges(&self) -> Option<(ControlEdgeId, ControlEdgeId)> {
        if self.duplicate_kind {
            return None;
        }
        Some((self.switch_case?, self.conditional_false?))
    }
}

fn exact_node_for_mapping<'tree>(
    root: Node<'tree>,
    source_mappings: &[SourceMapping],
    mapping_id: SourceMappingId,
) -> Option<Node<'tree>> {
    let mapping = source_mappings.get(mapping_id.index())?;
    if mapping.id != mapping_id {
        return None;
    }
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let span = mapping.locator.anchor().span();
    let start = span.start_byte() as usize;
    let end = span.end_byte() as usize;
    let node = root.named_descendant_for_byte_range(start, end)?;
    (node.start_byte() == start && node.end_byte() == end).then_some(node)
}

fn enclosing_switch(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "switch_statement" {
            return Some(parent);
        }
        node = parent;
    }
    None
}
