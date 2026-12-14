//! Shared declaration shape-preservation analysis.

use crate::model::{ShapePreservation, call_identifier_name, source_function_shape_preservation};
use crate::syntax::{
    expression_preserves_parameter_shape, function_returns_parameter_shape, parameter_name_at_index,
};
use tree_sitter::Node;

pub(crate) struct ShapeDialect {
    pub boundary_kinds: &'static [&'static str],
    pub parameter_name: for<'a> fn(Node<'a>) -> Option<Node<'a>>,
    pub unwrap_expression: for<'a> fn(Node<'a>) -> Option<Node<'a>>,
    pub text_matches: fn(Node<'_>, &str, &str) -> bool,
}

impl ShapeDialect {
    pub fn call_shape(
        &self,
        anchor: Node<'_>,
        call: Node<'_>,
        source: &str,
        argument_index: usize,
    ) -> ShapePreservation {
        let Some(callee_name) = call_identifier_name(call, source) else {
            return ShapePreservation::Unknown;
        };
        source_function_shape_preservation(anchor, source, &callee_name, |function| {
            self.function_shape(function, source, argument_index)
        })
    }

    pub fn function_shape(&self, function: Node<'_>, source: &str, parameter_index: usize) -> bool {
        let Some(parameter_name) =
            parameter_name_at_index(function, source, parameter_index, self.parameter_name)
        else {
            return false;
        };
        let expression_shape = |expression| {
            expression_preserves_parameter_shape(
                expression,
                &parameter_name,
                self.unwrap_expression,
                |node, name| (self.text_matches)(node, source, name),
            )
        };
        if function.kind() == "arrow_function"
            && let Some(body) = function.child_by_field_name("body")
            && expression_shape(body)
        {
            return true;
        }
        function_returns_parameter_shape(
            function,
            function.id(),
            |kind| self.boundary_kinds.contains(&kind),
            expression_shape,
        )
    }
}
