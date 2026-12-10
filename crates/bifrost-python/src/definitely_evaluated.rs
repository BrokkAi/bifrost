use tree_sitter::Node;

/// Whether this node is evaluated if the enclosing statement runs and no earlier
/// sub-expression raises. Unknown syntax is conservatively not definitely evaluated.
pub fn python_definitely_evaluated(mut node: Node<'_>) -> bool {
    loop {
        if node.has_error() || node.is_error() || node.is_missing() {
            return false;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.has_error() || parent.is_error() || parent.is_missing() {
            return false;
        }
        let field = |name| {
            let mut cursor = parent.walk();
            parent
                .children_by_field_name(name, &mut cursor)
                .any(|n| n == node)
        };
        let named_index = || {
            let mut cursor = parent.walk();
            parent.named_children(&mut cursor).position(|n| n == node)
        };
        let allowed = match parent.kind() {
            "block" | "module" => return true,
            "function_definition" => return field("parameters") || field("return_type"),
            "attribute" => field("object"),
            "subscript" => field("value") || field("subscript"),
            "call" => field("function") || field("arguments"),
            "keyword_argument"
            | "named_expression"
            | "default_parameter"
            | "typed_default_parameter"
            | "with_item" => field("value"),
            "boolean_operator" => field("left"),
            "comparison_operator" => named_index().is_some_and(|i| i < 2),
            "conditional_expression" => named_index() == Some(1),
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => {
                let mut cursor = parent.walk();
                parent
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "for_in_clause")
                    == Some(node)
            }
            "for_in_clause" => field("right"),
            "assignment" | "augmented_assignment" => field("left") || field("right"),
            "class_definition" => field("superclasses"),
            "lambda" => field("body"),
            "if_statement" | "while_statement" => field("condition"),
            "for_statement" => field("right"),
            "match_statement" => field("subject"),
            "interpolation" | "format_expression" => {
                field("expression") || field("format_specifier")
            }
            "slice"
            | "argument_list"
            | "list_splat"
            | "dictionary_splat"
            | "parenthesized_expression"
            | "binary_operator"
            | "unary_operator"
            | "not_operator"
            | "list"
            | "tuple"
            | "set"
            | "dictionary"
            | "pair"
            | "expression_list"
            | "string"
            | "concatenated_string"
            | "format_specifier"
            | "expression_statement"
            | "return_statement"
            | "raise_statement"
            | "delete_statement"
            | "decorator"
            | "decorated_definition"
            | "parameters"
            | "with_statement"
            | "with_clause" => true,
            _ => false,
        };
        if !allowed {
            return false;
        }
        node = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::python_definitely_evaluated;

    #[test]
    fn grammar_definitely_evaluated_roles() {
        let language: tree_sitter::Language = tree_sitter_python::LANGUAGE.into();
        for kind in [
            "attribute",
            "subscript",
            "slice",
            "call",
            "argument_list",
            "keyword_argument",
            "list_splat",
            "dictionary_splat",
            "parenthesized_expression",
            "binary_operator",
            "unary_operator",
            "not_operator",
            "comparison_operator",
            "boolean_operator",
            "conditional_expression",
            "named_expression",
            "list",
            "tuple",
            "set",
            "dictionary",
            "pair",
            "expression_list",
            "string",
            "concatenated_string",
            "interpolation",
            "format_specifier",
            "format_expression",
            "list_comprehension",
            "set_comprehension",
            "dictionary_comprehension",
            "generator_expression",
            "for_in_clause",
            "assignment",
            "augmented_assignment",
            "expression_statement",
            "return_statement",
            "raise_statement",
            "delete_statement",
            "decorator",
            "decorated_definition",
            "class_definition",
            "lambda",
            "default_parameter",
            "typed_default_parameter",
            "parameters",
            "function_definition",
            "if_statement",
            "while_statement",
            "for_statement",
            "with_statement",
            "with_clause",
            "with_item",
            "match_statement",
        ] {
            assert_ne!(language.id_for_node_kind(kind, true), 0, "{kind}");
        }
        for field in [
            "object",
            "value",
            "subscript",
            "function",
            "arguments",
            "left",
            "right",
            "condition",
            "subject",
            "superclasses",
            "body",
            "parameters",
            "return_type",
            "expression",
            "format_specifier",
        ] {
            assert!(language.field_id_for_name(field).is_some(), "{field}");
        }
        let cases = [
            ("x = peer.item", true),
            ("x = [peer.item for y in ()]", false),
            ("x = {peer.item for y in ()}", false),
            ("x = {y: peer.item for y in ()}", false),
            ("x = (peer.item for y in ())", false),
            ("x = [y for y in peer.item]", true),
            ("x = [y for y in () if peer.item]", false),
            ("x = [y for z in () for y in peer.item]", false),
            ("x = 0 == 1 == peer.item", false),
            ("x = 0 == peer.item", true),
            ("assert True, peer.item", false),
            ("x: peer.item = 1", false),
            ("x = f(peer.item)", true),
            ("@peer.item\ndef f(): pass", true),
            ("x = False and peer.item", false),
            ("x = peer.item and False", true),
            ("x = peer.item if True else 1", false),
            ("x = 1 if peer.item else 2", true),
            ("x = f'{peer.item}'", true),
            ("x = (y := peer.item)", true),
            ("x = peer.item[0]", true),
            ("x = a[peer.item:2]", true),
            ("x = f(key=peer.item)", true),
            ("x = f(*peer.item)", true),
            ("x = f(**peer.item)", true),
            ("x = (peer.item)", true),
            ("x = peer.item + 1", true),
            ("x = -peer.item", true),
            ("x = not peer.item", true),
            ("x = [peer.item]", true),
            ("x = (peer.item,)", true),
            ("x = {peer.item}", true),
            ("x = {'key': peer.item}", true),
            ("x = peer.item, 1", true),
            ("x = f'{peer.item:>3}'", true),
            ("x = f'{1:{peer.item}}'", true),
            ("x = f'a' f'{peer.item}'", true),
            ("x += peer.item", true),
            ("peer.item", true),
            ("return peer.item", true),
            ("raise ValueError from peer.item", true),
            ("del peer.item", true),
            ("class C(peer.item): pass", true),
            ("x = lambda: peer.item", true),
            ("def f(x=peer.item): pass", true),
            ("def f(x: int=peer.item): pass", true),
            ("if peer.item: pass", true),
            ("while peer.item: pass", true),
            ("for x in peer.item: pass", true),
            ("with peer.item: pass", true),
            ("match peer.item:\n case _: pass", true),
            ("x = [y for y in (), peer.item]", true),
            ("x = (y for y in peer.item)", true),
            ("x = {y: y for y in peer.item}", true),
            ("x = {y for y in peer.item}", true),
            ("def f(x: peer.item): pass", false),
            ("def f() -> peer.item: pass", false),
            ("x = lambda y=peer.item: y", false),
            ("type X = peer.item", false),
            ("x = await peer.item", false),
            ("x = (yield peer.item)", false),
        ];
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language).unwrap();
        for (source, expected) in cases {
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let start = source.find("peer.item").unwrap();
            let node = tree
                .root_node()
                .descendant_for_byte_range(start, start + "peer.item".len())
                .unwrap();
            assert_eq!(python_definitely_evaluated(node), expected, "{source}");
        }
    }
}
