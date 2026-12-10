use crate::declarations::py_node_text;
use crate::syntax::{decorator_callee, python_static_attribute_path};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind;
use brokk_bifrost_core::analyzer::test_detection::{
    AssertionShape, TestCase, TestCaseMatch, TestSyntax, detect_test_assertion_smells,
    tree_contains_tests,
};
use tree_sitter::Node;

struct PythonTestSyntax;

pub fn detect_python_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let Some(tree) = crate::declarations::parse_python_tree(source) else {
        return Vec::new();
    };
    detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &PythonTestSyntax,
        usize::MAX,
    )
    .findings
}

pub fn python_tree_contains_tests(root: Node<'_>, source: &str) -> bool {
    tree_contains_tests(root, source, &PythonTestSyntax)
}

impl TestSyntax for PythonTestSyntax {
    fn test_case<'tree>(&self, current: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        if current.kind() != "function_definition" {
            return TestCaseMatch::NotTest;
        }
        let mut marked = false;
        if let Some(parent) = current
            .parent()
            .filter(|p| p.kind() == "decorated_definition")
        {
            let mut cursor = parent.walk();
            for decorator in parent
                .named_children(&mut cursor)
                .filter(|n| n.kind() == "decorator")
            {
                let Some(path) = decorator_callee(decorator).and_then(python_static_attribute_path)
                else {
                    continue;
                };
                let names: Vec<_> = path.iter().map(|n| py_node_text(*n, source)).collect();
                if names == ["pytest", "fixture"] {
                    return TestCaseMatch::Excluded;
                }
                marked |= names.len() >= 3 && names[..2] == ["pytest", "mark"];
            }
        }
        if let (Some(name), Some(body)) = (
            current.child_by_field_name("name"),
            current.child_by_field_name("body"),
        ) {
            let name = py_node_text(name, source);
            if name.starts_with("test_") || marked {
                return TestCaseMatch::Test(TestCase {
                    name: name.to_string(),
                    node: current,
                    body,
                });
            }
        }
        TestCaseMatch::NotTest
    }
    // String literals are not foreign: interpolated expressions run as part
    // of the test, and plain string contents hold no call nodes.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
    }
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        _: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        let mut operands = None;
        let kind = if node.kind() == "assert_statement" {
            let expr = node.named_child(0).map(unparenthesized)?;
            match expr.kind() {
                "true" | "false" => Some(CommonTestAssertionKind::ConstantTruth),
                "comparison_operator" if expr.named_child_count() == 2 => {
                    let left = expr.named_child(0).unwrap();
                    let right = expr.named_child(1).unwrap();
                    let operator = expr
                        .child_by_field_name("operators")
                        .expect("comparison has an operator");
                    match operator.kind() {
                        "==" => {
                            operands = Some((left, right));
                            Some(CommonTestAssertionKind::Meaningful)
                        }
                        "is" | "is not" if unparenthesized(right).kind() == "none" => {
                            Some(CommonTestAssertionKind::NullnessOnly)
                        }
                        _ => Some(CommonTestAssertionKind::Meaningful),
                    }
                }
                _ => Some(CommonTestAssertionKind::Meaningful),
            }
        } else if node.kind() == "call" {
            let function = node
                .child_by_field_name("function")
                .expect("call has a function");
            if function.kind() == "attribute"
                && function
                    .child_by_field_name("attribute")
                    .is_some_and(|name| {
                        matches!(
                            py_node_text(name, source),
                            "assert_called"
                                | "assert_called_once"
                                | "assert_called_once_with"
                                | "assert_called_with"
                                | "assert_not_called"
                        )
                    })
            {
                Some(CommonTestAssertionKind::Meaningful)
            } else {
                let path = python_static_attribute_path(function)?;
                let names: Vec<_> = path.iter().map(|n| py_node_text(*n, source)).collect();
                let arguments = node
                    .child_by_field_name("arguments")
                    .expect("call has arguments");
                let mut cursor = arguments.walk();
                let args: Vec<_> = arguments
                    .named_children(&mut cursor)
                    .filter(|n| !n.is_extra())
                    .collect();
                match names.as_slice() {
                    ["self", "assertEqual" | "assertIs"] if args.len() >= 2 => {
                        operands = Some((args[0], args[1]));
                        Some(CommonTestAssertionKind::Meaningful)
                    }
                    ["self", "assertTrue"]
                        if args
                            .first()
                            .is_some_and(|n| unparenthesized(*n).kind() == "true") =>
                    {
                        Some(CommonTestAssertionKind::ConstantTruth)
                    }
                    ["self", "assertFalse"]
                        if args
                            .first()
                            .is_some_and(|n| unparenthesized(*n).kind() == "false") =>
                    {
                        Some(CommonTestAssertionKind::ConstantTruth)
                    }
                    ["self", "assertIsNone" | "assertIsNotNone"] => {
                        Some(CommonTestAssertionKind::NullnessOnly)
                    }
                    ["self", "assertTrue" | "assertFalse" | "assertRaises"]
                    | ["pytest", "raises"] => Some(CommonTestAssertionKind::Meaningful),
                    _ => None,
                }
            }
        } else {
            None
        };
        let kind = kind?;
        Some(if let Some((left, right)) = operands {
            AssertionShape::Comparison {
                left,
                right,
                otherwise: kind,
            }
        } else {
            AssertionShape::Common(kind)
        })
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        is_python_literal(node)
    }
    fn static_string_len(&self, node: Node<'_>, _: &str) -> Option<usize> {
        if node.kind() != "string" {
            return None;
        }
        let mut length = 0;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "interpolation" => return None,
                "string_content" => length += child.end_byte() - child.start_byte(),
                _ => {}
            }
        }
        Some(length)
    }
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        node = node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())
            .expect("parenthesized expression has an operand");
    }
    node
}

fn is_python_literal(node: Node<'_>) -> bool {
    match node.kind() {
        "integer" | "float" | "true" | "false" | "none" => true,
        "unary_operator" => {
            node.child_by_field_name("operator")
                .is_some_and(|operator| matches!(operator.kind(), "+" | "-"))
                && node
                    .child_by_field_name("argument")
                    .is_some_and(|argument| {
                        matches!(unparenthesized(argument).kind(), "integer" | "float")
                    })
        }
        "string" => {
            let mut cursor = node.walk();
            !node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "interpolation")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "6e62e856da86: source scans counted assertion lookalikes and lost operand boundaries"
    )]
    fn qs6_assertion_syntax_ignores_strings_and_nested_definitions() {
        let source = "# \u{e9}\n@pytest.mark.slow\ndef test_marked():\n    self.assertEqual((one, two), (one, two))\ndef test_strings():\n    text = '''\n    assert True\n    self.assertEqual(1, 1)\n    '''\n    # self.assertTrue(True)\n    def helper():\n        assert False\ndef test_fixture_text():\n    text = '@pytest.fixture'\n    assert True\n@pytest.fixture\ndef test_fixture():\n    assert True\n";
        let file = ProjectFile::new(std::env::temp_dir(), "test_sample.py");
        let findings =
            detect_python_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        let actual: Vec<_> = findings
            .iter()
            .map(|f| {
                (
                    f.enclosing_fq_name.rsplit("::").next().unwrap(),
                    f.assertion_kind.as_str(),
                    f.start_byte,
                )
            })
            .collect();
        assert_eq!(
            actual,
            vec![
                (
                    "test_marked",
                    "self-comparison",
                    source.find("self.assertEqual").unwrap()
                ),
                (
                    "test_strings",
                    "no-assertions",
                    source.find("def test_strings").unwrap()
                ),
                (
                    "test_fixture_text",
                    "constant-truth",
                    source.rfind("    assert True\n@pytest.fixture").unwrap() + 4
                ),
                (
                    "test_fixture_text",
                    "shallow-assertions-only",
                    source.find("def test_fixture_text").unwrap()
                ),
            ]
        );
    }
}
