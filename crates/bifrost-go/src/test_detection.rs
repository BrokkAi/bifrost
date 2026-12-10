use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{ImportInfo, TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind;
use brokk_bifrost_core::analyzer::test_detection::{
    AssertionShape, TestCase, TestCaseMatch, TestSyntax, detect_test_assertion_smells,
};
use brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::Node;

use crate::declarations::go_node_text;

const TESTIFY_ASSERT_PATH: &str = "github.com/stretchr/testify/assert";
const TESTIFY_REQUIRE_PATH: &str = "github.com/stretchr/testify/require";

struct GoTestSyntax {
    testify_bindings: HashSet<String>,
}

impl GoTestSyntax {
    fn new(imports: &[ImportInfo]) -> Self {
        let testify_bindings = imports
            .iter()
            .filter(|import| {
                import.path.as_ref().is_some_and(|path| {
                    matches!(
                        path.render_segments("/").as_str(),
                        TESTIFY_ASSERT_PATH | TESTIFY_REQUIRE_PATH
                    )
                })
            })
            .filter_map(|import| import.local_name().map(str::to_string))
            .filter(|binding| binding != "." && binding != "_")
            .collect();
        Self { testify_bindings }
    }
}

pub fn detect_go_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    imports: &[ImportInfo],
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let Some(tree) = crate::parse::parse_go(source) else {
        return Vec::new();
    };
    detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &GoTestSyntax::new(imports),
        usize::MAX,
    )
    .findings
}

pub fn go_contains_tests(root: Node<'_>, source: &str) -> bool {
    let syntax = GoTestSyntax::new(&[]);
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .any(|node| matches!(syntax.test_case(node, source), TestCaseMatch::Test(_)))
}

impl TestSyntax for GoTestSyntax {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        if node.kind() != "function_declaration"
            || !node.parent().is_some_and(|p| p.kind() == "source_file")
            || node.child_by_field_name("type_parameters").is_some()
            || node.child_by_field_name("result").is_some()
        {
            return TestCaseMatch::NotTest;
        }
        let Some(name) = node.child_by_field_name("name") else {
            return TestCaseMatch::NotTest;
        };
        let name = go_node_text(name, source);
        // go test runs `Test` alone or followed by a suffix whose first rune
        // is not lowercase.
        if !name.strip_prefix("Test").is_some_and(|suffix| {
            suffix
                .chars()
                .next()
                .is_none_or(|first| !first.is_lowercase())
        }) {
            return TestCaseMatch::NotTest;
        }
        let Some(parameters) = node.child_by_field_name("parameters") else {
            return TestCaseMatch::NotTest;
        };
        let mut cursor = parameters.walk();
        let params: Vec<_> = parameters
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .collect();
        if params.len() != 1 || params[0].kind() != "parameter_declaration" {
            return TestCaseMatch::NotTest;
        }
        let mut cursor = params[0].walk();
        if params[0]
            .children_by_field_name("name", &mut cursor)
            .count()
            > 1
        {
            return TestCaseMatch::NotTest;
        }
        let Some(ty) = params[0].child_by_field_name("type") else {
            return TestCaseMatch::NotTest;
        };
        if ty.kind() != "pointer_type" {
            return TestCaseMatch::NotTest;
        }
        let Some(inner) = ty.named_child(0) else {
            return TestCaseMatch::NotTest;
        };
        if inner.kind() != "qualified_type"
            || !inner
                .child_by_field_name("package")
                .is_some_and(|n| go_node_text(n, source) == "testing")
            || !inner
                .child_by_field_name("name")
                .is_some_and(|n| go_node_text(n, source) == "T")
        {
            return TestCaseMatch::NotTest;
        }
        let Some(body) = node.child_by_field_name("body") else {
            return TestCaseMatch::NotTest;
        };
        TestCaseMatch::Test(TestCase {
            name: name.to_owned(),
            node,
            body,
        })
    }

    // Function literals are not foreign: subtests (`t.Run(name, func(t
    // *testing.T) {...})`) and helpers run during the test.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_declaration"
                | "method_declaration"
                | "interpreted_string_literal"
                | "raw_string_literal"
        )
    }

    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        _: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        use CommonTestAssertionKind as K;
        if node.kind() == "if_statement" {
            let condition = unwrap_parenthesized_expression(node.child_by_field_name("condition")?);
            let body = node.child_by_field_name("consequence")?;
            let first_semantic = |node: Node<'tree>| {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .find(|child| !child.is_extra())
            };
            let list = first_semantic(body)?;
            let statement = if list.kind() == "statement_list" {
                first_semantic(list)?
            } else {
                list
            };
            let call = if statement.kind() == "expression_statement" {
                statement.named_child(0)?
            } else {
                statement
            };
            let (receiver, method) = selector_call(call, source)?;
            if receiver.kind() != "identifier"
                || !matches!(method, "Errorf" | "Fatalf" | "Error" | "Fatal")
            {
                return None;
            }
            if condition.kind() == "binary_expression"
                && condition
                    .child_by_field_name("operator")
                    .is_some_and(|op| go_node_text(op, source) == "==")
            {
                let left = condition.child_by_field_name("left")?;
                let right = condition.child_by_field_name("right")?;
                let otherwise = if [left, right]
                    .iter()
                    .any(|n| go_node_text(unwrap_parenthesized_expression(*n), source) == "nil")
                {
                    K::NullnessOnly
                } else {
                    K::Meaningful
                };
                return Some(AssertionShape::Comparison {
                    left,
                    right,
                    otherwise,
                });
            }
            return Some(AssertionShape::Common(K::Meaningful));
        }
        let (receiver, method) = selector_call(node, source)?;
        if method == "AssertExpectations" {
            return Some(AssertionShape::Common(K::Meaningful));
        }
        if receiver.kind() != "identifier"
            || !self
                .testify_bindings
                .contains(go_node_text(receiver, source))
        {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let args: Vec<_> = args
            .named_children(&mut cursor)
            .filter(|n| !n.is_extra())
            .collect();
        match method {
            "Equal" | "Same" if args.len() >= 3 => Some(AssertionShape::Comparison {
                left: args[1],
                right: args[2],
                otherwise: K::Meaningful,
            }),
            "True" | "False" if args.len() >= 2 => Some(AssertionShape::Common(
                if go_node_text(unwrap_parenthesized_expression(args[1]), source)
                    == if method == "True" { "true" } else { "false" }
                {
                    K::ConstantTruth
                } else {
                    K::Meaningful
                },
            )),
            "Nil" | "NotNil" if args.len() >= 2 => Some(AssertionShape::Common(K::NullnessOnly)),
            _ => Some(AssertionShape::Common(K::Meaningful)),
        }
    }

    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        // A signed number (`-1`) is as constant as its literal.
        if brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_literal(
            node,
            "unary_expression",
            |operand| {
                matches!(
                    operand.kind(),
                    "int_literal" | "float_literal" | "imaginary_literal"
                )
            },
        ) {
            return true;
        }
        matches!(
            node.kind(),
            "int_literal"
                | "float_literal"
                | "imaginary_literal"
                | "rune_literal"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "true"
                | "false"
                | "nil"
        )
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        matches!(
            node.kind(),
            "interpreted_string_literal" | "raw_string_literal"
        )
        .then(|| go_node_text(node, source).len().saturating_sub(2))
    }
}

fn selector_call<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "selector_expression" {
        return None;
    }
    Some((
        function.child_by_field_name("operand")?,
        go_node_text(function.child_by_field_name("field")?, source),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::test_detection::tree_test_cases;
    use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_named_tree_preorder};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7245: regex test parameters accepted non-pointer testing.T")]
    fn test_parameter_requires_single_pointer() {
        for (source, expected) in [
            ("package p\nfunc TestA(t *testing.T) {}", true),
            ("package p\nfunc TestA(*testing.T) {}", true),
            ("package p\nfunc TestA(t testing.T) {}", false),
            (
                "package p\nfunc TestA(t *testing.T) bool { return true }",
                false,
            ),
            (
                "package p\nfunc outer() { func TestA(t *testing.T) {} }",
                false,
            ),
            ("package p\nfunc TestA(t, u *testing.T) {}", false),
        ] {
            let tree = crate::parse::parse_go(source).unwrap();
            assert_eq!(
                go_contains_tests(tree.root_node(), source),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#7245: regex assertions matched comments and truncated nested operands")]
    fn assertions_use_tree_operands() {
        let source = r#"package p
func TestA(t *testing.T) {
    // assert.Equal(t, 1, 1)
    _ = "assert.Equal(t, 1, 1)"
    assert.Equal(t, f(1, 2), f(1, 2))
}
"#;
        let tree = crate::parse::parse_go(source).unwrap();
        let syntax = GoTestSyntax {
            testify_bindings: ["assert".to_string()].into_iter().collect(),
        };
        let cases = tree_test_cases(tree.root_node(), source, &syntax);
        assert_eq!(cases.len(), 1);
        let mut comparisons = Vec::new();
        walk_named_tree_preorder(cases[0].body, true, |node| {
            if let Some(AssertionShape::Comparison { left, right, .. }) =
                syntax.assertion(node, source, &TestAssertionWeights::defaults())
            {
                comparisons.push((
                    go_node_text(left, source).to_string(),
                    go_node_text(right, source).to_string(),
                ));
            }
            WalkControl::Continue
        });
        assert_eq!(
            comparisons,
            [("f(1, 2)".to_string(), "f(1, 2)".to_string())]
        );
    }

    #[test]
    fn testify_comments_do_not_shift_operands() {
        let source = "package p\nfunc TestA(t *testing.T) { assert.Equal(t, /* expected */ 1, 1) }";
        let tree = crate::parse::parse_go(source).unwrap();
        let syntax = GoTestSyntax {
            testify_bindings: ["assert".to_string()].into_iter().collect(),
        };
        let file = ProjectFile::new(std::env::temp_dir(), "a_test.go");
        let result = detect_test_assertion_smells(
            &file,
            tree.root_node(),
            source,
            &TestAssertionWeights::defaults(),
            &syntax,
            usize::MAX,
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.assertion_kind == "constant-equality"),
            "{:?}",
            result.findings
        );
    }

    #[test]
    #[hardwon("#7245: comparison regex split equality operators inside string literals")]
    fn comparison_operator_comes_from_syntax() {
        let source = r#"package p
func TestA(t *testing.T) {
    if "x==y" != value { t.Error("bad") }
}
"#;
        let tree = crate::parse::parse_go(source).unwrap();
        let syntax = GoTestSyntax::new(&[]);
        let cases = tree_test_cases(tree.root_node(), source, &syntax);
        assert_eq!(cases.len(), 1);
        let mut shapes = Vec::new();
        walk_named_tree_preorder(cases[0].body, true, |node| {
            if let Some(shape) = syntax.assertion(node, source, &TestAssertionWeights::defaults()) {
                shapes.push(shape);
            }
            WalkControl::Continue
        });
        assert!(matches!(
            shapes.as_slice(),
            [AssertionShape::Common(CommonTestAssertionKind::Meaningful)]
        ));
    }
}
