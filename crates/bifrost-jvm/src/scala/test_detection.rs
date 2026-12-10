use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::common::node_source_text as text;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind as Kind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use tree_sitter::Node;

struct ScalaSyntax;

fn callee<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let function = node.child_by_field_name("function")?;
    crate::scala::graph::syntax::terminal_invocation_owner_name(function).map(|n| text(n, source))
}

fn operator<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name("operator")
        .map(|n| text(n, source))
}

fn argument_lists(mut node: Node<'_>) -> Vec<Vec<Node<'_>>> {
    let mut lists = Vec::new();
    while node.kind() == "call_expression" {
        if let Some(args) = node.child_by_field_name("arguments") {
            if args.kind() == "arguments" {
                let mut cursor = args.walk();
                lists.push(
                    args.named_children(&mut cursor)
                        .filter(|n| crate::scala::graph::syntax::is_semantic_call_argument(*n))
                        .collect::<Vec<_>>(),
                );
            } else {
                lists.push(vec![args]);
            }
        }
        let Some(function) = node.child_by_field_name("function") else {
            break;
        };
        node = function;
    }
    lists.reverse();
    lists
}

fn arguments(node: Node<'_>) -> Vec<Node<'_>> {
    argument_lists(node).into_iter().flatten().collect()
}

fn nested_callee(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(parent.kind(), "call_expression" | "generic_function")
            && parent.child_by_field_name("function") == Some(node)
    })
}

fn infix_test_name<'a>(mut node: Node<'a>, source: &str) -> Option<Node<'a>> {
    // Tags (`... taggedAs Slow`) qualify a registration without naming it.
    while node.kind() == "infix_expression" && operator(node, source) == Some("taggedAs") {
        node = node.child_by_field_name("left")?;
    }
    if node.kind() == "string" {
        return Some(node);
    }
    if node.kind() == "infix_expression" && operator(node, source) == Some("should") {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        // `"subject" should "behave"`, or FlatSpec's `it should "behave"` /
        // `they should "behave"` after `behavior of "subject"`.
        let subject = left.kind() == "string"
            || (left.kind() == "identifier"
                && matches!(
                    source.get(left.start_byte()..left.end_byte()),
                    Some("it" | "they")
                ));
        if subject && right.kind() == "string" {
            return Some(if left.kind() == "string" { left } else { right });
        }
    }
    None
}

fn expected_comparison<'a>(actual: Node<'a>, expected: Node<'a>) -> AssertionShape<'a> {
    let otherwise = if actual.kind() == "null_literal" || expected.kind() == "null_literal" {
        Kind::NullnessOnly
    } else {
        Kind::Meaningful
    };
    AssertionShape::ExpectedComparison {
        actual,
        expected,
        otherwise,
    }
}

fn comparison<'a>(left: Node<'a>, right: Node<'a>) -> AssertionShape<'a> {
    let otherwise = if left.kind() == "null_literal" || right.kind() == "null_literal" {
        Kind::NullnessOnly
    } else {
        Kind::Meaningful
    };
    AssertionShape::Comparison {
        left,
        right,
        otherwise,
    }
}

impl TestSyntax for ScalaSyntax {
    fn test_case<'a>(&self, node: Node<'a>, source: &'a str) -> TestCaseMatch<'a> {
        let case = if node.kind() == "call_expression"
            && !nested_callee(node)
            && matches!(callee(node, source), Some("test" | "it" | "property"))
        {
            let args = arguments(node);
            let body = args.iter().copied().find(|n| n.kind() == "block");
            let name = args.iter().copied().find(|n| n.kind() == "string");
            name.zip(body)
        } else if node.kind() == "infix_expression" && operator(node, source) == Some("in") {
            node.child_by_field_name("left")
                .zip(node.child_by_field_name("right"))
                .and_then(|(name, body)| {
                    (body.kind() == "block")
                        .then(|| infix_test_name(name, source).map(|name| (name, body)))
                        .flatten()
                })
        } else if node.kind() == "function_definition" {
            let mut cursor = node.walk();
            let annotated = node.named_children(&mut cursor).any(|n| {
                n.kind() == "annotation" && annotation_simple_name(n, source) == Some("Test")
            });
            if annotated {
                node.child_by_field_name("name")
                    .zip(node.child_by_field_name("body"))
            } else {
                None
            }
        } else {
            None
        };
        match case {
            Some((name, body)) => TestCaseMatch::Test(TestCase {
                name: text(name, source).trim_matches('"').to_string(),
                node,
                body,
            }),
            None => TestCaseMatch::NotTest,
        }
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        match node.kind() {
            "annotation" => annotation_simple_name(node, source) == Some("Test"),
            "call_expression" | "generic_function" => {
                !nested_callee(node)
                    && callee(node, source).is_some_and(|n| matches!(n, "test" | "it" | "property"))
            }
            _ => false,
        }
    }
    // Lambdas, closures and string interpolations run during the test
    // (iterator callbacks, immediately invoked closures), so only named
    // declarations and plain literals are foreign.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_definition"
                | "class_definition"
                | "object_definition"
                | "trait_definition"
                | "string"
        )
    }
    fn assertion<'a>(
        &self,
        node: Node<'a>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'a>> {
        if node.kind() == "infix_expression" {
            let op = operator(node, source)?;
            if matches!(op, "shouldBe" | "shouldEqual") {
                let actual = node.child_by_field_name("left")?;
                let expected = node.child_by_field_name("right")?;
                return Some(expected_comparison(actual, expected));
            }
            if op == "should" {
                let right = node.child_by_field_name("right")?;
                if right.kind() == "call_expression" && callee(right, source) == Some("be") {
                    return Some(comparison(
                        node.child_by_field_name("left")?,
                        *arguments(right).first()?,
                    ));
                }
            }
            if op == "thrownBy" {
                return Some(AssertionShape::Common(Kind::Meaningful));
            }
        }
        if node.kind() != "call_expression" {
            return None;
        }
        if nested_callee(node) {
            return None;
        }
        let name = callee(node, source)?;
        if name == "assertResult" {
            let lists = argument_lists(node);
            return Some(
                match (
                    lists.first().and_then(|l| l.first()),
                    lists.get(1).and_then(|l| l.first()),
                ) {
                    (Some(expected), Some(actual)) => {
                        expected_comparison(single_expression_block_value(*actual), *expected)
                    }
                    _ => AssertionShape::Common(Kind::Meaningful),
                },
            );
        }
        let args = arguments(node);
        match name {
            "assert" => {
                let arg = *args.first()?;
                if arg.kind() == "infix_expression" {
                    match operator(arg, source) {
                        Some("==") => {
                            return Some(comparison(
                                arg.child_by_field_name("left")?,
                                arg.child_by_field_name("right")?,
                            ));
                        }
                        Some("!=") => {
                            let left = arg.child_by_field_name("left")?;
                            let right = arg.child_by_field_name("right")?;
                            let shape = test_detection::comparison_assertion_shape(
                                left,
                                right,
                                Kind::Meaningful,
                                source,
                                weights,
                                self,
                            );
                            return Some(match shape {
                                AssertionShape::Classified { .. } => {
                                    AssertionShape::Common(Kind::Meaningful)
                                }
                                other => other,
                            });
                        }
                        _ => {}
                    }
                }
                Some(AssertionShape::Common(if text(arg, source) == "true" {
                    Kind::ConstantTruth
                } else {
                    Kind::Meaningful
                }))
            }
            // A three-argument call is JUnit 4's (message, expected, actual)
            // or MUnit's (obtained, expected, clue); without types a leading
            // string literal leaves the operands ambiguous, so it is not
            // classified.
            "assertEquals" | "assertSame" if args.len() >= 3 && is_string_literal(args[0]) => {
                Some(AssertionShape::Common(Kind::Meaningful))
            }
            "assertEquals" if args.len() >= 2 => Some(comparison(args[0], args[1])),
            "assertSame" if args.len() >= 2 => Some(comparison(args[0], args[1])),
            "assertResult" | "assertThrows" | "intercept" | "verify" => {
                Some(AssertionShape::Common(Kind::Meaningful))
            }
            "assertNull" | "assertNotNull" => Some(AssertionShape::Common(Kind::NullnessOnly)),
            _ => None,
        }
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        // A signed number (`-1`) is as constant as its literal.
        if brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_literal(
            node,
            "prefix_expression",
            |operand| matches!(operand.kind(), "integer_literal" | "floating_point_literal"),
        ) {
            return true;
        }
        matches!(
            node.kind(),
            "string"
                | "integer_literal"
                | "floating_point_literal"
                | "boolean_literal"
                | "null_literal"
                | "character_literal"
        )
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        (node.kind() == "string").then(|| text(node, source).len().saturating_sub(2))
    }
}

pub fn detect_scala_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let tree = crate::scala::language::parse_tree(source).expect("load Scala grammar");
    tree.map(|tree| {
        test_detection::detect_test_assertion_smells(
            file,
            tree.root_node(),
            source,
            weights,
            &ScalaSyntax,
            usize::MAX,
        )
        .findings
    })
    .unwrap_or_default()
}

pub fn scala_contains_tests(root: Node<'_>, source: &str) -> bool {
    test_detection::tree_contains_tests(root, source, &ScalaSyntax)
}

/// The simple name of an annotation's type (`@org.junit.Test(...)` is
/// `Test`), read from its `name` field so arguments such as
/// `expected = classOf[X]` never stand in for it.
fn annotation_simple_name<'a>(annotation: Node<'_>, source: &'a str) -> Option<&'a str> {
    final_identifier_text(annotation.child_by_field_name("name")?, source)
}

fn final_identifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut last = None;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if matches!(
            current.kind(),
            "identifier" | "type_identifier" | "stable_identifier"
        ) && current.child_count() == 0
        {
            last = Some(text(current, source));
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(current, &mut stack);
    }
    last
}

/// The value of a braced body holding exactly one expression
/// (`assertResult(x) { x }`); any other node as is.
fn single_expression_block_value(node: Node<'_>) -> Node<'_> {
    if node.kind() != "block" {
        return node;
    }
    let mut cursor = node.walk();
    let mut values = node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra());
    match (values.next(), values.next()) {
        (Some(value), None) => value,
        _ => node,
    }
}

fn is_string_literal(node: Node<'_>) -> bool {
    node.kind() == "string"
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn curried_assert_result_uses_second_list_and_deep_callee_is_iterative() {
        let source = r#"class Spec { test("result") { assertResult("ready", "ready")(readStatus()) }; test("control") { assertResult(1)(1) }; test("braced") { assertResult(1) { 1 } } }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "Spec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.assertion_kind == "constant-equality")
                .count(),
            2,
            "{findings:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("result")),
            "{findings:?}"
        );
        let source = format!("f{}", "(x)".repeat(2000));
        let tree = crate::scala::language::parse_tree(&source)
            .unwrap()
            .unwrap();
        assert!(!scala_contains_tests(tree.root_node(), &source));
    }
    #[test]
    fn signed_numeric_literals_are_constants() {
        let source = r#"class Spec { test("signed") { assert(-1 == -1) } }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "Spec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
    }
    #[test]
    fn junit_test_annotation_is_read_from_its_name() {
        let source = r#"class JUnitSpec { @Test(expected = classOf[IllegalArgumentException]) def throws(): Unit = { assert(1 == 1) }; @Category(classOf[Test]) def helper(): Unit = { run() } }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "JUnitSpec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.assertion_kind == "no-assertions"),
            "{findings:?}"
        );
    }
    #[test]
    fn flatspec_it_should_clauses_are_tests() {
        let source = r#"class WidgetSpec extends AnyFlatSpec { behavior of "Widget"; it should "reject invalid input" taggedAs Slow in { assert(1 == 1) } }"#;
        let tree = crate::scala::language::parse_tree(source).unwrap().unwrap();
        assert!(scala_contains_tests(tree.root_node(), source));
        let file = ProjectFile::new(std::env::temp_dir(), "WidgetSpec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
    }
    #[test]
    #[hardwon("#7245: Scala comments shifted curried assertion operands")]
    fn comments_do_not_shift_curried_operands() {
        let source = r#"class Spec { test("comments") { assertResult(/* expected */ value)(/* actual */ value) } }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "Spec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "self-comparison"),
            "{findings:?}"
        );
    }
    #[test]
    fn inequality_comparisons_are_classified() {
        let source = r#"class Spec { test("same") { assert(x != x) }; test("constant") { assert(1 != 2) }; test("literal") { assert(x != "a very long string that is definitely overspecified for a test assertion") } }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "Spec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("same")
                    && f.assertion_kind == "self-comparison"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("constant")
                    && f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("literal")),
            "{findings:?}"
        );
    }
    #[test]
    #[hardwon(
        "#7245: regexes counted assertion text in comments and strings and split nested operands"
    )]
    fn scala_assertions_use_syntax() {
        let source = r#"class Spec {
  test("comments") {
    // assert(true)
    val s = "assert(true)"
  }
  test("nested") {
    assertEquals(f(a, b), f(a, b))
    assert("a==b" == "a==b")
  }
}"#;
        let tree = crate::scala::language::parse_tree(source).unwrap().unwrap();
        assert!(!tree.root_node().has_error());
        let file = ProjectFile::new(std::env::temp_dir(), "Spec.scala");
        let findings =
            detect_scala_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());

        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("comments")
                    && f.assertion_kind == "no-assertions")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "self-comparison")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.assertion_kind == "constant-equality")
        );
    }
}
