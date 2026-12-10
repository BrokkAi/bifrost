//! Kotlin test detection and test-assertion-smell analysis (#1243).
//!
//! [`kotlin_contains_tests`] recognizes the test frameworks and DSL shapes
//! that commonly appear in Kotlin source: JUnit4/5 annotations (also used
//! unmodified by kotlin.test's own `@Test`), Kotest spec base classes named
//! by a class-like declaration's supertype list, Kotest's
//! `test("name") { … }` / `"name" should { … }` block forms, and Spek's
//! `describe`/`it` blocks. It also recognizes Kotlin compiler-style `fun box()`
//! entry points when their files are under an established test-like path.
//! Detection is deliberately name-based rather than import-resolved, matching
//! every other language's `contains_tests`: it answers "does this file
//! plausibly declare tests", not "which framework, precisely" (the
//! `java_extends_testcase` analogue is `java/tests.rs:169`; the
//! Kotest-supertype check here is its Kotlin counterpart).
//!
//! [`detect_kotlin_test_assertion_smells`] scores the same shapes' bodies for
//! weak assertions. It mirrors Java's tree-walk shape (`java/tests.rs`)
//! rather than Scala's regex table: Kotlin's assertion vocabulary spans two
//! distinct AST shapes — ordinary calls (kotlin.test, JUnit `Assertions.*`,
//! MockK `verify`) and infix expressions (Kotest's `shouldBe` family) — which
//! a structural walk distinguishes far more reliably than a regex would, and
//! the Kotlin grammar exposes both shapes as ordinary named nodes.
//!
//! Deliberately out of scope: Kotest's `"name" should { … }` test-declaration
//! form is recognized for [`kotlin_contains_tests`] but is not treated as its
//! own scoreable assertion-smell unit — there is no clean way to
//! structurally distinguish it from an ordinary `should` assertion used
//! *inside* a `test`/`it` body without risking double-scoring the same
//! block twice.

use crate::kotlin::resolution::{annotation_has_simple_name, kotlin_declaration_has_annotation};
use crate::kotlin::supertypes::extract_kotlin_supertypes;
use crate::kotlin::syntax::{
    kotlin_call_trailing_lambda_body, kotlin_callee, kotlin_named_argument_label,
    kotlin_value_arguments,
};
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind as Common;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use brokk_bifrost_core::analyzer::tree_walk::{first_named_child_of_kind, named_children};
use brokk_bifrost_core::analyzer::{CodeUnitIndex, Language, ProjectFile, test_paths};
use brokk_bifrost_core::path_utils::rel_path_string;
use tree_sitter::Node;

use crate::kotlin::declarations::{KOTLIN_CLASS_LIKE_KINDS, kotlin_identifier_text};

const KOTLIN_TEST_ANNOTATIONS: &[&str] = &["Test", "ParameterizedTest", "RepeatedTest"];

/// Kotest spec base classes recognized as "this class-like declaration is
/// itself a test spec". Issue #1243 names the first four explicitly; the
/// rest are Kotest's other built-in spec styles, which share the identical
/// "extend a spec base class" shape and cost nothing extra to recognize.
const KOTEST_SPEC_BASE_CLASSES: &[&str] = &[
    "StringSpec",
    "FunSpec",
    "DescribeSpec",
    "BehaviorSpec",
    "WordSpec",
    "ShouldSpec",
    "FreeSpec",
    "FeatureSpec",
    "ExpectSpec",
    "AnnotationSpec",
];

/// Callee names recognized as a DSL test-case declaration: Kotest's
/// `test("name") { … }` and Spek/Kotest's `it("name") { … }`. `describe` is
/// deliberately excluded — it is a grouping construct, not a test case, and
/// is already reachable through the file's generic tree walk so nested
/// `it(...)` blocks inside it are still found.
const KOTLIN_TEST_DSL_CALLS: &[&str] = &["test", "it"];

const KOTLIN_TEST_ASSERTION_CALLS: &[&str] = &[
    "assertEquals",
    "assertNotEquals",
    "assertTrue",
    "assertFalse",
    "assertNull",
    "assertNotNull",
    "assertSame",
    "assertNotSame",
    "fail",
];
const KOTLIN_SHALLOW_ASSERTION_CALLS: &[&str] = &["assertNull", "assertNotNull"];
const KOTLIN_THROW_ASSERTION_CALLS: &[&str] = &["assertThrows", "assertFailsWith", "shouldThrow"];
const KOTLIN_MOCK_VERIFY_CALLS: &[&str] = &["verify", "coVerify", "verifyAll", "verifySequence"];
const KOTEST_SHOULD_INFIX: &[&str] = &["shouldBe", "shouldNotBe", "shouldEqual", "shouldNotEqual"];

const KOTLIN_CONSTANT_LITERAL_KINDS: &[&str] = &[
    "boolean_literal",
    "null_literal",
    "character_literal",
    "integer_literal",
    "hex_literal",
    "bin_literal",
    "long_literal",
    "real_literal",
    "unsigned_literal",
];

/// Whether a Kotlin file contains any recognized test-framework evidence.
pub fn kotlin_contains_tests(root: Node<'_>, source: &str) -> bool {
    test_detection::tree_contains_tests(root, source, &KotlinSyntax { analyzer: None })
}

/// Test evidence used only for a directly changed file. Kotlin compiler box
/// fixtures are runnable test inputs, but treating every box fixture as a
/// reverse-walk candidate makes common imports fan out across the whole corpus.
pub fn kotlin_changed_file_contains_tests(file: &ProjectFile, source: &str) -> bool {
    let Some(tree) = parse_kotlin_tree_for_tests(source) else {
        return false;
    };
    let root = tree.root_node();
    if kotlin_contains_tests(root, source) {
        return true;
    }
    test_paths::is_test_like_path(&rel_path_string(file), Language::Kotlin)
        && named_children(root).into_iter().any(|node| {
            node.kind() == "function_declaration"
                && kotlin_function_name(node, source) == Some("box")
        })
}

fn kotlin_test_annotation(node: Node<'_>, source: &str) -> bool {
    KOTLIN_TEST_ANNOTATIONS
        .iter()
        .any(|name| annotation_has_simple_name(node, name, source))
}

fn kotlin_test_spec_supertype(node: Node<'_>, source: &str) -> bool {
    extract_kotlin_supertypes(node, source)
        .iter()
        .any(|supertype| {
            let simple = supertype.rsplit('.').next().unwrap_or(supertype.as_str());
            KOTEST_SPEC_BASE_CLASSES.contains(&simple)
        })
}

fn kotlin_test_dsl_call(node: Node<'_>, source: &str) -> bool {
    kotlin_callee(node)
        .filter(|callee| callee.kind() == "simple_identifier")
        .is_some_and(|callee| {
            KOTLIN_TEST_DSL_CALLS.contains(&kotlin_identifier_text(callee, source))
        })
        && kotlin_call_trailing_lambda_body(node).is_some()
}

fn kotlin_function_name<'a>(function: Node<'_>, source: &'a str) -> Option<&'a str> {
    first_named_child_of_kind(function, "simple_identifier")
        .map(|name| kotlin_identifier_text(name, source))
}

/// Kotest's `"name" should { … }` block form: an infix `should` whose right
/// operand is a bare lambda. An assertion use of `should`
/// (`actual should beGreaterThan(1)`) never has a lambda on the right, so
/// this shape is specific to the test-declaration form.
fn kotlin_test_should_block(node: Node<'_>, source: &str) -> bool {
    let children = named_children(node);
    let [_, operator, right] = children.as_slice() else {
        return false;
    };
    operator.kind() == "simple_identifier"
        && kotlin_identifier_text(*operator, source) == "should"
        && right.kind() == "lambda_literal"
}

struct KotlinSyntax<'a> {
    analyzer: Option<&'a dyn CodeUnitIndex>,
}

impl TestSyntax for KotlinSyntax<'_> {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        let body = match node.kind() {
            "function_declaration" if kotlin_function_is_junit_test(node, source) => {
                kotlin_function_body_node(node)
            }
            "call_expression" if kotlin_test_dsl_call(node, source) => {
                kotlin_call_trailing_lambda_body(node)
            }
            _ => None,
        };
        match body {
            Some(body) => TestCaseMatch::Test(TestCase {
                name: String::new(),
                node,
                body,
            }),
            None => TestCaseMatch::NotTest,
        }
    }

    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        match node.kind() {
            "annotation" => kotlin_test_annotation(node, source),
            kind if KOTLIN_CLASS_LIKE_KINDS.contains(&kind) => {
                kotlin_test_spec_supertype(node, source)
            }
            "call_expression" => kotlin_test_dsl_call(node, source),
            "infix_expression" => kotlin_test_should_block(node, source),
            _ => false,
        }
    }

    // String literals are not foreign: interpolated expressions run as part
    // of the test, and plain string contents hold no call nodes.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_declaration" | "class_declaration" | "object_declaration"
        )
    }

    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        if node.kind() == "infix_expression" {
            let children = named_children(node);
            let [left, operator, right] = children.as_slice() else {
                return None;
            };
            if operator.kind() == "simple_identifier"
                && KOTEST_SHOULD_INFIX.contains(&kotlin_identifier_text(*operator, source))
            {
                // A negative matcher only excludes a value, so it pins no
                // expected output to over-specify; constant and identical
                // operands still fix its result.
                if kotlin_identifier_text(*operator, source).starts_with("shouldNot") {
                    let shape = test_detection::comparison_assertion_shape(
                        *left,
                        *right,
                        Common::Meaningful,
                        source,
                        weights,
                        self,
                    );
                    return Some(match shape {
                        AssertionShape::Classified { .. } => {
                            AssertionShape::Common(Common::Meaningful)
                        }
                        shape => shape,
                    });
                }
                return Some(AssertionShape::ExpectedComparison {
                    actual: *left,
                    expected: *right,
                    otherwise: Common::Meaningful,
                });
            }
            return None;
        }
        if node.kind() != "call_expression" {
            return None;
        }
        let callee = kotlin_callee(node)?;
        if callee.kind() != "simple_identifier" {
            return None;
        }
        let name = kotlin_identifier_text(callee, source);
        let args = kotlin_call_argument_exprs(node);
        if KOTLIN_TEST_ASSERTION_CALLS.contains(&name) {
            // Positional operands are named only by convention, so both are
            // checked; named arguments are resolved by label first.
            if matches!(name, "assertEquals" | "assertSame")
                && let Some((expected, actual)) = kotlin_equality_operands(node, source)
            {
                let shape = test_detection::comparison_assertion_shape(
                    expected,
                    actual,
                    Common::Meaningful,
                    source,
                    weights,
                    self,
                );
                if !matches!(shape, AssertionShape::Common(Common::Meaningful)) {
                    return Some(shape);
                }
            }
            if matches!(name, "assertTrue" | "assertFalse")
                && args.last().is_some_and(|arg| {
                    (name == "assertTrue" && node_text(*arg, source) == "true")
                        || (name == "assertFalse" && node_text(*arg, source) == "false")
                })
            {
                return Some(AssertionShape::Common(Common::ConstantTruth));
            }
            if KOTLIN_SHALLOW_ASSERTION_CALLS.contains(&name) && args.len() <= 2 {
                return Some(AssertionShape::Common(Common::NullnessOnly));
            }
            return Some(AssertionShape::Classified {
                kind: "junit-assertion".into(),
                score: 0,
                shallow: KOTLIN_SHALLOW_ASSERTION_CALLS.contains(&name),
                meaningful: !KOTLIN_SHALLOW_ASSERTION_CALLS.contains(&name),
                reasons: vec!["meaningful-assertion".into()],
            });
        }
        let kind = if KOTLIN_MOCK_VERIFY_CALLS.contains(&name) {
            "mock-verification"
        } else if KOTLIN_THROW_ASSERTION_CALLS.contains(&name) {
            "junit-assertion"
        } else {
            return None;
        };
        Some(AssertionShape::Classified {
            kind: kind.into(),
            score: 0,
            shallow: false,
            meaningful: true,
            reasons: vec!["meaningful-assertion".into()],
        })
    }

    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        is_constant_kotlin_expression(node)
    }

    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        // A raw string has three-quote delimiters on each side.
        (node.kind() == "string_literal" && is_constant_kotlin_expression(node)).then(|| {
            let text = node_text(node, source);
            let delimiters = if text.starts_with("\"\"\"") { 6 } else { 2 };
            text.len().saturating_sub(delimiters)
        })
    }

    fn symbol(&self, file: &ProjectFile, case: &TestCase<'_>) -> String {
        self.analyzer
            .and_then(|a| {
                a.enclosing_code_unit(
                    file,
                    &brokk_bifrost_core::analyzer::tree_walk::node_range(case.node),
                )
            })
            .map(|cu| cu.fq_name())
            .unwrap_or_else(|| rel_path_string(file))
    }
}

pub fn detect_kotlin_test_assertion_smells(
    analyzer: &dyn CodeUnitIndex,
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let Some(tree) = parse_kotlin_tree_for_tests(source) else {
        return Vec::new();
    };
    let mut findings = test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &KotlinSyntax {
            analyzer: Some(analyzer),
        },
        usize::MAX,
    )
    .findings;
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.enclosing_fq_name.cmp(&b.enclosing_fq_name))
            .then_with(|| a.start_byte.cmp(&b.start_byte))
    });
    findings
}

fn parse_kotlin_tree_for_tests(source: &str) -> Option<tree_sitter::Tree> {
    crate::kotlin::language::parse_tree(source)
}
fn kotlin_function_is_junit_test(function: Node<'_>, source: &str) -> bool {
    KOTLIN_TEST_ANNOTATIONS
        .iter()
        .any(|name| kotlin_declaration_has_annotation(function, name, source))
}
fn kotlin_function_body_node(function: Node<'_>) -> Option<Node<'_>> {
    named_children(function)
        .into_iter()
        .find(|child| child.kind() == "function_body")
}

fn kotlin_call_argument_exprs(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(value_arguments) = kotlin_value_arguments(call) else {
        return Vec::new();
    };
    named_children(value_arguments)
        .into_iter()
        .filter(|child| child.kind() == "value_argument")
        .filter_map(kotlin_value_argument_expr)
        .collect()
}

/// The `expected` and `actual` arguments of a kotlin.test equality call:
/// labeled arguments by their label (`assertEquals(message = m, actual = a,
/// expected = e)`), otherwise the leading positional arguments in order.
fn kotlin_equality_operands<'tree>(
    call: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let value_arguments = kotlin_value_arguments(call)?;
    let (mut expected, mut actual, mut positional) = (None, None, Vec::new());
    for argument in named_children(value_arguments)
        .into_iter()
        .filter(|child| child.kind() == "value_argument")
    {
        let value = kotlin_value_argument_expr(argument)?;
        match named_children(argument).first() {
            Some(label) if kotlin_named_argument_label(argument, *label) => {
                match kotlin_identifier_text(*label, source) {
                    "expected" => expected = Some(value),
                    "actual" => actual = Some(value),
                    _ => {}
                }
            }
            _ => positional.push(value),
        }
    }
    let mut positional = positional.into_iter();
    Some((
        expected.or_else(|| positional.next())?,
        actual.or_else(|| positional.next())?,
    ))
}

/// The value expression a `value_argument` carries, skipping the label of a
/// named argument (`foo(name = 1)`).
fn kotlin_value_argument_expr(argument: Node<'_>) -> Option<Node<'_>> {
    named_children(argument)
        .into_iter()
        .find(|child| !kotlin_named_argument_label(argument, *child))
}

fn is_constant_kotlin_expression(node: Node<'_>) -> bool {
    match node.kind() {
        "string_literal" => !named_children(node).into_iter().any(|child| {
            matches!(
                child.kind(),
                "interpolated_expression" | "interpolated_identifier"
            )
        }),
        kind => KOTLIN_CONSTANT_LITERAL_KINDS.contains(&kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualified_annotations_and_empty_spec_bodies_are_test_evidence() {
        // These exercise the whole file classifier; empty spec bodies keep DSL
        // calls from masking a failed supertype-evidence check.
        for (source, expected) in [
            ("@org.junit.jupiter.api.Test fun example() {}", true),
            (
                "@org.junit.jupiter.params.ParameterizedTest(name = \"case\") fun example() {}",
                true,
            ),
            (
                "class Spec : io.kotest.core.spec.style.StringSpec({})",
                true,
            ),
            ("class Shipping : Runnable { override fun run() {} }", false),
            ("@org.example.Production fun example() {}", false),
            ("fun example() {}", false),
        ] {
            let tree = crate::kotlin::language::parse_tree(source).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{source}: {}",
                tree.root_node().to_sexp()
            );
            assert_eq!(
                kotlin_contains_tests(tree.root_node(), source),
                expected,
                "{source}"
            );
        }
    }
}
