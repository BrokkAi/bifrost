use crate::java::declarations::{node_text, parse_tree};
use crate::java::exceptions::named_child_by_kind;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::{
    CommonTestAssertionKind as Common, compact_assertion_excerpt,
};
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use brokk_bifrost_core::analyzer::{CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::path_utils::rel_path_string;
use tree_sitter::Node;

const TEST_ASSERTION_EXCERPT_MAX_LEN: usize = 180;

const TEST_ANNOTATIONS: &[&str] = &[
    "Test",
    "ParameterizedTest",
    "RepeatedTest",
    "TestFactory",
    "TestTemplate",
];
const JUNIT_ASSERTION_NAMES: &[&str] = &[
    "assertArrayEquals",
    "assertDoesNotThrow",
    "assertEquals",
    "assertFalse",
    "assertInstanceOf",
    "assertIterableEquals",
    "assertLinesMatch",
    "assertNotEquals",
    "assertNotNull",
    "assertNotSame",
    "assertNull",
    "assertSame",
    "assertThrows",
    "assertThrowsExactly",
    "assertTimeout",
    "assertTimeoutPreemptively",
    "assertTrue",
    "fail",
];
const SHALLOW_ASSERTION_NAMES: &[&str] = &["assertNotNull", "assertNull", "assertInstanceOf"];
const ASSERTJ_TERMINAL_NAMES: &[&str] = &[
    "isEqualTo",
    "isSameAs",
    "isNotEqualTo",
    "isTrue",
    "isFalse",
    "isNull",
    "isNotNull",
    "isInstanceOf",
    "hasMessage",
    "hasMessageContaining",
    "containsExactly",
    "containsExactlyInAnyOrder",
];
const ASSERTJ_SHALLOW_TERMINAL_NAMES: &[&str] = &["isNull", "isNotNull", "isInstanceOf"];
const MOCKITO_VERIFY_NAMES: &[&str] = &[
    "verify",
    "verifyNoInteractions",
    "verifyNoMoreInteractions",
    "verifyZeroInteractions",
    "inOrder",
];
const CONSTANT_LITERAL_TYPES: &[&str] = &[
    "string_literal",
    "character_literal",
    "decimal_integer_literal",
    "hex_integer_literal",
    "octal_integer_literal",
    "binary_integer_literal",
    "decimal_floating_point_literal",
    "hex_floating_point_literal",
    "true",
    "false",
    "null_literal",
];

const TEST_ASSERTION_KIND_JUNIT: &str = "junit-assertion";
const TEST_ASSERTION_KIND_ASSERTJ: &str = "assertj-assertion";
const TEST_ASSERTION_KIND_MOCK_VERIFICATION: &str = "mock-verification";
const TEST_ASSERTION_KIND_ANONYMOUS_TEST_DOUBLE: &str = "anonymous-test-double";
const TEST_ASSERTION_REASON_REUSABLE_TEST_DOUBLE: &str = "reusable-test-double-candidate";

pub fn java_source_contains_tests(root: Node<'_>, source: &str) -> bool {
    test_detection::tree_contains_tests(root, source, &JavaSyntax { analyzer: None })
}

struct JavaSyntax<'a> {
    analyzer: Option<&'a dyn CodeUnitIndex>,
}

impl TestSyntax for JavaSyntax<'_> {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        if node.kind() == "method_declaration"
            && is_test_method(node, source)
            && let Some(body) = node.child_by_field_name("body")
        {
            return TestCaseMatch::Test(TestCase {
                name: String::new(),
                node,
                body,
            });
        }
        TestCaseMatch::NotTest
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        match node.kind() {
            "marker_annotation" | "annotation" => java_test_annotation(node, source),
            "class_declaration" => java_extends_testcase(node, source),
            _ => false,
        }
    }
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            // An anonymous class body's instance initializers and field
            // initializers run when the test constructs it; only its methods
            // are deferred.
            "method_declaration" | "class_declaration" | "interface_declaration" | "string_literal"
        )
    }
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        if node.kind() != "method_invocation" {
            return None;
        }
        let name = method_invocation_name(node, source)?;
        let args = argument_nodes(node);
        let (kind, shallow, meaningful) = if JUNIT_ASSERTION_NAMES.contains(&name.as_str()) {
            (
                TEST_ASSERTION_KIND_JUNIT,
                SHALLOW_ASSERTION_NAMES.contains(&name.as_str()),
                name != "fail",
            )
        } else if MOCKITO_VERIFY_NAMES.contains(&name.as_str()) {
            (TEST_ASSERTION_KIND_MOCK_VERIFICATION, false, true)
        } else if ASSERTJ_TERMINAL_NAMES.contains(&name.as_str())
            && assert_that_argument(node, source).is_some()
        {
            (
                TEST_ASSERTION_KIND_ASSERTJ,
                ASSERTJ_SHALLOW_TERMINAL_NAMES.contains(&name.as_str()),
                true,
            )
        } else {
            return None;
        };
        // A positional assertEquals names its operands only by convention, and
        // JUnit 4 and 5 place the message differently, so both operands are
        // checked. AssertJ's subject and matcher argument are structurally
        // actual and expected.
        let shape = if matches!(name.as_str(), "assertEquals" | "assertSame") {
            comparable_assertion_operands(&args).map(|(expected, actual)| {
                test_detection::comparison_assertion_shape(
                    expected,
                    actual,
                    Common::Meaningful,
                    source,
                    weights,
                    self,
                )
            })
        } else if matches!(name.as_str(), "isEqualTo" | "isSameAs" | "hasMessage")
            && args.len() == 1
        {
            // Equality is judged against the assertThat subject only when the
            // chain preserves it and the matcher compares the subject itself;
            // otherwise (`extracting(...)`, `hasMessage` on a throwable) the
            // receiver chain stands for the actual value, so only the expected
            // literal is checked.
            let preserved = (name != "hasMessage")
                .then(|| assert_that_subject(node, source))
                .flatten();
            preserved
                .or_else(|| node.child_by_field_name("object"))
                .map(|actual| {
                    test_detection::expected_comparison_assertion_shape(
                        actual,
                        args[0],
                        Common::Meaningful,
                        source,
                        weights,
                        self,
                    )
                })
        } else if matches!(
            name.as_str(),
            "containsExactly" | "containsExactlyInAnyOrder"
        ) {
            // Each vararg is an expected element of an exact collection match.
            let actual = node.child_by_field_name("object");
            // Only an oversized literal can change the result, so the
            // receiver is compared only for those elements.
            let threshold = weights.large_literal_length_threshold.max(0) as usize;
            actual.and_then(|actual| {
                args.iter()
                    .filter(|expected| {
                        self.static_string_len(test_detection::unwrap_operand(**expected), source)
                            .is_some_and(|len| len >= threshold)
                    })
                    .map(|expected| {
                        test_detection::expected_comparison_assertion_shape(
                            actual,
                            *expected,
                            Common::Meaningful,
                            source,
                            weights,
                            self,
                        )
                    })
                    .find(|shape| matches!(shape, AssertionShape::Classified { .. }))
            })
        } else {
            None
        };
        if let Some(shape) = shape
            && !matches!(shape, AssertionShape::Common(Common::Meaningful))
        {
            return Some(shape);
        }
        let truth_arg = if matches!(name.as_str(), "assertTrue" | "assertFalse") {
            args.last().copied()
        } else if matches!(name.as_str(), "isTrue" | "isFalse") {
            assert_that_subject(node, source)
        } else {
            None
        };
        if let Some(arg) = truth_arg {
            if (matches!(name.as_str(), "assertTrue" | "isTrue") && arg.kind() == "true")
                || (matches!(name.as_str(), "assertFalse" | "isFalse") && arg.kind() == "false")
            {
                return Some(AssertionShape::Common(Common::ConstantTruth));
            }
            if is_self_comparison(arg, source) {
                return Some(AssertionShape::Common(Common::SelfComparison));
            }
        }
        if (matches!(name.as_str(), "assertNull" | "assertNotNull") && args.len() <= 2)
            || (kind == TEST_ASSERTION_KIND_ASSERTJ && shallow)
        {
            return Some(AssertionShape::Common(Common::NullnessOnly));
        }
        Some(AssertionShape::Classified {
            kind: kind.into(),
            score: 0,
            shallow,
            meaningful: meaningful && !shallow,
            reasons: Vec::new(),
        })
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        is_constant_expression(node)
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        (node.kind() == "string_literal").then(|| node_text(node, source).len().saturating_sub(2))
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

fn java_test_annotation(node: Node<'_>, source: &str) -> bool {
    let Some(name) = node
        .child_by_field_name("name")
        .or_else(|| first_named_descendant(node, &["identifier", "scoped_identifier"]))
    else {
        return false;
    };
    let Some(final_name) = final_identifier_text(name, source) else {
        return false;
    };
    matches!(
        final_name,
        "Test"
            | "ParameterizedTest"
            | "RepeatedTest"
            | "TestFactory"
            | "TestTemplate"
            | "Rule"
            | "ClassRule"
            | "Ignore"
            | "Disabled"
            | "Nested"
            | "BeforeEach"
            | "AfterEach"
            | "BeforeAll"
            | "AfterAll"
    )
}

fn java_extends_testcase(node: Node<'_>, source: &str) -> bool {
    let Some(superclass) = node.child_by_field_name("superclass") else {
        return false;
    };
    final_identifier_text(superclass, source).is_some_and(|name| name.ends_with("TestCase"))
}

fn first_named_descendant<'tree>(node: Node<'tree>, kinds: &[&str]) -> Option<Node<'tree>> {
    if kinds.contains(&node.kind()) {
        return Some(node);
    }
    let mut found = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(node, false, |candidate| {
        if kinds.contains(&candidate.kind()) {
            found = Some(candidate);
            brokk_bifrost_core::analyzer::tree_walk::WalkControl::Break
        } else {
            brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
        }
    });
    found
}

fn final_identifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut last = None;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if matches!(current.kind(), "identifier" | "type_identifier") {
            last = Some(node_text(current, source).trim());
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(current, &mut stack);
    }
    last.filter(|text| !text.is_empty())
}

pub fn detect_test_assertion_smells_java(
    analyzer: &dyn CodeUnitIndex,
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let Some(tree) = parse_tree(source) else {
        return Vec::new();
    };
    let syntax = JavaSyntax {
        analyzer: Some(analyzer),
    };
    let methods: Vec<_> = test_detection::tree_test_cases(tree.root_node(), source, &syntax)
        .into_iter()
        .map(|case| case.node)
        .collect();
    let anonymous_shape_counts = anonymous_test_double_shape_counts(&methods, source);
    let mut findings = test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &syntax,
        usize::MAX,
    )
    .findings;
    for method in methods {
        analyze_anonymous_test_doubles(
            analyzer,
            file,
            source,
            method,
            weights,
            &anonymous_shape_counts,
            &mut findings,
        );
    }
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.file.to_string().cmp(&b.file.to_string()))
            .then_with(|| a.enclosing_fq_name.cmp(&b.enclosing_fq_name))
            .then_with(|| a.start_byte.cmp(&b.start_byte))
    });
    findings
}

fn is_test_method(method: Node<'_>, source: &str) -> bool {
    let Some(modifiers) = named_child_by_kind(method, "modifiers") else {
        return false;
    };
    let mut cursor = modifiers.walk();
    modifiers
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "annotation" || child.kind() == "marker_annotation")
        .filter_map(|annotation| annotation.child_by_field_name("name"))
        .filter_map(|name| final_identifier_text(name, source))
        .any(|name| TEST_ANNOTATIONS.contains(&name))
}

fn analyze_anonymous_test_doubles(
    analyzer: &dyn CodeUnitIndex,
    file: &ProjectFile,
    source: &str,
    method: Node<'_>,
    weights: &TestAssertionWeights,
    anonymous_shape_counts: &HashMap<String, i32>,
    out: &mut Vec<TestAssertionSmell>,
) {
    let creations = brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind(
        method,
        "object_creation_expression",
    );
    let enclosing = analyzer
        .enclosing_code_unit(
            file,
            &brokk_bifrost_core::analyzer::tree_walk::node_range(method),
        )
        .map(|cu| cu.fq_name())
        .unwrap_or_else(|| rel_path_string(file));
    for creation in creations {
        if named_child_by_kind(creation, "class_body").is_none()
            || creation.child_by_field_name("type").is_none()
        {
            continue;
        }
        let shape = anonymous_test_double_shape(creation, source);
        let repeated = anonymous_shape_counts.get(&shape).copied().unwrap_or(0) > 1;
        let score = if repeated {
            weights.repeated_anonymous_test_double_weight
        } else {
            weights.anonymous_test_double_weight
        };
        let mut reasons = vec![TEST_ASSERTION_KIND_ANONYMOUS_TEST_DOUBLE.to_string()];
        if repeated {
            reasons.push(TEST_ASSERTION_REASON_REUSABLE_TEST_DOUBLE.to_string());
        }
        add_test_smell(
            file,
            &enclosing,
            PendingTestSmell {
                assertion_kind: TEST_ASSERTION_KIND_ANONYMOUS_TEST_DOUBLE,
                score,
                assertion_count: 0,
                reasons,
                excerpt_source: source
                    .get(creation.start_byte()..creation.end_byte())
                    .unwrap_or(""),
                start_byte: creation.start_byte(),
            },
            out,
        );
    }
}

fn add_test_smell(
    file: &ProjectFile,
    enclosing: &str,
    smell: PendingTestSmell<'_>,
    out: &mut Vec<TestAssertionSmell>,
) {
    if smell.score <= 0 || smell.reasons.is_empty() {
        return;
    }
    out.push(TestAssertionSmell {
        file: file.clone(),
        enclosing_fq_name: enclosing.to_string(),
        assertion_kind: smell.assertion_kind.to_string(),
        score: smell.score,
        assertion_count: smell.assertion_count,
        reasons: smell.reasons,
        excerpt: compact_assertion_excerpt(smell.excerpt_source, TEST_ASSERTION_EXCERPT_MAX_LEN),
        start_byte: smell.start_byte,
    });
}

fn method_invocation_name(invocation: Node<'_>, source: &str) -> Option<String> {
    let name_node = invocation.child_by_field_name("name")?;
    let text = source
        .get(name_node.start_byte()..name_node.end_byte())?
        .trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn argument_nodes(invocation: Node<'_>) -> Vec<Node<'_>> {
    let Some(arguments) = invocation.child_by_field_name("arguments") else {
        return Vec::new();
    };
    if arguments.kind() != "argument_list" {
        return Vec::new();
    }
    brokk_bifrost_core::analyzer::tree_walk::named_children(arguments)
}

/// The compared operands of a positional JUnit equality assertion: the first
/// two arguments, or the two after a leading string-literal message in the
/// four-argument form. The JUnit 4 and JUnit 5 three-argument overloads differ
/// in message position and cannot be told apart without types, so they keep
/// the pre-#7245 positional reading.
fn comparable_assertion_operands<'tree>(
    args: &[Node<'tree>],
) -> Option<(Node<'tree>, Node<'tree>)> {
    match args {
        [] | [_] => None,
        [message, expected, actual, _, ..] if is_string_literal(*message) => {
            Some((*expected, *actual))
        }
        [first, second, ..] => Some((*first, *second)),
    }
}

fn assert_that_argument<'tree>(invocation: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut candidate = invocation.child_by_field_name("object");
    while let Some(node) = candidate {
        if node.kind() != "method_invocation" {
            break;
        }
        let name_node = node.child_by_field_name("name")?;
        let name = source
            .get(name_node.start_byte()..name_node.end_byte())?
            .trim();
        if name == "assertThat" {
            return argument_nodes(node).into_iter().next();
        }
        candidate = node.child_by_field_name("object");
    }
    None
}

/// The `assertThat` argument when every link between it and `invocation`
/// keeps the same subject (descriptions such as `as`, chained checks such as
/// `isNotNull()`), so the matcher still tests that value; `None` after a
/// transforming link such as `extracting(...)`.
fn assert_that_subject<'tree>(invocation: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut node = invocation.child_by_field_name("object")?;
    loop {
        if node.kind() != "method_invocation" {
            return None;
        }
        match method_invocation_name(node, source)?.as_str() {
            "assertThat" => return argument_nodes(node).into_iter().next(),
            // Descriptions and chained checks (`isNotNull()`, `hasSize(n)`,
            // `doesNotContain(x)`) return the same assertion on the same subject.
            name if matches!(
                name,
                "as" | "describedAs" | "withFailMessage" | "overridingErrorMessage"
            ) || name.starts_with("is")
                || name.starts_with("has")
                || name.starts_with("doesNot") =>
            {
                node = node.child_by_field_name("object")?;
            }
            _ => return None,
        }
    }
}

fn is_self_comparison(node: Node<'_>, source: &str) -> bool {
    // Only an equality of identical operands is constant; `flag && flag` or
    // `x + x > 0` still depends on the value under test.
    if node.kind() == "binary_expression" {
        if !node
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "==" | "!="))
        {
            return false;
        }
        let left = node.child_by_field_name("left");
        let right = node.child_by_field_name("right");
        return left
            .zip(right)
            .is_some_and(|(l, r)| same_expression(l, r, source));
    }
    if node.kind() == "method_invocation"
        && method_invocation_name(node, source).as_deref() == Some("equals")
    {
        let Some(object_node) = node.child_by_field_name("object") else {
            return false;
        };
        return argument_nodes(node)
            .into_iter()
            .next()
            .is_some_and(|arg| same_expression(object_node, arg, source));
    }
    false
}

fn same_expression(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    test_detection::same_operand(left, right, source)
}

fn is_constant_expression(node: Node<'_>) -> bool {
    CONSTANT_LITERAL_TYPES.contains(&node.kind())
}

fn is_string_literal(node: Node<'_>) -> bool {
    node.kind() == "string_literal"
}

fn anonymous_test_double_shape_counts(
    test_methods: &[Node<'_>],
    source: &str,
) -> HashMap<String, i32> {
    let mut counts = HashMap::default();
    for method in test_methods
        .iter()
        .copied()
        .filter(|m| is_test_method(*m, source))
    {
        let creations = brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind(
            method,
            "object_creation_expression",
        );
        for creation in creations
            .into_iter()
            .filter(|creation| named_child_by_kind(*creation, "class_body").is_some())
        {
            let shape = anonymous_test_double_shape(creation, source);
            *counts.entry(shape).or_insert(0) += 1;
        }
    }
    counts
}

fn anonymous_test_double_shape(creation: Node<'_>, source: &str) -> String {
    let type_name = creation
        .child_by_field_name("type")
        .and_then(|node| source.get(node.start_byte()..node.end_byte()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("<unknown>");
    let methods = brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind(
        creation,
        "method_declaration",
    );
    let method_names = methods
        .into_iter()
        .filter_map(|method| {
            method
                .child_by_field_name("name")
                .and_then(|name| source.get(name.start_byte()..name.end_byte()))
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(ToString::to_string)
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{type_name}#{method_names}")
}

struct PendingTestSmell<'a> {
    assertion_kind: &'a str,
    score: i32,
    assertion_count: i32,
    reasons: Vec<String>,
    excerpt_source: &'a str,
    start_byte: usize,
}
