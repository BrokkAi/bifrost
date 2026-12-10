//! The shared tree walk behind every language's test detection: whether a file
//! contains tests, which nodes are test cases, and which calls in a test body
//! are assertions.
//!
//! Shared code owns the algorithm: the iterative walk, the scope rules that
//! keep nested test cases and foreign scopes out of a test body, the work
//! budget, operand comparison and finding assembly. A language supplies only
//! grammar rules through [`TestSyntax`]: how a test case is recognized and
//! where its body is, which subtrees are foreign scopes, its assertion
//! vocabulary and its literal kinds. Comments are tree extras and are never
//! visited, so assertion-like text in a comment cannot match.

use super::ProjectFile;
use super::model::{TestAssertionAnalysis, TestAssertionWeights};
use super::test_assertions::{
    CommonTestAssertionKind, TestAssertionSignal, append_test_assertion_findings,
    classify_common_test_assertion, compact_assertion_excerpt,
};
use super::tree_walk::{
    WalkControl, push_named_children_reversed, unwrap_parenthesized_expression,
    walk_named_tree_preorder, walk_tree_preorder,
};
use crate::hash::HashSet;
use tree_sitter::Node;

/// Maximum characters of a finding excerpt.
pub const TEST_ASSERTION_EXCERPT_MAX_LEN: usize = 180;
const MIN_ASSERTION_NODE_BUDGET: usize = 10_000;
const MAX_ASSERTION_NODE_BUDGET: usize = 1_000_000;
const ASSERTION_NODES_PER_CANDIDATE: usize = 100;

/// One test case found by a language's [`TestSyntax::test_case`].
pub struct TestCase<'tree> {
    /// The name the finding symbol uses (see [`TestSyntax::symbol`]).
    pub name: String,
    /// The test definition. Findings about the whole test anchor at its start
    /// and quote its text.
    pub node: Node<'tree>,
    /// The subtree searched for assertions; may be `node` itself.
    pub body: Node<'tree>,
}

/// What a node is to test detection.
pub enum TestCaseMatch<'tree> {
    NotTest,
    Test(TestCase<'tree>),
    /// Test-framework support code that is neither a test nor holds one, such
    /// as a pytest fixture. Its subtree is not searched.
    Excluded,
}

/// How a recognized assertion is classified.
pub enum AssertionShape<'tree> {
    /// A fixed common class.
    Common(CommonTestAssertionKind),
    /// An assertion comparing two operands. Shared code classifies two
    /// constant literals as constant equality, equal operands as
    /// self-comparison, an oversized static string operand as an
    /// overspecified literal, and anything else as `otherwise`.
    Comparison {
        left: Node<'tree>,
        right: Node<'tree>,
        otherwise: CommonTestAssertionKind,
    },
    /// A comparison whose syntax structurally separates the actual value from
    /// the expected one, such as AssertJ's `assertThat(actual).isEqualTo(expected)`
    /// or an infix `actual shouldBe expected`. Positional forms such as
    /// `assertEquals(a, b)` name their operands only by convention (and
    /// named arguments can reorder them), so they use
    /// [`AssertionShape::Comparison`]. Classified like
    /// [`AssertionShape::Comparison`], except that only the expected operand
    /// can be an overspecified literal: a long actual value is the input under
    /// test, not an over-specific expectation.
    ExpectedComparison {
        actual: Node<'tree>,
        expected: Node<'tree>,
        otherwise: CommonTestAssertionKind,
    },
    /// A language-specific class the language scores itself.
    Classified {
        kind: String,
        score: i32,
        shallow: bool,
        meaningful: bool,
        reasons: Vec<String>,
    },
}

/// One language's grammar rules for test detection.
pub trait TestSyntax {
    /// Classify `node` as a test case, excluded support code, or neither.
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree>;

    /// Whether `node` marks a file as containing tests although it is not a
    /// test case itself, such as a test-class superclass or a test annotation
    /// outside a method. Consulted only by [`tree_contains_tests`].
    fn is_test_evidence(&self, _node: Node<'_>, _source: &str) -> bool {
        false
    }

    /// Whether `node`, inside a test body, opens a scope whose code does not
    /// run as part of the test: nested function, class and lambda
    /// definitions, deferred blocks, or literals. Assertions inside it do not
    /// count for the enclosing test; test cases inside it are still found.
    fn is_foreign_scope(&self, node: Node<'_>, source: &str) -> bool;

    /// Recognize `node` as an assertion. A recognized assertion's subtree is
    /// still searched: chained assertion APIs such as chai nest one assertion
    /// inside another (`expect(x).to.be.true.and.equal(y)`), so a hook must
    /// recognize each assertion at exactly one node.
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>>;

    /// Whether `node` (already unparenthesized) is a constant literal.
    fn is_constant_literal(&self, node: Node<'_>, source: &str) -> bool;

    /// The byte length of the static contents of `node` (already
    /// unparenthesized) when it is a string literal without interpolation.
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize>;

    /// Whether `test_case` is certainly a test rather than a heuristic shape
    /// that ordinary code shares, such as a JS/TS member subtest
    /// `t.test(name, fn)` (Yup's `schema.test(...)` looks the same). Only a
    /// definite test proves its file contains tests and takes its subtree
    /// away from an enclosing test; a heuristic case is still analyzed as its
    /// own test, and its assertions also count for the enclosing one, which
    /// may simply be running it.
    fn is_definite_test(&self, _test_case: &TestCase<'_>, _source: &str) -> bool {
        true
    }

    /// The finding symbol for a test case.
    fn symbol(&self, file: &ProjectFile, test_case: &TestCase<'_>) -> String {
        format!("{}::{}", file, test_case.name)
    }
}

/// Whether the tree holds a test case that proves it contains tests, or other
/// test evidence.
pub fn tree_contains_tests(root: Node<'_>, source: &str, syntax: &impl TestSyntax) -> bool {
    let mut found = false;
    walk_named_tree_preorder(root, true, |node| match syntax.test_case(node, source) {
        TestCaseMatch::Test(test_case) if syntax.is_definite_test(&test_case, source) => {
            found = true;
            WalkControl::Break
        }
        TestCaseMatch::Test(_) => WalkControl::Continue,
        TestCaseMatch::Excluded => WalkControl::SkipChildren,
        TestCaseMatch::NotTest if syntax.is_test_evidence(node, source) => {
            found = true;
            WalkControl::Break
        }
        TestCaseMatch::NotTest => WalkControl::Continue,
    });
    found
}

/// Every test case in the tree, in source preorder, nested ones included.
pub fn tree_test_cases<'tree>(
    root: Node<'tree>,
    source: &'tree str,
    syntax: &impl TestSyntax,
) -> Vec<TestCase<'tree>> {
    let mut cases = Vec::new();
    walk_named_tree_preorder(root, true, |node| match syntax.test_case(node, source) {
        TestCaseMatch::Test(test_case) => {
            cases.push(test_case);
            WalkControl::Continue
        }
        TestCaseMatch::Excluded => WalkControl::SkipChildren,
        TestCaseMatch::NotTest => WalkControl::Continue,
    });
    cases
}

/// Detect assertion smells in every test case of the tree.
///
/// `max_candidates` bounds the work: each test case consumes one candidate per
/// assertion (at least one), the walk visits at most a proportional number of
/// nodes, and findings are capped at `max_candidates`. Exceeding any bound
/// stops the walk and reports the analysis as truncated. `usize::MAX` means
/// unbounded.
pub fn detect_test_assertion_smells(
    file: &ProjectFile,
    root: Node<'_>,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
    max_candidates: usize,
) -> TestAssertionAnalysis {
    let mut findings = Vec::new();
    let mut inspected_candidates = 0usize;
    let mut remaining_nodes = assertion_node_budget(max_candidates);
    let mut truncated = false;
    // Scan roots for test cases. A test case's own subtree is searched once,
    // by the assertion walk, which defers nested test cases and foreign
    // scopes back to this stack so every node is visited once and test cases
    // are still found in source preorder.
    let mut stack = vec![root];
    // A heuristic nested test is walked through by its enclosing test and
    // scanned again as its own test, so the tests inside it are deferred by
    // both walks; each node is scheduled once.
    let mut scheduled = HashSet::default();
    let mut analyzed = HashSet::default();
    'scan: while let Some(node) = stack.pop() {
        if remaining_nodes == 0 {
            truncated = true;
            break;
        }
        remaining_nodes -= 1;
        if node.is_extra() {
            continue;
        }
        let test_case = match syntax.test_case(node, source) {
            TestCaseMatch::NotTest => {
                push_named_children_reversed(node, &mut stack);
                continue;
            }
            TestCaseMatch::Excluded => continue,
            TestCaseMatch::Test(test_case) => test_case,
        };
        // A test can be reached both as a deferred node and through the scan
        // of a declaration's parameters; it is analyzed once.
        if !analyzed.insert(node.id()) {
            continue;
        }
        if inspected_candidates >= max_candidates {
            truncated = true;
            break;
        }
        let mut deferred = Vec::new();
        let Some(assertions) = collect_assertions(
            &test_case,
            source,
            weights,
            syntax,
            max_candidates - inspected_candidates,
            &mut remaining_nodes,
            &mut deferred,
        ) else {
            truncated = true;
            break 'scan;
        };
        inspected_candidates += assertions.len().max(1);
        append_test_assertion_findings(
            file,
            syntax.symbol(file, &test_case),
            compact_assertion_excerpt(
                node_text(test_case.node, source),
                TEST_ASSERTION_EXCERPT_MAX_LEN,
            ),
            test_case.node.start_byte(),
            &assertions,
            weights,
            &mut findings,
        );
        if findings.len() > max_candidates {
            findings.truncate(max_candidates);
            truncated = true;
            break;
        }
        stack.extend(
            deferred
                .into_iter()
                .filter(|node| scheduled.insert(node.id()))
                .rev(),
        );
        // The rest of the test declaration (its name, parameters and default
        // values) is scanned like any other code, before the deferred body
        // nodes, so a test declared there is still found.
        push_declaration_outside_body(&test_case, &mut stack);
    }
    TestAssertionAnalysis {
        findings,
        inspected_candidates: Some(inspected_candidates),
        truncated,
    }
}

/// Push the named nodes of `test_case.node` that lie off the path to its body,
/// so tests declared there are scanned too. Outer levels pop first, each level
/// in source order. A body beside its declaration (not inside it) leaves
/// nothing to push.
fn push_declaration_outside_body<'tree>(test_case: &TestCase<'tree>, stack: &mut Vec<Node<'tree>>) {
    let (node, body) = (test_case.node, test_case.body);
    if node == body
        || !(node.start_byte() <= body.start_byte() && body.end_byte() <= node.end_byte())
    {
        return;
    }
    let mut off_path = Vec::new();
    let mut current = body;
    while current != node {
        let Some(parent) = current.parent() else {
            return;
        };
        let mut cursor = parent.walk();
        let siblings: Vec<_> = parent
            .named_children(&mut cursor)
            .filter(|child| *child != current && !child.is_extra())
            .collect();
        off_path.push(siblings);
        current = parent;
    }
    // `off_path` runs from the innermost level outward.
    for level in off_path {
        stack.extend(level.into_iter().rev());
    }
}

/// The assertions of one test body, or `None` when a budget ran out. Nested
/// test cases and foreign scopes are pushed to `deferred` in source order.
fn collect_assertions<'tree>(
    test_case: &TestCase<'tree>,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
    max_assertions: usize,
    remaining_nodes: &mut usize,
    deferred: &mut Vec<Node<'tree>>,
) -> Option<Vec<TestAssertionSignal>> {
    let body = test_case.body;
    let mut assertions = Vec::new();
    let mut exhausted = false;
    walk_named_tree_preorder(body, true, |node| {
        if *remaining_nodes == 0 {
            exhausted = true;
            return WalkControl::Break;
        }
        *remaining_nodes -= 1;
        if node.is_extra() {
            return WalkControl::SkipChildren;
        }
        // The body root may itself be a nested test, as in an expression-bodied
        // callback `test('outer', () => test('inner', ...))`. It is never a
        // foreign scope or an excluded subtree of its own test: a language may
        // mark a body that sits beside its test head as excluded so the scan
        // does not visit it twice.
        let nested = match syntax.test_case(node, source) {
            TestCaseMatch::Test(nested) if node != test_case.node => {
                // Scanned later as its own test either way; a heuristic case
                // keeps its assertions in the enclosing test too.
                deferred.push(node);
                if syntax.is_definite_test(&nested, source) {
                    return WalkControl::SkipChildren;
                }
                false
            }
            TestCaseMatch::Test(_) | TestCaseMatch::NotTest => false,
            TestCaseMatch::Excluded => node != body,
        };
        if nested || (node != body && syntax.is_foreign_scope(node, source)) {
            deferred.push(node);
            return WalkControl::SkipChildren;
        }
        let Some(shape) = syntax.assertion(node, source, weights) else {
            return WalkControl::Continue;
        };
        if assertions.len() >= max_assertions {
            exhausted = true;
            return WalkControl::Break;
        }
        assertions.push(assertion_signal(node, shape, source, weights, syntax));
        WalkControl::Continue
    });
    (!exhausted).then_some(assertions)
}

fn assertion_signal(
    node: Node<'_>,
    shape: AssertionShape<'_>,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
) -> TestAssertionSignal {
    let excerpt =
        compact_assertion_excerpt(node_text(node, source), TEST_ASSERTION_EXCERPT_MAX_LEN);
    let start_byte = node.start_byte();
    let shape = match shape {
        AssertionShape::Comparison {
            left,
            right,
            otherwise,
        } => comparison_assertion_shape(left, right, otherwise, source, weights, syntax),
        AssertionShape::ExpectedComparison {
            actual,
            expected,
            otherwise,
        } => expected_comparison_assertion_shape(
            actual, expected, otherwise, source, weights, syntax,
        ),
        shape => shape,
    };
    let kind = match shape {
        AssertionShape::Common(kind) => kind,
        AssertionShape::Comparison { .. } | AssertionShape::ExpectedComparison { .. } => {
            unreachable!("comparisons were resolved above")
        }
        AssertionShape::Classified {
            kind,
            score,
            shallow,
            meaningful,
            reasons,
        } => {
            return TestAssertionSignal {
                kind,
                score,
                shallow,
                meaningful,
                reasons,
                excerpt,
                start_byte,
            };
        }
    };
    let classification = classify_common_test_assertion(kind, weights);
    TestAssertionSignal {
        kind: classification.kind.to_string(),
        score: classification.score,
        shallow: classification.shallow,
        meaningful: matches!(kind, CommonTestAssertionKind::Meaningful),
        reasons: vec![classification.kind.to_string()],
        excerpt,
        start_byte,
    }
}

/// Classify a comparison of two operands. Hooks whose operands live in a
/// separately parsed fragment tree (for example Rust macro arguments) call this
/// directly, because their nodes cannot outlive the hook; the driver resolves
/// [`AssertionShape::Comparison`] through it as well. Both trees must index
/// `source`.
pub fn comparison_assertion_shape(
    left: Node<'_>,
    right: Node<'_>,
    otherwise: CommonTestAssertionKind,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
) -> AssertionShape<'static> {
    let (left, right) = (unwrap_operand(left), unwrap_operand(right));
    classify_comparison(
        left,
        right,
        &[left, right],
        otherwise,
        source,
        weights,
        syntax,
    )
}

/// [`comparison_assertion_shape`] for an [`AssertionShape::ExpectedComparison`]:
/// only `expected` is checked for an overspecified literal.
pub fn expected_comparison_assertion_shape(
    actual: Node<'_>,
    expected: Node<'_>,
    otherwise: CommonTestAssertionKind,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
) -> AssertionShape<'static> {
    let (actual, expected) = (unwrap_operand(actual), unwrap_operand(expected));
    classify_comparison(
        actual,
        expected,
        &[expected],
        otherwise,
        source,
        weights,
        syntax,
    )
}

/// Strip grouping parentheses, skipping comments inside them, as in
/// `(/* expected */ value)`: the operand reading every comparison uses, for
/// hooks that pre-check operands themselves.
pub fn unwrap_operand(node: Node<'_>) -> Node<'_> {
    unwrap_parenthesized_expression(node)
}

/// Classify unparenthesized operands; `literal_candidates` are the operands
/// that may be overspecified literals.
fn classify_comparison(
    left: Node<'_>,
    right: Node<'_>,
    literal_candidates: &[Node<'_>],
    otherwise: CommonTestAssertionKind,
    source: &str,
    weights: &TestAssertionWeights,
    syntax: &impl TestSyntax,
) -> AssertionShape<'static> {
    // Two constants compare the same way on every run, equal or not.
    if syntax.is_constant_literal(left, source) && syntax.is_constant_literal(right, source) {
        return AssertionShape::Common(CommonTestAssertionKind::ConstantEquality);
    }
    if same_operand(left, right, source) {
        return AssertionShape::Common(CommonTestAssertionKind::SelfComparison);
    }
    let threshold = weights.large_literal_length_threshold.max(0) as usize;
    if literal_candidates.iter().any(|operand| {
        syntax
            .static_string_len(*operand, source)
            .is_some_and(|len| len >= threshold)
    }) {
        return AssertionShape::Classified {
            kind: "overspecified-literal".to_string(),
            score: weights.overspecified_literal_weight,
            shallow: false,
            meaningful: false,
            reasons: vec!["overspecified-literal".to_string()],
        };
    }
    AssertionShape::Common(otherwise)
}

/// Whether two operands are the same expression: the same leaf tokens, so
/// whitespace inside string contents stays data and comments do not change
/// identity. Inner parentheses are tokens because they can change grouping
/// (`(a + b) * c` is not `a + (b * c)`); callers strip only the outer ones.
pub fn same_operand(left: Node<'_>, right: Node<'_>, source: &str) -> bool {
    operand_tokens(left, source) == operand_tokens(right, source)
}

fn operand_tokens<'source>(node: Node<'_>, source: &'source str) -> Vec<(u16, &'source str)> {
    let mut tokens = Vec::new();
    walk_tree_preorder(node, true, |current| {
        if current.is_extra() {
            return WalkControl::SkipChildren;
        }
        if current.child_count() == 0 {
            tokens.push((current.kind_id(), node_text(current, source)));
        }
        WalkControl::Continue
    });
    tokens
}

fn node_text<'source>(node: Node<'_>, source: &'source str) -> &'source str {
    source
        .get(node.start_byte()..node.end_byte())
        .expect("tree-sitter node bytes lie inside the parsed source")
}

fn assertion_node_budget(max_candidates: usize) -> usize {
    if max_candidates == usize::MAX {
        return usize::MAX;
    }
    max_candidates
        .saturating_mul(ASSERTION_NODES_PER_CANDIDATE)
        .clamp(MIN_ASSERTION_NODE_BUDGET, MAX_ASSERTION_NODE_BUDGET)
}
