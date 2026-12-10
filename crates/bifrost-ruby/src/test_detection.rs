//! Ruby test-file recognition and test-assertion smell detection.
//!
//! `analyzer/ruby/tests.rs` in `brokk-bifrost-analysis` keeps the empty
//! `impl TestDetectionProvider for RubyAnalyzer` and the analyzer-bound
//! fixture suites; everything here is a pure function of a parsed file.

use crate::declarations::{extract_name_segments, parse_ruby_tree, ruby_node_text};
use crate::syntax::{
    call_method_node, ruby_call_arguments, ruby_first_call_argument,
    ruby_static_string_content_node,
};
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{
    TestAssertionAnalysis, TestAssertionSmell, TestAssertionWeights,
};
use brokk_bifrost_core::analyzer::test_assertions::{
    CommonTestAssertionKind, classify_common_test_assertion,
};
use brokk_bifrost_core::analyzer::test_detection::{
    AssertionShape, TestCase, TestCaseMatch, TestSyntax, detect_test_assertion_smells,
    tree_contains_tests,
};
use tree_sitter::Node;

const RSPEC_DESCRIPTION_MAX_LEN: usize = 180;

const MINITEST_ASSERTION_METHODS: &[&str] = &[
    "assert",
    "refute",
    "assert_empty",
    "refute_empty",
    "assert_equal",
    "refute_equal",
    "assert_in_delta",
    "refute_in_delta",
    "assert_in_epsilon",
    "refute_in_epsilon",
    "assert_includes",
    "refute_includes",
    "assert_instance_of",
    "refute_instance_of",
    "assert_kind_of",
    "refute_kind_of",
    "assert_match",
    "refute_match",
    "assert_nil",
    "refute_nil",
    "assert_operator",
    "refute_operator",
    "assert_output",
    "assert_path_exists",
    "refute_path_exists",
    "assert_pattern",
    "refute_pattern",
    "assert_predicate",
    "refute_predicate",
    "assert_raises",
    "assert_respond_to",
    "refute_respond_to",
    "assert_same",
    "refute_same",
    "assert_send",
    "assert_silent",
    "assert_throws",
    "flunk",
    "pass",
];

/// Heuristic detection of Ruby test files across the common frameworks:
/// RSpec, Minitest, and Test::Unit. Recognition is entirely parser-backed so
/// assertion-like text in comments and strings cannot classify a file as a
/// test.
pub fn ruby_contains_tests(root: Node<'_>, source: &str) -> bool {
    tree_contains_tests(root, source, &RubyTestSyntax)
}

struct RubyTestSyntax;

pub fn detect_ruby_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    detect_ruby_test_assertion_smells_limited(file, source, weights, usize::MAX).findings
}

pub fn detect_ruby_test_assertion_smells_limited(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
    max_candidates: usize,
) -> TestAssertionAnalysis {
    let Some(tree) = parse_ruby_tree(source) else {
        return TestAssertionAnalysis {
            findings: Vec::new(),
            inspected_candidates: Some(0),
            truncated: false,
        };
    };
    detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &RubyTestSyntax,
        max_candidates,
    )
}

impl TestSyntax for RubyTestSyntax {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        ruby_test_case(node, source).map_or(TestCaseMatch::NotTest, TestCaseMatch::Test)
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        match node.kind() {
            "method" => {
                ruby_method_name(node, source).is_some_and(|name| name.starts_with("test_"))
            }
            "class" => ruby_test_superclass(node, source),
            "call" => ruby_test_marker_call(node, source),
            _ => false,
        }
    }
    // Class, module and singleton-class bodies run when evaluation reaches
    // them, so only method definitions and deferred callables are foreign.
    fn is_foreign_scope(&self, node: Node<'_>, source: &str) -> bool {
        matches!(node.kind(), "method" | "singleton_method") || ruby_deferred_callable(node, source)
    }
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        (node.kind() == "call")
            .then(|| ruby_assertion_shape(node, source, weights))
            .flatten()
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        ruby_scalar_literal(node)
    }
    fn static_string_len(&self, node: Node<'_>, _: &str) -> Option<usize> {
        ruby_static_string_content_node(node)
            .map(|content| content.end_byte() - content.start_byte())
    }
}

fn ruby_test_case<'tree>(node: Node<'tree>, source: &'tree str) -> Option<TestCase<'tree>> {
    if node.kind() == "method" {
        let name = ruby_method_name(node, source)?;
        if !name.starts_with("test_") {
            return None;
        }
        return Some(TestCase {
            name: bounded_test_case_name(name),
            body: node.child_by_field_name("body").unwrap_or(node),
            node,
        });
    }
    if node.kind() != "call" || call_receiver(node).is_some() {
        return None;
    }
    let method = call_method_name(node, source)?;
    if !matches!(method, "it" | "specify") {
        return None;
    }
    let block = node.child_by_field_name("block")?;
    let description = ruby_first_call_argument(node)
        .and_then(ruby_static_string_content_node)
        .map(|content| ruby_node_text(content, source))
        .filter(|description| !description.is_empty())
        .unwrap_or(method);
    Some(TestCase {
        name: bounded_test_case_name(description),
        body: block.child_by_field_name("body").unwrap_or(block),
        node,
    })
}

fn ruby_assertion_shape<'tree>(
    call: Node<'tree>,
    source: &str,
    weights: &TestAssertionWeights,
) -> Option<AssertionShape<'tree>> {
    let method = call_method_name(call, source)?;
    let receiver = call_receiver(call);
    if matches!(method, "to" | "not_to" | "to_not") {
        let expectation = receiver?;
        let actual = if expectation.kind() == "call"
            && call_method_name(expectation, source) == Some("expect")
            && call_receiver(expectation).is_none()
        {
            ruby_first_call_argument(expectation)
        } else if ruby_is_bare_call_named(expectation, "is_expected", source) {
            None
        } else {
            return None;
        };
        let matcher = ruby_first_call_argument(call)?;
        let matcher_method = if matcher.kind() == "call" {
            call_method_name(matcher, source)
        } else if matcher.kind() == "identifier" {
            Some(ruby_node_text(matcher, source))
        } else {
            None
        };
        let args = if matcher.kind() == "call" {
            ruby_call_arguments(matcher)
        } else {
            Vec::new()
        };
        let builtin = matcher.kind() != "call" || call_receiver(matcher).is_none();
        return Some(match matcher_method.filter(|_| builtin) {
            Some("eq" | "eql" | "equal" | "be") if actual.is_some() && !args.is_empty() => {
                AssertionShape::Comparison {
                    left: actual.unwrap(),
                    right: args[0],
                    otherwise: CommonTestAssertionKind::Meaningful,
                }
            }
            Some("be_nil") => ruby_scored_assertion(
                CommonTestAssertionKind::NullnessOnly,
                actual.into_iter().chain(args),
                weights,
            ),
            Some("be_truthy" | "be_falsey")
                if actual.is_some_and(|n| matches!(n.kind(), "true" | "false")) =>
            {
                ruby_scored_assertion(
                    CommonTestAssertionKind::ConstantTruth,
                    actual.into_iter().chain(args),
                    weights,
                )
            }
            _ => ruby_other_assertion(actual.into_iter().chain(args), weights),
        });
    }
    let args = ruby_call_arguments(call);
    let (left, right) = if receiver.is_none_or(|n| n.kind() == "self")
        && MINITEST_ASSERTION_METHODS.contains(&method)
    {
        (args.first().copied(), args.get(1).copied())
    } else if matches!(
        method,
        "must_equal"
            | "wont_equal"
            | "must_same"
            | "wont_same"
            | "must_be_nil"
            | "wont_be_nil"
            | "must_raise"
            | "must_throw"
    ) && receiver.is_some()
    {
        (receiver, args.first().copied())
    } else {
        return None;
    };
    Some(match method {
        "assert_equal" | "refute_equal" | "assert_same" | "refute_same" | "must_equal"
        | "wont_equal" | "must_same" | "wont_same"
            if left.is_some() && right.is_some() =>
        {
            AssertionShape::Comparison {
                left: left.unwrap(),
                right: right.unwrap(),
                otherwise: CommonTestAssertionKind::Meaningful,
            }
        }
        "assert_nil" | "refute_nil" | "must_be_nil" | "wont_be_nil" => ruby_scored_assertion(
            CommonTestAssertionKind::NullnessOnly,
            receiver.into_iter().chain(args),
            weights,
        ),
        "assert" if left.is_some_and(|n| n.kind() == "true") => ruby_scored_assertion(
            CommonTestAssertionKind::ConstantTruth,
            receiver.into_iter().chain(args),
            weights,
        ),
        "refute" if left.is_some_and(|n| n.kind() == "false") => ruby_scored_assertion(
            CommonTestAssertionKind::ConstantTruth,
            receiver.into_iter().chain(args),
            weights,
        ),
        _ => ruby_other_assertion(receiver.into_iter().chain(args), weights),
    })
}

fn ruby_scored_assertion<'tree>(
    kind: CommonTestAssertionKind,
    mut nodes: impl Iterator<Item = Node<'tree>>,
    weights: &TestAssertionWeights,
) -> AssertionShape<'tree> {
    if nodes.any(|node| oversized_ruby_string(node, weights)) {
        let classification = classify_common_test_assertion(kind, weights);
        let mut reasons = Vec::new();
        if classification.score > 0 {
            reasons.push(classification.kind.to_string());
        }
        reasons.push("overspecified-literal".to_string());
        AssertionShape::Classified {
            kind: "overspecified-literal".to_string(),
            score: classification.score + weights.overspecified_literal_weight,
            shallow: classification.shallow,
            meaningful: false,
            reasons,
        }
    } else {
        AssertionShape::Common(kind)
    }
}

fn ruby_other_assertion<'tree>(
    nodes: impl Iterator<Item = Node<'tree>>,
    weights: &TestAssertionWeights,
) -> AssertionShape<'tree> {
    if nodes
        .into_iter()
        .any(|node| oversized_ruby_string(node, weights))
    {
        AssertionShape::Classified {
            kind: "overspecified-literal".to_string(),
            score: weights.overspecified_literal_weight,
            shallow: false,
            meaningful: false,
            reasons: vec!["overspecified-literal".to_string()],
        }
    } else {
        AssertionShape::Common(CommonTestAssertionKind::Meaningful)
    }
}

fn ruby_test_marker_call(node: Node<'_>, source: &str) -> bool {
    let Some(method) = call_method_name(node, source) else {
        return false;
    };
    let receiver = call_receiver(node);
    if receiver.is_none() && matches!(method, "describe" | "context" | "it" | "specify") {
        return true;
    }
    if method == "describe"
        && receiver.is_some_and(|receiver| ruby_node_text(receiver, source) == "RSpec")
    {
        return true;
    }
    if !matches!(method, "require" | "require_relative") || receiver.is_some() {
        return false;
    }
    ruby_first_call_argument(node)
        .and_then(ruby_static_string_content_node)
        .map(|content| ruby_node_text(content, source))
        .is_some_and(|required| {
            matches!(required, "spec_helper" | "test_helper" | "test/unit")
                || required == "rspec"
                || required.starts_with("rspec/")
                || required == "minitest"
                || required.starts_with("minitest/")
        })
}

fn ruby_test_superclass(node: Node<'_>, source: &str) -> bool {
    let Some(superclass) = node.child_by_field_name("superclass") else {
        return false;
    };
    let Some(name) = superclass.named_child(0) else {
        return false;
    };
    matches!(
        extract_name_segments(name, source).as_slice(),
        [first, second] if (first == "Minitest" || first == "MiniTest") && second == "Test"
    ) || matches!(
        extract_name_segments(name, source).as_slice(),
        [first, second, third] if first == "Test" && second == "Unit" && third == "TestCase"
    )
}

fn ruby_method_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name("name")
        .map(|name| ruby_node_text(name, source))
}

fn call_method_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    call_method_node(node).map(|method| ruby_node_text(method, source))
}

fn call_receiver(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("receiver")
}

fn ruby_scalar_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "integer" | "float" | "complex" | "rational" | "true" | "false" | "nil" | "simple_symbol"
    ) || ruby_static_string_content_node(node).is_some()
}

fn oversized_ruby_string(node: Node<'_>, weights: &TestAssertionWeights) -> bool {
    ruby_static_string_content_node(node).is_some_and(|content| {
        content.end_byte().saturating_sub(content.start_byte())
            >= weights.large_literal_length_threshold.max(0) as usize
    })
}

fn bounded_test_case_name(description: &str) -> String {
    if description.chars().count() <= RSPEC_DESCRIPTION_MAX_LEN {
        return description.to_string();
    }
    let end = description
        .char_indices()
        .nth(RSPEC_DESCRIPTION_MAX_LEN)
        .map(|(index, _)| index)
        .unwrap_or(description.len());
    format!("{}...", &description[..end])
}

fn ruby_deferred_callable(node: Node<'_>, source: &str) -> bool {
    if node.kind() == "lambda" {
        return true;
    }
    if node.kind() != "call" || node.child_by_field_name("block").is_none() {
        return false;
    }
    let receiver = call_receiver(node);
    let Some(method) = call_method_name(node, source) else {
        return false;
    };
    (receiver.is_none_or(|receiver| receiver.kind() == "self")
        && matches!(
            method,
            "proc" | "lambda" | "define_method" | "define_singleton_method"
        ))
        || (method == "new"
            && receiver.is_some_and(|receiver| {
                matches!(extract_name_segments(receiver, source).as_slice(), [name] if name == "Proc")
            }))
}

fn ruby_is_bare_call_named(node: Node<'_>, expected: &str, source: &str) -> bool {
    (node.kind() == "identifier" && ruby_node_text(node, source) == expected)
        || (node.kind() == "call"
            && call_receiver(node).is_none()
            && call_method_name(node, source) == Some(expected))
}
