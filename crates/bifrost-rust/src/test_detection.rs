use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind as Kind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use tree_sitter::Node;

struct RustSyntax;
impl TestSyntax for RustSyntax {
    fn test_case<'t>(&self, node: Node<'t>, source: &'t str) -> TestCaseMatch<'t> {
        if node.kind() != "function_item" {
            return TestCaseMatch::NotTest;
        }
        let test = crate::syntax::outer_attributes(node).any(|attr| {
            rust_attribute_node(attr)
                .and_then(|a| a.named_child(0))
                .and_then(|p| rust_attribute_path_last_segment(p, source))
                .is_some_and(|name| matches!(name, "test" | "rstest"))
        });
        let (Some(name), Some(body)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("body"),
        ) else {
            return TestCaseMatch::NotTest;
        };
        if test {
            TestCaseMatch::Test(TestCase {
                name: node_text(name, source).to_string(),
                node,
                body,
            })
        } else {
            TestCaseMatch::NotTest
        }
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        node.kind() == "attribute_item" && rust_attribute_is_test_evidence(node, source)
    }
    // Rust symbols use the workspace-relative slash path so they are the
    // same on every platform.
    fn symbol(&self, file: &ProjectFile, test_case: &TestCase<'_>) -> String {
        format!(
            "{}::{}",
            brokk_bifrost_core::path_utils::workspace_relative_slash_path(file.rel_path()),
            test_case.name
        )
    }
    // Lambdas, closures and string interpolations run during the test
    // (iterator callbacks, immediately invoked closures), so only named
    // declarations and plain literals are foreign.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_item" | "string_literal" | "raw_string_literal"
        )
    }
    fn assertion<'t>(
        &self,
        node: Node<'t>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'t>> {
        if node.kind() != "macro_invocation" {
            return None;
        }
        // A path-qualified call (`std::assert_eq!`) names the macro by its
        // last segment.
        let path = node.child_by_field_name("macro")?;
        let name = match path.kind() {
            "scoped_identifier" => path.child_by_field_name("name")?,
            _ => path,
        };
        let name = node_text(name, source);
        if !matches!(name, "assert_eq" | "assert" | "matches") {
            return None;
        }
        if name == "matches" {
            return Some(AssertionShape::Common(Kind::Meaningful));
        }
        let Some(operands) = crate::macro_matcher::parse_macro_operands(node, source) else {
            return Some(AssertionShape::Common(Kind::Meaningful));
        };
        let Some(first) = operands.first() else {
            return Some(AssertionShape::Common(Kind::Meaningful));
        };
        let first = first.node();
        if name == "assert_eq" {
            return Some(if let Some(right) = operands.get(1) {
                test_detection::comparison_assertion_shape(
                    first,
                    right.node(),
                    Kind::Meaningful,
                    source,
                    weights,
                    self,
                )
            } else {
                AssertionShape::Common(Kind::Meaningful)
            });
        }
        let kind = if matches!(node_text(first, source), "true" | "false") {
            Kind::ConstantTruth
        } else if first.kind() == "call_expression"
            && first.child_by_field_name("function").is_some_and(|f| {
                f.kind() == "field_expression"
                    && f.child_by_field_name("field").is_some_and(|field| {
                        matches!(node_text(field, source), "is_some" | "is_none")
                    })
            })
        {
            Kind::NullnessOnly
        } else {
            Kind::Meaningful
        };
        Some(AssertionShape::Common(kind))
    }
    fn is_constant_literal(&self, node: Node<'_>, source: &str) -> bool {
        // A signed number (`-1`) is as constant as its literal.
        if brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_literal(
            node,
            "unary_expression",
            |operand| matches!(operand.kind(), "integer_literal" | "float_literal"),
        ) {
            return true;
        }
        matches!(
            node.kind(),
            "integer_literal"
                | "float_literal"
                | "string_literal"
                | "raw_string_literal"
                | "char_literal"
                | "boolean_literal"
        ) || node_text(node, source) == "None"
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        (node.kind() == "string_literal").then(|| node_text(node, source).len().saturating_sub(2))
    }
}
pub fn rust_source_contains_tests(root: Node<'_>, source: &str) -> bool {
    test_detection::tree_contains_tests(root, source, &RustSyntax)
}
pub fn detect_rust_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("Rust grammar");
    let tree = parser.parse(source, None).expect("Rust parse");
    test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &RustSyntax,
        usize::MAX,
    )
    .findings
}

/// Shared attribute test-evidence predicate used by both file-level test
/// classification (`rust_source_contains_tests`) and the per-declaration
/// test-region taint recorded during the declaration walk (see
/// `declarations::rust_item_carries_test_attribute`).
///
/// Positive evidence is any of:
///  - an attribute whose path's **last segment is `test`**
///    (`#[test]`, `#[tokio::test]`, `#[sqlx::test]`, `#[actix_rt::test]`,
///    custom `#[my::test]`), which subsumes the historical literal allowlist;
///  - `#[rstest]`, whose spelling has no `test` segment but is a well-known
///    test-case attribute;
///  - `#[cfg(...)]` whose predicate carries a positive `test` atom
///    (`cfg(test)`, `cfg(all(test, feature = "x"))`), while `cfg(not(test))`
///    is not evidence.
///
/// `cfg_attr` is intentionally out of scope: it re-gates *other* attributes and
/// does not by itself establish a test region.
pub fn rust_attribute_is_test_evidence(attribute_item: Node<'_>, source: &str) -> bool {
    let Some(attribute) = rust_attribute_node(attribute_item) else {
        return false;
    };
    let Some(path) = attribute.named_child(0) else {
        return false;
    };
    let last_segment = rust_attribute_path_last_segment(path, source);
    if last_segment == Some("cfg") {
        return attribute
            .child_by_field_name("arguments")
            .and_then(|arguments| {
                crate::lexical_scope::rust_cfg_argument_condition(arguments, source)
            })
            .is_some_and(|condition| cfg_has_positive_test_atom(&condition));
    }
    matches!(last_segment, Some("test") | Some("rstest"))
}

/// The `attribute` node nested inside an `attribute_item` (`# [ attribute ]`).
fn rust_attribute_node(attribute_item: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = attribute_item.walk();
    attribute_item
        .named_children(&mut cursor)
        .find(|child| child.kind() == "attribute")
}

/// Last path segment of an attribute path node. For a `scoped_identifier`
/// (`tokio::test`) this is the `name` field (`test`); for a bare `identifier`
/// (`test`, `cfg`) it is the identifier text itself. Other path shapes (e.g.
/// `crate`, `self`, generics) have no meaningful trailing test segment.
fn rust_attribute_path_last_segment<'a>(path: Node<'_>, source: &'a str) -> Option<&'a str> {
    match path.kind() {
        "scoped_identifier" => {
            let name = path.child_by_field_name("name")?;
            Some(node_text(name, source).trim())
        }
        "identifier" => Some(node_text(path, source).trim()),
        _ => None,
    }
}

/// Track test occurrences in both polarities through the structured postfix
/// predicate. Negation swaps polarity; all/any retain their children's evidence.
fn cfg_has_positive_test_atom(
    condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
) -> bool {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction;
    let mut stack: Vec<(bool, bool)> = Vec::new();
    for instruction in condition.instructions() {
        match instruction {
            RustCfgInstruction::Atom(name) => stack.push((name == "test", false)),
            RustCfgInstruction::KeyValue { .. } | RustCfgInstruction::Unknown => {
                stack.push((false, false))
            }
            RustCfgInstruction::Not => {
                let (positive, negative) = stack.pop().expect("cfg negation operand");
                stack.push((negative, positive));
            }
            RustCfgInstruction::All(count) | RustCfgInstruction::Any(count) => {
                assert!(stack.len() >= count, "cfg predicate operands");
                let start = stack.len() - count;
                let evidence = stack
                    .drain(start..)
                    .fold((false, false), |(positive, negative), child| {
                        (positive || child.0, negative || child.1)
                    });
                stack.push(evidence);
            }
        }
    }
    assert_eq!(stack.len(), 1, "cfg predicate result");
    stack[0].0
}

#[cfg(test)]
mod issue7245_tests {
    use super::*;
    fn findings(source: &str) -> Vec<TestAssertionSmell> {
        let file = ProjectFile::new(std::env::temp_dir(), "tests.rust");
        let weights = TestAssertionWeights::defaults();

        detect_rust_test_assertion_smells(&file, source, &weights)
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7245: assertion text in comments and strings was counted"
    )]
    fn ignores_assertions_in_comments_and_strings() {
        let result = findings(
            r#"#[test] fn case() { // assert_eq!(1, 1)
 let s = "assert_eq!(1, 1)"; }"#,
        );
        assert!(
            result.iter().any(|f| f.assertion_kind == "no-assertions"),
            "{result:?}"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7245: nested commas and parentheses truncated comparison operands"
    )]
    fn compares_complete_nested_operands() {
        let result = findings(r#"#[test] fn case() { assert_eq!(f(a, b), f(a, b)); }"#);
        assert!(
            result.iter().any(|f| f.assertion_kind == "self-comparison"),
            "{result:?}"
        );
    }
}
