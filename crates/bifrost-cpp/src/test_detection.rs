//! C++ test detection using the shared syntax walk.
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::common::node_source_text as text;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind as Kind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use brokk_bifrost_core::path_utils::rel_path_string;
use tree_sitter::Node;

/// The test body a macro head or test function definition carries, complete
/// or not: the following bare block for a macro head statement (Catch-style
/// `TEST_CASE("...")` parsed apart from its block), else the node's own body.
fn recognized_test_body<'t>(node: Node<'t>, source: &str) -> Option<Node<'t>> {
    if node.kind() == "expression_statement" {
        let mut next = node.next_named_sibling();
        while next.is_some_and(|n| n.is_extra()) {
            next = next.and_then(|n| n.next_named_sibling());
        }
        // Only a bare block follows a macro head as its body; a following
        // function definition is a test of its own.
        next.filter(|n| n.kind() == "compound_statement")
            .and_then(|n| cpp_test_body(n, source))
    } else {
        cpp_test_body(node, source)
    }
}

struct CppSyntax;
impl TestSyntax for CppSyntax {
    fn test_case<'t>(&self, node: Node<'t>, source: &'t str) -> TestCaseMatch<'t> {
        if node.kind() == "compound_statement" && cpp_test_body(node, source).is_some() {
            return TestCaseMatch::Excluded;
        }
        // A body whose closing brace parser recovery invented (a test still
        // being typed) is not scored: its assertions may simply be missing.
        // It still proves the file contains a test (see is_test_evidence).
        match recognized_test_body(node, source).filter(|body| {
            body.child(body.child_count().saturating_sub(1))
                .is_some_and(|close| close.kind() == "}" && !close.is_missing())
        }) {
            Some(body) => TestCaseMatch::Test(TestCase {
                name: String::new(),
                node,
                body,
            }),
            None => TestCaseMatch::NotTest,
        }
    }

    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        recognized_test_body(node, source).is_some()
    }

    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_definition" | "class_specifier" | "string_literal" | "raw_string_literal"
        )
    }
    fn assertion<'t>(
        &self,
        node: Node<'t>,
        source: &str,
        _: &TestAssertionWeights,
    ) -> Option<AssertionShape<'t>> {
        if node.kind() != "call_expression" {
            return None;
        }
        let function = node.child_by_field_name("function")?;
        if function.kind() != "identifier" {
            return None;
        }
        let name = text(function, source);
        let args = node.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut args = args.named_children(&mut cursor).filter(|n| !n.is_extra());
        let left = args.next()?;
        let shape = match name {
            "EXPECT_TRUE" | "ASSERT_TRUE" if text(left, source) == "true" => {
                AssertionShape::Common(Kind::ConstantTruth)
            }
            "EXPECT_FALSE" | "ASSERT_FALSE" if text(left, source) == "false" => {
                AssertionShape::Common(Kind::ConstantTruth)
            }
            "EXPECT_TRUE" | "ASSERT_TRUE" | "EXPECT_FALSE" | "ASSERT_FALSE" => {
                AssertionShape::Common(Kind::Meaningful)
            }
            "EXPECT_EQ" | "ASSERT_EQ" => AssertionShape::Comparison {
                left,
                right: args.next()?,
                otherwise: Kind::Meaningful,
            },
            "EXPECT_NE" | "ASSERT_NE" => {
                let right = args.next()?;
                AssertionShape::Common(
                    if [left, right]
                        .iter()
                        .any(|n| matches!(text(*n, source), "nullptr" | "NULL"))
                    {
                        Kind::NullnessOnly
                    } else {
                        Kind::Meaningful
                    },
                )
            }
            _ => return None,
        };
        Some(shape)
    }
    fn is_constant_literal(&self, node: Node<'_>, source: &str) -> bool {
        matches!(
            node.kind(),
            "number_literal" | "string_literal" | "char_literal" | "true" | "false" | "null"
        ) || matches!(text(node, source), "nullptr" | "NULL")
    }
    fn static_string_len(&self, _node: Node<'_>, _source: &str) -> Option<usize> {
        None
    }
    fn symbol(&self, file: &ProjectFile, _: &TestCase<'_>) -> String {
        rel_path_string(file)
    }
}

pub fn detect_cpp_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &CppSyntax,
        usize::MAX,
    )
    .findings
}
pub fn cpp_contains_tests(root: Node<'_>, source: &str) -> bool {
    test_detection::tree_contains_tests(root, source, &CppSyntax)
}

/// Identifier arguments parse as function declarators. String arguments (as
/// used by Catch2) parse as a call without a semicolon followed by a block.
/// Both routes select the complete compound statement from the syntax tree.
fn cpp_test_body<'tree>(
    node: tree_sitter::Node<'tree>,
    source: &str,
) -> Option<tree_sitter::Node<'tree>> {
    let (declarator, body) = match node.kind() {
        "function_definition" => (
            node.child_by_field_name("declarator")?,
            node.child_by_field_name("body")?,
        ),
        "compound_statement" => {
            let mut previous = node.prev_named_sibling()?;
            while previous.is_extra() {
                previous = previous.prev_named_sibling()?;
            }
            if previous.kind() != "expression_statement" {
                return None;
            }
            let terminator = previous.child(previous.child_count() - 1)?;
            if terminator.kind() != ";" || !terminator.is_missing() {
                return None;
            }
            let call = previous.named_child(0)?;
            if call.kind() != "call_expression" {
                return None;
            }
            (call.child_by_field_name("function")?, node)
        }
        _ => return None,
    };
    let name = crate::structural::declarator_name_node(declarator)?;
    matches!(
        name.utf8_text(source.as_bytes()).expect("source node"),
        "TEST"
            | "TEST_F"
            | "TEST_P"
            | "TYPED_TEST"
            | "TEST_CASE"
            | "SCENARIO"
            | "BOOST_AUTO_TEST_CASE"
            | "TEST_METHOD"
    )
    .then_some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfinished_test_body_still_marks_the_file_as_containing_tests() {
        let source = "#include <gtest/gtest.h>\nTEST(Suite, Typing) {\n  int value = 1;\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar");
        let tree = parser.parse(source, None).expect("C++ parse");
        assert!(cpp_contains_tests(tree.root_node(), source));
        let file = ProjectFile::new(std::env::temp_dir(), "sample_test.cpp");
        assert!(detect(&file, source, &TestAssertionWeights::defaults()).is_empty());
    }

    fn detect(
        file: &ProjectFile,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar");
        let tree = parser.parse(source, None).expect("C++ parse");
        detect_cpp_test_assertion_smells(file, source, &tree, weights)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e3c20990a105: quicksilver round 4 on brokk-bifrost-cpp: string and comment braces truncated test bodies"
    )]
    fn braces_in_literals_and_comments_do_not_hide_assertions() {
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "braces.cpp");
        for framework in [
            "TEST(Suite, Case)",
            "TEST_F(Suite, Case)",
            "TEST_P(Suite, Case)",
            "TYPED_TEST(Suite, Case)",
            r#"TEST_CASE("case")"#,
            r#"SCENARIO("case")"#,
            "BOOST_AUTO_TEST_CASE(case)",
            "TEST_METHOD(case)",
        ] {
            for prefix in [r#"const char *s = "}";"#, "// }\n", "/* } */"] {
                let source = format!("{framework} {{ {prefix} EXPECT_EQ(actual, expected); }}");
                assert!(
                    detect(&file, &source, &TestAssertionWeights::defaults()).is_empty(),
                    "{source}"
                );
                // Prove recognition ran, rather than accepting an empty result
                // from an unsupported macro shape.
                let missing = format!("{framework} {{ {prefix} do_work(); }}");
                assert!(
                    !detect(&file, &missing, &TestAssertionWeights::defaults()).is_empty(),
                    "{missing}"
                );
            }
        }
    }

    #[test]
    fn nonpositive_shallow_only_score_emits_no_finding() {
        let file = ProjectFile::new(
            std::env::current_dir().expect("test working directory"),
            "shallow-only.cpp",
        );
        let mut weights = TestAssertionWeights::defaults();
        weights.constant_truth_weight = 0;
        weights.shallow_assertion_only_weight = 0;

        let findings = detect(&file, "TEST(Suite, case) { EXPECT_TRUE(true); }", &weights);

        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }
}

#[cfg(test)]
mod issue7245_tests {
    use super::*;
    fn findings(source: &str) -> Vec<TestAssertionSmell> {
        let file = ProjectFile::new(std::env::temp_dir(), "tests.cpp");
        let weights = TestAssertionWeights::defaults();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        detect_cpp_test_assertion_smells(&file, source, &tree, &weights)
    }
    #[test]
    fn assertions_in_lambdas_count() {
        let result = findings("TEST(Suite, Case) { [&]{ EXPECT_EQ(a, a); }(); }");
        assert!(
            result.iter().any(|f| f.assertion_kind == "self-comparison"),
            "{result:?}"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7245: assertion text in comments and strings was counted"
    )]
    fn ignores_assertions_in_comments_and_strings() {
        let result = findings(
            r#"TEST(Suite, Case) { // EXPECT_EQ(1, 1)
 const char* s = "EXPECT_EQ(1, 1)"; }"#,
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
        let result = findings(r#"TEST(Suite, Case) { EXPECT_EQ(f(a, b), f(a, b)); }"#);
        assert!(
            result.iter().any(|f| f.assertion_kind == "self-comparison"),
            "{result:?}"
        );
    }
}
