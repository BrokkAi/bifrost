use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind as Kind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use tree_sitter::Node;

struct CSharpSyntax;
impl TestSyntax for CSharpSyntax {
    fn test_case<'t>(&self, node: Node<'t>, source: &'t str) -> TestCaseMatch<'t> {
        if !csharp_method_has_runnable_test_attribute(node, source) {
            return TestCaseMatch::NotTest;
        }
        let (Some(name), Some(body)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("body"),
        ) else {
            return TestCaseMatch::NotTest;
        };
        TestCaseMatch::Test(TestCase {
            name: node_text(name, source).to_string(),
            node,
            body,
        })
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        csharp_method_has_runnable_test_attribute(node, source)
    }
    // Lambdas, closures and string interpolations run during the test
    // (iterator callbacks, immediately invoked closures), so only named
    // declarations and plain literals are foreign.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "method_declaration"
                | "local_function_statement"
                | "class_declaration"
                | "string_literal"
        )
    }
    fn assertion<'t>(
        &self,
        node: Node<'t>,
        source: &str,
        _: &TestAssertionWeights,
    ) -> Option<AssertionShape<'t>> {
        if node.kind() != "invocation_expression" {
            return None;
        }
        let function = node.child_by_field_name("function")?;
        // A null-conditional mock verification, `mock?.Verify()`, calls the
        // member through a conditional access.
        if let Some(access) = crate::syntax::csharp_conditional_member_access(function) {
            return (node_text(access.name, source) == "Verify")
                .then_some(AssertionShape::Common(Kind::Meaningful));
        }
        if function.kind() != "member_access_expression" {
            return None;
        }
        let receiver = function.child_by_field_name("expression")?;
        let name_node = function.child_by_field_name("name")?;
        let name = if name_node.kind() == "generic_name" {
            node_text(name_node.named_child(0)?, source)
        } else {
            node_text(name_node, source)
        };
        if name == "Verify" {
            return Some(AssertionShape::Common(Kind::Meaningful));
        }
        if !matches!(
            receiver.kind(),
            "identifier" | "member_access_expression" | "qualified_name" | "alias_qualified_name"
        ) || final_identifier_text(receiver, source) != Some("Assert")
        {
            return None;
        }
        if matches!(name, "Throws" | "ThrowsAsync") {
            return Some(AssertionShape::Common(Kind::Meaningful));
        }
        let arguments = node.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let mut args = arguments
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "argument")
            .filter_map(crate::structural::first_argument_value);
        let left = args.next()?;
        Some(match name {
            "Equal" | "AreEqual" | "Same" => AssertionShape::Comparison {
                left,
                right: args.next()?,
                otherwise: Kind::Meaningful,
            },
            "True" if node_text(left, source) == "true" => {
                AssertionShape::Common(Kind::ConstantTruth)
            }
            "False" if node_text(left, source) == "false" => {
                AssertionShape::Common(Kind::ConstantTruth)
            }
            "Null" | "NotNull" => AssertionShape::Common(Kind::NullnessOnly),
            "True" | "False" => AssertionShape::Common(Kind::Meaningful),
            _ => return None,
        })
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        // A signed number (`-1`) is as constant as its literal.
        if brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_literal(
            node,
            "prefix_unary_expression",
            |operand| matches!(operand.kind(), "integer_literal" | "real_literal"),
        ) {
            return true;
        }
        matches!(
            node.kind(),
            "integer_literal"
                | "real_literal"
                | "string_literal"
                | "character_literal"
                | "boolean_literal"
                | "null_literal"
        )
    }
    fn static_string_len(&self, _node: Node<'_>, _source: &str) -> Option<usize> {
        None
    }
}
pub fn detect_csharp_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
        .expect("C# grammar");
    let tree = parser.parse(source, None).expect("C# parse");
    test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &CSharpSyntax,
        usize::MAX,
    )
    .findings
}

/// Whether this method declaration carries a runner-recognized test attribute.
///
/// The owner check stays structural: attributes on a class, parameter,
/// property, or nested local declaration do not make this method runnable.
pub fn csharp_method_has_runnable_test_attribute(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "method_declaration" {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() == "attribute_list")
        .any(|attribute_list| {
            let mut cursor = attribute_list.walk();
            attribute_list
                .named_children(&mut cursor)
                .any(|attribute| csharp_runnable_test_attribute(attribute, source))
        })
}

fn csharp_runnable_test_attribute(node: Node<'_>, source: &str) -> bool {
    let Some(attribute_list) = node
        .parent()
        .filter(|parent| parent.kind() == "attribute_list")
    else {
        return false;
    };
    if !attribute_list
        .parent()
        .is_some_and(|owner| owner.kind() == "method_declaration")
    {
        return false;
    }
    let Some(name) = node
        .child_by_field_name("name")
        .or_else(|| node.named_child(0))
    else {
        return false;
    };
    let Some(final_name) = final_identifier_text(name, source) else {
        return false;
    };
    csharp_test_attribute_name(final_name)
}

fn csharp_test_attribute_name(name: &str) -> bool {
    let final_name = name.strip_suffix("Attribute").unwrap_or(name);
    matches!(
        final_name,
        "Fact"
            | "Theory"
            | "Test"
            | "TestCase"
            | "TestCaseSource"
            | "TestMethod"
            | "DataTestMethod"
    ) || ["Fact", "Theory"].iter().any(|suffix| {
        final_name
            .strip_suffix(suffix)
            .is_some_and(|prefix| !prefix.is_empty())
    })
}

fn final_identifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut last = None;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "identifier" {
            let text = node_text(current, source).trim();
            if !text.is_empty() {
                last = Some(text);
            }
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(current, &mut stack);
    }
    last
}

#[cfg(test)]
mod test_classification_tests {
    use crate::declarations::parse_csharp_file;
    use brokk_bifrost_core::analyzer::ProjectFile;
    use tree_sitter::Parser;

    fn contains_tests(source: &str) -> bool {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .expect("C# grammar");
        let tree = parser.parse(source, None).expect("C# tree");
        let file = ProjectFile::new(std::env::temp_dir(), "Tests.cs");
        parse_csharp_file(&file, source, &tree)
            .contains_tests
            .expect("primary classification")
    }

    #[test]
    fn mixed_runnable_and_metadata_attributes_remain_tests() {
        for attributes in [
            "[Fact, Obsolete]",
            "[Test, Category(\"slow\")]",
            "[Fact][Obsolete]",
            "[Test][Category(\"slow\")]",
        ] {
            let source = format!("class Suite {{ {attributes} void Runs() {{ }} }}");
            assert!(contains_tests(&source), "{attributes}");
        }
        assert!(!contains_tests(
            "class Suite { [Category(\"slow\"), Obsolete] void Helper() {} }"
        ));
    }

    #[test]
    fn recognizes_custom_xunit_fact_and_theory_names() {
        for attribute in [
            "ConditionalTheory",
            "ConditionalTheoryAttribute",
            "Microsoft.AspNetCore.InternalTesting.ConditionalTheoryAttribute",
            "RetryFact",
            "SkippableFactAttribute",
        ] {
            let source = format!("public class Suite {{ [{attribute}] public void Runs() {{ }} }}");
            assert!(contains_tests(&source), "{attribute}");
        }
    }

    #[test]
    fn rejects_non_runnable_attributes_and_non_method_placements() {
        for source in [
            "[TestFixture] public class Suite { public void Helper() { } }",
            "[Fact] public class Suite { public void Helper() { } }",
            "public class Suite { [TestCategory(\"slow\")] public void Helper() { } }",
            "public class Suite { [TestInitialize] public void Setup() { } }",
            "public class Suite { [TheoryData] public void Helper() { } }",
            "public class Suite { [FactData] public void Helper() { } }",
            "public class Suite { public void Helper([Fact] int value) { } }",
            "public class Suite { [Fact] public int Value { get; set; } }",
        ] {
            assert!(!contains_tests(source), "{source}");
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#701: C# resolution omitted interface owners and mishandled generic arity in explicit member declarations"
)]
fn csharp_issue701_arity_key_keeps_generic_owner_and_normalizes_constructor_member() {
    assert_eq!(
        crate::syntax::csharp_arity_preserving_full_name("Ns.List`1.#ctor"),
        "Ns.List`1.List"
    );
    assert_eq!(
        crate::syntax::csharp_arity_preserving_full_name("global::Ns.Outer+Inner`1.#ctor"),
        "Ns.Outer.Inner`1.Inner"
    );
}

#[cfg(test)]
mod issue7245_tests {
    use super::*;
    fn findings(source: &str) -> Vec<TestAssertionSmell> {
        let file = ProjectFile::new(std::env::temp_dir(), "tests.csharp");
        let weights = TestAssertionWeights::defaults();

        detect_csharp_test_assertion_smells(&file, source, &weights)
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7245: assertion text in comments and strings was counted"
    )]
    fn ignores_assertions_in_comments_and_strings() {
        let result = findings(
            r#"class Suite { [Fact] void Case() { // Assert.Equal(1, 1)
 string s = "Assert.Equal(1, 1)"; } }"#,
        );
        assert!(
            result.iter().any(|f| f.assertion_kind == "no-assertions"),
            "{result:?}"
        );
    }
    #[test]
    fn qualified_assert_receiver() {
        let result = findings("class Suite { [Fact] void Case() { Xunit.Assert.Equal(1, 1); } }");
        assert!(
            result
                .iter()
                .any(|f| f.assertion_kind == "constant-equality"),
            "{result:?}"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7245: nested commas and parentheses truncated comparison operands"
    )]
    fn compares_complete_nested_operands() {
        let result =
            findings(r#"class Suite { [Fact] void Case() { Assert.Equal(F(a, b), F(a, b)); } }"#);
        assert!(
            result.iter().any(|f| f.assertion_kind == "self-comparison"),
            "{result:?}"
        );
    }
}
