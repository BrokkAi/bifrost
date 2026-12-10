use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use tree_sitter::Node;

struct PhpSyntax;

fn static_string(node: Node<'_>) -> bool {
    if node.kind() == "string" {
        return true;
    }
    if node.kind() != "encapsed_string" || node.has_error() {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .all(|child| matches!(child.kind(), "string_content" | "escape_sequence"))
}

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.byte_range()]
}

fn doc_test(node: Node<'_>, source: &str) -> bool {
    crate::graph::syntax::declaration_doc_comment(node, source).is_some_and(|comment| {
        let arena = mago_allocator::LocalArena::new();
        let document = mago_phpdoc_syntax::PHPDocParser::parse(
            &arena,
            mago_database::file::FileId::zero(),
            comment.as_bytes(),
        );
        !document.has_errors()
            && document
                .tags()
                .any(|tag| tag.name.value.eq_ignore_ascii_case(b"test"))
    })
}

fn attribute_test(node: Node<'_>, source: &str) -> bool {
    let mut stack = Vec::new();
    let mut cursor = node.walk();
    stack.extend(
        node.named_children(&mut cursor)
            .filter(|n| n.kind() == "attribute_list"),
    );
    while let Some(n) = stack.pop() {
        if n.kind() == "attribute" {
            if let Some(name) = n.named_child(0) {
                let name = text(name, source).trim_start_matches('\\');
                if name.eq_ignore_ascii_case("Test")
                    || name.eq_ignore_ascii_case("PHPUnit\\Framework\\Attributes\\Test")
                {
                    return true;
                }
            }
        } else {
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
    }
    false
}

fn test_class(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "class_declaration" {
        return false;
    }
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    if body.is_error() || body.is_missing() {
        return false;
    }
    if (0..node.child_count())
        .filter_map(|i| node.child(i))
        .any(|child| child != body && (child.is_error() || child.is_missing() || child.has_error()))
    {
        return false;
    }
    if node.child_by_field_name("name").is_some_and(|n| {
        let name = text(n, source);
        name.ends_with("Test") || name.ends_with("TestCase")
    }) {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|n| n.kind() == "base_clause")
        .any(|base| {
            let mut c = base.walk();
            base.named_children(&mut c).any(|name| {
                let mut nc = name.walk();
                let last = name.named_children(&mut nc).last().unwrap_or(name);
                text(last, source).eq_ignore_ascii_case("TestCase")
            })
        })
}

impl TestSyntax for PhpSyntax {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        if !matches!(node.kind(), "method_declaration" | "function_definition") {
            return TestCaseMatch::NotTest;
        }
        let Some(name) = node.child_by_field_name("name") else {
            return TestCaseMatch::NotTest;
        };
        let name = text(name, source);
        let mut ancestor = node.parent();
        let mut in_class = false;
        while let Some(parent) = ancestor {
            if matches!(
                parent.kind(),
                "class_declaration"
                    | "anonymous_class"
                    | "trait_declaration"
                    | "function_definition"
                    | "method_declaration"
            ) {
                in_class = matches!(parent.kind(), "class_declaration" | "trait_declaration");
                break;
            }
            ancestor = parent.parent();
        }
        if !(doc_test(node, source)
            || (node.kind() == "method_declaration"
                && in_class
                && is_public_method(node, source)
                && ((name.starts_with("test") && returns_void_or_nothing(node, source))
                    || attribute_test(node, source))))
        {
            return TestCaseMatch::NotTest;
        }
        let Some(body) = node.child_by_field_name("body") else {
            return TestCaseMatch::NotTest;
        };
        TestCaseMatch::Test(TestCase {
            name: name.to_string(),
            node,
            body,
        })
    }
    fn is_definite_test(&self, case: &TestCase<'_>, source: &str) -> bool {
        if doc_test(case.node, source) {
            return true;
        }
        let mut ancestor = case.node.parent();
        while let Some(parent) = ancestor {
            if matches!(
                parent.kind(),
                "class_declaration"
                    | "anonymous_class"
                    | "trait_declaration"
                    | "function_definition"
                    | "method_declaration"
            ) {
                return test_class(parent, source);
            }
            ancestor = parent.parent();
        }
        false
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        test_class(node, source)
            || (matches!(node.kind(), "function_definition" | "method_declaration")
                && doc_test(node, source))
    }
    // Lambdas, closures and string interpolations run during the test
    // (iterator callbacks, immediately invoked closures), so only named
    // declarations and plain literals are foreign.
    fn is_foreign_scope(&self, node: Node<'_>, _: &str) -> bool {
        matches!(
            node.kind(),
            "function_definition"
                | "method_declaration"
                | "class_declaration"
                | "anonymous_class"
                | "string"
                | "nowdoc"
        )
    }
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        _: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        let receiver = match node.kind() {
            "member_call_expression" => node.child_by_field_name("object")?,
            "scoped_call_expression" => node.child_by_field_name("scope")?,
            _ => return None,
        };
        let name = text(node.child_by_field_name("name")?, source);
        let receiver_text = text(receiver, source);
        if name == "expects"
            && node.kind() == "member_call_expression"
            && receiver.kind() == "variable_name"
        {
            return Some(AssertionShape::Common(CommonTestAssertionKind::Meaningful));
        }
        if !matches!(receiver_text, "$this" | "self" | "static") {
            return None;
        }
        if name.starts_with("expectException") {
            return Some(AssertionShape::Common(CommonTestAssertionKind::Meaningful));
        }
        // PHPUnit assertions are `assert` followed by a capitalized word
        // (`assertSame`, `assertTrue`); helpers such as `assertionCount` are
        // not assertions.
        if !name
            .strip_prefix("assert")
            .and_then(|rest| rest.chars().next())
            .is_some_and(|first| first.is_ascii_uppercase())
        {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut args = args
            .named_children(&mut cursor)
            .filter(|n| n.kind() == "argument")
            .filter_map(|n| {
                let mut c = n.walk();
                n.named_children(&mut c).find(|child| {
                    Some(*child) != n.child_by_field_name("name") && !child.is_extra()
                })
            });
        let first = args.next()?;
        Some(match name {
            "assertSame" | "assertEquals" => AssertionShape::Comparison {
                left: first,
                right: args.next()?,
                otherwise: CommonTestAssertionKind::Meaningful,
            },
            "assertTrue" if text(first, source).eq_ignore_ascii_case("true") => {
                AssertionShape::Common(CommonTestAssertionKind::ConstantTruth)
            }
            "assertFalse" if text(first, source).eq_ignore_ascii_case("false") => {
                AssertionShape::Common(CommonTestAssertionKind::ConstantTruth)
            }
            "assertNull" | "assertNotNull" => {
                AssertionShape::Common(CommonTestAssertionKind::NullnessOnly)
            }
            _ => AssertionShape::Common(CommonTestAssertionKind::Meaningful),
        })
    }
    fn is_constant_literal(&self, node: Node<'_>, _: &str) -> bool {
        // A signed number (`-1`) is as constant as its literal.
        if brokk_bifrost_core::analyzer::tree_walk::is_signed_numeric_literal(
            node,
            "unary_op_expression",
            |operand| matches!(operand.kind(), "integer" | "float"),
        ) {
            return true;
        }
        matches!(node.kind(), "integer" | "float" | "boolean" | "null") || static_string(node)
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        if static_string(node) {
            Some(text(node, source).len().saturating_sub(2))
        } else {
            None
        }
    }
}

pub fn detect_php_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
        .expect("PHP grammar is valid");
    let tree = parser.parse(source, None).expect("PHP source parses");
    test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &PhpSyntax,
        usize::MAX,
    )
    .findings
}

pub fn php_contains_tests(source: &str, root: Node<'_>) -> bool {
    test_detection::tree_contains_tests(root, source, &PhpSyntax)
}

/// Whether a method is public: PHPUnit only discovers public test methods,
/// and a method without a visibility modifier is public.
fn is_public_method(method: Node<'_>, source: &str) -> bool {
    let mut cursor = method.walk();
    !method
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "visibility_modifier")
        .any(|modifier| {
            matches!(
                source.get(modifier.start_byte()..modifier.end_byte()),
                Some("private" | "protected")
            )
        })
}

/// Whether a method declares no return type or `void`: PHPUnit runs `test*`
/// methods for their effects, so `testConnection(): bool` is a helper when
/// the name is the only test evidence.
fn returns_void_or_nothing(method: Node<'_>, source: &str) -> bool {
    method
        .child_by_field_name("return_type")
        .is_none_or(|return_type| {
            source.get(return_type.start_byte()..return_type.end_byte()) == Some("void")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7245: static double quoted PHP strings were not literals")]
    fn double_quoted_literals_and_interpolation() {
        let source = r#"<?php class ChecksTest {
            function testStatic() { $this->assertSame("ready", "ready"); }
            function testDynamic() { $this->assertSame("$left", "$right"); }
            function testLong() { $this->assertSame($value, "a very long string that is definitely overspecified for a test assertion"); }
        }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "checks.php");
        let mut weights = TestAssertionWeights::defaults();
        weights.large_literal_length_threshold = 20;
        let findings = detect_php_test_assertion_smells(&file, source, &weights);
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testStatic")
                    && f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testDynamic")
                    && f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testLong")
                    && f.assertion_kind == "overspecified-literal"),
            "{findings:?}"
        );
    }
    #[test]
    fn trait_methods_are_analyzed_without_file_evidence() {
        let source = "<?php trait Checks { function testWorks() { $this->assertSame(1, 1); } #[Test] function works() { $this->assertSame(2, 2); } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!php_contains_tests(source, tree.root_node()));
        let file = ProjectFile::new(std::env::temp_dir(), "trait.php");
        let findings =
            detect_php_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.assertion_kind == "constant-equality")
                .count(),
            2,
            "{findings:?}"
        );
    }
    #[test]
    fn derived_suite_methods_are_analyzed_without_file_evidence() {
        let source = "<?php class CheckoutSpec extends IntegrationSuite { function testWorks() { $this->assertSame(1, 1); } #[Test] function works() { $this->assertSame(2, 2); } }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!php_contains_tests(source, tree.root_node()));
        let file = ProjectFile::new(std::env::temp_dir(), "spec.php");
        let findings =
            detect_php_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.assertion_kind == "constant-equality")
                .count(),
            2,
            "{findings:?}"
        );
    }
    #[test]
    #[hardwon(
        "847cee536608: quicksilver round 9 on brokk-bifrost-php: testcase case and docblock lookalikes"
    )]
    fn test_detection_uses_declarations_and_attached_comments() {
        for (body, expected) in [
            (r"class Checks extends \PHPUnit\Framework\TestCase {}", true),
            (r"class Checks extends \PHPUnit\Framework\testcase {}", true),
            (r"class Checks extends \PHPUnit\Framework\TESTCASE {}", true),
            ("class CheckoutTest {}", true),
            ("class CheckoutTestCase {}", true),
            ("class Contest {}", false),
            ("class Checks { public function testWorks() {} }", false),
            ("class Checks { #[Test] public function works() {} }", false),
            (
                "class Checks { /** @test*/ public function works() {} }",
                true,
            ),
            (
                "class Checks { /** prose about @test */ public function works() {} }",
                false,
            ),
            (
                "class Checks { /** @test */ public function works() {} }",
                true,
            ),
            (
                "$x = <<<'RAW'\n/** @test */ public function fake() {}\nRAW;",
                false,
            ),
            ("$x = '/** @test */ public function fake() {}';", false),
            ("/** @test */ $x = 1; function fake() {}", false),
        ] {
            let source = format!("<?php {body}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error());
            assert_eq!(
                php_contains_tests(&source, tree.root_node()),
                expected,
                "{body}"
            );
        }
    }
    #[test]
    #[hardwon("#7245: assertion-like text and nested operands were matched by regex")]
    fn assertion_nodes_respect_literals_comments_and_balanced_arguments() {
        let source = r#"<?php class ChecksTest {
            function testNoise(): void {
                // $this->assertTrue(true);
                $s = '$this->assertTrue(true)';
            }
            function testNested(): void {
                $this->assertSame(f(1, 2), f(1, 2));
                $this->assertSame('a==,b', 'a==,b');
                $this->assertSame('a,b', 'a,c');
            }
        }"#;
        let file = ProjectFile::new(std::env::temp_dir(), "detection.php");
        let findings =
            detect_php_test_assertion_smells(&file, source, &TestAssertionWeights::defaults());
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testNoise")
                    && f.assertion_kind == "no-assertions"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testNested")
                    && f.assertion_kind == "self-comparison"),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.enclosing_fq_name.ends_with("testNested")
                    && f.assertion_kind == "constant-equality"),
            "{findings:?}"
        );
    }
}
