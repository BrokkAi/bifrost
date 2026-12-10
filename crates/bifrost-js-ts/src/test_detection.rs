use super::model::node_text;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::model::{TestAssertionSmell, TestAssertionWeights};
use brokk_bifrost_core::analyzer::test_assertions::CommonTestAssertionKind;
use brokk_bifrost_core::analyzer::test_detection::{
    self, AssertionShape, TestCase, TestCaseMatch, TestSyntax,
};
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::{Language as TsLanguage, Node, Parser};

pub struct JsTsTestSyntax;

pub fn js_ts_tree_contains_tests(root: Node<'_>, source: &str) -> bool {
    // RuleTester runs need a whole-file binding correlation, so they are only
    // consulted when no cheap test DSL call is found.
    test_detection::tree_contains_tests(root, source, &JsTsTestSyntax)
        || !rule_tester_calls(root, source).is_empty()
}

pub fn detect_js_ts_test_assertion_smells(
    file: &ProjectFile,
    source: &str,
    parser_language: TsLanguage,
    weights: &TestAssertionWeights,
) -> Vec<TestAssertionSmell> {
    let mut parser = Parser::new();
    parser
        .set_language(&parser_language)
        .expect("failed to set js/ts parser language");
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    test_detection::detect_test_assertion_smells(
        file,
        tree.root_node(),
        source,
        weights,
        &JsTsTestSyntax,
        usize::MAX,
    )
    .findings
}

impl TestSyntax for JsTsTestSyntax {
    fn test_case<'tree>(&self, node: Node<'tree>, source: &'tree str) -> TestCaseMatch<'tree> {
        if node.kind() != "call_expression"
            || !has_callback_argument(node)
            || !is_js_ts_test_invocation(node, source)
        {
            return TestCaseMatch::NotTest;
        }
        let Some(callback) = test_callback(node) else {
            return TestCaseMatch::NotTest;
        };
        let name = node.child_by_field_name("arguments").and_then(|arguments| {
            let mut cursor = arguments.walk();
            arguments
                .named_children(&mut cursor)
                .find(|child| matches!(child.kind(), "string" | "template_string"))
                .map(|child| trim_js_ts_string_literal(node_text(child, source)))
        });
        TestCaseMatch::Test(TestCase {
            name: name.unwrap_or_else(|| "anonymous".to_string()),
            node,
            body: callback.child_by_field_name("body").unwrap_or(callback),
        })
    }
    fn is_test_evidence(&self, node: Node<'_>, source: &str) -> bool {
        is_test_dsl_call(node, source)
    }
    // Helper functions and callbacks inside a test usually run during it
    // (`values.forEach(v => expect(v)...)`, `const check = () => ...; check()`),
    // so a JS/TS test body has no foreign scopes; nested tests are still
    // separated by the shared walk.
    fn is_foreign_scope(&self, _node: Node<'_>, _source: &str) -> bool {
        false
    }
    // A member subtest such as `t.test(name, fn)` shares its shape with
    // production APIs like Yup's `schema.test(...)`, so only a framework DSL
    // callee is a definite test.
    fn is_definite_test(&self, test_case: &TestCase<'_>, source: &str) -> bool {
        test_case
            .node
            .child_by_field_name("function")
            .is_some_and(|function| is_framework_callee(function, source, false))
    }
    fn assertion<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        weights: &TestAssertionWeights,
    ) -> Option<AssertionShape<'tree>> {
        let shape = match node.kind() {
            "call_expression" => js_ts_call_assertion(node, source),
            "member_expression" if !is_call_callee(node) => js_ts_property_assertion(node, source),
            _ => None,
        }?;
        js_ts_assertion_shape(shape, weights)
    }
    fn is_constant_literal(&self, node: Node<'_>, source: &str) -> bool {
        is_js_ts_literal(node, source)
    }
    fn static_string_len(&self, node: Node<'_>, source: &str) -> Option<usize> {
        (node.kind() == "string").then(|| node_text(node, source).len().saturating_sub(2))
    }
}

fn is_js_ts_test_invocation(node: Node<'_>, source: &str) -> bool {
    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    if is_framework_callee(function, source, false) {
        return true;
    }
    // A subtest (`t.test(name, fn)` in node:test and tap, including an imported
    // `tap` alias) passes a callback, which the caller requires; a RegExp
    // `pattern.test(text)` never does.
    function.kind() == "member_expression"
        && function
            .child_by_field_name("property")
            .is_some_and(|p| matches!(node_text(p, source), "test" | "it"))
}

fn is_framework_callee(mut node: Node<'_>, source: &str, suites: bool) -> bool {
    loop {
        match node.kind() {
            "identifier" => {
                return matches!(node_text(node, source), "it" | "test")
                    || (suites
                        && matches!(
                            node_text(node, source),
                            "context" | "describe" | "specify" | "suite"
                        ));
            }
            "member_expression" => {
                let Some(property) = node.child_by_field_name("property") else {
                    return false;
                };
                if !matches!(
                    node_text(property, source),
                    "concurrent"
                        | "each"
                        | "fails"
                        | "failing"
                        | "only"
                        | "serial"
                        | "skip"
                        | "todo"
                ) {
                    return false;
                }
                let Some(object) = node.child_by_field_name("object") else {
                    return false;
                };
                node = object;
            }
            // Only a parameterization factory such as `test.each(cases)(name, fn)`
            // returns a test function; any other returned-function call is not a
            // test declaration.
            "call_expression" => {
                let Some(function) = node.child_by_field_name("function") else {
                    return false;
                };
                if function.kind() != "member_expression"
                    || !function
                        .child_by_field_name("property")
                        .is_some_and(|property| node_text(property, source) == "each")
                {
                    return false;
                }
                node = function;
            }
            _ => return false,
        }
    }
}

fn has_callback_argument(node: Node<'_>) -> bool {
    test_callback(node).is_some()
}

/// The test body callback of a framework call: the second argument after a
/// non-function name, whatever follows it (a timeout or options in Jest and
/// Vitest, macro arguments in AVA), otherwise the last argument. A callback alone is
/// accepted too (node:test `test(() => ...)`). A function in any other slot,
/// as in a helper `test(predicate, record)`, is not a test callback.
fn test_callback(node: Node<'_>) -> Option<Node<'_>> {
    let arguments = node.child_by_field_name("arguments")?;
    let is_callback = |child: Node<'_>| {
        matches!(
            child.kind(),
            "arrow_function" | "function" | "function_expression" | "generator_function"
        )
    };
    // Keep only the first two and the last argument, without allocating:
    // this runs for every call in bulk file classification.
    let mut cursor = arguments.walk();
    let (mut count, mut first, mut second, mut last) = (0usize, None, None, None);
    for child in arguments
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        match count {
            0 => first = Some(child),
            1 => second = Some(child),
            _ => {}
        }
        last = Some(child);
        count += 1;
    }
    // After a name, the callback may be followed by a timeout or options
    // (Jest, Vitest) or by AVA macro arguments, which can be functions too.
    if let (Some(first), Some(second)) = (first, second)
        && !is_callback(first)
        && is_callback(second)
    {
        return Some(second);
    }
    last.filter(|last| is_callback(*last))
}

/// An assertion chain read from the syntax tree, before it is classified.
struct JsTsAssertionShape<'tree, 'src> {
    /// `expect` for Jest, Vitest and chai's expect and should styles; `assert`
    /// for node:assert and chai's assert.
    root: &'static str,
    matcher: &'src str,
    actual: Node<'tree>,
    expected: Option<Node<'tree>>,
}

/// What a chain starts from, once its chain words are stripped.
enum JsTsAssertionRoot<'tree> {
    /// `expect(actual)` or chai's `actual.should`.
    Subject(Node<'tree>),
    /// The `assert` namespace, which takes the actual value as an argument.
    Assert,
}

fn js_ts_call_assertion<'tree, 'src>(
    call: Node<'tree>,
    source: &'src str,
) -> Option<JsTsAssertionShape<'tree, 'src>> {
    let function = call.child_by_field_name("function")?;
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra());
    match function.kind() {
        // node:assert's default export, `assert(value, message)`, is `assert.ok`.
        "identifier" if node_text(function, source) == "assert" => Some(JsTsAssertionShape {
            root: "assert",
            matcher: "ok",
            actual: args.next()?,
            expected: None,
        }),
        "member_expression" => {
            let matcher = node_text(function.child_by_field_name("property")?, source);
            let object = function.child_by_field_name("object")?;
            match js_ts_assertion_root(object, source)? {
                JsTsAssertionRoot::Subject(actual) => Some(JsTsAssertionShape {
                    root: "expect",
                    matcher,
                    actual,
                    expected: args.next(),
                }),
                JsTsAssertionRoot::Assert => Some(JsTsAssertionShape {
                    root: "assert",
                    matcher,
                    actual: args.next()?,
                    expected: args.next(),
                }),
            }
        }
        _ => None,
    }
}

fn js_ts_property_assertion<'tree, 'src>(
    member: Node<'tree>,
    source: &'src str,
) -> Option<JsTsAssertionShape<'tree, 'src>> {
    let matcher = node_text(member.child_by_field_name("property")?, source);
    if !JS_TS_CHAI_PROPERTY_MATCHERS.contains(&matcher) {
        return None;
    }
    // `assert.ok` read as a value is not an assertion, so only a subject counts.
    let JsTsAssertionRoot::Subject(actual) =
        js_ts_assertion_root(member.child_by_field_name("object")?, source)?
    else {
        return None;
    };
    Some(JsTsAssertionShape {
        root: "expect",
        matcher,
        actual,
        expected: None,
    })
}

/// Walk from the object of a matcher down through chain words to the root of
/// the assertion: `expect(actual)`, `actual.should` or `assert`.
///
/// A chai word such as `property(...)` or `length` makes the rest of the
/// chain assert on another value. The subject is then the chain expression
/// up to the outermost such word, which selects that value; it is never a
/// literal or a copy of the expected operand, so operand classification does
/// not compare the original value with the expected one.
fn js_ts_assertion_root<'tree>(
    mut object: Node<'tree>,
    source: &str,
) -> Option<JsTsAssertionRoot<'tree>> {
    // Set once the walk passes a chai matcher; only a chai subject chains
    // that way, never the `assert` namespace.
    let mut past_matcher = false;
    let mut changed_subject = None;
    loop {
        match object.kind() {
            "member_expression" => {
                let property = node_text(object.child_by_field_name("property")?, source);
                let inner = object.child_by_field_name("object")?;
                if property == "should" {
                    return Some(JsTsAssertionRoot::Subject(changed_subject.unwrap_or(inner)));
                }
                // A property assertion returns the assertion too, as in
                // `expect(x).to.be.true.and.equal(y)`; the property is read
                // as an assertion of its own when the walk visits it.
                if JS_TS_CHAI_PROPERTY_MATCHERS.contains(&property) {
                    past_matcher = true;
                } else if !is_js_ts_chain_word(property) {
                    return None;
                }
                if is_js_ts_chai_subject_change(property) {
                    changed_subject.get_or_insert(object);
                }
                object = inner;
            }
            "call_expression" => {
                let callee = object.child_by_field_name("function")?;
                // Every chai assertion returns the assertion, so a chain can
                // go on after a called matcher, as in
                // `expect(x).to.be.a("number").and.equal(y)`. The inner call
                // is an assertion of its own, read when the walk visits it.
                if callee.kind() == "member_expression" {
                    let property = node_text(callee.child_by_field_name("property")?, source);
                    if !is_js_ts_chai_called_matcher(property) {
                        return None;
                    }
                    if is_js_ts_chai_subject_change(property) {
                        changed_subject.get_or_insert(object);
                    }
                    past_matcher = true;
                    object = callee.child_by_field_name("object")?;
                    continue;
                }
                if callee.kind() != "identifier" || node_text(callee, source) != "expect" {
                    return None;
                }
                let arguments = object.child_by_field_name("arguments")?;
                let mut cursor = arguments.walk();
                let actual = arguments
                    .named_children(&mut cursor)
                    .find(|n| !n.is_extra())?;
                return Some(JsTsAssertionRoot::Subject(
                    changed_subject.unwrap_or(actual),
                ));
            }
            "identifier" if !past_matcher && node_text(object, source) == "assert" => {
                return Some(JsTsAssertionRoot::Assert);
            }
            _ => return None,
        }
    }
}

fn is_call_callee(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "call_expression" && parent.child_by_field_name("function") == Some(node)
    })
}

/// Words that join a chain without choosing the assertion: Jest's promise
/// modifiers, `not` (the classification ignores negation, as it does for
/// Jest), and chai's language chains and its `deep`, `own`, `nested`, `any`,
/// `all`, `ordered` and `itself` flags. `a`, `an`, `include`,
/// `contain`, `length` and `lengthOf` are also chai methods, which the matcher
/// table reads when one ends a chain; in the middle of a chain they are
/// chainable, as in `expect(a).to.have.length.above(n)`.
fn is_js_ts_chain_word(word: &str) -> bool {
    matches!(
        word,
        "not"
            | "resolves"
            | "rejects"
            | "to"
            | "be"
            | "been"
            | "is"
            | "that"
            | "which"
            | "and"
            | "has"
            | "have"
            | "with"
            | "at"
            | "of"
            | "same"
            | "but"
            | "does"
            | "still"
            | "also"
            | "deep"
            | "own"
            | "nested"
            | "any"
            | "all"
            | "ordered"
            | "itself"
            | "a"
            | "an"
            | "include"
            | "includes"
            | "contain"
            | "contains"
            | "length"
            | "lengthOf"
    )
}

/// A chai word after which the chain asserts on another value: a property,
/// the length, or the error a function throws.
fn is_js_ts_chai_subject_change(word: &str) -> bool {
    matches!(
        word,
        "property"
            | "ownProperty"
            | "haveOwnProperty"
            | "ownPropertyDescriptor"
            | "haveOwnPropertyDescriptor"
            | "length"
            | "lengthOf"
            | "throw"
            | "throws"
            | "Throw"
    )
}

/// A chai method or equality matcher, whose call returns the assertion for a
/// chain to continue.
fn is_js_ts_chai_called_matcher(name: &str) -> bool {
    JS_TS_CHAI_METHOD_MATCHERS.contains(&name)
        || matches!(name, "equal" | "equals" | "eq" | "eql" | "eqls")
}

/// Chai's assertions that are properties, with no call: `expect(x).to.be.true`.
const JS_TS_CHAI_PROPERTY_MATCHERS: &[&str] = &[
    "ok",
    "true",
    "false",
    "null",
    "undefined",
    "NaN",
    "exist",
    "empty",
    "arguments",
    "Arguments",
    "extensible",
    "sealed",
    "frozen",
    "finite",
];

/// Chai's core assertion methods, other than equality, which is classified by
/// its operands. Plugin matchers are not listed.
const JS_TS_CHAI_METHOD_MATCHERS: &[&str] = &[
    "a",
    "an",
    "include",
    "includes",
    "contain",
    "contains",
    "above",
    "gt",
    "greaterThan",
    "least",
    "gte",
    "below",
    "lt",
    "lessThan",
    "most",
    "lte",
    "within",
    "instanceof",
    "instanceOf",
    "property",
    "ownProperty",
    "haveOwnProperty",
    "ownPropertyDescriptor",
    "haveOwnPropertyDescriptor",
    "length",
    "lengthOf",
    "match",
    "matches",
    "string",
    "key",
    "keys",
    "throw",
    "throws",
    "Throw",
    "respondTo",
    "respondsTo",
    "satisfy",
    "satisfies",
    "closeTo",
    "approximately",
    "members",
    "oneOf",
    "change",
    "changes",
    "increase",
    "increases",
    "decrease",
    "decreases",
];

fn js_ts_assertion_shape<'tree>(
    shape: JsTsAssertionShape<'tree, '_>,
    weights: &TestAssertionWeights,
) -> Option<AssertionShape<'tree>> {
    let JsTsAssertionShape {
        root,
        matcher,
        actual,
        expected,
    } = shape;
    let mut operands = None;
    let kind = match (root, matcher) {
        (
            "expect",
            "toBe" | "toEqual" | "toStrictEqual" | "equal" | "equals" | "eq" | "eql" | "eqls",
        )
        | ("assert", "strictEqual" | "equal" | "deepEqual") => {
            operands = Some((actual, expected?));
            CommonTestAssertionKind::Meaningful
        }
        ("expect", "toBeTruthy" | "ok" | "true") | ("assert", "ok" | "isTrue")
            if actual.kind() == "true" =>
        {
            CommonTestAssertionKind::ConstantTruth
        }
        ("expect", "toBeFalsy" | "false") | ("assert", "isFalse") if actual.kind() == "false" => {
            CommonTestAssertionKind::ConstantTruth
        }
        (
            "expect",
            "toBeNull" | "toBeUndefined" | "toBeDefined" | "null" | "undefined" | "exist",
        )
        | ("assert", "isNotNull" | "isNull") => CommonTestAssertionKind::NullnessOnly,
        ("expect", "toBeTruthy" | "toBeFalsy" | "ok") => CommonTestAssertionKind::Meaningful,
        (
            "expect",
            "toThrow"
            | "toThrowError"
            | "toHaveBeenCalled"
            | "toHaveBeenCalledTimes"
            | "toHaveBeenCalledWith"
            | "toMatchSnapshot"
            | "toMatchInlineSnapshot",
        )
        | ("assert", "ok" | "isTrue" | "isFalse") => CommonTestAssertionKind::Meaningful,
        // An uncalled chain reaches here only through `js_ts_property_assertion`,
        // which admits property matchers alone, so an unfinished
        // `expect(x).to.be.a` is not an assertion.
        ("expect", name)
            if JS_TS_CHAI_PROPERTY_MATCHERS.contains(&name)
                || JS_TS_CHAI_METHOD_MATCHERS.contains(&name) =>
        {
            CommonTestAssertionKind::Meaningful
        }
        _ => return None,
    };
    if let Some((actual, expected)) = operands {
        // `expect(actual).toEqual(expected)` and chai's `actual.should`
        // structurally separate the subject from the expected value; the
        // positional `assert.equal(a, b)` names them only by convention.
        return Some(if root == "expect" {
            AssertionShape::ExpectedComparison {
                actual,
                expected,
                otherwise: kind,
            }
        } else {
            AssertionShape::Comparison {
                left: actual,
                right: expected,
                otherwise: kind,
            }
        });
    }
    if root == "expect" && matches!(matcher, "toMatchSnapshot" | "toMatchInlineSnapshot") {
        return Some(AssertionShape::Classified {
            kind: "snapshot-assertion".into(),
            score: weights.overspecified_literal_weight,
            shallow: false,
            meaningful: false,
            reasons: vec!["snapshot-assertion".into()],
        });
    }
    if root == "expect"
        && matches!(matcher, "toBeTruthy" | "toBeFalsy" | "ok")
        && matches!(kind, CommonTestAssertionKind::Meaningful)
    {
        return Some(AssertionShape::Classified {
            kind: "shallow-assertion".into(),
            score: 0,
            shallow: true,
            meaningful: false,
            reasons: vec!["shallow-assertion".into()],
        });
    }
    Some(AssertionShape::Common(kind))
}

fn is_js_ts_literal(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "string" | "number" | "true" | "false" | "null" | "undefined" => true,
        "identifier" => node_text(node, source) == "undefined",
        "unary_expression" => {
            node.child_by_field_name("operator")
                .is_some_and(|operator| matches!(node_text(operator, source), "+" | "-"))
                && node
                    .child_by_field_name("argument")
                    .is_some_and(|argument| argument.kind() == "number")
        }
        _ => false,
    }
}

fn trim_js_ts_string_literal(raw: &str) -> String {
    raw.trim()
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('\'')
        .to_string()
}

fn is_test_dsl_call(node: Node<'_>, source: &str) -> bool {
    // The callback check is O(arguments); the callee check walks the receiver
    // chain, so callback-free builder chains stay on the cheap path.
    node.kind() == "call_expression"
        && has_callback_argument(node)
        && node
            .child_by_field_name("function")
            .is_some_and(|f| is_framework_callee(f, source, true))
}

fn rule_tester_calls(root: Node<'_>, source: &str) -> HashSet<usize> {
    fn identifier_text<'a>(node: tree_sitter::Node<'a>, source: &'a str) -> Option<&'a str> {
        (node.kind() == "identifier")
            .then(|| node.utf8_text(source.as_bytes()).ok())
            .flatten()
    }

    fn property_text<'a>(node: tree_sitter::Node<'a>, source: &'a str) -> Option<&'a str> {
        (node.kind() == "property_identifier")
            .then(|| node.utf8_text(source.as_bytes()).ok())
            .flatten()
    }

    fn is_require_call(node: tree_sitter::Node<'_>, source: &str) -> bool {
        node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .and_then(|function| identifier_text(function, source))
                == Some("require")
    }

    fn string_fragment<'a>(node: tree_sitter::Node<'a>, source: &'a str) -> Option<&'a str> {
        (node.kind() == "string")
            .then(|| node.named_child(0))
            .flatten()
            .filter(|child| child.kind() == "string_fragment")
            .and_then(|child| child.utf8_text(source.as_bytes()).ok())
    }

    fn require_module<'a>(node: tree_sitter::Node<'a>, source: &'a str) -> Option<&'a str> {
        if !is_require_call(node, source) {
            return None;
        }
        let argument = node.child_by_field_name("arguments")?.named_child(0)?;
        string_fragment(argument, source)
    }

    fn is_rule_tester_module(module: &str) -> bool {
        module == "eslint"
            || module.ends_with("/rule-tester")
            || module.ends_with("/rule-tester/rule-tester")
    }

    fn add_destructured_rule_tester_bindings(
        pattern: tree_sitter::Node<'_>,
        source: &str,
        bindings: &mut HashSet<String>,
    ) {
        if pattern.kind() != "object_pattern" {
            return;
        }
        let mut cursor = pattern.walk();
        for child in pattern.named_children(&mut cursor) {
            if child.kind() == "shorthand_property_identifier_pattern"
                && child.utf8_text(source.as_bytes()).ok() == Some("RuleTester")
            {
                bindings.insert("RuleTester".to_string());
            } else if child.kind() == "pair_pattern"
                && child
                    .child_by_field_name("key")
                    .and_then(|key| key.utf8_text(source.as_bytes()).ok())
                    == Some("RuleTester")
                && let Some(value) = child
                    .child_by_field_name("value")
                    .and_then(|value| identifier_text(value, source))
            {
                bindings.insert(value.to_string());
            }
        }
    }

    let mut nodes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
        nodes.push(node);
    }

    let mut rule_tester_bindings = HashSet::default();
    for node in &nodes {
        if node.kind() == "variable_declarator" {
            let Some(name) = node.child_by_field_name("name") else {
                continue;
            };
            let Some(value) = node.child_by_field_name("value") else {
                continue;
            };
            let is_rule_tester_value = require_module(value, source)
                .is_some_and(is_rule_tester_module)
                || (value.kind() == "member_expression"
                    && value
                        .child_by_field_name("property")
                        .and_then(|property| property.utf8_text(source.as_bytes()).ok())
                        == Some("RuleTester")
                    && value
                        .child_by_field_name("object")
                        .and_then(|object| require_module(object, source))
                        .is_some_and(is_rule_tester_module));
            if is_rule_tester_value {
                if identifier_text(name, source) == Some("RuleTester") {
                    rule_tester_bindings.insert("RuleTester".to_string());
                }
                add_destructured_rule_tester_bindings(name, source, &mut rule_tester_bindings);
            }
        }

        if node.kind() != "import_statement" {
            continue;
        }
        let Some(module) = node
            .child_by_field_name("source")
            .and_then(|source_node| string_fragment(source_node, source))
        else {
            continue;
        };
        if !is_rule_tester_module(module) {
            continue;
        }
        let import_clause = node
            .named_children(&mut node.walk())
            .find(|child| child.kind() == "import_clause");
        if let Some(import_clause) = import_clause {
            let mut clause_cursor = import_clause.walk();
            for child in import_clause.named_children(&mut clause_cursor) {
                if child.kind() == "identifier"
                    && child.utf8_text(source.as_bytes()).ok() == Some("RuleTester")
                {
                    rule_tester_bindings.insert("RuleTester".to_string());
                }
            }
        }
        let mut import_stack = vec![*node];
        while let Some(import_node) = import_stack.pop() {
            let mut cursor = import_node.walk();
            import_stack.extend(import_node.named_children(&mut cursor));
            if import_node.kind() != "import_specifier" {
                continue;
            }
            let Some(imported) = import_node
                .child_by_field_name("name")
                .and_then(|name| identifier_text(name, source))
            else {
                continue;
            };
            if imported != "RuleTester" {
                continue;
            }
            let local = import_node
                .child_by_field_name("alias")
                .and_then(|alias| identifier_text(alias, source))
                .unwrap_or(imported);
            rule_tester_bindings.insert(local.to_string());
        }
    }

    if rule_tester_bindings.is_empty() {
        return HashSet::default();
    }

    let tester_bindings: HashSet<String> = nodes
        .iter()
        .filter_map(|node| {
            if node.kind() != "variable_declarator" {
                return None;
            }
            let name = node.child_by_field_name("name")?;
            let value = node.child_by_field_name("value")?;
            let constructor = value
                .kind()
                .eq("new_expression")
                .then(|| value.child_by_field_name("constructor"))
                .flatten()?;
            let constructor_name = identifier_text(constructor, source)?;
            let binding_name = identifier_text(name, source)?;
            rule_tester_bindings
                .contains(constructor_name)
                .then(|| binding_name.to_string())
        })
        .collect();

    if tester_bindings.is_empty() {
        return HashSet::default();
    }

    nodes
        .iter()
        .filter(|node| {
            if node.kind() != "call_expression" {
                return false;
            }
            let Some(function) = node.child_by_field_name("function") else {
                return false;
            };
            if function.kind() != "member_expression" {
                return false;
            }
            let Some(object) = function.child_by_field_name("object") else {
                return false;
            };
            let Some(property) = function.child_by_field_name("property") else {
                return false;
            };
            property_text(property, source) == Some("run")
                && tester_bindings.contains(identifier_text(object, source).unwrap_or_default())
        })
        .map(|node| node.id())
        .collect()
}
