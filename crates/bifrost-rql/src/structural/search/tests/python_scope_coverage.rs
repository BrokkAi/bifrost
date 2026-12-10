use super::*;
use brokk_bifrost_test_macros::hardwon;

impl super::super::python_call_relations::Rows
    for Vec<brokk_bifrost_analysis::analyzer::structural::occurrence_rows::OccurrenceRow>
{
    fn at(
        &self,
        range: brokk_bifrost_analysis::analyzer::Range,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::occurrence_rows::OccurrenceRow> {
        self.iter()
            .find(|row| {
                row.range.start_byte == range.start_byte && row.range.end_byte == range.end_byte
            })
            .cloned()
    }

    fn reference(
        &self,
        start: usize,
        end: usize,
    ) -> Option<brokk_bifrost_analysis::analyzer::structural::occurrence_rows::OccurrenceRow> {
        self.iter()
            .find(|row| {
                row.class
                    == brokk_bifrost_analysis::analyzer::structural::OccurrenceClass::Reference
                    && row.range.start_byte == start
                    && row.range.end_byte == end
            })
            .cloned()
    }
}

fn search(source: &str, query: &str) -> CodeQueryResult {
    let (_project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &CodeQuery::from_source(query).expect("query"),
    )
}

#[test]
#[hardwon("c80ed4df7fbc: opposite triple quotes prematurely closed commented docstrings")]
fn commented_docstrings_require_the_opening_delimiter() {
    let source = "# def example():\n#     '''\n#     \"\"\"\n# payload stays inside the string\n#     '''\n#     return 1\nactive = 1\n";
    let result = search(
        source,
        "(python-commented-out-code (language python (comment)))",
    );
    let blocks = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } => value.comment_block_text.as_deref(),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        blocks,
        [source.trim_end_matches("active = 1\n").trim_end()],
        "{}",
        result.render_text()
    );
}

#[test]
fn constructor_identity_comparisons_follow_python_value_categories() {
    let source = "def check():\n    a = int() is int()\n    b = list() is list()\n    c = object() is object()\n    d = bool() is bool()\n";
    let result = search(
        source,
        "(python-comparison-using-is (language python (comparison)))",
    );
    let texts = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::StructuralMatch { value } => value.text.as_str(),
            _ => panic!("structural comparison"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        ["int() is int()", "list() is list()"],
        "{}",
        result.render_text()
    );
}

#[test]
fn raise_legality_distinguishes_exception_and_value_builtins() {
    let source = "def check():\n    raise int()\n    raise list()\n    raise ValueError()\n";
    let result = search(source, "(python-raise-legality (language python (throw)))");
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } => {
                Some((value.range.start_line, value.outcome))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [(2, "illegal"), (3, "illegal"), (4, "legal")],
        "{}",
        result.render_text()
    );
}

#[test]
fn builtin_range_exclusion_respects_lexical_shadows() {
    let source = "def builtin():\n    for x in list(range(3)):\n        consume(x)\ndef shadow(range, list):\n    for x in list(range(3)):\n        consume(x)\n";
    let result = search(
        source,
        "(python-variable-definitions (python-variable-of (bindings :name \"x\")))",
    );
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value }
                if value.definition_kind == Some("loop_target") =>
            {
                Some((value.range.start_line, value.loop_policy_excluded))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [(2, Some(true)), (5, Some(false))],
        "{}",
        result.render_text()
    );
}

#[test]
fn lifecycle_omissions_are_attributed_to_the_first_omitting_class() {
    let source = "class A:\n    def __init__(self):\n        self.a = 1\nclass B(A):\n    def __init__(self):\n        self.b = 2\nclass C(B):\n    def __init__(self):\n        self.c = 3\nclass D(A):\n    def __init__(self):\n        A.__init__(self)\n";
    let result = search(
        source,
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    );
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonHierarchyFact { value }
                if value.fact_kind == "call_lifecycle" && value.outcome == "missing_call" =>
            {
                Some(value.root.as_ref().expect("root").fq_name.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(rows, ["sample.B", "sample.C"], "{}", result.render_text());
}

#[test]
fn inherited_cleanup_requires_the_original_receiver() {
    let source = "class Parent:\n    def __del__(self):\n        self.close()\nclass Child(Parent):\n    def __del__(self):\n        Parent.__del__(self)\n";
    let result = search(
        source,
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    );
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonHierarchyFact { value }
                if value.fact_kind == "call_context"
                    && value.member_name.as_deref() == Some("__del__") =>
            {
                Some(value.outcome)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(rows, ["approved_cleanup"], "{}", result.render_text());
}

#[test]
#[hardwon("#17699: class-qualified destructor cleanup must preserve hierarchy uncertainty")]
fn class_qualified_cleanup_respects_hierarchy_coverage() {
    let query = "(python-call-relations (enclosing-decl (language python (identifier))))";
    for (bases, outcome, reason, coverage) in [
        ("Base", "approved_cleanup", None, "complete"),
        (
            "Base, Missing",
            "incomplete",
            Some("incomplete_hierarchy"),
            "open",
        ),
    ] {
        let source = format!(
            "class Base:\n    def __del__(self): pass\nclass Child({bases}):\n    def __del__(self):\n        Base.__del__(self)\n"
        );
        let result = search(&source, query);
        let rows = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::PythonHierarchyFact { value }
                    if value.fact_kind == "call_context"
                        && value.member_name.as_deref() == Some("__del__")
                        && value
                            .root
                            .as_ref()
                            .is_some_and(|root| root.fq_name.ends_with("Child")) =>
                {
                    Some((value.outcome, value.reason, value.coverage))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rows,
            [(outcome, reason, coverage)],
            "{}",
            result.render_text()
        );
    }
}

#[test]
#[hardwon("#17902: an unresolved ordinary value argument withheld a proven lifecycle receiver")]
fn lifecycle_ignores_unresolved_non_receiver_argument() {
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::test_support::with_incomplete_singleton;
    let source = "class settings:\n    DEFAULT = 1\nclass Base:\n    def __init__(self, value=None):\n        self.value = value\nclass Child(Base):\n    def __init__(self):\n        Base.__init__(self, settings.DEFAULT)\n";
    let (project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
    crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
    let file = project.file("sample.py");
    let query = CodeQuery::from_source(
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    )
    .unwrap();
    let offset = source.rfind("settings.DEFAULT").unwrap();
    let (result, hits) = with_incomplete_singleton(&file, offset, || {
        // The lazy lifecycle query need not read a value argument. Establish
        // its incomplete target independently in the same analyzer and scope.
        let rows =
            brokk_bifrost_analysis::analyzer::structural::occurrence_rows::occurrences_for_file(
                workspace.analyzer(),
                &file,
                &brokk_bifrost_analysis::cancellation::CancellationToken::default(),
            )
            .unwrap();
        assert!(
            rows.rows
                .iter()
                .any(|row| row.range.start_byte == offset && row.target.is_undecided())
        );
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        )
    });
    assert!(hits > 0, "the value-argument occurrence must be resolved");
    assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::PythonHierarchyFact { value } if value.fact_kind == "call_lifecycle" && value.outcome == "called" && value.root.as_ref().is_some_and(|root| root.fq_name.ends_with("Child")) && value.target.as_ref().is_some_and(|target| target.display_name().ends_with("Base.__init__")))), "{}", result.render_text());
}

#[test]
fn lifecycle_starred_receiver_argument_is_incomplete() {
    let source = "class Base:\n    def __init__(self):\n        self.value = 1\nclass Child(Base):\n    def __init__(self, *args):\n        Base.__init__(*args)\n";
    let result = search(
        source,
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    );
    assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::PythonHierarchyFact { value } if value.fact_kind == "call_lifecycle" && value.outcome == "incomplete" && value.root.as_ref().is_some_and(|root| root.fq_name.ends_with("Child")))), "{}", result.render_text());
}

#[test]
fn undecided_receiver_cannot_certify_lifecycle_or_cleanup() {
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::test_support::with_incomplete_singleton;
    let source = "class Parent:\n    def __init__(self):\n        self.value = 1\n    def __del__(self):\n        self.close()\nclass Child(Parent):\n    def __init__(self):\n        Parent.__init__(self)\n    def __del__(self):\n        Parent.__del__(self)\n";
    let (project, workspace) = inline_project::python_workspace(&[("sample.py", source)]);
    let file = project.file("sample.py");
    let query = CodeQuery::from_source(
        "(python-call-relations (enclosing-decl (language python (identifier))))",
    )
    .unwrap();
    let run = || {
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        )
    };
    let control = run();
    assert!(control.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::PythonHierarchyFact { value } if value.fact_kind == "call_context" && value.outcome == "approved_cleanup")), "{}", control.render_text());
    for (needle, kind) in [
        ("Parent.__init__(self)", "call_lifecycle"),
        ("Parent.__del__(self)", "call_context"),
    ] {
        let offset = source.find(needle).unwrap() + needle.find("self").unwrap();
        let (result, hits) = with_incomplete_singleton(&file, offset, run);
        assert!(
            hits > 0,
            "the actual receiver argument must be resolved first"
        );
        assert!(result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::PythonHierarchyFact { value } if value.fact_kind == kind && value.outcome == "incomplete")), "{}", result.render_text());
        assert!(!result.results.iter().any(|item| matches!(&item.value, CodeQueryResultValue::PythonHierarchyFact { value } if value.fact_kind == kind && value.root.as_ref().is_some_and(|root| root.fq_name.ends_with("Child")) && (value.outcome == "missing_call" || value.outcome == "explicit_delete_call"))), "{}", result.render_text());
    }

    let analyzer = workspace.analyzer();
    let method = analyzer
        .all_declarations()
        .find(|unit| unit.fq_name().ends_with("Child.__init__"))
        .expect("child constructor");
    let token = brokk_bifrost_analysis::cancellation::CancellationToken::default();
    let rows = || {
        brokk_bifrost_analysis::analyzer::structural::occurrence_rows::occurrences_for_file(
            analyzer, &file, &token,
        )
        .unwrap()
        .rows
    };
    let mut environment = super::super::environment::EnvironmentTraversalCache::default();
    ensure_test_semantic_ir(&workspace);
    let mut semantic = super::super::semantic::SemanticQueryContext::new(
        &workspace,
        None,
        CodeQuerySemanticLimits::default(),
    );
    assert_eq!(
        super::super::python_rule_facts::python_method_non_trivial(
            analyzer,
            &mut environment,
            &mut semantic,
            &method,
            &rows()
        ),
        Some(false)
    );
    let needle = "Parent.__init__(self)";
    let offset = source.find(needle).unwrap() + needle.find("self").unwrap();
    let (incomplete_rows, hits) = with_incomplete_singleton(&file, offset, rows);
    assert!(hits > 0);
    assert_eq!(
        super::super::python_rule_facts::python_method_non_trivial(
            analyzer,
            &mut environment,
            &mut semantic,
            &method,
            &incomplete_rows
        ),
        None
    );
}

#[test]
fn explicit_base_delegation_and_inherited_documentation_preserve_exemptions() {
    let source = "class Base:\n    def run(self):\n        \"\"\"Run the operation.\"\"\"\n        value = 1\n        return value\nclass Middle(Base):\n    def run(self):\n        value = 2\n        return value\nclass Child(Middle):\n    def run(self):\n        value = 3\n        return value\nclass Delegate(Base):\n    def run(self):\n        return Base.run(self)\n";
    let result = search(
        source,
        "(python-documentation (enclosing-decl (language python (identifier))))",
    );
    let rows = result
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::PythonRuleFact { value } if value.is_override.is_some() => {
                Some((value.range.start_line, value.outcome))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [
            (2, "no_issue"),
            (7, "issue"),
            (11, "issue"),
            (15, "excluded")
        ],
        "{}",
        result.render_text()
    );
}

#[test]
#[hardwon(
    "409a4f663f49: loop exits ignored binding: a nested function's return and an inner loop's break counted as leaving the outer iteration, and a return inside a nested loop was missed"
)]
fn nested_loop_redefinition_accounts_for_current_iteration_exits() {
    for (prior, expected) in [
        (
            "if flag:\n                for other in items:\n                    return",
            true,
        ),
        ("for other in items:\n                return", true),
        ("if flag:\n                break", true),
        ("if flag:\n                continue", true),
        ("if flag:\n                return", true),
        ("def nested():\n                return", false),
        ("for other in items:\n                break", false),
    ] {
        let source = format!(
            "def check(items, flag):\n    for x in items:\n        for x in items:\n            {prior}\n            x = replacement\n        consume(x)\n"
        );
        let result = search(
            &source,
            "(python-variable-nested-loops (python-variable-of (bindings :name \"x\")))",
        );
        let rows = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::PythonRuleFact { value } => value.nested_loop_reused,
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(rows, [expected], "{prior}: {}", result.render_text());
    }
}
