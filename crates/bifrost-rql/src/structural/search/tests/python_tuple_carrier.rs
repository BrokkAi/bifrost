use super::*;
use brokk_bifrost_rql::DiagnosticExecutionCause;
use brokk_bifrost_test_macros::hardwon;

fn query(source: &str, selector: &str) -> CodeQueryResult {
    let project = InlineTestProject::with_language(Language::Python)
        .file("subject.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(selector).unwrap();
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    )
}

#[test]
#[hardwon("#18679: tuple return content gaps were mislabeled as provider failures")]
fn direct_tuple_content_and_mixed_arity_budget() {
    let selector =
        "(tuple-return-groups (procedure-of (language python (function :name \"mixed\"))))";
    for arities in [2, 33] {
        let mut source = String::from("def mixed(flag, value):\n");
        for arity in 1..=arities {
            let values = std::iter::repeat_n("1", arity)
                .collect::<Vec<_>>()
                .join(", ");
            source.push_str(&format!(
                "    if flag == {arity}:\n        return ({values},)\n"
            ));
        }
        source.push_str("    return value\n");
        let result = query(&source, selector);
        assert!(
            !result.results.is_empty(),
            "production path must run: {result:#?}"
        );
        let CodeQueryResultValue::PythonRuleFact { value: fact } = &result.results[0].value else {
            panic!("expected tuple fact: {result:#?}")
        };
        assert_eq!(fact.distinct_tuple_arities, Some(arities));
        assert_eq!(fact.completeness, "partial");
        if arities == 33 {
            assert_eq!(
                fact.reason.as_deref(),
                Some("tuple_return_arity_limit_exceeded")
            );
        }
        assert!(!result.diagnostics.is_empty(), "{result:#?}");
        let expected = (arities == 33).then_some(DiagnosticExecutionCause::Budget);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code().as_str() == "semantic_analysis_partial"
                    && d.incompleteness().execution_cause() == expected),
            "{result:#?}"
        );
    }
}

#[test]
#[hardwon("#18679: tuple assignment lost the typed return and dispatch causes")]
fn assignment_tuple_content_and_dispatch_budget() {
    let source = "def sizes(flag, value):\n    if flag:\n        return (1, 2)\n    return value\n\ndef use(flag, value):\n    left, right = sizes(flag, value)\n";
    let selector = "(tuple-return-assignment (language python (assignment)))";
    let result = query(source, selector);
    assert!(!result.results.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code().as_str() == "semantic_analysis_partial"
                && d.incompleteness().execution_cause().is_none()),
        "{result:#?}"
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("subject.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_source(selector).unwrap();
    let mut limits = CodeQueryExecutionLimits::default();
    limits.semantic.max_retained_bytes = 1;
    let stopped = execute_workspace_with_limits(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
        limits,
    );
    assert!(
        !stopped.results.is_empty(),
        "assignment path must run: {stopped:#?}"
    );
    let CodeQueryResultValue::PythonRuleFact { value: fact } = &stopped.results[0].value else {
        panic!("expected assignment tuple fact: {stopped:#?}")
    };
    assert_eq!(fact.assignment_target_count, Some(2));
    assert_eq!(fact.completeness, "partial");
    assert!(
        stopped
            .diagnostics
            .iter()
            .any(|d| d.code().as_str() == "semantic_analysis_partial"
                && d.incompleteness().execution_cause() == Some(DiagnosticExecutionCause::Budget)),
        "{stopped:#?}"
    );
}
