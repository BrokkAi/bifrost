//! A `call_shape` step over the calls of one Python file resolves their
//! callees in one resolver batch, and that batch walks the module's
//! initialization order once, not once per call.

use super::*;
use brokk_bifrost_analysis::analyzer::native_points::{
    native_point_operation_open_count_for_test, reset_native_point_operation_open_count_for_test,
};
use brokk_bifrost_analysis::analyzer::store::python_binding_rows::take_initialization_references_visited_for_test;
use brokk_bifrost_test_macros::hardwon;
use std::fmt::Write as _;

/// A test module in the shape of psf/requests' `tests/test_requests.py`: many
/// small functions, each calling module-level names. Every call that reads a
/// module-level name from inside a function needs the module's initialization
/// order.
fn test_module(procedures: usize) -> String {
    let mut source = String::from("import ftplib\n\nclass Session:\n    pass\n\n");
    for index in 0..procedures {
        writeln!(
            source,
            "def test_{index}(value):\n    session = Session()\n    return ftplib.FTP(str(value), passwd=repr(session))\n"
        )
        .expect("write to a String");
    }
    source
}

/// Run the hard-coded-credentials FTP sink selector over `procedures`
/// functions and return (resolver operations opened, references the
/// initialization walk visited).
fn resolve_every_call(procedures: usize) -> (usize, usize) {
    let source = test_module(procedures);
    let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    // Every call of the file is a row, and the exact callee is filtered
    // afterwards, so the step has to resolve each callee.
    let query = CodeQuery::from_source(
        r#"(limit 1000
          (filter :where ((resolved_external_callee eq "ftplib.FTP"))
            (exact-external-callee (call-shape (language python (call))))))"#,
    )
    .expect("query");

    reset_native_point_operation_open_count_for_test();
    take_initialization_references_visited_for_test();
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let opened = native_point_operation_open_count_for_test();
    let visited = take_initialization_references_visited_for_test();

    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{}",
        result.render_text()
    );
    assert_eq!(
        result.results.len(),
        procedures,
        "one ftplib.FTP call per procedure: {}",
        result.render_text()
    );
    (opened, visited)
}

#[test]
#[hardwon(
    "#14721: call_shape resolved each Python call in its own operation, and each walked the whole module"
)]
fn python_call_shape_work_follows_the_file_not_calls_times_file() {
    // Four calls per procedure. psf/requests' 1,179-call test file opened one
    // operation per call, and each one walked every reference of the module.
    let (small_opened, small_visited) = resolve_every_call(40);
    let (large_opened, large_visited) = resolve_every_call(80);
    for (procedures, opened) in [(40, small_opened), (80, large_opened)] {
        assert!(
            opened <= 2,
            "{opened} resolver operations for {} calls of one file",
            4 * procedures
        );
    }
    assert!(
        small_visited > 0,
        "the fixture must reach the initialization walk"
    );
    // Twice the module is twice the walk. One walk per call would be four
    // times.
    assert!(
        2 * large_visited <= 5 * small_visited,
        "doubling the file should double the initialization walk: {small_visited} references \
         visited for 40 procedures, {large_visited} for 80"
    );
}

/// The (callee name, exact external callee) rows of `query`, and the resolver
/// batches it started.
fn external_callees(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    query: &str,
) -> (Vec<(String, Option<String>)>, usize) {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolver_batches;
    let query = CodeQuery::from_source(query).expect("query");
    let before = resolver_batches();
    let result = execute_workspace(
        workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    let batches = resolver_batches() - before;
    let rows = result
        .results
        .iter()
        .map(|row| {
            let CodeQueryResultValue::CallShape { value } = &row.value else {
                panic!("a call shape row: {row:?}");
            };
            (
                value.callee_name.clone().expect("a named callee"),
                value.resolved_external_callee.clone(),
            )
        })
        .collect();
    (rows, batches)
}

#[test]
#[hardwon("#21235: the exact callee step resolved every Python call again in its own operation")]
fn the_exact_callee_step_shares_one_batch_and_keeps_each_calls_answer() {
    // A call to an external module, a project class and an unbound name share
    // a batch. Neither neighbour may change the other's answer.
    let calls = ["ftplib.FTP(value)", "Session()", "missing(value)"];
    for order in [[0, 1, 2], [2, 1, 0]] {
        let body = order
            .map(|index| format!("    {}\n", calls[index]))
            .concat();
        let source =
            format!("import ftplib\n\nclass Session:\n    pass\n\ndef run(value):\n{body}");
        let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
        let every = "(exact-external-callee (call-shape (language python (call))))";
        let (rows, batches) = external_callees(&workspace, every);
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert_eq!(batches, 1, "both steps read the same three calls");
        assert_eq!(
            rows.iter()
                .find(|(name, _)| name == "FTP")
                .and_then(|(_, callee)| callee.as_deref()),
            Some("ftplib.FTP"),
            "{rows:?}"
        );
        for row in &rows {
            let alone = format!(
                r#"(exact-external-callee (call-shape (language python (call :callee (name "{}")))))"#,
                row.0
            );
            assert_eq!(
                external_callees(&workspace, &alone).0,
                std::slice::from_ref(row)
            );
        }

        // Rows dropped between the steps leave a smaller set: one more batch.
        let filtered = "(exact-external-callee
            (filter :where ((argument_count eq 1)) (call-shape (language python (call)))))";
        let (kept, batches) = external_callees(&workspace, filtered);
        let expected = rows
            .iter()
            .filter(|(name, _)| name != "Session")
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(kept, expected);
        assert!(batches <= 2, "{batches} batches for two sets of calls");

        let (first, _) = external_callees(&workspace, &format!("(limit 1 {every})"));
        assert_eq!(first, rows[..1]);
    }
}

/// Every call kind the written-call demands tell apart. The callees of `hidden`
/// and `box.send` stay unresolved, so only syntax can rule their calls out.
const WRITTEN_CALLS: &str = r#"def known(value, flag=None):
    return value

def run(hidden, box, options):
    known(1)
    known(1, typo=2)
    hidden(1)
    hidden(1, typo=2)
    hidden(*options)
    hidden(**options)
    box.send(1, key="k")
    box.send("k", 1)
    result = hidden(2)
    (hidden(3))
    return known(hidden(4), flag=5)
"#;

/// The rows of `query` without their provenance, its incomplete diagnostics,
/// and the call shapes that its `call-shape` step resolved.
fn written_call_answer(source: &str, query: &str) -> (Vec<serde_json::Value>, Vec<String>, usize) {
    let (_project, workspace) = inline_project::python_workspace(&[("app.py", source)]);
    let mut query = CodeQuery::from_source(query).expect("query");
    query.execution_mode = CodeQueryExecutionMode::Profile;
    let CodeQueryResponse::Profile(profile) = execute_workspace_request(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    ) else {
        panic!("expected profile")
    };
    let rows = profile
        .result
        .results
        .iter()
        .map(|row| serde_json::to_value(&row.value).expect("row JSON"))
        .collect();
    let diagnostics = profile
        .result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete)
        .map(|diagnostic| diagnostic.message().to_string())
        .collect();
    let shapes = profile
        .operators
        .iter()
        .filter(|operator| {
            operator.operator == crate::structural::CodeQueryPhysicalOperator::PipelineStep
        })
        .min_by_key(|operator| operator.node)
        .unwrap_or_else(|| panic!("a call_shape operator: {:#?}", profile.operators))
        .output_rows;
    (rows, diagnostics, shapes)
}

#[test]
#[hardwon("#21235: calls that a later syntax filter must reject still resolved their callees")]
fn later_syntax_filters_skip_calls_without_changing_the_answer() {
    const SHAPE: &str = "(call-shape (language python (call)))";
    let bindings = |filter: &str| format!("(filter :where ({filter}) (call-bindings {SHAPE}))");
    let obligations =
        |filter: &str| format!("(filter :where ({filter}) (call-result-obligations {SHAPE}))");
    let arguments = |filter: &str| {
        format!("(filter :where ({filter}) (call-arguments (call-argument-groups {SHAPE})))")
    };
    // `in` with one value selects the same rows as `eq` and is not a demand, so
    // it gives the answer over every call.
    for (demanded, every_call, kept) in [
        (
            bindings("(reason eq unknown_keyword)"),
            bindings("(reason in [unknown_keyword])"),
            4,
        ),
        (
            obligations("(result_use eq discarded)"),
            obligations("(result_use in [discarded])"),
            9,
        ),
        (
            arguments("(name eq \"key\")"),
            arguments("(name in [\"key\"])"),
            1,
        ),
        (
            arguments("(name is-null) (argument_index eq 1)"),
            arguments("(name is-null) (argument_index in [1])"),
            1,
        ),
    ] {
        let (rows, diagnostics, shapes) = written_call_answer(WRITTEN_CALLS, &demanded);
        let (all_rows, all_diagnostics, all_shapes) =
            written_call_answer(WRITTEN_CALLS, &every_call);
        assert!(!rows.is_empty(), "{demanded}");
        assert_eq!(rows, all_rows, "{demanded}");
        assert_eq!((shapes, all_shapes), (kept, 12), "{demanded}");
        for diagnostic in &diagnostics {
            assert!(
                all_diagnostics.contains(diagnostic),
                "{demanded}: {diagnostic}"
            );
        }
    }

    // An unresolved call that could still match keeps its gap.
    let (_, diagnostics, _) = written_call_answer(
        "def run(hidden):\n    hidden(1, typo=2)\n",
        &bindings("(reason eq unknown_keyword)"),
    );
    assert!(!diagnostics.is_empty());
    // One that cannot match under any resolution has none.
    let (rows, diagnostics, shapes) = written_call_answer(
        "def run(hidden):\n    hidden(1)\n",
        &bindings("(reason eq unknown_keyword)"),
    );
    assert_eq!((rows.len(), diagnostics.len(), shapes), (0, 0, 0));
}

#[test]
fn calls_stay_when_no_mandatory_syntax_filter_decides_them() {
    const SHAPE: &str = "(call-shape (language python (call)))";
    for query in [
        format!("(filter :where ((reason ne unknown_keyword)) (call-bindings {SHAPE}))"),
        format!(
            "(filter :where ((reason in [unknown_keyword callee_incomplete])) (call-bindings {SHAPE}))"
        ),
        // The filter reads the union, not one branch.
        format!(
            "(filter :where ((reason eq unknown_keyword)) \
               (union (call-bindings {SHAPE}) (call-bindings {SHAPE})))"
        ),
        // Only one of the two readers of the shared seed asks for a keyword.
        format!(
            "(union (call-bindings {SHAPE}) \
               (filter :where ((reason eq unknown_keyword)) (call-bindings {SHAPE})))"
        ),
    ] {
        let (_, _, shapes) = written_call_answer(WRITTEN_CALLS, &query);
        assert_eq!(shapes, 12, "{query}");
    }

    // Recovered syntax cannot prove how a result is used.
    let (_, _, shapes) = written_call_answer(
        "def run(hidden):\n    result = hidden(1)\n    broken = (\n",
        &format!("(filter :where ((result_use eq discarded)) (call-result-obligations {SHAPE}))"),
    );
    assert_eq!(shapes, 1);
}

#[test]
fn a_call_that_cannot_be_excluded_does_not_withhold_the_left_side() {
    // The two sides select calls differently, so they share no step and the
    // excluded side has its own demand.
    let except = |filter: &str| {
        format!(
            "(except (call-bindings (call-shape (language python (call)))) \
               (filter :where ({filter}) \
                 (call-bindings (call-shape (language python (call :callee (name \"hidden\")))))))"
        )
    };
    let reasons = |source: &str, filter: &str| {
        let (rows, _, _) = written_call_answer(source, &except(filter));
        rows.iter()
            .map(|row| row["reason"].as_str().expect("a reason").to_string())
            .collect::<Vec<_>>()
    };
    // No resolution of `hidden` gives this call an unknown keyword, so the
    // excluded side is empty and complete. Without the demand its open callee
    // withholds the row.
    let positional = "def run(hidden):\n    hidden(1)\n";
    assert_eq!(
        reasons(positional, "(reason eq unknown_keyword)"),
        ["callee_unresolved"]
    );
    assert!(reasons(positional, "(reason in [unknown_keyword])").is_empty());
    // This call could still be excluded, so its row stays withheld.
    let keyword = "def run(hidden):\n    hidden(1, typo=2)\n";
    assert!(reasons(keyword, "(reason eq unknown_keyword)").is_empty());
}

#[test]
fn dropped_calls_give_back_their_memory_before_callees_resolve() {
    let run = |dropped: usize, budget: Option<usize>| {
        let source = format!(
            "def known(value):\n    return value\n\ndef run():\n{}{}",
            "    known(1)\n".repeat(100),
            "    kept = known(1)\n".repeat(dropped)
        );
        let (_project, workspace) = inline_project::python_workspace(&[("app.py", &source)]);
        let mut scope = CodeQueryExecutionScope::whole_workspace();
        if let Some(bytes) = budget {
            scope = scope.with_execution_memory_budget(ExecutionMemoryBudget::new(bytes, None));
        }
        // Without semantic services the obligation step stops at its input, so
        // the call shapes set the peak.
        let unit = execute_code_query_unit(
            workspace.analyzer(),
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            None,
            &CodeQuery::from_source(
                "(filter :where ((result_use eq discarded)) \
                   (call-result-obligations (call-shape (language python (call)))))",
            )
            .expect("query"),
            CodeQueryExecutionLimits::default(),
            None,
            scope,
        );
        let messages = unit
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.message.to_string())
            .collect::<Vec<_>>();
        (unit.budgeted_work.peak_tracked_bytes, messages)
    };
    let (peak, messages) = run(0, None);
    assert!(
        messages
            .iter()
            .any(|message| message.contains("from 100 input row(s)")),
        "{messages:#?}"
    );
    // The budget that fits the kept calls alone still fits, and every kept call
    // still gets its shape.
    assert_eq!(run(100, Some(peak)), (peak, messages));
}
