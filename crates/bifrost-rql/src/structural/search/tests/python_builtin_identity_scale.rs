//! Python builtin identity on one module: a request walks the module's
//! initialization order once per definition batch, not once per row, and its
//! batches stay within what the step consumes.

use super::*;
use brokk_bifrost_test_macros::hardwon;
use std::fmt::Write as _;

/// A module of `procedures` functions, each reading several builtins.
fn builtin_module(procedures: usize) -> String {
    let mut source = String::from("import os\nCONSTANT = 1\n\n");
    for index in 0..procedures {
        writeln!(
            source,
            "def procedure_{index}(first, second=CONSTANT):\n    total = first + second\n    for item in range(len(str(first))):\n        total = total + item\n    print(str(total), os.sep)\n    return total\n"
        )
        .expect("write to a String");
    }
    source
}

/// The sizes of the definition batches a step uses for `rows` consecutive
/// candidates of one file: 8, then doubling.
fn doubling_batch_sizes(rows: usize) -> Vec<usize> {
    let (mut sizes, mut covered, mut batch) = (Vec::new(), 0, 8);
    while covered < rows {
        sizes.push(batch.min(rows - covered));
        covered += batch;
        batch *= 2;
    }
    sizes
}

/// The initialization walks those batches take. A batch is one operation:
/// its first lookup walks the module without keeping the walk, the second
/// walks it again and keeps it, and the rest reuse it.
fn batch_walks(rows: usize) -> usize {
    doubling_batch_sizes(rows)
        .into_iter()
        .map(|size| size.min(2))
        .sum()
}

fn builtin_query(limit: usize) -> CodeQuery {
    let mut query = CodeQuery::from_source(
        "(python-builtin-identity (language python (occurrences :class reference)))",
    )
    .expect("query");
    query.limit = limit;
    query
}

/// The initialization references one definition lookup visits in its own
/// request: one walk of the module.
fn one_walk(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    source: &str,
    take_visited: fn() -> usize,
) -> usize {
    use crate::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source_and_cancellation,
    };
    let print = source.find("print(").expect("a builtin call");
    let lookup = || {
        resolve_definition_batch_with_source_and_cancellation(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(print),
                end_byte: Some(print + "print".len()),
            }],
            file.clone(),
            std::sync::Arc::from(source),
            &CancellationToken::default(),
        )
    };
    lookup();
    take_visited();
    lookup();
    take_visited()
}

#[test]
#[hardwon(
    "#14591: each builtin-identity row resolved its definition in its own request, rebuilding the module initialization walk per row"
)]
fn builtin_identity_walks_module_initialization_once_per_batch() {
    use crate::analyzer::store::python_binding_rows::take_initialization_references_visited_for_test as take_visited;

    let source = builtin_module(30);
    let (project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let file = project.file("generated.py");
    let run = |limit| {
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &builtin_query(limit),
        )
    };
    let baseline = run(brokk_bifrost_rql::MAX_LIMIT);
    let walk = one_walk(&workspace, &file, &source, take_visited);
    assert!(walk > 30, "one walk visits every reference: {walk}");

    let result = run(brokk_bifrost_rql::MAX_LIMIT);
    let rows = result.results.len();
    assert!(
        rows >= 30 * 4,
        "expected a builtin row per call: {}",
        result.render_text()
    );
    assert_eq!(
        result.render_text(),
        baseline.render_text(),
        "a repeated request answers the same"
    );
    let walks = batch_walks(rows);
    assert!(walks <= 12, "{rows} rows take {walks} walks");
    assert_eq!(
        take_visited(),
        walk * walks,
        "{rows} builtin rows of one module walk it at most twice per batch, not once per row"
    );

    // A step limited to one row consumes it plus one more, which tells it
    // the answer was truncated: two candidates, in one batch of two walks.
    use super::super::python_rule_facts::builtin_definition_lookups;
    builtin_definition_lookups::take();
    let first = run(1);
    assert_eq!(first.results.len(), 1, "{}", first.render_text());
    assert_eq!(
        take_visited(),
        walk * batch_walks(2),
        "a one-row request resolves one batch"
    );
    assert_eq!(
        builtin_definition_lookups::take(),
        2,
        "a one-row request looks up only the candidates its step consumes"
    );

    // The walks are kept for their own request only.
    run(brokk_bifrost_rql::MAX_LIMIT);
    assert_eq!(
        take_visited(),
        walk * walks,
        "a later request walks the module again"
    );
}

#[test]
#[hardwon(
    "#14591: a request-wide initialization memo must never keep a walk whose selections stopped on budget"
)]
fn budget_stopped_initialization_walk_is_not_shared() {
    use crate::analyzer::store::python_binding_rows::{
        force_initialization_budget_stops_for_test,
        take_initialization_references_visited_for_test as take_visited,
    };

    let source = builtin_module(30);
    let (project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let file = project.file("generated.py");
    let run = || {
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &builtin_query(brokk_bifrost_rql::MAX_LIMIT),
        )
    };
    run();
    let walk = one_walk(&workspace, &file, &source, take_visited);
    assert!(walk > 30, "one walk visits every reference: {walk}");

    // The first two walks of the request stop every selection on budget. The
    // second is the one that would be kept; a stopped walk must not be: the
    // next lookup of that batch walks the module again, and only that
    // complete walk is shared by the rest of the batch.
    force_initialization_budget_stops_for_test(2);
    let result = run();
    force_initialization_budget_stops_for_test(0);
    let rows = result.results.len();
    assert!(rows >= 30 * 4, "{}", result.render_text());
    assert_eq!(
        take_visited(),
        walk * (batch_walks(rows) + 1),
        "a budget-stopped walk is not kept; the next lookup walks the module again"
    );
}

#[test]
#[hardwon(
    "#14591: a definition batch for a file's builtin rows ran under a fresh token and ignored the query deadline"
)]
fn builtin_identity_past_its_deadline_fails_closed() {
    use crate::analyzer::store::python_binding_rows::take_initialization_references_visited_for_test as take_visited;

    let source = builtin_module(6);
    let (project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let file = project.file("generated.py");
    let query = builtin_query(brokk_bifrost_rql::MAX_LIMIT);
    let run = |token: &CancellationToken| {
        let response = execute_workspace_request_with_cancellation(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
            CodeQueryExecutionLimits::default(),
            token,
        );
        let result = response.result().expect("results mode");
        (result.completion(), result.render_text())
    };
    let (complete, baseline) = run(&CancellationToken::new());
    assert!(baseline.contains("builtin_identity"), "{baseline}");
    let walk = one_walk(&workspace, &file, &source, take_visited);

    // Let the deadline pass at polls spread across the whole run, including
    // polls inside a file's definition batch: one run per poll for the first
    // polls, then a stride that grows by a twentieth. Each run either finishes
    // with the whole answer or reports cancellation; none reports an answer
    // with rows missing. Some deadline must land inside a batch's
    // initialization walk and stop it there: a batch that ignored the query's
    // token would finish every walk it starts.
    let (mut cancelled, mut stopped_inside_walk) = (0, false);
    let mut checks = 1usize;
    loop {
        assert!(checks < 10_000_000, "the query never completed");
        take_visited();
        let (completion, rendered) = run(&CancellationToken::timeout_after_checks_for_test(checks));
        let visited = take_visited();
        if completion == complete {
            assert_eq!(
                rendered, baseline,
                "an answer after {checks} polls differs from the baseline"
            );
            break;
        }
        assert_eq!(
            completion,
            CodeQueryCompletion::Cancelled,
            "deadline after {checks} polls"
        );
        cancelled += 1;
        stopped_inside_walk |= !visited.is_multiple_of(walk);
        checks = (checks + 1).max(checks + checks / 20);
    }
    assert!(cancelled > 0);
    assert!(
        stopped_inside_walk,
        "no deadline stopped a batch inside its initialization walk ({walk} references per walk)"
    );
}
