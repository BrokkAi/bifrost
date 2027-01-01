//! Python builtin identity on one module: the module's initialization order is
//! walked once for its content, not once per row or per request, and a step's
//! definition batches stay within what it consumes.

use super::*;
use crate::analyzer::store::python_binding_rows::share_initialization_walks_for_test;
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

fn builtin_query(limit: usize) -> CodeQuery {
    let mut query = CodeQuery::from_source(
        "(python-builtin-identity (language python (occurrences :class reference)))",
    )
    .expect("query");
    query.limit = limit;
    query
}

/// The initialization references one definition lookup visits when it cannot
/// use a kept walk: one walk of the module.
fn one_walk(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    source: &str,
    take_visited: fn() -> usize,
) -> usize {
    one_walk_at(workspace, file, source, "print", take_visited)
}

/// [`one_walk`] for a lookup of the last occurrence of `name`.
fn one_walk_at(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    source: &str,
    name: &str,
    take_visited: fn() -> usize,
) -> usize {
    use crate::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_batch_with_source_and_cancellation,
    };
    let start = source.rfind(name).expect("an occurrence of the name");
    let lookup = || {
        resolve_definition_batch_with_source_and_cancellation(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + name.len()),
            }],
            file.clone(),
            std::sync::Arc::from(source),
            &CancellationToken::default(),
        )
    };
    share_initialization_walks_for_test(false);
    // A query prepares the fresh workspace's resolution; until then a lookup
    // takes no walk.
    execute_workspace(
        workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &builtin_query(1),
    );
    lookup();
    take_visited();
    lookup();
    share_initialization_walks_for_test(true);
    take_visited()
}

#[test]
#[hardwon(
    "#14591+#23259: each lookup rebuilt the module initialization walk, so rules on a large module spent their whole deadline in it"
)]
fn module_initialization_is_walked_once_for_its_content() {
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
    let walk = one_walk(&workspace, &file, &source, take_visited);
    assert!(walk > 30, "one walk visits every reference: {walk}");

    // The answer of lookups that each walk the module themselves.
    share_initialization_walks_for_test(false);
    let unshared = run(1000);
    share_initialization_walks_for_test(true);
    let rows = unshared.results.len();
    assert!(
        rows >= 30 * 4,
        "expected a builtin row per call: {}",
        unshared.render_text()
    );
    assert!(
        take_visited() >= walk * rows,
        "each lookup walks the module"
    );

    for (expected, message) in [
        (walk, "the first request walks the module once"),
        (0, "a later request reuses the kept walk"),
    ] {
        let result = run(1000);
        assert_eq!(take_visited(), expected, "{message}");
        assert_eq!(
            result.render_text(),
            unshared.render_text(),
            "a shared walk answers the same"
        );
    }

    // A step limited to one row consumes it plus one more, which tells it
    // the answer was truncated.
    use super::super::python_rule_facts::builtin_definition_lookups;
    builtin_definition_lookups::take();
    let first = run(1);
    assert_eq!(first.results.len(), 1, "{}", first.render_text());
    assert_eq!(
        builtin_definition_lookups::take(),
        2,
        "a one-row request looks up only the candidates its step consumes"
    );
}

#[test]
#[hardwon(
    "#23259: an import-site query resolved the exception types of every except clause in the file"
)]
fn import_contexts_resolve_only_clauses_that_hold_an_import() {
    use crate::analyzer::store::python_binding_rows::take_initialization_references_visited_for_test as take_visited;

    let mut source = String::from(
        "import os\nclass DecoderError(ValueError):\n    pass\n\ntry:\n    import json\nexcept ImportError:\n    import pickle\n\n",
    );
    for index in 0..12 {
        writeln!(
            source,
            "def decode_{index}(value):\n    try:\n        return os.fspath(value)\n    except DecoderError:\n        return None\n"
        )
        .expect("write to a String");
    }
    let (project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let walk = one_walk_at(
        &workspace,
        &project.file("generated.py"),
        &source,
        "DecoderError",
        take_visited,
    );
    assert!(walk > 0, "resolving one of these clauses walks the module");

    let query = CodeQuery::from_json(&json!({
        "languages": ["python"],
        "match": { "kind": "import" },
        "steps": [{ "op": "python_import_site" }],
        "limit": 100
    }))
    .expect("import-site query");
    // With sharing off every walk is counted, not only the first.
    share_initialization_walks_for_test(false);
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
    );
    share_initialization_walks_for_test(true);
    let handled = result
        .results
        .iter()
        .filter(|row| format!("{row:?}").contains("in_import_error_handler: Some(true)"))
        .count();
    assert_eq!(
        (result.results.len(), handled),
        (3, 1),
        "the clause that holds an import is resolved: {:?}",
        result.results
    );
    assert_eq!(
        take_visited(),
        0,
        "clauses without an import take no definition lookup"
    );
}

#[test]
#[hardwon(
    "#14591: a shared initialization memo must never keep a walk whose selections stopped on budget"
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
            &builtin_query(1000),
        )
    };
    let walk = one_walk(&workspace, &file, &source, take_visited);
    assert!(walk > 30, "one walk visits every reference: {walk}");

    // The first two walks stop every selection on budget. Neither is kept, so
    // the third lookup walks the module again, and only that complete walk
    // serves the rest.
    force_initialization_budget_stops_for_test(2);
    let result = run();
    force_initialization_budget_stops_for_test(0);
    let rows = result.results.len();
    assert!(rows >= 30 * 4, "{}", result.render_text());
    assert_eq!(
        take_visited(),
        walk * 3,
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
    let query = builtin_query(1000);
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
    // Every lookup walks the module, so a deadline can land inside a walk.
    share_initialization_walks_for_test(false);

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
