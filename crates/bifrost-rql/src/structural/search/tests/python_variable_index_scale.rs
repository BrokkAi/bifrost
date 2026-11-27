//! Python rule rows on one large file: the line table that renders their
//! ranges is built once per source per request, and the variable index stops
//! at the request's deadline. Exact-node lookups enter only the nodes that
//! contain the target.
//!
//! The first two tests share the process-wide build counter, keyed by source
//! content, so each uses a module of a different size.

use super::super::environment::EnvironmentTraversalCache;
use super::super::python_rule_facts::{
    SourceLines, build_line_table, find_exact_node, find_exact_node_descents, line_table_builds,
    named_children, parse_python,
};
use super::*;
use brokk_bifrost_test_macros::hardwon;
use std::fmt::Write as _;
use tree_sitter::Node;

/// A module of `procedures` functions. Each has parameters, locals, a loop,
/// builtin calls and a closure, so one file yields many variable and builtin
/// rows across many lexical scopes.
fn many_procedure_module(procedures: usize) -> String {
    let mut source = String::from("import os\nCONSTANT = 1\n\n");
    for index in 0..procedures {
        writeln!(
            source,
            "def procedure_{index}(first, second=CONSTANT):\n    total = first + second\n    for item in range(len(str(first))):\n        total = total + item\n    label = str(total)\n    def inner():\n        return label + os.sep\n    print(label, total, inner())\n    return total\n"
        )
        .expect("write to a String");
    }
    source
}

#[test]
#[hardwon("#14583: row_range rebuilt the whole-file line table for every Python rule row")]
fn python_rows_build_one_line_table_per_source_per_request() {
    // The variable query reaches `python_variables::derive`, which renders one
    // range for every definition and use in the file (thousands here) before
    // the first row is emitted. The builtin query renders one range per
    // occurrence row; it runs on a smaller module because each of its rows
    // also pays a per-row definition lookup unrelated to line tables. Both
    // rendered each range from a new whole-file table.
    for (procedures, query, rows) in [
        (
            400,
            "(limit 1000 (python-variable-uses (python-variable-of (bindings))))",
            1000,
        ),
        (
            20,
            "(python-builtin-identity (language python (occurrences :class reference)))",
            100,
        ),
    ] {
        let source = many_procedure_module(procedures);
        let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
        let before = line_table_builds::count(&source);
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &CodeQuery::from_source(query).expect("query"),
        );
        let builds = line_table_builds::count(&source) - before;
        assert!(
            !matches!(
                result.completion(),
                CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
            ),
            "{query}: {}",
            result.render_text()
        );
        assert_eq!(
            result.results.len(),
            rows,
            "{query}: {}",
            result.render_text()
        );
        assert!(
            builds <= 1,
            "{query}: {builds} line-table builds for one source in one request"
        );
    }
}

#[test]
#[hardwon(
    "#14583: python_variables::derive ignored cancellation and ran 30-45 s past the deadline"
)]
fn cancelled_variable_index_stops_and_is_not_cached() {
    // Distinct content from the counting test, which shares the build counter.
    let source = many_procedure_module(401);
    let (project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let analyzer = workspace.analyzer();
    let file = project.file("generated.py");
    let content = crate::analyzer::semantic::ContentIdentity::hash_bytes(source.as_bytes());
    let line_starts = build_line_table(&source);
    let lines = SourceLines::new(&source, &line_starts);
    let mut cache = EnvironmentTraversalCache::default();
    let environment = cache.environment_for(analyzer, &file);
    // The lookup polls once before parsing; the second poll is the first one
    // inside `derive`, within its first 256 loop iterations, far short of
    // this file's thousands of nodes.
    let deadline_in_derive = || CancellationToken::timeout_after_checks_for_test(2);
    let lookup = |cache: EnvironmentTraversalCache, token: Option<&CancellationToken>| {
        let mut cache = cache.with_cancellation(token);
        let index = cache.python_variable_index_for(analyzer, &file, content, lines, &environment);
        (cache, index)
    };

    let token = deadline_in_derive();
    let (cache, index) = lookup(cache, Some(&token));
    assert!(
        index.is_none(),
        "a derivation past its deadline yields no index"
    );
    assert!(token.is_timed_out());

    // A cache hit returns before any poll. This lookup polls and stops again,
    // so the cancelled derivation left nothing in the cache.
    let token = deadline_in_derive();
    let (cache, index) = lookup(cache, Some(&token));
    assert!(
        index.is_none(),
        "the cancelled derivation must not be cached"
    );
    assert!(token.is_timed_out());

    // Positive control: a complete index is cached, and the next lookup
    // returns it without polling the expired token.
    let (cache, index) = lookup(cache, None);
    let index = index.expect("an uncancelled derivation yields the index");
    let token = CancellationToken::timeout_after_checks_for_test(1);
    let (_, reused) = lookup(cache, Some(&token));
    assert!(Arc::ptr_eq(&index, &reused.expect("the cached index")));
    assert!(!token.is_timed_out());
}

/// The pipeline contract around the variable index: a deadline at any poll,
/// including the polls inside `derive`, never yields a complete answer with
/// rows missing.
#[test]
fn variable_queries_past_their_deadline_fail_closed() {
    let source = many_procedure_module(3);
    let (_project, workspace) = inline_project::python_workspace(&[("generated.py", &source)]);
    let query = CodeQuery::from_source("(python-variable-uses (python-variable-of (bindings)))")
        .expect("query");
    let run = |token: &CancellationToken| {
        let response = execute_workspace_request_with_cancellation(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
            CodeQueryExecutionLimits::default(),
            token,
        );
        let result = response.result().expect("results mode");
        (result.completion(), format!("{:?}", result.results))
    };
    let (completion, baseline) = run(&CancellationToken::new());
    assert_eq!(completion, CodeQueryCompletion::Complete);
    assert_ne!(baseline, "[]");

    // Let the deadline pass at every poll in turn, including the polls inside
    // `derive`. Each run either finishes with the whole answer or reports
    // cancellation; none reports a complete answer with rows missing.
    let mut cancelled = 0;
    for checks in 1.. {
        assert!(checks < 20_000, "the query never completed");
        let (completion, rows) = run(&CancellationToken::timeout_after_checks_for_test(checks));
        match completion {
            CodeQueryCompletion::Complete => {
                assert_eq!(
                    rows, baseline,
                    "a complete answer after {checks} polls differs from the baseline"
                );
                break;
            }
            CodeQueryCompletion::Cancelled => cancelled += 1,
            other => panic!("deadline after {checks} polls: {other:?}"),
        }
    }
    assert!(cancelled > 0);
}

/// A deadline at any poll of the variable-index derivation, in every phase
/// including the class-hierarchy and grouping passes, yields no index and
/// caches none.
#[test]
fn variable_index_stops_at_every_poll() {
    let mut source = String::new();
    for index in 0..20 {
        // A flat hierarchy: a deep chain would make this test measure the
        // hierarchy cost of #14609 rather than the polls.
        let base = if index == 0 { "" } else { "(Class0)" };
        writeln!(
            source,
            "class Class{index}{base}:\n    def method(self, value):\n        return value\n"
        )
        .expect("write to a String");
    }
    let (project, workspace) = inline_project::python_workspace(&[("classes.py", &source)]);
    let analyzer = workspace.analyzer();
    let file = project.file("classes.py");
    let content = crate::analyzer::semantic::ContentIdentity::hash_bytes(source.as_bytes());
    let line_starts = build_line_table(&source);
    let lines = SourceLines::new(&source, &line_starts);
    let mut cache = EnvironmentTraversalCache::default();
    let environment = cache.environment_for(analyzer, &file);
    for checks in 1.. {
        assert!(checks < 10_000, "the derivation never completed");
        let token = CancellationToken::timeout_after_checks_for_test(checks);
        cache = cache.with_cancellation(Some(&token));
        let index = cache.python_variable_index_for(analyzer, &file, content, lines, &environment);
        if let Some(index) = index {
            assert!(!token.is_timed_out(), "a complete index after the deadline");
            // The first complete derivation is the first one cached.
            cache = cache.with_cancellation(None);
            let reused = cache
                .python_variable_index_for(analyzer, &file, content, lines, &environment)
                .expect("the cached index");
            assert!(Arc::ptr_eq(&index, &reused));
            // The tree walk polls once per named node; the override pass alone
            // adds one poll per (method, class) pair. A derivation that polls
            // no more than the walk lost the checkpoints of its later passes.
            let tree = parse_python(&source).expect("the module parses");
            let mut named_nodes = 0;
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                named_nodes += 1;
                stack.extend(named_children(node));
            }
            assert!(
                checks > 1 + named_nodes + 20 * 20,
                "the derivation polled only {checks} times for {named_nodes} named nodes"
            );
            break;
        }
        assert!(
            token.is_timed_out(),
            "no index without a deadline after {checks} polls"
        );
    }
}

#[test]
#[hardwon("#14586: find_exact_node walked the whole Python tree for every procedure lookup")]
fn exact_node_lookups_enter_only_containing_nodes() {
    let mut most_descents = Vec::new();
    for procedures in [50, 400] {
        let source = many_procedure_module(procedures);
        let tree = parse_python(&source).expect("the generated module parses");
        let root = tree.root_node();
        let mut nodes = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            nodes.push(node);
            stack.extend(named_children(node));
        }
        let mut by_range = HashMap::<(usize, usize), Vec<Node<'_>>>::default();
        for node in &nodes {
            by_range
                .entry((node.start_byte(), node.end_byte()))
                .or_default()
                .push(*node);
        }

        // The answer of a whole-tree walk: the one node of the asked kinds
        // with this exact range. Asking for every kind at a range that holds
        // nested nodes (a statement and its call) must refuse as ambiguous.
        for (&(start, end), same_range) in &by_range {
            let range = start..end;
            for kinds in [
                vec![same_range[0].kind()],
                same_range.iter().map(|node| node.kind()).collect(),
            ] {
                let matches = same_range
                    .iter()
                    .filter(|node| kinds.contains(&node.kind()))
                    .map(|node| node.id())
                    .collect::<Vec<_>>();
                let expected = (matches.len() == 1).then(|| matches[0]);
                assert_eq!(
                    find_exact_node(root, &range, &kinds).map(|node| node.id()),
                    expected,
                    "{kinds:?} at {range:?}"
                );
            }
        }

        // A procedure lookup enters only the procedure and its ancestors.
        let mut most = 0;
        for function in nodes
            .iter()
            .filter(|node| node.kind() == "function_definition")
        {
            let range = function.start_byte()..function.end_byte();
            find_exact_node_descents::take();
            let found = find_exact_node(root, &range, &["function_definition", "lambda"]);
            let descents = find_exact_node_descents::take();
            assert_eq!(found.map(|node| node.id()), Some(function.id()));
            let ancestors = std::iter::successors(function.parent(), Node::parent).count();
            assert_eq!(descents, ancestors + 1, "lookup of {range:?}");
            most = most.max(descents);
        }
        most_descents.push(most);
    }
    assert_eq!(
        most_descents[0], most_descents[1],
        "nodes entered per lookup grew with the file: {most_descents:?}"
    );
}
