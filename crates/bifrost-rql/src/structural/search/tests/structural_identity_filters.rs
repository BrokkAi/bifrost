use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#9925: a nested Rust tuple-struct field binder was absent from RQL occurrence rows")]
fn rust_tuple_struct_field_binder_is_an_exact_occurrence() {
    for prefix in ["struct Query<T>(T);", "use poem::web::Query;"] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "main.rs",
                format!(
                    "{prefix} fn handler(Query(file_name): Query<String>) {{ sink(file_name); }} fn sink(_: String) {{}}\n"
                ),
            )
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let result = execute(
            &analyzer,
            &CodeQuery::from_source("(occurrences :class binding :role binder :namespace value)")
                .unwrap(),
        );
        assert!(
            result.results.iter().any(|row| matches!(
                &row.value,
                CodeQueryResultValue::Occurrence { value }
                    if value.raw_spelling == "file_name"
            )),
            "{prefix}: {result:?}"
        );
    }
}

#[test]
#[hardwon("#9925: Poem field sources require canonical constructor authority")]
fn rust_poem_field_rule_rejects_local_query_and_marks_unresolved_import_incomplete() {
    let query = CodeQuery::from_json(&json!({
        "languages": ["rust"],
        "match": {"kind": "identifier", "language_rule": "rust/poem-handler-param"}
    }))
    .expect("Poem field rule");
    for (prefix, expected_complete) in [
        ("struct Query<T>(T);", true),
        ("use poem::web::Query;", false),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "main.rs",
                format!(
                    "{prefix} fn handler(Query(file_name): Query<String>) {{ sink(file_name); }} fn sink(_: String) {{}}\n"
                ),
            )
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let result = execute(&analyzer, &query);
        assert!(result.results.is_empty(), "{prefix}: {result:?}");
        assert_eq!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            expected_complete,
            "{prefix}: {result:?}"
        );
    }
}

#[test]
fn rust_poem_test_only_declaration_pack_compiles() {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let authored: AuthoredSemanticModelPack =
        serde_json::from_str(include_str!("fixtures/rust-poem-g3-test-only.json"))
            .expect("Poem test-only pack schema");
    compile_pack(&authored, &CompilerOptions::default())
        .expect("Poem test-only declaration pack compiles");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229+#11321: nested each capture bytes need a bound and must not be mislabeled as fact work"
)]
fn nested_each_capture_bytes_are_bounded() {
    let suffix = std::iter::repeat_n("a", 120)
        .collect::<Vec<_>>()
        .join(" + ");
    let expression = format!("\"{}\" + {suffix}", "x".repeat(10_000));
    let source = format!("class C {{ int F(int a) {{ return {expression}; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "binary_expression", "each": {"kind": "binary_expression", "capture": "part"}}
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert!(
        result.diagnostics.iter().any(
            |diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        ),
        "{result:?}"
    );
    let roots = result
        .diagnostics
        .iter()
        .flat_map(|diagnostic| &semantic_diagnostic(diagnostic).exhausted_roots)
        .collect::<Vec<_>>();
    assert!(!roots.is_empty(), "{result:?}");
    for root in roots {
        assert_eq!(root.lane, "query/capture_bytes_per_row");
        assert_eq!(root.stage.as_deref(), Some("structural_capture"));
        let budget = root.budget.unwrap();
        let charge = root.charge.unwrap();
        assert!(budget.consumed <= budget.limit);
        assert_eq!(budget.limit, 1024 * 1024);
        assert_eq!(charge.limit, budget.limit);
        assert!(charge.attempted > charge.limit);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: identical-captures expanded every pair before enforcing the comparison budget"
)]
fn identical_captures_pair_budget_has_one_diagnostic() {
    // 1001 x 1001 captures exceed the comparison budget's pair allowance. An
    // identical pair found before the budget runs out keeps the row; without
    // one, the walk stops at the budget and reports it once.
    let arguments = |name: &str| {
        std::iter::repeat_n(name, 1000)
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (right, kept) in [
        (format!("M({})", arguments("a")), true),
        (format!("N({})", arguments("b")), false),
    ] {
        let source = format!(
            "class C {{ int F(int a, int b) {{ return M({}) ?? {right}; }} int M(params int[] a) {{ return 0; }} int N(params int[] b) {{ return 0; }} }}",
            arguments("a")
        );
        let project = InlineTestProject::with_language(Language::CSharp)
            .file("Cases.cs", &source)
            .build();
        let analyzer = CSharpAnalyzer::from_project(project.project().clone());
        let query = CodeQuery::from_json(&json!({
            "match": {"kind": "binary_expression", "operator": {"text": {"regex": "^\\?\\?$"}},
                "left": {"each": {"kind": "identifier", "capture": "left"}},
                "right": {"each": {"kind": "identifier", "capture": "right"}}},
            "steps": [{"op": "identical_captures", "left": "left", "right": "right"}]
        }))
        .unwrap();
        let result = execute(&analyzer, &query);
        let budget = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.message().contains("comparison budget exhausted"))
            .count();
        assert_eq!(result.results.len(), usize::from(kept), "{result:?}");
        assert_eq!(budget, usize::from(!kept), "{result:?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: a row with an unbound identical-captures label needed syntax and answered open"
)]
fn identical_captures_drops_rows_without_a_pair_before_syntax() {
    // The source exceeds the 1 MiB identity syntax limit, so any row that
    // needs a proof is open. The second `any` alternative binds no `lhs`, so
    // its rows have no pair and are not identical without any syntax.
    let filler = format!("// {}\n", "x".repeat(96)).repeat(11 * 1024);
    let source = format!("class C {{ int F(int a) {{ a = a;\n{filler} return a; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "assignment", "any": [
            {"kind": "assignment", "left": {"name": "absent", "capture": "lhs"}},
            {"kind": "assignment"}
        ]},
        "steps": [{"op": "identical_captures", "left": "lhs", "right": "lhs"}]
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert!(result.results.is_empty(), "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.impact() != CodeQueryDiagnosticImpact::Incomplete),
        "{:?}",
        result.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: identical-captures formatted one open reason per undecided pair below the pair cap"
)]
fn identical_captures_open_pair_reasons_are_capped() {
    let left = (1..=5)
        .map(|index| format!("u{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let right = (1..=4)
        .map(|index| format!("v{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!(
        "class C {{ int F() {{ return M({left}) ?? M({right}); }} int M(params int[] a) {{ return 0; }} }}"
    );
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "binary_expression", "operator": {"text": {"regex": "^\\?\\?$"}},
            "left": {"each": {"kind": "identifier", "name": {"regex": "^u[0-9]$"}, "capture": "left"}},
            "right": {"each": {"kind": "identifier", "name": {"regex": "^v[0-9]$"}, "capture": "right"}}},
        "steps": [{"op": "identical_captures", "left": "left", "right": "right"}]
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.message().contains("open pairs total"))
        .unwrap_or_else(|| panic!("{result:?}"));
    // 5 x 4 pairs are all undecided; only the first 16 are listed.
    assert_eq!(
        diagnostic.message().matches(" vs ").count(),
        16,
        "{diagnostic:?}"
    );
    assert!(
        diagnostic
            .message()
            .contains("20 open pairs total; 4 not listed"),
        "{diagnostic:?}"
    );
    assert!(result.results.is_empty(), "{result:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: a discarded each probe kept its capture bytes charged against a later retained each"
)]
fn discarded_each_probe_bytes_do_not_block_a_retained_each() {
    // Comment lines keep every line short (the line-length admission limit)
    // while the inner sum spans about 600 KiB.
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let source = format!("class C {{ int F(int a) {{ return (a\n{filler} + 1); }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    // The first alternative collects the ~600 KiB sum and then fails on
    // `not_has`; the second retains the same bytes. Together they exceed the
    // 1 MiB row cap, so the second only fits if the first was rolled back.
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "method", "any": [
            {"each": {"kind": "binary_expression", "capture": "discarded"},
                "not_has": {"kind": "binary_expression"}},
            {"each": {"kind": "binary_expression", "capture": "kept"}}
        ]}
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message().contains("each pattern is incomplete")),
        "{result:?}"
    );
    assert!(
        result.results.iter().any(|row| matches!(
            &row.value,
            CodeQueryResultValue::StructuralMatch { value }
                if value.captures.iter().any(|capture| capture.name == "kept")
        )),
        "{result:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: a discarded any alternative left the row's each budget marked exhausted for later alternatives"
)]
fn exhausted_each_alternative_does_not_stop_a_later_alternative() {
    // Two nested sums of about 600 KiB each: the first alternative's `each`
    // passes the 1 MiB row cap on the inner sum and then fails on
    // `not_has`. The second alternative captures the small identifier `a` and
    // fits once the first alternative's charge is rolled back.
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let source = format!("class C {{ int F(int a) {{ return a\n{filler} + 1 + 2; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "method", "any": [
            {"each": {"kind": "binary_expression", "capture": "discarded"},
                "not_has": {"kind": "binary_expression"}},
            {"each": {"kind": "identifier", "name": "a", "capture": "kept"}}
        ]}
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert!(
        result.results.iter().any(|row| matches!(
            &row.value,
            CodeQueryResultValue::StructuralMatch { value }
                if value.captures.iter().any(|capture| capture.name == "kept")
        )),
        "{result:?}"
    );
}

#[test]
fn structural_row_filters_use_the_published_row_and_ast_identities() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "main.ts",
            "function sample(left: number, right: number) { left = right; }\n",
        )
        .build();
    let analyzer = TypescriptAnalyzer::from_project(project.project().clone());
    let seed = json!({"kind": "assignment"});
    let query = CodeQuery::from_json(&json!({"match": seed, "result_detail": "full"})).unwrap();
    let result = execute(&analyzer, &query);
    assert_eq!(result.results.len(), 1, "{result:?}");
    let wire = serde_json::to_value(&result.results[0]).unwrap();
    assert_ne!(wire["id"], wire["ast_id"], "{wire}");
    let occurrences = execute(
        &analyzer,
        &CodeQuery::from_source("(occurrences :role [value_reference])").unwrap(),
    );
    for (field, spelling) in [("left_ast_id", "left"), ("right_ast_id", "right")] {
        let occurrence = occurrences
            .results
            .iter()
            .find_map(|item| match &item.value {
                CodeQueryResultValue::Occurrence { value } if value.raw_spelling == spelling => {
                    Some(value)
                }
                _ => None,
            })
            .expect("authored operand occurrence");
        let filtered = CodeQuery::from_json(&json!({
            "match": seed, "result_detail": "full",
            "steps": [{"op": "filter", "where": [{
                "field": field, "op": "eq", "value": {"string": occurrence.ast_id}
            }]}]
        }))
        .unwrap();
        assert_eq!(execute(&analyzer, &filtered).results.len(), 1, "{field}");
    }
    for field in ["id", "ast_id"] {
        let filtered = CodeQuery::from_json(&json!({
            "match": seed, "result_detail": "full",
            "steps": [{"op": "filter", "where": [{
                "field": field, "op": "eq", "value": {"string": wire[field]}
            }]}]
        }))
        .unwrap();
        let selected = execute(&analyzer, &filtered);
        assert_eq!(selected.results.len(), 1, "{field}: {selected:?}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: an each child with many capture predicates copied every binding before the row budget was checked"
)]
fn many_capture_predicates_over_a_large_node_stop_at_the_budget() {
    // One ~600 KiB node, 200 capture predicates on the same child. Charging
    // after the child finished would copy about 120 MiB first.
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let source = format!("class C {{ int F(int a) {{ return (a\n{filler} + 1); }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let predicates = (0..200)
        .map(|index| json!({"capture": format!("c{index}")}))
        .collect::<Vec<_>>();
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "method", "each": {"kind": "binary_expression", "all": predicates}}
    }))
    .unwrap();
    let before =
        crate::structural::matcher::EACH_BINDINGS_BUILT.load(std::sync::atomic::Ordering::Relaxed);
    let result = execute(&analyzer, &query);
    let built = crate::structural::matcher::EACH_BINDINGS_BUILT
        .load(std::sync::atomic::Ordering::Relaxed)
        - before;
    assert!(
        result.diagnostics.iter().any(
            |diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        ),
        "{result:?}"
    );
    // The budget admits at most one ~600 KiB binding per row; allow slack for
    // other tests that share the counter under plain `cargo test`.
    assert!(built < 50, "{built} bindings were built");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: a descendant's rollback cleared the capture cap, so each built and dropped bindings for every later descendant"
)]
fn each_walk_stops_after_a_descendant_meets_the_capture_cap() {
    // A left-nested sum of 100 operands: every binary expression spans the
    // ~600 KiB comment, and so does its left operand except at the innermost.
    // Each descendant binds one ~600 KiB capture and is refused the other.
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let operands = (1..=100)
        .map(|operand| format!(" + {operand}"))
        .collect::<String>();
    let source = format!("class C {{ int F(int a) {{ return a\n{filler}{operands}; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "method", "each": {"kind": "binary_expression", "capture": "whole",
            "left": {"capture": "left"}}}
    }))
    .unwrap();
    let before =
        crate::structural::matcher::EACH_BINDINGS_BUILT.load(std::sync::atomic::Ordering::Relaxed);
    let result = execute(&analyzer, &query);
    let built = crate::structural::matcher::EACH_BINDINGS_BUILT
        .load(std::sync::atomic::Ordering::Relaxed)
        - before;
    assert!(
        result.diagnostics.iter().any(
            |diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        ),
        "{result:?}"
    );
    // The walk stops at the first refused descendant; walking on built about
    // one binding per descendant. Slack covers tests that share the counter
    // under plain `cargo test`.
    assert!(built < 20, "{built} bindings were built");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: argument-mode owner walks were charged to the fact budget only on the indexed path"
)]
fn argument_mode_scan_work_is_charged_to_the_fact_budget() {
    let arguments = std::iter::repeat_n("a", 300).collect::<Vec<_>>().join(", ");
    let source =
        format!("class C {{ void F(int a) {{ M({arguments}); }} void M(params int[] a) {{ }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let run = |query: &CodeQuery, limits| {
        execute_code_query_with_access_mode(
            &analyzer,
            query,
            limits,
            StructuralAccessMode::ScanOnly,
            false,
        )
        .expect("scan access is always available")
    };
    // The same scan without `argument-mode` bounds the file's fact count.
    let plain =
        CodeQuery::from_json(&json!({"match": {"kind": "identifier"}, "limit": 1000})).unwrap();
    let baseline = run(&plain, CodeQueryExecutionLimits::default());
    assert!(!baseline.result.truncated, "{:?}", baseline.result);
    let scan_facts = usize::try_from(baseline.work.fact_nodes).expect("facts fit usize");
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: scan_facts.saturating_mul(2),
        ..CodeQueryExecutionLimits::default()
    };
    assert!(!run(&plain, limits).result.truncated);

    // Each of 300 arguments walks the call's 300 role edges: far more work
    // than the file's fact count.
    let moded = CodeQuery::from_json(&json!({
        "match": {"kind": "identifier", "argument_mode": ["plain"]}, "limit": 1000
    }))
    .unwrap();
    let result = run(&moded, limits).result;
    assert!(result.truncated, "{result:?}");
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        }),
        "{:?}",
        result.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a5f92e3c58f0: isolated multi-name probe hid fact-budget exhaustion from the seed"
)]
fn mixed_name_root_reports_isolated_probe_budget_exhaustion() {
    let other_names = (0..100)
        .map(|index| format!("other_{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!("package p\nfunc f() {{\nvar first, second, {other_names} int\n}}\n");
    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", source)
        .build();
    let analyzer = GoAnalyzer::from_project(project.project().clone());
    let run = |query: &CodeQuery, limits| {
        execute_code_query_with_access_mode(
            &analyzer,
            query,
            limits,
            StructuralAccessMode::ScanOnly,
            false,
        )
        .expect("scan access is always available")
    };
    let baseline_query = CodeQuery::from_json(&json!({
        "languages": ["go"],
        "match": {"kind": "identifier", "name": "first"},
        "limit": 1000
    }))
    .unwrap();
    let baseline = run(&baseline_query, CodeQueryExecutionLimits::default());
    assert!(!baseline.result.truncated, "{:?}", baseline.result);
    let fact_limit = usize::try_from(baseline.work.fact_nodes)
        .unwrap()
        .saturating_add(20);
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: fact_limit,
        ..CodeQueryExecutionLimits::default()
    };
    let mixed_name_query = CodeQuery::from_json(&json!({
        "languages": ["go"],
        "match": {
            "kind": "identifier",
            "any": [
                {"kind": "identifier", "argument_mode": ["ref"]},
                {"name": "first"}
            ]
        },
        "limit": 1000
    }))
    .unwrap();
    let result = run(&mixed_name_query, limits).result;

    assert!(result.truncated, "{result:?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:?}"
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    }));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: argument-mode climbed from every node outside a call to the root, scanning each enclosing block"
)]
fn argument_mode_outside_calls_stops_at_the_role_owner() {
    // 200 assignments in one block and no call: each identifier's role owner
    // is its assignment. Climbing to the nearest argument owner instead
    // scanned the block's 200 statement edges, then every enclosing
    // declaration's, for each of 400 identifiers.
    let statements = "x = y;".repeat(200);
    let source = format!("class C {{ int x; int y; void F() {{ {statements} }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let run = |query: &CodeQuery, limits| {
        execute_code_query_with_access_mode(
            &analyzer,
            query,
            limits,
            StructuralAccessMode::ScanOnly,
            false,
        )
        .expect("scan access is always available")
    };
    let plain =
        CodeQuery::from_json(&json!({"match": {"kind": "identifier"}, "limit": 1000})).unwrap();
    let baseline = run(&plain, CodeQueryExecutionLimits::default());
    assert!(!baseline.result.truncated, "{:?}", baseline.result);
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: usize::try_from(baseline.work.fact_nodes)
            .expect("facts fit usize")
            .saturating_mul(3),
        ..CodeQueryExecutionLimits::default()
    };
    let moded = CodeQuery::from_json(&json!({
        "match": {"kind": "identifier", "argument_mode": ["ref"]}, "limit": 1000
    }))
    .unwrap();
    let result = run(&moded, limits).result;
    assert!(!result.truncated, "{result:?}");
    assert!(result.results.is_empty(), "{result:?}");
    assert!(
        !result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        }),
        "{:?}",
        result.diagnostics
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10229: an isolated count probe left the each capture budget exhausted for later siblings"
)]
fn count_probe_restores_each_capture_budget() {
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let source = format!("class C {{ int F(int a) {{ M(a\n{filler} + 1); return a; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Cases.cs", &source)
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call", "all": [
            {"count": {"role": "args", "min": 0, "pattern": {
                "each": {"all": [{"capture": "a"}, {"capture": "b"}]}
            }}},
            {"each": {"kind": "binary_expression", "capture": "result"}}
        ]}
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    // The probe's exhausted budget must not reach the sibling `each`, whose
    // one binary expression fits the row budget: the call is a row.
    assert_eq!(result.results.len(), 1, "{result:?}");
}

#[test]
fn argument_modes_apply_to_calls_but_not_php_output_operands() {
    let project = InlineTestProject::with_language(Language::Php)
        .file(
            "main.php",
            "<?php echo $echoed, f($nested); print $printed; f($ordinary);",
        )
        .build();
    let analyzer = PhpAnalyzer::from_project(project.project().clone());
    let run = |pattern: serde_json::Value| {
        let query = CodeQuery::from_json(&json!({"match": pattern})).unwrap();
        execute(&analyzer, &query)
    };
    let argument = json!({"argument_mode": ["plain"]});
    for name in ["echoed", "printed"] {
        let result = run(json!({"kind": "identifier", "name": name, "argument_mode": ["plain"]}));
        assert!(result.results.is_empty(), "{name}: {result:?}");
    }
    for name in ["nested", "ordinary"] {
        let result = run(json!({"kind": "identifier", "name": name, "argument_mode": ["plain"]}));
        assert_eq!(result.results.len(), 1, "{name}: {result:?}");
    }
    let output = run(json!({"kind": "output", "args": [argument]}));
    assert!(output.results.is_empty(), "{output:?}");
    let call = run(json!({"kind": "call", "args": [{"argument_mode": ["plain"]}]}));
    assert_eq!(call.results.len(), 2, "{call:?}");
}

#[test]
fn argument_modes_retain_decorator_arguments() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "@decorate(value)\ndef f():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "decorator", "args": [{"argument_mode": ["plain"]}]}
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert_eq!(result.results.len(), 1, "{result:?}");
}

#[test]
fn argument_modes_check_owner_for_span_only_operands() {
    let project = InlineTestProject::with_language(Language::Php)
        .file("main.php", "<?php echo clone $x; f(clone $x);")
        .build();
    let analyzer = PhpAnalyzer::from_project(project.project().clone());
    for (kind, expected) in [("output", 0), ("call", 1)] {
        let query = CodeQuery::from_json(&json!({
            "match": {"kind": kind, "args": [{"argument_mode": ["plain"]}]}
        }))
        .unwrap();
        let result = execute(&analyzer, &query);
        assert_eq!(result.results.len(), expected, "{kind}: {result:?}");
    }
}

#[test]
fn each_capture_budget_does_not_stop_later_files() {
    let filler = format!("// {}\n", "x".repeat(96)).repeat(6 * 1024);
    let source = format!("class C {{ int F(int a) {{ M(a\n{filler} + 1); return a; }} }}");
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("a.cs", &source)
        .file("b.cs", "class D { void F(int a) { M(a + 1); } }")
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call", "each": {"kind": "binary_expression", "all": [
            {"capture": "a"}, {"capture": "b"}
        ]}}
    }))
    .unwrap();
    let result = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
    assert!(
        matches!(&result.result.results[0].value, CodeQueryResultValue::StructuralMatch { value } if value.path == "b.cs")
    );
    assert_eq!(result.work.scanned_files, 2);
    assert!(result.result.truncated);
    let roots = result
        .result
        .diagnostics
        .iter()
        .flat_map(|diagnostic| &semantic_diagnostic(diagnostic).exhausted_roots)
        .filter(|root| root.lane == "query/capture_bytes_per_row")
        .count();
    assert_eq!(roots, 1, "{:?}", result.result.diagnostics);
    let profile = result.execution_profile().expect("profile");
    assert_eq!(profile.cache.seed_result.complete_builds, 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "901867385890: inside-iteration fact budget exhaustion kept preparing later files"
)]
fn inside_iteration_budget_stops_before_next_file() {
    let calls = "M();".repeat(200);
    let source = format!("class C {{ void F() {{ while (true) {{ {calls} }} }} void M() {{ }} }}");
    let one = InlineTestProject::with_language(Language::CSharp)
        .file("a.cs", &source)
        .build();
    let one_analyzer = CSharpAnalyzer::from_project(one.project().clone());
    let plain = CodeQuery::from_sexp("(call)").unwrap();
    let baseline = execute_code_query_with_access_mode(
        &one_analyzer,
        &plain,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        false,
    )
    .unwrap();
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: usize::try_from(baseline.work.fact_nodes).unwrap() + 20,
        ..CodeQueryExecutionLimits::default()
    };
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("a.cs", &source)
        .file("b.cs", "class D { void F() { M(); } void M() {} }")
        .build();
    let analyzer = CSharpAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_sexp(
        "(union (inside-iteration (loop) (call)) (inside-iteration (loop) (call)))",
    )
    .unwrap();
    let result = execute_code_query_with_access_mode(
        &analyzer,
        &query,
        limits,
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap();
    assert!(result.result.truncated);
    assert_eq!(result.work.scanned_files, 1);
    let profile = result.execution_profile().expect("profile");
    assert_eq!(profile.cache.seed_result.complete_builds, 0);
    assert!(profile.cache.seed_result.incomplete_builds > 0);
}

#[test]
#[hardwon("#19594: inline Rust modules conflated sibling and nested import identities")]
fn rust_inline_module_capture_identity() {
    let cases = [
        (
            "siblings",
            "mod outer { mod one { use crate::a::V; fn g() { sink1(V); } } mod two { use crate::b::V; fn g() { sink2(V); } } }",
            false,
        ),
        (
            "globs",
            "mod outer { mod one { use crate::a::*; fn g() { sink1(V); } } mod two { use crate::b::*; fn g() { sink2(V); } } }",
            false,
        ),
        (
            "nested",
            "mod outer { use crate::a::V; fn f(){ sink1(V); } mod inner { use crate::b::V; fn g(){ sink2(V); } } }",
            false,
        ),
        (
            "one import",
            "mod outer { mod one { use crate::a::V; fn f(){sink1(V);} } mod two { fn g(){sink2(V);} } }",
            false,
        ),
        (
            "function boundary",
            "mod outer { fn f(){ let V = 1; sink1(V); mod inner { fn g(){sink2(V);} } } }",
            false,
        ),
        (
            "same module",
            "mod outer { use crate::a::V; fn f(){sink1(V); sink2(V);} }",
            true,
        ),
        (
            "unbound siblings",
            "mod outer { mod one { fn f(){sink1(V);} } mod two { fn g(){sink2(V);} } }",
            false,
        ),
        (
            "parent glob invisible",
            "mod outer { use crate::a::*; mod inner { use crate::b::V; fn f(){sink1(V); sink2(V);} } }",
            true,
        ),
        (
            "same module glob",
            "mod outer { use crate::a::*; fn f(){sink1(V); sink2(V);} }",
            false,
        ),
        (
            "glob and parameter",
            "mod outer { use crate::a::*; fn f(V: i32){sink1(V); sink2(V);} }",
            true,
        ),
        (
            "glob and local",
            "mod outer { use crate::a::*; fn f(){let V = 1; sink1(V); sink2(V);} }",
            true,
        ),
        (
            "glob and explicit import",
            "mod outer { use crate::a::*; use crate::b::V; fn f(){sink1(V); sink2(V);} }",
            true,
        ),
        // Rust items shadow globs, but this lexical environment does not yet
        // model item declarations as binders, so the name must remain open.
        (
            "glob and item",
            "mod outer { use crate::a::*; const V: i32 = 1; fn f(){sink1(V); sink2(V);} }",
            false,
        ),
    ];
    let query = CodeQuery::from_json(&json!({"languages":["rust"], "match":{"kind":"module", "name":"outer", "all":[
        {"each":{"kind":"call", "name":"sink1", "each":{"kind":"identifier", "name":"V", "capture":"left"}}},
        {"each":{"kind":"call", "name":"sink2", "each":{"kind":"identifier", "name":"V", "capture":"right"}}}]},
        "steps":[{"op":"identical_captures", "left":"left", "right":"right"}]})).unwrap();
    let mut failures = Vec::new();
    for (label, source, identical) in cases {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let result = execute(&analyzer, &query);
        let requires_open = matches!(
            label,
            "globs"
                | "one import"
                | "function boundary"
                | "unbound siblings"
                | "same module glob"
                | "glob and item"
        );
        if result.results.len() != usize::from(identical)
            || (identical && !matches!(result.completion(), CodeQueryCompletion::Complete))
            || (requires_open && matches!(result.completion(), CodeQueryCompletion::Complete))
        {
            failures.push(format!(
                "{label}: results={} completion={:?} diagnostics={:?}",
                result.results.len(),
                result.completion(),
                result.diagnostics
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
#[hardwon("#19594: glob uncertainty must not open literals or qualified Rust paths")]
fn rust_glob_does_not_open_unrelated_capture_identity() {
    for (value, capture) in [
        ("1", json!({"kind": "numeric_literal"})),
        (
            "crate::V",
            json!({"kind": "identifier", "text": {"regex": "^crate::V$"}}),
        ),
        (
            "super::V",
            json!({"kind": "identifier", "text": {"regex": "^super::V$"}}),
        ),
    ] {
        let source = format!(
            "mod outer {{ use crate::a::*; fn f() {{ sink1({value}); sink2({value}); }} }}"
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", &source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let mut left = capture.clone();
        left["capture"] = json!("left");
        let mut right = capture;
        right["capture"] = json!("right");
        let query = CodeQuery::from_json(
            &json!({"languages":["rust"], "match":{"kind":"module", "name":"outer", "all":[
            {"each":{"kind":"call", "name":"sink1", "each":left}},
            {"each":{"kind":"call", "name":"sink2", "each":right}}]},
            "steps":[{"op":"identical_captures", "left":"left", "right":"right"}]}),
        )
        .unwrap();
        let result = execute(&analyzer, &query);
        assert_eq!(result.results.len(), 1, "{value}: {result:?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Complete),
            "{value}: {result:?}"
        );
    }
}

#[test]
#[hardwon(
    "#19594: Rust inline module scopes must not treat external module declarations as scopes"
)]
fn rust_external_module_is_not_a_lexical_scope() {
    use brokk_bifrost_analysis::analyzer::structural::lexical_environment::environment_for_file;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "mod external; mod inner { fn f() {} }")
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let env = environment_for_file(&analyzer, &project.file("main.rs"));
    assert_eq!(
        env.scopes
            .iter()
            .filter(|scope| scope.anchor.kind() == Some(NormalizedKind::Module))
            .count(),
        1,
        "{:?}",
        env.scopes
    );
}

#[test]
#[hardwon("#19632: Rust macro imports do not cross inline module boundaries")]
fn rust_inline_module_macro_import_boundaries() {
    use brokk_bifrost_analysis::analyzer::structural::lexical_environment::{
        BindingOfOutcome, binding_of, environment_for_file,
    };
    use brokk_bifrost_core::analyzer::structural::occurrences::Namespace;

    for (source, expected) in [
        (
            "use crate::macros::m; mod inner { fn f() { m!(); } }",
            false,
        ),
        ("mod inner { use crate::macros::m; fn f() { m!(); } }", true),
    ] {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("main.rs", source)
            .build();
        let analyzer = RustAnalyzer::from_project(project.project().clone());
        let token = CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let env = environment_for_file(&analyzer, &project.file("main.rs"));
        assert!(
            !env.bindings_named("m").is_empty(),
            "import missing: {source}"
        );
        let result = binding_of(
            &env,
            "m",
            source.find("m!()").unwrap(),
            Some(Namespace::Macro),
        );
        assert_eq!(
            matches!(
                result,
                BindingOfOutcome::Reached(_) | BindingOfOutcome::Shadowed { .. }
            ),
            expected,
            "{source}: {result:?}"
        );
    }
    // Textual macro_rules bindings and their precedence need a separate follow-up.
}

#[test]
#[hardwon("#19632: Rust parent glob imports do not cross inline module boundaries")]
fn rust_inline_module_macro_glob_boundary() {
    use brokk_bifrost_analysis::analyzer::structural::lexical_environment::environment_for_file;
    use brokk_bifrost_core::analyzer::structural::occurrences::Namespace;
    let source = "use crate::macros::*; mod inner { fn f() { m!(); } }";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", source)
        .build();
    let analyzer = RustAnalyzer::from_project(project.project().clone());
    let env = environment_for_file(&analyzer, &project.file("main.rs"));
    let glob = &env.bindings[env.bindings_named("*")[0]];
    let scope = env.innermost_scope(source.find("m!()").unwrap()).unwrap();
    assert!(
        !env.lookup_ancestry(scope, Some(Namespace::Macro))
            .contains(&glob.declaring_scope)
    );
}

#[test]
#[hardwon("#21152: cold Rust package placement was reported as complete")]
fn rust_lexical_environment_reports_unpublished_placement() {
    use brokk_bifrost_analysis::analyzer::structural::lexical_environment::{
        EnvironmentCompleteness, EnvironmentIncompleteReason, environment_for_file,
    };
    use brokk_bifrost_analysis::analyzer::structural::resolution::EnvironmentAxis;
    use brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "pub fn audit_fn() {}\n")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = project.file("src/lib.rs");
    let outer =
        crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cold = environment_for_file(workspace.analyzer(), &file);
    assert!(
        outer.captured_rust_placement_stop().is_some(),
        "nested producer must forward the stop"
    );
    drop(outer);
    assert!(
        !cold.completeness.covers(EnvironmentAxis::PackageClause),
        "{cold:?}"
    );
    assert!(
        matches!(&cold.completeness, EnvironmentCompleteness::Incomplete { reasons, .. } if reasons.contains(&EnvironmentIncompleteReason::PlacementUnpublished(ProviderProofStop::RustPlacementUnpublished)))
    );
    // dec_c56c233c1f33bd017e47df3c920fbc21 deliberately makes the whole result incomplete.
    for &axis in
        brokk_bifrost_analysis::analyzer::structural::lexical_environment::ENVIRONMENT_PRODUCER_AXES
    {
        assert!(!cold.completeness.covers(axis), "{axis:?}");
    }
    let cancellation = CancellationToken::new();
    workspace
        .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
        .unwrap();
    let ready = environment_for_file(workspace.analyzer(), &file);
    assert!(
        ready.completeness.covers(EnvironmentAxis::PackageClause),
        "{ready:?}"
    );
    assert!(ready.package.package_fq.is_some());
}

#[test]
#[hardwon("#21152: cold Rust route coverage omitted alias and nested owner relations")]
fn rust_route_placement_repro() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::structural::identity_routes::{
        RouteRelationCompleteness, RouteRelationIncompleteReason, route_relations_for_file,
    };
    use brokk_bifrost_analysis::analyzer::structural::routes::RouteHopKind;
    use brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub struct S; pub type Alias = S; impl S { pub fn method(&self) {} }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::new();
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cold = route_relations_for_file(workspace.analyzer(), &file, &cancellation).unwrap();
    let stopped = scope.captured_rust_placement_stop().is_some();
    drop(scope);
    workspace
        .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
        .unwrap();
    let ready = route_relations_for_file(workspace.analyzer(), &file, &cancellation).unwrap();
    eprintln!(
        "ROUTE_REPRO stop={stopped} cold={:?} ready={:?}",
        cold, ready
    );
    assert!(stopped);
    assert!(
        matches!(&cold.completeness, RouteRelationCompleteness::Incomplete { reasons, .. } if reasons.contains(&RouteRelationIncompleteReason::PlacementUnpublished(ProviderProofStop::RustPlacementUnpublished)))
    );
    for &kind in brokk_bifrost_analysis::analyzer::structural::ALL_ROUTE_HOP_KINDS {
        assert!(!cold.completeness.covers(kind), "{kind:?}");
    }
    for kind in [RouteHopKind::Alias, RouteHopKind::NestedOwner] {
        assert!(!cold.completeness.covers(kind));
        assert!(ready.completeness.covers(kind));
        assert!(ready.rows.iter().any(|row| row.kind == kind));
    }
}

#[test]
#[hardwon("#21152: cold Rust occurrence rows claimed complete enclosing declarations")]
fn rust_occurrence_and_unused_imports_placement_repro() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::occurrences_for_file;
    use brokk_bifrost_tools::code_quality::unused_imports_for_file;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "use std::fmt::Debug; pub fn f<T: Debug>(v: T) { let _ = v; }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = project.file("src/lib.rs");
    let cancellation = CancellationToken::new();
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cold_occurrences =
        occurrences_for_file(workspace.analyzer(), &file, &cancellation).unwrap();
    let occurrence_stop = scope.captured_rust_placement_stop().is_some();
    drop(scope);
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cold_unused = unused_imports_for_file(workspace.analyzer(), &file);
    let unused_stop = scope.captured_rust_placement_stop().is_some();
    drop(scope);
    workspace
        .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
        .unwrap();
    let ready_occurrences =
        occurrences_for_file(workspace.analyzer(), &file, &cancellation).unwrap();
    let ready_unused = unused_imports_for_file(workspace.analyzer(), &file);
    use brokk_bifrost_analysis::analyzer::structural::occurrence_rows::{
        OccurrenceCompleteness, OccurrenceIncompleteReason,
    };
    use brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop;
    use brokk_bifrost_rql::{DiagnosticExecutionCause, Incompleteness, OccurrenceFilter};
    assert!(occurrence_stop && unused_stop);
    assert!(
        matches!(&cold_occurrences.completeness, OccurrenceCompleteness::Incomplete { reasons, .. } if reasons.contains(&OccurrenceIncompleteReason::PlacementUnpublished(ProviderProofStop::RustPlacementUnpublished)))
    );
    assert!(
        cold_occurrences
            .rows
            .iter()
            .all(|row| row.enclosing.is_none())
    );
    for &role in brokk_bifrost_analysis::analyzer::structural::ALL_OCCURRENCE_ROLES {
        assert!(!cold_occurrences.completeness.covers(role), "{role:?}");
    }
    let ready_row = ready_occurrences
        .rows
        .iter()
        .find(|row| row.enclosing.is_some() && ready_occurrences.completeness.covers(row.role))
        .expect("prepared row with supported role");
    assert!(!cold_occurrences.completeness.covers(ready_row.role));
    assert!(ready_occurrences.completeness.covers(ready_row.role));
    let mut diagnostics = Vec::new();
    let mut cache = OccurrenceTraversalCache::default();
    cache.report_completeness(
        &file,
        &cold_occurrences,
        &OccurrenceFilter::default(),
        &mut diagnostics,
    );
    // A transient placement stop must not be admitted as content.
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.incompleteness
                == Incompleteness::Operational(DiagnosticExecutionCause::Provider))
    );
    assert!(!cold_unused.completeness.is_complete());
    assert!(ready_unused.completeness.is_complete());
}

#[test]
#[hardwon("#21152: cold Rust enclosing index claimed its declaration projection was complete")]
fn rust_enclosing_index_placement_repro() {
    use crate::structural::search::relations::EnclosingDeclarationIndex;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub struct S; impl S { pub fn method(&self) {} }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = project.file("src/lib.rs");
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let cold = EnclosingDeclarationIndex::for_file(workspace.analyzer(), &file);
    assert!(scope.captured_rust_placement_stop().is_some());
    drop(scope);
    let cancellation = CancellationToken::new();
    workspace
        .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
        .unwrap();
    let ready = EnclosingDeclarationIndex::for_file(workspace.analyzer(), &file);
    eprintln!(
        "CENSUS_INDEX cold={} omitted={} ready={} omitted={}",
        cold.exact.len(),
        cold.projection_omitted,
        ready.exact.len(),
        ready.projection_omitted
    );
    assert!(cold.exact.is_empty());
    assert!(cold.projection_omitted);
    assert_eq!(cold.placement_stop, Some(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustPlacementUnpublished));
    assert!(!ready.exact.is_empty());
    assert!(!ready.projection_omitted);
    assert_eq!(ready.placement_stop, None);
}

#[test]
#[hardwon("#21152: a cold Rust Implementation traversal was not reported incomplete")]
fn rust_cold_implementation_traversal_is_incomplete() {
    use brokk_bifrost_analysis::analyzer::structural::identity_routes::{
        RouteEndpoint, identity_routes_from, route_relations_for_file,
    };
    use brokk_bifrost_analysis::analyzer::structural::routes::{RouteHopKind, RouteTermination};
    use brokk_bifrost_analysis::analyzer::{CodeUnit, CodeUnitType, FqName};
    use brokk_bifrost_core::analyzer::fq_name::{SegmentKind, segment_interner};
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub trait T { fn f(&self); } pub struct S; impl T for S { fn f(&self) {} }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let file = project.file("src/lib.rs");
    let token = CancellationToken::new();
    let mut name = FqName::new();
    name.push(segment_interner().intern("T", SegmentKind::Type));
    let start = RouteEndpoint::Declaration(CodeUnit::from_fq(
        file.clone(),
        CodeUnitType::Class,
        name,
        0,
        None,
        false,
    ));
    let cold = route_relations_for_file(workspace.analyzer(), &file, &token).unwrap();
    assert!(!cold.completeness.covers(RouteHopKind::Implementation));
    let routes = identity_routes_from(
        workspace.analyzer(),
        &start,
        Some(&[RouteHopKind::Implementation]),
        &token,
    )
    .unwrap();
    assert!(
        routes
            .iter()
            .any(|route| route.termination == RouteTermination::Incomplete)
    );
    workspace
        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .unwrap();
    let ready = route_relations_for_file(workspace.analyzer(), &file, &token).unwrap();
    assert!(ready.completeness.covers(RouteHopKind::Implementation));
    let row = ready
        .rows
        .iter()
        .find(|row| row.kind == RouteHopKind::Implementation)
        .expect("prepared implementation hop");
    let routes = identity_routes_from(
        workspace.analyzer(),
        &row.from,
        Some(&[RouteHopKind::Implementation]),
        &token,
    )
    .unwrap();
    assert!(routes.iter().any(|route| {
        route
            .hops
            .iter()
            .any(|hop| hop.kind == RouteHopKind::Implementation)
    }));
}
