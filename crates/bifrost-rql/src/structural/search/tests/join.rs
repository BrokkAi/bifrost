use super::*;
use brokk_bifrost_rql_api::structural::results::CodeQueryPair;

#[test]
fn mixed_union_prepares_site_values_in_both_orders_and_projections() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "function target(value: number) { return value; }\ntarget(42);\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let declaration = "(enclosing-decl (function :name \"target\"))";
    let argument =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    for projected in [false, true] {
        let declaration = if projected {
            format!("(project :columns [(fq_name decl_name)] {declaration})")
        } else {
            declaration.to_owned()
        };
        let argument = if projected {
            format!("(project :columns [(site.value literal)] {argument})")
        } else {
            argument.to_owned()
        };
        for reverse in [false, true] {
            let (first, second) = if reverse {
                (&argument, &declaration)
            } else {
                (&declaration, &argument)
            };
            let query = CodeQuery::from_sexp(&format!("(union {first} {second})")).unwrap();
            let result = execute_code_query_unit_only_in_scope(
                workspace.analyzer(),
                SemanticFlowResources::from_workspace_state(&flow),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace(),
            );
            assert_eq!(
                result.rows.len(),
                2,
                "projected={projected}, reverse={reverse}: {result:#?}"
            );
            let field = if projected { "literal" } else { "site.value" };
            let has_value = result.rows.iter().any(|row| {
                matches!(
                    row.item.field(field),
                    Ok(Some(CodeQueryRowScalarRef::SiteValue(
                        results::SiteConstantRef::Int {
                            magnitude: "42",
                            negative: false
                        }
                    )))
                )
            });
            assert!(has_value, "{result:#?}");
        }
    }
}

#[test]
fn non_site_filters_skip_the_site_prepass_and_aliases_still_prepare() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "function target(value: number) {}\nfunction run() { target(42); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    super::super::pipeline::take_site_filter_path_checks();
    super::super::scalar_projection::take_site_file_loads();
    super::super::scalar_projection::take_site_source_reads();
    let ordinary =
        run("(filter :where ((fq_name eq \"not-present\")) (enclosing-decl (function)))");
    assert!(ordinary.results.is_empty(), "{ordinary:#?}");
    assert_eq!(ordinary.completion(), CodeQueryCompletion::Complete);
    assert_eq!(super::super::pipeline::take_site_filter_path_checks(), 0);
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 0);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 0);

    let sites =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    super::super::pipeline::take_site_filter_columns();
    let narrow = run(&format!(
        "(filter :where ((site.value is-not-null) (id ne \"not-an-argument\") (site_id ne \"not-a-site\") (argument_index eq 0) (spread eq false)) {sites})"
    ));
    assert_eq!(narrow.results.len(), 1, "{narrow:#?}");
    assert_eq!(super::super::pipeline::take_site_filter_columns(), 1);
    super::super::pipeline::take_site_filter_path_checks();
    super::super::scalar_projection::take_site_file_loads();
    super::super::scalar_projection::take_site_source_reads();
    let projected_id = format!("(project :columns [(id selected)] {sites})");
    let ordinary_alias = run(&format!(
        "(filter :where ((selected eq \"not-present\")) {projected_id})"
    ));
    assert!(ordinary_alias.results.is_empty(), "{ordinary_alias:#?}");
    assert_eq!(ordinary_alias.completion(), CodeQueryCompletion::Complete);
    assert_eq!(super::super::pipeline::take_site_filter_path_checks(), 0);
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 0);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 0);
    let projected = format!("(project :columns [(site.value literal)] {sites})");
    let filtered = run(&format!(
        "(filter :where ((literal is-not-null)) {projected})"
    ));
    assert_eq!(filtered.results.len(), 1, "{filtered:#?}");
    assert!(super::super::pipeline::take_site_filter_path_checks() > 0);
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 1);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 1);

    let expression = "(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name \"run\"))))";
    let mixed = run(&format!(
        "(filter :where ((site.value is-not-null)) (union {sites} {expression}))"
    ));
    assert_eq!(mixed.results.len(), 2, "{mixed:#?}");
    assert!(super::super::pipeline::take_site_filter_path_checks() > 0);
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 1);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 1);
}

#[test]
fn site_value_unknown_conjunction_does_not_depend_on_predicate_order() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "function target(value: unknown) {}\nfunction run(dynamic: unknown) { target(dynamic); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    let run = |predicates: &str| {
        let query =
            CodeQuery::from_sexp(&format!("(filter :where ({predicates}) {sites})")).unwrap();
        execute_workspace(&workspace, &flow, &query)
    };
    for predicates in [
        "(site.value is-not-null) (id eq \"not-an-argument\")",
        "(id eq \"not-an-argument\") (site.value is-not-null)",
    ] {
        let result = run(predicates);
        assert!(result.results.is_empty(), "{result:#?}");
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
    }
    let unknown = run("(site.value is-not-null)");
    assert!(unknown.results.is_empty(), "{unknown:#?}");
    assert!(
        matches!(unknown.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{unknown:#?}"
    );
    assert!(
        unknown.diagnostics.iter().any(|diagnostic| diagnostic
            .message()
            .contains("filter could not read typed row evidence")),
        "{unknown:#?}"
    );
}

#[test]
fn site_value_join_matches_typed_constants_and_withholds_unknown() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def left(value):\n    return value\ndef right(value):\n    return value\ndef absent(value):\n    return value\ndef run(dynamic):\n    left(\"é\")\n    left(\"\\u00e9\")\n    left(\"1\")\n    left(0)\n    left(dynamic)\n    right(\"é\")\n    right(\"\\u00e9\")\n    right(1)\n    right(-0)\n    right(dynamic)\n    absent(\"unique\")\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let arguments = |name: &str| {
        format!(
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"{name}\")))))"
        )
    };
    let run =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    let left = arguments("left");
    let right = arguments("right");
    let inner = run(&format!(
        "(join :kind inner :on (site.value site.value) :left {left} :right {right})"
    ));
    // Python's existing structural facts do not classify a unary -0 node (#17305).
    assert_eq!(inner.results.len(), 4, "{inner:#?}");
    assert!(
        matches!(inner.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{inner:#?}"
    );
    let unknown_right = run(&format!(
        "(join :kind anti :on (site.value site.value) :left {} :right {right})",
        arguments("absent")
    ));
    assert!(unknown_right.results.is_empty(), "{unknown_right:#?}");
    assert!(
        matches!(
            unknown_right.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{unknown_right:#?}"
    );
    let unknown_left = run(&format!(
        "(join :kind anti :on (site.value site.value) :left {left} :right {})",
        arguments("missing")
    ));
    assert_eq!(unknown_left.results.len(), 4, "{unknown_left:#?}");
    assert!(
        matches!(
            unknown_left.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{unknown_left:#?}"
    );
    let absent = arguments("absent");
    let known_absence = run(&format!(
        "(join :kind anti :on (site.value site.value) :left {absent} :right {})",
        arguments("missing")
    ));
    assert_eq!(known_absence.results.len(), 1, "{known_absence:#?}");
    assert_eq!(known_absence.completion(), CodeQueryCompletion::Complete);
    let inner_source =
        format!("(join :kind inner :on (site.value site.value) :left {absent} :right {right})");
    let nested = run(&format!(
        "(join :kind anti :on (site.value site.value) :left {absent} :right (left-of {inner_source}))"
    ));
    assert!(nested.results.is_empty(), "{nested:#?}");
    assert!(
        matches!(nested.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{nested:#?}"
    );
    let alias = format!("(project :columns [(site.value key)] {absent})");
    let nested_pair =
        format!("(join :kind inner :on (key site.value) :left {alias} :right {absent})");
    let aliases = run(&format!(
        "(join :kind inner :on (left.key site.value) :left {nested_pair} :right {absent})"
    ));
    assert_eq!(aliases.results.len(), 1, "{aliases:#?}");
    assert_eq!(aliases.completion(), CodeQueryCompletion::Complete);
}

#[test]
fn site_value_join_withholds_keys_from_recovered_facts() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "function target(value: number) {}\ntarget(1);\nconst broken = ;\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    let input = execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(sites).unwrap());
    assert_eq!(input.results.len(), 1, "{input:#?}");
    let facts = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::TypeScript)
        .and_then(|provider| provider.structural_facts(&project.file("app.ts")))
        .unwrap();
    assert!(!facts.recovered_regions().is_empty());
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (site.value site.value) :left {sites} :right {sites})"
    ))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(result.results.is_empty(), "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
}

#[test]
fn site_value_joins_signed_typescript_integers_without_string_coercion() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "function left(value: unknown) { return value; }\nfunction right(value: unknown) { return value; }\nleft(+16); left(-16); left(0); left(1);\nright(0x10); right(-0x10); right(-0); right(\"1\");\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let args = |name: &str| {
        format!(
            "(call-arguments (call-argument-groups (call-shape (call :callee (name \"{name}\")))))"
        )
    };
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (site.value site.value) :left {} :right {})",
        args("left"),
        args("right")
    ))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 3, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
}

#[test]
fn site_value_joins_expression_sites() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            "function target(value: number) {}\nfunction run() { target(1); target(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites = r#"(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name "run"))))"#;
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (site.value site.value) :left {sites} :right {sites})"
    ))
    .unwrap();
    super::super::scalar_projection::take_site_index_builds();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 4, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(
        super::super::scalar_projection::take_site_index_builds(),
        2,
        "one span index per file and operand, not one per row"
    );
}

#[test]
fn site_value_span_indexes_are_reused_per_file_and_operand() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "a.ts",
            "function targetA(value: number) {}\nfunction runA() { targetA(1); targetA(1); }\n",
        )
        .file(
            "b.ts",
            "function targetB(value: number) {}\nfunction runB() { targetB(1); targetB(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let roots = r#"(union (enclosing-decl (function :name "runA")) (enclosing-decl (function :name "runB")))"#;
    let sites = format!("(call-input :parameter-index 0 (call-sites-from {roots}))");
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (site.value site.value) :left {sites} :right {sites})"
    ))
    .unwrap();
    super::super::scalar_projection::take_site_index_builds();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 16, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(super::super::scalar_projection::take_site_index_builds(), 4);
}

#[test]
fn site_value_request_budget_refusal_cannot_publish_a_unit() {
    use brokk_bifrost_core::analyzer::reuse_verdict::{
        CapBinding, ReuseVerdict, SelectionEvidence, admit,
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "def target(value):\n    return value\ndef run():\n    target(\"ok\")\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))";
    let unit_query = CodeQuery::from_sexp(sites).unwrap();
    let run_unit = |query: &CodeQuery| {
        execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(&flow),
            Some(&workspace),
            query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        )
    };
    super::super::scalar_projection::refuse_next_site_source();
    let pressured = run_unit(&unit_query);
    assert!(!pressured.reuse.is_content(), "{pressured:#?}");
    assert!(
        pressured.diagnostics.iter().any(is_pipeline_byte_refusal),
        "{pressured:#?}"
    );
    assert!(pressured.rows.is_empty());
    assert!(
        admit(
            CapBinding::Unbound,
            (),
            pressured.reuse,
            ReuseVerdict::Content,
            SelectionEvidence::NotApplicable
        )
        .is_none()
    );
    let retried = run_unit(&unit_query);
    assert_eq!(retried.reuse, ReuseVerdict::Content, "{retried:#?}");
    assert_eq!(retried.rows.len(), 1);
    assert!(matches!(
        retried.rows[0].item.field("site.value"),
        Ok(Some(CodeQueryRowScalarRef::SiteValue(
            results::SiteConstantRef::Str("ok")
        )))
    ));

    let filtered = CodeQuery::from_sexp(&format!(
        "(filter :where ((site.value is-not-null)) {sites})"
    ))
    .unwrap();
    super::super::scalar_projection::refuse_next_site_source();
    let filtered_result = run_unit(&filtered);
    assert!(!filtered_result.reuse.is_content(), "{filtered_result:#?}");
    assert!(filtered_result.rows.is_empty());
    let retry_filter = run_unit(&filtered);
    assert_eq!(
        retry_filter.reuse,
        ReuseVerdict::Content,
        "{retry_filter:#?}"
    );
    assert_eq!(retry_filter.rows.len(), 1);

    let joined = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (site.value site.value) :left {sites} :right {sites})"
    ))
    .unwrap();
    super::super::scalar_projection::refuse_next_site_source();
    let join_result = execute_internal(
        workspace.analyzer(),
        Some(&workspace),
        &joined,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
    );
    assert!(!join_result.reuse.is_content(), "{join_result:#?}");
    assert!(join_result.result.results.is_empty());
    assert!(matches!(
        join_result.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[test]
fn site_value_filter_reuses_a_window_per_file() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "a.ts",
            format!(
                "function targetA(value: number) {{}}\nfunction runA() {{ {} }}\n",
                "targetA(1); ".repeat(24)
            ),
        )
        .file(
            "b.ts",
            format!(
                "function targetB(value: number) {{}}\nfunction runB() {{ {} }}\n",
                "targetB(1); ".repeat(24)
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let roots = r#"(union (enclosing-decl (function :name "runA")) (enclosing-decl (function :name "runB")))"#;
    let source = format!(
        "(filter :where ((site.value is-not-null)) (call-input :parameter-index 0 (call-sites-from {roots})))"
    );
    let query = CodeQuery::from_sexp(&source).unwrap();
    super::super::scalar_projection::take_site_file_loads();
    super::super::scalar_projection::take_site_index_builds();
    super::super::scalar_projection::take_site_source_reads();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 48, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 2);
    assert_eq!(super::super::scalar_projection::take_site_index_builds(), 2);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 2);
}

#[test]
fn site_value_filter_withholds_unknown_values() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "function target(value: number) {}\nfunction run(value: number) { target(1); target(value); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(filter :where ((site.value is-not-null)) (call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name \"run\")))))").unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
    assert!(format!("{:?}", result.diagnostics).contains("NotConstant"));
}

#[test]
fn site_value_filter_batches_both_pair_sides_by_file() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("a.ts", "function targetA(value: number) {}\nfunction runA() { targetA(1); targetA(1); targetA(1); }\n")
        .file("b.ts", "function targetB(value: number) {}\nfunction runB() { targetB(1); targetB(1); targetB(1); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let side = |name| {
        format!(
            "(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name \"{name}\"))))"
        )
    };
    let pair = format!(
        "(join :kind inner :on (site.value site.value) :left {} :right {})",
        side("runA"),
        side("runB")
    );
    let query = CodeQuery::from_sexp(&format!(
        "(filter :where ((left.site.value eq (field right.site.value))) {pair})"
    ))
    .unwrap();
    super::super::scalar_projection::take_site_file_loads();
    super::super::scalar_projection::take_site_source_reads();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 9, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    // Two operand windows for the join and two windows for the filter.
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 4);
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 4);
}

#[test]
fn native_unit_site_values_use_one_file_window_per_projection_batch() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "a.ts",
            format!(
                "function targetA(value: number) {{}}\nfunction runA() {{ {} }}\n",
                "targetA(1); ".repeat(24)
            ),
        )
        .file(
            "b.ts",
            format!(
                "function targetB(value: number) {{}}\nfunction runB() {{ {} }}\n",
                "targetB(1); ".repeat(24)
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let roots = r#"(union (enclosing-decl (function :name "runA")) (enclosing-decl (function :name "runB")))"#;
    let sites = format!("(call-input :parameter-index 0 (call-sites-from {roots}))");
    let query = CodeQuery::from_sexp(&sites).unwrap();
    for unit_only in [false, true] {
        super::super::scalar_projection::take_site_index_builds();
        super::super::scalar_projection::take_site_file_loads();
        let unit = if unit_only {
            execute_code_query_unit_only_in_scope(
                workspace.analyzer(),
                SemanticFlowResources::from_workspace_state(&flow),
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        } else {
            execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        assert_eq!(unit.rows.len(), 48, "{unit_only}: {unit:#?}");
        assert_eq!(
            unit.completion,
            CodeQueryCompletion::Complete,
            "{unit_only}: {unit:#?}"
        );
        assert!(unit.rows.iter().all(|row| matches!(
            row.item.field("site.value"),
            Ok(Some(CodeQueryRowScalarRef::SiteValue(
                results::SiteConstantRef::Int {
                    negative: false,
                    magnitude: "1"
                }
            )))
        )));
        assert_eq!(
            super::super::scalar_projection::take_site_file_loads(),
            2,
            "{unit_only}"
        );
        assert_eq!(
            super::super::scalar_projection::take_site_index_builds(),
            2,
            "{unit_only}"
        );
    }
    let projected = CodeQuery::from_sexp(&format!(
        "(project :columns [(input_kind input_kind)] {sites})"
    ))
    .unwrap();
    super::super::scalar_projection::take_site_index_builds();
    super::super::scalar_projection::take_site_file_loads();
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &projected,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(unit.rows.len(), 48, "{unit:#?}");
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 0);
    assert_eq!(super::super::scalar_projection::take_site_index_builds(), 0);
    let aliased =
        CodeQuery::from_sexp(&format!("(project :columns [(site.value key)] {sites})")).unwrap();
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &aliased,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(unit.rows.len(), 48, "{unit:#?}");
    assert!(unit.rows.iter().all(|row| matches!(
        row.item.field("key"),
        Ok(Some(CodeQueryRowScalarRef::SiteValue(
            results::SiteConstantRef::Int {
                negative: false,
                magnitude: "1"
            }
        )))
    )));
    assert_eq!(super::super::scalar_projection::take_site_file_loads(), 2);
    assert_eq!(super::super::scalar_projection::take_site_index_builds(), 2);
}

#[test]
fn site_alias_payloads_are_admitted_before_cloning() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "pass\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let row = PipelineRow {
        value: PipelineValue::File(project.file("app.py")),
        call_path_evidence: None,
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: ["a", "b", "c"]
            .into_iter()
            .map(|name| QueryRowProjectionColumn {
                source: "site.value".into(),
                name: name.into(),
            })
            .collect(),
        tracked_bytes: 0,
    };
    let value = scalar_projection::PreparedSiteValue::Known(results::SiteConstant::Str(
        "x".repeat(512).into(),
    ));
    let mut reuse = ReuseVerdict::Content;
    let mut seed = SeedMemo::default();
    let budget = ExecutionMemoryBudget::new(4096, None);
    let mut output = MemoryReservation::new(budget.clone());
    let refused = reserve_site_alias_copies(
        &row,
        Some(&value),
        Some(1535),
        &mut seed,
        &mut output,
        &mut reuse,
        workspace.analyzer(),
    );
    assert!(refused.is_err());
    assert_eq!(output.bytes(), 0);
    let small = ExecutionMemoryBudget::new(1023, None);
    let mut small_output = MemoryReservation::new(small);
    assert!(
        reserve_site_alias_copies(
            &row,
            Some(&value),
            None,
            &mut seed,
            &mut small_output,
            &mut reuse,
            workspace.analyzer()
        )
        .is_err()
    );
    assert_eq!(small_output.bytes(), 0);
    assert_eq!(
        reserve_site_alias_copies(
            &row,
            Some(&value),
            Some(4096),
            &mut seed,
            &mut output,
            &mut reuse,
            workspace.analyzer()
        )
        .unwrap(),
        1024
    );
    assert_eq!(output.bytes(), 1024);
}

#[test]
fn native_unit_site_values_respect_the_rendered_output_cap() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "app.ts",
            format!(
                "function target(value: string) {{}}\nfunction run() {{ target(\"{}\"); }}\n",
                "x".repeat(512)
            ),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp(
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"target\")))))",
    )
    .unwrap();
    let aliases = CodeQuery::from_sexp(
        "(project :columns [(site.value first) (site.value second) (site.value third)] (call-arguments (call-argument-groups (call-shape (call :callee (name \"target\"))))))",
    ).unwrap();
    let ordinary = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &aliases,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(ordinary.rows.len(), 1, "{ordinary:#?}");
    for name in ["first", "second", "third"] {
        assert!(matches!(ordinary.rows[0].item.field(name),
            Ok(Some(CodeQueryRowScalarRef::SiteValue(results::SiteConstantRef::Str(value)))) if value.len() == 512));
    }
    let aliases_limited = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &aliases,
        CodeQueryExecutionLimits {
            max_rendered_output_bytes: Some(1535),
            ..Default::default()
        },
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(aliases_limited.rows.is_empty(), "{aliases_limited:#?}");
    assert!(!aliases_limited.reuse.is_content(), "{aliases_limited:#?}");
    let limits = CodeQueryExecutionLimits {
        max_rendered_output_bytes: Some(256),
        ..Default::default()
    };
    for unit_only in [false, true] {
        let unit = if unit_only {
            execute_code_query_unit_only_in_scope(
                workspace.analyzer(),
                SemanticFlowResources::from_workspace_state(&flow),
                Some(&workspace),
                &query,
                limits,
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        } else {
            execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                limits,
                None,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        assert!(unit.rows.is_empty(), "{unit_only}: {unit:#?}");
        assert!(unit.truncated, "{unit_only}: {unit:#?}");
        assert!(
            matches!(unit.completion, CodeQueryCompletion::Incomplete { .. }),
            "{unit_only}: {unit:#?}"
        );
    }
}

#[test]
fn unknown_expression_site_has_same_cause_in_join_and_rendered_row() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "src/lib.rs",
            "fn target(value: i32) {}\nfn run() { target(1); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let sites = r#"(call-input :parameter-index 0 (call-sites-from (enclosing-decl (function :name "run"))))"#;
    let native = execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(sites).unwrap());
    assert_eq!(native.results.len(), 1, "{native:#?}");
    let error = native.results[0]
        .value
        .row()
        .field("site.value")
        .unwrap_err();
    assert!(matches!(
        error.unknown_reason(),
        Some(brokk_bifrost_rql_api::structural::results::CodeQueryRowFieldUnknownReason::SiteValue(reason))
            if matches!(*reason, brokk_bifrost_rql_api::structural::results::SiteValueUnknownReason::NotConstant)
    ));
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (site.value site.value) :left {sites} :right {sites})"
    ))
    .unwrap();
    let joined = execute_workspace(&workspace, &flow, &query);
    assert!(joined.results.is_empty(), "{joined:#?}");
    assert!(matches!(
        joined.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    assert!(format!("{:?}", joined.diagnostics).contains("NotConstant"));
}

#[test]
fn binding_sites_resolve_many_argument_ordinals_once() {
    #[allow(dead_code)]
    struct BeforeOrdinal {
        site: super::super::call_binding::CallBindingSiteValue,
        index: usize,
    }
    let before = std::mem::size_of::<BeforeOrdinal>();
    let after = std::mem::size_of::<super::super::call_binding::CallBindingValue>();
    println!("binding row bytes: before={before}, after={after}");
    assert!(after <= before + std::mem::size_of::<Option<u32>>());
    let params = (0..48)
        .map(|i| format!("p{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let args = (0..48)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            format!("def target({params}):\n    pass\ndef run():\n    target({args})\n"),
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query =
        CodeQuery::from_sexp("(call-bindings (call-shape (call :callee (name \"target\"))))")
            .unwrap();
    super::super::call_binding::take_binding_argument_lookups();
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(unit.rows.len(), 48, "{unit:#?}");
    assert_eq!(
        super::super::call_binding::take_binding_argument_lookups(),
        1
    );
    assert!(unit.rows.iter().all(|row| matches!(
        row.item.field("site.value"),
        Ok(Some(CodeQueryRowScalarRef::SiteValue(
            results::SiteConstantRef::Int { .. }
        )))
    )));
}

#[test]
fn site_value_binding_without_written_actual_cannot_prove_absence() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def left(value):\n    return value\ndef right(value=7):\n    return value\ndef run():\n    left(\"hit\")\n    left(\"miss\")\n    right(\"hit\")\n    right()\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let left =
        "(call-arguments (call-argument-groups (call-shape (call :callee (name \"left\")))))";
    let right = "(call-bindings (call-shape (call :callee (name \"right\"))))";
    let run = |kind| {
        execute_workspace(
            &workspace,
            &flow,
            &CodeQuery::from_sexp(&format!(
                "(join :kind {kind} :on (site.value site.value) :left {left} :right {right})"
            ))
            .unwrap(),
        )
    };
    let inner = run("inner");
    assert_eq!(inner.results.len(), 1, "{inner:#?}");
    assert!(
        matches!(inner.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{inner:#?}"
    );
    assert!(
        format!("{:?}", inner.diagnostics).contains("no written site"),
        "{inner:#?}"
    );
    let anti = run("anti");
    assert!(anti.results.is_empty(), "{anti:#?}");
    assert!(
        matches!(anti.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{anti:#?}"
    );
    assert!(
        format!("{:?}", anti.diagnostics).contains("no written site"),
        "{anti:#?}"
    );
}

#[test]
fn join_profile_counts_inputs_and_separates_dependency_time() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def target():\n    pass\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let declarations = "(enclosing-decl (language python (function (name \"target\"))))";
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (id id) :left {declarations} :right {declarations})"
    ))
    .unwrap();
    let result = execute_internal(
        workspace.analyzer(),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        true,
    );
    assert_eq!(result.result.results.len(), 1);
    let profile = result.execution_profile().expect("join profile");
    super::contracts::assert_serial_profile_reconciles(profile);
    let join = profile
        .operators
        .iter()
        .find(|observation| observation.operator == PhysicalQueryOperator::KeyedJoin)
        .expect("join observation");
    assert_eq!(join.input_rows, 2);
    assert_eq!(join.rows_visited, 2);
    assert!(join.dependency_execution_ns > 0);
    assert_eq!(
        join.total_elapsed_ns,
        join.elapsed_ns + join.dependency_execution_ns
    );
}

#[test]
fn pair_provenance_does_not_enlarge_pipeline_traces() {
    #[allow(dead_code)]
    struct OriginalTraceLayout {
        window_order: Option<(usize, usize, usize)>,
        branch: Vec<usize>,
        seed: Arc<SeedMatch>,
        steps: Option<BudgetedArc<PipelineTraceStepNode>>,
        tracked_bytes: usize,
    }
    assert_eq!(
        std::mem::size_of::<PipelineTrace>(),
        std::mem::size_of::<OriginalTraceLayout>()
    );
    println!(
        "PipelineTrace before={} after={}",
        std::mem::size_of::<OriginalTraceLayout>(),
        std::mem::size_of::<PipelineTrace>()
    );
}

#[test]
fn paired_set_merges_native_call_site_evidence_on_both_sides() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_merge'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub mod caller;\npub fn callee(value: u64) -> u64 { value + 1 }\n",
        )
        .file(
            "src/caller.rs",
            "pub fn invoke(value: u64) -> u64 { crate::callee(value) }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let from = r#"(call-sites-from (enclosing-decl (function :name "invoke")))"#;
    let to = r#"(call-sites-to (enclosing-decl (function :name "callee")))"#;
    let declaration = r#"(enclosing-decl (function :name "invoke"))"#;
    let run = |source: &str| {
        let mut query = CodeQuery::from_sexp(source).unwrap();
        query.result_detail = CodeQueryResultDetail::Full;
        execute_workspace(&workspace, &flow, &query)
    };
    let before = run(to);
    let CodeQueryResultValue::CallSite { value } = &before.results[0].value else {
        panic!("call-site input")
    };
    assert!(
        value.target_id.is_none(),
        "the first branch must lack the target evidence: {before:#?}"
    );
    for op in ["union", "intersect"] {
        let native = run(&format!("({op} {to} {from})"));
        assert_eq!(native.results.len(), 1, "{native:#?}");
        let CodeQueryResultValue::CallSite { value: expected } = &native.results[0].value else {
            panic!("call-site control");
        };
        assert!(expected.target_id.is_some(), "{native:#?}");
        for (selector, left_key, right_key, calls_left) in [
            ("left-of", "caller_id", "id", true),
            ("right-of", "id", "caller_id", false),
        ] {
            let pair = |calls: &str| {
                let (left, right) = if calls_left {
                    (calls, declaration)
                } else {
                    (declaration, calls)
                };
                format!(
                    "(join :kind inner :on ({left_key} {right_key}) :left {left} :right {right})"
                )
            };
            let result = run(&format!("({selector} ({op} {} {}))", pair(to), pair(from)));
            assert_eq!(result.results.len(), 1, "{selector} {op}: {result:#?}");
            let CodeQueryResultValue::CallSite { value } = &result.results[0].value else {
                panic!("selected call site")
            };
            assert_eq!(
                serde_json::to_value(value).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "{selector} {op}: {result:#?}"
            );
        }
        let nested = |calls: &str| {
            format!(
                "(join :kind inner :on (left.caller_id id) :left (join :kind inner :on (caller_id id) :left {calls} :right {declaration}) :right {declaration})"
            )
        };
        let nested = run(&format!(
            "(left-of (left-of ({op} {} {})))",
            nested(to),
            nested(from)
        ));
        let CodeQueryResultValue::CallSite { value } = &nested.results[0].value else {
            panic!("nested selected call site")
        };
        assert_eq!(
            serde_json::to_value(value).unwrap(),
            serde_json::to_value(expected).unwrap(),
            "{op}: {nested:#?}"
        );
    }
}

#[test]
fn nested_pair_merge_charges_each_new_pair_once_and_releases_on_refusal() {
    let file = ProjectFile::new(std::env::temp_dir(), "pair-budget.rs");
    let row = |value| {
        let mut row = PipelineRow {
            value,
            traces: Vec::new(),
            provenance_truncated: false,
            call_path_evidence: None,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        refresh_pipeline_row_bytes(&mut row);
        row
    };
    let leaf = || row(PipelineValue::File(file.clone()));
    let nested = BudgetedArc::new_untracked(PipelinePair {
        left: leaf(),
        right: leaf(),
    });
    let outer = PipelinePair {
        left: row(PipelineValue::Pair(nested)),
        right: leaf(),
    };
    let budget = ExecutionMemoryBudget::new(1_000_000, None);
    let mut parent = MemoryReservation::new(budget.clone());
    let merged =
        merge_pair_evidence(&outer, &outer, false, &mut parent, &mut SeedMemo::default()).unwrap();
    let PipelineValue::Pair(inner) = &merged.left.value else {
        panic!("nested pair")
    };
    let total = BudgetedArc::<PipelinePair>::allocation_bytes(merged.heap_bytes())
        + BudgetedArc::<PipelinePair>::allocation_bytes(inner.heap_bytes());
    assert_eq!(budget.local_live_bytes(), total);
    drop(merged);
    assert_eq!(budget.local_live_bytes(), 0);
    let prefixed = rebuild_pair_provenance(
        &outer,
        None,
        &[0],
        false,
        &mut parent,
        &mut SeedMemo::default(),
    )
    .unwrap();
    assert_eq!(budget.local_live_bytes(), total);
    drop(prefixed);
    assert_eq!(budget.local_live_bytes(), 0);
    let small = ExecutionMemoryBudget::new(total - 1, None);
    let mut parent = MemoryReservation::new(small.clone());
    assert!(
        merge_pair_evidence(&outer, &outer, false, &mut parent, &mut SeedMemo::default()).is_err()
    );
    assert_eq!(small.local_live_bytes(), 0);
}

#[test]
fn pair_predicate_unknown_reports_the_owning_side_range() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_range'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn target() {}\npub fn first() { target(); }\n\npub fn second() { target(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let calls = |name: &str| {
        format!(
            r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "{name}")))))"#
        )
    };
    let pair = format!(
        "(join :kind inner :on (callee_id callee_id) :left {} :right {})",
        calls("first"),
        calls("second")
    );
    for (field, line) in [("left.receiver_kind", 2), ("right.receiver_kind", 4)] {
        let query =
            CodeQuery::from_sexp(&format!("(filter :where (({field} eq explicit)) {pair})"))
                .unwrap();
        let result = execute_workspace(&workspace, &flow, &query);
        assert!(result.results.is_empty(), "{field}: {result:#?}");
        assert!(
            matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
            "{field}: {result:#?}"
        );
        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.code() == CodeQueryDiagnosticCode::RowPredicateUndecided)
            .expect("typed predicate diagnostic");
        assert!(
            diagnostic.message().contains(&format!("Some(({line},")),
            "{field}: {diagnostic:#?}"
        );
        assert!(
            diagnostic.message().contains("src/lib.rs"),
            "{field}: {diagnostic:#?}"
        );
    }
    let query = CodeQuery::from_sexp(&format!(
        "(filter :where ((left.receiver_kind eq (field right.receiver_kind))) {pair})"
    ))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    let messages: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|d| d.code() == CodeQueryDiagnosticCode::RowPredicateUndecided)
        .map(|d| d.message().to_owned())
        .collect();
    for line in [2, 4] {
        assert!(
            messages
                .iter()
                .any(|message| message.contains(&format!("Some(({line},"))),
            "{result:#?}"
        );
    }
    let query = CodeQuery::from_sexp(&format!(
        "(filter :where ((rk eq explicit)) (project :columns ((right.receiver_kind rk)) {pair}))"
    ))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert!(
        result.diagnostics.iter().any(|d| d.code()
            == CodeQueryDiagnosticCode::RowPredicateUndecided
            && d.message().contains("Some((4,")),
        "{result:#?}"
    );
    let query = CodeQuery::from_sexp(&format!(
        "(filter :where ((left.receiver_kind eq unknown)) {pair})"
    ))
    .unwrap();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
}

#[test]
fn pair_and_selector_bound_concatenated_provenance() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_trace_bound'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn target() {}\npub fn invoke() { target(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let declaration = r#"(enclosing-decl (language rust (function (name "target"))))"#;
    let call = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#;
    let union = |source: &str| format!("(union {})", vec![source; MAX_PROVENANCE_TRACES].join(" "));
    for operand in [union(declaration), union(call)] {
        let mut query = CodeQuery::from_sexp(&operand).unwrap();
        query.result_detail = CodeQueryResultDetail::Full;
        let result = execute_workspace(&workspace, &flow, &query);
        assert_eq!(result.results.len(), 1, "{result:#?}");
        assert_eq!(
            result.results[0].provenance.len(),
            MAX_PROVENANCE_TRACES,
            "{result:#?}"
        );
        assert!(!result.results[0].provenance_truncated, "{result:#?}");
    }
    let pair = format!(
        "(join :kind inner :on (id callee_id) :left {} :right {})",
        union(declaration),
        union(call)
    );
    for (source, expected) in [
        (pair.clone(), MAX_PROVENANCE_TRACES),
        (format!("(left-of {pair})"), MAX_PROVENANCE_TRACES),
    ] {
        let mut query = CodeQuery::from_sexp(&source).unwrap();
        query.result_detail = CodeQueryResultDetail::Full;
        let result = execute_workspace(&workspace, &flow, &query);
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        assert_eq!(result.results[0].provenance.len(), expected, "{result:#?}");
        assert_eq!(
            result.results[0].provenance_truncated,
            source == pair,
            "{result:#?}"
        );
    }
    let eight_calls = format!("(union {})", [call; 8].join(" "));
    let nested = format!(
        "(right-of (left-of (join :kind inner :on (left.id id) :left (join :kind inner :on (id callee_id) :left {} :right {eight_calls}) :right {declaration})))",
        union(declaration)
    );
    let mut query = CodeQuery::from_sexp(&nested).unwrap();
    query.result_detail = CodeQueryResultDetail::Full;
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert_eq!(result.results[0].provenance.len(), 8, "{result:#?}");
    assert!(
        result.results[0]
            .provenance
            .iter()
            .all(|trace| trace.steps.iter().any(|step| step.op == "call_sites_from")),
        "{result:#?}"
    );
    let source = format!(
        "(right-of (join :kind inner :on (id callee_id) :left {} :right {call}))",
        union(declaration)
    );
    let mut query = CodeQuery::from_sexp(&source).unwrap();
    query.result_detail = CodeQueryResultDetail::Full;
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert_eq!(result.results[0].provenance.len(), 1, "{result:#?}");
    assert!(
        result.results[0]
            .provenance
            .iter()
            .all(|trace| trace.steps.iter().any(|step| step.op == "call_sites_from")),
        "{result:#?}"
    );
}

#[test]
fn side_selectors_cap_distinct_rows_and_merge_selected_traces() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_select'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn target() {}\npub fn invoke() {\n    target();\n    target();\n}\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let declarations = r#"(enclosing-decl (language rust (function (name "target"))))"#;
    let calls = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#;
    for (selector, on, left, right) in [
        ("left-of", "id callee_id", declarations, calls),
        ("right-of", "callee_id id", calls, declarations),
    ] {
        let mut query = CodeQuery::from_sexp(&format!(
            "({selector} (join :kind inner :on ({on}) :left {left} :right {right}))"
        ))
        .unwrap();
        query.limit = 1;
        query.result_detail = CodeQueryResultDetail::Full;
        let result = execute_workspace(&workspace, &flow, &query);
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{selector}: {result:#?}"
        );
        assert_eq!(result.results.len(), 1, "{selector}: {result:#?}");
        assert_eq!(
            result.results[0].provenance.len(),
            2,
            "{selector}: {result:#?}"
        );
        assert!(
            result.results[0].provenance.iter().all(|trace| trace
                .steps
                .iter()
                .all(|step| !matches!(step.result, CodeQueryResultRef::CallSite { .. }))),
            "{selector}: {result:#?}"
        );
    }
}

#[test]
fn side_selector_keeps_pair_set_branch_provenance() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_branch'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn target() {}\npub fn invoke() { target(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let pair = r#"(join :kind inner :on (id callee_id)
        :left (enclosing-decl (language rust (function (name "target"))))
        :right (call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke"))))))"#;
    let run = |source: &str| {
        let mut query = CodeQuery::from_sexp(source).unwrap();
        query.result_detail = CodeQueryResultDetail::Full;
        execute_workspace(&workspace, &flow, &query)
    };
    let single = run(&format!("(left-of {pair})"));
    assert_eq!(
        single.completion(),
        CodeQueryCompletion::Complete,
        "{single:#?}"
    );
    assert_eq!(single.results.len(), 1, "{single:#?}");
    assert_eq!(single.results[0].provenance.len(), 1, "{single:#?}");
    let union = run(&format!("(left-of (union {pair} {pair}))"));
    assert_eq!(
        union.completion(),
        CodeQueryCompletion::Complete,
        "{union:#?}"
    );
    assert_eq!(union.results.len(), 1, "{union:#?}");
    for branch in [0, 1] {
        assert_eq!(
            union.results[0]
                .provenance
                .iter()
                .filter(|trace| trace.branch.starts_with(&[branch]))
                .count(),
            1,
            "{union:#?}"
        );
    }
}

#[test]
fn code_unit_joins_keep_pairs_and_refuse_seed_sliced_absence() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("first.py", "def first():\n    pass\n")
        .file("second.py", "def second():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let left = "(enclosing-decl (language python (function)))";
    let missing = r#"(enclosing-decl (language python (function (name "missing"))))"#;
    let inner = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (id id) :left {left} :right {left})"
    ))
    .unwrap();
    let anti = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (id id) :left {left} :right {missing})"
    ))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let inner_result = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &inner,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    assert_eq!(inner_result.results.len(), 2, "{inner_result:?}");
    assert!(
        inner_result
            .results
            .iter()
            .all(|row| matches!(row.value, CodeQueryResultValue::Pair { .. }))
    );
    let alias_source = format!("(project :columns [(id key)] {left})");
    let aliased = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (left.key id) :left (join :kind inner :on (key id) :left {alias_source} :right {left}) :right {left})"
    ))
    .unwrap();
    let alias_result = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &aliased,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    assert_eq!(alias_result.results.len(), 2, "{alias_result:?}");
    let inner_source = format!("(join :kind inner :on (id id) :left {left} :right {left})");
    let anti_pair = CodeQuery::from_sexp(&format!(
        "(left-of (join :kind anti :on (left.id id) :left {inner_source} :right {missing}))"
    ))
    .unwrap();
    let selected = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &anti_pair,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    assert_eq!(selected.results.len(), 2, "{selected:?}");
    assert!(
        selected
            .results
            .iter()
            .all(|row| matches!(row.value, CodeQueryResultValue::Declaration { .. }))
    );
    let anti_result = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &anti,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    assert_eq!(anti_result.results.len(), 2, "{anti_result:?}");
    assert_eq!(
        anti_result.completion(),
        CodeQueryCompletion::Complete,
        "{anti_result:?}"
    );
    let first = r#"(enclosing-decl (language python (function (name "first"))))"#;
    let difference = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (id id) :left {left} :right {first})"
    ))
    .unwrap();
    let difference_result = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &difference,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    assert_eq!(difference_result.results.len(), 1, "{difference_result:?}");
    assert!(
        matches!(&difference_result.results[0].value, CodeQueryResultValue::Declaration { value } if value.fq_name.ends_with("second"))
    );

    // Both complete inputs have the same keys, so no budget stop may create a
    // false anti survivor even when it cuts provenance or the right index.
    let self_anti = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (id id) :left {left} :right {left})"
    ))
    .unwrap();
    for cap in [1024, 2048, 4096, 8192, 16384, 32768, 65536] {
        let result = execute_code_query_detailed_eager_index(
            &analyzer,
            &flow,
            &self_anti,
            CodeQueryExecutionLimits {
                max_pipeline_bytes: cap,
                ..CodeQueryExecutionLimits::default()
            },
            None,
        )
        .result;
        assert!(result.results.is_empty(), "cap={cap}, {result:?}");
    }
    for cap in [1, 2, 4, 8, 16, 32] {
        let result = execute_code_query_detailed_eager_index(
            &analyzer,
            &flow,
            &self_anti,
            CodeQueryExecutionLimits {
                max_pipeline_rows: cap,
                ..CodeQueryExecutionLimits::default()
            },
            None,
        )
        .result;
        assert!(result.results.is_empty(), "row cap={cap}, {result:?}");
    }
    for checks in [1, 5, 20, 50] {
        let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
        let result = execute_code_query_detailed_eager_index(
            &analyzer,
            &flow,
            &self_anti,
            CodeQueryExecutionLimits::default(),
            Some(&cancellation),
        )
        .result;
        assert!(
            result.results.is_empty(),
            "cancel after {checks}, {result:?}"
        );
    }

    let files = [
        ProjectFile::new(project.root().to_path_buf(), PathBuf::from("first.py")),
        ProjectFile::new(project.root().to_path_buf(), PathBuf::from("second.py")),
    ];
    let sliced = execute_code_query_detailed_eager_index_in_scope(
        &analyzer,
        &flow,
        &anti,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files[..1], &files),
    )
    .result;
    assert!(sliced.results.is_empty(), "{sliced:?}");
    assert_ne!(
        sliced.completion(),
        CodeQueryCompletion::Complete,
        "{sliced:?}"
    );
}

#[test]
fn seed_sliced_join_defers_unscoped_refusal_reporting() {
    let project = InlineTestProject::new()
        .file("good.py", "def keep():\n    return 1\n")
        .file(
            "refused.py",
            format!("def missing():\n    {} = 2\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let left = r#"(where "good.py" (enclosing-decl (language python (function (name "keep")))))"#;
    let right = r#"(where "refused.py" (enclosing-decl (language python (function))))"#;
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (id id) :left {left} :right {right})"
    ))
    .unwrap();
    let good = project.file("good.py");
    let files = [good.clone(), project.file("refused.py")];
    let run = |scope| {
        execute_code_query_detailed_eager_index_in_scope(
            analyzer,
            &flow,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            scope,
        )
        .result
    };
    let sliced = run(CodeQueryExecutionScope::for_seed_files(
        std::slice::from_ref(&good),
        &files,
    ));
    assert!(sliced.results.is_empty(), "{sliced:#?}");
    assert!(
        matches!(sliced.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{sliced:#?}"
    );
    assert!(
        !format!("{:?}", sliced.diagnostics).contains("refused.py"),
        "{sliced:#?}"
    );
    let admitted = [String::from("refused.py")];
    let scoped = run(
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&good), &files)
            .with_scoped_refused_sources(&admitted),
    );
    assert!(
        format!("{:?}", scoped.diagnostics).contains("refused.py"),
        "{scoped:#?}"
    );
}

#[test]
fn cancellation_stops_join_key_collection_and_index_build() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def first():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let declarations = "(enclosing-decl (language python (function)))";
    let query = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (id id) :left {declarations} :right {declarations})"
    ))
    .unwrap();
    // 0 and 1 stop before left/right key collection; 2 stops after both
    // operands, before the right-key index is built.
    for phase in 0..=2 {
        let cancellation = CancellationToken::new();
        super::super::join::cancel_at_join_phase_for_test(phase);
        let result = execute_code_query_detailed_eager_index(
            &analyzer,
            &flow,
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&cancellation),
        )
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Cancelled,
            "{phase}: {result:#?}"
        );
        assert!(result.results.is_empty(), "{phase}: {result:#?}");
    }
}

#[test]
fn consumed_coverage_survives_removed_rows_and_empty_sets() {
    assert_eq!(
        std::mem::size_of::<consumed_coverage::ConsumedCoverage>(),
        1
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def first():\n    pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    let file = ProjectFile::new(project.root().to_path_buf(), PathBuf::from("main.py"));
    let row = PipelineRow {
        value: PipelineValue::PointsToCandidate(Box::new(PointsToCandidateValue {
            file,
            language: Language::Python,
            range: Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
            id: "candidate".into(),
            site_id: "site".into(),
            program_point_id: None,
            candidate_index: 0,
            object_id: None,
            object_cardinality: None,
            proof: "unknown",
            completeness: "partial",
            coverage: "open",
        })),
        traces: Vec::new(),
        provenance_truncated: false,
        call_path_evidence: None,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    let mut input = PlanExecution::new(Vec::new(), false, MemoryReservation::empty());
    let mut diagnostics = Vec::new();
    input
        .consumed_coverage
        .observe(std::slice::from_ref(&row), &mut state, &mut diagnostics);
    assert!(!input.consumed_coverage.is_complete());
    // The producer's only row was removed by a filter. Empty intersection and
    // a later empty union must still carry its incomplete partition.
    let empty = || PlanExecution::new(Vec::new(), false, MemoryReservation::empty());
    let (intersection, _) = pipeline::combine_set_rows(
        SetOperator::Intersect,
        vec![input, empty()],
        false,
        &mut state,
        &mut diagnostics,
    );
    assert!(intersection.rows.is_empty());
    assert!(!intersection.consumed_coverage.is_complete());
    let (union, _) = pipeline::combine_set_rows(
        SetOperator::Union,
        vec![empty(), intersection],
        false,
        &mut state,
        &mut diagnostics,
    );
    assert!(union.rows.is_empty());
    assert!(!union.consumed_coverage.is_complete());
    assert!(diagnostics.is_empty());
}

#[test]
fn rust_cfg_duplicate_declarations_match_same_callee_code_unit() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='join_cfg_duplicate'\nversion='0.1.0'\nedition='2021'\n")
        .file("src/lib.rs", "#[cfg(feature = \"a\")]\nfn target() {}\n#[cfg(not(feature = \"a\"))]\nfn target() {}\npub fn invoke() { target(); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let mut query = CodeQuery::from_sexp(r#"(join :kind inner :on (id callee_id)
      :left (enclosing-decl (language rust (function (name "target"))))
      :right (call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke"))))))"#).unwrap();
    query.result_detail = CodeQueryResultDetail::Full;
    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 2, "{result:#?}");
    let pairs: Vec<_> = result
        .results
        .iter()
        .map(|row| match &row.value {
            CodeQueryResultValue::Pair { value } => value,
            other => panic!("expected pair, got {other:?}"),
        })
        .collect();
    fn declaration(pair: &CodeQueryPair) -> &CodeQueryDeclaration {
        match &pair.left.value {
            CodeQueryResultValue::Declaration { value } => value,
            other => panic!("expected declaration, got {other:?}"),
        }
    }
    assert!(declaration(pairs[0]).id.is_some());
    assert_eq!(declaration(pairs[0]).id, declaration(pairs[1]).id);
    assert_ne!(
        declaration(pairs[0]).start_line,
        declaration(pairs[1]).start_line
    );

    let self_join = CodeQuery::from_sexp(
        r#"(join :kind inner :on (id id)
      :left (enclosing-decl (language rust (function (name "target"))))
      :right (enclosing-decl (language rust (function (name "target")))))"#,
    )
    .unwrap();
    let combinations = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &self_join,
    );
    assert_eq!(combinations.results.len(), 4, "{combinations:#?}");

    let left = r#"(enclosing-decl (language rust (function (name "invoke"))))"#;
    let incoming = r#"(call-sites-to (enclosing-decl (language rust (function (name "target")))))"#;
    let gated = CodeQuery::from_sexp(&format!(
        "(join :kind inner :on (id caller_id) :left {left} :right {incoming})"
    ))
    .unwrap();
    let gated = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &gated,
    );
    assert!(!gated.results.is_empty(), "{gated:#?}");
    assert!(
        matches!(gated.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{gated:#?}"
    );
    let missing_incoming =
        r#"(call-sites-to (enclosing-decl (language rust (function (name "missing")))))"#;
    let anti = CodeQuery::from_sexp(&format!(
        "(join :kind anti :on (id caller_id) :left {left} :right {missing_incoming})"
    ))
    .unwrap();
    let anti = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &anti,
    );
    assert!(anti.results.is_empty(), "{anti:#?}");
    assert!(
        matches!(anti.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{anti:#?}"
    );
}

#[test]
fn refused_right_input_withholds_anti_but_keeps_unrelated_inner_pairs() {
    let project = InlineTestProject::new()
        .file("good.py", "def keep():\n    return 1\n")
        .file(
            "refused.py",
            format!("def missing():\n    {} = 2\n", "x".repeat(20_000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let left = r#"(where "good.py" (enclosing-decl (language python (function (name "keep")))))"#;
    let refused = r#"(where "refused.py" (enclosing-decl (language python (function))))"#;
    let clean_empty =
        r#"(where "good.py" (enclosing-decl (language python (function (name "missing")))))"#;
    let query =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    let anti = query(&format!(
        "(join :kind anti :on (id id) :left {left} :right {refused})"
    ));
    assert!(anti.results.is_empty(), "{anti:#?}");
    assert!(
        matches!(anti.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{anti:#?}"
    );
    let control = query(&format!(
        "(join :kind anti :on (id id) :left {left} :right {clean_empty})"
    ));
    assert_eq!(control.results.len(), 1, "{control:#?}");
    assert_eq!(
        control.completion(),
        CodeQueryCompletion::Complete,
        "{control:#?}"
    );
    let mixed = format!("(union {left} {refused})");
    let inner = query(&format!(
        "(join :kind inner :on (id id) :left {left} :right {mixed})"
    ));
    assert_eq!(inner.results.len(), 1, "{inner:#?}");
    assert!(
        matches!(inner.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{inner:#?}"
    );
}

#[test]
fn read_gaps_after_child_execution_taint_only_affected_keys() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("good.py", "def target():\n    pass\n")
        .file("other.py", "def other():\n    pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let unit = analyzer
        .get_all_declarations()
        .into_iter()
        .find(|unit| unit.identifier() == "target")
        .expect("target declaration");
    let declaration = IndexedDeclarations::default()
        .get(analyzer, &unit)
        .expect("materialized declaration");
    let row = PipelineRow {
        value: PipelineValue::Declaration(declaration),
        traces: Vec::new(),
        provenance_truncated: false,
        call_path_evidence: None,
        row_projection: Vec::new(),
        tracked_bytes: 0,
    };
    let mut state = super::semantic_inventory_limits::retention_query_state(&workspace);
    for (path, expected_unknown) in [("good.py", true), ("other.py", false)] {
        let capture = capturing_read_scope(analyzer, None);
        // A child has already produced the row. This read gap appears before
        // the operand capture closes, so key extraction must still see it.
        analyzer.record_query_incomplete(
            crate::analyzer::QueryReadIncomplete::StructureUnavailable(project.file(path)),
        );
        let (keys, unknown) = super::super::join::read_keys_for_test(
            std::slice::from_ref(&row),
            "id",
            &capture,
            &mut state,
        );
        assert_eq!(unknown, expected_unknown, "{path}");
        assert_eq!(keys[0].is_none(), expected_unknown, "{path}");
    }
    let capture = capturing_read_scope(analyzer, None);
    analyzer.record_query_incomplete(crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
        "unattributed gap".into(),
    ));
    let (keys, unknown) = super::super::join::read_keys_for_test(
        std::slice::from_ref(&row),
        "id",
        &capture,
        &mut state,
    );
    assert!(unknown);
    assert!(keys[0].is_none());
}

#[test]
fn attributed_global_stop_withholds_other_file_join_keys() {
    use crate::analyzer::{ProofStopScope, QueryReadIncomplete};
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryLookupProvenance;

    let project = InlineTestProject::with_language(Language::Python)
        .file("good.py", "def good():\n    pass\n")
        .file("other.py", "def other():\n    pass\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let other = r#"(enclosing-decl (language python (function (name "other"))))"#;
    let absent = r#"(enclosing-decl (language python (function (name "absent"))))"#;
    let attributed = |cause: QueryReadIncomplete| {
        cause.attributed(QueryLookupProvenance {
            file: project.file("good.py"),
            byte_span: 0..1,
            name: "good".into(),
            tier: "test",
        })
    };
    let global = attributed(QueryReadIncomplete::ProofStopped {
        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
            "fixed_limit",
        ),
        scope: QueryReadIncomplete::GLOBAL_STOP,
    });
    let file_local = attributed(QueryReadIncomplete::ProofStopped {
        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
            "fixed_limit",
        ),
        scope: ProofStopScope::PerSiteResolutionLimit,
    });
    let unscoped = attributed(QueryReadIncomplete::SemanticEvidenceGap("unknown".into()));
    for (gap, expected_rows) in [(global, 0), (unscoped, 0), (file_local, 1)] {
        for (kind, right) in [("inner", other), ("anti", absent)] {
            super::super::join::inject_left_read_gap_for_test(gap.clone());
            let query = CodeQuery::from_sexp(&format!(
                "(join :kind {kind} :on (id id) :left {other} :right {right})"
            ))
            .unwrap();
            let result = execute_workspace(&workspace, &flow, &query);
            assert_eq!(
                result.results.len(),
                expected_rows,
                "{kind}: {gap:?}: {result:#?}"
            );
            assert!(
                matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
                "{kind}: {result:#?}"
            );
        }
    }
}

#[test]
fn proof_filtered_unresolved_call_cannot_prove_anti_absence() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='join_filtered_proof'\nversion='0.1.0'\nedition='2021'\n")
        .file("src/lib.rs", "fn other() {}\nfn local() {}\npub fn invoke() { missing(); }\npub fn local_caller() { local(); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    let calls = r#"(call-sites-from (enclosing-decl (language rust (function (name "invoke")))))"#;
    let unfiltered = run(calls);
    assert_eq!(unfiltered.results.len(), 1, "{unfiltered:#?}");
    let CodeQueryResultValue::CallSite { value } = &unfiltered.results[0].value else {
        panic!("expected call site")
    };
    assert_eq!(value.proof, "unproven", "{unfiltered:#?}");
    let filtered = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#;
    let outside_join = run(filtered);
    assert!(outside_join.results.is_empty(), "{outside_join:#?}");
    assert_eq!(
        outside_join.completion(),
        CodeQueryCompletion::Complete,
        "{outside_join:#?}"
    );
    let other = r#"(enclosing-decl (language rust (function (name "other"))))"#;
    let anti = run(&format!(
        "(join :kind anti :on (id callee_id) :left {other} :right {filtered})"
    ));
    assert!(anti.results.is_empty(), "{anti:#?}");
    assert!(
        matches!(anti.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{anti:#?}"
    );
    let resolved = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "local_caller")))))"#;
    let control = run(&format!(
        "(join :kind anti :on (id callee_id) :left {other} :right {resolved})"
    ));
    assert_eq!(control.results.len(), 1, "{control:#?}");
    assert_eq!(
        control.completion(),
        CodeQueryCompletion::Complete,
        "{control:#?}"
    );
}

#[test]
fn empty_open_dispatch_targets_cannot_prove_anti_absence() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='join_empty_dispatch'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "fn other() {}\npub fn invoke() { missing(); }\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run =
        |source: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(source).unwrap());
    let targets = r#"(dispatch-targets (language rust (call :callee (name "missing"))))"#;
    let raw = run(targets);
    assert!(raw.results.is_empty(), "{raw:#?}");
    assert_eq!(raw.completion(), CodeQueryCompletion::Complete, "{raw:#?}");
    let other = r#"(enclosing-decl (language rust (function (name "other"))))"#;
    let anti = run(&format!(
        "(join :kind anti :on (id id) :left {other} :right (enclosing-decl {targets}))"
    ));
    assert!(anti.results.is_empty(), "{anti:#?}");
    assert!(
        matches!(anti.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{anti:#?}"
    );
}

#[test]
fn unknown_callee_is_withheld_without_discarding_known_matches() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname='join_unknown'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nexternal_dep='1'\n")
        .file("src/lib.rs", "use external_dep::helper;\nfn local() {}\nfn other() {}\npub fn invoke() { local(); helper(1); }\npub fn local_caller() { local(); }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run =
        |query: &str| execute_workspace(&workspace, &flow, &CodeQuery::from_sexp(query).unwrap());
    let calls = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "invoke")))))"#;
    let call_rows = run(calls);
    assert_eq!(call_rows.results.len(), 2, "{call_rows:#?}");
    let missing = r#"(enclosing-decl (language rust (function (name "missing"))))"#;
    let other = r#"(enclosing-decl (language rust (function (name "other"))))"#;
    let filtered = format!("(filter :where ((callee_id is-not-null)) {calls})");
    let filtered_without_join = run(&filtered);
    assert_eq!(
        filtered_without_join.results.len(),
        1,
        "{filtered_without_join:#?}"
    );
    assert_eq!(
        filtered_without_join.completion(),
        CodeQueryCompletion::Complete,
        "the producer's partial row carries no separate diagnostic: {filtered_without_join:#?}"
    );
    let filtered_anti = run(&format!(
        "(join :kind anti :on (id callee_id) :left {other} :right {filtered})"
    ));
    assert!(filtered_anti.results.is_empty(), "{filtered_anti:#?}");
    assert!(
        matches!(
            filtered_anti.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{filtered_anti:#?}"
    );
    let local_only = r#"(call-sites-from :proof proven (enclosing-decl (language rust (function (name "local_caller")))))"#;
    let control = run(&format!(
        "(join :kind anti :on (id callee_id) :left {other} :right (filter :where ((callee_id is-not-null)) {local_only}))"
    ));
    assert_eq!(control.results.len(), 1, "{control:#?}");
    assert_eq!(
        control.completion(),
        CodeQueryCompletion::Complete,
        "{control:#?}"
    );
    let unknown_left = run(&format!(
        "(join :kind anti :on (callee_id id) :left {calls} :right {missing})"
    ));
    assert_eq!(unknown_left.results.len(), 1, "{unknown_left:#?}");
    assert!(
        matches!(
            unknown_left.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{unknown_left:#?}"
    );
    let declarations =
        r#"(enclosing-decl (language rust (function (or (name "local") (name "other")))))"#;
    let unknown_right = run(&format!(
        "(join :kind anti :on (id callee_id) :left {declarations} :right {calls})"
    ));
    assert!(unknown_right.results.is_empty(), "{unknown_right:#?}");
    assert!(
        matches!(
            unknown_right.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{unknown_right:#?}"
    );
    let inner = run(&format!(
        "(join :kind inner :on (id callee_id) :left {declarations} :right {calls})"
    ));
    assert_eq!(inner.results.len(), 1, "{inner:#?}");
    assert!(
        matches!(inner.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{inner:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17743: sibling filtering repeatedly rescanned wide call bindings"
)]
fn sibling_argument_wide_calls_scan_once_per_report() {
    let names: Vec<_> = (0..32).map(|index| format!("p{index}")).collect();
    let params = names.join(", ");
    let args = vec!["0"; names.len()].join(", ");
    let source = format!(
        "def target({params}, flag):\n    pass\n\ntarget({args}, flag=True)\ntarget({args}, flag=False)\n"
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", &source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(language python (sibling-argument :formal-name flag :where ((site.value eq true)) (call-bindings (call-shape (call :callee (name \"target\"))))))").unwrap();
    super::super::pipeline::take_sibling_argument_scans();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 33, "{result:#?}");
    assert_eq!(super::super::pipeline::take_sibling_argument_scans(), 2);
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#17743: union arms must not reopen sibling source files")]
fn sibling_argument_union_reads_each_file_once() {
    let source = "def a(value, flag):\n    pass\ndef b(value, flag):\n    pass\ndef run(value):\n    a(value, True)\n    b(value, True)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", source)
        .file("b.py", source)
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(language python (sibling-argument :formal-name flag :where ((site.value eq true)) (union (call-bindings (call-shape (call :callee (name \"a\")))) (call-bindings (call-shape (call :callee (name \"b\")))))))").unwrap();
    super::super::scalar_projection::take_site_source_reads();
    let result = execute_workspace(&workspace, &flow, &query);
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 8, "{result:#?}");
    assert_eq!(super::super::scalar_projection::take_site_source_reads(), 2);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17743: sibling site provider failure must remain operational"
)]
fn sibling_argument_source_failure_preserves_operational_cause() {
    use brokk_bifrost_rql_api::structural::results::{DiagnosticExecutionCause, Incompleteness};
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def target(value, flag):\n    pass\ndef dynamic_target(value, flag):\n    pass\ndef run(value, flag):\n    target(value, True)\n    dynamic_target(value, flag)\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = |name: &str| {
        CodeQuery::from_sexp(&format!("(language python (sibling-argument :formal-name flag :where ((site.value eq true)) (call-bindings (call-shape (call :callee (name \"{name}\"))))))")).unwrap()
    };
    let run = |query: &CodeQuery| {
        execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            SemanticFlowResources::from_workspace_state(&flow),
            Some(&workspace),
            query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace(),
        )
    };
    let dynamic = run(&query("dynamic_target"));
    assert!(dynamic.rows.is_empty(), "{dynamic:#?}");
    assert!(
        dynamic.diagnostics.iter().any(|d| d.code
            == CodeQueryDiagnosticCode::CallBindingSelectorRejected
            && d.incompleteness == Incompleteness::Content),
        "{dynamic:#?}"
    );
    super::super::scalar_projection::take_site_source_reads();
    super::super::pipeline::take_sibling_argument_scans();
    super::super::scalar_projection::unavailable_next_site_source();
    let failed = run(&query("target"));
    assert!(
        super::super::scalar_projection::take_site_source_reads() > 0,
        "source verification ran"
    );
    assert!(failed.rows.is_empty(), "{failed:#?}");
    assert_eq!(
        super::super::pipeline::take_sibling_argument_scans(),
        1,
        "both binding rows share the failing read"
    );
    assert!(!failed.reuse.is_content(), "{failed:#?}");
    assert!(
        failed.diagnostics.iter().any(|d| d.code
            == CodeQueryDiagnosticCode::SemanticResultsOmitted
            && d.incompleteness == Incompleteness::Operational(DiagnosticExecutionCause::Provider)),
        "{failed:#?}"
    );
    assert!(
        !failed.diagnostics.iter().any(|d| d.code
            == CodeQueryDiagnosticCode::CallBindingSelectorRejected
            && d.incompleteness == Incompleteness::Content),
        "{failed:#?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17743: many failed sibling reads must respect the query byte budget"
)]
fn sibling_argument_many_failed_reports_are_bounded() {
    let calls = "    target(value, True)\n".repeat(80);
    let source = format!("def target(value, flag):\n    pass\ndef run(value):\n{calls}");
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", &source)
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_sexp("(language python (sibling-argument :formal-name flag :where ((site.value eq true)) (call-bindings (call-shape (call :callee (name \"target\"))))))").unwrap();
    super::super::pipeline::take_sibling_argument_scans();
    super::super::scalar_projection::unavailable_next_site_source();
    let result = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(&flow),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits {
            max_pipeline_bytes: 12_582_912,
            ..CodeQueryExecutionLimits::default()
        },
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(super::super::pipeline::take_sibling_argument_scans(), 80);
    assert!(result.rows.is_empty(), "{result:#?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::SemanticResultsOmitted),
        "{result:#?}"
    );
}
