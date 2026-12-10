use super::*;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#17734: directive queries matched ordinary string literals")]
fn directive_rows_and_file_projection() {
    for (language, path) in [
        (Language::JavaScript, "main.js"),
        (Language::TypeScript, "main.ts"),
        (Language::TypeScript, "main.tsx"),
    ] {
        let source = "// prologue comment\n'use client';\n'use\\x20server';\n'use server';\nexport function anchor() { 'use server'; const label = 'use server'; }\nconst arrow = () => { 'use server'; };\nclass C { method() { 'use server'; } }\n{ 'use server'; }\n";
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let query =
            CodeQuery::from_sexp("(directives-of (file-of (function :name \"anchor\")))").unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{path}: {result:#?}"
        );
        let rows = result
            .results
            .iter()
            .map(|row| match &row.value {
                CodeQueryResultValue::Directive { value } => (
                    value.directive.as_str(),
                    value.scope,
                    value.enclosing_callable_ast_id.is_some(),
                ),
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            rows.iter()
                .filter(|(value, scope, _)| *value == "use server" && *scope == "module")
                .count(),
            1,
            "{path}: {rows:?}"
        );
        assert_eq!(
            rows.iter()
                .filter(|(value, scope, owner)| *value == "use server"
                    && *scope == "function"
                    && *owner)
                .count(),
            3,
            "{path}: {rows:?}"
        );
        assert!(
            rows.iter()
                .any(|(value, scope, _)| *value == "use\\x20server" && *scope == "module")
        );
        let callable = CodeQuery::from_sexp("(directives-of (function :name \"anchor\"))").unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &callable,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        assert!(
            matches!(&result.results[0].value, CodeQueryResultValue::Directive { value } if value.scope == "function" && value.enclosing_callable_ast_id.is_some())
        );
        let declaration =
            CodeQuery::from_sexp("(directives-of (enclosing-decl (function :name \"anchor\")))")
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &declaration,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        if path.ends_with(".ts") {
            // A namespace body is not a module or function directive scope.
            let namespace = InlineTestProject::with_language(language)
                .file(path, "namespace N { 'use server'; } function anchor() {} ")
                .build();
            let namespace_analyzer = language_analyzer(language, namespace.project().clone());
            let result = execute_code_query_with_access_mode(
                namespace_analyzer.as_ref(),
                &query,
                CodeQueryExecutionLimits::default(),
                StructuralAccessMode::ScanOnly,
                true,
            )
            .unwrap()
            .result;
            assert_eq!(
                result.completion(),
                CodeQueryCompletion::Complete,
                "{result:#?}"
            );
            assert!(result.results.is_empty(), "{result:#?}");
        }
        let projected =
            CodeQuery::from_sexp("(file-of (directives-of (file-of (function :name \"anchor\"))))")
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &projected,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert_eq!(result.results.len(), 1, "{result:#?}");
        assert!(matches!(
            &result.results[0].value,
            CodeQueryResultValue::File { .. }
        ));
    }
}

#[test]
#[hardwon("#17734: directive queries matched ordinary string literals")]
fn directive_prologue_near_misses_and_recovery() {
    for (source, expected) in [
        ("('use server'); 'use server'; function anchor() {}", 0),
        ("`use server`; 'use server'; function anchor() {}", 0),
        ("'use' + ' server'; 'use server'; function anchor() {}", 0),
        ("function anchor() {} const label = 'use server';", 0),
    ] {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", source)
            .build();
        let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
        let seed = CodeQuery::from_sexp("(file-of (function :name \"anchor\"))").unwrap();
        let seed_result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &seed,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(seed_result.results.len(), 1, "{source}: {seed_result:#?}");
        let query =
            CodeQuery::from_sexp("(directives-of (file-of (function :name \"anchor\")))").unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{source}: {result:#?}"
        );
        assert_eq!(result.results.len(), expected, "{source}: {result:#?}");
    }
    let source = "'use client';\nfunction anchor() { const broken = ;\n 'use server';\n }";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query =
        CodeQuery::from_sexp("(directives-of (file-of (function :name \"anchor\")))").unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert!(
        !matches!(result.completion(), CodeQueryCompletion::Complete),
        "{result:#?}"
    );
}

#[test]
#[hardwon("#17734: a preceding directive hid use strict from declaration scope")]
fn strict_directive_after_another_directive_changes_block_scope() {
    let query = CodeQuery::from_json(&json!({"languages": ["javascript"], "match": {"kind": "function", "language_rule": "js/function-declaration-conflict"}})).unwrap();
    for (prefix, expected) in [("'use client'; 'use strict';", 0), ("'use client';", 1)] {
        let source = format!(
            "function outer() {{ {prefix} {{ function same() {{}} }} {{ function same() {{}} }} }}"
        );
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", &source)
            .build();
        let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{result:#?}"
        );
        assert_eq!(result.results.len(), expected, "{prefix}: {result:#?}");
    }
}

#[test]
fn unsupported_language_is_incomplete_without_a_seed() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("main.rs", "const LABEL: &str = \"use server\";")
        .build();
    let analyzer = language_analyzer(Language::Rust, project.project().clone());
    let query =
        CodeQuery::from_sexp("(directives-of (file-of (language rust (function))))").unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { .. }),
        "{result:#?}"
    );
}

#[test]
#[hardwon("#17734: ordinary blocks and wrappers were confused with directive scopes")]
fn module_hashbang_asi_and_function_wrappers() {
    let source = "#!/usr/bin/env node\n// comment\n'use client'\n'use server';\n(function () { 'use server'; })();\nclass C { static { 'use server'; } }\nfunction anchor() {}\n";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query =
        CodeQuery::from_sexp("(directives-of (file-of (function :name \"anchor\")))").unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    let rows = result
        .results
        .iter()
        .map(|row| match &row.value {
            CodeQueryResultValue::Directive { value } => (value.directive.as_str(), value.scope),
            other => panic!("{other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows.iter()
            .filter(|(name, scope)| *name == "use server" && *scope == "module")
            .count(),
        1,
        "{rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|(name, scope)| *name == "use server" && *scope == "function")
            .count(),
        1,
        "{rows:?}"
    );
}

#[test]
fn callable_rows_share_file_facts_and_do_not_rescan_other_functions() {
    let source = (0..100)
        .map(|i| format!("function f{i}() {{ 'use server'; }}\n"))
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query = CodeQuery::from_sexp("(directives-of (language javascript (function)))").unwrap();
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: 4000,
        ..Default::default()
    };
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        limits,
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 100, "{result:#?}");
}

#[test]
#[hardwon("#17734: declaration ranges can contain multiple callable binders")]
fn directive_declaration_selects_its_own_binder() {
    let source = "const single = () => { 'use server'; };\nconst /* c */ commented_single = () => { 'use client'; };\nexport const exported = () => { 'use client'; };\nconst a = () => { 'use server'; }, b = function() { 'use client'; };\nconst gen = function* () { 'use server'; };\n";
    for language in [Language::JavaScript, Language::TypeScript] {
        let path = if language == Language::JavaScript {
            "main.js"
        } else {
            "main.ts"
        };
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let file = ProjectFile::new(project.root().to_path_buf(), path);
        let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
        let declarations = analyzer
            .selected_file_real_declarations(&file)
            .expect("declarations");
        for (name, expected) in [
            ("single", "use server"),
            ("commented_single", "use client"),
            ("exported", "use client"),
            ("a", "use server"),
            ("b", "use client"),
            ("gen", "use server"),
        ] {
            let (unit, range) = declarations
                .iter()
                .find(|(unit, _)| unit.identifier() == name)
                .unwrap_or_else(|| panic!("missing {name}: {declarations:?}"));
            let mut budget = CodeQueryExecutionBudget::default();
            let mut diagnostics = Vec::new();
            let rows = super::super::directives::expansions(
                analyzer.as_ref(),
                &file,
                Some(range[0]),
                None,
                &mut budget,
                CodeQueryExecutionLimits::default(),
                None,
                Some(unit),
                &mut None,
                &mut Default::default(),
                &mut HashMap::default(),
                &ExecutionMemoryBudget::unlimited(),
                &mut SeedMemo::default(),
                &mut false,
                &mut diagnostics,
            );
            assert!(
                diagnostics.is_empty(),
                "{language:?} {name}: {diagnostics:?}"
            );
            assert_eq!(rows.len(), 1, "{language:?} {name}");
            assert!(
                matches!(&rows[0].value, PipelineValue::Directive(value) if value.row.directive == expected),
                "{language:?} {name}"
            );
        }
    }
}

#[test]
#[hardwon("#17734: directive syntax reads must share the query source budget")]
fn directive_file_reads_respect_shared_budget() {
    let first = "'use server';\nfunction a() {}\n";
    let second = "'use client';\nfunction b() {}\n";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("a.js", first)
        .file("b.js", second)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query =
        CodeQuery::from_sexp("(directives-of (file-of (language javascript (function))))").unwrap();
    let complete = execute_code_query_detailed(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(
        complete.result.completion(),
        CodeQueryCompletion::Complete,
        "{complete:#?}"
    );
    assert_eq!(complete.result.results.len(), 2, "{complete:#?}");
    let limit = usize::try_from(complete.work.scanned_source_bytes).unwrap() - 1;
    let partial = execute_code_query_detailed(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: limit,
            ..Default::default()
        },
        None,
    );
    assert!(
        matches!(
            partial.result.completion(),
            CodeQueryCompletion::Incomplete { .. }
        ),
        "{partial:#?}"
    );
    assert_eq!(partial.result.results.len(), 1, "{partial:#?}");
    assert!(
        partial
            .result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.incompleteness()
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{partial:#?}"
    );
    assert!(partial.work.scanned_source_bytes <= limit as u64);
}

#[test]
#[hardwon("#17734: function body strictness does not affect its enclosing binding scope")]
fn own_strict_prologue_does_not_change_declaration_binding_scope() {
    let source = "function outer() { { function same() { 'custom'; 'use strict'; } } { function same() {} } }";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query = CodeQuery::from_json(&json!({"languages": ["javascript"], "match": {"kind": "function", "language_rule": "js/function-declaration-conflict"}})).unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits::default(),
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
}

#[test]
#[hardwon("#17734: one file with many callable seeds was charged repeatedly")]
fn callable_seeds_share_one_admitted_syntax_read() {
    let source = (0..40)
        .map(|i| format!("function f{i}() {{ 'use server'; }}\n"))
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let seed = CodeQuery::from_sexp("(language javascript (function))").unwrap();
    let seed_result = execute_code_query_detailed(
        analyzer.as_ref(),
        &seed,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(seed_result.result.results.len(), 40);
    let limit = usize::try_from(seed_result.work.scanned_source_bytes).unwrap() + source.len();
    let query = CodeQuery::from_sexp("(directives-of (language javascript (function)))").unwrap();
    let result = execute_code_query_detailed(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: limit,
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.result.results.len(), 40, "{result:#?}");
    assert!(result.work.scanned_source_bytes <= limit as u64);
}

#[test]
#[hardwon("#17734: directive prologue walks must respect the shared node budget")]
fn long_prologue_stops_at_node_budget() {
    let source = "'a'; 'b'; 'c'; 'd'; 'e'; function anchor() {}";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits {
            max_fact_nodes: 4,
            ..Default::default()
        },
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert_eq!(rows.len(), 3, "admitted prefix survives the stop");
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{diagnostics:#?}"
    );
    assert_eq!(budget.fact_nodes, 4);
}

#[test]
#[hardwon("#17734: TypeScript overload signatures have no directive body")]
fn typescript_signatures_are_complete_empty() {
    let source = "function f(x: string): void;\nfunction f(x: number): void;\nfunction f(x: unknown) { 'use server'; }\ndeclare function ambient(x: number): void;\nabstract class C { abstract m(): void; }\ninterface I { m(): void; }\n";
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("main.ts", source)
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    for (kind, expected, minimum_seeds) in [("function", 1, 4), ("method", 0, 2)] {
        let seed = CodeQuery::from_sexp(&format!("(language typescript ({kind}))")).unwrap();
        let seed_result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &seed,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert!(
            seed_result.results.len() >= minimum_seeds,
            "{kind}: {seed_result:#?}"
        );
        let query =
            CodeQuery::from_sexp(&format!("(directives-of (language typescript ({kind})))"))
                .unwrap();
        let result = execute_code_query_with_access_mode(
            analyzer.as_ref(),
            &query,
            CodeQueryExecutionLimits::default(),
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap()
        .result;
        assert_eq!(
            result.completion(),
            CodeQueryCompletion::Complete,
            "{kind}: {result:#?}"
        );
        assert_eq!(result.results.len(), expected, "{kind}: {result:#?}");
    }
}

#[test]
#[hardwon("#17734: directive rows must be admitted before allocation")]
fn directive_prologue_respects_row_and_memory_allowances() {
    let source = format!("{}function anchor() {{}}", "'a'; ".repeat(100));
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    for (max_rows, max_memory, expected) in [(1, usize::MAX, 1), (100, 1, 0)] {
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let mut exhausted = false;
        let memory = ExecutionMemoryBudget::new(max_memory, None);
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            None,
            None,
            &mut budget,
            CodeQueryExecutionLimits {
                max_pipeline_rows: max_rows,
                ..Default::default()
            },
            Some(&facts),
            None,
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &memory,
            &mut SeedMemo::default(),
            &mut exhausted,
            &mut diagnostics,
        );
        assert_eq!(rows.len(), expected, "{diagnostics:#?}");
        assert_eq!(budget.pipeline_rows, expected);
        assert!(exhausted);
        assert!(
            diagnostics.iter().any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
            "{diagnostics:#?}"
        );
    }
}

#[test]
#[hardwon("#17734: directive capability gaps cannot be certified absent on unsupported languages")]
fn directive_static_admission_declines_python() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def anchor():\n    pass\n")
        .build();
    let analyzer = language_analyzer(Language::Python, project.project().clone());
    for expression in [
        "(directives-of (language python (function)))",
        "(file-of (directives-of (language python (function))))",
    ] {
        let query = CodeQuery::from_sexp(expression).unwrap();
        assert!(!static_capability_diagnostics_absent(
            analyzer.as_ref(),
            &query.plan
        ));
    }
}

#[test]
#[hardwon("#17734: per-file syntax snapshots must not accumulate across directive seeds")]
fn directive_syntax_slot_reuses_only_consecutive_file() {
    let source = format!(
        "function anchor() {{ return 0; }}\n// {}\n",
        "x".repeat(1024)
    );
    let mut builder = InlineTestProject::with_language(Language::JavaScript);
    for index in 0..20 {
        builder = builder.file(format!("file{index:02}.js"), &source);
    }
    let project = builder.build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let mut limits = CodeQueryExecutionLimits::default();
    limits.semantic.max_retained_bytes = 4096;
    let seed = CodeQuery::from_sexp("(file-of (language javascript (function :name \"anchor\")))")
        .unwrap();
    let seed_result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &seed,
        limits,
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(seed_result.results.len(), 20, "{seed_result:#?}");
    let query = CodeQuery::from_sexp(
        "(directives-of (file-of (language javascript (function :name \"anchor\"))))",
    )
    .unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        limits,
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert!(result.results.is_empty(), "{result:#?}");

    let mut slot = None;
    let mut facts = HashMap::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let memory = ExecutionMemoryBudget::unlimited();
    let mut seed_cache = SeedMemo::default();
    let mut exhausted = false;
    for index in (0..20).chain([0, 0]) {
        let file = ProjectFile::new(project.root().to_path_buf(), format!("file{index:02}.js"));
        let before = budget.scanned_source_bytes;
        let same_file = slot.as_ref().is_some_and(|(cached, _, _)| cached == &file);
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            None,
            None,
            &mut budget,
            limits,
            None,
            None,
            &mut slot,
            &mut Default::default(),
            &mut facts,
            &memory,
            &mut seed_cache,
            &mut exhausted,
            &mut diagnostics,
        );
        assert!(rows.is_empty());
        assert!(!exhausted && diagnostics.is_empty(), "{diagnostics:#?}");
        assert!(
            facts.is_empty(),
            "directive facts must not accumulate per file"
        );
        assert_eq!(slot.as_ref().map(|(cached, _, _)| cached), Some(&file));
        assert_eq!(
            budget.scanned_source_bytes - before,
            if same_file { 0 } else { source.len() }
        );
    }
}

#[test]
#[hardwon("#17734: an error inside a later function does not corrupt the outer prologue")]
fn directive_prologue_ignores_errors_in_later_function_body() {
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;

    for (source, select_function) in [
        (
            "function outer() { 'use server'; function inner() { const broken = ; } }",
            true,
        ),
        ("'use server'; function inner() { const broken = ; }", false),
    ] {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", source)
            .build();
        let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
        let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|p| p.structural_language() == Language::JavaScript)
            .unwrap();
        let syntax = match provider.structural_syntax_limited(&file, source.len(), None) {
            StructuralSyntaxLimitedOutcome::Available(value) => value,
            StructuralSyntaxLimitedOutcome::Exceeded { .. }
            | StructuralSyntaxLimitedOutcome::Stopped(_)
            | StructuralSyntaxLimitedOutcome::Cancelled
            | StructuralSyntaxLimitedOutcome::Unavailable => panic!("syntax unavailable"),
        };
        let root = syntax.prepared().tree().root_node();
        let function = select_function.then(|| {
            let mut cursor = root.walk();
            root.named_children(&mut cursor)
                .find(|node| node.kind() == "function_declaration")
                .unwrap()
        });
        let container = function.map_or(root, |node| node.child_by_field_name("body").unwrap());
        let directives = brokk_bifrost_js_ts::syntax::directive_prologue(container, source)
            .expect("outer prologue remains complete");
        assert_eq!(directives.len(), 1);
        assert_eq!(directives[0].spelling, "use server");
        let selected = function.map(|node| Range {
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_line: node.start_position().row + 1,
            end_line: node.end_position().row + 1,
        });
        let facts = provider.structural_facts(&file).unwrap();
        let mut diagnostics = Vec::new();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            selected,
            None,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            Some(&facts),
            None,
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        if select_function {
            assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        } else {
            // File expansion also visits the inner function, whose own
            // malformed prologue is legitimately incomplete.
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.incompleteness == Incompleteness::Content),
                "{diagnostics:#?}"
            );
        }
        assert_eq!(rows.len(), 1);
        assert!(
            matches!(&rows[0].value, PipelineValue::Directive(value) if value.row.directive == "use server")
        );
    }
}

#[test]
#[hardwon("#17734: recovery in a terminating statement leaves its prologue incomplete")]
fn directive_prologue_detects_error_in_terminating_statement() {
    let source = "'use server'; const broken = ;";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert_eq!(rows.len(), 1);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness == Incompleteness::Content),
        "{diagnostics:#?}"
    );
}

#[test]
#[hardwon("#17734: a wide syntax node must not enqueue all children before budget admission")]
fn directive_wide_tree_stops_at_node_budget() {
    let source = (0..200)
        .map(|i| format!("let x{i} = {i};\n"))
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits {
            max_fact_nodes: 2,
            ..Default::default()
        },
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert!(rows.is_empty());
    assert_eq!(budget.fact_nodes, 2);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{diagnostics:#?}"
    );
}

#[test]
#[hardwon("#17734: unrelated recovery must not hide proven JS declaration conflicts")]
fn js_rules_preserve_conflicts_in_known_strict_scopes() {
    use crate::query::JsRule;
    use crate::structural::identifier_dictionary::IdentifierDictionary;

    for (source, expected_incomplete) in [
        (
            "export const marker = 1; function same() {} function same() {} function bad() { const broken = ; }",
            false,
        ),
        (
            "function broken() { 'other'; const bad = ; { function x() {} function x() {} } } function good() { 'use strict'; function same() {} function same() {} }",
            true,
        ),
    ] {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", source)
            .build();
        let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
        let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
        let result = super::super::js_language_rules::matches_for_file(
            analyzer.as_ref(),
            &file,
            source,
            JsRule::FunctionDeclarationConflict,
            &IdentifierDictionary::default(),
            None,
        );
        assert_eq!(
            result.matches.len(),
            1,
            "{} {:?}",
            source,
            result.diagnostics
        );
        assert_eq!(
            !result.diagnostics.is_empty(),
            expected_incomplete,
            "{} {:?}",
            source,
            result.diagnostics
        );
    }
}

#[test]
#[hardwon("#17734: comment prefixes consume directive prologue node budget")]
fn directive_comment_prefix_respects_node_budget() {
    let source = format!(
        "{}'use server';\nfunction anchor() {{}}",
        "// comment\n".repeat(100)
    );
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits {
            max_fact_nodes: 2,
            ..Default::default()
        },
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert!(rows.is_empty());
    assert_eq!(budget.fact_nodes, 2);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{diagnostics:#?}"
    );
}

#[test]
#[hardwon("#17734: recovery scans of wide statements must obey the node budget")]
fn directive_wide_recovery_stops_at_node_budget() {
    let declarations = (0..1000)
        .map(|i| format!("v{i} = {i}, "))
        .collect::<String>();
    let source = format!("'use server'; const {declarations} broken = ;");
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits {
            max_fact_nodes: 6,
            ..Default::default()
        },
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(budget.fact_nodes, 6);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{diagnostics:#?}"
    );
}

#[test]
#[hardwon("#17734: directive source admission used an unrelated one MiB ceiling")]
fn directive_accepts_large_source_with_ample_budget() {
    let source = format!(
        "/*\n{}*/\nfunction anchor() {{ 'use server'; }}\n",
        format!("{}\n", "x".repeat(1024)).repeat(1025)
    );
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let query = CodeQuery::from_sexp(
        "(directives-of (file-of (language javascript (function :name \"anchor\"))))",
    )
    .unwrap();
    let result = execute_code_query_with_access_mode(
        analyzer.as_ref(),
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: source.len() * 4,
            ..Default::default()
        },
        StructuralAccessMode::ScanOnly,
        true,
    )
    .unwrap()
    .result;
    assert_eq!(
        result.completion(),
        CodeQueryCompletion::Complete,
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    assert!(
        matches!(&result.results[0].value, CodeQueryResultValue::Directive { value } if value.directive == "use server")
    );
}

#[test]
#[hardwon("#17734: cached snapshot validation must reject different source revisions")]
fn directive_snapshot_validation_rejects_different_facts() {
    let first = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", "'use server';")
        .build();
    let second = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", "'use client';")
        .build();
    let analyzer = language_analyzer(Language::JavaScript, first.project().clone());
    let other = language_analyzer(Language::JavaScript, second.project().clone());
    let file = ProjectFile::new(first.root().to_path_buf(), "main.js");
    let other_file = ProjectFile::new(second.root().to_path_buf(), "main.js");
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let other_provider = other
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let facts = provider.structural_facts(&file).unwrap();
    let other_facts = other_provider.structural_facts(&other_file).unwrap();
    let mut slot = None;
    let mut fact_cache = HashMap::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let memory = ExecutionMemoryBudget::unlimited();
    let mut seed_cache = SeedMemo::default();
    let mut exhausted = false;
    let first_rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        Some(&facts),
        None,
        &mut slot,
        &mut Default::default(),
        &mut fact_cache,
        &memory,
        &mut seed_cache,
        &mut exhausted,
        &mut diagnostics,
    );
    assert_eq!(first_rows.len(), 1);
    assert!(diagnostics.is_empty());
    let second_rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        Some(&other_facts),
        None,
        &mut slot,
        &mut Default::default(),
        &mut fact_cache,
        &memory,
        &mut seed_cache,
        &mut exhausted,
        &mut diagnostics,
    );
    assert!(second_rows.is_empty());
    assert!(
        diagnostics
            .iter()
            .any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Provider)),
        "{diagnostics:#?}"
    );
}

#[test]
#[hardwon("#18049: wrapped declaration initializers and uncharged repeated binder scans")]
fn directive_declaration_wrappers_and_charged_index() {
    let wrappers = [
        "(() => { 'use server'; })",
        "(() => { 'use server'; }) as any",
        "(() => { 'use server'; }) satisfies any",
        "<any>(() => { 'use server'; })",
        "(() => { 'use server'; })!",
        "(((<any>((() => { 'use server'; }) as any))!))",
    ];
    let mut source = wrappers
        .iter()
        .enumerate()
        .map(|(i, value)| format!("const w{i} = {value};\n"))
        .collect::<String>();
    source.push_str(
        "var duplicate = () => { 'use server'; }, duplicate = () => { 'use client'; };\n",
    );
    source.push_str("const ");
    source.push_str(
        &(0..200)
            .map(|i| format!("v{i} = () => {{ 'use server'; }}"))
            .collect::<Vec<_>>()
            .join(", "),
    );
    source.push_str(";\n");
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("main.ts", &source)
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.ts");
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let declarations = analyzer
        .selected_file_real_declarations(&file)
        .expect("declarations");
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::TypeScript)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    let memory = ExecutionMemoryBudget::unlimited();
    let mut slot = None;
    let mut indexes = Default::default();
    let mut fact_cache = HashMap::default();
    let mut memo = SeedMemo::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let mut exhausted = false;
    let mut run = |name: &str, limit: usize| {
        let (unit, ranges) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == name)
            .unwrap_or_else(|| panic!("missing {name}"));
        super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(ranges[0]),
            None,
            &mut budget,
            CodeQueryExecutionLimits {
                max_fact_nodes: limit,
                ..Default::default()
            },
            Some(&facts),
            Some(unit),
            &mut slot,
            &mut indexes,
            &mut fact_cache,
            &memory,
            &mut memo,
            &mut exhausted,
            &mut diagnostics,
        )
    };
    for i in 0..wrappers.len() {
        assert_eq!(run(&format!("w{i}"), 100000).len(), 1, "wrapper {i}");
    }
    assert!(run("duplicate", 100000).is_empty());
    for i in 0..200 {
        assert_eq!(run(&format!("v{i}"), 100000).len(), 1, "binder {i}");
    }
    drop(run);
    assert!(
        (40_000..45_000).contains(&budget.fact_nodes),
        "{}",
        budget.fact_nodes
    );
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
}

#[test]
#[hardwon("#18049: declaration selection must stop during wrapper and binder walks")]
fn directive_declaration_selection_respects_budget() {
    let deep = format!(
        "const deep = {}() => {{ 'use server'; }}{};\n",
        "(".repeat(80),
        ")".repeat(80)
    );
    let wide = format!(
        "const {};",
        (0..100)
            .map(|i| format!("v{i} = () => {{ 'use server'; }}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("main.ts", format!("{deep}{wide}\nconst first = () => {{ 'use server'; }}, {} commented = () => {{ 'use server'; }};\nconst plain_first = () => {{ 'use server'; }}, plain = () => {{ 'use server'; }};", "/* comment */ ".repeat(100)))
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.ts");
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::TypeScript)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    // "plain" needs one more fact node than before #18670: the owner lookup
    // itself is charged, in addition to the owner ranges it inspects.
    for (name, limit) in [("deep", 10), ("v0", 10), ("commented", 15), ("plain", 16)] {
        let (unit, range) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == name)
            .unwrap();
        let mut diagnostics = Vec::new();
        let mut budget = CodeQueryExecutionBudget::default();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(range[0]),
            None,
            &mut budget,
            CodeQueryExecutionLimits {
                max_fact_nodes: limit,
                ..Default::default()
            },
            Some(&facts),
            Some(unit),
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        if name == "plain" {
            assert_eq!(rows.len(), 1);
            assert!(diagnostics.is_empty(), "{diagnostics:?}");
            continue;
        }
        assert!(rows.is_empty(), "{name}");
        assert_eq!(budget.fact_nodes, limit, "{name}");
        assert!(
            diagnostics.iter().any(|d| d.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)),
            "{name}: {diagnostics:?}"
        );
    }
    let mut diagnostics = Vec::new();
    let rows = super::super::directives::expansions(
        analyzer.as_ref(),
        &file,
        None,
        None,
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut false,
        &mut diagnostics,
    );
    assert_eq!(rows.len(), 105);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
#[hardwon(
    "#18670: directive owner lookup ran enclosing_code_unit after the fact-node budget was exhausted"
)]
fn directive_owner_lookup_respects_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingAnalyzer {
        inner: MultiAnalyzer,
        enclosing_calls: AtomicUsize,
    }

    impl crate::analyzer::CodeUnitIndex for CountingAnalyzer {
        fn project(&self) -> &dyn crate::analyzer::Project {
            self.inner.project()
        }

        fn languages(&self) -> BTreeSet<Language> {
            self.inner.languages()
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            self.inner.all_declarations()
        }

        fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
            self.inner.search_definitions(pattern, auto_quote)
        }

        fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
            self.enclosing_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.enclosing_code_unit(file, range)
        }

        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit> {
            self.inner
                .enclosing_code_unit_for_lines(file, start_line, end_line)
        }

        fn get_skeleton(&self, unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton(unit)
        }

        fn get_skeleton_header(&self, unit: &CodeUnit) -> Option<String> {
            self.inner.get_skeleton_header(unit)
        }

        fn get_sources(&self, unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
            self.inner.get_sources(unit, include_comments)
        }
    }

    impl IAnalyzer for CountingAnalyzer {
        brokk_bifrost_analysis::forward_query_read_ledger!();

        fn structural_fact_providers(
            &self,
        ) -> Vec<&dyn crate::analyzer::structural::StructuralFactProvider> {
            self.inner.structural_fact_providers()
        }

        fn is_access_expression(
            &self,
            file: &ProjectFile,
            start_byte: usize,
            end_byte: usize,
        ) -> bool {
            self.inner.is_access_expression(file, start_byte, end_byte)
        }

        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start_byte: usize,
            end_byte: usize,
            ident: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            self.inner
                .find_nearest_declaration(file, start_byte, end_byte, ident)
        }

        fn update_with_listing(
            &self,
            changed_files: &BTreeSet<ProjectFile>,
            listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            Self {
                inner: self.inner.update_with_listing(changed_files, listing),
                enclosing_calls: AtomicUsize::new(0),
            }
        }

        fn update_all(&self) -> Self {
            Self {
                inner: self.inner.update_all(),
                enclosing_calls: AtomicUsize::new(0),
            }
        }
    }

    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "main.ts",
            "function anchor() { 'use server'; }\nfunction later() { 'use client'; }",
        )
        .build();
    let inner = MultiAnalyzer::new(BTreeMap::from([(
        Language::TypeScript,
        AnalyzerDelegate::new(TypescriptAnalyzer::from_project(project.project().clone())),
    )]));
    let file = ProjectFile::new(project.root().to_path_buf(), "main.ts");
    let (declaration, range, facts) = {
        let _scope = AnalyzerQueryScope::new(&inner);
        let (declaration, range) = inner
            .selected_file_real_declarations(&file)
            .unwrap()
            .into_iter()
            .find(|(unit, _)| unit.identifier() == "anchor")
            .unwrap();
        let facts = inner
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::TypeScript)
            .unwrap()
            .structural_facts(&file)
            .unwrap();
        (declaration, range, facts)
    };
    let analyzer = CountingAnalyzer {
        inner,
        enclosing_calls: AtomicUsize::new(0),
    };

    let run = |max_fact_nodes| {
        analyzer.enclosing_calls.store(0, Ordering::Relaxed);
        let mut diagnostics = Vec::new();
        let mut budget = CodeQueryExecutionBudget::default();
        let rows = super::super::directives::expansions(
            &analyzer,
            &file,
            Some(range[0]),
            None,
            &mut budget,
            CodeQueryExecutionLimits {
                max_fact_nodes,
                ..Default::default()
            },
            Some(&facts),
            Some(&declaration),
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        (
            rows,
            budget,
            diagnostics,
            analyzer.enclosing_calls.load(Ordering::Relaxed),
        )
    };

    let (_, _, _, complete_calls) = run(usize::MAX);
    assert!(complete_calls > 0, "owner lookup path was not exercised");
    // The selected callable, its syntax node, the block opener, and the
    // directive statement consume four fact nodes before lookup in this fixture.
    let boundary = 4;
    let (rows, budget, diagnostics, calls) = run(boundary);
    assert_eq!(calls, 0, "owner lookup ran after fact-node refusal");
    assert!(rows.is_empty());
    assert_eq!(budget.fact_nodes, boundary);
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)
        }),
        "{diagnostics:?}"
    );

    analyzer.enclosing_calls.store(0, Ordering::Relaxed);
    let mut diagnostics = Vec::new();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut exhausted = false;
    let rows = super::super::directives::expansions(
        &analyzer,
        &file,
        None,
        None,
        &mut budget,
        CodeQueryExecutionLimits {
            // The first directive uses 5 fact nodes. Walking through the
            // second callable and its directive reaches 12 before its owner lookup.
            max_fact_nodes: 12,
            ..Default::default()
        },
        Some(&facts),
        None,
        &mut None,
        &mut Default::default(),
        &mut HashMap::default(),
        &ExecutionMemoryBudget::unlimited(),
        &mut SeedMemo::default(),
        &mut exhausted,
        &mut diagnostics,
    );
    assert_eq!(analyzer.enclosing_calls.load(Ordering::Relaxed), 1);
    assert_eq!(rows.len(), 1, "the earlier directive row must survive");
    assert!(!exhausted, "fact-node refusal must not mark rows exhausted");
    assert_eq!(budget.pipeline_rows, 1);
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic.incompleteness
                == Incompleteness::Operational(DerivationExecutionCause::Budget)
        }),
        "{diagnostics:?}"
    );
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::PipelineBudgetExhausted)
    );
}

#[test]
#[hardwon(
    "#18049: declaration initializer body errors after the prologue do not invalidate directives"
)]
fn directive_declaration_ignores_later_body_errors() {
    for initializer in [
        "function() { 'use server'; let x = 1; const broken = ; }",
        "(function() { 'use server'; let x = 1; const broken = ; })",
    ] {
        let source = format!("const f = {initializer};");
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", &source)
            .build();
        let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
        let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
        let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
        let declarations = analyzer
            .selected_file_real_declarations(&file)
            .expect("declarations");
        let (unit, range) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "f")
            .expect("f declaration");
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|p| p.structural_language() == Language::JavaScript)
            .unwrap()
            .structural_facts(&file)
            .unwrap();
        let mut values = Vec::new();
        for selected in [false, true] {
            let mut diagnostics = Vec::new();
            let rows = super::super::directives::expansions(
                analyzer.as_ref(),
                &file,
                selected.then_some(range[0]),
                None,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                Some(&facts),
                selected.then_some(unit),
                &mut None,
                &mut Default::default(),
                &mut HashMap::default(),
                &ExecutionMemoryBudget::unlimited(),
                &mut SeedMemo::default(),
                &mut false,
                &mut diagnostics,
            );
            assert!(
                diagnostics.is_empty(),
                "{initializer} {selected}: {diagnostics:?}"
            );
            assert_eq!(rows.len(), 1, "{initializer} {selected}");
            let PipelineValue::Directive(value) = &rows[0].value else {
                panic!("directive expected")
            };
            values.push(value.row.clone());
        }
        assert_eq!(values[0].directive, "use server", "{initializer}");
        assert_eq!(values[0], values[1], "{initializer}");
    }
}

#[test]
#[hardwon("#18049: TypeScript wrapper operand scans must charge comments")]
fn directive_ts_wrapper_comment_budget() {
    let source = format!(
        "const commented = <any>{}(() => {{ 'use server'; }});\nconst plain = <any>(() => {{ 'use server'; }});",
        "/* x */ ".repeat(100)
    );
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("main.ts", &source)
        .build();
    let analyzer = language_analyzer(Language::TypeScript, project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "main.ts");
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::TypeScript)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    for (name, expected_rows) in [("commented", 0), ("plain", 1)] {
        let (unit, range) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == name)
            .unwrap();
        let mut diagnostics = Vec::new();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(range[0]),
            None,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits {
                max_fact_nodes: 20,
                ..Default::default()
            },
            Some(&facts),
            Some(unit),
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        assert_eq!(rows.len(), expected_rows, "{name}: {diagnostics:?}");
        if expected_rows == 0 {
            assert!(
                diagnostics.iter().any(|d| d.incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Budget)),
                "{diagnostics:?}"
            );
        } else {
            assert!(diagnostics.is_empty(), "{diagnostics:?}");
        }
    }
}

#[test]
#[hardwon("#18049: directive binder indexes must be released on file switches")]
fn directive_index_rebuilds_after_syntax_slot_switch() {
    let source = format!(
        "const {};",
        (0..20)
            .map(|i| format!("v{i} = () => {{ 'use server'; }}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("a.js", &source)
        .file("b.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let provider = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap();
    let mut slot = None;
    let mut indexes = Default::default();
    let mut fact_cache = HashMap::default();
    let memory = ExecutionMemoryBudget::unlimited();
    let mut memo = SeedMemo::default();
    let mut costs = Vec::new();
    for path in ["a.js", "a.js", "b.js", "a.js"] {
        let file = ProjectFile::new(project.root().to_path_buf(), path);
        let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
        let (unit, range) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "v0")
            .unwrap();
        let facts = provider.structural_facts(&file).unwrap();
        let mut budget = CodeQueryExecutionBudget::default();
        let mut diagnostics = Vec::new();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(range[0]),
            None,
            &mut budget,
            CodeQueryExecutionLimits::default(),
            Some(&facts),
            Some(unit),
            &mut slot,
            &mut indexes,
            &mut fact_cache,
            &memory,
            &mut memo,
            &mut false,
            &mut diagnostics,
        );
        assert_eq!(rows.len(), 1, "{path}: {diagnostics:?}");
        assert!(diagnostics.is_empty(), "{path}: {diagnostics:?}");
        costs.push(budget.fact_nodes);
    }
    assert!(costs[0] > costs[1], "{costs:?}");
    assert_eq!(costs[0], costs[2], "{costs:?}");
    assert_eq!(costs[0], costs[3], "{costs:?}");
}

#[test]
#[hardwon("#18049: recovered missing wrapper syntax must not select a callable")]
fn directive_declaration_rejects_missing_wrapper_syntax() {
    use brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
    for (source, language, path, missing_kind, nested) in [
        (
            "const f = ( function() { 'use server'; } ;",
            Language::JavaScript,
            "main.js",
            ")",
            false,
        ),
        (
            "const f = <any function(){ 'use server'; };",
            Language::TypeScript,
            "main.ts",
            ">",
            true,
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let analyzer = language_analyzer(language, project.project().clone());
        let file = ProjectFile::new(project.root().to_path_buf(), path);
        let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
        let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
        let (unit, range) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "f")
            .expect("f declaration");
        let provider = analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|p| p.structural_language() == language)
            .unwrap();
        let StructuralSyntaxLimitedOutcome::Available(syntax) =
            provider.structural_syntax_limited(&file, source.len(), None)
        else {
            panic!("syntax unavailable")
        };
        let mut nodes = vec![syntax.prepared().tree().root_node()];
        let mut missing = false;
        while let Some(node) = nodes.pop() {
            missing |= node.is_missing()
                && node.kind() == missing_kind
                && (!nested
                    || node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "type_arguments"));
            let mut cursor = node.walk();
            nodes.extend(node.children(&mut cursor));
        }
        assert!(
            missing,
            "fixture must contain the expected missing node: {source}"
        );

        let facts = provider.structural_facts(&file).unwrap();
        let mut diagnostics = Vec::new();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(range[0]),
            None,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            Some(&facts),
            Some(unit),
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        assert!(rows.is_empty(), "{source}: {diagnostics:?}");
        assert!(!diagnostics.is_empty(), "{source}");
    }
}

#[test]
#[hardwon(
    "#18595: budget-lowered owner range read emitted a directive on the resident reader but stopped on SQLite"
)]
fn directive_owner_range_budget_reader_parity() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", "function anchor() { 'use server'; }\n")
        .build();
    let resident = language_analyzer(Language::JavaScript, project.project().clone());
    let stored =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("persisted workspace");
    drop(stored);
    let reopened =
        WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
            .expect("reopened workspace");
    let file = project.file("main.js");
    let analyzers = [resident.as_ref(), reopened.analyzer()];
    let query =
        CodeQuery::from_sexp("(directives-of (language javascript (function :name \"anchor\")))")
            .unwrap();
    let mut results = Vec::new();
    for (analyzer, store_reader) in analyzers.into_iter().zip([false, true]) {
        let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
        let (unit, _) = declarations
            .iter()
            .find(|(unit, _)| unit.identifier() == "anchor")
            .unwrap();
        let (ranges, inspected, incomplete) =
            analyzer.ranges_with_limit(unit, 1, &CancellationToken::default());
        assert_eq!((ranges.len(), inspected, incomplete), (1, 1, store_reader));
        // Eight nodes, including owner-lookup admission, leave one range-row
        // allowance. The ninth fact node proves ranges_with_limit inspected it.
        let limits = CodeQueryExecutionLimits {
            max_fact_nodes: 9,
            ..Default::default()
        };
        let detailed = execute_code_query_with_access_mode(
            analyzer,
            &query,
            limits,
            StructuralAccessMode::ScanOnly,
            true,
        )
        .unwrap();
        assert_eq!(
            detailed.work.fact_nodes, 9,
            "reader={store_reader}: {detailed:#?}"
        );
        let result = detailed.result;
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.incompleteness()
                    == Incompleteness::Operational(DerivationExecutionCause::Budget)),
            "{result:#?}"
        );
        results.push(result);
    }
    assert_eq!(results[0].results.len(), 0, "{:#?}", results[0]);
    assert_eq!(results[1].results.len(), results[0].results.len());
    assert_eq!(results[0].completion(), results[1].completion());
}

#[test]
#[hardwon("#18433: single-declarator binder indexes exhaust query memory")]
fn directives_single_declarators_fit_memory() {
    let source = (0..100)
        .map(|i| format!("const f{i} = () => {{ 'use server'; }};\n"))
        .collect::<String>();
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = project.file("main.js");
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    let memory = ExecutionMemoryBudget::new(16_000, None);
    let mut slot = None;
    let mut indexes = Default::default();
    let mut fact_cache = HashMap::default();
    let mut memo = SeedMemo::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let mut exhausted = false;
    for i in 0..100 {
        let name = format!("f{i}");
        let (unit, ranges) = declarations
            .iter()
            .find(|(u, _)| u.identifier() == name)
            .unwrap();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(ranges[0]),
            None,
            &mut budget,
            CodeQueryExecutionLimits::default(),
            Some(&facts),
            Some(unit),
            &mut slot,
            &mut indexes,
            &mut fact_cache,
            &memory,
            &mut memo,
            &mut exhausted,
            &mut diagnostics,
        );
        assert_eq!(rows.len(), 1, "{name}: {diagnostics:?}");
    }
    assert!(!exhausted, "{diagnostics:?}");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}

#[test]
#[hardwon("#18433: single destructuring declarators must not select callable initializers")]
fn directives_destructuring_does_not_select_initializer() {
    let statements = [
        "const { a, b } = () => { 'use server'; };",
        "const [a, b] = () => { 'use server'; };",
    ];
    let source = format!(
        "const a = () => {{ 'use client'; }};\n{}\n{}\n",
        statements[0], statements[1]
    );
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("main.js", &source)
        .build();
    let analyzer = language_analyzer(Language::JavaScript, project.project().clone());
    let file = project.file("main.js");
    let _scope = AnalyzerQueryScope::new(analyzer.as_ref());
    let declarations = analyzer.selected_file_real_declarations(&file).unwrap();
    let (unit, ranges) = declarations
        .iter()
        .find(|(unit, _)| unit.identifier() == "a")
        .unwrap();
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|p| p.structural_language() == Language::JavaScript)
        .unwrap()
        .structural_facts(&file)
        .unwrap();
    for statement in statements {
        let mut range = ranges[0];
        range.start_byte = source.find(statement).unwrap();
        range.end_byte = range.start_byte + statement.len();
        let mut diagnostics = Vec::new();
        let mut budget = CodeQueryExecutionBudget::default();
        let rows = super::super::directives::expansions(
            analyzer.as_ref(),
            &file,
            Some(range),
            None,
            &mut budget,
            CodeQueryExecutionLimits::default(),
            Some(&facts),
            Some(unit),
            &mut None,
            &mut Default::default(),
            &mut HashMap::default(),
            &ExecutionMemoryBudget::unlimited(),
            &mut SeedMemo::default(),
            &mut false,
            &mut diagnostics,
        );
        assert!(rows.is_empty(), "{statement}: {diagnostics:?}");
        assert!(budget.fact_nodes > 0, "selection path did not run");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.message.contains("selected callable syntax unavailable")),
            "{statement}: {diagnostics:?}"
        );
    }
}
