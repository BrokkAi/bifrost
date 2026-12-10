use super::*;

#[test]
fn separate_member_sites_have_distinct_public_identities() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "class Service { run() {} }\nexport function caller(service: Service) { service.run(); service.missing(); }\n")
        .build();
    let analyzer = TypescriptAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "occurrences": {"role": ["member_position"]},
        "steps": [{"op": "member_selection"}],
        "result_detail": "full"
    }))
    .unwrap();
    let result = execute(&analyzer, &query);
    assert_eq!(result.results.len(), 2, "{result:?}");
    let rows: Vec<_> = result
        .results
        .iter()
        .map(|row| {
            let CodeQueryResultValue::MemberSelection { value } = &row.value else {
                panic!("expected member selection: {row:?}");
            };
            value
        })
        .collect();
    assert_ne!(rows[0].site_ast_id, rows[1].site_ast_id);
    assert_ne!(rows[0].id, rows[1].id);
    assert!(
        rows.iter()
            .any(|row| row.member == "run" && row.selected_count > 0)
    );
    assert!(
        rows.iter()
            .any(|row| row.member == "missing" && row.selected_count == 0)
    );
}

fn unavailable_runtime_read() -> CodeQueryResult {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("app.js", "function run() { return process.env.INPUT; }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "field_access"},
        "steps": [{"op": "keyed_read_value", "runtime": "node", "global": "process", "container": "env", "property": "INPUT", "source_origin": "pristine_input"}],
        "result_detail": "full"
    })).unwrap();
    execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "9969efb4c231: an incomplete keyed read truncated rows without naming a cause"
)]
fn unavailable_runtime_read_keeps_unknown_key_kind() {
    let result = unavailable_runtime_read();
    let rows = serde_json::to_value(&result).unwrap();
    let rows = rows["results"].as_array().unwrap();
    assert!(!rows.is_empty(), "{result:?}");
    for row in rows {
        assert_eq!(row["key_kind"], "unknown", "{row}");
        assert_eq!(row["outcome"], "incomplete", "{row}");
    }
    // The incomplete keyed read truncates the result, and the truncation must
    // name its cause: an advisory alone would leave the completion codeless.
    assert!(result.truncated, "{result:?}");
    assert!(
        matches!(result.completion(), CodeQueryCompletion::Incomplete { codes } if !codes.is_empty()),
        "{result:?}"
    );
}

#[test]
fn unavailable_runtime_read_keeps_indeterminate_origin() {
    let result = unavailable_runtime_read();
    let rows = serde_json::to_value(&result).unwrap();
    let rows = rows["results"].as_array().unwrap();
    assert!(!rows.is_empty(), "{result:?}");
    for row in rows {
        assert_eq!(row["source_origin"], "indeterminate", "{row}");
    }
}

#[test]
fn field_write_rhs_identity_joins_to_the_input_occurrence() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "class Box { value = \"\"; }\nexport function write(input: string) { const box = new Box(); box.value = input; }\n")
        .build();
    let analyzer = TypescriptAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "assignment", "left": {"kind": "field_access", "capture": "target", "name": "value"}, "right": {"capture": "rhs"}},
        "steps": [{"op": "member_targets", "capture": "target"}, {"op": "field_write_value"}],
        "result_detail": "full"
    })).unwrap();
    let writes = execute(&analyzer, &query);
    assert_eq!(writes.results.len(), 1, "{writes:?}");
    let CodeQueryResultValue::FieldWriteValue { value: write } = &writes.results[0].value else {
        panic!("expected field-write row: {writes:?}");
    };
    let reads = execute(
        &analyzer,
        &CodeQuery::from_source("(occurrences :role [value_reference])").unwrap(),
    );
    let inputs: Vec<_> = reads
        .results
        .iter()
        .filter_map(|row| match &row.value {
            CodeQueryResultValue::Occurrence { value } if value.raw_spelling == "input" => {
                Some(value)
            }
            _ => None,
        })
        .collect();
    assert_eq!(inputs.len(), 1, "{reads:?}");
    assert_eq!(write.rhs_ast_id, inputs[0].ast_id);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a1ec380c6493: located field-write ownership used the assignment rather than its exposed operand"
)]
fn field_write_located_range_is_the_rhs_and_selects_the_smallest_indexed_owner() {
    // This public crate test owns its small inputs; it must not embed the
    // private repository-root golden corpus.
    let source = "class Box { value = null; }\nfunction install() {\n    const box = new Box();\n    box.value = function replacement() {};\n}\n";
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file("app.js", source)
        .build();
    let analyzer = JavascriptAnalyzer::from_project(project.project().clone());
    let file = ProjectFile::new(project.root().to_path_buf(), "app.js");
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let facts = analyzer.structural_fact_providers()[0]
        .structural_facts(&file)
        .expect("JavaScript facts");
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "assignment", "left": {"kind": "field_access", "capture": "target", "name": "value"}},
        "steps": [{"op": "member_targets", "capture": "target"}, {"op": "field_write_value"}]
    })).expect("field-write query");
    let fact_match = super::super::super::matcher::match_query(query.seed().unwrap(), &facts, 1)
        .into_iter()
        .next()
        .expect("field assignment");
    let seed = Arc::new(SeedMatch {
        language: Language::JavaScript,
        native_producer: None,
        file: file.clone(),
        facts: Arc::clone(&facts),
        fact_match,
        python_import: None,
        memory: Default::default(),
    });
    let left = facts
        .role_targets(seed.fact_match.node, Role::Left)
        .next()
        .and_then(|target| target.node)
        .expect("assignment left operand");
    let report = ReceiverQueryService::new(&analyzer)
        .analyze_with_structural_facts(
            ReceiverQueryOperation::MemberTargets,
            &file,
            seed_node_range(&seed, left),
            ReceiverQueryInput::Expression,
            &facts,
            ReceiverAnalysisBudget::default(),
            None,
        )
        .expect("member target report");
    let (site_id, site_ast_id) =
        super::super::receiver::receiver_site_identity(&analyzer, &report, Some(&facts))
            .expect("receiver site identity");
    let analysis = ReceiverAnalysisValue {
        report,
        capture: Some("target".to_owned()),
        site_id,
        site_ast_id,
        member_forms: Vec::new(),
    };
    let trace = PipelineTrace {
        window_order: None,
        branch: Vec::new(),
        seed: Arc::clone(&seed),
        steps: None,
        tracked_bytes: 0,
    };
    let mut diagnostics = Vec::new();
    let expansions = super::super::field_write::field_write_value_expansions(
        &analyzer,
        &analysis,
        &FieldWriteValueTraversal::default(),
        &[trace],
        &mut diagnostics,
    );
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(expansions.len(), 1);
    let value = &expansions[0].value;
    let PipelineValue::FieldWriteValue(write) = value else {
        panic!("expected field-write operand")
    };
    let rhs_range = seed_node_range(&seed, write.rhs_node);
    let assignment_range = seed_node_range(&seed, write.assignment_node);
    let (located_file, located_range) =
        located_range_of_pipeline_value(value).expect("located operand");
    assert_eq!(located_file, &file);
    assert_eq!(located_range, rhs_range);
    assert_ne!(located_range, assignment_range);

    // The JS adapter does not index this local expression as a declaration.
    // Follow the existing EnclosingDeclarationIndex range-fixture pattern:
    // add a test-only RHS declaration to exercise generic containment.
    let mut index = EnclosingDeclarationIndex::for_file(&analyzer, &file);
    let indexed_rhs = CodeUnit::new(file, CodeUnitType::Function, "", "indexed_rhs_fixture");
    index.retain(indexed_rhs.clone(), [rhs_range]);
    index.sort();
    assert_eq!(
        index.enclosing(located_range).expect("smallest owner").unit,
        indexed_rhs
    );
    assert_ne!(
        index.enclosing(assignment_range).expect("outer owner").unit,
        indexed_rhs
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#18732: receiver syntax stops lost their execution cause")]
fn receiver_syntax_stops_keep_cause_and_retry() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
        FORCED_PARSE_STORE_FAILURE_PATHS, FORCED_PARSE_TIMEOUT_PATHS,
    };
    use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
    struct Guard(
        &'static std::sync::Mutex<Vec<std::path::PathBuf>>,
        std::path::PathBuf,
    );
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.lock().unwrap().retain(|path| path != &self.1);
        }
    }
    for (fault, expected) in [
        (
            &FORCED_PARSE_TIMEOUT_PATHS,
            DerivationExecutionCause::Budget,
        ),
        (
            &FORCED_PARSE_STORE_FAILURE_PATHS,
            DerivationExecutionCause::Provider,
        ),
    ] {
        let source = "class Box:\n    pass\nbox = Box()\nbox.value = 1\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        // Rebuilding over the same persisted store shares prepared resolution
        // but not the in-memory syntax cache the forced parse fault must miss.
        let warm = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("warm persisted workspace");
        brokk_bifrost_analysis::test_support::prepare_python_resolution_for_test(&warm);
        let workspace = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("fault-injected persisted workspace");
        let analyzer = workspace.analyzer();
        let file = project.file("app.py");
        let _scope = AnalyzerQueryScope::new(analyzer);
        let facts = analyzer.structural_fact_providers()[0]
            .structural_facts(&file)
            .unwrap();
        let query = CodeQuery::from_json(&json!({"match": {"kind": "assignment", "left": {"kind": "field_access", "capture": "target", "name": "value"}}, "steps": [{"op": "member_targets", "capture": "target"}]})).unwrap();
        let fact_match =
            super::super::super::matcher::match_query(query.seed().unwrap(), &facts, 1)
                .into_iter()
                .next()
                .unwrap();
        let seed = Arc::new(SeedMatch {
            language: Language::Python,
            native_producer: None,
            file: file.clone(),
            facts: Arc::clone(&facts),
            fact_match,
            python_import: None,
            memory: Default::default(),
        });
        let left = facts
            .role_targets(seed.fact_match.node, Role::Left)
            .next()
            .and_then(|target| target.node)
            .unwrap();
        let service = ReceiverQueryService::from_workspace(&workspace);
        let guard = Guard(fault, file.abs_path());
        fault.lock().unwrap().push(guard.1.clone());
        let (stopped, ledger) = crate::analyzer::capture_query_reads(analyzer, || {
            service
                .analyze_with_structural_facts(
                    ReceiverQueryOperation::MemberTargets,
                    &file,
                    seed_node_range(&seed, left),
                    ReceiverQueryInput::Expression,
                    &facts,
                    ReceiverAnalysisBudget::default(),
                    None,
                )
                .unwrap()
        });
        assert!(
            format!("{:?}", stopped.analysis).contains(&format!("cause: {expected:?}")),
            "{stopped:?}"
        );
        assert!(!ledger.ambient_verdict().is_content());
        assert!(stopped.work.setup_nodes > 0);
        let result = execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
        );
        assert!(
            result.diagnostics.iter().any(|d| d.code()
                == CodeQueryDiagnosticCode::ReceiverAnalysisPartial
                && d.incompleteness() == Incompleteness::Operational(expected)),
            "{result:?}"
        );
        drop(guard);
        let recovered = service
            .analyze_with_structural_facts(
                ReceiverQueryOperation::MemberTargets,
                &file,
                seed_node_range(&seed, left),
                ReceiverQueryInput::Expression,
                &facts,
                ReceiverAnalysisBudget::default(),
                None,
            )
            .unwrap();
        assert!(
            !format!("{:?}", recovered.analysis).contains("Stopped"),
            "{recovered:?}"
        );
    }
}
