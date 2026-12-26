use super::*;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "da86e1f4e301: decoded callable names silently excluded matching method calls"
)]
fn decoded_callable_name_is_not_exclusion_authority_after_a_rename() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"attested_hint\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", "")
        .build();
    let mut before_rename = None;
    // The second snapshot renames the method but keeps its stale name hint.
    for (name, hint) in [("target", "other"), ("renamed", "target")] {
        project.file("src/lib.rs").write(format!(
            "pub struct S; impl S {{ pub fn {name}(&self) {{}} pub fn other(&self) {{}} }} pub fn run(x: S) {{ x.{name}(); }}\n"
        )).unwrap();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let target = analyzer
            .get_declarations(&project.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == name)
            .unwrap();
        let query = CodeQuery::from_sexp("(language rust (resolved-call :resolves-to \"target\" :proof exact (call-bindings (call-shape (call)))))").unwrap();
        let mut wire = query.to_canonical_json();
        wire["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] = json!({
            "workspace_declaration": target.declaration_id().to_string(),
            "callable_name": hint,
        });
        let query = CodeQuery::from_json(&wire).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result;
        assert_eq!(result.results.len(), 1, "{name}/{hint}: {result:?}");

        // Positive attestation records the declaration lookup in its receipt.
        wire["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"]["callable_name"] =
            json!(name);
        let correct = CodeQuery::from_json(&wire).unwrap();
        let QueryStep::ResolvedCall(filter) = correct.plan.steps.last().unwrap() else {
            panic!("resolved call");
        };
        let (proof, reads) = crate::analyzer::capture_query_reads(analyzer, || {
            pipeline::attested_callable_name(analyzer, &filter.resolves_to)
        });
        assert!(proof.is_some());
        let mut no_hint = filter.resolves_to.clone();
        if let crate::query::CallIdentity::Qualified {
            resolved: Some(resolved),
            ..
        } = &mut no_hint
        {
            resolved.callable_name = None;
        }
        assert!(pipeline::attested_callable_name(analyzer, &no_hint).is_none());
        let lookup_key = |reads: &crate::analyzer::ReadLedger| {
            reads
                .keys()
                .iter()
                .find(|key| {
                    matches!(
                        key,
                        crate::analyzer::ReadKey::Lookup {
                            kind: crate::analyzer::read_ledger::LookupKind::IdentifierCandidates,
                            ..
                        }
                    )
                })
                .cloned()
                .expect("attestation records its identifier lookup dependency")
        };
        let key = lookup_key(&reads);
        if name == "target" {
            before_rename = Some(key);
        }
        let QueryStep::ResolvedCall(filter) = query.plan.steps.last().unwrap() else {
            panic!("resolved call");
        };
        let (proof, stale_reads) = crate::analyzer::capture_query_reads(analyzer, || {
            pipeline::attested_callable_name(analyzer, &filter.resolves_to)
        });
        assert!(
            proof.is_none(),
            "a stale or incorrect hint cannot attest a target name"
        );
        if name == "renamed" {
            assert_ne!(
                before_rename.as_ref().unwrap(),
                &lookup_key(&stale_reads),
                "a rename must invalidate the recorded old-name attestation"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "da86e1f4e301: call-shape prefetch leaked provider gaps from files beyond its output limit"
)]
fn call_shape_does_not_prefetch_a_file_beyond_its_output_limit() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"reached_files\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub mod a; pub mod z;\n")
        .file("src/a.rs", "pub struct S; impl S { pub fn m(&self) {} } pub fn run() { let mut x = S; x = S; x.m(); x.m(); x.m(); }\n")
        .file("src/z.rs", "pub fn later() { let bytes = [7_u8; 19]; bytes.into().expect(\"conversion\"); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let run = |source| {
        let query = CodeQuery::from_sexp(source).unwrap();
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result
    };
    let provider = |result: &CodeQueryResult| {
        result.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic.incompleteness(),
                Incompleteness::Operational(DiagnosticExecutionCause::Provider)
            )
        })
    };
    let limited = run("(limit 1 (language rust (call-shape (call))))");
    assert_eq!(limited.results.len(), 1);
    assert!(
        !provider(&limited),
        "unreached file leaked a provider gap: {limited:?}"
    );
    let whole = run("(language rust (call-shape (call)))");
    assert!(
        provider(&whole),
        "the later file must exercise the provider gap"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "be3c46422811: standalone call-shape resolved unreached same-file rows before its output limit"
)]
fn standalone_call_shape_resolves_only_reached_refinement_rows() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"lazy_shapes\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub struct S; impl S { pub fn m(&self) {} } pub fn run() { let mut x = S; x = S; x.m(); x.m(); x.m(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (source, expected) in [
        // plan.rs:918 / pipeline.rs:3109-3117 admit master's N+1 truncation witness.
        ("(limit 1 (language rust (call-shape (call))))", (1, 2)),
        ("(language rust (call-shape (call)))", (3, 3)),
    ] {
        let probe = CallBindingCandidateProbe::default();
        let query = CodeQuery::from_sexp(source).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
        )
        .result;
        assert_eq!(result.results.len(), expected.0);
        assert_eq!(probe.target_lookup_count(), expected.1, "{source}");
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15808: a singleton shape refinement failed to reuse an exact singleton batch"
)]
fn singleton_shape_refinement_replays_only_exact_batch_in_both_orders() {
    use crate::analyzer::usages::call_relations::CallTargetOutcomeCache;
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"singleton_reuse\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub struct S; impl S { pub fn m(&self) {} } pub fn run() { let mut x = S; x = S; x.m(); }\n")
        .build();
    let queries = [
        CodeQuery::from_sexp("(language rust (call-shape (call)))").unwrap(),
        CodeQuery::from_sexp("(limit 1 (language rust (call-shape (call))))").unwrap(),
    ];
    let mut observations = [Vec::new(), Vec::new()];
    for order in [[0, 1], [1, 0]] {
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let file = project.file("src/lib.rs");
        let facts = analyzer
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&file))
            .unwrap();
        let source = analyzer.indexed_source(&file).unwrap();
        let call = facts
            .nodes()
            .iter()
            .find(|node| &source[node.range.start_byte..node.range.end_byte] == "x.m()")
            .unwrap();
        assert!(call.call_site.as_ref().unwrap().callee_provenance.as_ref().is_some_and(|fact|
            fact.provenance == brokk_bifrost_core::analyzer::structural::callable::CalleeProvenance::Unknown
        ));
        let cache = CallTargetOutcomeCache::for_policy_compilation(
            analyzer,
            ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
        )
        .unwrap();
        let mut order_reads = Vec::new();
        for (position, index) in order.into_iter().enumerate() {
            let probe = CallBindingCandidateProbe::default();
            let (result, reads) = crate::analyzer::capture_query_reads(analyzer, || {
                execute_code_query_detailed_eager_index_workspace_in_scope(
                    &workspace,
                    &brokk_bifrost_flow::FlowWorkspaceState::default(),
                    &queries[index],
                    CodeQueryExecutionLimits::default(),
                    None,
                    CodeQueryExecutionScope::whole_workspace()
                        .with_optional_shared_call_target_outcomes(Some(&cache))
                        .with_binding_candidate_probe(probe.clone()),
                )
                .result
            });
            assert_eq!(
                probe.target_lookup_count(),
                if position == 0 { 1 } else { 0 }
            );
            assert_eq!(result.results.len(), 1, "{result:?}");
            let snapshot = (
                format!("{:?}", result.results),
                format!("{:?}", result.diagnostics),
                format!("{:?}", result.completion()),
                reads.keys(),
            );
            order_reads.push(snapshot.3.clone());
            observations[index].push(snapshot);
        }
        assert_eq!(
            order_reads[0], order_reads[1],
            "exact singleton hit must replay the same reads"
        );
    }
    for snapshots in observations {
        assert_eq!(
            snapshots[0], snapshots[1],
            "selector order must not alter its result or reads"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "c40ec6841284: early call-shape prefetch resolved admitted macro intrinsics that emit no binding row"
)]
fn admitted_matches_intrinsic_has_no_early_call_target_lookup() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"intrinsic_admission\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub struct S; impl S { pub fn m(&self) {} } pub fn run(flag: bool) { let mut x = S; x = S; matches!(flag, true); x.m(); x.m(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let probe = CallBindingCandidateProbe::default();
    let query =
        CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(
        probe.count(),
        2,
        "the admitted intrinsic emits no binding candidate: {result:?}"
    );
    assert_eq!(
        probe.target_lookup_count(),
        2,
        "only the two ordinary calls may incur target reads"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "c40ec6841284: retained call-target batch ledgers had no optional memory admission"
)]
fn call_target_batch_memory_admission_changes_only_reuse() {
    use crate::analyzer::usages::call_relations::CallTargetOutcomeCache;
    use brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"batch_retention\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn f(_: i32) {} pub fn run() { f(1); f(2); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
    let run = |cache: Option<&CallTargetOutcomeCache>, probe: &CallBindingCandidateProbe| {
        execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace()
                .with_optional_shared_call_target_outcomes(cache)
                .with_binding_candidate_probe(probe.clone()),
        )
        .result
    };
    let observe = |result: &CodeQueryResult| {
        (
            result.results.len(),
            result.completion(),
            result
                .diagnostics
                .iter()
                .map(|diagnostic| {
                    (
                        diagnostic.code(),
                        format!("{:?}", diagnostic.incompleteness()),
                    )
                })
                .collect::<Vec<_>>(),
        )
    };
    let baseline_probe = CallBindingCandidateProbe::default();
    let baseline = run(None, &baseline_probe);
    assert_eq!(baseline_probe.target_lookup_count(), 2);
    assert!(!baseline.results.is_empty());
    for capacity in [1, 16 * 1024 * 1024] {
        let request = RequestMemoryBudget::new(capacity);
        let budget = ExecutionMemoryBudget::new(capacity, Some(request.clone()));
        let cache = CallTargetOutcomeCache::for_policy_compilation(
            workspace.analyzer(),
            Arc::clone(&budget),
        )
        .unwrap();
        let first_probe = CallBindingCandidateProbe::default();
        assert_eq!(
            observe(&run(Some(&cache), &first_probe)),
            observe(&baseline)
        );
        assert_eq!(first_probe.target_lookup_count(), 2);
        let admitted = capacity > 1;
        assert_eq!(budget.local_live_bytes() > 0, admitted);
        assert_eq!(request.live_bytes() > 0, admitted);
        assert!(request.live_bytes() >= budget.local_live_bytes());
        assert!(request.peak_bytes() >= request.live_bytes());
        let second_probe = CallBindingCandidateProbe::default();
        assert_eq!(
            observe(&run(Some(&cache), &second_probe)),
            observe(&baseline)
        );
        assert_eq!(
            second_probe.target_lookup_count(),
            if admitted { 0 } else { 2 }
        );
        if admitted {
            // A different required child must evict shared optional data even
            // while its selector-scoped peak is active.
            let required_budget = ExecutionMemoryBudget::new(capacity, Some(request.clone()));
            let _peak = required_budget.begin_scope_peak();
            let required = required_budget
                .try_reserve(capacity)
                .expect("request pressure releases optional batches");
            assert_eq!(request.live_bytes(), capacity);
            assert_eq!(request.peak_bytes(), capacity);
            drop(required);
            assert_eq!(budget.local_live_bytes(), 0);
            assert_eq!(request.live_bytes(), 0);
            let after_pressure = CallBindingCandidateProbe::default();
            assert_eq!(
                observe(&run(Some(&cache), &after_pressure)),
                observe(&baseline)
            );
            assert_eq!(after_pressure.target_lookup_count(), 2);
        }
        drop(cache);
        assert_eq!(
            budget.local_live_bytes(),
            0,
            "batch reservations release with the owner"
        );
        assert_eq!(request.live_bytes(), 0);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15808: standalone call-shape must retain master's admitted prefix when later file facts exceed the limit"
)]
fn standalone_call_shape_keeps_master_facts_limit_prefix() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("a.rs", "fn first() { one(); }\n")
        .file(
            "b.rs",
            format!("fn later() {{ {} }}\n", "two();".repeat(1000)),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let first = project.file("a.rs");
    let facts = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find_map(|provider| provider.structural_facts(&first))
        .unwrap();
    let query = CodeQuery::from_sexp("(language rust (call-shape (call)))").unwrap();
    let result = execute_code_query_with_access_mode(
        workspace.analyzer(),
        &query,
        CodeQueryExecutionLimits {
            max_fact_nodes: facts.work_item_count() * 4 + 128,
            ..CodeQueryExecutionLimits::default()
        },
        StructuralAccessMode::ScanOnly,
        false,
    )
    .unwrap()
    .result;
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert!(result.truncated);
    assert!(
        result.diagnostics.iter().any(
            |diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
        )
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15808: an exhausted non-final shape prefetched bindings for unreached rows"
)]
fn exhausted_nonfinal_shape_does_not_prefetch_bindings() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"shape_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target(_: i32) {} pub fn run() { target(1); target(2); target(3); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let run = |source, max_pipeline_rows| {
        let probe = CallBindingCandidateProbe::default();
        let query = CodeQuery::from_sexp(source).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_rows,
                ..CodeQueryExecutionLimits::default()
            },
            None,
            CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
        )
        .result;
        (result, probe.target_lookup_count())
    };
    let (shape, shape_lookups) = run("(language rust (call-shape (call)))", 5);
    assert!(!shape.results.is_empty() && shape.truncated, "{shape:?}");
    assert_eq!(shape_lookups, 0);
    let (limited, lookups) = run("(language rust (call-bindings (call-shape (call))))", 5);
    assert!(
        limited.results.is_empty() && limited.truncated,
        "{limited:?}"
    );
    assert_eq!(lookups, 0);
    let (full, lookups) = run(
        "(language rust (call-bindings (call-shape (call))))",
        usize::MAX,
    );
    assert_eq!(full.results.len(), 3, "{full:?}");
    assert_eq!(lookups, 3);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: authored-limit call bindings resolved unreached callee targets"
)]
fn authored_limit_call_bindings_resolves_only_reached_calls() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"binding_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target(_: i32) {} pub fn run() { target(1); target(2); target(3); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for (source, expected_rows, expected_lookups) in [
        (
            "(limit 1 (language rust (call-bindings (call-shape (call)))))",
            1,
            2,
        ),
        ("(language rust (call-bindings (call-shape (call))))", 3, 3),
    ] {
        crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test();
        let probe = CallBindingCandidateProbe::default();
        let query = CodeQuery::from_sexp(source).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
        )
        .result;
        assert_eq!(result.results.len(), expected_rows, "{source}: {result:?}");
        assert_eq!(probe.target_lookup_count(), expected_lookups, "{source}");
        assert_eq!(
            crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test(),
            expected_lookups as usize,
            "{source}: one selected lookup per reached row"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: an authored limit can be filled by one multi-binding call before the next call is reached"
)]
fn authored_limit_multi_binding_does_not_prefetch_unreached_call() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"multi_binding_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target(_: i32, _: i32) {} pub fn run() { target(1, 2); target(3, 4); target(5, 6); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let full_query =
        CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
    let full = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &full_query,
        CodeQueryExecutionLimits::default(),
        None,
    )
    .result;
    let sites = full
        .results
        .iter()
        .map(|row| {
            let CodeQueryResultValue::CallBinding { value } = &row.value else {
                panic!("expected binding")
            };
            value.site_id.as_str()
        })
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 6, "{full:?}");
    assert_eq!(
        sites[0], sites[1],
        "first call contributes both lookahead rows"
    );
    assert_ne!(sites[1], sites[2], "second call is a distinct input");
    crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test();
    let probe = CallBindingCandidateProbe::default();
    let query =
        CodeQuery::from_sexp("(limit 1 (language rust (call-bindings (call-shape (call)))))")
            .unwrap();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert_eq!(
        probe.count(),
        3,
        "all three call-shape inputs must reach bindings"
    );
    assert_eq!(
        probe.target_lookup_count(),
        1,
        "the first call fills both the result and truncation witness"
    );
    assert_eq!(
        crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test(),
        1,
        "one selected lookup for the reached call"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: call-binding prefetch leaked provider gaps from shapes after a filled authored limit"
)]
fn authored_limit_call_bindings_ignores_unreached_provider_gap() {
    for same_file in [true, false] {
        let initial =
            "pub fn target(_: i32, _: i32) {} pub fn run() { target(1, 2); target(3, 4); }\n";
        let gap = "macro_rules! make { () => { fn generated() {} } } make!(); pub fn later() { generated(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"binding_gap\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                if same_file {
                    format!("{initial}{gap}")
                } else {
                    "pub mod a; pub mod z;\n".to_string()
                },
            )
            .file(
                "src/a.rs",
                if same_file {
                    String::new()
                } else {
                    initial.to_string()
                },
            )
            .file(
                "src/z.rs",
                if same_file {
                    String::new()
                } else {
                    gap.to_string()
                },
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let run = |source, probe: &CallBindingCandidateProbe| {
            let query = CodeQuery::from_sexp(source).unwrap();
            execute_code_query_detailed_eager_index_workspace_in_scope(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace()
                    .with_binding_candidate_probe(probe.clone()),
            )
            .result
        };
        let has_provider = |result: &CodeQueryResult| {
            result.diagnostics.iter().any(|d| {
                matches!(
                    d.incompleteness(),
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider)
                )
            })
        };
        let shape = run(
            "(language rust (call-shape (call)))",
            &CallBindingCandidateProbe::default(),
        );
        assert!(
            !has_provider(&shape),
            "same_file={same_file}: shape={shape:?}"
        );
        assert!(shape.results.iter().any(|row| matches!(&row.value, CodeQueryResultValue::CallShape { value } if value.callee_name.as_deref() == Some("generated") && value.call_kind == "function")), "generated free call must reach the shape stage: {shape:?}");
        let whole = run(
            "(language rust (call-bindings (call-shape (call))))",
            &CallBindingCandidateProbe::default(),
        );
        assert!(
            has_provider(&whole),
            "same_file={same_file}: whole={whole:?}"
        );
        let probe = CallBindingCandidateProbe::default();
        let limited = run(
            "(limit 1 (language rust (call-bindings (call-shape (call)))))",
            &probe,
        );
        assert_eq!(
            limited.results.len(),
            1,
            "same_file={same_file}: {limited:?}"
        );
        assert!(
            !has_provider(&limited),
            "same_file={same_file}: limited={limited:?}"
        );
        assert_eq!(
            probe.target_lookup_count(),
            1,
            "same_file={same_file}: only first call may resolve"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: small authored limits must preserve shared whole-input call-target batches"
)]
fn small_limit_shared_cache_keeps_full_batch() {
    use crate::analyzer::usages::call_relations::CallTargetOutcomeCache;
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"shared_binding_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target(_: i32) {} pub fn run() { target(1); target(2); target(3); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cache = CallTargetOutcomeCache::for_policy_compilation(
        workspace.analyzer(),
        ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
    )
    .unwrap();
    let query =
        CodeQuery::from_sexp("(limit 1 (language rust (call-bindings (call-shape (call)))))")
            .unwrap();
    for expected in [3, 0] {
        let probe = CallBindingCandidateProbe::default();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace()
                .with_optional_shared_call_target_outcomes(Some(&cache))
                .with_binding_candidate_probe(probe.clone()),
        )
        .result;
        assert_eq!(result.results.len(), 1, "{result:?}");
        assert_eq!(probe.count(), 3);
        assert_eq!(probe.target_lookup_count(), expected);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: a delivered but unretained target batch triggered duplicate fallback resolution"
)]
fn provider_answer_does_not_repeat_unretained_batch() {
    crate::analyzer::usages::call_relations::owner_memo_tests::provider_answer_does_not_repeat_unretained_batch();
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: selected bindings must continue across nonmatching file rows before filling an authored limit"
)]
fn limited_resolved_call_preserves_later_file_rows_and_provenance() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"filtered_files\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub mod a; pub mod b; pub mod c; pub fn target(_: i32) {} pub fn other(_: i32) {}\n",
        )
        .file("src/a.rs", "pub fn earlier() { crate::other(0); }\n")
        .file("src/b.rs", "pub fn first() { crate::target(1); }\n")
        .file("src/c.rs", "pub fn later() { crate::target(2); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let run = |source| {
        let query = CodeQuery::from_sexp(source).unwrap();
        let target = workspace
            .analyzer()
            .get_declarations(&project.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let mut wire = query.to_canonical_json();
        wire["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] = json!({
            "workspace_declaration": target.declaration_id().to_string(), "callable_name": "target",
        });
        let query = CodeQuery::from_json(&wire).unwrap();
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        )
        .result
    };
    let whole = run(
        "(language rust (resolved-call :resolves-to \"target\" :proof exact (call-bindings (call-shape (call)))))",
    );
    let limited = run(
        "(limit 1 (language rust (resolved-call :resolves-to \"target\" :proof exact (call-bindings (call-shape (call))))))",
    );
    assert_eq!(whole.results.len(), 2, "{whole:?}");
    assert_eq!(limited.results.len(), 1, "{limited:?}");
    assert_eq!(
        serde_json::to_value(&limited.results[0]).unwrap(),
        serde_json::to_value(&whole.results[0]).unwrap(),
        "the first later-file row and every provenance step stay in order"
    );
    let CodeQueryResultValue::CallBinding { value } = &limited.results[0].value else {
        panic!("expected call binding")
    };
    assert_eq!(value.path, "src/b.rs");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: authored-limit demand must not bypass full-input split-receipt prefetch"
)]
fn authored_limit_split_receipts_keep_full_input_prefetch() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"binding_receipts\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub mod a; pub mod b; pub fn target(_: i32, _: i32) {}\n",
        )
        .file("src/a.rs", "pub fn run() { crate::target(1, 2); }\n")
        .file(
            "src/b.rs",
            "pub fn later() { crate::target(3, 4); crate::target(5, 6); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_sexp("(limit 1 (language rust (call-bindings (call-shape (call)))))")
            .unwrap();
    let receipts = CallBindingReadReceipts::default();
    let unit = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        SemanticFlowResources::from_workspace_state(
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
        ),
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_call_binding_receipts(receipts.clone()),
    );
    assert!(!unit.rows.is_empty(), "{:?}", unit.diagnostics);
    let (setup, _) = receipts
        .take()
        .expect("split setup and request receipts must be captured");
    let (_, reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
        setup.replay(workspace.analyzer())
    });
    assert!(
        format!("{:?}", reads.keys()).contains("src/b.rs"),
        "the unreached later file must contribute to split setup: {:?}",
        reads.keys()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: an authored limit can be filled by a method receiver and one argument"
)]
fn authored_limit_counts_method_receiver_and_argument() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("Cargo.toml", "[package]\nname = \"method_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
        .file("src/lib.rs", "pub struct S; impl S { pub fn m(&self, _: i32) {} } pub fn run(x: S) { x.m(1); x.m(2); x.m(3); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let probe = CallBindingCandidateProbe::default();
    crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test();
    let query =
        CodeQuery::from_sexp("(limit 1 (language rust (call-bindings (call-shape (call)))))")
            .unwrap();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert_eq!(probe.count(), 3);
    assert_eq!(
        crate::analyzer::usages::call_relations::take_selected_lookup_count_for_test(),
        1,
        "the receiver and argument fill the result and lookahead before the later calls"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: unresolved call bindings must never prove a workspace declaration"
)]
fn unresolved_binding_does_not_prove_workspace_declaration() {
    use crate::analyzer::semantic::SemanticArtifactLeaseSet;
    use brokk_bifrost_rql_api::engine::wrappers::execute_code_query_selector_unit;
    use brokk_bifrost_rql_api::structural::results::SelectorResultValue;
    use brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"binding_proof\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn known(_: i32) {} pub fn run() { known(1); missing_target(2); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let query =
        CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let semantic = SemanticBudget::default();
    let execution = SemanticExecutionBudget::new(usize::MAX);
    let leases = SemanticArtifactLeaseSet::new(usize::MAX);
    let selected = execute_code_query_selector_unit(
        &workspace,
        &flow,
        &query,
        limits,
        CodeQueryRootAllotment::from_execution_limits(&limits),
        None,
        &semantic,
        &execution,
        leases.snapshot(),
        CodeQueryExecutionScope::whole_workspace(),
    );
    let bindings = selected
        .detailed
        .result
        .results
        .iter()
        .filter_map(|row| match &row.value {
            SelectorResultValue::CallBinding { value } => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !bindings.is_empty(),
        "the binding production path must execute"
    );
    let unresolved = bindings
        .iter()
        .filter(|value| !value.has_source_target && value.declared_target_id.is_none())
        .collect::<Vec<_>>();
    assert!(
        !unresolved.is_empty(),
        "the missing callee must produce an unresolved binding: {bindings:?}"
    );
    assert!(
        unresolved
            .iter()
            .all(|value| !value.workspace_declaration_proven),
        "an absent source target cannot prove a workspace declaration: {unresolved:?}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: small authored limits must preserve Python full-file call-target batches"
)]
fn small_limit_python_keeps_full_batch() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "main.py",
            "def f(a=1, b=2):\n    pass\n\ndef run():\n    f()\n    f()\n    missing_call()\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let run = |source: &str| {
        let probe = CallBindingCandidateProbe::default();
        let query = CodeQuery::from_sexp(source).unwrap();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
        )
        .result;
        (result, probe)
    };
    let (whole, _) = run("(language python (call-bindings (call-shape (call))))");
    assert_eq!(whole.results.len(), 5, "{whole:?}");
    assert!(!whole.truncated, "{whole:?}");
    let (limited, probe) = run("(limit 1 (language python (call-bindings (call-shape (call)))))");
    assert_eq!(limited.results.len(), 1, "{limited:?}");
    assert!(limited.truncated, "{limited:?}");
    assert_eq!(
        serde_json::to_value(&limited.results[0]).unwrap(),
        serde_json::to_value(&whole.results[0]).unwrap(),
        "the batched path must preserve the first result and provenance"
    );
    assert_eq!(probe.count(), 3);
    assert_eq!(
        probe.target_lookup_count(),
        0,
        "Python must reuse call_shape's retained full-file batch without scalar lookups"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: mixed-language inputs must preserve full-set call-target prefetch"
)]
fn small_limit_mixed_languages_keep_full_batch() {
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname = \"mixed_binding_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target(_: i32) {} pub fn run() { target(1); target(2); }\n",
        )
        .file("main.py", "def f(a=1, b=2):\n    pass\n\nf()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let probe = CallBindingCandidateProbe::default();
    let query = CodeQuery::from_sexp("(limit 1 (call-bindings (call-shape (call))))").unwrap();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert!(result.truncated, "{result:?}");
    assert_eq!(probe.count(), 3);
    assert_eq!(
        probe.target_lookup_count(),
        2,
        "the mixed batch prefetches both Rust calls and reuses the retained Python batch"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21895: authored limits above the small-page cap must preserve full batched prefetch"
)]
fn large_limit_call_bindings_reuses_full_batch() {
    use crate::analyzer::usages::call_relations::CallTargetOutcomeCache;
    let calls = (0..40).map(|i| format!("target({i});")).collect::<String>();
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"large_binding_limit\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            format!("pub fn target(_: i32) {{}} pub fn run() {{ {calls} }}\n"),
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query =
        CodeQuery::from_sexp("(limit 35 (language rust (call-bindings (call-shape (call)))))")
            .unwrap();

    let probe = CallBindingCandidateProbe::default();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(result.results.len(), 35, "{result:?}");
    assert_eq!(probe.count(), 40);
    assert_eq!(
        probe.target_lookup_count(),
        40,
        "large limits retain full batched prefetch without a shared cache"
    );

    let cache = CallTargetOutcomeCache::for_policy_compilation(
        workspace.analyzer(),
        ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
    )
    .unwrap();
    for expected in [40, 0] {
        let probe = CallBindingCandidateProbe::default();
        let result = execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::whole_workspace()
                .with_optional_shared_call_target_outcomes(Some(&cache))
                .with_binding_candidate_probe(probe.clone()),
        )
        .result;
        assert_eq!(result.results.len(), 35, "{result:?}");
        assert_eq!(probe.count(), 40);
        assert_eq!(probe.target_lookup_count(), expected);
    }
}

mod scalar_window {
    use super::*;
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallBindingCache, CallTargetOutcomeCache, CallTargetScalarSession,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        CallTargetLookupOutcome, DefinitionLookupStatus, test_support as def_test,
    };
    use brokk_bifrost_analysis::analyzer::{IAnalyzer, ProjectFile, Range};
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;

    const SOURCE: &str = concat!(
        "use crate::targets::{A, B, C};\n",
        "pub fn run() {\n",
        "    let mut a = A; a = A; a.alpha();\n",
        "    let mut b = B; b = B; b.beta();\n",
        "    let mut c = C; c = C; c.gamma();\n",
        "}\n",
    );

    const NAMES: [&str; 3] = ["alpha", "beta", "gamma"];

    fn fixture() -> (inline_project::BuiltInlineTestProject, WorkspaceAnalyzer) {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"window\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod a; pub mod b; pub mod targets;\n")
            .file(
                "src/targets.rs",
                concat!(
                    "pub struct A; impl A { pub fn alpha(&self) {} }\n",
                    "pub struct B; impl B { pub fn beta(&self) {} }\n",
                    "pub struct C; impl C { pub fn gamma(&self) {} }\n",
                ),
            )
            .file("src/a.rs", SOURCE)
            .file("src/b.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_resolution_for_test(&workspace);
        (project, workspace)
    }

    fn site(index: usize) -> Range {
        let name = NAMES[index];
        let needle = format!("{name}()");
        let start_byte = SOURCE.find(&needle).unwrap();
        Range {
            start_byte,
            end_byte: start_byte + name.len(),
            start_line: 1,
            end_line: 1,
        }
    }

    fn lookup(
        analyzer: &dyn IAnalyzer,
        cache: &mut CallBindingCache,
        session: &mut CallTargetScalarSession<'_>,
        file: &ProjectFile,
        index: usize,
    ) -> CallTargetLookupOutcome {
        let value = cache
            .resolved_call_target_with_exact_shared_batch_in_session(
                analyzer,
                file,
                site(index),
                None,
                Some(session),
            )
            .unwrap();
        assert_eq!(
            value.outcome.status,
            DefinitionLookupStatus::Resolved,
            "{value:?}"
        );
        value
    }

    fn assert_cold(
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        index: usize,
        actual: (CallTargetLookupOutcome, QueryReadReceipt),
    ) {
        let (value, receipt) = QueryReadReceipt::capture(analyzer, || {
            CallBindingCache::default()
                .resolved_call_target(analyzer, file, site(index), None)
                .unwrap()
        });
        assert_eq!(format!("{:?}", actual.0), format!("{value:?}"));
        let cold_keys: BTreeSet<_> = receipt.captured_keys_for_test().into_iter().collect();
        let actual_keys: BTreeSet<_> = actual.1.captured_keys_for_test().into_iter().collect();
        assert!(!cold_keys.is_empty());
        assert_eq!(actual_keys, cold_keys);
        assert_eq!(actual.1.digest(), receipt.digest());
        assert_eq!(actual.1.channels(), receipt.channels());
        assert_eq!(actual.1.incomplete_reasons(), receipt.incomplete_reasons());
        assert_eq!(actual.1.reuse_verdict(), receipt.reuse_verdict());
    }

    #[test]
    #[hardwon("#22647: a rollback must retire the file preparation window and drop failed sites")]
    fn call_binding_rollback_at_open_and_reuse_retires_the_file_window() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, with_memo_fill_reason_for_test,
        };
        use brokk_bifrost_core::analyzer::store_error::StoreError;

        let (project, workspace) = fixture();
        let analyzer = workspace.analyzer();
        let a = project.file("src/a.rs");
        let b = project.file("src/b.rs");

        // Rollback during window open AND during window reuse after a fresh resolution.
        for fail_on_open in [true, false] {
            let shared = CallTargetOutcomeCache::for_policy_compilation(
                analyzer,
                ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
            )
            .unwrap();
            let mut session = CallTargetScalarSession::new(analyzer);
            let mut cache =
                CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
            let (_, failed) = QueryReadReceipt::capture(analyzer, || {
                if !fail_on_open {
                    lookup(analyzer, &mut cache, &mut session, &a, 0);
                    assert!(session.has_active_window_for_test());
                    assert!(!session.is_retired_for_test());
                }
                let target_index = usize::from(!fail_on_open);
                let reason = QueryReadIncomplete::StoreFailure(StoreError::new("rollback"));
                with_memo_fill_reason_for_test(QueryMemoOwner::CallBinding, reason, || {
                    lookup(analyzer, &mut cache, &mut session, &a, target_index)
                });
                assert!(session.is_retired_for_test());
                assert!(!session.has_active_window_for_test());
                assert!(!cache.has_completed_call_target(&a, site(target_index)));
                session.close_file_window();
                lookup(analyzer, &mut cache, &mut session, &b, 0);
                assert!(session.is_retired_for_test());
                assert!(!session.has_active_window_for_test());
            });
            assert!(
                failed
                    .incomplete_reasons()
                    .iter()
                    .any(|reason| matches!(reason, QueryReadIncomplete::StoreFailure(_)))
            );
            let actual = QueryReadReceipt::capture(analyzer, || {
                lookup(analyzer, &mut cache, &mut session, &a, 2)
            });
            assert!(session.is_retired_for_test());
            assert!(!session.has_active_window_for_test());
            assert_cold(analyzer, &a, 2, actual);
        }
    }

    #[test]
    #[hardwon(
        "#22647: every reached Rust site in a preparation window must preserve warm shared reuse"
    )]
    fn all_reached_sites_publish_and_preserve_warm_shared_reuse() {
        let (project, workspace) = fixture();
        let analyzer = workspace.analyzer();
        let a = project.file("src/a.rs");
        let b = project.file("src/b.rs");
        let shared = CallTargetOutcomeCache::for_policy_compilation(
            analyzer,
            ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
        )
        .unwrap();

        // Pass 1: broad traversal across three distinct targets in one file.
        let probe1 = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut cache1 =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
        cache1.set_target_lookup_probe_for_test(Some(Arc::clone(&probe1)));
        let mut session1 = CallTargetScalarSession::new(analyzer);
        CallTargetScalarSession::take_window_reuses_for_test();
        let parses_before = def_test::preparation_work().0;
        QueryReadReceipt::capture(analyzer, || {
            for index in 0..3 {
                lookup(analyzer, &mut cache1, &mut session1, &a, index);
                assert!(cache1.has_completed_call_target(&a, site(index)));
            }
            assert!(session1.has_active_window_for_test());
            session1.close_file_window();
            assert!(!session1.has_active_window_for_test());
            lookup(analyzer, &mut cache1, &mut session1, &b, 0);
            assert!(cache1.has_completed_call_target(&b, site(0)));
        });
        assert_eq!(probe1.load(std::sync::atomic::Ordering::Relaxed), 4);
        assert_eq!(CallTargetScalarSession::take_window_reuses_for_test(), 2);
        assert_eq!(def_test::preparation_work().0 - parses_before, 2);

        // Warm passes (identical, reversed, and site-2-alone) with fresh local
        // caches and the same shared cache must do zero lookups and zero parses,
        // and each site's replayed receipt must match an independent cold lookup.
        for order in [vec![0, 1, 2], vec![2, 1, 0], vec![1]] {
            let probe = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let mut warm =
                CallBindingCache::default().with_shared_call_target_outcomes(Some(shared.clone()));
            warm.set_target_lookup_probe_for_test(Some(Arc::clone(&probe)));
            let mut warm_session = CallTargetScalarSession::new(analyzer);
            let parses_start = def_test::preparation_work().0;
            let mut actuals = Vec::with_capacity(order.len());
            for index in order {
                let actual = QueryReadReceipt::capture(analyzer, || {
                    lookup(analyzer, &mut warm, &mut warm_session, &a, index)
                });
                actuals.push((index, actual));
            }
            assert_eq!(probe.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert_eq!(def_test::preparation_work().0 - parses_start, 0);
            assert!(!warm_session.has_active_window_for_test());
            for (index, actual) in actuals {
                assert_cold(analyzer, &a, index, actual);
            }
        }

        // Tiny optional budget refuses shared publication without breaking
        // single-parse window reuse or local duplicate hits.
        let tiny_budget = ExecutionMemoryBudget::new(1, None);
        let tiny_shared =
            CallTargetOutcomeCache::for_policy_compilation(analyzer, Arc::clone(&tiny_budget))
                .unwrap();
        let tiny_probe = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut tiny_cache =
            CallBindingCache::default().with_shared_call_target_outcomes(Some(tiny_shared));
        tiny_cache.set_target_lookup_probe_for_test(Some(Arc::clone(&tiny_probe)));
        let mut tiny_session = CallTargetScalarSession::new(analyzer);
        let parses_tiny = def_test::preparation_work().0;
        QueryReadReceipt::capture(analyzer, || {
            for index in 0..3 {
                lookup(analyzer, &mut tiny_cache, &mut tiny_session, &a, index);
            }
            for index in 0..3 {
                lookup(analyzer, &mut tiny_cache, &mut tiny_session, &a, index);
            }
        });
        assert_eq!(tiny_probe.load(std::sync::atomic::Ordering::Relaxed), 3);
        assert_eq!(def_test::preparation_work().0 - parses_tiny, 1);
        assert_eq!(tiny_budget.local_live_bytes(), 0);
    }

    #[test]
    #[hardwon("#22647: a refused call-binding fill must not publish to shared cache")]
    fn refused_window_fill_publishes_no_shared_site() {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, with_memo_fill_refusal_for_test,
        };

        let (project, workspace) = fixture();
        let analyzer = workspace.analyzer();
        let a = project.file("src/a.rs");
        let budget = ExecutionMemoryBudget::new(16 * 1024 * 1024, None);
        let shared =
            CallTargetOutcomeCache::for_policy_compilation(analyzer, Arc::clone(&budget)).unwrap();
        let mut cache = CallBindingCache::default().with_shared_call_target_outcomes(Some(shared));
        let mut session = CallTargetScalarSession::new(analyzer);
        QueryReadReceipt::capture(analyzer, || {
            with_memo_fill_refusal_for_test(QueryMemoOwner::CallBinding, || {
                lookup(analyzer, &mut cache, &mut session, &a, 0);
            });
        });
        assert_eq!(budget.local_live_bytes(), 0);
        assert!(cache.has_completed_call_target(&a, site(0)));
    }

    #[test]
    #[hardwon("#22647: request and capture changes reopen with cold-equivalent receipts")]
    fn request_and_capture_changes_reopen_with_cold_receipts() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;

        let (project, workspace) = fixture();
        let analyzer = workspace.analyzer();
        let file = project.file("src/a.rs");
        let mut session = CallTargetScalarSession::new(analyzer);
        let mut cache = CallBindingCache::default();
        {
            let _request = AnalyzerQueryScope::new(analyzer);
            assert!(analyzer.current_thread_read_ledger().is_none());
            lookup(analyzer, &mut cache, &mut session, &file, 0);
            assert!(session.has_active_window_for_test());
            for index in [1, 2] {
                let actual = QueryReadReceipt::capture(analyzer, || {
                    lookup(analyzer, &mut cache, &mut session, &file, index)
                });
                assert!(cache.has_completed_call_target(&file, site(index)));
                assert!(session.has_active_window_for_test());
                assert_cold(analyzer, &file, index, actual);
            }
            cache = CallBindingCache::default();
            lookup(analyzer, &mut cache, &mut session, &file, 0);
            assert!(cache.has_completed_call_target(&file, site(0)));
        }
        // Bare lookups each open a fresh outer request, even without a ledger.
        for index in [1, 2] {
            lookup(analyzer, &mut cache, &mut session, &file, index);
            assert!(cache.has_completed_call_target(&file, site(index)));
        }
    }

    #[test]
    #[hardwon("#22647: split Rust refinement must preserve reached rows and stop boundaries")]
    fn call_shape_and_bindings_match_with_split_and_isolated_receipts() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shape\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                concat!(
                    "pub struct S; impl S { pub fn m(&self, _: i32) {} ",
                    "pub fn n(&self, _: i32) {} }\n",
                    "pub fn run() { let mut x = S; x = S; x.m(1); x.m(2); x.m(3); x.n(4); }\n",
                ),
            )
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_resolution_for_test(&workspace);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        // The isolated scope requires exactly one syntax candidate.
        for (name, sites) in [("m", 3), ("n", 1)] {
            let shape = format!("(call-shape (call :callee (name \"{name}\")))");
            for bindings in [false, true] {
                let step = if bindings {
                    format!("(call-bindings {shape})")
                } else {
                    shape.clone()
                };
                let source = format!("(language rust {step})");
                for (query, cap, token) in [
                    (source.clone(), usize::MAX, None),
                    (format!("(limit 1 {source})"), usize::MAX, None),
                    (source.clone(), sites, None),
                    (source.clone(), usize::MAX, Some(&cancelled)),
                ] {
                    let query = CodeQuery::from_sexp(&query).unwrap();
                    let run = |scope| {
                        let result = {
                            execute_code_query_detailed_eager_index_workspace_in_scope(
                                &workspace,
                                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                                &query,
                                CodeQueryExecutionLimits {
                                    max_pipeline_rows: cap,
                                    ..CodeQueryExecutionLimits::default()
                                },
                                token,
                                scope,
                            )
                            .result
                        };
                        if token.is_some() {
                            assert!(result.results.is_empty() && !result.diagnostics.is_empty());
                        } else if cap == sites {
                            assert!(result.truncated, "{result:?}");
                        } else {
                            assert!(!result.results.is_empty(), "{result:?}");
                        }
                        (
                            format!("{:?}", result.results),
                            format!("{:?}", result.diagnostics),
                            format!("{:?}", result.completion()),
                            result.truncated,
                        )
                    };
                    let scope = CodeQueryExecutionScope::whole_workspace;
                    let baseline = run(scope());
                    let unsplit_reuses = CallTargetScalarSession::take_window_reuses_for_test();
                    if token.is_none() && cap != sites && query.limit != 1 {
                        assert_eq!(unsplit_reuses, sites - 1);
                    }
                    let split = CallBindingReadReceipts::default();
                    assert_eq!(
                        run(scope().with_call_binding_receipts(split.clone())),
                        baseline
                    );
                    let reuses = CallTargetScalarSession::take_window_reuses_for_test();
                    if token.is_none() && cap != sites && query.limit != 1 {
                        assert_eq!(reuses, sites - 1);
                    }
                    if bindings && token.is_none() && cap != sites {
                        assert!(split.take().is_some());
                    }
                    if sites == 1 {
                        let isolated = CallBindingReadReceipts::default();
                        let result =
                            run(scope().with_isolated_call_binding_receipts(isolated.clone()));
                        assert_eq!(result, baseline);
                        if bindings && token.is_none() && cap != sites {
                            assert!(isolated.take_isolated().is_some());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn pipeline_unsplit_rust_methods_parse_once_and_reuse_shared_cache() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"pipe_warm\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub mod a; pub mod targets;\n")
            .file(
                "src/targets.rs",
                concat!(
                    "pub struct A; impl A { pub fn alpha(&self) {} }\n",
                    "pub struct B; impl B { pub fn beta(&self) {} }\n",
                    "pub struct C; impl C { pub fn gamma(&self) {} }\n",
                ),
            )
            .file("src/a.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_resolution_for_test(&workspace);
        let shared = CallTargetOutcomeCache::for_policy_compilation(
            workspace.analyzer(),
            ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
        )
        .unwrap();

        let run_query = |shared: &CallTargetOutcomeCache, sexp: &str| {
            let query = CodeQuery::from_sexp(sexp).unwrap();
            let probe = CallBindingCandidateProbe::default();
            CallTargetScalarSession::take_window_reuses_for_test();
            let work_before = def_test::preparation_work();
            let result = execute_code_query_detailed_eager_index_workspace_in_scope(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace()
                    .with_optional_shared_call_target_outcomes(Some(shared))
                    .with_binding_candidate_probe(probe.clone()),
            )
            .result;
            let work_after = def_test::preparation_work();
            (
                result,
                probe.target_lookup_count(),
                work_after.0 - work_before.0,
                work_after.2 - work_before.2,
                CallTargetScalarSession::take_window_reuses_for_test(),
            )
        };

        // CallShape alone parses the file once across three reached Rust method
        // sites; repeat and subset queries hit the shared cache with zero parses.
        let shape_broad = "(language rust (call-shape (call)))";
        let (first, lookups, parses, preps, reuses) = run_query(&shared, shape_broad);
        assert_eq!(first.results.len(), 3, "{first:?}");
        assert_eq!(lookups, 3);
        assert_eq!(
            parses, 1,
            "one parse across three reached Rust method sites"
        );
        assert_eq!(preps, 1);
        assert_eq!(reuses, 2);

        let (repeat, lookups, parses, preps, reuses) = run_query(&shared, shape_broad);
        assert_eq!(repeat.results.len(), 3, "{repeat:?}");
        assert_eq!(lookups, 0);
        assert_eq!(parses, 0);
        assert_eq!(preps, 0);
        assert_eq!(reuses, 0);

        let shape_subset = "(language rust (call-shape (call :callee (name \"beta\"))))";
        let (sub, lookups, parses, preps, reuses) = run_query(&shared, shape_subset);
        assert_eq!(sub.results.len(), 1, "{sub:?}");
        assert_eq!(lookups, 0);
        assert_eq!(parses, 0);
        assert_eq!(preps, 0);
        assert_eq!(reuses, 0);

        // CallBindings over CallShape prepares once in CallShape, resolves each
        // reached site once, and reuses every published site on repeat and
        // subset queries.
        let shared_bindings = CallTargetOutcomeCache::for_policy_compilation(
            workspace.analyzer(),
            ExecutionMemoryBudget::new(16 * 1024 * 1024, None),
        )
        .unwrap();
        let broad = "(language rust (call-bindings (call-shape (call))))";
        let (first, lookups, _, preps_first, reuses) = run_query(&shared_bindings, broad);
        assert_eq!(first.results.len(), 3, "{first:?}");
        assert_eq!(lookups, 3);
        assert_eq!(reuses, 2);

        let (repeat, lookups, _, preps_repeat, reuses) = run_query(&shared_bindings, broad);
        assert_eq!(repeat.results.len(), 3, "{repeat:?}");
        assert_eq!(lookups, 0);
        assert_eq!(preps_first - preps_repeat, 1);
        assert_eq!(reuses, 0);

        let subset = "(language rust (call-bindings (call-shape (call :callee (name \"beta\")))))";
        let (sub, lookups, _, _, reuses) = run_query(&shared_bindings, subset);
        assert_eq!(sub.results.len(), 1, "{sub:?}");
        assert_eq!(lookups, 0);
        assert_eq!(reuses, 0);
    }
}

#[test]
fn unsplit_call_shape_window_and_missing_bindings_resolve_each_site_once() {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallTargetScalarSession;

    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"mixed_window\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub struct S; impl S { pub fn m(&self) {} } pub fn f(_: i32) {}\n\
             pub fn run() { let mut x = S; x = S; x.m(); x.m(); f(1); f(2); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let probe = CallBindingCandidateProbe::default();
    let query =
        CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
    CallTargetScalarSession::take_window_reuses_for_test();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::whole_workspace().with_binding_candidate_probe(probe.clone()),
    )
    .result;
    assert_eq!(result.results.len(), 4, "{result:?}");
    assert_eq!(probe.count(), 4);
    assert_eq!(
        probe.target_lookup_count(),
        4,
        "two CallShape method sites plus two CallBindings remainder sites: {result:?}"
    );
    assert_eq!(CallTargetScalarSession::take_window_reuses_for_test(), 1);
}
