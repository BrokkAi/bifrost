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
