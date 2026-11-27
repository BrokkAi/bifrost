use super::*;
use crate::inline_project::InlineTestProject;
use crate::units::{
    IncrementalBaseState, PersistedPolicyUnitStore, PolicyUnitStore, UnitSnapshots,
    WorkspaceUnitInputs, workspace_snapshot,
};
use brokk_bifrost_analysis::analyzer::ChangedFacts;
use brokk_bifrost_analysis::{AnalyzerConfig, FilesystemProject};
use brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Mutex;

#[test]
#[hardwon("#15244: a stored unit's small output concealed its larger execution byte peak")]
fn stored_query_unit_recomputes_under_lower_byte_grant() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def target():\n    pass\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let file = fixture.file("app.py");
    let registry = crate::test_support::registry_with_policy(
        "test:byte-replay",
        r#"(policy :id "test.byte-replay" :name "Byte replay" :message "Byte replay"
            :severity warning :analysis (analysis :type match
              :selector (rql (language python (function)))))"#,
        "byte replay",
    );
    let policy = registry.policies().next().unwrap();
    let query = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python"], "match": {"kind": "function"},
    }))
    .unwrap();
    let changed = ChangedFacts::between(&workspace, &workspace);
    let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let key = inputs.unit_key(
        policy,
        UnitPartition::Seed {
            language: Language::Python,
            rel_path: "app.py".into(),
            blob: changed.head_blob(Language::Python, "app.py").unwrap(),
        },
    );
    let budget = PolicyBudget::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run_query = |seed: &ProjectFile, limits, memory_budget| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files)
                .with_execution_memory_budget(memory_budget),
        )
    };
    const PEAK_BYTES: usize = 1024 * 1024;
    let mut stored = run_query(
        &file,
        budget.query_limits(),
        ExecutionMemoryBudget::unlimited(),
    );
    assert_eq!(stored.rows.len(), 1);
    assert!(check_exhaustive_rows(&stored).is_ok());
    let row_bytes = estimated_unit_row_bytes(&stored.rows[0]);
    let warm_budget = ExecutionMemoryBudget::new(row_bytes, None);
    let _previous_unit = warm_budget.try_reserve(1).unwrap();
    let tight = run_query(&file, budget.query_limits(), warm_budget);
    assert_ne!(
        tight.completion,
        brokk_bifrost_rql::CodeQueryCompletion::Complete
    );
    assert!(tight.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == brokk_bifrost_rql::CodeQueryDiagnosticCode::PipelineBudgetExhausted
    }));
    stored.budgeted_work.peak_tracked_bytes = PEAK_BYTES;
    stored.memory_reservation = None;
    let mut persisted = PersistedPolicyUnitStore::new(Arc::clone(workspace.store().unwrap()));
    let unit = PolicyUnit::new(
        key.clone(),
        analyzer.selected_parse_variant(&file),
        PolicyUnitProduct::Rows(stored),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    );
    persisted.publish(unit);
    assert_eq!(persisted.flush().unwrap(), 1);
    drop(persisted);
    let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
        workspace.store().unwrap(),
    )));
    let context = PolicyIncrementalContext::new(
        &store,
        &workspace,
        &changed,
        inputs,
        IncrementalBaseState::Evaluated,
        UnitSnapshots {
            base: snapshot,
            head: snapshot,
        },
    );

    let row_key = crate::units::row_key(&key);
    let sqlite = workspace.store().unwrap();
    let current = sqlite
        .policy_units_for_keys(std::slice::from_ref(&row_key))
        .unwrap()
        .pop()
        .flatten()
        .unwrap();
    assert_eq!(current.peak_tracked_bytes, Some(PEAK_BYTES as u64));

    let mut mismatched = current.clone();
    mismatched.seed_parse_variant = analyzer.selected_parse_variant(&file);
    mismatched.peak_tracked_bytes = Some(PEAK_BYTES as u64 + 1);
    sqlite.publish_policy_units(vec![mismatched]).unwrap();
    let mut reader = PersistedPolicyUnitStore::new(Arc::clone(sqlite));
    reader
        .prefetch(std::slice::from_ref(&key), &budget, None)
        .unwrap();
    assert!(
        reader
            .load(&key, &budget, &ExecutionMemoryBudget::unlimited(), None)
            .unwrap()
            .is_none(),
        "the JSON peak must agree with the indexed peak"
    );
    drop(reader);

    // This is the row left by the nullable migration. Its JSON is valid SQL
    // data but would be rejected by the typed rows decoder.
    let mut legacy = current.clone();
    legacy.seed_parse_variant = analyzer.selected_parse_variant(&file);
    legacy.peak_tracked_bytes = None;
    legacy.product = "{}".into();
    sqlite.publish_policy_units(vec![legacy]).unwrap();
    let execute = UnitQueryExecution {
        memory_budget: ExecutionMemoryBudget::unlimited(),
        flow_state: (&flow).into(),
        analyzer,
        workspace: Some(&workspace),
        cancellation: None,
        limits: budget.query_limits(),
        depth_opt_in: false,
        workspace_files: &files,
        subject_batch: None,
        guard_identity: None,
    };
    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
    let mut attempt = UnitAttempt::default();
    let rebuilt = sliced_query_units(
        policy,
        &query,
        &mut reuse,
        &execute,
        SeedPartition::seed,
        &mut attempt,
    )
    .unwrap();
    assert_eq!(attempt.recomputed, 1);
    assert_eq!(attempt.reused, 0);
    reuse.commit_attempt_units(&attempt, rebuilt.keys);
    assert_eq!(store.lock().unwrap().flush().unwrap(), 1);
    let rebuilt = sqlite
        .policy_units_for_keys(std::slice::from_ref(&row_key))
        .unwrap()
        .pop()
        .flatten()
        .unwrap();
    assert!(rebuilt.peak_tracked_bytes.is_some_and(|peak| peak > 0));

    let mut sentinel = rebuilt;
    sentinel.seed_parse_variant = analyzer.selected_parse_variant(&file);
    sentinel.product = "{}".into();
    sqlite.publish_policy_units(vec![sentinel]).unwrap();
    let mut reader = PersistedPolicyUnitStore::new(Arc::clone(sqlite));
    reader
        .prefetch(std::slice::from_ref(&key), &budget, None)
        .unwrap();
    assert!(
        reader
            .load(&key, &budget, &ExecutionMemoryBudget::unlimited(), None)
            .is_err()
    );
    assert!(
        reader
            .load(&key, &budget, &ExecutionMemoryBudget::new(1, None), None)
            .unwrap()
            .is_none(),
        "the same corrupt JSON is refused before typed decode"
    );

    let mut current = current;
    current.seed_parse_variant = analyzer.selected_parse_variant(&file);
    sqlite.publish_policy_units(vec![current]).unwrap();

    for (query_cap, local_cap, request_cap, baseline) in [
        (PEAK_BYTES / 2, PEAK_BYTES, PEAK_BYTES, 0),
        (PEAK_BYTES, PEAK_BYTES / 2, PEAK_BYTES, 0),
        (PEAK_BYTES, PEAK_BYTES, PEAK_BYTES / 2, 0),
        (PEAK_BYTES, PEAK_BYTES, PEAK_BYTES, 0),
        (2 * PEAK_BYTES, PEAK_BYTES, 2 * PEAK_BYTES, 1),
        (PEAK_BYTES, 2 * PEAK_BYTES, 2 * PEAK_BYTES, 1),
        (2 * PEAK_BYTES, PEAK_BYTES + 1, 2 * PEAK_BYTES, 1),
    ] {
        let fits = PEAK_BYTES + baseline <= query_cap.min(local_cap) && PEAK_BYTES <= request_cap;
        let memory_budget =
            ExecutionMemoryBudget::new(local_cap, Some(RequestMemoryBudget::new(request_cap)));
        let _resident = memory_budget.try_reserve(baseline).unwrap();
        let execution = UnitQueryExecution {
            memory_budget: Arc::clone(&memory_budget),
            analyzer,
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits: CodeQueryExecutionLimits {
                max_pipeline_bytes: query_cap,
                ..budget.query_limits()
            },
            depth_opt_in: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        let slice = FileQuerySlice {
            require_seed_path: false,
            crossed_seed: std::cell::Cell::new(false),
            query: &query,
            execution: &execution,
            execute: |(seed, allowance): (&ProjectFile, CodeQueryExecutionLimits)| {
                run_query(seed, allowance, Arc::clone(&memory_budget))
            },
        };
        let replay_budget = PolicyBudget::builder()
            .with_query_limits(execution.limits)
            .unwrap()
            .build()
            .unwrap();
        let mut reuse = UnitReuse::new(policy, &context, &replay_budget, &flow)
            .with_memory_budget(memory_budget.clone());
        reuse
            .prefetch(
                std::slice::from_ref(&key),
                Some(brokk_bifrost_rql::structural::unit_plan_node_count(&query)),
            )
            .unwrap();
        if let Some(product) = reuse.published(&key).unwrap() {
            let decoded = slice
                .decode(&&file, product, &[])
                .expect("admitted stored unit");
            assert!(fits);
            assert_eq!(decoded.budgeted_work.peak_tracked_bytes, PEAK_BYTES);
            assert!(slice.fits(&Default::default(), &decoded));
        } else {
            assert!(!fits);
        }
        assert_eq!(memory_budget.local_live_bytes(), baseline);

        let mut attempt = UnitAttempt::default();
        let result = evaluate_reusable_slice(
            &slice,
            [(&file, &key)],
            &mut reuse,
            &mut attempt,
            analyzer,
            None,
        )
        .unwrap();
        assert_eq!(attempt.recomputed, u64::from(!fits));
        assert_eq!(attempt.reused, u64::from(fits));
        assert_eq!(result.budgeted_work.peak_tracked_bytes == PEAK_BYTES, fits);
        assert_eq!(result.items.len(), 1);
        assert_eq!(
            result.completion(),
            brokk_bifrost_rql::CodeQueryCompletion::Complete
        );
    }
}

#[test]
#[hardwon("#15244: hydrated prefix replay omitted its live operands and recorded execution peak")]
fn decoded_set_prefix_charges_operands_and_rejects_lower_peak_grant() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def target():\n    pass\n")
        .build();
    let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let file = &files[0];
    let query = CodeQuery::from_sexp(
        "(intersect (language python (function)) (language python (function)))",
    )
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = ExecutionMemoryBudget::unlimited();
    let mut execution = UnitQueryExecution {
        memory_budget: budget.clone(),
        analyzer,
        flow_state: (&flow).into(),
        workspace: Some(&workspace),
        cancellation: None,
        limits: CodeQueryExecutionLimits::default(),
        depth_opt_in: false,
        workspace_files: &files,
        subject_batch: None,
        guard_identity: None,
    };
    let slice = IntersectPrefixSlice {
        query: &query,
        execution: &execution,
        seeds: &files,
    };
    let prefix = slice.prefix(file, execution.limits).unwrap();
    assert_eq!(prefix.operand_row_counts().sum::<usize>(), 2);
    assert!(budget.local_live_bytes() > 0);
    let peak = prefix.budgeted_work.peak_tracked_bytes;
    let product = slice.encode(&prefix);
    let reads = prefix.reads.clone();
    drop(prefix);
    assert_eq!(budget.local_live_bytes(), 0);
    let Ok(decoded) = slice.decode(file, product.clone(), &reads) else {
        panic!("the recorded peak fits");
    };
    let decoded_bytes = budget.local_live_bytes();
    assert!(decoded_bytes > 0);
    let result = slice.suffix(vec![decoded], 0);
    assert_eq!(result.items.len(), 1, "{:?}", result.diagnostics);
    drop(result);
    assert_eq!(budget.local_live_bytes(), 0);

    execution.limits.max_pipeline_bytes = peak - 1;
    let slice = IntersectPrefixSlice {
        query: &query,
        execution: &execution,
        seeds: &files,
    };
    assert!(matches!(
        slice.decode(file, product.clone(), &reads),
        Err(UnitDecodeError::GrantRefused)
    ));
    assert_eq!(budget.local_live_bytes(), 0);

    execution.limits.max_pipeline_bytes = peak;
    execution.memory_budget = ExecutionMemoryBudget::new(peak, None);
    let mut blocker = execution
        .memory_budget
        .try_reserve(peak - decoded_bytes + 1)
        .unwrap();
    let slice = IntersectPrefixSlice {
        query: &query,
        execution: &execution,
        seeds: &files,
    };
    assert!(matches!(
        slice.decode(file, product, &reads),
        Err(UnitDecodeError::GrantRefused)
    ));
    assert_eq!(execution.memory_budget.local_live_bytes(), blocker.bytes());
    blocker.release_all();
    assert_eq!(execution.memory_budget.local_live_bytes(), 0);
}

#[test]
#[hardwon(
    "#15244: the policy merge admitted inherited provenance and identity payloads after its byte limit"
)]
fn sliced_policy_merge_reserves_full_rows_before_admission() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "def first():\n    pass\n\ndef second():\n    pass\n",
        )
        .build();
    let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let query = CodeQuery::from_sexp("(enclosing-decl (language python (function)))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut unit = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert_eq!(unit.rows.len(), 2);
    let first_bytes = estimated_unit_row_bytes(&unit.rows[0]);
    let second_bytes = estimated_unit_row_bytes(&unit.rows[1]);
    assert!(!unit.rows[1].evidence.provenance.is_empty());
    // Model a fully materialized source with no movable reservation so the
    // merge itself has to admit each of the two owned row payloads.
    unit.memory_reservation = None;
    let budget = ExecutionMemoryBudget::new(first_bytes + second_bytes - 1, None);
    let execution = UnitQueryExecution {
        memory_budget: budget.clone(),
        analyzer,
        flow_state: (&flow).into(),
        workspace: Some(&workspace),
        cancellation: None,
        limits: CodeQueryExecutionLimits::default(),
        depth_opt_in: false,
        workspace_files: &files,
        subject_batch: None,
        guard_identity: None,
    };
    let slice = FileQuerySlice {
        require_seed_path: false,
        crossed_seed: std::cell::Cell::new(false),
        query: &query,
        execution: &execution,
        execute: |_: (&ProjectFile, CodeQueryExecutionLimits)| unreachable!(),
    };
    let result = slice.merge([unit]);
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.evidence.len(), 1);
    assert!(result.truncated);
    assert_eq!(
        result.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
    );
    assert!(result.diagnostics.iter().any(|d| d.code
        == brokk_bifrost_rql::structural::CodeQueryDiagnosticCode::PipelineBudgetExhausted));
    assert_eq!(budget.local_peak_bytes(), first_bytes);
    assert_eq!(budget.local_live_bytes(), first_bytes);
    drop(result);
    assert_eq!(budget.local_live_bytes(), 0);
}

#[test]
#[hardwon("#15244: replay ignored live local bytes when checking the smaller request grant")]
fn replay_peak_and_live_rows_must_fit_shared_request_capacity() {
    let memory_budget = ExecutionMemoryBudget::new(200, Some(RequestMemoryBudget::new(100)));
    let _live = memory_budget.try_reserve(40).unwrap();
    assert!(unit_byte_grant_fits(&memory_budget, 200, 60));
    assert!(!unit_byte_grant_fits(&memory_budget, 200, 80));
}

#[test]
#[hardwon("#15244: staging a publication cloned live unit rows without charging their copy")]
fn staged_row_copy_is_charged_or_skipped_without_cutting_results() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def target():\n    pass\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let file = &files[0];
    let registry = crate::test_support::registry_with_policy(
        "test:staged-rows",
        r#"(policy :id "test.staged-rows" :name "Staged rows" :message "Staged rows"
            :severity warning :analysis (analysis :type match
              :selector (rql (language python (function)))))"#,
        "staged rows",
    );
    let policy = registry.policies().next().unwrap();
    let query = CodeQuery::from_sexp("(language python (function))").unwrap();
    let changed = ChangedFacts::between(&workspace, &workspace);
    let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let key = inputs.unit_key(
        policy,
        UnitPartition::Seed {
            language: Language::Python,
            rel_path: "app.py".into(),
            blob: changed.head_blob(Language::Python, "app.py").unwrap(),
        },
    );
    let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
        workspace.store().unwrap(),
    )));
    let context = PolicyIncrementalContext::new(
        &store,
        &workspace,
        &changed,
        inputs,
        IncrementalBaseState::Evaluated,
        UnitSnapshots {
            base: snapshot,
            head: snapshot,
        },
    );
    let budget = PolicyBudget::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let prefix = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        budget.query_limits(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), &files),
    );
    assert_eq!(prefix.rows.len(), 1);
    assert!(check_exhaustive_rows(&prefix).is_ok());
    let bytes = estimated_unit_row_bytes(&prefix.clone().rows[0]);

    for (cap, stages) in [(2 * bytes - 1, false), (2 * bytes, true)] {
        let memory_budget = ExecutionMemoryBudget::new(cap, None);
        let execution = UnitQueryExecution {
            memory_budget: Arc::clone(&memory_budget),
            analyzer,
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits: budget.query_limits(),
            depth_opt_in: false,
            workspace_files: &files,
            subject_batch: None,
            guard_identity: None,
        };
        let slice = FileQuerySlice {
            require_seed_path: false,
            crossed_seed: std::cell::Cell::new(false),
            query: &query,
            execution: &execution,
            execute: |_: (&ProjectFile, CodeQueryExecutionLimits)| prefix.clone(),
        };
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        reuse.prefetch(std::slice::from_ref(&key), None).unwrap();
        let mut attempt = UnitAttempt::default();
        let merged = evaluate_reusable_slice(
            &slice,
            [(file, &key)],
            &mut reuse,
            &mut attempt,
            analyzer,
            None,
        )
        .unwrap();
        assert_eq!(merged.items.len(), 1);
        assert_eq!(
            merged.completion(),
            brokk_bifrost_rql::CodeQueryCompletion::Complete
        );
        assert_eq!(attempt.all_recomputed_published(), stages);
        let staged = reuse.take_staged();
        assert_eq!(staged.get(&key).is_some(), stages);
        assert_eq!(
            memory_budget.local_live_bytes(),
            bytes + usize::from(stages) * bytes
        );
        drop(merged);
        assert_eq!(
            memory_budget.local_live_bytes(),
            usize::from(stages) * bytes
        );
        drop(staged);
        assert_eq!(memory_budget.local_live_bytes(), 0);
    }
}
