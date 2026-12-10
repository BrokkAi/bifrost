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

/// Transient backing (#18422) the unit merge admits for the source rows vector
/// and the destination raw vector: one `UnitRow` slot per source-capacity slot
/// plus the raw vector's 4-slot-minimum doubling growth.
fn merge_backing_bytes<'a>(units: impl IntoIterator<Item = &'a UnitExecutionResult>) -> usize {
    let mut source_slots = 0usize;
    let mut rows = 0usize;
    for unit in units {
        source_slots += unit.rows.capacity();
        rows += unit.rows.len();
    }
    let raw_slots = if rows == 0 {
        0
    } else {
        rows.next_power_of_two().max(4)
    };
    (source_slots + raw_slots)
        * std::mem::size_of::<brokk_bifrost_rql_api::structural::search::unit_rows::UnitRow>()
}

#[test]
fn unprojected_site_values_survive_persisted_policy_unit_replay() {
    use brokk_bifrost_rql_api::structural::results::{
        CodeQueryRowFieldUnknownReason, CodeQueryRowScalarRef, SiteConstantRef,
        SiteValueUnknownReason,
    };
    fn assert_site_values(rows: &UnitExecutionResult) {
        let mut known = 0;
        let mut unknown = 0;
        for row in &rows.rows {
            assert!(
                row.item.projected_field_names.is_empty(),
                "native unprojected schema"
            );
            match row.item.field("site.value") {
                Ok(Some(CodeQueryRowScalarRef::SiteValue(SiteConstantRef::Str("known")))) => {
                    known += 1;
                }
                Err(error)
                    if matches!(error.unknown_reason(),
                    Some(CodeQueryRowFieldUnknownReason::SiteValue(reason))
                        if matches!(*reason, SiteValueUnknownReason::NotConstant)) =>
                {
                    unknown += 1;
                }
                other => panic!("unexpected unprojected site value: {other:?}"),
            }
        }
        assert_eq!((known, unknown), (1, 1));
    }

    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def sink(value):\n    return value\ndef run(value):\n    sink(\"known\")\n    sink(value)\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let query = CodeQuery::from_sexp("(call-arguments (call-argument-groups (call-shape (language python (call :callee (name \"sink\"))))))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = PolicyBudget::default();
    let mut rows = execute_code_query_unit_only_in_scope(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        budget.query_limits(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert_eq!(rows.rows.len(), 2, "{rows:#?}");
    assert_site_values(&rows);
    let row_node_count = rows.budgeted_work.step_outputs.as_ref().map(Vec::len);
    rows.memory_reservation = None;
    let registry = crate::test_support::registry_with_policy(
        "test:site-value-replay",
        r#"(policy :id "test.site-value-replay" :name "Site" :message "Site"
            :severity warning :analysis (analysis :type match
              :selector (rql (language python (function)))))"#,
        "site value replay",
    );
    let policy = registry.policies().next().unwrap();
    let key =
        WorkspaceUnitInputs::of(&workspace, None, None).unit_key(policy, UnitPartition::Whole);
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let sqlite = Arc::clone(workspace.store().unwrap());
    let mut writer = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
    writer.publish(PolicyUnit::new(
        key.clone(),
        None,
        PolicyUnitProduct::Rows(rows),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    ));
    assert_eq!(writer.flush().unwrap(), 1);
    drop(writer);
    let mut reader = PersistedPolicyUnitStore::new(sqlite);
    reader
        .prefetch(std::slice::from_ref(&key), &budget, row_node_count)
        .unwrap();
    let loaded = reader
        .load(
            &key,
            &budget,
            &ExecutionMemoryBudget::unlimited(),
            row_node_count,
        )
        .unwrap()
        .expect("persisted policy unit");
    let (product, _) = loaded.into_product_and_reads();
    assert_site_values(&product.into_rows().expect("row product"));
}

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
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
    );
    assert!(tight.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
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
    let current = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(sqlite.as_ref())
        .policy_units_for_keys(std::slice::from_ref(&row_key))
        .unwrap()
        .pop()
        .flatten()
        .unwrap();
    assert_eq!(current.peak_tracked_bytes, Some(PEAK_BYTES as u64));

    // JSONB stores file attribution as a structured array and returns it
    // through the same row-product replay used by the evaluator.
    let file_receipt = brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
        brokk_bifrost_rql_api::structural::results::GapAttribution::Files(
            brokk_bifrost_rql_api::structural::results::NonEmptyPaths::new(
                [
                    brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new(
                        "app.py",
                    )
                    .unwrap(),
                ]
                .into_iter()
                .collect(),
            ),
        ),
    );
    let mut attributed = current.clone();
    attributed.seed_parse_variant = analyzer.selected_parse_variant(&file);
    let mut attributed_json: serde_json::Value = serde_json::from_str(&attributed.product).unwrap();
    attributed_json["gap_receipt"] = serde_json::to_value(&file_receipt).unwrap();
    attributed_json["completion"] = serde_json::to_value(
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Incomplete {
            codes: vec![brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
        }
    ).unwrap();
    attributed.product = serde_json::to_string(&attributed_json).unwrap();
    sqlite.publish_policy_units(vec![attributed]).unwrap();
    let mut attributed_reader = PersistedPolicyUnitStore::new(Arc::clone(sqlite));
    let row_nodes =
        Some(brokk_bifrost_rql_api::structural::search::unit_results::unit_plan_node_count(&query));
    attributed_reader
        .prefetch(std::slice::from_ref(&key), &budget, row_nodes)
        .unwrap();
    let replayed = attributed_reader
        .load(
            &key,
            &budget,
            &ExecutionMemoryBudget::unlimited(),
            row_nodes,
        )
        .unwrap()
        .unwrap()
        .product()
        .clone()
        .into_rows()
        .unwrap();
    assert_eq!(replayed.gap_receipt, file_receipt);
    drop(attributed_reader);

    // A raw pre-receipt product is valid JSONB, but must miss and be
    // recomputed rather than becoming a NoGap replay.
    let mut old_shape = current.clone();
    old_shape.seed_parse_variant = analyzer.selected_parse_variant(&file);
    let mut old_json: serde_json::Value = serde_json::from_str(&old_shape.product).unwrap();
    old_json.as_object_mut().unwrap().remove("gap_receipt");
    old_shape.product = serde_json::to_string(&old_json).unwrap();
    sqlite.publish_policy_units(vec![old_shape]).unwrap();
    let old_store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(sqlite)));
    let old_context = PolicyIncrementalContext::new(
        &old_store,
        &workspace,
        &changed,
        inputs,
        IncrementalBaseState::Evaluated,
        UnitSnapshots {
            base: snapshot,
            head: snapshot,
        },
    );
    let execution = UnitQueryExecution {
        memory_budget: ExecutionMemoryBudget::unlimited(),
        flow_state: (&flow).into(),
        analyzer,
        workspace: Some(&workspace),
        cancellation: None,
        limits: budget.query_limits(),
        depth_opt_in: false,
        workspace_files: &files,
        subject_batch: None,
        barrier_out_at_sinks: false,
        guard_identity: None,
    };
    let mut old_reuse = UnitReuse::new(policy, &old_context, &budget, &flow);
    let mut old_attempt = UnitAttempt::default();
    let recomputed = sliced_query_units(
        policy,
        &query,
        &mut old_reuse,
        &execution,
        SeedPartition::seed,
        &mut old_attempt,
    )
    .unwrap();
    assert_eq!(old_attempt.reused, 0);
    assert_eq!(old_attempt.recomputed, 1);
    let fresh = run_query(
        &file,
        budget.query_limits(),
        ExecutionMemoryBudget::unlimited(),
    );
    assert_eq!(recomputed.merged.completion(), fresh.completion);
    assert_eq!(
        serde_json::to_value(&recomputed.merged.items).unwrap(),
        serde_json::to_value(fresh.rows.iter().map(|row| &row.item).collect::<Vec<_>>()).unwrap(),
    );
    drop(old_reuse);
    drop(old_context);
    drop(old_store);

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
        barrier_out_at_sinks: false,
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
    let rebuilt = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(sqlite.as_ref())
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
            barrier_out_at_sinks: false,
            guard_identity: None,
        };
        let slice = FileQuerySlice {
            require_seed_path: false,
            crossed_seed: std::cell::Cell::new(false),
            sample_reservations: std::cell::RefCell::new(Vec::new()),
            observer: None,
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
                Some(
                    brokk_bifrost_rql_api::structural::search::unit_results::unit_plan_node_count(
                        &query,
                    ),
                ),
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
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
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
        barrier_out_at_sinks: false,
        guard_identity: None,
    };
    let slice = IntersectPrefixSlice {
        query: &query,
        execution: &execution,
        seeds: &files,
        policy_id: &PolicyId::new("test").unwrap(),
        observer: None,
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
        policy_id: &PolicyId::new("test").unwrap(),
        observer: None,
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
        policy_id: &PolicyId::new("test").unwrap(),
        observer: None,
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
    let merge_backing = merge_backing_bytes([&unit]);
    // Model a fully materialized source with no movable reservation so the
    // merge itself has to admit each of the two owned row payloads.
    unit.memory_reservation = None;
    let budget = ExecutionMemoryBudget::new(first_bytes + second_bytes - 1 + merge_backing, None);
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
        barrier_out_at_sinks: false,
        guard_identity: None,
    };
    let slice = FileQuerySlice {
        require_seed_path: false,
        crossed_seed: std::cell::Cell::new(false),
        sample_reservations: std::cell::RefCell::new(Vec::new()),
        observer: None,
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
        == brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted));
    assert_eq!(budget.local_peak_bytes(), first_bytes + merge_backing);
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
        .file(
            "app.py",
            "def target():\n    pass\n\ndef second():\n    pass\n\ndef third():\n    pass\n\ndef fourth():\n    pass\n",
        )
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
    // Several exact-capacity rows plus deterministic producer observations keep
    // one publication copy larger than the transient merge backing, so the
    // 2*publication capacity boundary still decides staging.
    assert_eq!(prefix.rows.len(), 4);
    assert!(check_exhaustive_rows(&prefix).is_ok());
    use brokk_bifrost_rql_api::structural::results::{CodeQueryDiagnosticCode, GapSite};
    let executed_unit = || {
        let mut unit = prefix.clone();
        // Charge exactly the final rows, not the executor's oversized scratch
        // capacity, and carry a real bounded sample into the publication.
        unit.rows = prefix.rows.clone().into_boxed_slice().into_vec();
        for index in 0..64 {
            unit.gap_sites.record(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                Some(GapSite::run(&format!(
                    "unit-merge-backing-{index:04}-{}",
                    "x".repeat(96)
                ))),
            );
        }
        unit
    };
    let executed = executed_unit();
    let bytes = executed
        .rows
        .iter()
        .map(estimated_unit_row_bytes)
        .sum::<usize>();
    let publication_bytes = bytes + executed.gap_sites.retained_heap_bytes();
    let merge_backing = merge_backing_bytes([&executed]);
    assert!(
        bytes + merge_backing < 2 * publication_bytes,
        "merge backing {merge_backing} must fit below the skipped-publication cap"
    );

    for (cap, stages) in [
        (2 * publication_bytes - 1, false),
        (2 * publication_bytes, true),
    ] {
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
            barrier_out_at_sinks: false,
            guard_identity: None,
        };
        let slice = FileQuerySlice {
            require_seed_path: false,
            crossed_seed: std::cell::Cell::new(false),
            sample_reservations: std::cell::RefCell::new(Vec::new()),
            observer: None,
            query: &query,
            execution: &execution,
            execute: |_: (&ProjectFile, CodeQueryExecutionLimits)| executed_unit(),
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
        assert_eq!(merged.items.len(), prefix.rows.len());
        assert_eq!(
            merged.completion(),
            brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
        );
        assert_eq!(attempt.all_recomputed_published(), stages);
        let staged = reuse.take_staged();
        assert_eq!(staged.get(&key).is_some(), stages);
        assert_eq!(
            memory_budget.local_live_bytes(),
            bytes + usize::from(stages) * publication_bytes
        );
        drop(merged);
        assert_eq!(
            memory_budget.local_live_bytes(),
            usize::from(stages) * publication_bytes
        );
        drop(staged);
        assert_eq!(memory_budget.local_live_bytes(), 0);
    }
}

#[test]
fn guarded_paths_resident_refusal_has_no_cacheable_policy_receipt() {
    let parameters = (0..12)
        .map(|i| format!("c{i}: bool"))
        .collect::<Vec<_>>()
        .join(", ");
    // Every condition is tested twice, so every polarity stays relevant and the
    // routes cannot fold into fewer families: one family per route.
    let branches = (0..2)
        .flat_map(|_| 0..12)
        .map(|i| format!("if c{i} {{ x = {i}; }}"))
        .collect::<String>();
    let source =
        format!("fn hit() {{}} fn target({parameters}) {{ let mut x = 0; {branches} hit(); }}");
    let fixture = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file("src/lib.rs", &source)
        .build();
    let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    let query =
        CodeQuery::from_sexp(r#"(guarded-paths :event call :depth 0 (call :name "hit"))"#).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut limits = CodeQueryExecutionLimits::default();
    limits.semantic.max_retained_bytes = 4 * 1024 * 1024;
    let (result, receipt, _, _) = recompute_unit_observed(
        workspace.analyzer(),
        None,
        || "guarded-paths-resident-refusal".to_owned(),
        || {
            execute_code_query_unit(
                workspace.analyzer(),
                &flow,
                Some(&workspace),
                &query,
                limits,
                None,
                CodeQueryExecutionScope::for_seed_files(&files, &files),
            )
        },
    );
    assert!(result.diagnostics.iter().any(|d|
        d.code == brokk_bifrost_rql::CodeQueryDiagnosticCode::ExecutionBudgetExhausted), "{:?}", result.diagnostics);
    // Publication requires a content receipt. None prevents both the in-memory
    // unit cache and persisted unit store from treating ambient headroom as content.
    assert!(receipt.is_none());
}

#[test]
fn hybrid_persisted_replay_and_fresh_primary_are_both_observed() {
    use crate::evaluator::{DefaultPolicyEvaluator, PolicyEvaluationContext, PolicyEvaluator};
    use brokk_bifrost_rql_api::query::CodeQueryResultDetail;

    // Counters are process-wide; isolate the receipt from concurrent tests.
    const CHILD_ENV: &str = "BIFROST_C1_HYBRID_CONTROL_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("hybrid_persisted_replay_and_fresh_primary_are_both_observed")
            .arg("--test-threads=1")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .env("BIFROST_ANCHOR_VERIFICATION", "1")
            .output()
            .expect("run isolated hybrid control");
        assert!(
            output.status.success(),
            "hybrid control failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        let receipt = stderr
            .lines()
            .find(|line| line.starts_with("bifrost_anchor_verification "))
            .expect("C1 counter receipt");
        for field in ["candidate_checks=", "unverifiable_replay_rows="] {
            let value = receipt
                .split_whitespace()
                .find_map(|part| part.strip_prefix(field))
                .expect("receipt field")
                .parse::<u64>()
                .unwrap();
            assert!(value > 0, "{field} must be nonzero: {receipt}");
        }
        return;
    }

    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("a.py", "def first():\n    pass\n")
        .file("b.py", "def second():\n    pass\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let first_file = fixture.file("a.py");
    let registry = crate::test_support::registry_with_policy(
        "test:c1-hybrid",
        r#"(policy :id "test.c1-hybrid" :name "Hybrid" :message "Match" :severity warning
            :analysis (analysis :type match :selector (rql (language python (function)))))"#,
        "valid hybrid policy",
    );
    let policy = registry.policies().next().unwrap();
    let mut budget = PolicyBudget::default();
    let mut query = crate::evaluator::compiled_match_query(policy)
        .unwrap()
        .clone();
    query.result_detail = CodeQueryResultDetail::Full;
    query.limit = budget.max_findings();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let changed = ChangedFacts::between(&workspace, &workspace);
    let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let key = inputs.unit_key(
        policy,
        UnitPartition::Seed {
            language: Language::Python,
            rel_path: "a.py".into(),
            blob: changed.head_blob(Language::Python, "a.py").unwrap(),
        },
    );
    let mut stored_rows = execute_code_query_unit_only_in_scope(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        budget.query_limits(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&first_file), &files),
    );
    assert_eq!(stored_rows.rows.len(), 1);
    assert!(check_exhaustive_rows(&stored_rows).is_ok());
    stored_rows.memory_reservation = None;
    let mut writer = PersistedPolicyUnitStore::new(Arc::clone(workspace.store().unwrap()));
    writer.publish(PolicyUnit::new(
        key,
        analyzer.selected_parse_variant(&first_file),
        PolicyUnitProduct::Rows(stored_rows),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    ));
    assert_eq!(writer.flush().unwrap(), 1);
    drop(writer);

    let store = Mutex::new(PersistedPolicyUnitStore::new(Arc::clone(
        workspace.store().unwrap(),
    )));
    let incremental = PolicyIncrementalContext::new(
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
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer,
        workspace: Some(&workspace),
        flow_state: &flow,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: Some(&incremental),
        identifier_typos: None,
    };
    let before = crate::anchor_verifier::counts();
    let run = DefaultPolicyEvaluator::new()
        .evaluate(policy, &context, &mut budget)
        .expect("hybrid policy evaluation");
    let after = crate::anchor_verifier::counts();

    let review = incremental.review();
    let receipt = review
        .policy(&policy.definition().metadata.id)
        .expect("unit review");
    assert_eq!(
        (receipt.units_reused, receipt.units_recomputed),
        (1, 1),
        "{receipt:?}"
    );
    assert_eq!(run.completion(), &crate::PolicyRunCompletion::Complete);
    let mut paths: Vec<_> = run
        .findings()
        .iter()
        .map(|finding| finding.primary().path())
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["a.py", "b.py"]);
    assert!(
        after.checked > before.checked,
        "fresh producer was not checked: {after:?}"
    );
    assert!(
        after.unverifiable > before.unverifiable,
        "stored row was not counted: {after:?}"
    );
    assert_eq!(after.fresh_missing, before.fresh_missing);
    assert_eq!(after.anchor_violations, before.anchor_violations);
    assert_eq!(after.host_violations, before.host_violations);
    assert_eq!(after.disjoint_violations, before.disjoint_violations);
    crate::anchor_verifier::emit_counts_if_requested();
}

#[test]
#[hardwon(
    "#16204: a late source refusal left a discarded owner proof charged against the next binding"
)]
fn refused_workspace_source_releases_merged_owner_grant_for_next_binding() {
    use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;

    let fixture = InlineTestProject::with_language(Language::JavaScript)
        .with_git()
        .file(
            "open.js",
            "function open(x) { if (x === 1) return () => x; else return () => x; }\n",
        )
        .file("refused.js", format!("let {} = 0;\n", "x".repeat(20_000)))
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let source = "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))";
    let query = CodeQuery::from_sexp(source).unwrap();
    let other = CodeQuery::from_sexp("(language javascript (function :name \"open\"))").unwrap();
    let registry = crate::test_support::registry_with_policy(
        "test:16204-late-source",
        &format!(
            r#"(policy :id "test.late-source" :name "Late source" :message "Matched" :severity warning :analysis (analysis :type match :selector (rql {source})))"#
        ),
        "late source",
    );
    let policy = registry.policies().next().unwrap();
    let changed = ChangedFacts::between(&workspace, &workspace);
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let store = Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
    let context = PolicyIncrementalContext::new(
        &store,
        &workspace,
        &changed,
        WorkspaceUnitInputs::of(&workspace, None, None),
        IncrementalBaseState::Evaluated,
        UnitSnapshots {
            base: snapshot,
            head: snapshot,
        },
    );
    let limits = CodeQueryExecutionLimits::default();
    let budget = PolicyBudget::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let files = workspace.analyzer().analyzed_files();
    let seed = fixture.file("open.js");
    let other_scope = |memory| {
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files)
            .with_execution_memory_budget(memory)
    };
    let measure = ExecutionMemoryBudget::unlimited();
    let baseline = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &other,
        limits,
        None,
        other_scope(measure.clone()),
    );
    assert!(!baseline.truncated, "{:?}", baseline.diagnostics);
    let expected_rows = baseline.rows.len();
    assert_eq!(expected_rows, 1, "the next binding selects open");
    let other_peak = measure.local_peak_bytes();
    assert!(other_peak > 0);
    drop(baseline);

    for shared in [false, true] {
        let capacity = 64 * 1024 * 1024;
        let memory = ExecutionMemoryBudget::new(capacity, None);
        let execution = UnitQueryExecution {
            analyzer: workspace.analyzer(),
            flow_state: (&flow).into(),
            workspace: Some(&workspace),
            cancellation: None,
            limits,
            memory_budget: memory.clone(),
            depth_opt_in: false,
            workspace_files: &files,
            subject_batch: None,
            barrier_out_at_sinks: false,
            guard_identity: None,
        };
        let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
        let mut sliced = merged_query_units(
            policy,
            &query,
            &mut reuse,
            &execution,
            SeedPartition::seed,
            &mut UnitAttempt::default(),
            None,
            None,
        )
        .expect("merge source units");
        let owner_bytes = sliced.merged.gap_receipt.estimated_branch_owner_bytes();
        assert!(owner_bytes > 0, "{:?}", sliced.merged.gap_receipt);
        assert!(sliced.merged.gap_receipt.affected_branch_owners().is_some());
        let owner_holder =
            shared.then(|| Arc::clone(sliced.merged.owner_reservation.as_ref().unwrap()));
        let gaps = plan_refused_source_gaps(workspace.analyzer(), &query.plan, |_| true, None);
        assert!(
            gaps.diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::SourceAdmissionRefused),
            "{:?}",
            gaps.diagnostics
        );
        assert!(matches!(
            &gaps.gap_receipt,
            brokk_bifrost_rql_api::GapReceipt::Gap(_)
        ));

        // Leave one byte less than the next binding's measured peak. The actual
        // source-refusal join in the coordinator must release enough to admit it.
        let live = memory.local_live_bytes();
        let blocker = memory
            .try_reserve(
                capacity
                    .checked_sub(live + other_peak - 1)
                    .expect("test grant fits"),
            )
            .unwrap();
        assert!(!memory.can_admit_peak_bytes(other_peak));
        sliced.merged.union_unowned_gap_receipt(gaps.gap_receipt);
        assert!(sliced.merged.gap_receipt.affected_branch_owners().is_none());
        assert!(sliced.merged.owner_reservation.is_none());
        if shared {
            assert!(!memory.can_admit_peak_bytes(other_peak));
        }
        drop(owner_holder);
        assert!(memory.can_admit_peak_bytes(other_peak));
        let next = execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &other,
            limits,
            None,
            other_scope(memory.clone()),
        );
        assert!(
            !next
                .diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
            "{:?}",
            next.diagnostics
        );
        assert_eq!(next.rows.len(), expected_rows, "{:?}", next.diagnostics);
        drop(next);
        drop(blocker);
    }

    // Exercise the coordinator entry point too: it must join the same real
    // refusal and drop the merged owner reservation before returning.
    let memory = ExecutionMemoryBudget::unlimited();
    let execution = UnitQueryExecution {
        analyzer: workspace.analyzer(),
        flow_state: (&flow).into(),
        workspace: Some(&workspace),
        cancellation: None,
        limits,
        memory_budget: memory,
        depth_opt_in: false,
        workspace_files: &files,
        subject_batch: None,
        barrier_out_at_sinks: false,
        guard_identity: None,
    };
    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
    let result = sliced_query_units(
        policy,
        &query,
        &mut reuse,
        &execution,
        SeedPartition::seed,
        &mut UnitAttempt::default(),
    )
    .expect("sliced source query");
    assert!(
        result
            .merged
            .diagnostics
            .iter()
            .any(|d| d.code == CodeQueryDiagnosticCode::SourceAdmissionRefused)
    );
    assert!(result.merged.gap_receipt.affected_branch_owners().is_none());
    assert!(result.merged.owner_reservation.is_none());
}

#[test]
#[hardwon("#16204: optional merged owner proof must not displace a proven row")]
fn merged_owner_charge_yields_to_proven_row_across_grants() {
    use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;

    let fixture = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "function good(x) { if (x === 1) return 7; else return 7; }\n\
             function open(x) { if (x === 1) return () => x; else return () => x; }\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    let query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    ).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert_eq!(unit.rows.len(), 1, "{unit:#?}");
    assert!(unit.gap_receipt.affected_branch_owners().is_some());
    let wire = serde_json::to_value(&unit).unwrap();
    let decode = || serde_json::from_value::<UnitExecutionResult>(wire.clone()).unwrap();
    let sample = decode();
    let row_bytes = estimated_unit_row_bytes(&sample.rows[0]);
    let owner_bytes = sample.gap_receipt.estimated_branch_owner_bytes();
    let file_scope = sample.gap_receipt.file_paths().cloned();
    assert!(row_bytes > 0 && owner_bytes > 0);
    let total = row_bytes + owner_bytes;
    let merge_backing = merge_backing_bytes([&sample]);

    // The ordinary uniquely owned same-budget transfer needs no new grant.
    let memory = ExecutionMemoryBudget::new(total + merge_backing, None);
    let mut owned = decode();
    owned.memory_reservation = Some(Arc::new(memory.try_reserve(total).unwrap()));
    let merged = merge_unit_rows_in_scope(
        &query,
        [owned],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
    );
    assert_eq!(merged.items.len(), 1, "{:?}", merged.diagnostics);
    assert!(merged.gap_receipt.affected_branch_owners().is_some());
    assert!(!merged.truncated);
    drop(merged);
    assert_eq!(memory.local_live_bytes(), 0);

    // A decoded product has no transferable charge. In a shared-Arc product
    // the original remains charged, so only the additional owner copy can be
    // surrendered. In both cases the row alone fits but row + proof does not.
    for shared in [false, true] {
        let held = if shared { total } else { 0 };
        let memory =
            ExecutionMemoryBudget::new(held + row_bytes.max(owner_bytes) + merge_backing, None);
        let mut input = decode();
        let source_holder = if shared {
            let charge = Arc::new(memory.try_reserve(total).unwrap());
            input.memory_reservation = Some(Arc::clone(&charge));
            Some(charge)
        } else {
            None
        };
        let merged = merge_unit_rows_in_scope(
            &query,
            [input],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        );
        assert_eq!(
            merged.items.len(),
            1,
            "shared={shared}: {:?}",
            merged.diagnostics
        );
        assert_eq!(merged.evidence.len(), 1);
        assert!(
            !merged.truncated,
            "shared={shared}: {:?}",
            merged.diagnostics
        );
        assert!(merged.gap_receipt.affected_branch_owners().is_none());
        assert_eq!(merged.gap_receipt.file_paths(), file_scope.as_ref());
        assert!(matches!(
            merged.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        ));
        assert!(
            !merged
                .diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
        );
        assert_eq!(memory.local_live_bytes(), held + row_bytes);
        drop(merged);
        assert_eq!(memory.local_live_bytes(), held);
        drop(source_holder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    // Moving a charge between children of the same request temporarily needs
    // destination headroom; the original source charge must stay owned until
    // the transfer succeeds.
    let request = RequestMemoryBudget::new(row_bytes + row_bytes.max(owner_bytes) + merge_backing);
    let source = ExecutionMemoryBudget::new(usize::MAX, Some(request.clone()));
    let target = ExecutionMemoryBudget::new(usize::MAX, Some(request));
    let mut owner_only = decode();
    owner_only.rows.clear();
    let mut input = decode();
    input.gap_receipt = brokk_bifrost_rql_api::GapReceipt::NoGap;
    input.diagnostics.clear();
    input.completion = brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete;
    input.memory_reservation = Some(Arc::new(source.try_reserve(row_bytes).unwrap()));
    let merged = merge_unit_rows_in_scope(
        &query,
        [owner_only, input],
        CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(target.clone()),
    );
    assert_eq!(merged.items.len(), 1, "{:?}", merged.diagnostics);
    assert!(!merged.truncated, "{:?}", merged.diagnostics);
    assert!(merged.gap_receipt.affected_branch_owners().is_none());
    assert_eq!(merged.gap_receipt.file_paths(), file_scope.as_ref());
    assert_eq!(source.local_live_bytes(), 0);
    assert_eq!(target.local_live_bytes(), row_bytes);
    drop(merged);
    assert_eq!(target.local_live_bytes(), 0);
}

#[test]
#[hardwon("#16204: a prior ownerless gap must not admit a later useless owner proof")]
fn merged_ownerless_gap_skips_later_owner_admission_and_rebinding() {
    use brokk_bifrost_rql_api::GapReceipt;

    let fixture = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "function good(x) { if (x === 1) return 7; else return 7; }\n\
             function open(x) { if (x === 1) return () => x; else return () => x; }\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    ).unwrap();
    query.limit = 2;
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let template = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert_eq!(template.rows.len(), 1);
    let wire = serde_json::to_value(&template).unwrap();
    let decode = || serde_json::from_value::<UnitExecutionResult>(wire.clone()).unwrap();
    let receipt = |path: &str, count: usize| -> GapReceipt {
        let owners: Vec<_> = (1..=count).map(|n| n.to_string().repeat(64)).collect();
        serde_json::from_value(serde_json::json!({
            "version": 3,
            "receipt": {"gap": {"files_with_causes": {
                "files": [path],
                "causes": {"codes": ["unclassified"], "branch_owners": {
                    "limit": 3, "owners": owners
                }}
            }}}
        }))
        .unwrap()
    };
    let row_bytes = estimated_unit_row_bytes(&decode().rows[0]);
    assert!(row_bytes > 0);

    // A plain first gap makes both an admissible and an over-limit later
    // owner set irrelevant. Test genuine later reuse independently as well.
    for (owner_count, later_reuse) in [
        (1, ReuseVerdict::Content),
        (3, ReuseVerdict::Content),
        (1, ReuseVerdict::ExecutionDependent(ExecutionCause::Other)),
    ] {
        let mut first = decode();
        first.rows.clear();
        first.gap_receipt = receipt("first.js", 1);
        first.gap_receipt.discard_branch_owners();
        first.reuse = ReuseVerdict::Content;
        let mut later = decode();
        later.gap_receipt = receipt("sample.js", owner_count);
        later.reuse = later_reuse;
        let source = ExecutionMemoryBudget::unlimited();
        let source_bytes = row_bytes + later.gap_receipt.estimated_branch_owner_bytes();
        later.memory_reservation = Some(Arc::new(source.try_reserve(source_bytes).unwrap()));
        let merge_backing = merge_backing_bytes([&first, &later]);
        let target = ExecutionMemoryBudget::new(row_bytes + merge_backing, None);
        let merged = merge_unit_rows_in_scope(
            &query,
            [first, later],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(target.clone()),
        );
        assert_eq!(merged.items.len(), 1, "{:?}", merged.diagnostics);
        assert!(!merged.truncated, "{:?}", merged.diagnostics);
        assert_eq!(merged.reuse, later_reuse);
        assert!(merged.gap_receipt.affected_branch_owners().is_none());
        let paths = merged.gap_receipt.file_paths().unwrap().paths();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|path| path.as_str() == "first.js"));
        assert!(paths.iter().any(|path| path.as_str() == "sample.js"));
        assert_eq!(target.local_live_bytes(), row_bytes);
        assert_eq!(source.local_live_bytes(), 0);
        drop(merged);
        assert_eq!(target.local_live_bytes(), 0);
    }

    // A prior owner proof may also disappear because its current cap or its
    // own admission was refused. Its real budget dependence remains visible.
    for earlier_cap in [true, false] {
        let mut first = decode();
        // A cleared Vec would still admit its retained source capacity against
        // the exhausted grant, so drop the rows backing for this scenario.
        first.rows = Vec::new();
        first.gap_receipt = receipt("first.js", if earlier_cap { 3 } else { 1 });
        first.reuse = ReuseVerdict::Content;
        let mut later = decode();
        later.gap_receipt = receipt("sample.js", 1);
        later.reuse = ReuseVerdict::Content;
        let source = ExecutionMemoryBudget::unlimited();
        let source_bytes = row_bytes + later.gap_receipt.estimated_branch_owner_bytes();
        later.memory_reservation = Some(Arc::new(source.try_reserve(source_bytes).unwrap()));
        let merge_backing = merge_backing_bytes([&first, &later]);
        let target = ExecutionMemoryBudget::new(row_bytes + merge_backing, None);
        let mut blocker =
            (!earlier_cap).then(|| target.try_reserve(row_bytes + merge_backing).unwrap());
        let mut units = [first, later].into_iter();
        let mut index = 0;
        let delayed = std::iter::from_fn(|| {
            if index == 1 {
                drop(blocker.take());
            }
            index += 1;
            units.next()
        });
        let merged = merge_unit_rows_in_scope(
            &query,
            delayed,
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(target.clone()),
        );
        assert_eq!(
            merged.items.len(),
            1,
            "cap={earlier_cap}: {:?}",
            merged.diagnostics
        );
        assert!(
            !merged.truncated,
            "cap={earlier_cap}: {:?}",
            merged.diagnostics
        );
        assert_eq!(
            merged.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
        assert!(merged.gap_receipt.affected_branch_owners().is_none());
        assert_eq!(merged.gap_receipt.file_paths().unwrap().paths().len(), 2);
        assert_eq!(target.local_live_bytes(), row_bytes);
        assert_eq!(source.local_live_bytes(), 0);
        drop(merged);
        assert_eq!(target.local_live_bytes(), 0);
    }
}

#[test]
#[hardwon("#16204: discarded incoming owner charge must yield before cross-child row transfer")]
fn merged_discarded_input_owners_release_source_grant_before_rows() {
    use brokk_bifrost_rql_api::{GapReceipt, structural::results::CodeQueryDiagnosticCode};

    let fixture = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "sample.js",
            "function good(x) { if (x === 1) return 7; else return 7; }\n\
             function open(x) { if (x === 1) return () => x; else return () => x; }\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let files = workspace.analyzer().analyzed_files();
    let mut query = CodeQuery::from_sexp(
        "(filter :where ((verdict eq proven)) (branch-relations :relation [identical-bodies] (language javascript (if))))",
    ).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let template = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    assert_eq!(template.rows.len(), 1);
    let wire = serde_json::to_value(&template).unwrap();
    let decode = || serde_json::from_value::<UnitExecutionResult>(wire.clone()).unwrap();
    let receipt = |count: usize| -> GapReceipt {
        let owners: Vec<_> = (0..count).map(|n| format!("{n:064x}")).collect();
        serde_json::from_value(serde_json::json!({
            "version": 3,
            "receipt": {"gap": {"files_with_causes": {
                "files": ["sample.js"],
                "causes": {"codes": ["unclassified"], "branch_owners": {
                    "limit": count, "owners": owners
                }}
            }}}
        }))
        .unwrap()
    };
    let row_bytes = estimated_unit_row_bytes(&decode().rows[0]);
    assert!(row_bytes > 1);

    // The first three cases retain a genuinely unique source reservation.
    // In the fourth, a second Arc owns the original charge, which merge must
    // leave intact even though that makes the row admission fail.
    for case in [
        "prior-gap",
        "rebind-cap",
        "owner-transfer",
        "shared",
        "real-refusal",
    ] {
        let mut owner_count = if case == "rebind-cap" { 3 } else { 1 };
        if case == "owner-transfer" {
            while receipt(owner_count).estimated_branch_owner_bytes() < row_bytes {
                owner_count += 1;
            }
        }
        let owner_receipt = receipt(owner_count);
        let owner_bytes = owner_receipt.estimated_branch_owner_bytes();
        let original_bytes = row_bytes + owner_bytes;
        // Admission into a different child temporarily requires both the
        // source row and the destination row to remain charged.
        let mut input = decode();
        input.gap_receipt = owner_receipt;
        input.reuse = ReuseVerdict::Content;
        let mut first = decode();
        first.rows.clear();
        first.reuse = ReuseVerdict::Content;
        first.gap_receipt = if matches!(case, "prior-gap" | "shared" | "real-refusal") {
            let mut gap = receipt(1);
            gap.discard_branch_owners();
            gap
        } else {
            GapReceipt::NoGap
        };
        query.limit = if case == "rebind-cap" {
            2
        } else {
            owner_count.max(2)
        };
        let should_refuse = matches!(case, "shared" | "real-refusal");
        let merge_backing = merge_backing_bytes([&first, &input]);
        // Refusal cases reproduce the tight grant without the new backing:
        // they must still refuse when the source charge cannot be surrendered.
        let capacity =
            original_bytes.max(2 * row_bytes) + if should_refuse { 0 } else { merge_backing };
        let request = RequestMemoryBudget::new(capacity);
        let source = ExecutionMemoryBudget::new(usize::MAX, Some(request.clone()));
        let target_limit = if case == "real-refusal" {
            row_bytes - 1
        } else {
            usize::MAX
        };
        let target = ExecutionMemoryBudget::new(target_limit, Some(request));
        let charge = Arc::new(source.try_reserve(original_bytes).unwrap());
        let holder = if case == "shared" {
            Some(charge.clone())
        } else {
            None
        };
        input.memory_reservation = Some(charge);
        let merged = merge_unit_rows_in_scope(
            &query,
            [first, input],
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(target.clone()),
        );
        assert_eq!(
            merged.truncated, should_refuse,
            "{case}: {:?}",
            merged.diagnostics
        );
        assert_eq!(
            merged.items.len(),
            usize::from(!should_refuse),
            "{case}: {:?}",
            merged.diagnostics
        );
        assert!(
            merged.gap_receipt.affected_branch_owners().is_none(),
            "{case}"
        );
        assert_eq!(
            merged
                .diagnostics
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted),
            should_refuse,
            "{case}: {:?}",
            merged.diagnostics
        );
        let expected_reuse = if case == "prior-gap" {
            ReuseVerdict::Content
        } else {
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        };
        assert_eq!(merged.reuse, expected_reuse, "{case}");
        assert_eq!(
            source.local_live_bytes(),
            if holder.is_some() { original_bytes } else { 0 },
            "{case}"
        );
        assert_eq!(
            target.local_live_bytes(),
            if should_refuse { 0 } else { row_bytes },
            "{case}"
        );
        drop(merged);
        assert_eq!(target.local_live_bytes(), 0, "{case}");
        drop(holder);
        assert_eq!(source.local_live_bytes(), 0, "{case}");
    }
}

#[test]
fn unit_gap_sample_reservation_handles_shared_and_replayed_rows() {
    use brokk_bifrost_rql_api::structural::results::{CodeQueryDiagnosticCode, GapSite};

    let mut rows = UnitExecutionResult {
        except_left_complete_empty: None,
        rows: Vec::new(),
        work: Default::default(),
        budgeted_work: Default::default(),
        completion: brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete,
        gap_receipt: brokk_bifrost_rql_api::GapReceipt::NoGap,
        gap_sites: Default::default(),
        depth_bound_status: None,
        depth_answers: Vec::new(),
        diagnostics: Vec::new(),
        truncated: false,
        reuse: ReuseVerdict::Content,
        memory_reservation: None,
    };
    let zero_budget = ExecutionMemoryBudget::new(0, None);
    assert_eq!(rows.gap_sites.retained_heap_bytes(), 0);
    assert!(reserve_unit_rows_with_receipt(&rows, zero_budget.clone()).is_ok());
    assert_eq!(zero_budget.local_live_bytes(), 0);
    rows.gap_sites.record(
        CodeQueryDiagnosticCode::SemanticResultsOmitted,
        Some(GapSite::run("provider incomplete")),
    );
    let sample_bytes = rows.gap_sites.retained_heap_bytes();
    let insufficient = ExecutionMemoryBudget::new(sample_bytes - 1, None);
    assert!(reserve_unit_rows_with_receipt(&rows, insufficient.clone()).is_err());
    assert_eq!(insufficient.local_live_bytes(), 0);

    let budget = ExecutionMemoryBudget::new(sample_bytes * 2, None);
    rows.memory_reservation = Some(reserve_unit_rows_with_receipt(&rows, budget.clone()).unwrap());
    assert!(
        reserve_live_unit_sample(&mut rows, budget.clone())
            .unwrap()
            .is_none()
    );
    assert_eq!(budget.local_live_bytes(), sample_bytes);
    drop(rows.memory_reservation.take());
    assert_eq!(budget.local_live_bytes(), 0);

    let row_guard = Arc::new(MemoryReservation::new(budget.clone()));
    rows.memory_reservation = Some(Arc::clone(&row_guard));
    let sample_guard = reserve_live_unit_sample(&mut rows, budget.clone())
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&sample_guard.0, &row_guard));
    assert_eq!(sample_guard.1.bytes(), sample_bytes);
    assert_eq!(budget.local_live_bytes(), sample_bytes);
    drop(sample_guard);
    assert_eq!(budget.local_live_bytes(), 0);
}

/// An old substrate key misses; a current unit's recorded peak round-trips.
/// The old-epoch peak is synthetic, not produced by an old executable.
#[test]
#[hardwon("#9440: old unit byte peaks omit pipeline scratch and cannot authorize replay")]
fn old_pipeline_peak_epoch_misses_and_current_peak_replays() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file("app.py", "def target():\n    return 1\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let registry = crate::test_support::registry_with_policy(
        "test:9440-peak-epoch",
        r#"(policy :id "test.9440-peak-epoch" :name "Peak" :message "Peak"
            :severity warning :analysis (analysis :type match
              :selector (rql (language python (function)))))"#,
        "pipeline peak replay",
    );
    let policy = registry.policies().next().unwrap();
    let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
    let old_key = inputs
        .without_substrate_token(&workspace, "9440-e1a-pipeline-scratch-byte-peaks")
        .unit_key(policy, UnitPartition::Whole);
    let key = inputs.unit_key(policy, UnitPartition::Whole);
    assert_ne!(old_key, key);
    let query = CodeQuery::from_json(&serde_json::json!({
        "languages": ["python"], "match": {"kind": "function"},
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let budget = PolicyBudget::default();
    let mut cold = execute_code_query_unit_only_in_scope(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        budget.query_limits(),
        None,
        CodeQueryExecutionScope::whole_workspace(),
    );
    assert!(!cold.rows.is_empty());
    let peak = cold.budgeted_work.peak_tracked_bytes;
    assert!(peak > 1);
    let row_node_count = cold.budgeted_work.step_outputs.as_ref().map(Vec::len);
    cold.memory_reservation = None;
    let snapshot = workspace_snapshot(&workspace).unwrap();
    let sqlite = Arc::clone(workspace.store().unwrap());
    let mut old_rows = cold.clone();
    old_rows.budgeted_work.peak_tracked_bytes = 1;
    let mut writer = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
    writer.publish(PolicyUnit::new(
        old_key.clone(),
        None,
        PolicyUnitProduct::Rows(old_rows),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    ));
    assert_eq!(writer.flush().unwrap(), 1);
    drop(writer);
    let mut reader = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
    reader
        .prefetch(std::slice::from_ref(&old_key), &budget, row_node_count)
        .unwrap();
    let old = reader
        .load(
            &old_key,
            &budget,
            &ExecutionMemoryBudget::unlimited(),
            row_node_count,
        )
        .unwrap()
        .expect("old epoch unit was persisted")
        .into_product_and_reads()
        .0
        .into_rows()
        .unwrap();
    assert_eq!(old.budgeted_work.peak_tracked_bytes, 1);
    reader
        .prefetch(std::slice::from_ref(&key), &budget, row_node_count)
        .unwrap();
    assert!(
        reader
            .load(
                &key,
                &budget,
                &ExecutionMemoryBudget::unlimited(),
                row_node_count
            )
            .unwrap()
            .is_none()
    );
    drop(reader);
    let mut writer = PersistedPolicyUnitStore::new(Arc::clone(&sqlite));
    writer.publish(PolicyUnit::new(
        key.clone(),
        None,
        PolicyUnitProduct::Rows(cold),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    ));
    assert_eq!(writer.flush().unwrap(), 1);
    drop(writer);
    let mut reader = PersistedPolicyUnitStore::new(sqlite);
    reader
        .prefetch(std::slice::from_ref(&key), &budget, row_node_count)
        .unwrap();
    let replayed = reader
        .load(
            &key,
            &budget,
            &ExecutionMemoryBudget::unlimited(),
            row_node_count,
        )
        .unwrap()
        .expect("new epoch unit")
        .into_product_and_reads()
        .0
        .into_rows()
        .unwrap();
    assert_eq!(replayed.budgeted_work.peak_tracked_bytes, peak);
}
