use super::*;

#[test]
fn shared_query_registers_only_bounded_output_consumers_once() {
    let source = |id: &str, assertions: &str| {
        format!(
            r#"(policy :schema-version 1 :id "test.{id}" :name "Shared" :message "Finding" :severity warning
      :analysis (analysis :type assertion
        :subject (rql :schema-version 1 (language rust (identifier :name "x" :capture "site")))
        :asserts [{assertions}]))"#
        )
    };
    let ordinary = r#"(assert :id no-reads :at "site" :role value_reference :expect none)"#;
    let file_set = "(assert-rewrite-termination :id term :domain rust-import-alias)";
    let policies = [
        ("one", source("one", ordinary)),
        ("two", source("two", ordinary)),
        ("mixed", source("mixed", &format!("{ordinary} {file_set}"))),
        ("pure", source("pure", file_set)),
    ];
    let registry = crate::test_support::registry_with_policies(&policies, "valid shared policies");
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn f(x: i32) { let _ = x; }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let hosts = crate::anchor_verifier::AnchorHostCache::new(None);
    let batch = SubjectQueryBatch::new_with_host_cache(
        workspace.analyzer(),
        registry.policies(),
        &budget,
        &|_| budget,
        hosts.clone(),
    );
    let evaluator = DefaultPolicyEvaluator::new().with_anchor_host_cache(hosts.clone());
    assert_eq!(batch.repeated.len(), 1);
    assert_eq!(batch.observers.len(), 1);
    assert_eq!(batch.observers.values().next().unwrap().0.len(), 1);
    let observer = batch.observers.values().next().unwrap();
    for verifier in &observer.0 {
        assert!(Arc::ptr_eq(verifier.host_cache(), &hosts));
    }
    assert!(Arc::ptr_eq(
        evaluator.anchor_hosts.as_ref().unwrap(),
        &hosts
    ));
    let adopting_evaluator = DefaultPolicyEvaluator::new().with_subject_batch(Some(&batch));
    assert!(Arc::ptr_eq(
        adopting_evaluator.anchor_hosts.as_ref().unwrap(),
        &hosts
    ));
    let ordinary_policy = registry
        .policies()
        .find(|policy| subject_anchor_verifier(policy, &hosts).is_some())
        .unwrap();
    let direct_verifier = subject_anchor_verifier(ordinary_policy, &hosts).unwrap();
    assert!(Arc::ptr_eq(direct_verifier.host_cache(), &hosts));
    let before = crate::anchor_verifier::counts().checked;
    assert!(observer.observe(
        workspace.analyzer(),
        &project.file("lib.rs"),
        NativeProducerProvenance::Observed(Language::Rust),
        None,
    ));
    // Other tests may add process-wide observations in parallel.
    assert!(crate::anchor_verifier::counts().checked > before);
}

#[test]
fn shared_selector_verifies_each_distinct_bound_once() {
    const CHILD_ENV: &str = "BIFROST_C1_DISTINCT_BOUNDS_TEST_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("shared_selector_verifies_each_distinct_bound_once")
            .arg("--test-threads=1")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .expect("run isolated bound control");
        assert!(
            output.status.success(),
            "bound control failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        return;
    }
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn subject() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let hosts = crate::anchor_verifier::AnchorHostCache::new(None);
    let mut registrations = HashMap::new();
    let key = ("one shared selector".to_string(), false, false, None, 0);
    let narrow = BTreeSet::from([Language::Rust]);
    let broad = BTreeSet::from([Language::Rust, Language::Python]);
    for bound in [narrow.clone(), broad.clone(), narrow, broad] {
        register_observer(&mut registrations, key.clone(), bound, &hosts);
    }
    let unique = registrations.remove(&key).unwrap();
    assert_eq!(unique.len(), 2);
    let observer = BatchObservers(unique.into_values().collect());
    let before = crate::anchor_verifier::counts();
    assert!(observer.observe(
        workspace.analyzer(),
        &project.file("lib.rs"),
        NativeProducerProvenance::Observed(Language::Rust),
        None,
    ));
    let after = crate::anchor_verifier::counts();
    assert_eq!(after.checked - before.checked, 2);
    assert_eq!(after.anchor_checks - before.anchor_checks, 2);
    assert_eq!(
        (after.host_checks - before.host_checks) + (after.host_unknown - before.host_unknown),
        2
    );
    assert_eq!(after.anchor_violations, before.anchor_violations);
    assert_eq!(after.host_violations, before.host_violations);
    assert_eq!(after.disjoint_violations, before.disjoint_violations);

    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(!observer.observe(
        workspace.analyzer(),
        &project.file("lib.rs"),
        NativeProducerProvenance::Observed(Language::Rust),
        Some(&cancellation),
    ));
    let stopped = crate::anchor_verifier::counts();
    assert_eq!(stopped.checked, after.checked);
    assert_eq!(stopped.interrupted - after.interrupted, 1);
}

#[test]
fn relational_primary_uses_request_host_cache() {
    let source = r#"(policy :schema-version 1 :id "test.relational-cache" :name "Relational" :message "Finding" :severity warning
      :analysis (analysis :type assertion
        (bind :name checks :query (rql (language javascript (call :callee (name "toyCheck")))))
        (bind :name uses :query (rql (language javascript (call :callee (name "toyUse")))))
        (bind :name reaches :query (rql (language javascript (call :callee (name "toyCheck")))))
        (join :left checks :right uses :on ((kind kind)))
        (join :left checks :right reaches :on ((id id)))
        (group :name by-use :by (uses.id)
          (aggregate :name matched :op count :where ((reaches.kind eq uses.kind))))
        (assert :group by-use :value matched :cardinality (exactly 0))))"#;
    let registry = crate::test_support::registry_with_policy(
        "relational.rqlp",
        source,
        "valid relational policy",
    );
    let policy = registry.policies().next().unwrap();
    let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
        panic!("assertion fixture")
    };
    let hosts = crate::anchor_verifier::AnchorHostCache::new(None);
    let (index, verifier) =
        relational_anchor_verifier(policy, spec.relational.as_ref().unwrap(), &hosts).unwrap();
    assert_eq!(index, 0);
    assert!(Arc::ptr_eq(verifier.host_cache(), &hosts));
}

#[test]
fn incomplete_subject_product_cannot_mask_a_complete_followup() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn subject() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let batch = SubjectQueryBatch::new(
        workspace.analyzer(),
        std::iter::empty::<&LoadedPolicy>(),
        &budget,
    );
    let incomplete = Arc::new(ExecutedQueryRows {
        gap_sites: Default::default(),
        gap_receipt: GapReceipt::Gap(
            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
        ),
        _memory_reservation: None,
        _owner_reservation: None,
        items: Vec::new(),
        evidence: Vec::new(),
        depth_bound_status: None,
        completion: CodeQueryCompletion::Incomplete { codes: Vec::new() },
        truncated: true,
        diagnostics: Vec::new(),
        work: Default::default(),
        reuse: Default::default(),
        candidate_sites: None,
    });
    let complete = Arc::new(ExecutedQueryRows {
        gap_sites: Default::default(),
        gap_receipt: GapReceipt::NoGap,
        _memory_reservation: None,
        _owner_reservation: None,
        items: Vec::new(),
        evidence: Vec::new(),
        depth_bound_status: None,
        completion: CodeQueryCompletion::Complete,
        truncated: false,
        diagnostics: Vec::new(),
        work: Default::default(),
        reuse: Default::default(),
        candidate_sites: None,
    });
    let (first, _) = batch.reuse_or_execute(
        workspace.analyzer(),
        None,
        |retained| &mut retained.subjects,
        ("subject".to_string(), false, false, None, 0),
        None,
        || Arc::clone(&incomplete),
    );
    assert!(matches!(
        first.completion,
        CodeQueryCompletion::Incomplete { .. }
    ));
    let (second, _) = batch.reuse_or_execute(
        workspace.analyzer(),
        None,
        |retained| &mut retained.subjects,
        ("subject".to_string(), false, false, None, 0),
        None,
        || Arc::clone(&complete),
    );
    assert!(matches!(second.completion, CodeQueryCompletion::Complete));
}

#[test]
#[hardwon(
    "#15244: retaining and serving a shared match unit deep-copied its rows without charging them"
)]
fn repeated_match_selector_reuses_one_complete_unit_with_separate_charges() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let policy_source = |id: &str| {
        format!(
            r#"(policy
      :id "test.{id}" :name "Shared match" :message "Match" :severity warning
      :analysis (analysis :type match
        :selector (rql (language rust (call :callee (name "target"))))))"#
        )
    };
    let first = crate::test_support::load_match_policy(&policy_source("first"));
    let second = crate::test_support::load_match_policy(&policy_source("second"));
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn target() {} fn caller() { target(); }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let batch =
        SubjectQueryBatch::new(workspace.analyzer(), [&first, &second].into_iter(), &budget);
    let query = match_policy_query(&first).unwrap();
    let query = executable_match_query(query, &budget).unwrap();
    let shared = batch
        .query_units(
            &query,
            workspace.analyzer(),
            Some(&workspace),
            budget.query_limits(),
            false,
            false,
        )
        .expect("the repeated selector has one shared unit handle");
    let executions = AtomicUsize::new(0);
    let memory = ExecutionMemoryBudget::unlimited();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let execute = || {
        executions.fetch_add(1, Ordering::SeqCst);
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            budget.query_limits(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        )
    };
    let first_rows = shared.execute(None, workspace.analyzer(), None, &memory, execute);
    assert_eq!(first_rows.rows.len(), 1);
    let row_bytes =
        brokk_bifrost_rql_api::engine::wrappers::estimated_unit_row_bytes(&first_rows.rows[0]);
    let sample_bytes = first_rows.gap_sites.retained_heap_bytes();
    assert!(first_rows.clone().memory_reservation.is_none());
    assert_eq!(memory.local_live_bytes(), 2 * row_bytes + sample_bytes);
    let retained_row_bytes = {
        let retained = batch.retained.lock().unwrap();
        let cached = &retained.units.values().next().unwrap().rows;
        assert_eq!(
            cached.memory_reservation.as_ref().unwrap().bytes(),
            row_bytes + sample_bytes
        );
        brokk_bifrost_rql_api::engine::wrappers::estimated_unit_row_bytes(&cached.rows[0])
    };

    let second_rows = shared.execute(None, workspace.analyzer(), None, &memory, execute);
    assert_eq!(second_rows.rows.len(), 1);
    assert_eq!(
        memory.local_live_bytes(),
        2 * row_bytes + retained_row_bytes + 2 * sample_bytes
    );
    let narrow = ExecutionMemoryBudget::new(row_bytes - 1, None);
    shared.execute(None, workspace.analyzer(), None, &narrow, || {
        assert_eq!(narrow.local_live_bytes(), 0);
        unit_result()
    });

    assert!(matches!(
        first_rows.completion,
        CodeQueryCompletion::Complete
    ));
    assert!(matches!(
        second_rows.completion,
        CodeQueryCompletion::Complete
    ));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
    drop(first_rows);
    drop(second_rows);
    assert_eq!(memory.local_live_bytes(), row_bytes + sample_bytes);
    drop(batch);
    assert_eq!(memory.local_live_bytes(), 0);
}

fn selector_policy(id: &str, opt_in: bool) -> LoadedPolicy {
    let completion = if opt_in {
        " :completion (inconclusive-on [depth_bound_reached])"
    } else {
        ""
    };
    crate::test_support::load_match_policy(&format!(
        r#"(policy
      :id "test.{id}" :name "Shared match" :message "Match" :severity warning
      :analysis (analysis :type match{completion}
        :selector (rql (language rust (call :callee (name "target"))))))"#
    ))
}

fn unit_result() -> UnitExecutionResult {
    UnitExecutionResult {
        gap_sites: Default::default(),
        memory_reservation: None,
        except_left_complete_empty: None,
        rows: Vec::new(),
        work: Default::default(),
        budgeted_work: Default::default(),
        depth_bound_status: None,
        depth_answers: Vec::new(),
        gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
        completion: CodeQueryCompletion::Complete,
        diagnostics: Vec::new(),
        truncated: false,
        reuse: Default::default(),
    }
}

#[test]
fn depth_opt_in_splits_identical_query_text_into_distinct_entries() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let plain = [selector_policy("a", false), selector_policy("b", false)];
    let opted = [selector_policy("c", true), selector_policy("d", true)];
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn target() {} fn caller() { target(); }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let batch = SubjectQueryBatch::new(
        workspace.analyzer(),
        plain.iter().chain(opted.iter()),
        &budget,
    );
    let query = executable_match_query(match_policy_query(&plain[0]).unwrap(), &budget).unwrap();
    assert_eq!(
        query.to_canonical_json(),
        executable_match_query(match_policy_query(&opted[0]).unwrap(), &budget)
            .unwrap()
            .to_canonical_json(),
        "the opt-in declaration is not part of the query text"
    );
    let handle = |depth_opt_in| {
        batch
            .query_units(
                &query,
                workspace.analyzer(),
                Some(&workspace),
                budget.query_limits(),
                depth_opt_in,
                false,
            )
            .expect("each bit has two consumers of this selector")
    };
    let executions = AtomicUsize::new(0);
    let execute = || {
        executions.fetch_add(1, Ordering::SeqCst);
        unit_result()
    };
    for depth_opt_in in [false, true, false, true] {
        handle(depth_opt_in).execute(
            None,
            workspace.analyzer(),
            None,
            &ExecutionMemoryBudget::unlimited(),
            execute,
        );
    }
    assert_eq!(
        executions.load(Ordering::SeqCst),
        2,
        "one execution per (query, bit); identical pairs are shared"
    );
    assert_eq!(
        batch
            .retained
            .lock()
            .expect("policy subject batch products mutex poisoned")
            .units
            .len(),
        2
    );
}

#[test]
fn depth_opt_in_consumers_of_other_bits_do_not_make_a_query_repeated() {
    let policies = [selector_policy("a", false), selector_policy("c", true)];
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn target() {} fn caller() { target(); }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let batch = SubjectQueryBatch::new(workspace.analyzer(), policies.iter(), &budget);
    let query = executable_match_query(match_policy_query(&policies[0]).unwrap(), &budget).unwrap();
    for depth_opt_in in [false, true] {
        assert!(
            batch
                .query_units(
                    &query,
                    workspace.analyzer(),
                    Some(&workspace),
                    budget.query_limits(),
                    depth_opt_in,
                    false,
                )
                .is_none(),
            "a single consumer per bit shares nothing (opt-in: {depth_opt_in})"
        );
    }
}

#[test]
fn subject_product_is_never_reused_across_consumer_options() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn subject() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let budget = PolicyBudget::default();
    let batch = SubjectQueryBatch::new(
        workspace.analyzer(),
        std::iter::empty::<&LoadedPolicy>(),
        &budget,
    );
    let rows = || {
        Arc::new(ExecutedQueryRows {
            gap_sites: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            _memory_reservation: None,
            _owner_reservation: None,
            items: Vec::new(),
            evidence: Vec::new(),
            depth_bound_status: None,
            completion: CodeQueryCompletion::Complete,
            truncated: false,
            diagnostics: Vec::new(),
            work: Default::default(),
            reuse: Default::default(),
            candidate_sites: None,
        })
    };
    let executions = AtomicUsize::new(0);
    let run = |depth_opt_in: bool, barrier_out_at_sinks: bool, guard: Option<&str>| {
        batch
            .reuse_or_execute(
                workspace.analyzer(),
                None,
                |retained| &mut retained.subjects,
                (
                    "subject".to_string(),
                    depth_opt_in,
                    barrier_out_at_sinks,
                    guard.map(str::to_string),
                    0,
                ),
                None,
                || {
                    executions.fetch_add(1, Ordering::SeqCst);
                    rows()
                },
            )
            .0
    };
    // Depth opt-in, outgoing sink barrier and guard identity each partition
    // the memo: every combination is its own product, and a later request in
    // any order gets back exactly its own.
    let keys = [None, Some("guard-a"), Some("guard-b")]
        .into_iter()
        .flat_map(|guard| {
            [(false, false), (true, false), (false, true), (true, true)]
                .map(|(depth, barrier)| (depth, barrier, guard))
        })
        .collect::<Vec<_>>();
    let products = keys
        .iter()
        .map(|(depth, barrier, guard)| run(*depth, *barrier, *guard))
        .collect::<Vec<_>>();
    assert_eq!(executions.load(Ordering::SeqCst), keys.len());
    for (index, product) in products.iter().enumerate() {
        for other in &products[index + 1..] {
            assert!(!Arc::ptr_eq(product, other));
        }
    }
    for (index, (depth, barrier, guard)) in keys.iter().enumerate().rev() {
        assert!(Arc::ptr_eq(
            &products[index],
            &run(*depth, *barrier, *guard)
        ));
    }
    assert_eq!(executions.load(Ordering::SeqCst), keys.len());
}

#[test]
#[hardwon("#21670: unproven semantic peaks must not enter shared query batches")]
fn subject_batch_does_not_reuse_unproven_memory_peak() {
    use brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause;
    use brokk_bifrost_analysis::analyzer::semantic::service::on_before_stored_semantic_hydration;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let source = |id: &str| {
        format!(
            r#"(policy
      :id "test.{id}" :name "Shared match" :message "Match" :severity warning
      :analysis (analysis :type match
        :selector (rql (language rust (call :callee (name "target"))))))"#
        )
    };
    let first = crate::test_support::load_match_policy(&source("first"));
    let second = crate::test_support::load_match_policy(&source("second"));
    let project = InlineTestProject::with_language(Language::Rust)
        .with_git()
        .file(
            "Case.rs",
            "pub fn case() { let mut a = 1; let b = 2; a = b; std::hint::black_box(a); }\n",
        )
        .build();
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
    let builder = WorkspaceAnalyzer::build_persisted_with_budget(
        project.project_dyn(),
        AnalyzerConfig::default(),
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1),
    )
    .unwrap();
    assert!(matches!(
        builder
            .ensure_semantic_ir_for_languages(&[Language::Rust], &cancellation, &cancellation)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::semantic_ir_backfill::SemanticIrEnsureOutcome::Ready(_)
    ));
    drop(builder);
    let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
        project.project_dyn(),
        AnalyzerConfig::default(),
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1),
    )
    .unwrap();
    let budget = PolicyBudget::default();
    let mut batch =
        SubjectQueryBatch::new(workspace.analyzer(), [&first, &second].into_iter(), &budget);
    let query =
        CodeQuery::from_sexp("(language rust (assignment-relations (procedure-of (callable))))")
            .unwrap();
    // Exercise the batch directly with the actual semantic query's identity.
    batch.repeated.insert((
        query.to_canonical_json().to_string(),
        false,
        false,
        None,
        budget.query_limits().max_pipeline_rows,
    ));
    let shared = batch
        .query_units(
            &query,
            workspace.analyzer(),
            Some(&workspace),
            budget.query_limits(),
            false,
            false,
        )
        .unwrap();
    let executions = AtomicUsize::new(0);
    let memory = ExecutionMemoryBudget::unlimited();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let entered = Rc::new(Cell::new(false));
    let entered_hook = entered.clone();
    on_before_stored_semantic_hydration(move || {
        entered_hook.set(true);
    });
    let execute = || {
        executions.fetch_add(1, Ordering::SeqCst);
        execute_code_query_unit(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            budget.query_limits(),
            None,
            CodeQueryExecutionScope::whole_workspace().with_execution_memory_budget(memory.clone()),
        )
    };
    let first_rows = shared.execute(None, workspace.analyzer(), None, &memory, execute);
    assert!(
        entered.get(),
        "the stored hydration hook must run inside the query"
    );
    assert!(!first_rows.rows.is_empty());
    assert!(matches!(
        first_rows.completion,
        CodeQueryCompletion::Complete
    ));
    assert_eq!(
        first_rows.reuse,
        ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused)
    );
    let second_rows = shared.execute(None, workspace.analyzer(), None, &memory, execute);
    assert!(!second_rows.rows.is_empty());
    assert_eq!(executions.load(Ordering::SeqCst), 2);
}
