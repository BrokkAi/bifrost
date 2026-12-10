use super::*;
use crate::inline_project::InlineTestProject;
use crate::units::{IncrementalBaseState, UnitSnapshots, WorkspaceUnitInputs, workspace_snapshot};
use brokk_bifrost_analysis::analyzer::ChangedFacts;
use brokk_bifrost_analysis::{AnalyzerConfig, FilesystemProject};
use brokk_bifrost_test_macros::hardwon;
use std::sync::Mutex;

/// A slice whose units only count themselves, and which cancels the request
/// token once `cancel_after` units have run. Nothing it computes is published,
/// so the loop recomputes every unit it visits.
struct CountingSlice<'t> {
    executed: Cell<usize>,
    cancel_after: usize,
    token: &'t CancellationToken,
    /// When the token fired, so the stop is timed from the signal.
    cancelled_at: Cell<Option<Instant>>,
}

/// Units merged, units skipped for budget, and the units reported cancelled
/// when the loop stopped early.
type CountingOutput = (usize, usize, Option<usize>);

impl UnitSlice for CountingSlice<'_> {
    type Capture<'a> = ();
    type Seed = usize;
    type Prefix = ();
    type Error = std::convert::Infallible;
    type BudgetState = ();
    type Allowance = ();
    type Merged = usize;
    type Output = CountingOutput;

    fn remaining(&self, _: &()) -> Option<()> {
        Some(())
    }
    fn prefix(&self, _: &usize, _: ()) -> Result<(), Self::Error> {
        let executed = self.executed.get() + 1;
        self.executed.set(executed);
        if executed == self.cancel_after {
            self.token.cancel();
            self.cancelled_at.set(Some(Instant::now()));
        }
        Ok(())
    }
    fn decode(
        &self,
        _: &usize,
        _: PolicyUnitProduct,
        _: &[ReadKey],
    ) -> Result<(), UnitDecodeError> {
        Err(UnitDecodeError::Corrupt)
    }
    fn encode(&self, _: &()) -> PolicyUnitProduct {
        unimplemented!("a counting unit is never published")
    }
    fn publishable(&self, _: &()) -> bool {
        false
    }
    fn capture(&self, _: &dyn IAnalyzer) {}
    fn failure(&self, error: Self::Error, _: Vec<()>) -> CountingOutput {
        match error {}
    }
    fn merge(&self, products: impl IntoIterator<Item = ()>) -> usize {
        products.into_iter().count()
    }
    fn suffix(&self, merged: usize, skipped: usize) -> CountingOutput {
        (merged, skipped, None)
    }
    fn cancelled(&self, merged: usize, skipped: usize, cancelled: usize) -> CountingOutput {
        (merged, skipped, Some(cancelled))
    }
}

#[test]
#[hardwon(
    "#14830: a cancelled policy still visited every remaining unit, 18k and 110k units per stop"
)]
fn cancellation_reports_remaining_units_without_visiting_them() {
    const UNITS: usize = 100_000;
    const CANCEL_AFTER: usize = 10;
    let fixture = InlineTestProject::with_language(Language::TypeScript)
        .with_git()
        .file("a.ts", "export function a() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let registry = crate::test_support::registry_with_policy(
        "test:cancelled-units",
        r#"(policy
        :id "test.cancelled-units" :name "Cancelled units" :message "Matched" :severity warning
        :analysis (analysis :type match :selector (rql (language typescript (function :name "a")))))"#,
        "policy",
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
    let budget = PolicyBudget::builder().build().unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
    let blob = Oid::from_bytes(&[7; 20]).unwrap();
    let keys = (0..UNITS)
        .map(|index| {
            inputs.unit_key(
                policy,
                UnitPartition::Seed {
                    language: Language::TypeScript,
                    rel_path: format!("generated/unit_{index}.ts").into(),
                    blob,
                },
            )
        })
        .collect::<Vec<_>>();
    let token = CancellationToken::new();
    let slice = CountingSlice {
        executed: Cell::new(0),
        cancel_after: CANCEL_AFTER,
        token: &token,
        cancelled_at: Cell::new(None),
    };
    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
    let mut attempt = UnitAttempt::default();
    let (merged, skipped, cancelled) = evaluate_reusable_slice_with_state(
        &slice,
        (0..UNITS).zip(keys.iter()),
        &mut (),
        &mut reuse,
        &mut attempt,
        workspace.analyzer(),
        Some(&token),
    )
    .expect("a counting slice never widens");
    // Reported, not asserted: wall-clock bounds flake on shared hosts. The
    // counts below are what make the stop bounded.
    eprintln!(
        "cancellation to report: {:?} for {} remaining units",
        slice
            .cancelled_at
            .get()
            .expect("the slice fired the token")
            .elapsed(),
        UNITS - CANCEL_AFTER
    );
    // The unit that fired the token is the one in flight; no unit starts after it.
    assert_eq!(slice.executed.get(), CANCEL_AFTER);
    assert_eq!(merged, CANCEL_AFTER);
    assert_eq!(skipped, 0);
    assert_eq!(cancelled, Some(UNITS - CANCEL_AFTER));
}

#[test]
#[hardwon(
    "#14830: review found a set-query prefix cancelled after a finished seed panicked summing per-step counts"
)]
fn a_set_query_cancelled_after_a_finished_prefix_keeps_its_work() {
    let fixture = InlineTestProject::with_language(Language::TypeScript)
        .with_git()
        .file("a.ts", "export function a() {}\n")
        .file("b.ts", "export function b() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let branch = serde_json::json!({"languages": ["typescript"], "match": {"kind": "function"}});
    let query =
        CodeQuery::from_json(&serde_json::json!({"intersect": [branch.clone(), branch]})).unwrap();
    let limits = CodeQueryExecutionLimits::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let execution = UnitQueryExecution {
        memory_budget:
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited(),
        analyzer,
        flow_state: (&flow).into(),
        workspace: Some(&workspace),
        cancellation: None,
        limits,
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
    // The first seed's prefix finished, so it carries one count per plan
    // node; the token fired before the second seed started.
    let prefix = slice.prefix(&files[0], limits).unwrap();
    let counts = prefix
        .budgeted_work
        .step_outputs
        .clone()
        .expect("a finished prefix counted its steps");
    assert!(!counts.is_empty());
    let rows = slice.cancelled(vec![prefix], 0, files.len() - 1);
    assert_eq!(rows.budgeted_work.step_outputs, Some(counts));
    assert!(rows.items.is_empty());
    assert!(rows.truncated);
    assert_eq!(
        rows.completion(),
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Cancelled
    );
}

#[test]
fn cancelling_during_admitted_replay_stops_rows_and_reports_cancelled() {
    use crate::units::{InMemoryPolicyUnitStore, PolicyUnitStore};
    use std::collections::BTreeSet;

    // The verification receipt is process-wide, so isolate its exact counts.
    const CHILD_ENV: &str = "BIFROST_C1_REPLAY_CANCEL_TEST_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("cancelling_during_admitted_replay_stops_rows_and_reports_cancelled")
            .arg("--test-threads=1")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .expect("run isolated replay cancellation control");
        assert!(
            output.status.success(),
            "replay cancellation control failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        return;
    }

    let fixture = InlineTestProject::with_language(Language::Python)
        .with_git()
        .file(
            "a.py",
            "def first():\n    pass\ndef second():\n    pass\ndef third():\n    pass\n",
        )
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        Arc::new(FilesystemProject::new(fixture.root()).unwrap()),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let file = fixture.file("a.py");
    let registry = crate::test_support::registry_with_policy(
        "test:c1-cancel-replay",
        r#"(policy :id "test.c1-cancel-replay" :name "Replay" :message "Match"
          :severity warning :analysis (analysis :type match
          :selector (rql (language python (function)))))"#,
        "valid replay policy",
    );
    let policy = registry.policies().next().unwrap();
    let query = CodeQuery::from_sexp("(language python (function))").unwrap();
    let budget = PolicyBudget::default();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let mut stored_rows = execute_code_query_unit(
        analyzer,
        &flow,
        Some(&workspace),
        &query,
        budget.query_limits(),
        None,
        CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&file), &files),
    );
    assert_eq!(stored_rows.rows.len(), 3);
    assert!(check_exhaustive_rows(&stored_rows).is_ok());
    // These rows have no portable native file identity, so the verifier need
    // not enter H. This makes the cancellation checkpoint sequence exact.
    for row in &mut stored_rows.rows {
        row.evidence.nonportable_native_path = true;
    }
    stored_rows.memory_reservation = None;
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
    let mut unit_store = InMemoryPolicyUnitStore::new();
    unit_store.publish(PolicyUnit::new(
        key.clone(),
        analyzer.selected_parse_variant(&file),
        PolicyUnitProduct::Rows(stored_rows),
        Vec::new(),
        BudgetMode::Exhaustive,
        vec![snapshot],
    ));
    let store = Mutex::new(unit_store);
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
    // Loop entry and replay admission each check once; the replay observer
    // checks before the row loop and twice per nonportable row. Stop on the
    // second row's first check, after exactly one row was accounted.
    let token = CancellationToken::cancel_after_checks_for_test(6);
    let execution = UnitQueryExecution {
        memory_budget: ExecutionMemoryBudget::unlimited(),
        flow_state: (&flow).into(),
        analyzer,
        workspace: Some(&workspace),
        cancellation: Some(&token),
        limits: budget.query_limits(),
        depth_opt_in: false,
        barrier_out_at_sinks: false,
        workspace_files: &files,
        subject_batch: None,
        guard_identity: None,
    };
    let observer = Arc::new(crate::anchor_verifier::AnchorVerifier::with_host_cache(
        Some(BTreeSet::from([Language::Python])),
        crate::anchor_verifier::AnchorHostCache::new(None),
    ));
    let slice = FileQuerySlice {
        query: &query,
        execution: &execution,
        require_seed_path: false,
        crossed_seed: Cell::new(false),
        sample_reservations: std::cell::RefCell::new(Vec::new()),
        observer: Some(observer.clone()),
        execute: |_: (&ProjectFile, CodeQueryExecutionLimits)| {
            panic!("the published unit must be replayed")
        },
    };
    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
    reuse.prefetch(std::slice::from_ref(&key), None).unwrap();
    let mut attempt = UnitAttempt::default();
    let before = crate::anchor_verifier::counts();
    let result = evaluate_reusable_slice(
        &slice,
        [(&file, &key)],
        &mut reuse,
        &mut attempt,
        analyzer,
        Some(&token),
    )
    .unwrap();
    let after = crate::anchor_verifier::counts();
    assert!(token.cancel_after_checks_tripped_for_test());
    assert_eq!(attempt.reused, 1);
    assert_eq!(attempt.recomputed, 0);
    assert!(!attempt.all_recomputed_published);
    assert_eq!(after.unverifiable - before.unverifiable, 1);
    assert_eq!(after.interrupted - before.interrupted, 1);
    assert_eq!(
        result.completion(),
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Cancelled
    );
    assert!(result.items.is_empty());

    // A live explicit token must not mask cancellation on the analyzer's
    // active request token.
    let explicit = CancellationToken::new();
    let active = CancellationToken::new();
    let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &active);
    active.cancel();
    let execution = UnitQueryExecution {
        cancellation: Some(&explicit),
        ..execution
    };
    let slice = FileQuerySlice {
        query: &query,
        execution: &execution,
        require_seed_path: false,
        crossed_seed: Cell::new(false),
        sample_reservations: std::cell::RefCell::new(Vec::new()),
        observer: Some(observer),
        execute: |_: (&ProjectFile, CodeQueryExecutionLimits)| {
            panic!("cancelled replay must not execute")
        },
    };
    let mut reuse = UnitReuse::new(policy, &context, &budget, &flow);
    let mut attempt = UnitAttempt::default();
    let before = crate::anchor_verifier::counts();
    let result = evaluate_reusable_slice(
        &slice,
        [(&file, &key)],
        &mut reuse,
        &mut attempt,
        analyzer,
        Some(&explicit),
    )
    .unwrap();
    let after = crate::anchor_verifier::counts();
    assert_eq!(after.unverifiable, before.unverifiable);
    assert_eq!(after.interrupted - before.interrupted, 1);
    assert_eq!(
        result.completion(),
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Cancelled
    );
}
