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
        guard_identity: None,
    };
    let slice = IntersectPrefixSlice {
        query: &query,
        execution: &execution,
        seeds: &files,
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
        brokk_bifrost_rql::structural::CodeQueryCompletion::Cancelled
    );
}
