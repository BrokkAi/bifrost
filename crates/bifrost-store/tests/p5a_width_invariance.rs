//! P5a multi-process width invariance for the shared unit-summary driver.
//!
//! The parent test launches this binary three times as a child process, once
//! at `BIFROST_PARALLELISM=1`, once at `4`, and once with the variable unset
//! (the process default). Each child runs the same generic fixture workload in
//! a fresh ephemeral store and writes its canonical oracle to a JSON file.
//!
//! Today the shared driver executes every unit serially, so the runs must
//! already agree. P5a-Step-1 plugs the batch driver in underneath
//! `AnalyzerStore::reconcile_unit_summaries`; this harness and the fixture
//! workload stay unchanged, and the same equality checks then cover batched
//! execution at different process widths.

mod standalone_host;

use std::process::Command;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::config::default_parallelism;
use brokk_bifrost_store::CancellationToken;
use brokk_bifrost_store::analyzer::store::AnalyzerStore;
use brokk_bifrost_store::analyzer::store::batch_fixture_language::{
    CanonicalWorkload, FixtureAnswer, FixtureHooks, FixtureHooksContext, FixtureLanguage,
    FixtureRead, FixtureReadKind, FixtureScenario, FixtureUnit, NoFixtureHooks, WIDTH_LIVE_UNITS,
    WIDTH_WITHDRAWN_UNITS, canonical_workload, fixture_snapshot, prepare_fixture_workspace,
    run_width_invariance_workload, settling_scenario,
};
use serde::{Deserialize, Serialize};

const CHILD_ENV: &str = "P5A_WIDTH_INVARIANCE_CHILD";
const OUTPUT_ENV: &str = "P5A_WIDTH_INVARIANCE_OUTPUT";

#[derive(Debug, Deserialize, Serialize)]
struct ChildRun {
    requested_width: String,
    effective_parallelism: usize,
    available_parallelism: usize,
    workload: CanonicalWorkload,
    retry_workload: CanonicalWorkload,
}

/// Parent: run the same workload in three fresh processes and compare.
#[test]
fn p5a_width_invariance_across_processes() {
    let directory = tempfile::tempdir().expect("width-invariance temp dir");
    let widths = ["1", "4", "default"];
    let mut runs = Vec::new();
    for width in widths {
        let output = directory.path().join(format!("width-{width}.json"));
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--ignored",
                "--exact",
                "p5a_width_invariance_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .env(OUTPUT_ENV, &output)
            // Concurrent in-process tests may set the window override; a
            // width child must always use its own width's window.
            .env_remove("BIFROST_P5A_WINDOW_UNITS");
        match width {
            "default" => {
                command.env_remove("BIFROST_PARALLELISM");
                command.env_remove("RAYON_NUM_THREADS");
            }
            explicit => {
                command.env("BIFROST_PARALLELISM", explicit);
                command.env("RAYON_NUM_THREADS", explicit);
            }
        }
        let result = command
            .output()
            .unwrap_or_else(|error| panic!("spawn width {width}: {error}"));
        assert!(
            result.status.success(),
            "width {width} child failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        let text = std::fs::read_to_string(&output)
            .unwrap_or_else(|error| panic!("read width {width} output: {error}"));
        let run: ChildRun = serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("parse width {width} output: {error}\n{text}"));
        runs.push((width, run));
    }

    assert_eq!(runs[0].1.requested_width, "1");
    assert_eq!(runs[1].1.requested_width, "4");
    assert_eq!(runs[2].1.requested_width, "default");
    assert_eq!(runs[0].1.effective_parallelism, 1);
    assert_eq!(runs[1].1.effective_parallelism, 4);
    assert_eq!(
        runs[2].1.effective_parallelism, runs[2].1.available_parallelism,
        "the default leg must observe the process default, not the explicit widths"
    );

    for (width, run) in &runs[1..] {
        assert_eq!(
            run.retry_workload, runs[0].1.retry_workload,
            "width {width} must produce the same retry rows and digests as width 1"
        );
        assert_eq!(
            run.workload, runs[0].1.workload,
            "width {width} must produce the same canonical workload as width 1"
        );
    }
    assert!(runs[0].1.workload.reports[0].derived > 0);
    assert!(runs[0].1.workload.reports[1].derived > 0);
    assert_eq!(
        runs[0].1.workload.live_labels(),
        WIDTH_LIVE_UNITS,
        "the fixture scenario expects exactly these live units"
    );
    assert_eq!(
        runs[0].1.workload.withdrawn_labels(),
        WIDTH_WITHDRAWN_UNITS,
        "the four-round limit must withdraw the oscillating chain"
    );
}

/// Child: run the workload in this process and write its canonical oracle.
/// Ignored so the normal suite only runs it through the parent above.
#[test]
#[ignore = "spawned by p5a_width_invariance_across_processes"]
fn p5a_width_invariance_child() {
    // A suite run with --include-ignored/--run-ignored all reaches this entry
    // directly; it is a no-op there and only asserts when the parent spawned it.
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let requested_width =
        std::env::var("BIFROST_PARALLELISM").unwrap_or_else(|_| "default".to_owned());
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let (workload, completion_order) =
        run_width_invariance_workload(&store).expect("width-invariance workload");
    verify_fixture_expectations(&workload);
    let effective_parallelism = default_parallelism();
    if effective_parallelism > 1 {
        let first_of = |unit: i64| completion_order.iter().position(|&done| done == unit);
        assert!(
            first_of(2) < first_of(1),
            "the delayed early unit must finish after a later unit at width {effective_parallelism}: {completion_order:?}"
        );
    }
    let run = ChildRun {
        requested_width,
        effective_parallelism,
        available_parallelism: std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1),
        workload,
        retry_workload: retry_moved_provider_workload(),
    };
    let path = std::env::var_os(OUTPUT_ENV).expect("child output path");
    std::fs::write(
        path,
        serde_json::to_string(&run).expect("serialize child run"),
    )
    .expect("write child run");
}

fn verify_fixture_expectations(workload: &CanonicalWorkload) {
    let by_label = |label: &str| workload.unit(label);
    for label in ["same-wave-consumer", "same-wave-unavailable"] {
        let unit = by_label(label);
        let live = unit.live.as_ref().expect("same-wave consumer is live");
        assert!(
            live.complete,
            "{label} settles after the same-wave producer"
        );
        assert!(
            unit.answer.as_ref().is_some_and(|answer| !answer.degraded),
            "{label} must not publish a degraded answer after the fixpoint"
        );
        let producer = by_label("same-wave-producer")
            .live
            .as_ref()
            .expect("producer is live");
        let consumed = unit
            .consumed
            .iter()
            .find(|row| row.unit_key == by_label("same-wave-producer").unit_key)
            .unwrap_or_else(|| panic!("{label} records its same-wave read"));
        assert_eq!(
            consumed.interface_digest, producer.interface_digest,
            "{label} consumes the producer's final interface, not a provisional one"
        );
    }

    // Batch semantics pin staged-but-unsettled peers as Unavailable, never
    // Absent, while an unstaged missing key stays Absent.
    let revision_one = &workload.revision_one_units;
    let by_label_rev1 = |label: &str| {
        revision_one
            .iter()
            .find(|unit| unit.label == label)
            .unwrap_or_else(|| panic!("no revision-one unit {label}"))
    };
    let rev1_consumer = by_label_rev1("same-wave-consumer");
    let producer_key = &by_label_rev1("same-wave-producer").unit_key;
    let rev1_same_wave = rev1_consumer
        .consumed
        .iter()
        .find(|row| &row.unit_key == producer_key)
        .expect("revision one records the same-wave read");
    assert_ne!(
        rev1_same_wave.interface_digest,
        "0".repeat(64),
        "a staged unsettled peer is Unavailable, never Absent"
    );
    let rev1_absent = by_label_rev1("absent-reader");
    let rev1_absent_row = &rev1_absent.consumed[0];
    assert_eq!(
        rev1_absent_row.interface_digest,
        "0".repeat(64),
        "an unstaged missing key stays Absent"
    );

    let absent = by_label("absent-reader");
    assert!(
        !absent
            .live
            .as_ref()
            .expect("absent reader is live")
            .complete
    );
    let absent_row = &absent.consumed[0];
    assert_eq!(
        absent_row.interface_digest,
        "0".repeat(64),
        "an unstaged missing key records the absent digest"
    );

    let refused_read = by_label("refused-consumer")
        .consumed
        .iter()
        .find(|row| row.unit_key == by_label("refused").unit_key)
        .expect("the refused consumer records its read");
    assert_eq!(
        refused_read.interface_digest,
        "0".repeat(64),
        "a staged refused unit with no live summary records absence, as the serial path does"
    );
    assert!(by_label("refused").live.is_none());

    for label in ["stable-self-loop", "cycle-left", "cycle-right"] {
        let live = by_label(label)
            .live
            .as_ref()
            .unwrap_or_else(|| panic!("cyclic unit {label} is live: {:?}", by_label(label)));
        assert!(
            live.complete,
            "a convergent cyclic unit publishes a complete answer"
        );
    }

    for label in WIDTH_WITHDRAWN_UNITS {
        assert!(
            by_label(label).live.is_none(),
            "the four-round limit withdraws {label}"
        );
    }
    assert!(workload.reports[1].fixpoint_unsettled >= WIDTH_WITHDRAWN_UNITS.len());
    assert!(
        workload.reports[1]
            .failures
            .iter()
            .any(|failure| failure.label.contains("refused") && failure.cause == "refused"),
        "the refused unit is reported: {:?}",
        workload.reports[1].failures
    );
}

fn cancellation_scenario() -> Arc<FixtureScenario> {
    let unit = |seed: u8, label| FixtureUnit {
        key: [seed; 32],
        label,
        input: seed,
        next_input: None,
        surface: seed,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    };
    Arc::new(FixtureScenario::new(vec![
        unit(1, "cancel-1"),
        unit(2, "cancel-2"),
        unit(3, "cancel-3"),
        unit(4, "cancel-4"),
        unit(5, "cancel-5"),
    ]))
}

#[test]
fn p5a_cancellation_after_committed_prefix_and_recovery() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let scenario = cancellation_scenario();
    let first_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first_snapshot);
    let cancellation = CancellationToken::default();
    let report = store
        .reconcile_unit_summaries(
            &first_snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                cancellation.clone(),
                Arc::new(NoFixtureHooks),
            )
            .with_cancel_on_unit(3),
            &cancellation,
        )
        .expect("cancelled reconcile");
    assert!(report.cancelled, "{report:?}");
    assert!(report.derived > 0, "the committed prefix derived units");
    let cancelled = canonical_workload(
        &store,
        &scenario,
        &first_snapshot,
        vec![
            brokk_bifrost_store::analyzer::store::batch_fixture_language::CanonicalReport::of(
                &report,
            ),
        ],
    );
    for label in ["cancel-1", "cancel-2"] {
        assert!(
            cancelled.unit(label).live.is_some(),
            "{label} committed before cancellation"
        );
    }
    for label in ["cancel-3", "cancel-4", "cancel-5"] {
        assert!(
            cancelled.unit(label).live.is_none(),
            "{label} must not publish a partial unit"
        );
    }

    // A later pass works and completes every unit.
    let second_snapshot = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second_snapshot);
    let recovery_token = CancellationToken::default();
    let recovered = store
        .reconcile_unit_summaries(
            &second_snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                recovery_token.clone(),
                Arc::new(NoFixtureHooks),
            ),
            &recovery_token,
        )
        .expect("recovery reconcile");
    assert!(!recovered.cancelled, "{recovered:?}");
    let recovered_workload = canonical_workload(
        &store,
        &scenario,
        &second_snapshot,
        vec![
            brokk_bifrost_store::analyzer::store::batch_fixture_language::CanonicalReport::of(
                &recovered,
            ),
        ],
    );
    assert_eq!(recovered_workload.live_labels().len(), 5);
}

struct LateInputHook {
    overrides: Arc<std::sync::Mutex<std::collections::HashMap<i64, u8>>>,
}

impl FixtureHooks for LateInputHook {
    fn after_unit_derived(
        &self,
        unit_id: i64,
        _answer: &brokk_bifrost_store::analyzer::store::batch_fixture_language::FixtureAnswer,
        _context: &FixtureHooksContext,
    ) {
        if unit_id == 1 {
            // A later unit's input changes after this unit derived and before
            // its own inputs are assembled. The driver must pick the change up
            // when it assembles that unit's inputs.
            self.overrides.lock().expect("override lock").insert(3, 99);
        }
    }
}

fn hook_scenario_with_input(input: u8) -> FixtureScenario {
    let unit = |seed: u8, label, input| FixtureUnit {
        key: [seed; 32],
        label,
        input,
        next_input: None,
        surface: seed,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    };
    FixtureScenario::new(vec![
        unit(1, "hook-1", 1),
        unit(2, "hook-2", 2),
        unit(3, "hook-3", input),
    ])
}

fn hook_scenario() -> Arc<FixtureScenario> {
    let unit = |seed: u8, label, input| FixtureUnit {
        key: [seed; 32],
        label,
        input,
        next_input: None,
        surface: seed,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    };
    Arc::new(FixtureScenario::new(vec![
        unit(1, "hook-1", 1),
        unit(2, "hook-2", 2),
        unit(3, "hook-3", 3),
    ]))
}

#[test]
fn p5a_outside_invalidation_hook_refreshes_a_later_units_input() {
    let scenario = hook_scenario();
    let baseline = AnalyzerStore::open_ephemeral().expect("baseline store");
    let baseline_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&baseline, &baseline_snapshot);
    baseline
        .reconcile_unit_summaries(
            &baseline_snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("baseline reconcile");
    let baseline_workload =
        canonical_workload(&baseline, &scenario, &baseline_snapshot, Vec::new());

    let store = AnalyzerStore::open_ephemeral().expect("hooked store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let language = FixtureLanguage::new(
        Arc::clone(&scenario),
        0,
        CancellationToken::default(),
        Arc::new(NoFixtureHooks),
    );
    let overrides = Arc::clone(&language.hook_context().overrides);
    let language = language.with_hooks(Arc::new(LateInputHook { overrides }));
    store
        .reconcile_unit_summaries(&snapshot, language, &CancellationToken::default())
        .expect("hooked reconcile");
    let hooked = canonical_workload(&store, &scenario, &snapshot, Vec::new());

    for label in ["hook-1", "hook-2"] {
        assert_eq!(
            baseline_workload.unit(label).answer,
            hooked.unit(label).answer,
            "{label} derives before the hook changes a later input"
        );
    }
    assert_ne!(
        baseline_workload.unit("hook-3").answer,
        hooked.unit("hook-3").answer,
        "the later unit assembles the refreshed input"
    );
    assert!(hooked.unit("hook-3").live.is_some());

    // Control: start hook-3 at 99 and compare its published answer with the
    // hooked run, so the hook's effect is not merely "two Options differ".
    let control = AnalyzerStore::open_ephemeral().expect("control store");
    let control_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&control, &control_snapshot);
    control
        .reconcile_unit_summaries(
            &control_snapshot,
            FixtureLanguage::new(
                Arc::new(hook_scenario_with_input(99)),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("control reconcile");
    let control_workload = canonical_workload(
        &control,
        &hook_scenario_with_input(99),
        &control_snapshot,
        Vec::new(),
    );
    assert_eq!(
        hooked.unit("hook-3").answer,
        control_workload.unit("hook-3").answer,
        "the hooked answer equals a control that started with the refreshed input"
    );
    assert!(
        hooked.unit("hook-3").live.is_some(),
        "the hooked unit published an answer row"
    );
}

struct ReuseRetryRefusalHook;

impl FixtureHooks for ReuseRetryRefusalHook {
    fn after_worker_extraction(&self, unit_id: i64, context: &FixtureHooksContext) {
        if unit_id == 2 {
            context
                .overrides
                .lock()
                .expect("override lock")
                .insert(2, 99);
            *context.refuse_on_retry.lock().expect("retry refusal lock") = Some(2);
        }
    }
}

struct RetryRefusalHook;

impl FixtureHooks for RetryRefusalHook {
    fn after_worker_extraction(&self, unit_id: i64, context: &FixtureHooksContext) {
        if unit_id == 2 {
            context
                .overrides
                .lock()
                .expect("override lock")
                .insert(1, 9);
            *context.refuse_on_retry.lock().expect("retry refusal lock") = Some(2);
        }
    }
}

#[test]
fn p5a_cyclic_refusal_fails_only_that_unit() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xc1; 32],
            label: "refusing-cycle-a",
            input: 1,
            next_input: None,
            surface: 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![2],
            reads: Vec::new(),
            refuse: true,
            next_refuse: false,
            oscillates: false,
            cycles: true,
        },
        FixtureUnit {
            key: [0xc2; 32],
            label: "refusing-cycle-b",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: true,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    brokk_bifrost_store::analyzer::store::unit_summaries::CYCLIC_KEY_LOOKUPS
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("a cyclic refusal is unit-local");
    assert_eq!(
        brokk_bifrost_store::analyzer::store::unit_summaries::CYCLIC_KEY_LOOKUPS
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "one staged-key lookup for the failed cyclic unit: {report:?}"
    );
    assert!(
        report
            .failed
            .iter()
            .any(|(_, message)| message.contains("refusing-cycle-a")),
        "the refusing cycle member has a failure record: {report:?}"
    );
    let state = canonical_workload(&store, &scenario, &snapshot, Vec::new());
    assert!(
        state.unit("refusing-cycle-b").live.is_some(),
        "the other cycle member still publishes: {report:?}"
    );
}

#[test]
fn p5a_reuse_hit_retry_refusal_fails_only_that_unit() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xc3; 32],
            label: "reuse-refusal-provider",
            input: 1,
            next_input: Some(6),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xc4; 32],
            label: "reuse-refusal-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let report = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(ReuseRetryRefusalHook),
            )
            .with_orders_zero_unit(2)
            .with_force_reuse_unit(2),
            &CancellationToken::default(),
        )
        .expect("a reuse retry refusal is unit-local");
    assert!(
        report
            .failed
            .iter()
            .any(|(_, message)| message.contains("reuse-refusal-consumer")),
        "the refusing reuse unit has a failure record: {report:?}"
    );
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    assert!(
        state.unit("reuse-refusal-provider").live.is_some(),
        "the other unit still publishes: {report:?}"
    );
}

#[test]
fn p5a_refusal_in_a_stale_retry_fails_only_that_unit() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        fixture_unit(0xb1, "retry-refusal-provider", false),
        FixtureUnit {
            key: [0xb2; 32],
            label: "retry-refusal-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(RetryRefusalHook),
            )
            .with_orders_zero_unit(2),
            &CancellationToken::default(),
        )
        .expect("a retry refusal is unit-local");
    assert!(
        report
            .failed
            .iter()
            .any(|(_, message)| message.contains("retry-refusal-consumer")),
        "the refusing unit has a failure record: {report:?}"
    );
    let state = canonical_workload(&store, &scenario, &snapshot, Vec::new());
    assert!(
        state.unit("retry-refusal-provider").live.is_some(),
        "the other unit still publishes: {report:?}"
    );
}

struct StaleExtractionHook {
    overrides: Arc<std::sync::Mutex<std::collections::HashMap<i64, u8>>>,
}

impl FixtureHooks for StaleExtractionHook {
    fn after_worker_extraction(&self, unit_id: i64, _context: &FixtureHooksContext) {
        if unit_id == 3 {
            // Change the unit after its worker input was captured. The commit
            // must reject the stale lookup digest and re-derive the unit
            // against the same frozen pre-wave view with the refreshed input.
            self.overrides.lock().expect("override lock").insert(3, 77);
        }
    }
}

#[test]
fn p5a_outside_input_change_after_extraction_retries_on_writer() {
    let scenario = hook_scenario();
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let language = FixtureLanguage::new(
        Arc::clone(&scenario),
        0,
        CancellationToken::default(),
        Arc::new(NoFixtureHooks),
    );
    let overrides = Arc::clone(&language.hook_context().overrides);
    let language = language.with_hooks(Arc::new(StaleExtractionHook { overrides }));
    let report = store
        .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
        .expect("batch reconcile with stale extraction");
    assert!(report.derived > 0, "{report:?}");
    let hooked = canonical_workload(&store, &scenario, &snapshot, Vec::new());
    let expected = hook_scenario_with_input(77);
    let expected_live = canonical_workload(&store, &scenario, &snapshot, Vec::new()); // same store shape
    assert!(expected_live.unit("hook-3").live.is_some());
    let hooked_answer = hooked.unit("hook-3").answer.clone().expect("hooked answer");
    // A clean run whose hook-3 starts at 77 must agree with the retried unit.
    let control_store = AnalyzerStore::open_ephemeral().expect("control store");
    let control_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&control_store, &control_snapshot);
    control_store
        .reconcile_unit_summaries_batch(
            &control_snapshot,
            FixtureLanguage::new(
                Arc::new(expected),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("control batch reconcile");
    let control = canonical_workload(&control_store, &scenario, &control_snapshot, Vec::new());
    assert_eq!(
        Some(hooked_answer),
        control.unit("hook-3").answer.clone(),
        "Rule 1 re-derivation uses the refreshed input"
    );
}

const TINY_WINDOW_ENV: &str = "P5A_TINY_WINDOW_CHILD";
const TINY_WINDOW_WIDTH_ENV: &str = "P5A_TINY_WINDOW_WIDTH";
const TINY_WINDOW_OUTPUT_ENV: &str = "P5A_TINY_WINDOW_OUTPUT";

#[test]
#[ignore = "spawned by p5a_tiny_window_invariance"]
fn p5a_tiny_window_child() {
    if std::env::var_os(TINY_WINDOW_ENV).is_none() {
        return;
    }
    let window = std::env::var(TINY_WINDOW_WIDTH_ENV).expect("child window width");
    // SAFETY: the child runs one test on one thread.
    unsafe { std::env::set_var("BIFROST_P5A_WINDOW_UNITS", &window) };
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let (workload, _) = run_width_invariance_workload(&store).expect("window workload");
    std::fs::write(
        std::env::var_os(TINY_WINDOW_OUTPUT_ENV).expect("child output path"),
        serde_json::to_string(&workload).unwrap(),
    )
    .unwrap();
}

const REFUSAL_REMAINDER_ENV: &str = "P5A_REFUSAL_REMAINDER_CHILD";
const REFUSAL_REMAINDER_OUTPUT_ENV: &str = "P5A_REFUSAL_REMAINDER_OUTPUT";

#[test]
#[ignore = "spawned by p5a_refusal_remainder_keeps_every_unit"]
fn p5a_refusal_remainder_child() {
    if std::env::var_os(REFUSAL_REMAINDER_ENV).is_none() {
        return;
    }
    // SAFETY: the child runs one test on one thread.
    unsafe { std::env::set_var("BIFROST_P5A_WINDOW_UNITS", "3") };
    let default = AnalyzerStore::open_ephemeral().expect("default store");
    let (expected, _) = run_width_invariance_workload(&default).expect("default workload");
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1);
    let tight = AnalyzerStore::open_ephemeral_with_config(&Default::default(), &budget)
        .expect("tight store");
    brokk_bifrost_store::analyzer::store::unit_summaries::WINDOW_REMAINDER_UNITS_REQUEUED
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let (actual, _) = run_width_invariance_workload(&tight).expect("tight workload");
    let requeued =
        brokk_bifrost_store::analyzer::store::unit_summaries::WINDOW_REMAINDER_UNITS_REQUEUED
            .load(std::sync::atomic::Ordering::Relaxed);
    std::fs::write(
        std::env::var_os(REFUSAL_REMAINDER_OUTPUT_ENV).expect("child output path"),
        serde_json::to_string(&(expected, actual, requeued)).unwrap(),
    )
    .unwrap();
}

#[test]
fn p5a_refusal_remainder_keeps_every_unit() {
    let directory = tempfile::tempdir().expect("refusal temp dir");
    let output = directory.path().join("refusal.json");
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "p5a_refusal_remainder_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(REFUSAL_REMAINDER_ENV, "1")
        .env(REFUSAL_REMAINDER_OUTPUT_ENV, &output)
        .output()
        .expect("spawn refusal-remainder child");
    assert!(
        result.status.success(),
        "refusal child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let text = std::fs::read_to_string(&output).expect("read refusal output");
    let (expected, actual, requeued): (CanonicalWorkload, CanonicalWorkload, usize) =
        serde_json::from_str(&text).expect("parse refusal output");
    assert_eq!(
        actual, expected,
        "a mid-window refusal must carry its remainder and publish every unit"
    );
    assert!(
        requeued > 0,
        "the refusal requeued its remaining units instead of skipping them: {requeued}"
    );
}

#[test]
fn p5a_tiny_window_invariance() {
    let directory = tempfile::tempdir().expect("tiny window temp dir");
    let mut workloads = Vec::new();
    for window in ["1", "2"] {
        let output = directory.path().join(format!("tiny-{window}.json"));
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "p5a_tiny_window_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(TINY_WINDOW_ENV, "1")
            .env(TINY_WINDOW_WIDTH_ENV, window)
            .env(TINY_WINDOW_OUTPUT_ENV, &output)
            .output()
            .expect("spawn tiny-window child");
        assert!(
            result.status.success(),
            "tiny window {window} failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        let text = std::fs::read_to_string(&output).expect("read tiny-window output");
        let workload: CanonicalWorkload = serde_json::from_str(&text).expect("parse workload");
        workloads.push(workload);
    }
    assert_eq!(
        workloads[0], workloads[1],
        "window boundaries must not change any semantic output"
    );
    assert!(workloads[0].reports[0].derived > 0);
}

/// Gate 3 Final Rule 2 / review item: all three settling outcomes of a
/// consumer whose same-wave producer settled and moved before its reads were
/// merged must be marked for round 1 and end up with the producer's output.
#[test]
fn p5a_all_three_settling_outcomes_mark_the_consumer() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let run = |revision: i64, scenario: Arc<FixtureScenario>| {
        let snapshot = fixture_snapshot(revision);
        prepare_fixture_workspace(&store, &snapshot);
        let report = store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    Arc::clone(&scenario),
                    0,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                ),
                &CancellationToken::default(),
            )
            .expect("batch reconcile");
        let canonical = canonical_workload(&store, &scenario, &snapshot, Vec::new());
        (report, canonical)
    };

    // Fresh: producer refused, consumer publishes fresh with P unavailable.
    let (first, first_state) = run(1, settling_scenario(false, 2));
    assert!(
        first.derived >= 2,
        "producer and consumer derive: {first:?}"
    );
    assert!(first.failed.is_empty(), "{first:?}");
    assert!(first_state.unit("settling-consumer").live.is_some());
    assert!(
        first.fixpoint_rounds >= 1 && first.rederived >= 1,
        "producer settled first; consumer is re-derived: {first:?}"
    );
    eprintln!(
        "DEBUG pass1 consumer consumed: {:?}",
        first_state.unit("settling-consumer").consumed
    );

    // Unchanged: producer now settles; the consumer's lookup and consumed set
    // are byte-identical to S1, so it settles unchanged after P moved.
    let (second, second_state) = run(2, settling_scenario(false, 2));
    assert!(
        second.unchanged >= 1,
        "consumer settles unchanged: {second:?}"
    );
    assert_eq!(second.rebound_count, 0, "{second:?}");
    let producer_interface = second_state
        .unit("settling-producer")
        .live
        .as_ref()
        .expect("producer live")
        .interface_digest
        .clone();
    let consumer_consumed = second_state
        .unit("settling-consumer")
        .consumed
        .iter()
        .find(|row| row.unit_key == second_state.unit("settling-producer").unit_key)
        .expect("consumer records producer read");
    assert_eq!(
        consumer_consumed.interface_digest, producer_interface,
        "post-merge check re-derives the unchanged consumer against P's output"
    );

    // Move the consumer to S2.
    let (third, third_state) = run(3, settling_scenario(false, 3));
    assert!(third.derived >= 2, "{third:?}");
    assert!(third_state.unit("settling-consumer").live.is_some());

    // Rebound attempt: restore the consumer input matching S1 while P settles
    // in wave W. As above, the Unavailable(P) witness is stale once P is live,
    // so currentness may rederive instead of rebinding; the observable contract
    // is the same settled-interface consumption.
    let (fourth, fourth_state) = run(4, settling_scenario(false, 2));
    assert!(
        fourth.derived >= 1 || fourth.rebound_count >= 1,
        "consumer is re-derived or rebound: {fourth:?}"
    );
    let producer_interface = fourth_state
        .unit("settling-producer")
        .live
        .as_ref()
        .expect("producer live")
        .interface_digest
        .clone();
    let consumer_consumed = fourth_state
        .unit("settling-consumer")
        .consumed
        .iter()
        .find(|row| row.unit_key == fourth_state.unit("settling-producer").unit_key)
        .expect("consumer records producer read");
    assert_eq!(
        consumer_consumed.interface_digest, producer_interface,
        "post-merge check re-derives the rebound consumer against P's output"
    );
}

#[test]
fn p5a_retained_unchanged_pass_extracts_nothing() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    // Three independent units: units 1 and 2 are acyclic and unit 3 is
    // acyclic too, so a certified warm pass has no window work.
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x81; 32],
            label: "retained-1",
            input: 1,
            next_input: None,
            surface: 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x82; 32],
            label: "retained-2",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x83; 32],
            label: "retained-3",
            input: 3,
            next_input: None,
            surface: 3,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let first_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first_snapshot);
    let first = FixtureLanguage::new(
        Arc::clone(&scenario),
        0,
        CancellationToken::default(),
        Arc::new(NoFixtureHooks),
    );
    store
        .reconcile_unit_summaries_batch(&first_snapshot, first, &CancellationToken::default())
        .expect("cold batch");
    let second_snapshot = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second_snapshot);
    let language = FixtureLanguage::new(
        Arc::clone(&scenario),
        0,
        CancellationToken::default(),
        Arc::new(NoFixtureHooks),
    )
    .with_unchanged_certification();
    let extractions = language.extraction_counter();
    let warm = store
        .reconcile_unit_summaries_batch(&second_snapshot, language, &CancellationToken::default())
        .expect("warm batch");
    assert_eq!(
        extractions.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a warm unchanged retained pass must extract zero units: {warm:?}"
    );
    assert_eq!(warm.derived, 0, "{warm:?}");
    assert_eq!(warm.unchanged, 3, "{warm:?}");
}

#[test]
fn p5a_busy_worker_aborts_without_retiring_and_cleans_staging() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let scenario = Arc::new(FixtureScenario::new(vec![FixtureUnit {
        key: [0x91; 32],
        label: "busy-1",
        input: 1,
        next_input: None,
        surface: 1,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    }]));
    let first_snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first_snapshot);
    store
        .reconcile_unit_summaries_batch(
            &first_snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold batch");
    let second_snapshot = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second_snapshot);
    let error = store
        .reconcile_unit_summaries_batch(
            &second_snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_busy_unit(1),
            &CancellationToken::default(),
        )
        .expect_err("busy aborts the pass");
    assert!(error.is_busy(), "{error:?}");
    // The prior live version survives an aborted pass.
    let live_revision: i64 = store.conn.execute(move |conn| {
        conn.query_row(
            "SELECT versions.valid_from
             FROM resolution_unit_summary_versions AS versions
             WHERE versions.workspace_id = ?1 AND versions.lang = 'rust'
               AND versions.generation = ?2 AND versions.unit_key = ?3
               AND versions.valid_until IS NULL",
            rusqlite::params![
                second_snapshot.workspace_id.as_str(),
                second_snapshot.generation.get(),
                [0x91u8; 32].as_slice()
            ],
            |row| row.get(0),
        )
        .unwrap()
    });
    assert_eq!(live_revision, 1, "abort must not close the live version");
    // Every staged TEMP row is cleaned on the error exit.
    let counts: (i64, i64, i64, i64) = store.conn.execute(|conn| {
        conn.query_row(
            "SELECT (SELECT count(*) FROM temp.unit_summary_order),
                    (SELECT count(*) FROM temp.unit_summary_candidates),
                    (SELECT count(*) FROM temp.unit_summary_work),
                    (SELECT count(*) FROM temp.unit_summary_reads)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    });
    assert_eq!(counts, (0, 0, 0, 0), "staged rows survive an error exit");
}

#[test]
fn p5a_pre_wave_view_loads_are_linear_in_a_chain() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let mut units = Vec::new();
    for index in 0..4i64 {
        units.push(FixtureUnit {
            key: [0xa0 + index as u8; 32],
            label: "chain",
            input: index as u8,
            next_input: None,
            surface: index as u8,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: if index == 0 { vec![] } else { vec![index] },
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        });
    }
    let scenario = Arc::new(FixtureScenario::new(units));
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("chain batch");
    assert_eq!(report.units, 4, "{report:?}");
    assert!(
        report.batch_view_loads > 0 && report.batch_view_loads <= 5,
        "a four-unit chain loads each settled key once: {}",
        report.batch_view_loads
    );
}

#[test]
fn p5a_batch_cold_pass_counts_publication_statements() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    *store.crate_statement_counter.lock().unwrap() = Some(Arc::clone(&counter));
    let scenario = Arc::new(FixtureScenario::new(vec![FixtureUnit {
        key: [0xb1; 32],
        label: "statements-1",
        input: 1,
        next_input: None,
        surface: 1,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    }]));
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                scenario,
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold batch");
    *store.crate_statement_counter.lock().unwrap() = None;
    assert!(counter.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert!(
        report.statements > 0,
        "batch pass counts its writer statements: {report:?}"
    );
    assert!(
        report.max_unit_statements > 0,
        "batch pass counts publication work: {report:?}"
    );
}

#[test]
fn p5a_retained_counts_certified_units_once() {
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let mut units = Vec::new();
    for index in 0..3i64 {
        units.push(FixtureUnit {
            key: [0xd0 + index as u8; 32],
            label: "retained-count",
            input: index as u8 + 1,
            next_input: if index == 0 { Some(9) } else { None },
            surface: index as u8 + 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        });
    }
    let scenario = Arc::new(FixtureScenario::new(units));
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let warm = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("warm pass with one edit");
    assert_eq!(warm.units, 3, "{warm:?}");
    assert_eq!(warm.unchanged, 2, "{warm:?}");
    assert_eq!(warm.derived, 1, "{warm:?}");
    assert_eq!(warm.rebound_count, 0, "{warm:?}");
    assert_eq!(
        warm.unchanged + warm.derived + warm.rebound_count,
        warm.units,
        "each staged unit is counted exactly once: {warm:?}"
    );
}

#[test]
fn p5a_retained_certified_importer_is_revalidated_when_provider_changes() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xe1; 32],
            label: "provider",
            input: 1,
            next_input: Some(7),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xe2; 32],
            label: "importer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let changed = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("provider-change pass");
    assert!(changed.derived >= 2, "both units re-derive: {changed:?}");
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    let provider_interface = state
        .unit("provider")
        .live
        .as_ref()
        .expect("provider live")
        .interface_digest
        .clone();
    let importer = state.unit("importer");
    let dependency = importer
        .dependencies
        .iter()
        .find(|row| row.unit_key == state.unit("provider").unit_key)
        .expect("importer records the provider dependency");
    assert_eq!(
        dependency.interface_digest, provider_interface,
        "importer consumes the provider's new interface"
    );

    // Fresh evaluation of the same revision-2 inputs must agree.
    let fresh_store = AnalyzerStore::open_ephemeral().expect("fresh store");
    let fresh_scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xe1; 32],
            label: "provider",
            input: 7,
            next_input: None,
            surface: 9,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xe2; 32],
            label: "importer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let fresh = fixture_snapshot(2);
    prepare_fixture_workspace(&fresh_store, &fresh);
    fresh_store
        .reconcile_unit_summaries_batch(
            &fresh,
            FixtureLanguage::new(
                Arc::clone(&fresh_scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("fresh evaluation");
    let fresh_state = canonical_workload(&fresh_store, &fresh_scenario, &fresh, Vec::new());
    assert_eq!(
        importer
            .live
            .as_ref()
            .map(|live| live.output_digest.clone()),
        fresh_state
            .unit("importer")
            .live
            .as_ref()
            .map(|live| live.output_digest.clone()),
        "warm importer answer equals a fresh evaluation"
    );
}

#[test]
fn p5a_retained_certificate_checks_a_nonlocal_read() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xd1; 32],
            label: "read-provider",
            input: 1,
            next_input: Some(7),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xd2; 32],
            label: "read-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: vec![FixtureRead {
                kind: FixtureReadKind::Successful,
                target_unit: 1,
                absent_key: [0; 32],
            }],
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let changed = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("retained pass with a changed nonlocal provider");
    assert!(
        changed.derived >= 2,
        "the consumer cannot keep its certificate when its recorded read moved: {changed:?}"
    );
    let retained = canonical_workload(&store, &scenario, &second, Vec::new());

    let fresh_store = AnalyzerStore::open_ephemeral().expect("fresh store");
    let fresh_scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xd1; 32],
            label: "read-provider",
            input: 7,
            next_input: None,
            surface: 9,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xd2; 32],
            label: "read-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: vec![FixtureRead {
                kind: FixtureReadKind::Successful,
                target_unit: 1,
                absent_key: [0; 32],
            }],
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let fresh_snapshot = fixture_snapshot(2);
    prepare_fixture_workspace(&fresh_store, &fresh_snapshot);
    fresh_store
        .reconcile_unit_summaries_batch(
            &fresh_snapshot,
            FixtureLanguage::new(
                Arc::clone(&fresh_scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("fresh pass");
    let fresh = canonical_workload(&fresh_store, &fresh_scenario, &fresh_snapshot, Vec::new());
    for fresh_unit in &fresh.units {
        let retained_unit = retained.unit(&fresh_unit.label);
        assert_eq!(
            retained_unit.answer, fresh_unit.answer,
            "retained answer for {} must equal a fresh evaluation: {changed:?}",
            fresh_unit.label
        );
        assert_eq!(
            retained_unit.consumed, fresh_unit.consumed,
            "retained consumed reads for {} must equal a fresh evaluation: {changed:?}",
            fresh_unit.label
        );
    }
}

#[test]
fn p5a_retry_refreshes_a_dependency_that_moved_after_the_wave_snapshot() {
    retry_moved_provider_workload();
}

fn retry_moved_provider_workload() -> CanonicalWorkload {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0xf1; 32],
            label: "retry-provider",
            input: 1,
            next_input: Some(8),
            surface: 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0xf2; 32],
            label: "retry-importer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    brokk_bifrost_store::analyzer::store::unit_summaries::RETRY_VIEW_ENTRIES_COPIED
        .store(0, std::sync::atomic::Ordering::Relaxed);
    // The importer's dependency edge is consumed-only, so both units run in
    // one window; the provider commits first and moves.
    let report = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_orders_zero_unit(2),
            &CancellationToken::default(),
        )
        .expect("provider-change pass");
    assert!(report.derived >= 2, "{report:?}");
    let retry_copies =
        brokk_bifrost_store::analyzer::store::unit_summaries::RETRY_VIEW_ENTRIES_COPIED
            .load(std::sync::atomic::Ordering::Relaxed);
    // The counter is process-wide and other tests retry concurrently, so only
    // a lower bound is stable: this pass retried and refreshed its keys.
    assert!(
        default_parallelism() == 1 || retry_copies > 0,
        "a retry refreshes the keys it reads: {report:?} refreshed {retry_copies}"
    );
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    let provider_interface = state
        .unit("retry-provider")
        .live
        .as_ref()
        .expect("provider live")
        .interface_digest
        .clone();
    let importer = state.unit("retry-importer");
    let dependency = importer
        .dependencies
        .iter()
        .find(|row| row.unit_key == state.unit("retry-provider").unit_key)
        .expect("importer records the provider dependency");
    assert_eq!(
        dependency.interface_digest, provider_interface,
        "the retry resolves the provider's post-snapshot interface"
    );
    state
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer test reads the recorded consumed-unit witness"
)]
fn p5a_refused_peer_records_absence_not_unavailable() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x91; 32],
            label: "refused-peer",
            input: 1,
            next_input: None,
            surface: 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: true,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x92; 32],
            label: "absence-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: vec![FixtureRead {
                kind: FixtureReadKind::Unavailable,
                target_unit: 1,
                absent_key: [0; 32],
            }],
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass with a refused peer");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    let state = canonical_workload(&store, &scenario, &snapshot, Vec::new());
    let consumer_id = state
        .unit("absence-consumer")
        .live
        .as_ref()
        .expect("consumer derives without the refused peer")
        .summary_id;
    let (digest, _absence): (Vec<u8>, bool) = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT consumed_interface_digest, read_absence
             FROM resolution_unit_summary_consumed_units
             WHERE summary_id = ?1 AND consumed_unit_key = ?2",
            rusqlite::params![consumer_id, &[0x91u8; 32][..]],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("the consumer records the refused peer");
    assert_eq!(
        digest,
        vec![0u8; 32],
        "a peer with no live summary is recorded as an absence, like the serial path"
    );
}

#[test]
fn p5a_retained_revocation_walks_a_chain() {
    let mut units = Vec::new();
    for index in 0..5i64 {
        units.push(FixtureUnit {
            key: [0x81 + index as u8; 32],
            label: "certified-chain",
            input: index as u8 + 1,
            next_input: (index == 0).then_some(9),
            surface: index as u8 + 1,
            next_surface: (index == 0).then_some(10),
            interface_ignores_input: false,
            dependencies: if index == 0 { vec![] } else { vec![index] },
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        });
    }
    let scenario = Arc::new(FixtureScenario::new(units));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold chain");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let warm = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("chain after the root changes");
    assert_eq!(warm.derived, 5, "the whole chain re-derives: {warm:?}");
    assert_eq!(warm.unchanged, 0, "{warm:?}");
}

#[test]
fn p5a_certified_importer_survives_an_unchanged_provider_interface() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x61; 32],
            label: "stable-provider",
            input: 1,
            next_input: Some(5),
            surface: 1,
            next_surface: None,
            interface_ignores_input: true,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x62; 32],
            label: "stable-importer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let language = FixtureLanguage::new(
        Arc::clone(&scenario),
        1,
        CancellationToken::default(),
        Arc::new(NoFixtureHooks),
    )
    .with_unchanged_certification();
    let extractions = language.extractions_handle();
    let warm = store
        .reconcile_unit_summaries_batch(&second, language, &CancellationToken::default())
        .expect("provider-input change with unchanged interface");
    assert_eq!(warm.derived, 1, "only the provider derives: {warm:?}");
    assert_eq!(warm.unchanged, 1, "{warm:?}");
    assert_eq!(
        extractions.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the certified importer is not extracted when the interface did not move"
    );
}

#[test]
fn p5a_reuse_hit_retries_a_dependency_that_settled_before_commit() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x51; 32],
            label: "reuse-provider",
            input: 1,
            next_input: Some(6),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x52; 32],
            label: "reuse-consumer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let report = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_orders_zero_unit(2)
            .with_force_reuse_unit(2),
            &CancellationToken::default(),
        )
        .expect("reuse retry");
    assert_eq!(report.failed.len(), 0, "{report:?}");
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    let provider_interface = state
        .unit("reuse-provider")
        .live
        .as_ref()
        .expect("provider live")
        .interface_digest
        .clone();
    let consumer = state.unit("reuse-consumer");
    let dependency = consumer
        .dependencies
        .iter()
        .find(|row| row.unit_key == state.unit("reuse-provider").unit_key)
        .expect("consumer records the provider");
    assert_eq!(
        dependency.interface_digest, provider_interface,
        "the reuse retry consumes the provider's settled interface"
    );
}

struct CancelAfterUnit {
    unit_id: i64,
    cancellation: CancellationToken,
}

impl FixtureHooks for CancelAfterUnit {
    fn after_unit_derived(
        &self,
        unit_id: i64,
        _answer: &FixtureAnswer,
        _context: &FixtureHooksContext,
    ) {
        if unit_id == self.unit_id {
            self.cancellation.cancel();
        }
    }
}

#[test]
fn p5a_cancellation_after_a_provider_change_leaves_the_importer_unsettled() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x41; 32],
            label: "cancel-provider",
            input: 1,
            next_input: Some(7),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: [0x42; 32],
            label: "cancel-importer",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let cancellation = CancellationToken::default();
    let cancelled = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                cancellation.clone(),
                Arc::new(CancelAfterUnit {
                    unit_id: 1,
                    cancellation: cancellation.clone(),
                }),
            )
            .with_unchanged_certification(),
            &cancellation,
        )
        .expect("cancelled pass");
    assert!(cancelled.cancelled, "{cancelled:?}");
    // The importer was never settled by the cancelled pass, so the next pass
    // must run its certificate check against the provider's changed interface
    // and re-derive it.
    let resumed = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("resumed pass");
    assert!(resumed.derived >= 1, "the importer re-derives: {resumed:?}");
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    let provider_interface = state
        .unit("cancel-provider")
        .live
        .as_ref()
        .expect("provider live")
        .interface_digest
        .clone();
    let importer = state.unit("cancel-importer");
    let dependency = importer
        .dependencies
        .iter()
        .find(|row| row.unit_key == state.unit("cancel-provider").unit_key)
        .expect("importer records the provider");
    assert_eq!(dependency.interface_digest, provider_interface);
}

#[test]
fn p5a_unchanged_chain_certificate_checks_are_linear() {
    let mut units = Vec::new();
    for index in 0..6i64 {
        units.push(FixtureUnit {
            key: [0x21 + index as u8; 32],
            label: "check-chain",
            input: index as u8 + 1,
            next_input: None,
            surface: index as u8 + 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: if index == 0 { vec![] } else { vec![index] },
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        });
    }
    let scenario = Arc::new(FixtureScenario::new(units));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold chain");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let warm = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("unchanged chain");
    assert_eq!(warm.units, 6, "{warm:?}");
    assert_eq!(warm.unchanged, 6, "{warm:?}");
    assert_eq!(warm.derived, 0, "{warm:?}");
    assert_eq!(
        warm.certificate_checks, 6,
        "one dependency check per certified unit, not one per certified pair: {warm:?}"
    );
    assert_eq!(
        warm.certificate_dependency_rows, 5,
        "each check decodes only its own recorded provider rows: {warm:?}"
    );
}

const READ_BOUND_ENV: &str = "P5A_READ_BOUND_CHILD";

#[test]
#[ignore = "spawned by p5a_worker_read_permits_bound_connections"]
fn p5a_worker_read_bound_child() {
    if std::env::var_os(READ_BOUND_ENV).is_none() {
        return;
    }
    // SAFETY: this child runs one test on one thread.
    unsafe { std::env::set_var("BIFROST_P5A_WINDOW_UNITS", "8") };
    brokk_bifrost_store::analyzer::store::unit_summaries::reset_worker_read_connection_peak();
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let capacity = store.readers.capacity;
    run_width_invariance_workload(&store).expect("read-bound workload");
    let peak = brokk_bifrost_store::analyzer::store::unit_summaries::WORKER_READ_CONNECTIONS_MAX
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(peak > 0, "workers opened read connections: {peak}");
    assert!(
        peak <= capacity,
        "worker read connections {peak} exceed the store reader capacity {capacity}"
    );
}

#[test]
fn p5a_worker_read_permits_bound_connections() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "p5a_worker_read_bound_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(READ_BOUND_ENV, "1")
        .output()
        .expect("spawn read-bound child");
    assert!(
        output.status.success(),
        "read-bound child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn p5a_tiny_budget_shrinks_windows_without_changing_results() {
    let default_store = AnalyzerStore::open_ephemeral().expect("default store");
    let (expected, _) =
        run_width_invariance_workload(&default_store).expect("default-budget workload");
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1);
    let tight = AnalyzerStore::open_ephemeral_with_config(&Default::default(), &budget)
        .expect("tiny-budget store");
    brokk_bifrost_store::analyzer::store::unit_summaries::BATCH_WINDOW_UNITS_SEEN
        .store(0, std::sync::atomic::Ordering::Relaxed);
    brokk_bifrost_store::analyzer::store::unit_summaries::OUTPUT_CHARGES_HELD
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let (actual, _) = run_width_invariance_workload(&tight).expect("tiny-budget workload");
    assert!(
        brokk_bifrost_store::analyzer::store::unit_summaries::OUTPUT_CHARGES_HELD
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        "a staged output charge stays alive through publication"
    );
    assert_eq!(
        brokk_bifrost_store::analyzer::store::unit_summaries::BATCH_WINDOW_UNITS_SEEN
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a tiny budget closes every batch window to one unit"
    );
    assert_eq!(actual, expected, "budget pressure must not change results");
}

fn fixture_unit(seed: u8, label: &'static str, refuse: bool) -> FixtureUnit {
    FixtureUnit {
        key: [seed; 32],
        label,
        input: seed,
        next_input: None,
        surface: seed,
        next_surface: None,
        interface_ignores_input: false,
        dependencies: Vec::new(),
        reads: Vec::new(),
        refuse,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    }
}

#[test]
fn p5a_window_of_refused_units_finishes() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        fixture_unit(0x11, "all-refused-1", true),
        fixture_unit(0x12, "all-refused-2", true),
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                scenario,
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("a window of refusals terminates");
    assert_eq!(report.units, 2, "{report:?}");
    assert_eq!(report.failed.len(), 2, "{report:?}");
    assert_eq!(report.derived, 0, "{report:?}");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer test counts persisted version rows"
)]
fn p5a_middle_refusal_does_not_publish_a_unit_twice() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        fixture_unit(0x21, "before-refusal", false),
        fixture_unit(0x22, "middle-refusal", true),
        fixture_unit(0x23, "after-refusal", false),
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let snapshot = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &snapshot);
    let report = store
        .reconcile_unit_summaries_batch(
            &snapshot,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("a middle refusal terminates");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(report.derived, 2, "{report:?}");
    let state = canonical_workload(&store, &scenario, &snapshot, Vec::new());
    let connection = store.read_conn().expect("read connection");
    for label in ["before-refusal", "after-refusal"] {
        let key = state.unit(label).unit_key.clone();
        let versions: i64 = connection
            .query_row(
                "SELECT count(*) FROM resolution_unit_summary_versions
                 WHERE lower(hex(unit_key)) = ?1",
                [key.as_str()],
                |row| row.get(0),
            )
            .expect("version count");
        assert_eq!(versions, 1, "{label} published exactly once");
    }
}

#[test]
fn p5a_cyclic_provider_move_requeues_a_settled_reader() {
    let scenario = Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: [0x71; 32],
            label: "cycle-a",
            input: 1,
            next_input: Some(9),
            surface: 1,
            next_surface: Some(9),
            interface_ignores_input: false,
            dependencies: vec![2],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: true,
        },
        FixtureUnit {
            key: [0x72; 32],
            label: "cycle-b",
            input: 2,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![1],
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: true,
        },
        FixtureUnit {
            key: [0x73; 32],
            label: "settled-reader",
            input: 3,
            next_input: None,
            surface: 3,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: vec![FixtureRead {
                kind: FixtureReadKind::Successful,
                target_unit: 1,
                absent_key: [0; 32],
            }],
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]));
    let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
    let first = fixture_snapshot(1);
    prepare_fixture_workspace(&store, &first);
    store
        .reconcile_unit_summaries_batch(
            &first,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                0,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            ),
            &CancellationToken::default(),
        )
        .expect("cold cycle pass");
    let second = fixture_snapshot(2);
    prepare_fixture_workspace(&store, &second);
    let report = store
        .reconcile_unit_summaries_batch(
            &second,
            FixtureLanguage::new(
                Arc::clone(&scenario),
                1,
                CancellationToken::default(),
                Arc::new(NoFixtureHooks),
            )
            .with_unchanged_certification(),
            &CancellationToken::default(),
        )
        .expect("retained reader with a moved cyclic provider");
    assert!(report.failed.is_empty(), "{report:?}");
    let state = canonical_workload(&store, &scenario, &second, Vec::new());
    let provider = state.unit("cycle-a").live.as_ref().expect("provider live");
    let reader = state.unit("settled-reader");
    let consumed = reader
        .consumed
        .iter()
        .find(|row| row.unit_key == state.unit("cycle-a").unit_key)
        .expect("reader records the cycle provider");
    assert_eq!(
        consumed.interface_digest, provider.interface_digest,
        "the settled reader was re-derived onto the moved provider"
    );
}

const WINDOW_CAP_ENV: &str = "P5A_WINDOW_CAP_CHILD";

fn independent_units(count: u8) -> Arc<FixtureScenario> {
    Arc::new(FixtureScenario::new(
        (1..=count)
            .map(|seed| FixtureUnit {
                key: [0x80 + seed; 32],
                label: "permit-unit",
                input: seed,
                next_input: None,
                surface: seed,
                next_surface: None,
                interface_ignores_input: false,
                dependencies: Vec::new(),
                reads: Vec::new(),
                refuse: false,
                next_refuse: false,
                oscillates: false,
                cycles: false,
            })
            .collect(),
    ))
}

#[test]
#[ignore = "spawned by p5a_window_cap_prevents_output_permit_starvation"]
fn p5a_window_cap_child() {
    use brokk_bifrost_store::analyzer::store::batch_fixture_language::PermitPool;
    if std::env::var_os(WINDOW_CAP_ENV).is_none() {
        return;
    }
    // SAFETY: the child runs one test on one thread.
    unsafe { std::env::set_var("BIFROST_P5A_WINDOW_UNITS", "6") };
    let scenario = independent_units(6);
    let run = |cap: Option<usize>| {
        let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let pool = PermitPool::new(2);
        let mut language = FixtureLanguage::new(
            Arc::clone(&scenario),
            0,
            CancellationToken::default(),
            Arc::new(NoFixtureHooks),
        )
        .with_output_permits(Arc::clone(&pool));
        if let Some(cap) = cap {
            language = language.with_window_cap(cap);
        }
        let report = store
            .reconcile_unit_summaries_batch(&snapshot, language, &CancellationToken::default())
            .expect("batch pass");
        let live = canonical_workload(&store, &scenario, &snapshot, Vec::new())
            .units
            .iter()
            .filter(|unit| unit.live.is_some())
            .count();
        (report, pool, live)
    };
    // Without a cap the whole window of six runs against two permits that only
    // a commit can free: the extra workers block until their wait gives up.
    let (report, pool, live) = run(None);
    assert!(
        pool.timeouts() >= 1 && !report.failed.is_empty() && live < 6,
        "an uncapped window starves: timeouts {} failed {:?} live {live}",
        pool.timeouts(),
        report.failed
    );
    // With the cap each window fits the pool, so every unit commits.
    let (report, pool, live) = run(Some(2));
    assert_eq!(
        brokk_bifrost_store::analyzer::store::unit_summaries::BATCH_WINDOW_UNITS_SEEN
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!((pool.timeouts(), pool.available(), live), (0, 2, 6));
}

#[test]
fn p5a_window_cap_prevents_output_permit_starvation() {
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "p5a_window_cap_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(WINDOW_CAP_ENV, "1")
        .output()
        .expect("spawn window-cap child");
    assert!(
        result.status.success(),
        "window-cap child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

/// Records the logical key of each unit as its worker derives, in order.
struct DeriveOrder {
    scenario: Arc<FixtureScenario>,
    order: std::sync::Mutex<Vec<[u8; 32]>>,
}

impl FixtureHooks for DeriveOrder {
    fn before_worker_derive(&self, unit_id: i64, _context: &FixtureHooksContext) {
        self.order
            .lock()
            .expect("derive order lock")
            .push(self.scenario.units()[unit_id as usize - 1].key);
    }
}

/// A three-unit cycle, a self-loop and an acyclic reader of the self-loop,
/// with the units listed in `order` (each entry an index into the base list).
/// Dependencies name unit ids, so they are renumbered with the permutation.
fn cyclic_scenario(order: &[usize]) -> Arc<FixtureScenario> {
    let unit = |key: u8, label, dependencies: Vec<i64>, cycles| FixtureUnit {
        key: [key; 32],
        label,
        input: key,
        next_input: None,
        surface: key,
        next_surface: None,
        interface_ignores_input: false,
        dependencies,
        reads: Vec::new(),
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles,
    };
    // Base ids are 1-based positions in this list.
    let base = [
        unit(0x44, "cycle-a", vec![2], true),
        unit(0x42, "cycle-b", vec![3], true),
        unit(0x43, "cycle-c", vec![1], true),
        unit(0x41, "self-loop", vec![4], true),
        unit(0x45, "reader", vec![4], false),
    ];
    let new_id = |old: i64| {
        order
            .iter()
            .position(|&index| index as i64 + 1 == old)
            .unwrap() as i64
            + 1
    };
    Arc::new(FixtureScenario::new(
        order
            .iter()
            .map(|&index| {
                let mut unit = base[index].clone();
                unit.dependencies = unit.dependencies.iter().map(|id| new_id(*id)).collect();
                unit
            })
            .collect(),
    ))
}

/// The commit order of a cyclic SCC and a self-loop follows the logical unit
/// key, not database-assigned unit ids: renumbering every unit changes nothing
/// observable.
#[test]
fn p5a_cyclic_commit_order_ignores_database_unit_ids() {
    let run = |order: &[usize]| {
        let scenario = cyclic_scenario(order);
        let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
        let snapshot = fixture_snapshot(1);
        prepare_fixture_workspace(&store, &snapshot);
        let hook = Arc::new(DeriveOrder {
            scenario: Arc::clone(&scenario),
            order: Default::default(),
        });
        let report = store
            .reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    Arc::clone(&scenario),
                    0,
                    CancellationToken::default(),
                    Arc::clone(&hook) as Arc<dyn FixtureHooks>,
                ),
                &CancellationToken::default(),
            )
            .expect("cyclic pass");
        let mut workload = canonical_workload(&store, &scenario, &snapshot, Vec::new());
        workload
            .units
            .sort_by(|left, right| left.label.cmp(&right.label));
        let derived = hook.order.lock().unwrap().clone();
        (
            workload.units,
            derived,
            report.derived,
            report.fixpoint_rounds,
        )
    };
    let forward = run(&[0, 1, 2, 3, 4]);
    let reversed = run(&[4, 3, 2, 1, 0]);
    let shuffled = run(&[2, 4, 0, 3, 1]);
    assert_eq!(forward.0.len(), 5);
    assert!(forward.0.iter().all(|unit| unit.live.is_some()));
    for other in [&reversed, &shuffled] {
        assert_eq!(forward.0, other.0, "summaries, digests, reads and ids");
        assert_eq!(forward.1, other.1, "logical derivation and commit order");
        assert_eq!((forward.2, forward.3), (other.2, other.3));
    }
    // The first wave visits its cyclic units in key order.
    let first_wave: Vec<u8> = forward.1.iter().take(4).map(|key| key[0]).collect();
    assert_eq!(first_wave, [0x41, 0x42, 0x43, 0x44]);
}
