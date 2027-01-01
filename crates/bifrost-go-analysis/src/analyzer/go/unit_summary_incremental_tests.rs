//! SQLite/Rust boundary differential for bulk summary admission.
use super::*;
use brokk_bifrost_core::analyzer::project::TestProject;
use brokk_bifrost_store::analyzer::store::{
    AnalyzerStore,
    go_package_context::source_inventory_profile,
    go_unit_summaries::{GoUnitSummaries, RetainedGoUnitSummaries},
    unit_summaries::UnitSummaryReconciliation,
};
use std::cell::RefCell;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum BusySite {
    ProfileRead,
    NonRootWorker,
    SummaryWrite,
}

thread_local! {
    static BUSY_SITE: std::cell::Cell<Option<BusySite>> = const { std::cell::Cell::new(None) };
    static AFTER_RECONCILE: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static AFTER_READINESS_CHECK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    static REPEAT_AFTER_READINESS_CHECK: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
}

pub(super) fn run_after_readiness_check() {
    let hook = AFTER_READINESS_CHECK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
    REPEAT_AFTER_READINESS_CHECK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}

pub(super) fn run_after_reconcile() {
    let hook = AFTER_RECONCILE.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test verifies persisted per-file resolution directly"
)]
#[brokk_bifrost_test_macros::hardwon(
    "#18331: refused Go discovery must retain native-context-unavailable rather than report unprepared resolution"
)]
fn absent_go_context_preserves_resolution_and_reconciles_later() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome;
    use std::sync::atomic::Ordering;

    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/refused\n\ngo 1.22\n")
        .file("a.go", "package refused\nfunc F() {}\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    let store = go.inner.analyzer_store();
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let published_base = go.native_context_base_profile().unwrap();
    assert_eq!(published_base, source_inventory_profile());
    assert!(
        !store
            .go_selected_summary_contexts(&snapshot, &published_base)
            .unwrap()
            .is_empty()
    );
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let complete_interiors = || -> i64 {
        concrete
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE lang='go' AND publication_state='complete'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        complete_interiors(),
        0,
        "fresh lazy Go workspace starts without persisted per-file resolution"
    );
    assert!(go.summary_receipts.lock().unwrap().is_empty());
    assert!(
        go.requires_full_summary_reconciliation
            .load(Ordering::Acquire)
    );
    let token = brokk_bifrost_core::CancellationToken::new();
    for absent in [None, Some([77; 32])] {
        go.set_profile(absent);
        assert!(matches!(
            go.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(go.summary_receipts.lock().unwrap().is_empty());
        assert!(
            go.requires_full_summary_reconciliation
                .load(Ordering::Acquire)
        );
    }
    assert!(
        complete_interiors() > 0,
        "absent-context ensure must still backfill per-file Go resolution"
    );
    go.set_profile(Some(published_base));
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    assert!(!go.summary_receipts.lock().unwrap().is_empty());
    assert!(
        !go.requires_full_summary_reconciliation
            .load(Ordering::Acquire)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18626: unrelated language writes must not prevent Go summary readiness"
)]
fn readiness_succeeds_without_quiescent_publication_stamp() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome, ResolutionEnsureOutcome,
    };
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/contended\n\ngo 1.22\n")
        .file("a.go", "package contended\nfunc F() {}\n")
        .build();
    let go = GoAnalyzer::new(fixture.project_dyn());
    let store = go.inner.analyzer_store();
    let token = brokk_bifrost_core::CancellationToken::new();
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    go.summary_receipts.lock().unwrap().clear();
    go.requires_full_summary_reconciliation
        .store(true, std::sync::atomic::Ordering::Release);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let writer_store = Arc::clone(store);
    AFTER_RECONCILE.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            std::thread::spawn(move || {
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    writer_store.as_ref(),
                );
                concrete.conn.execute(move |_| {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                });
                drop(writer_store);
                let _ = done_tx.send(());
            });
            started_rx.recv().unwrap();
        }))
    });
    assert_eq!(
        go.ensure_resolution_context(store, &token).unwrap(),
        ResolutionContextEnsureOutcome::Ready
    );
    assert!(store.publication_stamp().is_none());
    assert!(
        go.requires_full_summary_reconciliation
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(go.summary_receipts.lock().unwrap()[0].stamp.is_none());
    assert!(
        go.resolution_context_ready(store, go.resolution_epoch(), &token)
            .unwrap()
    );
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    assert!(go.summary_receipts.lock().unwrap()[0].stamp.is_none());
    release_tx.send(()).unwrap();
    done_rx.recv().unwrap();
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    assert_eq!(
        go.summary_receipts.lock().unwrap()[0].stamp,
        store.publication_stamp()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18626: a replaced Go context after a readiness read must be revalidated"
)]
fn go_readiness_revalidates_and_fails_closed_after_concurrent_context_replacement() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome,
    };
    use std::sync::atomic::Ordering;
    for ensure in [true, false] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/readiness-race\n\ngo 1.22\n")
            .file("a.go", "package race\nfunc F() {}\n")
            .build();
        let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
        let project = fixture.project_dyn();
        let (go, store) =
            crate::test_support::go_discovery_analyzer(project.clone(), config.clone());
        let token = brokk_bifrost_core::CancellationToken::new();
        assert_eq!(
            go.ensure_resolution_context(&store, &token).unwrap(),
            ResolutionContextEnsureOutcome::Ready
        );
        go.summary_receipts.lock().unwrap().clear();
        go.requires_full_summary_reconciliation
            .store(true, Ordering::Release);
        let snapshot = go.selected_snapshot_for_test().unwrap();
        let base = go.native_context_base_profile().unwrap();
        let previous = store
            .go_selected_summary_contexts(&snapshot, &base)
            .unwrap()[0]
            .1;
        let mut replacement = super::dependency_discovery::discover_go_packages(
            &config.go,
            project.as_ref(),
            &Default::default(),
            None,
        )
        .canonical
        .unwrap();
        replacement.packages[0].incomplete = true;
        let GoInputObservationOutcome::Ready(observation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .observe_go_context_inputs(&snapshot, project.as_ref(), &token)
                .unwrap()
        else {
            panic!("selected inputs")
        };
        let root = fixture.root().to_path_buf();
        let writer = Arc::clone(&store);
        AFTER_READINESS_CHECK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let outcome = writer
                    .publish_go_package_context(
                        snapshot,
                        root,
                        None,
                        &observation,
                        &observation,
                        replacement,
                        &brokk_bifrost_core::CancellationToken::new(),
                    )
                    .unwrap();
                let GoContextPublicationOutcome::Published(replaced) = outcome else {
                    panic!("replacement must publish")
                };
                assert_ne!(replaced.context_id, previous);
            }))
        });
        if ensure {
            assert_eq!(
                go.ensure_resolution_context(&store, &token).unwrap(),
                ResolutionContextEnsureOutcome::NotPrepared(brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite::SummaryVerificationFailed)
            );
        } else {
            assert!(
                !go.resolution_context_ready(&store, go.resolution_epoch(), &token)
                    .unwrap()
            );
        }
        assert!(go.summary_receipts.lock().unwrap().is_empty());
        assert!(
            go.requires_full_summary_reconciliation
                .load(Ordering::Acquire)
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18626: a context replacement between active writer jobs must be revalidated"
)]
fn go_readiness_fails_closed_on_context_replacement_while_writer_active() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome,
    };
    use std::sync::atomic::Ordering;
    for ensure in [true, false] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/readiness-race\n\ngo 1.22\n")
            .file("a.go", "package race\nfunc F() {}\n")
            .build();
        let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
        let project = fixture.project_dyn();
        let (go, store) =
            crate::test_support::go_discovery_analyzer(project.clone(), config.clone());
        let token = brokk_bifrost_core::CancellationToken::new();
        assert_eq!(
            go.ensure_resolution_context(&store, &token).unwrap(),
            ResolutionContextEnsureOutcome::Ready
        );
        go.summary_receipts.lock().unwrap().clear();
        go.requires_full_summary_reconciliation
            .store(true, Ordering::Release);
        let snapshot = go.selected_snapshot_for_test().unwrap();
        let base = go.native_context_base_profile().unwrap();
        let previous = store
            .go_selected_summary_contexts(&snapshot, &base)
            .unwrap()[0]
            .1;
        let mut replacement = super::dependency_discovery::discover_go_packages(
            &config.go,
            project.as_ref(),
            &Default::default(),
            None,
        )
        .canonical
        .unwrap();
        replacement.packages[0].incomplete = true;
        let GoInputObservationOutcome::Ready(observation) =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                .observe_go_context_inputs(&snapshot, project.as_ref(), &token)
                .unwrap()
        else {
            panic!("selected inputs")
        };
        let root = fixture.root().to_path_buf();
        fn hold_writer(
            store: Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore>,
        ) -> (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>) {
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    store.as_ref(),
                );
                concrete.conn.execute(move |_| {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                });
                let _ = done_tx.send(());
            });
            started_rx.recv().unwrap();
            (release_tx, done_rx)
        }
        let held = std::rc::Rc::new(RefCell::new(None));
        if ensure {
            let held_after = held.clone();
            let store_after = Arc::clone(&store);
            AFTER_RECONCILE.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    *held_after.borrow_mut() = Some(hold_writer(store_after));
                }))
            });
        } else {
            *held.borrow_mut() = Some(hold_writer(Arc::clone(&store)));
        }
        let held_hook = held.clone();
        let writer = Arc::clone(&store);
        AFTER_READINESS_CHECK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                assert!(writer.publication_stamp().is_none());
                let (release, done) = held_hook.borrow_mut().take().unwrap();
                release.send(()).unwrap();
                done.recv().unwrap();
                let outcome = writer
                    .publish_go_package_context(
                        snapshot,
                        root,
                        None,
                        &observation,
                        &observation,
                        replacement,
                        &brokk_bifrost_core::CancellationToken::new(),
                    )
                    .unwrap();
                let GoContextPublicationOutcome::Published(replaced) = outcome else {
                    panic!("replacement must publish")
                };
                assert_ne!(replaced.context_id, previous);
                *held_hook.borrow_mut() = Some(hold_writer(Arc::clone(&writer)));
                assert!(writer.publication_stamp().is_none());
            }))
        });
        if ensure {
            assert_eq!(
                go.ensure_resolution_context(&store, &token).unwrap(),
                ResolutionContextEnsureOutcome::NotPrepared(brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite::SummaryVerificationFailed)
            );
        } else {
            assert!(
                !go.resolution_context_ready(&store, go.resolution_epoch(), &token)
                    .unwrap()
            );
        }
        assert!(store.publication_stamp().is_none());
        let (release, done) = held.borrow_mut().take().unwrap();
        release.send(()).unwrap();
        done.recv().unwrap();
        assert!(go.summary_receipts.lock().unwrap().is_empty());
        assert!(
            go.requires_full_summary_reconciliation
                .load(Ordering::Acquire)
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18626: unrelated commit during Go readiness must trigger revalidation"
)]
fn go_readiness_revalidates_and_succeeds_after_unrelated_commit() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
    };
    use std::sync::atomic::Ordering;
    for ensure in [true, false] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file(
                "go.mod",
                "module example.test/readiness-commit\n\ngo 1.22\n",
            )
            .file("a.go", "package commit\nfunc F() {}\n")
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        let store = go.inner.analyzer_store();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert_eq!(
            go.ensure_resolution_context(store, &token).unwrap(),
            ResolutionContextEnsureOutcome::Ready
        );
        go.summary_receipts.lock().unwrap()[0].stamp = None;
        if ensure {
            go.requires_full_summary_reconciliation
                .store(true, Ordering::Release);
        }
        let writer = Arc::clone(store);
        AFTER_READINESS_CHECK.with(|slot| *slot.borrow_mut() = Some(Box::new(move || {
            let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(writer.as_ref());
            concrete.conn.execute(|conn| { conn.execute("UPDATE resolution_producer_epochs SET producer_epoch = producer_epoch WHERE lang = 'python'", []).unwrap(); });
        })));
        if ensure {
            assert_eq!(
                go.ensure_resolution_context(store, &token).unwrap(),
                ResolutionContextEnsureOutcome::Ready
            );
        } else {
            assert!(
                go.resolution_context_ready(store, go.resolution_epoch(), &token)
                    .unwrap()
            );
        }
        assert_eq!(
            go.summary_receipts.lock().unwrap()[0].stamp,
            store.publication_stamp()
        );
        assert!(
            !go.requires_full_summary_reconciliation
                .load(Ordering::Acquire)
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21140: more than 16 unrelated commits during Go readiness must not return NotPrepared"
)]
fn go_readiness_survives_more_than_sixteen_unrelated_commits() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    for ensure in [true, false] {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file(
                "go.mod",
                "module example.test/readiness-many-commits\n\ngo 1.22\n",
            )
            .file("a.go", "package commits\nfunc F() {}\n")
            .build();
        let go = GoAnalyzer::new(fixture.project_dyn());
        let store = go.inner.analyzer_store();
        let token = brokk_bifrost_core::CancellationToken::new();
        assert_eq!(
            go.ensure_resolution_context(store, &token).unwrap(),
            ResolutionContextEnsureOutcome::Ready
        );
        go.summary_receipts.lock().unwrap()[0].stamp = None;
        if ensure {
            go.requires_full_summary_reconciliation
                .store(true, Ordering::Release);
        }
        let commits = Arc::new(AtomicUsize::new(0));
        let hook_commits = Arc::clone(&commits);
        let writer = Arc::clone(store);
        REPEAT_AFTER_READINESS_CHECK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                if hook_commits.load(Ordering::Acquire) >= 20 {
                    return;
                }
                let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    writer.as_ref(),
                );
                concrete.conn.execute(|conn| {
                    conn.execute(
                        "UPDATE resolution_producer_epochs SET producer_epoch = producer_epoch WHERE lang = 'python'",
                        [],
                    )
                    .unwrap();
                });
                hook_commits.fetch_add(1, Ordering::Release);
            }));
        });
        if ensure {
            let outcome = go.ensure_resolution_context(store, &token);
            REPEAT_AFTER_READINESS_CHECK.with(|slot| *slot.borrow_mut() = None);
            assert_eq!(outcome.unwrap(), ResolutionContextEnsureOutcome::Ready);
        } else {
            let ready = go.resolution_context_ready(store, go.resolution_epoch(), &token);
            REPEAT_AFTER_READINESS_CHECK.with(|slot| *slot.borrow_mut() = None);
            assert!(ready.unwrap());
        }
        assert_eq!(
            commits.load(Ordering::Acquire),
            20,
            "readiness must observe all twenty unrelated commits"
        );
        assert_eq!(
            go.summary_receipts.lock().unwrap()[0].stamp,
            store.publication_stamp()
        );
        if ensure {
            assert!(
                !go.requires_full_summary_reconciliation
                    .load(Ordering::Acquire)
            );
        }
    }
}

#[test]
fn go_summary_receipt_refuses_replaced_context_after_reconciliation() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::{
        ResolutionBackfillProvider, ResolutionContextEnsureOutcome,
    };
    use brokk_bifrost_analysis::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome,
    };
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/receipt-race\n\ngo 1.22\n")
        .file("a.go", "package receipt\nfunc F() {}\n")
        .build();
    let config = brokk_bifrost_core::analyzer::config::AnalyzerConfig::default();
    let project = fixture.project_dyn();
    let (go, store) = crate::test_support::go_discovery_analyzer(project.clone(), config.clone());
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let profile = go.native_context_base_profile().unwrap();
    let before = store
        .go_selected_summary_contexts(&snapshot, &profile)
        .unwrap();
    assert_eq!(before.len(), 1);
    let mut replacement = super::dependency_discovery::discover_go_packages(
        &config.go,
        project.as_ref(),
        &Default::default(),
        None,
    )
    .canonical
    .unwrap();
    replacement.packages[0].incomplete = true;
    let token = brokk_bifrost_core::CancellationToken::new();
    let GoInputObservationOutcome::Ready(observation) =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .observe_go_context_inputs(&snapshot, project.as_ref(), &token)
            .unwrap()
    else {
        panic!("selected inputs")
    };
    let root = fixture.root().to_path_buf();
    let replace_store = Arc::clone(&store);
    let replace_snapshot = snapshot.clone();
    let previous_context = before[0].1;
    AFTER_RECONCILE.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            let GoContextPublicationOutcome::Published(replaced) = replace_store
                .publish_go_package_context(
                    replace_snapshot,
                    root,
                    None,
                    &observation,
                    &observation,
                    replacement,
                    &token,
                )
                .unwrap()
            else {
                panic!("replacement must publish")
            };
            assert_ne!(replaced.context_id, previous_context);
        }))
    });
    go.summary_receipts.lock().unwrap().clear();
    go.requires_full_summary_reconciliation
        .store(true, std::sync::atomic::Ordering::Release);
    let outcome = go
        .ensure_resolution_context(&store, &brokk_bifrost_core::CancellationToken::new())
        .unwrap();
    assert_eq!(
        outcome,
        ResolutionContextEnsureOutcome::NotPrepared(
            brokk_bifrost_analysis::analyzer::ResolutionNotPreparedSite::SummaryVerificationFailed
        )
    );
    assert!(go.summary_receipts.lock().unwrap().is_empty());
    assert!(
        go.requires_full_summary_reconciliation
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

pub(super) fn busy_armed(site: BusySite) -> bool {
    BUSY_SITE.get() == Some(site)
}

pub(super) fn sqlite_busy() -> brokk_bifrost_analysis::analyzer::store::StoreError {
    rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None)
        .into()
}

pub(super) fn check_busy(site: BusySite) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
    if busy_armed(site) {
        Err(sqlite_busy())
    } else {
        Ok(())
    }
}

thread_local! {
    static PENDING_PUBLICATION_BUDGET: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    static PENDING_PUBLICATION_OBSERVATIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Restores the previous pending-publication budget, which is a per-thread
/// test override only; production computes the budget from the worker width.
pub(super) struct PendingPublicationBudgetGuard(Option<usize>);

impl Drop for PendingPublicationBudgetGuard {
    fn drop(&mut self) {
        PENDING_PUBLICATION_BUDGET.with(|budget| budget.set(self.0));
    }
}

pub(super) fn with_pending_publication_budget(budget: usize) -> PendingPublicationBudgetGuard {
    let previous = PENDING_PUBLICATION_BUDGET.with(|slot| slot.replace(Some(budget)));
    PENDING_PUBLICATION_OBSERVATIONS.with(|count| count.set(0));
    PendingPublicationBudgetGuard(previous)
}

pub(super) fn pending_publication_budget() -> Option<usize> {
    PENDING_PUBLICATION_BUDGET.with(std::cell::Cell::get)
}

pub(super) fn note_pending_publication_observation() {
    PENDING_PUBLICATION_OBSERVATIONS.with(|count| count.set(count.get() + 1));
}

pub(super) fn pending_publication_observations() -> usize {
    PENDING_PUBLICATION_OBSERVATIONS.with(std::cell::Cell::get)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14696: Go profile reads, non-root domain workers and summary publication preserve SQLite Busy"
)]
fn go_context_publication_preserves_busy_at_each_boundary() {
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
    use brokk_bifrost_core::cancellation::CancellationToken;

    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/root\n\ngo 1.22\n")
        .file("root.go", "package root\nfunc Root() {}\n")
        .file("nested/go.mod", "module example.test/nested\n\ngo 1.22\n")
        .file("nested/nested.go", "package nested\nfunc Nested() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
        project.project_dyn(),
        config.clone(),
        &BTreeSet::from([Language::Go]),
    )
    .unwrap();
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
        .unwrap();
    super::prepare_go_for_test(go);
    let snapshot = go.selected_snapshot_for_test().unwrap();
    for site in [
        BusySite::ProfileRead,
        BusySite::NonRootWorker,
        BusySite::SummaryWrite,
    ] {
        BUSY_SITE.set(Some(site));
        let error = match site {
            BusySite::ProfileRead => go
                .activate_native_context_profile(&snapshot, source_inventory_profile())
                .unwrap_err(),
            BusySite::NonRootWorker => {
                dependency_packs::reconcile_selected_go_domains(
                    &workspace,
                    &config,
                    &Default::default(),
                    &CancellationToken::new(),
                    dependency_packs::GoReconciliationTrigger::ExplicitRefresh,
                )
                .unwrap_err()
            }
            BusySite::SummaryWrite => brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::ensure_resolution_context(go, go.inner.analyzer_store(), &CancellationToken::new()).unwrap_err(),
        };
        BUSY_SITE.set(None);
        assert!(error.is_busy(), "{site:?}: {error}");
        assert_eq!(go.selected_snapshot_for_test(), Some(snapshot.clone()));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15970: an absent Go context selection is unactivated, not a store failure"
)]
fn go_context_activation_treats_a_missing_selection_as_unactivated() {
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/root\n\ngo 1.22\n")
        .file("root.go", "package root\nfunc Root() {}\n")
        .build();
    let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
        project.project_dyn(),
        AnalyzerConfig::default(),
        &BTreeSet::from([Language::Go]),
    )
    .unwrap();
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
        .unwrap();
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let active = go.native_context_base_profile();
    let absent = [0xA5; 32];
    assert_ne!(active, Some(absent));

    BUSY_SITE.set(Some(BusySite::ProfileRead));
    let error = go
        .activate_native_context_profile(&snapshot, absent)
        .expect_err("Busy must stay visible ahead of the missing-row read");
    BUSY_SITE.set(None);
    assert!(error.is_busy(), "{error}");

    assert!(
        !go.activate_native_context_profile(&snapshot, absent)
            .expect("an absent selection is not a store failure"),
        "a selected snapshot with no row for the profile stays unactivated"
    );
    assert_eq!(go.native_context_base_profile(), active);
}

type ReportCounts = (usize, usize, usize);

thread_local! {
    static REPORTS: RefCell<Option<Vec<ReportCounts>>> = const { RefCell::new(None) };
    static DISCOVERY_REPORTS: RefCell<Option<Vec<ReportCounts>>> = const { RefCell::new(None) };
}
pub(super) fn record(report: &UnitSummaryReconciliation) {
    REPORTS.with(|reports| {
        if let Some(reports) = reports.borrow_mut().as_mut() {
            assert!(report.failed.is_empty(), "{report:?}");
            reports.push((report.units, report.admitted, report.statements));
        }
    });
}
pub(super) fn record_discovered(report: &UnitSummaryReconciliation) {
    DISCOVERY_REPORTS.with(|reports| {
        if let Some(reports) = reports.borrow_mut().as_mut() {
            assert!(report.failed.is_empty(), "{report:?}");
            reports.push((report.units, report.admitted, report.statements));
        }
    });
}

fn clear_reports() {
    REPORTS.with(|reports| *reports.borrow_mut() = Some(Vec::new()));
}
fn report(go: &GoAnalyzer) -> ReportCounts {
    let receipts = go.summary_receipts.lock().unwrap();
    let reports = &receipts
        .last()
        .expect("completed reconciliation")
        .reconciliation_counts;
    if reports.is_empty() {
        drop(receipts);
        let snapshot = go.selected_snapshot_for_test().unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            go.inner.analyzer_store().as_ref(),
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test counts live summary versions"
        )]
        let conn = store.read_conn().unwrap();
        let units = conn.query_row("SELECT count(*) FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND lang='go' AND generation=?2 AND profile_digest=?3 AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)", rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.get(),source_inventory_profile(),snapshot.revision], |row| row.get(0)).unwrap();
        return (units, 0, 0);
    }
    assert_eq!(reports.len(), 1, "one source reconciliation: {reports:?}");
    reports[0]
}

fn retained(go: &GoAnalyzer, store: &AnalyzerStore) -> UnitSummaryReconciliation {
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let context = store
        .go_context_for_reconciliation(&snapshot, &source_inventory_profile())
        .unwrap()
        .unwrap();
    store
        .reconcile_unit_summaries(
            &snapshot,
            RetainedGoUnitSummaries(GoUnitSummaries {
                context_id: context.context_id,
                profile: source_inventory_profile(),
            }),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .unwrap()
}

// Read the persisted consumer relation, including completion/output digest, then
// exercise the analyzer's public declaration lookup against the same selection.
fn rendered(go: &GoAnalyzer) -> String {
    rendered_profile(go, source_inventory_profile())
}
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test assertion over persisted consumer rows"
)]
fn rendered_profile(go: &GoAnalyzer, profile: [u8; 32]) -> String {
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    )
    .read_conn()
    .unwrap();
    let mut query = conn
        .prepare(
            "SELECT hex(versions.unit_key),hex(summaries.output_digest),
         summaries.publication_state
       FROM resolution_unit_summary_versions versions
       JOIN resolution_unit_summaries summaries USING(summary_id)
       WHERE versions.workspace_id=?1 AND versions.lang='go' AND versions.generation=?2
         AND versions.profile_digest=?3 AND versions.valid_until IS NULL
       ORDER BY versions.unit_key",
        )
        .unwrap();
    let rows = query
        .query_map(
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                profile
            ],
            |row| {
                Ok(format!(
                    "{} {} {}",
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?
                ))
            },
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let mut result = rows.join("\n");
    for name in [
        "example.test/sliced/a.Base",
        "example.test/sliced/a.Target",
        "example.test/sliced/b.Alias",
        "example.test/sliced/c.Top",
    ] {
        let mut definitions = go
            .get_definitions(name)
            .into_iter()
            .map(|unit| unit.fq_name().to_owned())
            .collect::<Vec<_>>();
        definitions.sort();
        result.push_str(&format!("\n{name}: {definitions:?}"));
    }
    result
}

#[test]
fn go_summary_bulk_admission_matches_scratch_for_edit_family() {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    for (path, text) in [
        ("go.mod", "module example.test/sliced\n\ngo 1.22\n"),
        ("go.sum", ""),
        ("notes.rs", "fn unrelated() { let value = 1; }\n"),
        (
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        ),
        (
            "b/b.go",
            "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
        ),
        (
            "c/c.go",
            "package c\nimport \"example.test/sliced/b\"\ntype Top = b.Alias\n",
        ),
        ("d/d.go", "package d\nfunc Other() {}\n"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let cache = tempfile::tempdir().unwrap();
    let path = cache.path().join("store.db");
    let store = Arc::new(AnalyzerStore::open_persistent(&path).unwrap());
    *store.crate_statement_counter.lock().unwrap() = Some(Arc::default());
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Go));
    let context =
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
            project.as_ref(),
            store.clone(),
            false,
        );
    let mut go = GoAnalyzer::new_with_config_store_context(
        Arc::clone(&project),
        Default::default(),
        context,
        None,
    )
    .unwrap();
    super::prepare_go_for_test(&go);
    assert_eq!(retained(&go, &store).admitted, 0);
    for (class, path, text, admitted) in [
        (
            "unrelated",
            "notes.rs",
            "fn unrelated() { let value = 2; }\n",
            0,
        ),
        // A body edit with an equal resolution surface admits zero units.
        (
            "equal-surface body",
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 2 }\n",
            0,
        ),
        (
            "surface",
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 2 }\nfunc Added() {}\n",
            2,
        ),
        (
            "go.mod",
            "go.mod",
            "module example.test/sliced\n\ngo 1.23\n",
            0,
        ),
        (
            "go.sum",
            "go.sum",
            "example.test/dependency v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            0,
        ),
    ] {
        clear_reports();
        std::fs::write(root.join(path), text).unwrap();
        go = IAnalyzer::update_with_listing(
            &go,
            &BTreeSet::from([ProjectFile::new(root.to_path_buf(), path)]),
            None,
        );
        super::prepare_go_for_test(&go);
        let (units, actual, sql) = report(&go);
        assert_eq!(units, 4, "{class}");
        assert_eq!(actual, admitted, "{class}: sql={sql}");
        let fresh = GoAnalyzer::new(Arc::new(TestProject::new(root, Language::Go)));
        super::prepare_go_for_test(&fresh);
        assert_eq!(
            rendered(&go),
            rendered(&fresh),
            "{class}: incremental differs from scratch"
        );
        eprintln!("13517 {class}: units={units} admitted={actual} sql={sql}");
    }
    // Another independently opened handle both writes and validates these rows.
    let other = AnalyzerStore::open_persistent(&path).unwrap();
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let context = other
        .go_context_for_reconciliation(&snapshot, &source_inventory_profile())
        .unwrap()
        .unwrap();
    other
        .conn
        .execute(|conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch(
        "DELETE FROM resolution_unit_summary_versions; DELETE FROM resolution_unit_summaries;"
    )
        })
        .unwrap();
    let written = other
        .reconcile_unit_summaries(
            &snapshot,
            GoUnitSummaries {
                context_id: context.context_id,
                profile: source_inventory_profile(),
            },
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(
        written.derived, 4,
        "the independent handle must actually write: {written:?}"
    );
    let validated = retained(&go, &store);
    eprintln!(
        "13517 other writer: units={} admitted={} sql={}",
        validated.units, validated.admitted, validated.statements
    );
    assert_eq!(validated.admitted, 0, "{validated:?}");
    assert!(validated.failed.is_empty(), "{validated:?}");
    let fresh = GoAnalyzer::new(Arc::new(TestProject::new(root, Language::Go)));
    super::prepare_go_for_test(&fresh);
    assert_eq!(rendered(&go), rendered(&fresh));
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test fixture selects the blob to repair"
)]
fn repair_surface(go: &GoAnalyzer, root: &std::path::Path) {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
    use brokk_bifrost_analysis::analyzer::store_support::test_support::parse_state;
    let store = go.inner.analyzer_store();
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let oid: String =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT blob_oid FROM workspace_file_versions WHERE workspace_id=?1 AND lang='go'
           AND generation=?2 AND rel_path='a/a.go' AND valid_until IS NULL",
                rusqlite::params![snapshot.workspace_id.as_str(), snapshot.generation.get()],
                |row| row.get(0),
            )
            .unwrap();
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid.parse().unwrap(), "go");
    // Parse the repaired adapter output in the same module/package directory;
    // this .txt is not selected as a Go source. Selected bytes/OID never change.
    let replacement = ProjectFile::new(root, "a/repaired-facts.txt");
    std::fs::write(
        replacement.abs_path(),
        "package a\ntype Base struct { Value string }\nfunc Target() int { return 1 }\nfunc Repaired() {}\n",
    )
    .unwrap();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .mark_parsed_blob_incomplete_for_test(&key);
    let prepared = AnalyzerStore::prepare_parsed_blob(
        &key,
        snapshot.generation,
        &adapter::GoAdapter::default(),
        Arc::new(parse_state(&adapter::GoAdapter::default(), &replacement)),
    )
    .unwrap();
    store.repair_prepared_blob(prepared).unwrap();
}

#[test]
fn go_summary_bulk_admission_rechecks_same_oid_surface_repair() {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file(
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        )
        .file(
            "b/b.go",
            "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
        )
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&go);
    *brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    )
    .crate_statement_counter
    .lock()
    .unwrap() = Some(Arc::default());
    let original = std::fs::read(project.file("a/a.go").abs_path()).unwrap();
    assert_eq!(
        retained(
            &go,
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                go.inner.analyzer_store().as_ref()
            )
        )
        .admitted,
        0
    );
    repair_surface(&go, project.root());
    assert_eq!(
        std::fs::read(project.file("a/a.go").abs_path()).unwrap(),
        original
    );
    let report = retained(
        &go,
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            go.inner.analyzer_store().as_ref(),
        ),
    );
    eprintln!(
        "13517 same-OID repair: units={} admitted={} sql={}",
        report.units, report.admitted, report.statements
    );
    assert!(
        report.admitted > 0,
        "surface repair must enter per-unit validation: {report:?}"
    );
    assert!(report.failed.is_empty(), "{report:?}");
    let fresh = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&fresh);
    repair_surface(&fresh, project.root());
    let full_context = fresh
        .inner
        .analyzer_store()
        .go_context_for_reconciliation(
            &fresh.selected_snapshot_for_test().unwrap(),
            &source_inventory_profile(),
        )
        .unwrap()
        .unwrap();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        fresh.inner.analyzer_store().as_ref(),
    )
    .reconcile_unit_summaries(
        &fresh.selected_snapshot_for_test().unwrap(),
        GoUnitSummaries {
            context_id: full_context.context_id,
            profile: source_inventory_profile(),
        },
        &brokk_bifrost_core::cancellation::CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(rendered(&go), rendered(&fresh));
}

#[test]
fn go_summary_discovery_output_change_forces_full_reconciliation() {
    use brokk_bifrost_store::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome, profile_digest,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file("notes.txt", "before\n")
        .file(
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        )
        .file(
            "b/b.go",
            "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
        )
        .build();
    let initial = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&initial);
    let go = IAnalyzer::update_with_listing(
        &initial,
        &BTreeSet::from([project.file("notes.txt")]),
        None,
    );
    super::prepare_go_for_test(&go);
    *brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    )
    .crate_statement_counter
    .lock()
    .unwrap() = Some(Arc::default());
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let discovered = dependency_discovery::discover_go_packages(
        &Default::default(),
        go.inner.project(),
        &Default::default(),
        Some(&cancellation),
    );
    let Some(mut canonical) = discovered.canonical else {
        assert!(
            std::process::Command::new("go")
                .arg("version")
                .output()
                .is_err(),
            "{discovered:?}"
        );
        return;
    };
    canonical.domain = brokk_bifrost_go::package_discovery::go_discovery_domains(
        project.root(),
        &[(
            "go.mod".into(),
            std::fs::read_to_string(project.root().join("go.mod")).unwrap(),
        )],
    )
    .unwrap()
    .pop()
    .unwrap();
    let module_cache = tempfile::tempdir().unwrap();
    let mut provider = canonical.packages[0].clone();
    provider.import_path = "example.test/cache/provider".into();
    provider.name = "provider".into();
    provider.dir = module_cache.path().to_path_buf();
    provider.go_files.clear();
    provider.cgo_files.clear();
    provider.ignored_go_files.clear();
    provider.test_go_files.clear();
    provider.x_test_go_files.clear();
    provider.imports.clear();
    provider.module = Some(brokk_bifrost_go::package_discovery::GoModule {
        path: "example.test/cache".into(),
        version: "v1.0.0".into(),
        sum: "first-cache-output".into(),
        dir: module_cache.path().to_path_buf(),
        main: false,
        go_mod: Default::default(),
        replace: None,
    });
    canonical.packages.push(provider);
    let publish =
        |go: &GoAnalyzer, discovery: brokk_bifrost_go::package_discovery::GoPackageDiscovery| {
            let store = go.inner.analyzer_store();
            let snapshot = go.selected_snapshot_for_test().unwrap();
            let GoInputObservationOutcome::Ready(observation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .observe_go_context_inputs(&snapshot, go.inner.project(), &cancellation)
                    .unwrap()
            else {
                panic!("selected observation")
            };
            let profile = profile_digest(&discovery);
            let GoContextPublicationOutcome::Published(identity) = store
                .publish_go_package_context(
                    snapshot.clone(),
                    project.root().to_path_buf(),
                    None,
                    &observation,
                    &observation,
                    discovery,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("published discovery")
            };
            assert!(
                go.activate_native_context_profile(&snapshot, profile)
                    .unwrap()
            );
            (identity, profile)
        };
    let (before, profile) = publish(&go, canonical.clone());
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let incarnation = go
        .inner
        .analyzer_store()
        .capture_workspace_projection_incarnation(&snapshot)
        .unwrap();
    let initial = go
        .reconcile_discovered_unit_summaries(
            go.inner.analyzer_store().as_ref(),
            &snapshot,
            incarnation,
            before.context_id,
            profile,
            None,
            &cancellation,
        )
        .unwrap();
    assert_eq!(initial.admitted, 2, "{initial:?}");
    // The domain pass that ran the full reconciliation above consumes the
    // analyzer's pending full-pass bit (a new analyzer starts with it set).
    go.requires_full_summary_reconciliation
        .store(false, std::sync::atomic::Ordering::Release);
    let same = go
        .reconcile_discovered_unit_summaries(
            go.inner.analyzer_store().as_ref(),
            &snapshot,
            incarnation,
            before.context_id,
            profile,
            Some(before.context_id),
            &cancellation,
        )
        .unwrap();
    assert_eq!(same.admitted, 0, "{same:?}");
    // The selected workspace bytes did not change; fresh external cache output did.
    canonical
        .packages
        .last_mut()
        .unwrap()
        .module
        .as_mut()
        .unwrap()
        .sum = "second-cache-output".into();
    let (after, after_profile) = publish(&go, canonical.clone());
    assert_eq!(profile, after_profile);
    assert_ne!(before.context_id, after.context_id);
    let changed = go
        .reconcile_discovered_unit_summaries(
            go.inner.analyzer_store().as_ref(),
            &snapshot,
            incarnation,
            after.context_id,
            profile,
            Some(before.context_id),
            &cancellation,
        )
        .unwrap();
    assert_eq!(changed.admitted, 2, "{changed:?}");
    eprintln!(
        "13517 discovery output: units={} admitted={} sql={}",
        changed.units, changed.admitted, changed.statements
    );
    let fresh = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&fresh);
    let (fresh_context, _) = publish(&fresh, canonical);
    let fresh_snapshot = fresh.selected_snapshot_for_test().unwrap();
    let fresh_incarnation = fresh
        .inner
        .analyzer_store()
        .capture_workspace_projection_incarnation(&fresh_snapshot)
        .unwrap();
    fresh
        .reconcile_discovered_unit_summaries(
            fresh.inner.analyzer_store().as_ref(),
            &fresh_snapshot,
            fresh_incarnation,
            fresh_context.context_id,
            profile,
            None,
            &cancellation,
        )
        .unwrap();
    assert_eq!(
        rendered_profile(&go, profile),
        rendered_profile(&fresh, profile)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test checks terminal summary withdrawal"
)]
fn go_terminal_failed_unit_is_attempted_once_and_healthy_unit_survives() {
    use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome;
    use brokk_bifrost_store::analyzer::store::go_unit_summaries::{
        ForcedGoUnitFailure, go_unit_key,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/terminalfailure\n\ngo 1.22\n")
        .file("a/a.go", "package a\nfunc A() {}\nfunc Use() { A() }\n")
        .file("b/b.go", "package b\nfunc B() {}\nfunc Use() { B() }\n")
        .build();
    let failed = go_unit_key("example.test/terminalfailure/b", "", "go");
    let healthy = go_unit_key("example.test/terminalfailure/a", "", "go");
    let fault = ForcedGoUnitFailure::new(failed);
    let go = GoAnalyzer::new(project.project_dyn());
    let token = brokk_bifrost_core::CancellationToken::new();
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    let attempts = fault.attempts();
    assert!(attempts > 0, "the failing unit must actually be attempted");
    let receipt = go.summary_receipts.lock().unwrap().last().unwrap().clone();
    assert!(
        receipt
            .domains
            .values()
            .any(|(_, failures)| failures.contains(&failed))
    );
    assert!(matches!(
        go.ensure_resolution_for_tool(&token, &token).unwrap(),
        ResolutionEnsureOutcome::Ready(_)
    ));
    assert_eq!(
        fault.attempts(),
        attempts,
        "a completed failure cannot cause an ensure retry loop"
    );
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    );
    let conn = store.read_conn().unwrap();
    for (key, expected) in [(failed, 0), (healthy, 1)] {
        let count: usize = conn.query_row("SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='go' AND unit_key=?1 AND valid_until IS NULL", [key.as_slice()], |row| row.get(0)).unwrap();
        assert_eq!(count, expected);
    }
    assert!(matches!(
        super::native_points::GoNativePointRequest::open(&go, None, &token).unwrap(),
        super::native_points::GoNativePointRequestOpen::Ready(_)
    ));
    drop(conn);
    let target = |name: &str| {
        go.get_all_declarations()
            .into_iter()
            .find(|unit| unit.identifier() == name)
            .expect("fixture declaration")
    };
    let healthy_answer =
        super::selected_reverse::go_selected_inverse_for(&go, &target("A"), &token);
    assert!(
        matches!(healthy_answer, super::selected_reverse::GoSelectedReverseOutcome::Ready(ref answer) if !answer.edges.is_empty()),
        "{healthy_answer:?}"
    );
    let failed_answer = super::selected_reverse::go_selected_inverse_for(&go, &target("B"), &token);
    assert!(
        matches!(failed_answer, super::selected_reverse::GoSelectedReverseOutcome::Ready(ref answer) if matches!(answer.completeness, brokk_bifrost_analysis::analyzer::store::reference_vocabulary::EdgeCompleteness::Incomplete { ref reasons } if !reasons.is_empty())),
        "{failed_answer:?}"
    );
    // An unrelated write to the shared store advances the store-wide
    // publication stamp without changing Go's selected revision, context, or
    // producer epoch. Slow-path revalidation must preserve the recorded
    // terminal failed-unit evidence so read-only views keep answering healthy
    // Go packages without needing a fresh reconciliation write.
    let before_stamp = go.inner.analyzer_store().publication_stamp();
    store
        .ensure_language_epoch_value("python", "unrelated-publication")
        .unwrap();
    let after_stamp = go.inner.analyzer_store().publication_stamp();
    assert_ne!(
        before_stamp, after_stamp,
        "unrelated store write must advance publication_stamp"
    );
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&go);
    assert!(
        go.summary_context_ready(go.inner.analyzer_store(), epoch, &token)
            .unwrap(),
        "slow-path revalidation must keep failed-unit readiness across unrelated publications"
    );
    assert_eq!(
        fault.attempts(),
        attempts,
        "read-only revalidation must not re-attempt the failed unit"
    );
    assert!(matches!(
        super::native_points::GoNativePointRequest::open(&go, None, &token).unwrap(),
        super::native_points::GoNativePointRequestOpen::Ready(_)
    ));
    let healthy_after_unrelated =
        super::selected_reverse::go_selected_inverse_for(&go, &target("A"), &token);
    assert!(
        matches!(healthy_after_unrelated, super::selected_reverse::GoSelectedReverseOutcome::Ready(ref answer) if !answer.edges.is_empty()),
        "{healthy_after_unrelated:?}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test checks and withdraws a persisted summary version"
)]
fn go_summary_readiness_allows_only_the_attempted_failed_unit() {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/m\n\ngo 1.22\n")
        .file("a/a.go", "package a\nfunc A() {}\n")
        .file("b/b.go", "package b\nfunc B() {}\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&go);
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let store = go.inner.analyzer_store();
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let profile = source_inventory_profile();
    let context = store
        .go_context_for_reconciliation(&snapshot, &profile)
        .unwrap()
        .unwrap();
    let conn = concrete.read_conn().unwrap();
    let key: [u8; 32] = conn.query_row("SELECT unit_key FROM resolution_unit_summary_versions WHERE lang='go' AND valid_until IS NULL ORDER BY unit_key LIMIT 1", [], |row| row.get(0)).unwrap();
    drop(conn);
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&go);
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context.context_id, &profile, epoch, &[key])
            .unwrap(),
        "an attempted failure cannot leave an unretired live summary"
    );
    concrete
        .conn
        .execute(move |conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE lang='go' AND unit_key=?1",
                [key.as_slice()],
            )
        })
        .unwrap();
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context.context_id, &profile, epoch, &[])
            .unwrap()
    );
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context.context_id, &profile, epoch, &[[0; 32]])
            .unwrap()
    );
    assert!(
        store
            .go_context_summaries_ready(&snapshot, context.context_id, &profile, epoch, &[key])
            .unwrap()
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "test inspects live summaries while changing their selected context"
)]
fn go_summary_readiness_checks_members_context_and_dependencies_independently() {
    use brokk_bifrost_store::analyzer::store::go_unit_summaries::{go_live_summary, go_unit_key};
    for case in [
        "added member",
        "removed member",
        "role change",
        "context metadata",
        "dependency digest",
        "unretired package",
    ] {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.test/proof\n\ngo 1.22\n")
            .file("a/a.go", "package a\nfunc F() int { return 1 }\n")
            .file("a/extra.go", "package a\nfunc Extra() {}\n")
            .file(
                "b/b.go",
                "package b\nimport \"example.test/proof/a\"\nfunc G() int { return a.F() }\n",
            )
            .build();
        let go = GoAnalyzer::new(project.project_dyn());
        super::prepare_go_for_test(&go);
        let snapshot = go.selected_snapshot_for_test().unwrap();
        let profile = source_inventory_profile();
        let store = go.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        let context = store
            .go_context_for_reconciliation(&snapshot, &profile)
            .unwrap()
            .unwrap()
            .context_id;
        let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&go);
        let a = go_unit_key("example.test/proof/a", "", "go");
        let b = go_unit_key("example.test/proof/b", "", "go");
        assert!(
            store
                .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
                .unwrap()
        );
        let conn = concrete.read_conn().unwrap();
        let a_summary = go_live_summary(&conn, &snapshot, epoch, &a, &profile)
            .unwrap()
            .unwrap()
            .0;
        let b_summary = go_live_summary(&conn, &snapshot, epoch, &b, &profile)
            .unwrap()
            .unwrap()
            .0;
        drop(conn);
        concrete.conn.execute(move |conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            let package: i64 = conn.query_row("SELECT package_id FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/proof/a' AND for_test=''", [context], |row| row.get(0))?;
            let changed = match case {
                "added member" => conn.execute("INSERT INTO go_package_files(package_id,source_role,rel_path) VALUES(?1,'go','b/b.go')", [package])?,
                "removed member" => conn.execute("DELETE FROM go_package_files WHERE package_id=?1 AND source_role='go' AND rel_path='a/extra.go'", [package])?,
                "role change" => conn.execute("UPDATE go_package_files SET source_role='test' WHERE package_id=?1 AND source_role='go' AND rel_path='a/extra.go'", [package])?,
                "context metadata" => conn.execute("UPDATE go_package_instances SET complete=1-complete WHERE package_id=?1", [package])?,
                "dependency digest" => conn.execute("UPDATE resolution_unit_summary_dependencies SET consumed_interface_digest=randomblob(32) WHERE summary_id=?1 AND dependency_unit_key=?2", rusqlite::params![b_summary,a.as_slice()])?,
                "unretired package" => conn.execute("DELETE FROM go_package_files WHERE package_id=?1 AND source_role='go'", [package])?,
                _ => unreachable!(),
            };
            assert_eq!(changed, if case == "unretired package" { 2 } else { 1 }, "{case}");
            Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(())
        }).unwrap();
        // The old liveness predicate alone accepts both summaries; the
        // independent context proof must reject the changed input.
        let conn = concrete.read_conn().unwrap();
        assert_eq!(
            go_live_summary(&conn, &snapshot, epoch, &a, &profile)
                .unwrap()
                .unwrap()
                .0,
            a_summary,
            "{case}"
        );
        assert_eq!(
            go_live_summary(&conn, &snapshot, epoch, &b, &profile)
                .unwrap()
                .unwrap()
                .0,
            b_summary,
            "{case}"
        );
        drop(conn);
        assert!(
            !store
                .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
                .unwrap(),
            "{case}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18331: Go summary readiness rejected unavailable_digest rows in resolution_unit_summary_consumed_units"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "test inspects live summaries while verifying consumed-unit readiness markers"
)]
fn go_summary_readiness_accepts_unavailable_consumed_workspace_units() {
    use brokk_bifrost_store::analyzer::store::go_unit_summaries::{
        go_live_summary, go_unit_key, unavailable_digest_for_test,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/consumed\n\ngo 1.22\n")
        .file("a/a.go", "package a\nfunc F() int { return 1 }\n")
        .file("b/b.go", "package b\nfunc G() int { return 2 }\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&go);
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let profile = source_inventory_profile();
    let store = go.inner.analyzer_store();
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let context = store
        .go_context_for_reconciliation(&snapshot, &profile)
        .unwrap()
        .unwrap()
        .context_id;
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&go);
    let a = go_unit_key("example.test/consumed/a", "", "go");
    let b = go_unit_key("example.test/consumed/b", "", "go");
    let external = go_unit_key("example.com/effect", "", "go");
    let conn = concrete.read_conn().unwrap();
    let b_summary = go_live_summary(&conn, &snapshot, epoch, &b, &profile)
        .unwrap()
        .unwrap()
        .0;
    drop(conn);
    let set_consumed = |unit: [u8; 32], digest: [u8; 32]| {
        concrete
            .conn
            .execute(move |conn| {
                let _fixture =
                    brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
                conn.execute(
                    "DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=?1",
                    [b_summary],
                )?;
                conn.execute(
                    "INSERT INTO resolution_unit_summary_consumed_units(
                       summary_id, consumed_unit_key, consumed_interface_digest, consumed_summary_id,
                       read_reexport_hop, read_module_hop, read_endpoint, read_absence,
                       read_closure_bindings, read_trait_endpoint)
                     VALUES(?1, ?2, ?3, NULL, 0, 0, 0, 1, 0, 0)",
                    rusqlite::params![b_summary, unit.as_slice(), digest.as_slice()],
                )?;
                conn.execute(
                    "UPDATE resolution_unit_summaries SET consumed_count=1 WHERE summary_id=?1",
                    [b_summary],
                )?;
                Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(())
            })
            .unwrap();
    };

    // Unselected workspace dependencies (such as unresolved external imports or
    // absent tested packages) record unavailable_digest in consumed_units.
    set_consumed(external, unavailable_digest_for_test(&external));
    assert!(
        store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "unselected unavailable_digest consumed row must remain ready"
    );
    set_consumed(external, [0; 32]);
    assert!(
        store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "unselected absent consumed row must remain ready"
    );
    set_consumed(external, [9; 32]);
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "unselected consumed row with non-marker digest must not be ready"
    );

    // Once the consumed unit is live, neither unavailable nor absent markers remain ready.
    set_consumed(a, unavailable_digest_for_test(&a));
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "live unit recorded as unavailable in consumed_units must force reconciliation"
    );
    set_consumed(a, [0; 32]);
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "live unit recorded as absent in consumed_units must force reconciliation"
    );

    // If a selected dependency failed reconciliation and has no live version,
    // its unavailable_digest consumed row is ready only when named in attempted_failed_units.
    set_consumed(a, unavailable_digest_for_test(&a));
    concrete
        .conn
        .execute(move |conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE lang='go' AND unit_key=?1",
                [a.as_slice()],
            )
        })
        .unwrap();
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap()
    );
    assert!(
        store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[a])
            .unwrap()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18331: Go summary readiness rejected xtest unavailable dependency on a conflicting source-inventory ordinary package"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "test inspects live summaries while verifying conflicting-package xtest readiness"
)]
fn go_summary_readiness_accepts_xtest_unavailable_conflicting_ordinary_package() {
    use brokk_bifrost_store::analyzer::store::go_unit_summaries::{
        go_live_summary, go_unit_key, unavailable_digest_for_test,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/conflict\n\ngo 1.22\n")
        .file("pkg/a.go", "package alpha\nvar A int\n")
        .file("pkg/b.go", "package beta\nvar B int\n")
        .file(
            "pkg/external_test.go",
            "package beta_test\nimport beta \"example.test/conflict/pkg\"\nvar Test = beta.B\n",
        )
        .file("other/other.go", "package other\nvar Other = 1\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&go);
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let profile = source_inventory_profile();
    let store = go.inner.analyzer_store();
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let context = store
        .go_context_for_reconciliation(&snapshot, &profile)
        .unwrap()
        .unwrap()
        .context_id;
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(&go);
    let conn = concrete.read_conn().unwrap();
    let plain_path: String = conn
        .query_row(
            "SELECT tool_import_path FROM go_package_instances WHERE context_id=?1 AND package_name=''",
            [context],
            |row| row.get(0),
        )
        .unwrap();
    let xtest_path: String = conn
        .query_row(
            "SELECT tool_import_path FROM go_package_instances WHERE context_id=?1 AND package_name='beta_test'",
            [context],
            |row| row.get(0),
        )
        .unwrap();
    let plain_key = go_unit_key(&plain_path, "", "go");
    let xtest_key = go_unit_key(&xtest_path, "", "xtest");
    let other_key = go_unit_key("example.test/conflict/other", "", "go");
    let xtest_summary = go_live_summary(&conn, &snapshot, epoch, &xtest_key, &profile)
        .unwrap()
        .unwrap()
        .0;
    let other_summary = go_live_summary(&conn, &snapshot, epoch, &other_key, &profile)
        .unwrap()
        .unwrap()
        .0;
    let unavailable = unavailable_digest_for_test(&plain_key);
    for (table, key_col, digest_col) in [
        (
            "resolution_unit_summary_dependencies",
            "dependency_unit_key",
            "consumed_interface_digest",
        ),
        (
            "resolution_unit_summary_consumed_units",
            "consumed_unit_key",
            "consumed_interface_digest",
        ),
    ] {
        let sql = format!(
            "SELECT count(*) FROM {table} WHERE summary_id=?1 AND {key_col}=?2 AND {digest_col}=?3"
        );
        let count: i64 = conn
            .query_row(
                &sql,
                rusqlite::params![xtest_summary, plain_key.as_slice(), unavailable.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "producer must record unavailable in {table}");
    }
    drop(conn);
    assert!(
        store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap()
    );

    // An ordinary package in another directory cannot treat the live conflicting package as unavailable.
    concrete
        .conn
        .execute(move |conn| {
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "INSERT INTO resolution_unit_summary_consumed_units(
                   summary_id, consumed_unit_key, consumed_interface_digest, consumed_summary_id,
                   read_reexport_hop, read_module_hop, read_endpoint, read_absence,
                   read_closure_bindings, read_trait_endpoint)
                 VALUES(?1, ?2, ?3, NULL, 0, 0, 0, 1, 0, 0)",
                rusqlite::params![other_summary, plain_key.as_slice(), unavailable.as_slice()],
            )?;
            conn.execute(
                "UPDATE resolution_unit_summaries
                 SET consumed_count=(SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id=?1)
                 WHERE summary_id=?1",
                [other_summary],
            )?;
            Ok::<_, brokk_bifrost_analysis::analyzer::store::StoreError>(())
        })
        .unwrap();
    assert!(
        !store
            .go_context_summaries_ready(&snapshot, context, &profile, epoch, &[])
            .unwrap(),
        "non-xtest owner cannot treat a live conflicting ordinary package as unavailable"
    );
}

#[test]
fn go_lazy_resolution_body_edit_needs_no_summary_reconciliation() {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/m\n\ngo 1.22\n")
        .file("a/a.go", "package a\nfunc F() int { return 1 }\n")
        .file("b/b.go", "package b\nfunc G() {}\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    );
    *store.crate_statement_counter.lock().unwrap() = Some(Arc::default());
    super::prepare_go_for_test(&go);
    let file = project.file("a/a.go");
    file.write("package a\nfunc F() int { return 2 }\n")
        .unwrap();
    let updated = IAnalyzer::update_with_listing(&go, &BTreeSet::from([file]), None);
    super::prepare_go_for_test(&updated);
    let receipts = updated.summary_receipts.lock().unwrap();
    let receipt = receipts.last().expect("completed summary receipt");
    assert!(
        receipt.reconciliation_counts.is_empty(),
        "a body-only edit must reuse current summaries: {:?}",
        receipt.reconciliation_counts
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test checks persisted summary versions"
)]
fn go_lazy_resolution_reconciles_all_selected_domains() {
    use super::dependency_packs::{GoReconciliationTrigger, reconcile_selected_go_domains};
    use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionEnsureOutcome;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/root\n\ngo 1.22\n")
        .file("root.go", "package root\nfunc Root() {}\n")
        .file("nested/go.mod", "module example.test/nested\n\ngo 1.22\n")
        .file("nested/nested.go", "package nested\nfunc Nested() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
        project.project_dyn(),
        config.clone(),
        &BTreeSet::from([Language::Go]),
    )
    .unwrap();
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(workspace.analyzer())
        .unwrap();
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    let outcome = reconcile_selected_go_domains(
        &workspace,
        &config,
        &Default::default(),
        &token,
        GoReconciliationTrigger::ExplicitRefresh,
    )
    .expect("Go reconciliation store access")
    .unwrap();
    assert!(outcome.complete && !outcome.cancelled, "{outcome:?}");
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let store = go.inner.analyzer_store();
    let base = go.native_context_base_profile().unwrap();
    let domains = store
        .go_selected_summary_contexts(&snapshot, &base)
        .unwrap();
    assert_eq!(domains.len(), 2, "{domains:?}");
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let conn = concrete.read_conn().unwrap();
    let before: usize = conn
        .query_row(
            "SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='go'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(before, 0);
    drop(conn);
    let ensured = workspace
        .ensure_resolution_for_languages(&[Language::Go], &token, &token)
        .unwrap();
    assert!(
        matches!(ensured, ResolutionEnsureOutcome::Ready(_)),
        "{ensured:?}"
    );
    let conn = concrete.read_conn().unwrap();
    let after: usize = conn.query_row("SELECT count(DISTINCT profile_digest) FROM resolution_unit_summary_versions WHERE lang='go' AND valid_until IS NULL", [], |row| row.get(0)).unwrap();
    assert_eq!(after, 2);
}

#[test]
fn go_summary_bulk_admission_survives_an_unrelated_workspace_update() {
    use super::dependency_packs::{GoReconciliationTrigger, reconcile_selected_go_domains};
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    if std::process::Command::new("go")
        .arg("version")
        .output()
        .is_err()
    {
        return;
    }
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file("notes.txt", "before\n")
        .file(
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        )
        .build();
    let config = AnalyzerConfig::default();
    let workspace = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
        project.project_dyn(),
        config.clone(),
        &BTreeSet::from([Language::Go]),
    )
    .unwrap();
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let warm = |workspace: &WorkspaceAnalyzer| {
        let outcome = reconcile_selected_go_domains(
            workspace,
            &config,
            &Default::default(),
            &cancellation,
            GoReconciliationTrigger::DependencyActivation,
        )
        .expect("Go reconciliation store access")
        .unwrap();
        assert!(!outcome.cancelled, "{outcome:?}");
        let outcome = workspace
            .ensure_resolution_for_languages(&[Language::Go], &cancellation, &cancellation)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    };
    warm(&workspace);
    std::fs::write(project.file("notes.txt").abs_path(), "after\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([project.file("notes.txt")]));
    warm(&updated);
    let updated_go =
        brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(updated.analyzer())
            .unwrap();
    let receipts = updated_go.summary_receipts.lock().unwrap();
    let reports = receipts
        .last()
        .expect("summary receipt")
        .reconciliation_counts
        .clone();
    drop(receipts);
    assert!(
        reports.iter().all(|(_, admitted, _)| *admitted == 0),
        "unrelated workspace edit: {reports:?}"
    );
    let fresh = WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
        project.project_dyn(),
        config.clone(),
        &BTreeSet::from([Language::Go]),
    )
    .unwrap();
    warm(&fresh);
    let current = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<GoAnalyzer>(
        updated.analyzer(),
    )
    .unwrap();
    let scratch = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<GoAnalyzer>(
        fresh.analyzer(),
    )
    .unwrap();
    assert_eq!(rendered(current), rendered(scratch));
}

const FAMILY_BASE: &[(&str, &str)] = &[
    ("go.mod", "module example.test/sliced\n\ngo 1.22\n"),
    (
        "a/a.go",
        "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
    ),
    (
        "b/b.go",
        "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
    ),
    (
        "c/c.go",
        "package c\nimport \"example.test/sliced/b\"\ntype Top = b.Alias\n",
    ),
    ("d/d.go", "package d\nfunc Other() {}\n"),
];

/// Apply one edit (None deletes) to a warm Go project, reconcile it through
/// the retained path, and compare with a from-scratch analyzer. Returns the
/// number of units and the number admitted to per-unit work.
fn edit_matches_scratch(
    initial: &[(&str, &str)],
    edits: &[(&str, Option<&str>)],
    class: &str,
) -> (usize, usize) {
    let source = tempfile::tempdir().unwrap();
    let root = source.path();
    for (path, text) in initial {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(AnalyzerStore::open_persistent(&cache.path().join("store.db")).unwrap());
    *store.crate_statement_counter.lock().unwrap() = Some(Arc::default());
    let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Go));
    let context =
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store(
            project.as_ref(),
            store.clone(),
            false,
        );
    let go = GoAnalyzer::new_with_config_store_context(
        Arc::clone(&project),
        Default::default(),
        context,
        None,
    )
    .unwrap();
    super::prepare_go_for_test(&go);
    assert_eq!(retained(&go, &store).admitted, 0, "{class}: warm pass");
    clear_reports();
    let mut changed = BTreeSet::new();
    for (path, text) in edits {
        match text {
            Some(text) => {
                let target = root.join(path);
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::write(target, text).unwrap();
            }
            None => std::fs::remove_file(root.join(path)).unwrap(),
        }
        changed.insert(ProjectFile::new(root.to_path_buf(), *path));
    }
    let go = IAnalyzer::update_with_listing(&go, &changed, None);
    super::prepare_go_for_test(&go);
    let (units, admitted, _) = report(&go);
    let fresh = GoAnalyzer::new(Arc::new(TestProject::new(root, Language::Go)));
    super::prepare_go_for_test(&fresh);
    assert_eq!(
        rendered(&go),
        rendered(&fresh),
        "{class}: incremental differs from scratch"
    );
    eprintln!("13517 {class}: units={units} admitted={admitted}");
    (units, admitted)
}

fn with_file<'a>(
    base: &[(&'a str, &'a str)],
    extra: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    base.iter().chain(extra).copied().collect()
}

#[test]
fn go_summary_bulk_admission_admits_member_set_changes() {
    let (units, admitted) = edit_matches_scratch(
        FAMILY_BASE,
        &[("a/extra.go", Some("package a\nfunc Extra() {}\n"))],
        "member added",
    );
    // A membership change republishes the whole inventory, so every unit is
    // admitted to a full pass.
    assert_eq!((units, admitted), (4, 4), "member added");
    let initial = with_file(
        FAMILY_BASE,
        &[("a/extra.go", "package a\nfunc Extra() {}\n")],
    );
    let (units, admitted) =
        edit_matches_scratch(&initial, &[("a/extra.go", None)], "member deleted");
    assert_eq!((units, admitted), (4, 4), "member deleted");
}

#[test]
fn go_summary_bulk_admission_admits_source_role_change() {
    let initial = with_file(
        FAMILY_BASE,
        &[("a/a_test.go", "package a\nfunc TestSame() {}\n")],
    );
    // Same path, test -> xtest.
    let (units, admitted) = edit_matches_scratch(
        &initial,
        &[("a/a_test.go", Some("package a_test\nfunc TestSame() {}\n"))],
        "source role",
    );
    assert_eq!((units, admitted), (5, 5), "source role");
}

#[test]
fn go_summary_bulk_admission_admits_consumer_of_deleted_dependency() {
    let (_, admitted) =
        edit_matches_scratch(FAMILY_BASE, &[("b/b.go", None)], "deleted dependency");
    assert!(admitted >= 1, "deleted dependency: admitted {admitted}");
    // The package stays imported but loses every selected file.
    let (units, admitted) = edit_matches_scratch(
        FAMILY_BASE,
        &[(
            "b/b.go",
            Some(
                "//go:build ignore\n\npackage b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
            ),
        )],
        "dependency without selected files",
    );
    assert_eq!((units, admitted), (4, 0), "unselected dependency");
}

#[test]
fn go_summary_bulk_admission_propagates_dependency_output_change() {
    // The consumer's directory sorts before its dependency's.
    let initial = [
        ("go.mod", "module example.test/sliced\n\ngo 1.22\n"),
        ("z/z.go", "package z\ntype Base struct { Value int }\n"),
        (
            "a/a.go",
            "package a\nimport \"example.test/sliced/z\"\ntype Alias = z.Base\n",
        ),
        (
            "m/m.go",
            "package m\nimport \"example.test/sliced/a\"\ntype Top = a.Alias\n",
        ),
    ];
    let (units, admitted) = edit_matches_scratch(
        &initial,
        &[(
            "z/z.go",
            Some(
                "package z\ntype Base struct { Value string }\nfunc New() Base { return Base{} }\n",
            ),
        )],
        "dependency output",
    );
    // z changed and a consumes z; m reads a's unchanged output and is not admitted.
    assert_eq!((units, admitted), (3, 2), "dependency output");
}

#[expect(
    clippy::disallowed_methods,
    reason = "#13517: test assertion over persisted dependency rows"
)]
#[test]
fn go_summary_bulk_admission_rechecks_external_provider_digest() {
    use brokk_bifrost_store::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome, profile_digest,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file(
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        )
        .file(
            "b/b.go",
            "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
        )
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&go);
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let discovered = dependency_discovery::discover_go_packages(
        &Default::default(),
        go.inner.project(),
        &Default::default(),
        Some(&cancellation),
    );
    let mut canonical = discovered
        .canonical
        .expect("the go tool is installed in the test environment");
    canonical.domain = brokk_bifrost_go::package_discovery::go_discovery_domains(
        project.root(),
        &[(
            "go.mod".into(),
            std::fs::read_to_string(project.root().join("go.mod")).unwrap(),
        )],
    )
    .unwrap()
    .pop()
    .unwrap();
    let module_cache = tempfile::tempdir().unwrap();
    let mut provider = canonical.packages[0].clone();
    provider.import_path = "example.test/cache/provider".into();
    provider.name = "provider".into();
    provider.dir = module_cache.path().to_path_buf();
    provider.go_files.clear();
    provider.cgo_files.clear();
    provider.ignored_go_files.clear();
    provider.test_go_files.clear();
    provider.x_test_go_files.clear();
    provider.imports.clear();
    provider.module = Some(brokk_bifrost_go::package_discovery::GoModule {
        path: "example.test/cache".into(),
        version: "v1.0.0".into(),
        sum: "first-cache-output".into(),
        dir: module_cache.path().to_path_buf(),
        main: false,
        go_mod: Default::default(),
        replace: None,
    });
    for package in &mut canonical.packages {
        if package.import_path == "example.test/sliced/b" {
            package.imports.push("example.test/cache/provider".into());
        }
    }
    canonical.packages.push(provider);
    let publish =
        |go: &GoAnalyzer, discovery: brokk_bifrost_go::package_discovery::GoPackageDiscovery| {
            let store = go.inner.analyzer_store();
            let snapshot = go.selected_snapshot_for_test().unwrap();
            let GoInputObservationOutcome::Ready(observation) =
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
                    .observe_go_context_inputs(&snapshot, go.inner.project(), &cancellation)
                    .unwrap()
            else {
                panic!("selected observation")
            };
            let profile = profile_digest(&discovery);
            let GoContextPublicationOutcome::Published(identity) = store
                .publish_go_package_context(
                    snapshot,
                    project.root().to_path_buf(),
                    None,
                    &observation,
                    &observation,
                    discovery,
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("published discovery")
            };
            (identity, profile)
        };
    let store = go.inner.analyzer_store();
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let (before, profile) = publish(&go, canonical.clone());
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .reconcile_unit_summaries(
            &snapshot,
            GoUnitSummaries {
                context_id: before.context_id,
                profile,
            },
            &cancellation,
        )
        .unwrap();
    let external: i64 = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        store.as_ref(),
    )
    .read_conn()
    .unwrap()
    .query_row(
        "SELECT count(*) FROM resolution_unit_summary_dependencies WHERE boundary='external'",
        [],
        |row| row.get(0),
    )
    .unwrap();
    assert!(
        external > 0,
        "the fixture must record an external dependency"
    );
    // Another handle's summaries stay valid under the same context and profile.
    let retained_with = |context_id: i64| {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .reconcile_unit_summaries(
                &snapshot,
                RetainedGoUnitSummaries(GoUnitSummaries {
                    context_id,
                    profile,
                }),
                &cancellation,
            )
            .unwrap()
    };
    assert_eq!(retained_with(before.context_id).admitted, 0);
    // The module-cache output moves; the package and import names do not.
    canonical
        .packages
        .last_mut()
        .unwrap()
        .module
        .as_mut()
        .unwrap()
        .sum = "second-cache-output".into();
    let (after, after_profile) = publish(&go, canonical.clone());
    assert_eq!(profile, after_profile);
    let report = retained_with(after.context_id);
    // Only b imports the provider; a must stay out of per-unit validation.
    assert_eq!(report.admitted, 1, "{report:?}");
    let fresh = GoAnalyzer::new(project.project_dyn());
    super::prepare_go_for_test(&fresh);
    let (fresh_context, _) = publish(&fresh, canonical);
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        fresh.inner.analyzer_store().as_ref(),
    )
    .reconcile_unit_summaries(
        &fresh.selected_snapshot_for_test().unwrap(),
        GoUnitSummaries {
            context_id: fresh_context.context_id,
            profile,
        },
        &cancellation,
    )
    .unwrap();
    assert_eq!(
        rendered_profile(&go, profile),
        rendered_profile(&fresh, profile)
    );
}

#[test]
fn go_summary_bulk_admission_rechecks_recorded_member_set_and_role() {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file(
            "a/a.go",
            "package a\ntype Base struct { Value int }\nfunc Target() int { return 1 }\n",
        )
        .file(
            "b/b.go",
            "package b\nimport \"example.test/sliced/a\"\ntype Alias = a.Base\n",
        )
        .file("d/d.go", "package d\nfunc Other() {}\n")
        .build();
    for (class, rewrite) in [
        (
            "recorded member missing",
            "DELETE FROM resolution_unit_summary_members WHERE rel_path='a/a.go'",
        ),
        (
            "recorded role differs",
            "UPDATE resolution_unit_summary_members SET source_role='test' WHERE rel_path='a/a.go'",
        ),
    ] {
        let go = GoAnalyzer::new(project.project_dyn());
        super::prepare_go_for_test(&go);
        let store = go.inner.analyzer_store();
        assert_eq!(
            retained(
                &go,
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            )
            .admitted,
            0,
            "{class}: warm"
        );
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .conn
            .execute(move |conn| {
                let _fixture =
                    brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
                conn.execute(rewrite, [])
            })
            .unwrap();
        let report = retained(
            &go,
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        );
        assert!(report.failed.is_empty(), "{class}: {report:?}");
        // Only a's summary disagrees with the selected members; b and d do not.
        assert_eq!(
            (report.units, report.admitted),
            (3, 1),
            "{class}: {report:?}"
        );
        let fresh = GoAnalyzer::new(project.project_dyn());
        super::prepare_go_for_test(&fresh);
        assert_eq!(rendered(&go), rendered(&fresh), "{class}");
    }
}

#[test]
fn go_pending_full_reconciliation_survives_unrelated_edits() {
    use std::sync::atomic::Ordering::{Acquire, Release};
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/sliced\n\ngo 1.22\n")
        .file("notes.txt", "before\n")
        .file("a/a.go", "package a\nfunc Target() int { return 1 }\n")
        .build();
    let go = GoAnalyzer::new(project.project_dyn());
    assert!(go.requires_full_summary_reconciliation.load(Acquire));
    let edit = BTreeSet::from([project.file("notes.txt")]);
    let updated = IAnalyzer::update_with_listing(&go, &edit, None);
    assert!(
        updated.requires_full_summary_reconciliation.load(Acquire),
        "an edit without Go configuration must not drop a pending full pass"
    );
    updated
        .requires_full_summary_reconciliation
        .store(false, Release);
    let later = IAnalyzer::update_with_listing(&updated, &edit, None);
    assert!(!later.requires_full_summary_reconciliation.load(Acquire));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19356: synthetic go list testmain under GOCACHE marked Go package context incomplete"
)]
fn non_cache_testmain_source_keeps_context_incomplete() {
    use brokk_bifrost_store::analyzer::store::go_package_context::{
        GoContextPublicationOutcome, GoInputObservationOutcome,
    };
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/main\n\ngo 1.22\n")
        .file("main.go", "package main\nfunc main() {}\n")
        .file(
            "main_test.go",
            "package main\nimport \"testing\"\nfunc TestMainPackage(t *testing.T) {}\n",
        )
        .build();
    let initial = GoAnalyzer::new(project.project_dyn());
    let go = IAnalyzer::update_with_listing(&initial, &BTreeSet::new(), None);
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    let Some(mut discovery) = dependency_discovery::discover_go_packages(
        &Default::default(),
        go.inner.project(),
        &Default::default(),
        Some(&cancellation),
    )
    .canonical
    else {
        assert!(
            std::process::Command::new("go")
                .arg("version")
                .output()
                .is_err()
        );
        return;
    };
    let main = discovery
        .packages
        .iter()
        .find(|p| p.import_path == "example.test/main")
        .unwrap()
        .clone();
    let mut main = main;
    main.import_path.push_str(".test");
    main.test_go_files.clear();
    main.x_test_go_files.clear();
    let external = tempfile::tempdir().unwrap();
    let user = external.path().join("user.go");
    std::fs::write(&user, "package main\n").unwrap();
    let store = go.inner.analyzer_store();
    let concrete = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
    let snapshot = go.selected_snapshot_for_test().unwrap();
    let GoInputObservationOutcome::Ready(observation) = concrete
        .observe_go_context_inputs(&snapshot, go.inner.project(), &cancellation)
        .unwrap()
    else {
        panic!("selected observation")
    };
    for path in [user, external.path().join("missing.go")] {
        discovery
            .packages
            .retain(|p| p.import_path != main.import_path);
        let mut candidate = main.clone();
        candidate.go_files = vec![path.clone()];
        discovery.packages.push(candidate);
        let GoContextPublicationOutcome::Published(identity) = store
            .publish_go_package_context(
                snapshot.clone(),
                project.root().to_path_buf(),
                None,
                &observation,
                &observation,
                discovery.clone(),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published context")
        };
        let conn = brokk_bifrost_analysis::test_support::store_read_connection(concrete);
        let (complete, gaps): (bool, String) = conn.query_row(
            "SELECT complete,json(gaps) FROM go_package_instances WHERE context_id=?1 AND tool_import_path=?2",
            rusqlite::params![identity.context_id, main.import_path], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert!(
            !complete && gaps.contains("unselected_source_input"),
            "{path:?}: {gaps}"
        );
        let context_complete: bool = conn
            .query_row(
                "SELECT complete FROM go_context_publications WHERE context_id=?1",
                [identity.context_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!context_complete, "{path:?}");
    }
}

/// A built one-package Go workspace whose resolution is not prepared yet.
fn unprepared_forward_workspace() -> (
    crate::inline_project::BuiltInlineTestProject,
    brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) {
    let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.test/root\n\ngo 1.22\n")
        .file("root.go", "package root\nfunc Root() {}\n")
        .build();
    let workspace =
        brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_for_languages_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
            &BTreeSet::from([Language::Go]),
        )
        .unwrap();
    (project, workspace)
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test checks persisted summary versions"
)]
fn go_summary_version_count(go: &GoAnalyzer) -> usize {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    )
    .read_conn()
    .unwrap()
    .query_row(
        "SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='go'",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn forward_preparation_leaves_the_summaries_owed() {
    use crate::analyzer::go::native_points::GoNativePointRequest;
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let (_project, workspace) = unprepared_forward_workspace();
    let analyzer = workspace.analyzer();
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    // The first call must publish the interiors, and the second finds nothing
    // to do. Neither may stand in for the full preparation below.
    for first in [true, false] {
        let outcome = GoNativePointRequest::ensure_forward(go, &token, &token).unwrap();
        let ResolutionEnsureOutcome::Ready(report) = &outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(report.published > 0, first, "{outcome:?}");
        assert_eq!(go_summary_version_count(go), 0);
    }
    let outcome = analyzer
        .ensure_resolution_for_languages_for_tool(&[Language::Go], &token, &token)
        .unwrap();
    assert!(
        matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
        "{outcome:?}"
    );
    assert!(
        go_summary_version_count(go) > 0,
        "full readiness must still build the summaries"
    );
}

#[test]
fn forward_preparation_reports_an_epoch_rotation() {
    use crate::analyzer::go::native_points::GoNativePointRequest;
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    use std::sync::atomic::Ordering::Acquire;
    let (_project, workspace) = unprepared_forward_workspace();
    let analyzer = workspace.analyzer();
    let go = brokk_bifrost_analysis::analyzer::resolve_analyzer::<GoAnalyzer>(analyzer).unwrap();
    let token = brokk_bifrost_core::cancellation::CancellationToken::new();
    let ensure_full = || {
        let outcome = analyzer
            .ensure_resolution_for_languages_for_tool(&[Language::Go], &token, &token)
            .unwrap();
        assert!(
            matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
        assert!(!go.requires_full_summary_reconciliation.load(Acquire));
        assert_eq!(go.summary_receipts.lock().unwrap().len(), 1);
        assert!(go_summary_version_count(go) > 0);
    };
    ensure_full();

    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        go.inner.analyzer_store().as_ref(),
    )
    .conn
    .execute_fixture(|conn| {
        for table in [
            "resolution_producer_epochs",
            "resolution_fragment_interiors",
        ] {
            conn.execute(
                &format!("UPDATE {table} SET producer_epoch='old' WHERE lang='go'"),
                [],
            )
            .unwrap();
        }
    });
    let outcome = GoNativePointRequest::ensure_forward(go, &token, &token).unwrap();
    assert!(
        matches!(&outcome, ResolutionEnsureOutcome::Ready(report) if report.published > 0),
        "{outcome:?}"
    );
    assert!(go.requires_full_summary_reconciliation.load(Acquire));
    assert!(go.summary_receipts.lock().unwrap().is_empty());

    ensure_full();
}
