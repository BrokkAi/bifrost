//! Opportunistic garbage collection for the blob-keyed analyzer store.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use brokk_bifrost_core::CancellationToken;

use crate::analyzer::store::AnalyzerStore;
use crate::gitblob;

/// Best-effort GC: drop cache entries no longer reachable from git refs or held
/// by any worktree's uncommitted working set.
///
/// Use the workspace's live store so the shared collection entry point can
/// reload statistics and recycle its pooled readers after collection.
#[doc(hidden)]
pub fn run_gc(
    store: &AnalyzerStore,
    repo: &git2::Repository,
    workspace_root: &Path,
) -> Result<crate::cache_gc::GcOutcome, String> {
    crate::analyzer::store::cache_gc::maybe_gc_for_analyzer(store, repo, workspace_root)
}

/// Owns best-effort analyzer cache GC tasks for one workspace lifetime.
///
/// A scheduled collection always runs: once `schedule` has returned, the
/// worker attempts the collection whatever the coordinator does afterwards,
/// and the final store-context drop joins it. That join is the shutdown
/// boundary. A caller that closes a workspace can delete its directory as
/// soon as the close returns, because no maintenance write follows it -- and a
/// session too short to outlive its own build still advances the store's
/// collection cadence (issue #3349). Close cancels waiting to release a
/// contested SQLite lease. The worker can record that release beside the store.
///
/// The worker therefore holds no reference to the coordinator at all. An
/// earlier design gave it a weak one and cancelled a collection whose final
/// owner had already gone away. That made the outcome of a close depend on
/// whether the worker thread had reached its first instruction yet, and it
/// carried a hazard of its own: a worker whose upgraded reference was the last
/// strong one would have run this drop on its own thread and joined itself.
#[doc(hidden)]
pub struct AnalyzerGcCoordinator {
    automatic: bool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    cleanup_cancel: CancellationToken,
    /// Parks a worker before it touches the repository or the store, so a test
    /// can order the final drop ahead of the collection deterministically.
    #[cfg(any(test, feature = "test-support"))]
    hold_workers_for_test: Option<Arc<WorkerHold>>,
}

impl Default for AnalyzerGcCoordinator {
    fn default() -> Self {
        Self::new(true)
    }
}

impl AnalyzerGcCoordinator {
    #[doc(hidden)]
    pub fn disabled() -> Self {
        Self::new(false)
    }

    fn new(automatic: bool) -> Self {
        Self {
            automatic,
            tasks: Mutex::new(Vec::new()),
            cleanup_cancel: CancellationToken::new(),
            #[cfg(any(test, feature = "test-support"))]
            hold_workers_for_test: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn holding_workers_for_test(hold: Arc<WorkerHold>) -> Self {
        let mut coordinator = Self::new(true);
        coordinator.hold_workers_for_test = Some(hold);
        coordinator
    }

    /// Run a throttled GC after a persisted analyzer build/update.
    /// Plain in-memory stores never GC.
    #[doc(hidden)]
    pub fn schedule(&self, workspace_root: &Path, store: Arc<AnalyzerStore>) {
        if !self.automatic {
            return;
        }
        if store.db_path().is_none() {
            return;
        }
        self.reap_finished();
        let root = workspace_root.to_path_buf();
        let cleanup_cancel = self.cleanup_cancel.clone();
        #[cfg(any(test, feature = "test-support"))]
        let hold = self.hold_workers_for_test.clone();
        let spawned = std::thread::Builder::new()
            .name("bifrost-analyzer-store-gc".to_string())
            .spawn(guard_gc_worker(move || {
                #[cfg(any(test, feature = "test-support"))]
                if let Some(hold) = hold {
                    hold.park_until_released();
                }
                #[cfg(test)]
                if tests::INJECT.load(std::sync::atomic::Ordering::Relaxed) {
                    store
                        .conn
                        .execute_maintenance::<(), _>(|_, _| panic!("{}", tests::MARKER))
                        .unwrap();
                }
                let Some(repo) = gitblob::discover(&root) else {
                    return;
                };
                if let Err(error) =
                    crate::analyzer::store::cache_gc::maybe_gc_for_analyzer_with_cleanup_cancel(
                        &store,
                        &repo,
                        &root,
                        Some(&cleanup_cancel),
                    )
                {
                    eprintln!("Bifrost cache GC failed: {error}");
                }
            }));
        match spawned {
            Ok(handle) => self
                .tasks
                .lock()
                .expect("analyzer GC task lock poisoned")
                .push(handle),
            // Maintenance is best effort: the next build or update schedules
            // the collection again.
            Err(error) => {
                eprintln!("Bifrost cache GC skipped: could not start its thread: {error}")
            }
        }
    }

    fn reap_finished(&self) {
        let mut tasks = self.tasks.lock().expect("analyzer GC task lock poisoned");
        let mut running = Vec::with_capacity(tasks.len());
        for task in std::mem::take(&mut *tasks) {
            if task.is_finished() {
                report_gc_join(task);
            } else {
                running.push(task);
            }
        }
        *tasks = running;
    }
}

fn guard_gc_worker(work: impl FnOnce()) -> impl FnOnce() {
    use brokk_bifrost_core::{hosted_resident, panic_report::AttributedPanic};

    move || {
        if !hosted_resident::enabled() {
            return work();
        }
        // GC has no request to reply to. A request that already claimed
        // retirement still owns its reply and the eventual exit.
        if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            let owner = hosted_resident::claim_retirement();
            let panic = AttributedPanic::from_payload(payload);
            let context = "analyzer cache GC thread";
            let policy_id = panic.policy_id.as_deref().unwrap_or("");
            let message = panic.message_with_file();
            if owner {
                tracing::error!(
                    context,
                    policy_id,
                    message,
                    "hosted-resident server retiring after a panic"
                );
                hosted_resident::exit_retired();
            }
            tracing::error!(
                context,
                policy_id,
                message,
                "additional panic while retiring"
            );
        }
    }
}

fn report_gc_join(task: JoinHandle<()>) {
    if let Err(panic) = task.join() {
        // The payload's own `Debug` is `Any { .. }`, which says nothing about
        // what failed; the message is the whole point of the report.
        let reported =
            brokk_bifrost_core::panic_report::reported_panic("analyzer cache GC thread", panic);
        eprintln!("{reported}");
    }
}

impl Drop for AnalyzerGcCoordinator {
    fn drop(&mut self) {
        self.cleanup_cancel.cancel();
        let tasks = std::mem::take(
            self.tasks
                .get_mut()
                .expect("analyzer GC task lock poisoned"),
        );
        for task in tasks {
            report_gc_join(task);
        }
    }
}

/// A rendezvous between a test and the worker it schedules: the worker reports
/// that it has started and then waits until the test releases it.
///
/// The safety timeouts turn a regression into a failed test rather than a
/// wedged test binary.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
#[doc(hidden)]
pub struct WorkerHold {
    state: Mutex<WorkerHoldState>,
    changed: std::sync::Condvar,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct WorkerHoldState {
    parked: bool,
    released: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl WorkerHold {
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

    fn park_until_released(&self) {
        let mut state = self.state.lock().expect("worker hold mutex poisoned");
        state.parked = true;
        self.changed.notify_all();
        let (_state, wait) = self
            .changed
            .wait_timeout_while(state, Self::TIMEOUT, |state| !state.released)
            .expect("worker hold mutex poisoned while parked");
        assert!(
            !wait.timed_out(),
            "the test never released its parked GC worker"
        );
    }

    #[doc(hidden)]
    pub fn wait_until_parked(&self) {
        let state = self.state.lock().expect("worker hold mutex poisoned");
        let (_state, wait) = self
            .changed
            .wait_timeout_while(state, Self::TIMEOUT, |state| !state.parked)
            .expect("worker hold mutex poisoned while waiting for workers");
        assert!(!wait.timed_out(), "the scheduled GC worker never started");
    }

    #[doc(hidden)]
    pub fn release(&self) {
        self.state
            .lock()
            .expect("worker hold mutex poisoned")
            .released = true;
        self.changed.notify_all();
    }
}

#[cfg(any(test, feature = "test-support"))]
pub struct GcIntervalGuard {
    _inner: crate::cache_gc::GcTuningGuard,
}

#[cfg(any(test, feature = "test-support"))]
pub fn set_min_interval_secs_for_test(seconds: i64) -> GcIntervalGuard {
    GcIntervalGuard {
        _inner: crate::cache_gc::set_tuning_for_test(
            crate::cache_gc::GC_AUTO_BLOB_THRESHOLD,
            seconds,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalyzerGcCoordinator, AnalyzerStore, Arc};
    use brokk_bifrost_core::hosted_resident;

    pub(super) static INJECT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(super) const MARKER: &str = "GC maintenance job panic";

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#20170: GC swallowed a maintenance panic in hosted mode")]
    fn hosted_resident_retires_on_gc_panic() {
        const ROOT: &str = "BIFROST_TEST_HOSTED_GC_ROOT";
        const CLAIMED: &str = "BIFROST_TEST_ALREADY_RETIRING";
        if let Some(root) = std::env::var_os(ROOT) {
            assert!(hosted_resident::configure(true).unwrap());
            let claimed = std::env::var_os(CLAIMED).is_some();
            if claimed {
                assert!(hosted_resident::claim_retirement());
            }
            let root = std::path::Path::new(&root);
            let store = AnalyzerStore::open_persistent(&root.join("cache.db")).unwrap();
            let coordinator = AnalyzerGcCoordinator::default();
            INJECT.store(true, std::sync::atomic::Ordering::Relaxed);
            coordinator.schedule(root, Arc::new(store));
            // The worker must retire before the coordinator reaps it.
            let worker = coordinator.tasks.lock().unwrap().pop().unwrap();
            worker.join().unwrap();
            assert!(claimed);
            return;
        }

        for expected in [hosted_resident::RETIRED_EXIT_CODE, 0] {
            let temp = tempfile::tempdir().unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command.env_remove(CLAIMED);
            if expected == 0 {
                command.env(CLAIMED, "1");
            }
            let output = command
                .args([
                    "--exact",
                    std::thread::current().name().unwrap(),
                    "--nocapture",
                ])
                .env(ROOT, temp.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(MARKER), "{output:?}");
            assert_eq!(output.status.code(), Some(expected), "{stderr}");
        }
    }
}
