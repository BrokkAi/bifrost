//! Pool-safe lazy memoization for analyzer-level caches.
//!
//! Analyzer-level lazy caches whose initializers use rayon must use
//! [`PoolSafeMemo`] rather than blocking primitives such as `OnceLock::get_or_init`.
//! These caches may be reached from inside rayon worker threads during whole-workspace
//! parallel scans. Blocking those workers while another initializer waits on rayon can
//! deadlock the pool. Whole-workspace `par_iter` scans should also pre-materialize any
//! such indexes they can touch before entering the scan.
//!
//! Callers *off* the pool can block safely, so they wait for an in-flight build
//! instead of duplicating it -- a background warmer and the first request no
//! longer race two whole-workspace builds against each other. Only rayon
//! workers fall back to a duplicate serial build (first write wins).
//!
//! A background warm can lift that last restriction with
//! [`PoolSafeMemo::get_or_build_on_dedicated_pool`]: the build runs on a pool of
//! this module's own, so it reaches completion without any global-pool worker
//! and a global-pool worker that reaches the same memo can wait for it. Without
//! that, a whole-workspace index build started off the request path is still
//! duplicated -- serially -- by the first request whose parallel fan-out
//! touches the index (issue #1757).
//!
//! Running on the dedicated pool is one way to reach a value without a
//! global-pool worker, not the only one. A build that is pure store I/O -- a
//! SQLite read on its own reader connection -- also reaches its value with no
//! rayon worker at all, so a global-pool worker may park on it for exactly the
//! same reason. [`PoolSafeMemo::get_or_try_build_pool_independent`] is that
//! claim, and [`KeyedPoolSafeMemo`] applies it per key to the request-scoped
//! read-through memos whose stampede it exists to stop (issue #1748).

use crate::analyzer::config::default_parallelism;
use crate::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use crate::hash::HashMap;
use std::any::Any;
use std::cell::Cell;
use std::hash::Hash;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

fn unwrap_infallible<T>(result: Result<T, std::convert::Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(never) => match never {},
    }
}

const CANCELLABLE_WAIT_INTERVAL: Duration = Duration::from_millis(10);

thread_local! {
    /// Set on every worker of [`summary_batch_pool`].
    static ON_SUMMARY_BATCH_POOL: Cell<bool> = const { Cell::new(false) };
    /// Set on every worker of [`dedicated_build_pool`]. Such a worker is running
    /// a dedicated build's own parallelism, so it must never park on a memo: the
    /// build it would wait for can be the very build whose jobs it is running
    /// (the issue #549 shape, one pool inwards).
    static ON_DEDICATED_BUILD_POOL: Cell<bool> = const { Cell::new(false) };
}

/// Whether a whole-workspace build may fan out on rayon from this thread.
///
/// Only off the rayon pool. On a worker, a job stolen by the build's own
/// fan-out can park on a memo whose builder sits lower in the same stack, so
/// pool-safe builds run serially there.
pub fn pool_safe_parallel() -> bool {
    rayon::current_thread_index().is_none()
}

/// The rayon pool that background index builds run on.
///
/// A build here consumes no worker of the global pool, which is what lets a
/// global-pool worker park on it instead of duplicating it serially. Built once
/// per process; its workers sleep while no build is in flight.
///
/// Sized by the analyzer parallelism setting rather than by rayon's own default,
/// the way `HEAVY_SCAN_POOL` in `searchtools/scan_usages.rs` is: a batch consumer
/// running many analyzers in one process caps every pool with
/// `BIFROST_PARALLELISM` to hold its process-wide thread budget, and a dedicated
/// pool that ignored the setting would defeat that budget.
fn dedicated_build_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(default_parallelism())
            .thread_name(|index| format!("bifrost-index-build-{index}"))
            .start_handler(|_| ON_DEDICATED_BUILD_POOL.with(|flag| flag.set(true)))
            .build()
            .expect("dedicated index-build pool")
    })
}

/// The pool that unit-summary batch workers run on.
///
/// It is deliberately separate from [`dedicated_build_pool`]: a summary batch
/// holds the summary-pass gate while its workers run, and an analyzer update
/// running on the build pool can enter Rust reconciliation and wait on that
/// same gate. Sharing one pool lets every build-pool worker park on the gate
/// while the summary pass waits for workers queued behind them.
fn summary_batch_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(default_parallelism())
            .thread_name(|index| format!("bifrost-summary-batch-{index}"))
            .start_handler(|_| ON_SUMMARY_BATCH_POOL.with(|flag| flag.set(true)))
            .build()
            .expect("summary batch pool")
    })
}

/// Run `task` on [`summary_batch_pool`] and return its value.
pub fn install_on_summary_batch_pool<R: Send>(task: impl FnOnce() -> R + Send) -> R {
    let context = super::carried_context::CarriedContext::current();
    let task = move || context.run(task);
    if ON_SUMMARY_BATCH_POOL.with(Cell::get) {
        task()
    } else {
        summary_batch_pool().install(task)
    }
}

/// Run `task` on [`dedicated_build_pool`] and return immediately.
///
/// An above-threshold Rust fact catch-up batch must not be billed to the
/// querying thread, and it must not consume a
/// global-pool worker either, because the query that scheduled it goes straight
/// back to its own parallel fan-out.
pub fn spawn_on_dedicated_build_pool(task: impl FnOnce() + Send + 'static) {
    let context = super::carried_context::CarriedContext::current();
    let task = move || context.run(task);
    if ON_DEDICATED_BUILD_POOL.with(Cell::get) {
        // A background warm that already owns this pool can discover a
        // follow-up build (Rust fact catch-up is the production case). Run it
        // before the parent warm publishes completion; queueing it behind the
        // parent on a one-worker pool would make the parent appear idle first.
        task();
    } else {
        dedicated_build_pool().spawn(task);
    }
}

/// Run `task` on [`dedicated_build_pool`] and return its value.
///
/// The blocking counterpart of [`spawn_on_dedicated_build_pool`], for a caller
/// that needs a bounded burst of parallelism and its result. Building a fresh
/// `rayon::ThreadPool` per call instead spawns and joins that many OS threads
/// every time, which is what `resolve_live_oids` did once per reconcile (#2115).
///
/// Same re-entrancy rule as [`spawn_on_dedicated_build_pool`]: a worker of this
/// pool is already running a build's own parallelism, so it runs `task` inline
/// instead of queueing the task behind itself.
pub fn install_on_dedicated_build_pool<R: Send>(task: impl FnOnce() -> R + Send) -> R {
    let context = super::carried_context::CarriedContext::current();
    let task = move || context.run(task);
    if ON_DEDICATED_BUILD_POOL.with(Cell::get) {
        task()
    } else {
        dedicated_build_pool().install(task)
    }
}

type WaveResult<T, E> = Result<Arc<T>, Arc<E>>;
type FailureWave<T, E> = PoolSafeMemo<WaveResult<T, E>>;

/// Only input-determined errors may cross request boundaries as a completed
/// wave value. An execution failure belongs to its caller. PoolSafeMemo's
/// fallible-build guard wakes one new claimant; Moka waiters instead run their
/// own unused initializer once. Both use this one typed classifier (#11997).
#[doc(hidden)]
pub fn shareable_wave_result<T, E: CarriesReuseVerdict>(
    result: WaveResult<T, E>,
) -> Result<WaveResult<T, E>, Arc<E>> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(error) => match error.reuse_verdict() {
            ReuseVerdict::Content => Ok(Err(error)),
            ReuseVerdict::ExecutionDependent(_) => Err(error),
        },
    }
}

#[derive(Debug)]
pub struct PoolSafeMemo<T> {
    state: Mutex<MemoState<T>>,
    ready: Condvar,
    failure_wave: Mutex<Option<Weak<dyn Any + Send + Sync>>>,
}

#[derive(Debug)]
struct MemoState<T> {
    value: Option<Arc<T>>,
    builders: usize,
    /// Of `builders`, how many reach their value without consuming a worker of
    /// the global rayon pool: a build running on [`dedicated_build_pool`], or a
    /// store read that only blocks on its own SQLite reader connection.
    pool_independent_builders: usize,
}

impl<T> MemoState<T> {
    /// Whether the calling thread may park on an in-flight build.
    ///
    /// Off the rayon pool: always -- parking cannot starve a rayon build. On a
    /// global-pool worker: only while a pool-independent build is in flight,
    /// because that build reaches its value without this worker. On a
    /// dedicated-pool worker: never.
    fn parking_is_safe(&self) -> bool {
        if rayon::current_thread_index().is_none() {
            return true;
        }
        !ON_DEDICATED_BUILD_POOL.with(Cell::get) && self.pool_independent_builders > 0
    }
}

/// Releases one builder claim and wakes waiters when a build finishes.
struct BuildingGuard<'a, T> {
    memo: &'a PoolSafeMemo<T>,
    pool_independent: bool,
}

impl<T> Drop for BuildingGuard<'_, T> {
    fn drop(&mut self) {
        let mut state = self.memo.state.lock().expect("pool memo poisoned");
        assert!(state.builders > 0, "pool memo builder count underflow");
        state.builders -= 1;
        if self.pool_independent {
            assert!(
                state.pool_independent_builders > 0,
                "pool memo pool-independent builder count underflow"
            );
            state.pool_independent_builders -= 1;
        }
        self.memo.ready.notify_all();
    }
}

impl<T> PoolSafeMemo<T> {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MemoState {
                value: None,
                builders: 0,
                pool_independent_builders: 0,
            }),
            ready: Condvar::new(),
            failure_wave: Mutex::new(None),
        }
    }

    /// The stored value if a build has completed, without building. `None`
    /// both before any build and while one is in flight. Production warm-ness
    /// checks use [`Self::is_ready`] to avoid cloning; readers use this to
    /// certify the completed value without starting a new build.
    pub fn get(&self) -> Option<Arc<T>> {
        self.state.lock().expect("pool memo poisoned").value.clone()
    }

    /// Whether a build has completed, without blocking behind an in-flight
    /// builder (`query_indexes_warm` polls this from request threads).
    pub fn is_ready(&self) -> bool {
        self.state
            .lock()
            .expect("pool memo poisoned")
            .value
            .is_some()
    }

    fn publish(&self, built: Arc<T>) -> Arc<T> {
        let mut state = self.state.lock().expect("pool memo poisoned");
        if let Some(existing) = state.value.as_ref() {
            return Arc::clone(existing);
        }
        state.value = Some(Arc::clone(&built));
        built
    }

    /// Wait for an in-flight build when this caller may block, or claim the
    /// builder role. Returns the value if one became available while waiting.
    /// A rayon worker only waits for a build that reaches its value without a
    /// global-pool worker: parking a worker on a build whose `par_iter` join
    /// may steal a job that re-enters this memo deadlocks the pool, so
    /// otherwise it duplicates the build serially (first write wins).
    fn wait_or_claim_build(&self, claim: BuildClaim) -> Option<Arc<T>> {
        let mut state = self.state.lock().expect("pool memo poisoned");
        loop {
            if let Some(value) = state.value.as_ref() {
                return Some(Arc::clone(value));
            }
            if state.builders > 0 && state.parking_is_safe() {
                state = self.ready.wait(state).expect("pool memo poisoned");
                continue;
            }
            state.builders += 1;
            if claim == BuildClaim::PoolIndependent {
                state.pool_independent_builders += 1;
            }
            return None;
        }
    }

    /// Wait for an in-flight build while `keep_going` permits the wait.
    ///
    /// A request must not remain parked behind a background index build after
    /// its cancellation token trips. The timed wait keeps normal builders on
    /// the condition-variable path and gives cancellation a bounded polling
    /// interval. Rayon workers retain the duplicate serial-build rule.
    fn wait_or_claim_build_while(
        &self,
        claim: BuildClaim,
        keep_going: &impl Fn() -> bool,
    ) -> Option<Option<Arc<T>>> {
        let mut state = self.state.lock().expect("pool memo poisoned");
        loop {
            if let Some(value) = state.value.as_ref() {
                return Some(Some(Arc::clone(value)));
            }
            if !keep_going() {
                return None;
            }
            if state.builders > 0 && state.parking_is_safe() {
                (state, _) = self
                    .ready
                    .wait_timeout(state, CANCELLABLE_WAIT_INTERVAL)
                    .expect("pool memo poisoned");
                continue;
            }
            state.builders += 1;
            if claim == BuildClaim::PoolIndependent {
                state.pool_independent_builders += 1;
            }
            return Some(None);
        }
    }

    pub fn get_or_build(
        &self,
        build_parallel: impl FnOnce() -> T,
        build_serial: impl FnOnce() -> T,
    ) -> Arc<T> {
        self.get_or_build_with_policy(build_parallel, build_serial, BuildPolicy::PoolSafe)
    }

    /// Build the value on [`dedicated_build_pool`], off the global rayon pool.
    ///
    /// Use from a background warm. While this build runs, a global-pool worker
    /// that reaches the same memo waits for it instead of duplicating it
    /// serially: the duplicate is a second whole-workspace build, billed to
    /// whichever request's parallel fan-out touched the index first (#1757).
    /// It is also the path for whole-workspace indexes whose build is long
    /// enough that a request must not be billed for it: the C# compilation and
    /// test-classification indexes, and the Rust and Go type hierarchies
    /// (#1772).
    /// Returns an already-built or concurrently built value unchanged.
    pub fn get_or_build_on_dedicated_pool(&self, build: impl FnOnce() -> T + Send) -> Arc<T>
    where
        T: Send,
    {
        unwrap_infallible(
            self.get_or_try_build_on_dedicated_pool(|| Ok::<T, std::convert::Infallible>(build())),
        )
    }

    /// Fallible dedicated-pool construction. Failed builds publish no value;
    /// dropping the builder claim wakes followers so they can retry. The
    /// dedicated-pool parking and re-entrant escape rules remain identical to
    /// the infallible entry point.
    pub fn get_or_try_build_on_dedicated_pool<E>(
        &self,
        build: impl FnOnce() -> Result<T, E> + Send,
    ) -> Result<Arc<T>, E>
    where
        T: Send,
        E: Send,
    {
        if let Some(value) = self.wait_or_claim_build(BuildClaim::PoolIndependent) {
            return Ok(value);
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: true,
        };

        let context = super::carried_context::CarriedContext::current();
        let build = move || context.run(build);
        let on_dedicated_pool = ON_DEDICATED_BUILD_POOL.with(Cell::get);
        let built = Arc::new(if on_dedicated_pool {
            // A re-entrant builder is already running on the pool that owns its
            // parallel work. Running inline preserves the duplicate-build
            // escape hatch described by `parking_is_safe`.
            build()
        } else if rayon::current_thread_index().is_some() {
            // `ThreadPool::install` called directly from a worker of another
            // pool lets that worker service its original pool while it waits.
            // A stolen job can re-enter this memo and then wait on the builder
            // lower in the same stack. Put the cross-pool install on a scoped
            // OS thread so the global worker truly parks instead of stealing
            // another request that can wait on itself.
            std::thread::scope(|scope| {
                // Re-raise the builder's own payload. `expect` here would
                // replace the build's message and location with this line's,
                // which is the same loss of the real failure that #2359 fixed
                // in the language build fan-out (issue #2771).
                scope
                    .spawn(|| dedicated_build_pool().install(build))
                    .join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
            })
        } else {
            dedicated_build_pool().install(build)
        }?);

        Ok(self.publish(built))
    }

    /// Build the value once on [`dedicated_build_pool`] while work remains permitted.
    ///
    /// Like [`Self::get_or_build_on_dedicated_pool`], the pool-independent builder lets
    /// every caller wait for one build without risking global-rayon starvation. Unlike
    /// that method, both waiting and building can stop cooperatively; a stopped build
    /// publishes nothing, so a later caller can retry with a live request.
    pub fn get_or_build_on_dedicated_pool_while(
        &self,
        keep_going: &impl Fn() -> bool,
        build: impl FnOnce() -> Option<T> + Send,
    ) -> Option<Arc<T>>
    where
        T: Send,
    {
        if let Some(value) =
            self.wait_or_claim_build_while(BuildClaim::PoolIndependent, keep_going)?
        {
            return Some(value);
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: true,
        };

        let context = super::carried_context::CarriedContext::current();
        let build = move || context.run(build);
        let on_dedicated_pool = ON_DEDICATED_BUILD_POOL.with(Cell::get);
        let built = if on_dedicated_pool {
            build()
        } else if rayon::current_thread_index().is_some() {
            std::thread::scope(|scope| {
                scope
                    .spawn(|| dedicated_build_pool().install(build))
                    .join()
                    .expect("dedicated index build thread panicked")
            })
        } else {
            dedicated_build_pool().install(build)
        }?;
        let built = Arc::new(built);

        Some(self.publish(built))
    }

    /// Build the value with the parallel builder even when called from a rayon
    /// worker. Use only from orchestration code that prewarms a cache before
    /// starting its own nested parallel scan.
    pub fn get_or_build_parallel(
        &self,
        build_parallel: impl FnOnce() -> T,
        build_serial: impl FnOnce() -> T,
    ) -> Arc<T> {
        self.get_or_build_with_policy(build_parallel, build_serial, BuildPolicy::ForceParallel)
    }

    fn get_or_build_with_policy(
        &self,
        build_parallel: impl FnOnce() -> T,
        build_serial: impl FnOnce() -> T,
        policy: BuildPolicy,
    ) -> Arc<T> {
        if let Some(value) = self.wait_or_claim_build(BuildClaim::Shared) {
            return value;
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: false,
        };

        let built = Arc::new(match policy {
            BuildPolicy::ForceParallel => build_parallel(),
            BuildPolicy::PoolSafe if pool_safe_parallel() => build_parallel(),
            BuildPolicy::PoolSafe => build_serial(),
        });

        self.publish(built)
    }

    /// Acquire the current attempt without retaining its result after publication.
    /// The erased slot is one weak pointer, not a retained failure cache. Its
    /// concrete type includes E, so mixing failure contracts fails here.
    fn failure_wave<E>(&self) -> Arc<FailureWave<T, E>>
    where
        T: Send + Sync + 'static,
        E: Send + Sync + 'static,
    {
        let mut slot = self.failure_wave.lock().expect("pool memo wave poisoned");
        if let Some(wave) = slot.as_ref().and_then(Weak::upgrade) {
            return Arc::downcast(wave).unwrap_or_else(|_| {
                panic!("concurrent pool memo attempts must use the same failure type")
            });
        }
        let wave = Arc::new(PoolSafeMemo::<Result<Arc<T>, Arc<E>>>::new());
        let erased: Arc<dyn Any + Send + Sync> = wave.clone();
        *slot = Some(Arc::downgrade(&erased));
        wave
    }

    /// Existing holders keep their result, but a later caller must acquire a
    /// new attempt. A delayed holder cannot detach a replacement wave (#2795).
    fn finish_wave<E>(
        &self,
        wave: &Arc<FailureWave<T, E>>,
        result: &Result<Arc<T>, Arc<E>>,
    ) -> Result<Arc<T>, Arc<E>> {
        let mut slot = self.failure_wave.lock().expect("pool memo wave poisoned");
        if slot
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|active| std::ptr::addr_eq(Arc::as_ptr(&active), Arc::as_ptr(wave)))
        {
            *slot = None;
        }
        result.clone()
    }

    /// Share a deterministic failure with callers waiting on this attempt. Only a
    /// successful value survives the attempt; later waves retry failures.
    /// Rayon workers retain the serial duplicate escape hatch for pool safety.
    /// The original memo still owns builder claims and completed publication,
    /// so these calls also coordinate with callers of the existing APIs.
    pub fn get_or_try_build_wave<E>(
        &self,
        parallel: impl FnOnce() -> Result<T, E>,
        serial: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, Arc<E>>
    where
        T: Send + Sync + 'static,
        E: CarriesReuseVerdict + Send + Sync + 'static,
    {
        if let Some(value) = self.get() {
            return Ok(value);
        }
        let wave = self.failure_wave();
        let parallel_build = std::cell::RefCell::new(Some(parallel));
        let serial_build = std::cell::RefCell::new(Some(serial));
        let build = || {
            shareable_wave_result(
                self.get_or_try_build(
                    || {
                        parallel_build
                            .borrow_mut()
                            .take()
                            .expect("one parallel initializer")()
                    },
                    || {
                        serial_build
                            .borrow_mut()
                            .take()
                            .expect("one serial initializer")()
                    },
                )
                .map_err(Arc::new),
            )
        };
        let result = wave
            .get_or_try_build(build, build)
            .and_then(|attempt| attempt.as_ref().clone());
        self.finish_wave(&wave, &result)
    }

    /// Run this caller's initializer inline. Unlike OnceLock, a rayon caller
    /// never parks on a build that may need its pool; it can duplicate work.
    pub fn get_or_try_build_wave_inline<E>(
        &self,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, Arc<E>>
    where
        T: Send + Sync + 'static,
        E: CarriesReuseVerdict + Send + Sync + 'static,
    {
        let build = std::cell::RefCell::new(Some(build));
        let run = || {
            build
                .borrow_mut()
                .take()
                .expect("one initializer per caller")()
        };
        self.get_or_try_build_wave(run, run)
    }

    /// A waiting caller may stop under its own deadline. A failed builder's
    /// deterministic result is shared only by the callers still in this wave.
    pub fn get_or_try_build_wave_while<E>(
        &self,
        keep_going: &impl Fn() -> bool,
        parallel: impl FnOnce() -> Result<T, E>,
        serial: impl FnOnce() -> Result<T, E>,
    ) -> Result<Option<Arc<T>>, Arc<E>>
    where
        T: Send + Sync + 'static,
        E: CarriesReuseVerdict + Send + Sync + 'static,
    {
        if let Some(value) = self.get() {
            return Ok(Some(value));
        }
        let wave = self.failure_wave();
        let parallel_build = std::cell::RefCell::new(Some(parallel));
        let serial_build = std::cell::RefCell::new(Some(serial));
        let build = || match self.get_or_try_build_while(
            keep_going,
            || {
                parallel_build
                    .borrow_mut()
                    .take()
                    .expect("one parallel initializer")()
                .map(Some)
            },
            || {
                serial_build
                    .borrow_mut()
                    .take()
                    .expect("one serial initializer")()
                .map(Some)
            },
        ) {
            Ok(Some(value)) => Ok(Some(Ok(value))),
            Ok(None) => Ok(None),
            Err(error) => shareable_wave_result(Err(Arc::new(error))).map(Some),
        };
        match wave.get_or_try_build_while(keep_going, build, build) {
            Ok(Some(attempt)) => self.finish_wave(&wave, attempt.as_ref()).map(Some),
            Ok(None) => Ok(None),
            Err(error) => self.finish_wave(&wave, &Err(error)).map(Some),
        }
    }

    /// The store-only variant shares only deterministic errors with waiters.
    pub fn get_or_try_build_pool_independent_wave<E>(
        &self,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, Arc<E>>
    where
        T: Send + Sync + 'static,
        E: CarriesReuseVerdict + Send + Sync + 'static,
    {
        if let Some(value) = self.get() {
            return Ok(value);
        }
        let wave = self.failure_wave();
        let result = wave
            .get_or_try_build_pool_independent(|| {
                shareable_wave_result(
                    self.get_or_try_build_pool_independent(build)
                        .map_err(Arc::new),
                )
            })
            .and_then(|attempt| attempt.as_ref().clone());
        self.finish_wave(&wave, &result)
    }

    /// The dedicated-pool variant preserves its execution and wait policy.
    pub fn get_or_try_build_on_dedicated_pool_wave<E>(
        &self,
        build: impl FnOnce() -> Result<T, E> + Send,
    ) -> Result<Arc<T>, Arc<E>>
    where
        T: Send + Sync + 'static,
        E: CarriesReuseVerdict + Send + Sync + 'static,
    {
        if let Some(value) = self.get() {
            return Ok(value);
        }
        let wave = self.failure_wave();
        let result = wave
            .get_or_try_build_on_dedicated_pool(|| {
                shareable_wave_result(
                    self.get_or_try_build_on_dedicated_pool(build)
                        .map_err(Arc::new),
                )
            })
            .and_then(|attempt| attempt.as_ref().clone());
        self.finish_wave(&wave, &result)
    }

    pub fn get_or_try_build<E>(
        &self,
        build_parallel: impl FnOnce() -> Result<T, E>,
        build_serial: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        if let Some(value) = self.wait_or_claim_build(BuildClaim::Shared) {
            return Ok(value);
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: false,
        };

        let built = Arc::new(if rayon::current_thread_index().is_some() {
            build_serial()?
        } else {
            build_parallel()?
        });

        Ok(self.publish(built))
    }

    /// Single-flight a fallible build that reaches its value without any rayon
    /// worker, so every caller -- global-pool workers included -- waits for the
    /// one build instead of duplicating it.
    ///
    /// This is the store-read claim. The whole safety question of this module
    /// is issue #549: a rayon worker that parks on a build whose completion
    /// needs rayon workers can deadlock the pool. `build` here does no rayon
    /// work at all -- it blocks only on a SQLite reader connection -- so it
    /// reaches its value with zero global-pool workers, exactly like a
    /// [`Self::get_or_build_on_dedicated_pool`] build does. The invariant holds
    /// for the same reason, and `parking_is_safe` enforces it from the same
    /// counter rather than from a comment. Do not use this for a build that
    /// can enter rayon.
    ///
    /// A failed build publishes nothing: the guard drops, waiters wake, and one
    /// of them retries. An error is never cached, so a follower is never handed
    /// a leader's failure (see `failed_build_is_not_published`).
    pub fn get_or_try_build_pool_independent<E>(
        &self,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        if let Some(value) = self.wait_or_claim_build(BuildClaim::PoolIndependent) {
            return Ok(value);
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: true,
        };

        let built = Arc::new(build()?);

        Ok(self.publish(built))
    }

    /// [`Self::get_or_try_build_pool_independent`] under a caller's deadline.
    ///
    /// Two things change and both are needed for a store read that a request's
    /// budget can outlive. The wait is bounded, so a follower does not stay
    /// parked behind a leader whose read is longer than the whole budget; and a
    /// build that stops short (`Ok(None)`) publishes nothing, because a
    /// truncated row set memoized here is served to every later caller of this
    /// key as the complete answer -- the failure mode 575c2ffb closed for the
    /// Rust walk caches.
    ///
    /// `Ok(None)` means "stopped", from either end: the wait gave up, or the
    /// build declined to produce a value. The caller distinguishes it from an
    /// answer and decides what a stopped read means for it.
    pub fn get_or_try_build_pool_independent_while<E>(
        &self,
        keep_going: &impl Fn() -> bool,
        build: impl FnOnce() -> Result<Option<T>, E>,
    ) -> Result<Option<Arc<T>>, E> {
        let Some(claimed) = self.wait_or_claim_build_while(BuildClaim::PoolIndependent, keep_going)
        else {
            return Ok(None);
        };
        if let Some(value) = claimed {
            return Ok(Some(value));
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: true,
        };

        let Some(built) = build()? else {
            return Ok(None);
        };
        let built = Arc::new(built);

        Ok(Some(self.publish(built)))
    }

    /// Infallible [`Self::get_or_try_build_pool_independent`], for a build that
    /// reaches its value without any rayon worker and cannot fail.
    pub fn get_or_build_pool_independent(&self, build: impl FnOnce() -> T) -> Arc<T> {
        unwrap_infallible(
            self.get_or_try_build_pool_independent(|| Ok::<T, std::convert::Infallible>(build())),
        )
    }

    /// Get or build a value while cooperative work is still permitted.
    ///
    /// The builders must use the same predicate for their own checkpoints.
    /// A stopped build is not published.
    pub fn get_or_build_while(
        &self,
        keep_going: &impl Fn() -> bool,
        build_parallel: impl FnOnce() -> Option<T>,
        build_serial: impl FnOnce() -> Option<T>,
    ) -> Option<Arc<T>> {
        unwrap_infallible(self.get_or_try_build_while(
            keep_going,
            || Ok::<_, std::convert::Infallible>(build_parallel()),
            || Ok(build_serial()),
        ))
    }

    fn get_or_try_build_while<E>(
        &self,
        keep_going: &impl Fn() -> bool,
        build_parallel: impl FnOnce() -> Result<Option<T>, E>,
        build_serial: impl FnOnce() -> Result<Option<T>, E>,
    ) -> Result<Option<Arc<T>>, E> {
        let Some(claimed) = self.wait_or_claim_build_while(BuildClaim::Shared, keep_going) else {
            return Ok(None);
        };
        if let Some(value) = claimed {
            return Ok(Some(value));
        }
        let _guard = BuildingGuard {
            memo: self,
            pool_independent: false,
        };
        let built = if rayon::current_thread_index().is_some() {
            build_serial()?
        } else {
            build_parallel()?
        };
        Ok(built.map(|value| self.publish(Arc::new(value))))
    }

    #[allow(dead_code)]
    pub fn invalidate(&self) {
        self.state.lock().expect("pool memo poisoned").value = None;
    }

    /// The stored value, removed so that the caller drops it outside the lock.
    pub(crate) fn take_value(&self) -> Option<Arc<T>> {
        self.state.lock().expect("pool memo poisoned").value.take()
    }
}

#[derive(Clone, Copy)]
enum BuildPolicy {
    PoolSafe,
    ForceParallel,
}

/// Whether a claimed build needs a worker of the global rayon pool to reach its
/// value. A `PoolIndependent` claim is what tells global-pool waiters that
/// parking on this build is safe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BuildClaim {
    Shared,
    PoolIndependent,
}

impl<T> Default for PoolSafeMemo<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// One [`PoolSafeMemo`] per key: a read-through cache whose concurrent same-key
/// misses collapse into a single read.
///
/// The request memos in `QueryReadCache` were plain
/// check-then-read-then-insert maps. That deduplicates *sequential* repeats
/// only. A parallel candidate fan-out asks for the same hot key from many
/// rayon workers at once, they all miss the check, and they all run the read.
/// The D4 measurement on the rustc tree caught the shape exactly: of 146,678
/// `sql_definition_candidates` row lookups in one `scan_usages` request, 68.5%
/// returned in under 0.1 ms (the sequential memo working) while the slowest 1%
/// carried 87.8% of the time -- 8 and more concurrent reads of the *same* short
/// name, each taking 9-11 seconds (issue #1748).
///
/// This type owns only the key-to-cell map. The cells decide who builds, and a
/// per-key cell is what keeps distinct keys fully parallel: nothing is held
/// across a build except that key's own cell.
pub struct KeyedPoolSafeMemo<K, V> {
    cells: RwLock<HashMap<K, Arc<PoolSafeMemo<V>>>>,
}

impl<K, V> KeyedPoolSafeMemo<K, V>
where
    K: Eq + Hash + Clone,
{
    pub fn new() -> Self {
        Self {
            cells: RwLock::new(HashMap::default()),
        }
    }

    /// Count the table and its cells at a quiescent handoff. `key` and
    /// `value` return the retained size including their inline representation.
    /// Empty cells still own their allocation after a failed build.
    pub fn weigh(&self, key: impl Fn(&K) -> usize, value: impl Fn(&V) -> usize) -> usize {
        let cells = self
            .cells
            .read()
            .expect("keyed pool memo read lock poisoned");
        crate::hash::allocated_table_slot_bytes::<(K, Arc<PoolSafeMemo<V>>)>(cells.capacity())
            + cells
                .iter()
                .map(|(k, cell)| {
                    key(k).saturating_sub(std::mem::size_of::<K>())
                        + crate::allocation_size::allocation_size(
                            2 * std::mem::size_of::<usize>()
                                + std::mem::size_of::<PoolSafeMemo<V>>(),
                        )
                        + cell.get().map_or(0, |v| {
                            crate::allocation_size::allocation_size(
                                2 * std::mem::size_of::<usize>() + std::mem::size_of::<V>(),
                            ) + value(&v).saturating_sub(std::mem::size_of::<V>())
                        })
                })
                .sum::<usize>()
    }

    /// Every cell, removed so that the caller drops them outside the lock.
    pub(crate) fn take_cells(&self) -> HashMap<K, Arc<PoolSafeMemo<V>>> {
        std::mem::take(
            &mut *self
                .cells
                .write()
                .expect("keyed pool memo write lock poisoned"),
        )
    }

    /// The single-flight cell for `key`, created on first ask. Only the map
    /// lock is held here, never a build.
    pub fn cell(&self, key: &K) -> Arc<PoolSafeMemo<V>> {
        if let Some(cell) = self
            .cells
            .read()
            .expect("keyed pool memo read lock poisoned")
            .get(key)
        {
            return Arc::clone(cell);
        }
        let mut cells = self
            .cells
            .write()
            .expect("keyed pool memo write lock poisoned");
        Arc::clone(
            cells
                .entry(key.clone())
                .or_insert_with(|| Arc::new(PoolSafeMemo::new())),
        )
    }

    /// Forget `key`'s cell if it is still `cell`.
    ///
    /// For a memo whose *values* live somewhere else -- a bounded moka cache,
    /// say -- the cell is in-flight coordination, not storage. Retaining it
    /// would pin one `Arc<V>` per key ever asked and quietly defeat the bound
    /// the value cache exists to enforce. A caller that publishes the built
    /// value elsewhere therefore publishes first and removes second.
    ///
    /// The identity check is required even after publication. A slow holder of
    /// an old completed cell can resume after that cell was removed and a new
    /// one was installed for the same key (for example, after bounded-cache
    /// eviction). Key-only removal would detach the new in-flight build and
    /// permit a third concurrent build for that key (#2795).
    pub fn remove_cell(&self, key: &K, cell: &Arc<PoolSafeMemo<V>>) -> bool {
        let mut cells = self
            .cells
            .write()
            .expect("keyed pool memo write lock poisoned");
        if cells
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, cell))
        {
            cells.remove(key);
            true
        } else {
            false
        }
    }
}

impl<K, V> Default for KeyedPoolSafeMemo<K, V>
where
    K: Eq + Hash + Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> std::fmt::Debug for KeyedPoolSafeMemo<K, V> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyedPoolSafeMemo")
            .field(
                "keys",
                &self
                    .cells
                    .read()
                    .map(|cells| cells.len())
                    .unwrap_or_default(),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyedPoolSafeMemo, PoolSafeMemo, spawn_on_dedicated_build_pool};
    use crate::analyzer::reuse_verdict::{ExecutionCause, Judged, ReuseVerdict};
    use brokk_bifrost_test_macros::hardwon;
    use std::cell::Cell;
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn content_failure(value: &'static str) -> Judged<&'static str> {
        Judged {
            value,
            reuse: ReuseVerdict::Content,
        }
    }

    #[test]
    #[hardwon("#11997: a shared wave replayed its leader's execution failure to healthy followers")]
    fn wave_followers_share_content_errors_and_rebuild_execution_errors_once() {
        const FOLLOWERS: usize = 4;
        for reuse in [
            ReuseVerdict::Content,
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
        ] {
            let memo = PoolSafeMemo::<usize>::new();
            let rebuilds = AtomicUsize::new(0);
            let (started_tx, started_rx) = mpsc::sync_channel(0);
            let (release_tx, release_rx) = mpsc::sync_channel(0);
            let (joined_tx, joined_rx) = mpsc::sync_channel(0);
            thread::scope(|threads| {
                let memo_ref = &memo;
                let leader = threads.spawn(move || {
                    memo_ref.get_or_try_build_wave_while(
                        &|| true,
                        || {
                            started_tx.send(()).expect("leader entered");
                            release_rx
                                .recv_timeout(Duration::from_secs(10))
                                .expect("followers release leader");
                            Err(Judged {
                                value: "leader failure",
                                reuse,
                            })
                        },
                        || panic!("off-pool caller uses its parallel initializer"),
                    )
                });
                started_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("leader building");
                let followers: Vec<_> = (0..FOLLOWERS)
                    .map(|_| {
                        let joined_tx = joined_tx.clone();
                        let rebuilds = &rebuilds;
                        threads.spawn(move || {
                            let joined = Cell::new(false);
                            // The wave is held before the first predicate call.
                            let keep_going = || {
                                if !joined.replace(true) {
                                    joined_tx.send(()).expect("follower holds wave");
                                }
                                true
                            };
                            memo_ref.get_or_try_build_wave_while(
                                &keep_going,
                                || {
                                    rebuilds.fetch_add(1, Ordering::SeqCst);
                                    Ok::<_, Judged<&'static str>>(42)
                                },
                                || panic!("off-pool follower cannot duplicate the build"),
                            )
                        })
                    })
                    .collect();
                for _ in 0..FOLLOWERS {
                    joined_rx
                        .recv_timeout(Duration::from_secs(10))
                        .expect("follower joined");
                }
                release_tx.send(()).expect("release failed leader");
                let error = leader
                    .join()
                    .expect("leader thread")
                    .expect_err("leader failed");
                assert_eq!(error.value, "leader failure");
                assert_eq!(error.reuse, reuse);
                for follower in followers {
                    let result = follower.join().expect("follower thread");
                    match reuse {
                        ReuseVerdict::Content => {
                            let error = result.expect_err("the deterministic error is shared");
                            assert_eq!(error.value, "leader failure");
                            assert_eq!(error.reuse, ReuseVerdict::Content);
                        }
                        ReuseVerdict::ExecutionDependent(_) => {
                            assert_eq!(result.expect("healthy follower").as_deref(), Some(&42));
                        }
                    }
                }
            });
            match reuse {
                ReuseVerdict::Content => {
                    assert_eq!(rebuilds.load(Ordering::SeqCst), 0);
                    assert!(memo.get().is_none());
                }
                ReuseVerdict::ExecutionDependent(_) => {
                    assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
                    assert_eq!(memo.get().as_deref(), Some(&42));
                }
            }
        }
    }

    #[test]
    fn failed_wave_is_shared_and_retired_before_the_next_wave() {
        let memo = PoolSafeMemo::<usize>::new();
        let builds = AtomicUsize::new(0);
        let acquired = Barrier::new(8);
        thread::scope(|threads| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    threads.spawn(|| {
                        // Pin the same attempt before any caller begins its build.
                        let wave = memo.failure_wave::<Judged<&'static str>>();
                        acquired.wait();
                        let attempt = wave.get_or_build_pool_independent(|| {
                            builds.fetch_add(1, Ordering::SeqCst);
                            Err(Arc::new(content_failure("failed attempt")))
                        });
                        let error = memo
                            .finish_wave(&wave, attempt.as_ref())
                            .expect_err("failed wave");
                        assert_eq!(error.value, "failed attempt");
                        assert!(!memo.is_ready());
                        acquired.wait();
                        drop(wave);
                    })
                })
                .collect();
            for handle in handles {
                handle.join().expect("wave caller panicked");
            }
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(memo.failure_wave.lock().expect("wave lock").is_none());
        let value = memo
            .get_or_try_build_pool_independent_wave(|| {
                builds.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Judged<&'static str>>(7)
            })
            .expect("new wave retries");
        assert_eq!(*value, 7);
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn published_failure_retires_its_slot_without_detaching_a_replacement() {
        let memo = PoolSafeMemo::<usize>::new();
        let old = memo.failure_wave::<Judged<&'static str>>();
        assert_eq!(
            memo.get_or_try_build_pool_independent_wave(|| Err(content_failure("failed attempt")))
                .expect_err("failed wave")
                .value,
            "failed attempt",
        );
        // Keep an old holder alive: slot retirement must not wait for its drop.
        assert!(memo.failure_wave.lock().expect("wave lock").is_none());
        let replacement = memo.failure_wave::<Judged<&'static str>>();
        assert!(!Arc::ptr_eq(&old, &replacement));
        let old_result = old.get().expect("old failure was published");
        assert!(memo.finish_wave(&old, old_result.as_ref()).is_err());
        assert!(Arc::ptr_eq(
            &replacement,
            &memo.failure_wave::<Judged<&'static str>>()
        ));
        let value = memo
            .get_or_try_build_pool_independent_wave(|| Ok::<_, Judged<&'static str>>(7))
            .expect("the replacement retries");
        assert_eq!(*value, 7);
    }

    #[test]
    fn wave_builder_waits_for_an_existing_plain_memo_build() {
        let memo = PoolSafeMemo::<usize>::new();
        let builds = AtomicUsize::new(0);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        thread::scope(|threads| {
            let plain_memo = &memo;
            let plain_builds = &builds;
            let plain = threads.spawn(move || {
                plain_memo
                    .get_or_try_build_pool_independent(|| {
                        plain_builds.fetch_add(1, Ordering::SeqCst);
                        started_tx.send(()).expect("report builder start");
                        release_rx
                            .recv_timeout(Duration::from_secs(10))
                            .expect("release plain builder");
                        Ok::<_, &'static str>(7)
                    })
                    .expect("plain build")
            });
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("plain builder started");
            let wave = memo.failure_wave::<Judged<&'static str>>();
            let follower = threads.spawn(|| {
                memo.get_or_try_build_pool_independent_wave(|| {
                    builds.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, Judged<&'static str>>(99)
                })
                .expect("wave consumes the plain build")
            });
            // Prove the follower entered its wave before allowing publication.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut entered = false;
            while std::time::Instant::now() < deadline {
                if wave.state.lock().expect("wave state").builders > 0 {
                    entered = true;
                    break;
                }
                thread::yield_now();
            }
            release_tx.send(()).expect("release plain builder");
            assert!(entered, "wave follower did not start");
            assert_eq!(*plain.join().expect("plain builder panicked"), 7);
            assert_eq!(*follower.join().expect("wave follower panicked"), 7);
        });
        assert_eq!(
            builds.load(Ordering::SeqCst),
            1,
            "both APIs share one builder claim"
        );
    }

    /// The module contract: a builder off the rayon pool runs the parallel
    /// builder, a rayon worker runs the serial one (running the parallel one
    /// there is the #549 deadlock shape), and `get_or_build_parallel` runs the
    /// parallel builder everywhere. Each entry point is checked separately
    /// because each makes the choice in its own code.
    #[test]
    #[hardwon("#549: a Rayon worker recursively building its own usage index deadlocked the pool")]
    fn selects_serial_builder_on_rayon_worker_and_parallel_off_pool() {
        type Entry = fn(&PoolSafeMemo<&'static str>) -> &'static str;
        let entries: [(&str, Entry, &str, &str); 4] = [
            (
                "get_or_build",
                |memo| *memo.get_or_build(|| "parallel", || "serial"),
                "parallel",
                "serial",
            ),
            (
                "get_or_try_build",
                |memo| {
                    *memo
                        .get_or_try_build(|| Ok::<_, ()>("parallel"), || Ok("serial"))
                        .expect("build succeeds")
                },
                "parallel",
                "serial",
            ),
            (
                "get_or_build_while",
                |memo| {
                    *memo
                        .get_or_build_while(&|| true, || Some("parallel"), || Some("serial"))
                        .expect("build is not stopped")
                },
                "parallel",
                "serial",
            ),
            (
                "get_or_build_parallel",
                |memo| *memo.get_or_build_parallel(|| "parallel", || "serial"),
                "parallel",
                "parallel",
            ),
        ];
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("rayon pool");

        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for (name, build, off_pool, on_pool) in entries {
            observed.push((
                name,
                build(&PoolSafeMemo::new()),
                pool.install(|| build(&PoolSafeMemo::new())),
            ));
            expected.push((name, off_pool, on_pool));
        }
        assert_eq!(
            observed, expected,
            "(entry point, off-pool builder, on-pool builder)"
        );
    }

    /// Every finished build must release its builder claim in full, whatever
    /// its entry point and outcome. A leaked pool-independent count makes
    /// `parking_is_safe` tell a rayon worker that parking is safe while only
    /// a rayon-dependent (shared) build is in flight, which is the #549
    /// deadlock shape. Oracle: after each finished build, a rayon worker that
    /// meets an off-pool shared build still in flight builds serially and
    /// returns at once instead of parking until that build ends.
    #[test]
    fn finished_builds_leave_rayon_workers_free_to_build_serially() {
        type Finish = fn(&PoolSafeMemo<usize>);
        let finishes: [(&str, Finish); 12] = [
            ("get_or_build ok", |memo| {
                memo.get_or_build(|| 1, || 1);
            }),
            ("get_or_try_build err", |memo| {
                assert!(memo.get_or_try_build(|| Err(()), || Err(())).is_err());
            }),
            ("get_or_build_while stopped", |memo| {
                assert!(
                    memo.get_or_build_while(&|| true, || None, || None)
                        .is_none()
                );
            }),
            ("get_or_build_while ok", |memo| {
                assert!(
                    memo.get_or_build_while(&|| true, || Some(1), || Some(1))
                        .is_some()
                );
            }),
            ("get_or_try_build_pool_independent ok", |memo| {
                assert!(
                    memo.get_or_try_build_pool_independent(|| Ok::<_, ()>(1))
                        .is_ok()
                );
            }),
            ("get_or_try_build_pool_independent err", |memo| {
                assert!(memo.get_or_try_build_pool_independent(|| Err(())).is_err());
            }),
            ("get_or_try_build_pool_independent_while ok", |memo| {
                let built =
                    memo.get_or_try_build_pool_independent_while(&|| true, || Ok::<_, ()>(Some(1)));
                assert!(built.expect("no error").is_some());
            }),
            ("get_or_try_build_pool_independent_while stopped", |memo| {
                let built =
                    memo.get_or_try_build_pool_independent_while(&|| true, || Ok::<_, ()>(None));
                assert!(built.expect("no error").is_none());
            }),
            ("get_or_build_on_dedicated_pool ok", |memo| {
                memo.get_or_build_on_dedicated_pool(|| 1);
            }),
            ("get_or_try_build_on_dedicated_pool err", |memo| {
                assert!(memo.get_or_try_build_on_dedicated_pool(|| Err(())).is_err());
            }),
            ("get_or_build_on_dedicated_pool_while ok", |memo| {
                assert!(
                    memo.get_or_build_on_dedicated_pool_while(&|| true, || Some(1))
                        .is_some()
                );
            }),
            ("get_or_build_on_dedicated_pool_while stopped", |memo| {
                assert!(
                    memo.get_or_build_on_dedicated_pool_while(&|| true, || None)
                        .is_none()
                );
            }),
        ];

        for (name, finish) in finishes {
            let memo = Arc::new(PoolSafeMemo::new());
            finish(&memo);
            // A successful build published a value; clear it so the next
            // caller has to claim or wait again.
            memo.invalidate();

            let (started_tx, started_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let leader_memo = Arc::clone(&memo);
            let leader = thread::spawn(move || {
                leader_memo.get_or_build(
                    || {
                        started_tx.send(()).expect("announce shared build");
                        resume_rx.recv().expect("release shared build");
                        2
                    },
                    || unreachable!("off-pool build takes the parallel branch"),
                )
            });
            started_rx.recv().expect("shared build starts");

            let worker_memo = Arc::clone(&memo);
            let (worker_tx, worker_rx) = mpsc::channel();
            let worker = thread::spawn(move || {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(1)
                    .build()
                    .expect("rayon pool");
                let value = pool.install(|| {
                    *worker_memo.get_or_build(
                        || panic!("a rayon worker must not run the parallel builder"),
                        || 9,
                    )
                });
                worker_tx.send(value).expect("send worker value");
            });
            let worker_value = worker_rx.recv_timeout(Duration::from_secs(5));
            // Release the leader before asserting, so a failure does not
            // leave a parked worker and a blocked leader behind.
            resume_tx.send(()).expect("release shared build");
            leader.join().expect("leader finishes");
            worker.join().expect("worker finishes");
            assert_eq!(
                worker_value,
                Ok(9),
                "after `{name}`, a rayon worker parked on a shared build instead of building serially"
            );
        }
    }

    #[test]
    fn failed_build_is_not_published() {
        let memo = PoolSafeMemo::<usize>::new();

        let result = memo.get_or_try_build(|| Err("cancelled"), || Err("cancelled"));

        assert_eq!(result.unwrap_err(), "cancelled");
        assert!(memo.get().is_none());
    }

    #[test]
    fn failed_dedicated_build_wakes_follower_for_retry() {
        let memo = Arc::new(PoolSafeMemo::<usize>::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let leader_memo = Arc::clone(&memo);
        let leader = thread::spawn(move || {
            leader_memo.get_or_try_build_on_dedicated_pool(move || {
                started_tx.send(()).expect("announce dedicated build");
                resume_rx.recv().expect("release failed build");
                Err("unavailable")
            })
        });
        started_rx.recv().expect("dedicated build starts");
        assert!(!memo.is_ready());

        let follower_memo = Arc::clone(&memo);
        let (finished_tx, finished_rx) = mpsc::channel();
        let follower = thread::spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .expect("caller pool");
            let value = pool
                .install(|| follower_memo.get_or_try_build_on_dedicated_pool(|| Ok::<_, &str>(7)));
            finished_tx.send(()).expect("announce follower completion");
            value
        });
        assert!(
            finished_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "follower must wait for the in-flight dedicated build"
        );
        resume_tx.send(()).expect("release failed leader");
        assert_eq!(
            leader.join().expect("leader joined").unwrap_err(),
            "unavailable"
        );
        finished_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("failed leader must wake its follower");
        let value = follower
            .join()
            .expect("follower joined")
            .expect("retry succeeds");
        assert_eq!(*value, 7);
        assert!(Arc::ptr_eq(
            &value,
            &memo.get().expect("only success is cached")
        ));
    }

    /// Regression guard for issue #549. With a blocking once-cell, this shape
    /// deadlocks unconditionally: the off-pool initializer waits for its own
    /// `par_iter` items, while those items — on pool threads — park on the cell
    /// the initializer holds. `PoolSafeMemo` must complete it instead: the
    /// re-entrant callers see an empty slot, build serially, and first-write-wins
    /// keeps every caller on one stored value.
    #[test]
    #[hardwon("#549: a Rayon builder recursively querying its own memo deadlocked")]
    fn reentrant_build_from_inner_parallelism_completes() {
        use rayon::prelude::*;
        let memo = Arc::new(PoolSafeMemo::new());
        let (tx, rx) = mpsc::channel();

        let builder_memo = Arc::clone(&memo);
        let builder = thread::spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .expect("rayon pool");
            let value = builder_memo.get_or_build(
                || {
                    let inner_memo = Arc::clone(&builder_memo);
                    pool.install(|| {
                        (0..64usize)
                            .into_par_iter()
                            .map(|_| *inner_memo.get_or_build(|| 7usize, || 7usize))
                            .sum::<usize>()
                    })
                },
                || 7usize,
            );
            tx.send(value).expect("send built value");
        });

        let value = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("re-entrant get_or_build deadlocked");
        let stored = memo.get().expect("memo should be populated");
        assert!(Arc::ptr_eq(&value, &stored));
        // The re-entrant inner calls each returned 7, so whichever build won
        // first-write-wins is either the inner serial 7 or the outer sum 448;
        // every later reader must observe that single stored value.
        assert!(*stored == 7 || *stored == 448);
        builder.join().expect("builder should finish");
    }

    /// An off-pool caller that arrives while another thread is building waits
    /// for that build instead of duplicating it: both observe the builder's
    /// value and the second builder is never invoked.
    #[test]
    #[hardwon(
        "#1416: the first request waited for and duplicated a cold Rust usage-index build inside its budget"
    )]
    fn off_pool_caller_waits_for_in_flight_build() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let slow_memo = Arc::clone(&memo);
        let slow = thread::spawn(move || {
            slow_memo.get_or_build(
                || {
                    started_tx.send(()).expect("send start");
                    resume_rx.recv().expect("resume slow builder");
                    1
                },
                || 1,
            )
        });

        started_rx.recv().expect("slow builder should start");
        let waiter_memo = Arc::clone(&memo);
        let waiter = thread::spawn(move || {
            waiter_memo.get_or_build(|| panic!("waiter must not build"), || 1)
        });
        // Give the waiter time to park on the in-flight build before resuming.
        thread::sleep(Duration::from_millis(50));
        resume_tx.send(()).expect("resume slow builder");
        let slow = slow.join().expect("slow thread should finish");
        let waited = waiter.join().expect("waiter thread should finish");

        assert!(Arc::ptr_eq(&slow, &waited));
        assert!(Arc::ptr_eq(
            &slow,
            &memo.get().expect("memo should be populated")
        ));
        assert_eq!(*waited, 1);
    }

    #[test]
    #[hardwon("#1636: cancelling a Rust index waiter must leave its in-flight leader running")]
    fn cancelled_off_pool_waiter_leaves_in_flight_build_running() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let builder_memo = Arc::clone(&memo);
        let builder = thread::spawn(move || {
            builder_memo.get_or_build(
                || {
                    started_tx.send(()).expect("send start");
                    resume_rx.recv().expect("resume builder");
                    7
                },
                || unreachable!("off-pool build takes the parallel branch"),
            )
        });
        started_rx.recv().expect("builder should start");

        let keep_going = Arc::new(AtomicBool::new(true));
        let waiter_memo = Arc::clone(&memo);
        let waiter_flag = Arc::clone(&keep_going);
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (waiter_tx, waiter_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let result = waiter_memo.get_or_build_while(
                &|| {
                    waiting_tx.send(()).expect("report wait checkpoint");
                    waiter_flag.load(Ordering::Acquire)
                },
                || panic!("waiter must not build"),
                || panic!("waiter must not build"),
            );
            waiter_tx.send(result).expect("send waiter result");
        });

        waiting_rx.recv().expect("waiter should reach checkpoint");
        keep_going.store(false, Ordering::Release);
        assert!(
            waiter_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("cancelled waiter did not stop")
                .is_none()
        );
        assert!(memo.get().is_none());
        waiter.join().expect("waiter should finish");

        resume_tx.send(()).expect("resume builder");
        assert_eq!(*builder.join().expect("builder should finish"), 7);
        assert_eq!(*memo.get().expect("builder should publish"), 7);
    }

    #[test]
    #[hardwon("#1636: a cancelled Rayon duplicate must not release the primary builder claim")]
    fn cancelled_pool_duplicate_does_not_release_primary_builder_claim() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let primary_memo = Arc::clone(&memo);
        let primary = thread::spawn(move || {
            primary_memo.get_or_build(
                || {
                    started_tx.send(()).expect("send start");
                    resume_rx.recv().expect("resume primary");
                    7
                },
                || unreachable!("off-pool build takes the parallel branch"),
            )
        });
        started_rx.recv().expect("primary should start");

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("rayon pool");
        let duplicate_memo = Arc::clone(&memo);
        assert!(
            pool.install(|| duplicate_memo.get_or_build_while(&|| true, || None, || None))
                .is_none()
        );

        let follower_memo = Arc::clone(&memo);
        let (follower_tx, follower_rx) = mpsc::channel();
        let follower = thread::spawn(move || {
            let value = follower_memo.get_or_build(
                || panic!("follower must wait for the primary"),
                || unreachable!("off-pool build takes the parallel branch"),
            );
            follower_tx.send(()).expect("send follower result");
            value
        });
        assert!(
            follower_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "follower did not wait for the primary builder"
        );

        resume_tx.send(()).expect("resume primary");
        let primary = primary.join().expect("primary should finish");
        let follower = follower.join().expect("follower should finish");
        assert!(Arc::ptr_eq(&primary, &follower));
    }

    /// The #1757 guarantee: while a dedicated-pool build is in flight, a
    /// global-pool worker that reaches the memo waits for that build instead
    /// of duplicating it. The duplicate is what billed a whole-workspace Rust
    /// usage-index build to a `get_symbol_sources` request's own fan-out.
    #[test]
    #[hardwon(
        "#1416+#1757+78a7c3054186: interactive pool workers must wait for the dedicated Rust index build instead of duplicating it"
    )]
    fn global_pool_worker_waits_for_a_dedicated_build_instead_of_duplicating() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let warm_memo = Arc::clone(&memo);
        let warm = thread::spawn(move || {
            warm_memo.get_or_build_on_dedicated_pool(move || {
                started_tx.send(()).expect("send start");
                resume_rx.recv().expect("resume dedicated build");
                7usize
            })
        });
        started_rx.recv().expect("dedicated build should start");

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("rayon pool");
        let worker_memo = Arc::clone(&memo);
        let (worker_tx, worker_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let value = pool.install(|| {
                worker_memo.get_or_build(
                    || panic!("a waiting global-pool worker must not build"),
                    || panic!("a waiting global-pool worker must not build"),
                )
            });
            worker_tx.send(()).expect("send worker completion");
            value
        });
        assert!(
            worker_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "the pool worker returned without waiting for the dedicated build"
        );

        resume_tx.send(()).expect("resume dedicated build");
        let warmed = warm.join().expect("warm thread should finish");
        let waited = worker.join().expect("worker thread should finish");
        assert!(Arc::ptr_eq(&warmed, &waited));
        assert_eq!(*waited, 7);
    }

    /// A worker waiting for another pool's `install` may service work from its
    /// own pool. If that stolen job reaches the same memo, it waits on the
    /// builder lower in its own stack forever. The dedicated build must park
    /// the global worker without cross-pool work stealing.
    #[test]
    #[hardwon("#549: cross-pool work stealing re-entered a memo below its blocked builder")]
    fn dedicated_build_from_global_worker_does_not_steal_a_reentrant_caller() {
        use rayon::prelude::*;
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel();
        let worker_memo = Arc::clone(&memo);
        let worker_builds = Arc::clone(&builds);
        let worker = thread::spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .build()
                .expect("rayon pool");
            let values = pool.install(|| {
                rayon::join(
                    || {
                        worker_memo.get_or_build_on_dedicated_pool(|| {
                            worker_builds.fetch_add(1, Ordering::SeqCst);
                            (0..1024usize).into_par_iter().sum::<usize>()
                        })
                    },
                    || {
                        worker_memo.get_or_build_on_dedicated_pool(|| {
                            worker_builds.fetch_add(1, Ordering::SeqCst);
                            0
                        })
                    },
                )
            });
            tx.send(Arc::ptr_eq(&values.0, &values.1))
                .expect("send result");
        });

        assert!(
            rx.recv_timeout(Duration::from_secs(10))
                .expect("cross-pool memo build deadlocked")
        );
        worker.join().expect("worker should finish");
        assert_eq!(builds.load(Ordering::SeqCst), 1);
    }

    /// The workers of the dedicated pool are the build's own parallelism, so
    /// they keep the duplicate-serial-build rule: re-entering the same memo
    /// from inside a dedicated build must complete, not deadlock (#549).
    #[test]
    #[hardwon("#549: a dedicated build recursively querying its own memo deadlocked")]
    fn reentrant_call_from_inside_a_dedicated_build_completes() {
        use rayon::prelude::*;
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (tx, rx) = mpsc::channel();

        let builder_memo = Arc::clone(&memo);
        let builder = thread::spawn(move || {
            let inner_memo = Arc::clone(&builder_memo);
            let value = builder_memo.get_or_build_on_dedicated_pool(move || {
                (0..64usize)
                    .into_par_iter()
                    .map(|_| *inner_memo.get_or_build(|| 7usize, || 7usize))
                    .sum::<usize>()
            });
            tx.send(value).expect("send built value");
        });

        let value = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("re-entrant dedicated build deadlocked");
        let stored = memo.get().expect("memo should be populated");
        assert!(Arc::ptr_eq(&value, &stored));
        assert!(*stored == 7 || *stored == 448);
        builder.join().expect("builder should finish");
    }

    #[test]
    #[hardwon("#2464: nested background index warming could leave the parent ahead of its child")]
    fn nested_dedicated_spawn_finishes_before_its_parent() {
        let (sender, receiver) = mpsc::channel();
        spawn_on_dedicated_build_pool(move || {
            let completed = Arc::new(AtomicBool::new(false));
            let nested_completed = Arc::clone(&completed);
            spawn_on_dedicated_build_pool(move || {
                nested_completed.store(true, Ordering::Release);
            });
            sender.send(completed.load(Ordering::Acquire)).unwrap();
        });

        assert!(
            receiver.recv_timeout(Duration::from_secs(5)).unwrap(),
            "a nested catch-up must finish before its parent warm publishes completion"
        );
    }

    /// A panicking build must wake waiters and leave the slot empty so a woken
    /// waiter becomes the builder instead of hanging forever.
    #[test]
    #[hardwon("#1748: a panicked single-flight builder must wake waiters so one can retry")]
    fn panicked_build_wakes_waiters_who_then_build() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();

        let panicking_memo = Arc::clone(&memo);
        let panicking = thread::spawn(move || {
            panicking_memo.get_or_build(
                || -> usize {
                    started_tx.send(()).expect("send start");
                    thread::sleep(Duration::from_millis(50));
                    panic!("build failed");
                },
                || unreachable!("off-pool build takes the parallel branch"),
            )
        });

        started_rx.recv().expect("panicking builder should start");
        let value = memo.get_or_build(|| 7usize, || 7usize);
        assert!(panicking.join().is_err());
        assert_eq!(*value, 7);
    }

    /// The #1748 stampede, reduced. Every worker of a rayon pool asks one key
    /// at once while the read is slow. Before the single-flight cell the
    /// request memo was a check-then-read-then-insert map and each worker ran
    /// the read; the cell must run it once and hand every worker that value.
    #[test]
    #[hardwon(
        "#1748: concurrent same-key definition reads stampeded instead of sharing one result"
    )]
    fn concurrent_same_key_callers_run_one_pool_independent_read() {
        use std::time::Duration;

        const WORKERS: usize = 8;

        let memo: KeyedPoolSafeMemo<&str, usize> = KeyedPoolSafeMemo::new();
        let reads = AtomicUsize::new(0);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(WORKERS)
            .build()
            .expect("rayon pool");

        let answers = pool.broadcast(|_| {
            memo.cell(&"hot")
                .get_or_try_build_pool_independent(|| -> Result<usize, ()> {
                    reads.fetch_add(1, Ordering::SeqCst);
                    // Stand in for the 9-11 second store read the measurement
                    // caught eight-deep on one short name.
                    thread::sleep(Duration::from_millis(200));
                    Ok(7)
                })
                .expect("read should succeed")
        });

        assert_eq!(
            1,
            reads.load(Ordering::SeqCst),
            "{WORKERS} concurrent callers of one key must run one read"
        );
        for answer in &answers {
            assert!(Arc::ptr_eq(answer, &answers[0]));
            assert_eq!(**answer, 7);
        }
    }

    /// An old holder must not remove the replacement coordinator installed
    /// after its own cell was retired. Bounded-cache rejection or eviction can
    /// make this ABA sequence ordinary: C1 publishes, C1 is removed, a miss
    /// installs C2, then a delayed C1 waiter reaches its cleanup (#2795).
    #[test]
    #[hardwon("#2795: stale C# single-flight cleanup removed a newer replacement cell")]
    fn stale_holder_cannot_remove_a_replacement_keyed_cell() {
        let memo: KeyedPoolSafeMemo<&str, usize> = KeyedPoolSafeMemo::new();
        let first = memo.cell(&"hot");
        assert!(memo.remove_cell(&"hot", &first));

        let replacement = memo.cell(&"hot");
        assert!(!Arc::ptr_eq(&first, &replacement));
        assert!(!memo.remove_cell(&"hot", &first));
        assert!(Arc::ptr_eq(&replacement, &memo.cell(&"hot")));
    }

    /// Single flight is per key, not global: two keys asked at once must both
    /// be in flight at once. A shared build lock would make the second read
    /// wait for the first, which would serialize the whole fan-out this fix
    /// exists to speed up.
    #[test]
    #[hardwon(
        "#1748: single-flight for one symbol serialized unrelated definition-candidate reads"
    )]
    fn distinct_keys_build_concurrently() {
        use std::time::{Duration, Instant};

        let memo: KeyedPoolSafeMemo<usize, bool> = KeyedPoolSafeMemo::new();
        let in_flight = AtomicUsize::new(0);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .expect("rayon pool");

        let overlapped = pool.broadcast(|context| {
            memo.cell(&context.index())
                .get_or_try_build_pool_independent(|| -> Result<bool, ()> {
                    in_flight.fetch_add(1, Ordering::SeqCst);
                    // Wait for the other key's build rather than blocking
                    // forever, so a serialized implementation fails the
                    // assertion instead of hanging the suite.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while in_flight.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                        thread::yield_now();
                    }
                    Ok(in_flight.load(Ordering::SeqCst) >= 2)
                })
                .expect("read should succeed")
        });

        assert!(
            overlapped.iter().all(|both_in_flight| **both_in_flight),
            "two keys must build at the same time"
        );
    }

    /// A rayon worker may park on a pool-independent build, and while parked it
    /// still honours its own keep-going predicate: the cancellable wait polls
    /// on `CANCELLABLE_WAIT_INTERVAL` instead of riding the leader to the end.
    /// Callers with no predicate -- the definition-candidate row read has none
    /// -- ride the leader's completion by construction.
    #[test]
    #[hardwon("#1748: a cancelled Rayon waiter could remain parked behind unrelated cold-key work")]
    fn cancelled_pool_worker_stops_waiting_on_a_pool_independent_build() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let leader_memo = Arc::clone(&memo);
        let leader = thread::spawn(move || {
            leader_memo.get_or_try_build_pool_independent(|| -> Result<usize, ()> {
                started_tx.send(()).expect("send start");
                resume_rx.recv().expect("resume leader");
                Ok(7)
            })
        });
        started_rx.recv().expect("leader should start");

        let keep_going = Arc::new(AtomicBool::new(true));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("rayon pool");
        let waiter_memo = Arc::clone(&memo);
        let waiter_flag = Arc::clone(&keep_going);
        let (waiting_tx, waiting_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let result = pool.install(|| {
                waiter_memo.get_or_build_while(
                    &|| {
                        let _ = waiting_tx.send(());
                        waiter_flag.load(Ordering::Acquire)
                    },
                    || panic!("a parked waiter must not build"),
                    || panic!("a parked waiter must not build"),
                )
            });
            result_tx.send(result).expect("send waiter result");
        });

        waiting_rx.recv().expect("waiter should park");
        keep_going.store(false, Ordering::Release);
        assert!(
            result_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("cancelled waiter did not stop")
                .is_none()
        );
        waiter.join().expect("waiter should finish");

        resume_tx.send(()).expect("resume leader");
        assert_eq!(*leader.join().expect("leader should finish").unwrap(), 7);
    }

    /// A failed leader must not poison its followers. The error is not cached,
    /// so the woken follower runs its own read and answers normally.
    #[test]
    #[hardwon(
        "#1748: a failed keyed read could leave followers stuck on the obsolete in-flight claim"
    )]
    fn a_failed_pool_independent_leader_does_not_poison_its_followers() {
        use std::time::Duration;

        let memo = Arc::new(PoolSafeMemo::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();

        let leader_memo = Arc::clone(&memo);
        let leader = thread::spawn(move || {
            leader_memo.get_or_try_build_pool_independent(|| -> Result<usize, &'static str> {
                started_tx.send(()).expect("send start");
                resume_rx.recv().expect("resume leader");
                Err("store read failed")
            })
        });
        started_rx.recv().expect("leader should start");

        let follower_memo = Arc::clone(&memo);
        let (follower_tx, follower_rx) = mpsc::channel();
        let follower = thread::spawn(move || {
            let value = follower_memo
                .get_or_try_build_pool_independent(|| -> Result<usize, &'static str> { Ok(7) });
            follower_tx.send(()).expect("send follower completion");
            value
        });
        assert!(
            follower_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "the follower did not wait for the leader"
        );

        resume_tx.send(()).expect("resume leader");
        assert_eq!(
            leader.join().expect("leader should finish").unwrap_err(),
            "store read failed"
        );
        assert_eq!(
            *follower
                .join()
                .expect("follower should finish")
                .expect("the follower must retry, not inherit the failure"),
            7
        );
        assert_eq!(*memo.get().expect("the retry publishes"), 7);
    }

    // Restored memo publication and invalidation regressions.

    #[test]
    #[hardwon("#549: racing builders must publish and return one stored memo value")]
    fn racing_builders_observe_one_stored_value() {
        let memo = Arc::new(PoolSafeMemo::new());
        let barrier = Arc::new(Barrier::new(2));

        let handles: Vec<_> = (0..2)
            .map(|value| {
                let memo = Arc::clone(&memo);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    memo.get_or_build(|| value, || value)
                })
            })
            .collect();

        let values: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread should finish"))
            .collect();
        let stored = memo.get().expect("memo should be populated");

        assert!(Arc::ptr_eq(&values[0], &stored));
        assert!(Arc::ptr_eq(&values[1], &stored));
    }

    #[test]
    #[hardwon("#549: memo invalidation must retire the prior value before rebuilding")]
    fn invalidate_causes_rebuild() {
        let memo = PoolSafeMemo::new();
        let calls = AtomicUsize::new(0);

        let first = memo.get_or_build(
            || calls.fetch_add(1, Ordering::SeqCst),
            || calls.fetch_add(1, Ordering::SeqCst),
        );
        memo.invalidate();
        let second = memo.get_or_build(
            || calls.fetch_add(1, Ordering::SeqCst),
            || calls.fetch_add(1, Ordering::SeqCst),
        );

        assert_eq!(*first, 0);
        assert_eq!(*second, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
