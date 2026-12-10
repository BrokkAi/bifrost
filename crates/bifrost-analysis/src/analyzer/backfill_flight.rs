//! Shared cancellation and progress state for detached backfill flights.
use crate::CancellationToken;
use crate::analyzer::store::{AnalyzerStore, PersistBatchTargets, StoreError};
use std::time::Duration;
const WAIT_POLL: Duration = Duration::from_millis(20);
use crate::cancellation::CancellationWakeRegistration;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub(super) trait FlightOutcome: Clone + Send + 'static {
    fn cancelled() -> Self;
    fn preparing(completed: usize, total: usize) -> Self;
    fn on_cancel() {}
    fn on_finish() {}
}
pub(super) struct CallerToken {
    pub(super) build: CancellationToken,
    wake: Option<CancellationWakeRegistration>,
}
pub(super) struct FlightProgress<T> {
    pub(super) completed: usize,
    pub(super) total: usize,
    pub(super) finished: Option<Result<T, StoreError>>,
    pub(super) flight_cancellation: CancellationToken,
    pub(super) caller_build_tokens: Vec<CallerToken>,
}
pub(super) type Flight<T> = (Mutex<FlightProgress<T>>, Condvar);
pub(super) fn new_flight<T>(total: usize) -> Arc<Flight<T>> {
    Arc::new((
        Mutex::new(FlightProgress {
            completed: 0,
            total,
            finished: None,
            flight_cancellation: CancellationToken::new(),
            caller_build_tokens: Vec::new(),
        }),
        Condvar::new(),
    ))
}
pub(super) fn sync<T: FlightOutcome>(flight: &Flight<T>) {
    let state = flight.0.lock().expect("backfill flight poisoned");
    if state.finished.is_none()
        && !state.flight_cancellation.is_cancelled()
        && !state.caller_build_tokens.is_empty()
        && state
            .caller_build_tokens
            .iter()
            .all(|caller| caller.build.is_cancelled())
    {
        state.flight_cancellation.cancel();
        T::on_cancel();
    }
    drop(state);
    flight.1.notify_all();
}
pub(super) fn join<T: FlightOutcome>(flight: &Arc<Flight<T>>, build: &CancellationToken) -> bool {
    let weak = Arc::downgrade(flight);
    let wake = build.register_cancel_wake(move || {
        if let Some(flight) = weak.upgrade() {
            sync(&flight);
        }
    });
    let mut state = flight.0.lock().expect("backfill flight poisoned");
    if state.finished.is_some()
        || state.flight_cancellation.is_cancelled()
        || (!state.caller_build_tokens.is_empty()
            && state
                .caller_build_tokens
                .iter()
                .all(|caller| caller.build.is_cancelled()))
    {
        drop(state);
        sync(flight);
        return false;
    }
    state.caller_build_tokens.push(CallerToken {
        build: build.clone(),
        wake: Some(wake),
    });
    true
}
pub(super) fn finish<T: FlightOutcome>(flight: &Flight<T>, result: Result<T, StoreError>) {
    let wakes = {
        let mut state = flight.0.lock().expect("backfill flight poisoned");
        state.finished = Some(result);
        state
            .caller_build_tokens
            .iter_mut()
            .filter_map(|caller| caller.wake.take())
            .collect::<Vec<_>>()
    };
    flight.1.notify_all();
    drop(wakes);
    T::on_finish();
}
pub(super) fn wait<T: FlightOutcome>(
    flight: &Flight<T>,
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<T, StoreError> {
    let mut state = flight.0.lock().expect("backfill flight poisoned");
    loop {
        drop(state);
        sync(flight);
        if build.is_cancelled() {
            return Ok(T::cancelled());
        }
        state = flight.0.lock().expect("backfill flight poisoned");
        if let Some(result) = &state.finished {
            return result.clone();
        }
        if wait.is_cancelled() {
            return Ok(T::preparing(state.completed, state.total));
        }
        state = flight
            .1
            .wait_timeout(state, std::time::Duration::from_millis(20))
            .expect("backfill flight poisoned")
            .0;
    }
}

/// How many times an ensure flight entered the concurrent-candidate-build
/// wait. Tests use this to prove the flight waited instead of returning the
/// busy error to its caller.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn candidate_build_waits_for_test() -> usize {
    CANDIDATE_BUILD_WAITS.load(Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
static CANDIDATE_BUILD_WAITS: AtomicUsize = AtomicUsize::new(0);

/// Wait out an in-process candidate build that owns the store writer before
/// the flight retries its language ensure. This runs on the flight thread with
/// no writer connection, build lock or prepared-byte reservation held (the
/// failed pipeline released all three before returning), so the candidate can
/// commit. The store captures the writer identity once and waits on the
/// in-memory fence. Returns false when the flight's build cancellation fired
/// before or during the wait.
pub(super) fn wait_out_active_candidate_build<T: FlightOutcome>(
    store: &Arc<AnalyzerStore>,
    flight: &Flight<T>,
) -> bool {
    sync(flight);
    let cancellation = flight
        .0
        .lock()
        .expect("backfill flight poisoned")
        .flight_cancellation
        .clone();
    if cancellation.is_cancelled() {
        return false;
    }
    #[cfg(any(test, feature = "test-support"))]
    CANDIDATE_BUILD_WAITS.fetch_add(1, Ordering::Relaxed);
    let cleared = store.wait_for_active_candidate_fence(&cancellation);
    sync(flight);
    cleared
        && !flight
            .0
            .lock()
            .expect("backfill flight poisoned")
            .flight_cancellation
            .is_cancelled()
}

/// The retried language ensure starts a fresh pipeline; the old progress must
/// not survive as though the retry had already completed part of the work.
pub(super) fn restart_progress<T: FlightOutcome>(flight: &Flight<T>) {
    flight.0.lock().expect("backfill flight poisoned").completed = 0;
}

/// Apply the hosted resident panic contract before reporting a failed flight.
pub(super) fn handle_worker_panic(
    context: &str,
    payload: Box<dyn std::any::Any + Send>,
) -> StoreError {
    let message = brokk_bifrost_core::panic_report::panic_payload_message(payload.as_ref());
    if brokk_bifrost_core::hosted_resident::enabled() {
        if brokk_bifrost_core::hosted_resident::claim_retirement() {
            eprintln!(
                "ERROR hosted-resident server retiring after a panic: context={context:?} policy_id=\"\" message={message:?}"
            );
            brokk_bifrost_core::hosted_resident::exit_retired();
        }
        eprintln!(
            "ERROR additional panic while retiring: context={context:?} policy_id=\"\" message={message:?}"
        );
    }
    StoreError::new(format!("{context} panicked: {message}"))
}

/// The writer's maximum payload batch: the process-wide ceiling for
/// lowered-but-unpublished IR products.
pub(super) const PENDING_PREPARED_BYTES_LIMIT: usize =
    PersistBatchTargets::PRODUCTION.max_payload_bytes;

pub(super) struct PendingBytesGate {
    current: Mutex<usize>,
    cvar: Condvar,
    limit: usize,
}

impl PendingBytesGate {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            current: Mutex::new(0),
            cvar: Condvar::new(),
            limit,
        }
    }

    pub(super) fn try_acquire(&'static self, bytes: usize) -> Option<PendingPreparedBytesGuard> {
        let mut current = self
            .current
            .lock()
            .expect("pending prepared bytes mutex poisoned");
        if *current == 0 || (*current).saturating_add(bytes) <= self.limit {
            *current = (*current).saturating_add(bytes);
            Some(PendingPreparedBytesGuard {
                gate: self,
                bytes,
                #[cfg(any(test, feature = "test-support"))]
                tracker: None,
            })
        } else {
            None
        }
    }

    /// Reserve `bytes` of pending prepared IR. The first item is always admitted
    /// even when it alone exceeds the budget, so an oversized blob makes progress;
    /// while it is held no second item is admitted. Returns `None` when `stop`
    /// cancels the wait. Only the ensure thread calls this, never a parse worker.
    pub(super) fn acquire(
        &'static self,
        bytes: usize,
        stop: &CancellationToken,
    ) -> Option<PendingPreparedBytesGuard> {
        let mut current = self
            .current
            .lock()
            .expect("pending prepared bytes mutex poisoned");
        loop {
            if stop.is_cancelled() {
                return None;
            }
            if *current == 0 || (*current).saturating_add(bytes) <= self.limit {
                *current = (*current).saturating_add(bytes);
                return Some(PendingPreparedBytesGuard {
                    gate: self,
                    bytes,
                    #[cfg(any(test, feature = "test-support"))]
                    tracker: None,
                });
            }
            let (next, _) = self
                .cvar
                .wait_timeout(current, WAIT_POLL)
                .expect("pending prepared bytes mutex poisoned");
            current = next;
        }
    }
}

/// Process-wide bytes of lowered-but-unpublished IR products. A prepared blob
/// can be megabytes, so without a gate concurrent flights could retain
/// hundreds of MiB before the writer ever runs.
static PENDING_BYTES_GATE: PendingBytesGate = PendingBytesGate::new(PENDING_PREPARED_BYTES_LIMIT);

/// Releases its reservation when dropped, whether the batch published, failed,
/// was cancelled or panicked.
pub(super) struct PendingPreparedBytesGuard {
    gate: &'static PendingBytesGate,
    bytes: usize,
    #[cfg(any(test, feature = "test-support"))]
    tracker: Option<Arc<AtomicUsize>>,
}

impl Drop for PendingPreparedBytesGuard {
    fn drop(&mut self) {
        let mut current = self
            .gate
            .current
            .lock()
            .expect("pending prepared bytes mutex poisoned");
        *current = current.saturating_sub(self.bytes);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(tracker) = &self.tracker {
            tracker.fetch_sub(self.bytes, Ordering::SeqCst);
        }
        self.gate.cvar.notify_all();
    }
}

impl PendingPreparedBytesGuard {
    /// Replace the reservation with the encodings the lowering actually
    /// produced. Growing is allowed; shrinking wakes waiters that now fit.
    pub(super) fn update(&mut self, actual_bytes: usize) {
        let mut current = self
            .gate
            .current
            .lock()
            .expect("pending prepared bytes mutex poisoned");
        *current = (*current)
            .saturating_sub(self.bytes)
            .saturating_add(actual_bytes);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(tracker) = &self.tracker {
            tracker.fetch_add(actual_bytes, Ordering::SeqCst);
            tracker.fetch_sub(self.bytes, Ordering::SeqCst);
        }
        self.bytes = actual_bytes;
        if *current < self.gate.limit {
            self.gate.cvar.notify_all();
        }
    }
}

/// A conservative pre-lowering estimate of the encoded IR a source will
/// produce. The ensure thread reserves this before dispatching onto the parse
/// pool; the actual size replaces it when the task completes.
pub(super) fn estimate_prepared_bytes(source_bytes: Option<u64>, max_bytes: usize) -> usize {
    match source_bytes {
        Some(bytes) => (bytes as usize)
            .saturating_mul(64)
            .clamp(256 * 1024, max_bytes),
        None => (max_bytes / 8).max(256 * 1024),
    }
}

#[derive(Clone, Default)]
pub(super) struct ReservationTracker {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) bytes: Option<Arc<AtomicUsize>>,
}
impl PendingPreparedBytesGuard {
    fn track(&mut self, tracker: &ReservationTracker) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(counter) = &tracker.bytes {
            counter.fetch_add(self.bytes, Ordering::SeqCst);
            self.tracker = Some(counter.clone());
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = tracker;
    }
}

pub(super) enum PipelineItem<P, O> {
    Prepared(P, usize, usize),
    Skipped,
    Stop(O),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_bounded_pipeline<T, W, L, P, Worker, Size, Accept, Publish>(
    flight: &Flight<T>,
    work: std::collections::VecDeque<(W, usize)>,
    limits: PersistBatchTargets,
    phase: &'static str,
    tracker: ReservationTracker,
    worker: Worker,
    size: Size,
    accept: Accept,
    publish: Publish,
) -> Result<Option<T>, StoreError>
where
    T: FlightOutcome,
    W: Send + 'static,
    L: Send + 'static,
    P: 'static,
    Worker: Fn(W, &CancellationToken) -> Result<L, StoreError> + Send + Sync + 'static,
    Size: Fn(&L) -> usize + Send + Sync + 'static,
    Accept: FnMut(L) -> Result<PipelineItem<P, T>, StoreError>,
    Publish: FnMut(Vec<P>, &CancellationToken) -> Result<Option<T>, StoreError>,
{
    run_bounded_pipeline_on_pool(
        crate::analyzer::tree_sitter_analyzer::parse_pool(),
        &PENDING_BYTES_GATE,
        flight,
        work,
        limits,
        phase,
        tracker,
        worker,
        size,
        accept,
        publish,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_bounded_pipeline_on_pool<T, W, L, P, Worker, Size, Accept, Publish>(
    pool: &rayon::ThreadPool,
    gate: &'static PendingBytesGate,
    flight: &Flight<T>,
    mut work: std::collections::VecDeque<(W, usize)>,
    limits: PersistBatchTargets,
    phase: &'static str,
    tracker: ReservationTracker,
    worker: Worker,
    size: Size,
    mut accept: Accept,
    mut publish: Publish,
) -> Result<Option<T>, StoreError>
where
    T: FlightOutcome,
    W: Send + 'static,
    L: Send + 'static,
    P: 'static,
    Worker: Fn(W, &CancellationToken) -> Result<L, StoreError> + Send + Sync + 'static,
    Size: Fn(&L) -> usize + Send + Sync + 'static,
    Accept: FnMut(L) -> Result<PipelineItem<P, T>, StoreError>,
    Publish: FnMut(Vec<P>, &CancellationToken) -> Result<Option<T>, StoreError>,
{
    use crate::analyzer::i_analyzer::ReadAttribution;
    use brokk_bifrost_core::analyzer::carried_context::CarriedContext;
    use std::sync::mpsc;
    let cancel = flight
        .0
        .lock()
        .expect("backfill flight poisoned")
        .flight_cancellation
        .clone();
    let worker_stop = cancel.child();
    let width = pool.current_num_threads().max(1);
    let context = CarriedContext::current();
    let worker = Arc::new(worker);
    let size = Arc::new(size);
    let (tx, rx) = mpsc::channel::<(Result<L, StoreError>, PendingPreparedBytesGuard)>();
    let mut pending = Vec::new();
    let mut guards = Vec::new();
    let mut rows = 0usize;
    let mut bytes = 0usize;
    let mut completed = 0usize;
    let mut in_flight = 0usize;
    let mut next = None;
    let spawn = |item, mut guard: PendingPreparedBytesGuard| {
        guard.track(&tracker);
        let worker = worker.clone();
        let size = size.clone();
        let context = context.clone();
        let stop = worker_stop.clone();
        let tx = tx.clone();
        pool.spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                context.run(|| {
                    let _attribution = ReadAttribution::for_build_phase().install();
                    worker(item, &stop)
                })
            }))
            .unwrap_or_else(|panic| Err(handle_worker_panic(phase, panic)));
            guard.update(result.as_ref().map_or(0, |result| size(result)));
            drop(tx.send((result, guard)));
        });
    };
    let result = (|| {
        loop {
            sync(flight);
            if cancel.is_cancelled() {
                return Ok(Some(T::cancelled()));
            }
            let mut receive = |(result, guard): (
                Result<L, StoreError>,
                PendingPreparedBytesGuard,
            )|
             -> Result<Option<T>, StoreError> {
                in_flight -= 1;
                completed = completed.saturating_add(1);
                match accept(result?)? {
                    PipelineItem::Prepared(item, item_rows, item_bytes) => {
                        rows = rows.saturating_add(item_rows);
                        bytes = bytes.saturating_add(item_bytes);
                        pending.push(item);
                        guards.push(guard);
                    }
                    PipelineItem::Skipped => {}
                    PipelineItem::Stop(outcome) => return Ok(Some(outcome)),
                }
                Ok(None)
            };
            while let Some(item) = next.take().or_else(|| rx.try_recv().ok()) {
                if let Some(outcome) = receive(item)? {
                    return Ok(Some(outcome));
                }
            }
            drop(receive);
            let full = pending.len() >= limits.max_blobs
                || rows >= limits.max_rows
                || bytes >= limits.max_payload_bytes;
            if !full {
                while !work.is_empty() && in_flight < width {
                    let Some(guard) = gate.try_acquire(work.front().unwrap().1) else {
                        break;
                    };
                    spawn(work.pop_front().unwrap().0, guard);
                    in_flight += 1;
                }
            }
            if full
                || (!pending.is_empty()
                    && (in_flight == 0 || (!work.is_empty() && in_flight < width)))
            {
                sync(flight);
                if cancel.is_cancelled() {
                    return Ok(Some(T::cancelled()));
                }
                let outcome = publish(std::mem::take(&mut pending), &cancel);
                drop(std::mem::take(&mut guards));
                flight.0.lock().expect("backfill flight poisoned").completed +=
                    std::mem::take(&mut completed);
                if let Some(outcome) = outcome? {
                    return Ok(Some(outcome));
                }
                rows = 0;
                bytes = 0;
                continue;
            }
            if work.is_empty() && in_flight == 0 {
                flight.0.lock().expect("backfill flight poisoned").completed += completed;
                break;
            }
            if in_flight > 0 {
                match rx.recv_timeout(WAIT_POLL) {
                    Ok(item) => next = Some(item),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => unreachable!("sender retained"),
                }
            } else {
                let Some(guard) = gate.acquire(work.front().unwrap().1, &worker_stop) else {
                    return Ok(Some(T::cancelled()));
                };
                spawn(work.pop_front().unwrap().0, guard);
                in_flight += 1;
            }
        }
        Ok(None)
    })();
    worker_stop.cancel();
    drop(pending);
    drop(guards);
    drop(rx);
    drop(tx);
    result
}

#[cfg(test)]
mod pipeline_tests {
    use super::*;
    use std::sync::mpsc;
    #[derive(Clone, Debug)]
    struct Outcome;
    impl FlightOutcome for Outcome {
        fn cancelled() -> Self {
            Self
        }
        fn preparing(_: usize, _: usize) -> Self {
            Self
        }
    }

    #[test]
    fn backfill_flight_flushes_blocked_budget_before_slow_worker_finishes() {
        let flight = new_flight::<Outcome>(3);
        let (slow_started_tx, slow_started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let slow_started_rx = Arc::new(Mutex::new(slow_started_rx));
        let release_rx = Arc::new(Mutex::new(release_rx));
        let (published_tx, published_rx) = mpsc::channel();
        let limit = PENDING_PREPARED_BYTES_LIMIT;
        static TEST_GATE: PendingBytesGate = PendingBytesGate::new(PENDING_PREPARED_BYTES_LIMIT);
        let worker = std::thread::spawn(move || {
            let work = [(0, 1024), (1, limit - 1024), (2, 2048)].into();
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap();
            run_bounded_pipeline_on_pool(
                &pool,
                &TEST_GATE,
                &flight,
                work,
                PersistBatchTargets::PRODUCTION,
                "test lowering",
                ReservationTracker::default(),
                move |item, _| {
                    match item {
                        0 => {
                            slow_started_rx.lock().unwrap().recv().unwrap();
                        }
                        1 => {
                            slow_started_tx.send(()).unwrap();
                            release_rx.lock().unwrap().recv().unwrap();
                        }
                        _ => {}
                    }
                    Ok(item)
                },
                move |item| if *item == 1 { limit - 1024 } else { 1024 },
                |item| {
                    Ok(PipelineItem::Prepared(
                        item,
                        1,
                        if item == 1 { limit - 1024 } else { 1024 },
                    ))
                },
                |items, _| {
                    published_tx.send(items).unwrap();
                    Ok(None)
                },
            )
        });
        let early = published_rx.recv_timeout(Duration::from_secs(30));
        release_tx.send(()).unwrap();
        assert_eq!(
            early.unwrap(),
            vec![0],
            "ready row must flush before the slow worker finishes"
        );
        assert!(worker.join().unwrap().is_ok());
    }
}
