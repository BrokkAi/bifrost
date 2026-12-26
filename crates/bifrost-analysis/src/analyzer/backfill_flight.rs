//! Shared cancellation and progress state for detached backfill flights.
use crate::CancellationToken;
use crate::analyzer::store::{AnalyzerStore, PersistBatchTargets, StoreError};
use brokk_bifrost_core::panic_report::AttributedPanic;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::Duration;
const WAIT_POLL: Duration = Duration::from_millis(20);
use crate::cancellation::CancellationWakeRegistration;
use std::cell::RefCell;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

thread_local! {
    static SCANNING_FLIGHTS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

struct FlightScanGuard(usize);

impl FlightScanGuard {
    fn try_enter<T>(flight: &Flight<T>) -> Option<Self> {
        let key = flight as *const Flight<T> as usize;
        SCANNING_FLIGHTS.with(|active| {
            let mut active = active.borrow_mut();
            if active.contains(&key) {
                return None;
            }
            active.push(key);
            Some(Self(key))
        })
    }
}

impl Drop for FlightScanGuard {
    fn drop(&mut self) {
        SCANNING_FLIGHTS.with(|active| {
            let mut active = active.borrow_mut();
            let position = active
                .iter()
                .rposition(|entry| *entry == self.0)
                .expect("flight scan guard must belong to this thread");
            active.remove(position);
        });
    }
}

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
/// Why a flight produced no outcome. A panic is not a store failure: a caller
/// may answer around a store failure, but must not answer around a defect.
#[derive(Debug, Clone)]
pub(super) enum FlightFailure {
    Store(StoreError),
    Panicked(AttributedPanic),
}

impl From<StoreError> for FlightFailure {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl FlightFailure {
    /// Return a store failure, or continue the panic on this thread. The
    /// panic hook already reported the panic where it happened, and
    /// `resume_unwind` does not run it again.
    fn into_store_error(self) -> StoreError {
        match self {
            Self::Store(error) => error,
            Self::Panicked(panic) => resume_unwind(Box::new(panic)),
        }
    }
}

pub(super) struct FlightProgress<T> {
    pub(super) completed: usize,
    pub(super) total: usize,
    pub(super) finished: Option<Result<T, FlightFailure>>,
    pub(super) flight_cancellation: CancellationToken,
    flight_cancelled: bool,
    cancelled_prefix: usize,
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
            flight_cancelled: false,
            cancelled_prefix: 0,
            caller_build_tokens: Vec::new(),
        }),
        Condvar::new(),
    ))
}

enum FlightScanOutcome {
    Finished,
    Empty,
    Live,
    ExternallyCancelled,
    AlreadyCancelled(CancellationToken),
    ClaimedCancel(CancellationToken),
}

fn finish_cancel_outcome<T: FlightOutcome>(outcome: FlightScanOutcome) {
    match outcome {
        FlightScanOutcome::ClaimedCancel(token) => {
            token.cancel();
            T::on_cancel();
        }
        FlightScanOutcome::AlreadyCancelled(token) => {
            token.cancel();
        }
        FlightScanOutcome::Finished
        | FlightScanOutcome::Empty
        | FlightScanOutcome::Live
        | FlightScanOutcome::ExternallyCancelled => {}
    }
}

/// Advance `state.cancelled_prefix` across any cancelled owners without
/// holding `flight.0` across `CancellationToken::is_cancelled()`.
///
/// Because `caller_build_tokens` is append-only and cancellation is monotonic,
/// each owner is advanced at most once over the flight's lifetime, and a live
/// owner at `cancelled_prefix` short-circuits in O(1) with no owner-list
/// allocation per scan. Same-thread re-entrant scans return `None` while an
/// outer scan on the same flight is already running.
fn advance_cancelled_prefix<T: FlightOutcome>(flight: &Flight<T>) -> Option<FlightScanOutcome> {
    let _scan_guard = FlightScanGuard::try_enter(flight)?;
    loop {
        let (flight_cancellation, next_owner) = {
            let state = flight.0.lock().expect("backfill flight poisoned");
            if state.finished.is_some() {
                return Some(FlightScanOutcome::Finished);
            }
            if state.flight_cancelled {
                return Some(FlightScanOutcome::AlreadyCancelled(
                    state.flight_cancellation.clone(),
                ));
            }
            let next_owner = if state.caller_build_tokens.is_empty() {
                None
            } else {
                let index = state.cancelled_prefix;
                assert!(
                    index < state.caller_build_tokens.len(),
                    "active non-empty backfill flight must have an unchecked owner"
                );
                Some((index, state.caller_build_tokens[index].build.clone()))
            };
            (state.flight_cancellation.clone(), next_owner)
        };
        if flight_cancellation.is_cancelled() {
            return Some(FlightScanOutcome::ExternallyCancelled);
        }
        let Some((index, owner)) = next_owner else {
            return Some(FlightScanOutcome::Empty);
        };
        if !owner.is_cancelled() {
            return Some(FlightScanOutcome::Live);
        }
        let mut state = flight.0.lock().expect("backfill flight poisoned");
        if state.cancelled_prefix == index {
            state.cancelled_prefix = index + 1;
        }
        if state.finished.is_some() {
            return Some(FlightScanOutcome::Finished);
        }
        if state.flight_cancelled {
            return Some(FlightScanOutcome::AlreadyCancelled(
                state.flight_cancellation.clone(),
            ));
        }
        if state.cancelled_prefix == state.caller_build_tokens.len() {
            state.flight_cancelled = true;
            return Some(FlightScanOutcome::ClaimedCancel(flight_cancellation));
        }
    }
}

pub(super) fn sync<T: FlightOutcome>(flight: &Flight<T>) {
    let Some(outcome) = advance_cancelled_prefix(flight) else {
        return;
    };
    finish_cancel_outcome::<T>(outcome);
    flight.1.notify_all();
}
pub(super) fn join<T: FlightOutcome>(flight: &Arc<Flight<T>>, build: &CancellationToken) -> bool {
    let weak = Arc::downgrade(flight);
    let wake = build.register_cancel_wake(move || {
        if let Some(flight) = weak.upgrade() {
            sync(&flight);
        }
    });
    loop {
        let Some(outcome) = advance_cancelled_prefix(flight) else {
            return false;
        };
        let was_empty = match outcome {
            FlightScanOutcome::Empty => true,
            FlightScanOutcome::Live => false,
            other => {
                drop(wake);
                finish_cancel_outcome::<T>(other);
                flight.1.notify_all();
                return false;
            }
        };
        let mut state = flight.0.lock().expect("backfill flight poisoned");
        if state.finished.is_some() || state.flight_cancelled {
            let cancel_token = state
                .flight_cancelled
                .then(|| state.flight_cancellation.clone());
            drop(state);
            drop(wake);
            if let Some(token) = cancel_token {
                token.cancel();
            }
            flight.1.notify_all();
            return false;
        }
        if was_empty && !state.caller_build_tokens.is_empty() {
            continue;
        }
        debug_assert!(was_empty || state.cancelled_prefix < state.caller_build_tokens.len());
        state.caller_build_tokens.push(CallerToken {
            build: build.clone(),
            wake: Some(wake),
        });
        return true;
    }
}
/// Run a flight's work on its own thread and finish the flight. A panic
/// finishes it too, so no caller waits forever, and [`wait`] raises that panic
/// again in every caller.
pub(super) fn run_to_finish<T: FlightOutcome>(
    flight: &Flight<T>,
    context: &str,
    work: impl FnOnce() -> Result<T, StoreError>,
) {
    complete(flight, catch_worker(context, work));
}
pub(super) fn finish<T: FlightOutcome>(flight: &Flight<T>, result: Result<T, StoreError>) {
    complete(flight, result.map_err(FlightFailure::Store));
}
fn complete<T: FlightOutcome>(flight: &Flight<T>, result: Result<T, FlightFailure>) {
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
/// Wait for the flight's outcome. If the flight panicked, this panics in the
/// caller with the same [`AttributedPanic`].
pub(super) fn wait<T: FlightOutcome>(
    flight: &Flight<T>,
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<T, StoreError> {
    loop {
        sync(flight);
        if build.is_cancelled() {
            return Ok(T::cancelled());
        }
        // Clone the result out first: a panic raised under the lock would
        // poison the flight for its other callers.
        let finished = flight
            .0
            .lock()
            .expect("backfill flight poisoned")
            .finished
            .clone();
        if let Some(result) = finished {
            return result.map_err(FlightFailure::into_store_error);
        }
        let wait_cancelled = wait.is_cancelled();
        if wait_cancelled && build.is_cancelled() {
            return Ok(T::cancelled());
        }
        let state = flight.0.lock().expect("backfill flight poisoned");
        // The flight can finish between the two checks. A caller whose wait
        // expired does not take a late result (#21436), but it takes a panic.
        if let Some(result) = &state.finished
            && (!wait_cancelled || matches!(result, Err(FlightFailure::Panicked(_))))
        {
            let result = result.clone();
            drop(state);
            return result.map_err(FlightFailure::into_store_error);
        }
        if wait_cancelled {
            return Ok(T::preparing(state.completed, state.total));
        }
        drop(
            flight
                .1
                .wait_timeout(state, WAIT_POLL)
                .expect("backfill flight poisoned")
                .0,
        );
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
    cleared && !cancellation.is_cancelled()
}

/// The retried language ensure starts a fresh pipeline; the old progress must
/// not survive as though the retry had already completed part of the work.
pub(super) fn restart_progress<T: FlightOutcome>(flight: &Flight<T>) {
    flight.0.lock().expect("backfill flight poisoned").completed = 0;
}

/// Apply the hosted resident panic contract, then keep the panic for the
/// flight's callers.
pub(super) fn handle_worker_panic(
    context: &str,
    payload: Box<dyn std::any::Any + Send>,
) -> AttributedPanic {
    let panic = AttributedPanic::from_payload(payload);
    if brokk_bifrost_core::hosted_resident::enabled() {
        let policy_id = panic.policy_id.as_deref().unwrap_or("");
        let message = panic.message_with_file();
        if brokk_bifrost_core::hosted_resident::claim_retirement() {
            eprintln!(
                "ERROR hosted-resident server retiring after a panic: context={context:?} policy_id={policy_id:?} message={message:?}"
            );
            brokk_bifrost_core::hosted_resident::exit_retired();
        }
        eprintln!(
            "ERROR additional panic while retiring: context={context:?} policy_id={policy_id:?} message={message:?}"
        );
    }
    panic
}

/// Run work whose panic must reach the flight's callers, on a thread that none
/// of them joins.
fn catch_worker<R>(
    context: &str,
    work: impl FnOnce() -> Result<R, StoreError>,
) -> Result<R, FlightFailure> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result.map_err(FlightFailure::Store),
        Err(payload) => Err(FlightFailure::Panicked(handle_worker_panic(
            context, payload,
        ))),
    }
}

/// Process-wide headroom for a publishing batch, an accumulating batch, and workers.
pub(super) const PENDING_PREPARED_BYTES_LIMIT: usize =
    PersistBatchTargets::PRODUCTION.max_payload_bytes * 4;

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
        loop {
            if stop.is_cancelled() {
                return None;
            }
            let mut current = self
                .current
                .lock()
                .expect("pending prepared bytes mutex poisoned");
            if *current == 0 || (*current).saturating_add(bytes) <= self.limit {
                *current = (*current).saturating_add(bytes);
                return Some(PendingPreparedBytesGuard {
                    gate: self,
                    bytes,
                    #[cfg(any(test, feature = "test-support"))]
                    tracker: None,
                });
            }
            drop(
                self.cvar
                    .wait_timeout(current, WAIT_POLL)
                    .expect("pending prepared bytes mutex poisoned")
                    .0,
            );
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
    P: Send + 'static,
    Worker: Fn(W, &CancellationToken) -> Result<L, StoreError> + Send + Sync + 'static,
    Size: Fn(&L) -> usize + Send + Sync + 'static,
    Accept: FnMut(L) -> Result<PipelineItem<P, T>, StoreError>,
    Publish: FnMut(Vec<P>, &CancellationToken) -> Result<Option<T>, StoreError> + Send,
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
    P: Send + 'static,
    Worker: Fn(W, &CancellationToken) -> Result<L, StoreError> + Send + Sync + 'static,
    Size: Fn(&L) -> usize + Send + Sync + 'static,
    Accept: FnMut(L) -> Result<PipelineItem<P, T>, StoreError>,
    Publish: FnMut(Vec<P>, &CancellationToken) -> Result<Option<T>, StoreError> + Send,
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
    let pipeline_stop = cancel.child();
    let width = pool.current_num_threads().max(1);
    let context = CarriedContext::current();
    let worker = Arc::new(worker);
    let size = Arc::new(size);
    enum PipelineEvent<L, T> {
        Worker(Result<L, FlightFailure>, PendingPreparedBytesGuard),
        Published(Result<Option<T>, FlightFailure>),
    }
    let (tx, rx) = mpsc::channel::<PipelineEvent<L, T>>();
    let mut pending = Vec::new();
    let mut guards = Vec::new();
    let mut rows = 0usize;
    let mut bytes = 0usize;
    let mut completed = 0usize;
    let mut in_flight = 0usize;
    let mut writer_busy = false;
    let mut next = None;
    let spawn = |item, mut guard: PendingPreparedBytesGuard| {
        guard.track(&tracker);
        let worker = worker.clone();
        let size = size.clone();
        let context = context.clone();
        let stop = pipeline_stop.clone();
        let tx = tx.clone();
        pool.spawn(move || {
            let result = catch_worker(phase, || {
                context.run(|| {
                    let _attribution = ReadAttribution::for_build_phase().install();
                    worker(item, &stop)
                })
            });
            guard.update(result.as_ref().map_or(0, |result| size(result)));
            drop(tx.send(PipelineEvent::Worker(result, guard)));
        });
    };
    std::thread::scope(|scope| {
        let (pub_tx, pub_rx) = mpsc::channel::<(Vec<P>, Vec<PendingPreparedBytesGuard>, usize)>();
        let publisher_context = context.clone();
        let publisher_cancel = pipeline_stop.clone();
        let publisher_tx = tx.clone();
        scope.spawn(move || {
            publisher_context.run(|| {
                let _attribution = ReadAttribution::for_build_phase().install();
                while let Ok((batch, batch_guards, batch_completed)) = pub_rx.recv() {
                    let outcome = if publisher_cancel.is_cancelled() {
                        Ok(Some(T::cancelled()))
                    } else {
                        catch_worker(phase, || publish(batch, &publisher_cancel))
                    };
                    drop(batch_guards);
                    if matches!(outcome, Ok(None)) {
                        flight.0.lock().expect("backfill flight poisoned").completed +=
                            batch_completed;
                    }
                    if publisher_tx
                        .send(PipelineEvent::Published(outcome))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        });
        let result = (|| -> Result<Option<T>, FlightFailure> {
            loop {
                sync(flight);
                if cancel.is_cancelled() {
                    return Ok(Some(T::cancelled()));
                }
                while let Some(event) = next.take().or_else(|| rx.try_recv().ok()) {
                    match event {
                        PipelineEvent::Worker(result, guard) => {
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
                        }
                        PipelineEvent::Published(outcome) => {
                            writer_busy = false;
                            if let Some(outcome) = outcome? {
                                return Ok(Some(outcome));
                            }
                        }
                    }
                }
                let full = pending.len() >= limits.max_blobs
                    || rows >= limits.max_rows
                    || bytes >= limits.max_payload_bytes;
                let mut budget_blocked = false;
                if !full {
                    while !work.is_empty() && in_flight < width {
                        let Some(guard) = gate.try_acquire(work.front().unwrap().1) else {
                            budget_blocked = true;
                            break;
                        };
                        spawn(work.pop_front().unwrap().0, guard);
                        in_flight += 1;
                    }
                }
                if !writer_busy && !pending.is_empty() && (full || in_flight == 0 || budget_blocked)
                {
                    sync(flight);
                    if cancel.is_cancelled() {
                        return Ok(Some(T::cancelled()));
                    }
                    pub_tx
                        .send((
                            std::mem::take(&mut pending),
                            std::mem::take(&mut guards),
                            std::mem::take(&mut completed),
                        ))
                        .expect("backfill publisher exited unexpectedly");
                    writer_busy = true;
                    rows = 0;
                    bytes = 0;
                    continue;
                }
                if work.is_empty() && in_flight == 0 && !writer_busy {
                    flight.0.lock().expect("backfill flight poisoned").completed += completed;
                    break;
                }
                if in_flight > 0 || writer_busy {
                    match rx.recv_timeout(WAIT_POLL) {
                        Ok(event) => next = Some(event),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            unreachable!("sender retained")
                        }
                    }
                } else {
                    let Some(guard) = gate.acquire(work.front().unwrap().1, &pipeline_stop) else {
                        return Ok(Some(T::cancelled()));
                    };
                    spawn(work.pop_front().unwrap().0, guard);
                    in_flight += 1;
                }
            }
            Ok(None)
        })();
        pipeline_stop.cancel();
        drop(pending);
        drop(guards);
        drop(pub_tx);
        // Work that already started can still panic after another failure or a
        // cancellation ended the loop. Wait for it, because that panic is the
        // more serious outcome. Every sender reports exactly once.
        let mut panicked = None;
        while in_flight > 0 || writer_busy {
            let event = next
                .take()
                .unwrap_or_else(|| rx.recv().expect("sender retained"));
            let failure = match event {
                PipelineEvent::Worker(result, _guard) => {
                    in_flight -= 1;
                    result.err()
                }
                PipelineEvent::Published(outcome) => {
                    writer_busy = false;
                    outcome.err()
                }
            };
            if let Some(FlightFailure::Panicked(panic)) = failure {
                panicked.get_or_insert(panic);
            }
        }
        // A panicked worker continues its panic here, on the flight thread.
        match (result, panicked) {
            (Err(FlightFailure::Panicked(panic)), _) | (_, Some(panic)) => {
                resume_unwind(Box::new(panic))
            }
            (result, None) => result.map_err(FlightFailure::into_store_error),
        }
    })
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
    fn backfill_workers_overlap_publisher_and_cancel_joins_without_reservations() {
        static GATE: PendingBytesGate = PendingBytesGate::new(4096);
        let flight = new_flight::<Outcome>(2);
        let cancel = flight.0.lock().unwrap().flight_cancellation.clone();
        let reserved = Arc::new(AtomicUsize::new(0));
        let tracker = ReservationTracker {
            bytes: Some(reserved.clone()),
        };
        let (publisher_started_tx, publisher_started_rx) = mpsc::channel();
        let (publisher_release_tx, publisher_release_rx) = mpsc::channel();
        let (worker_release_tx, worker_release_rx) = mpsc::channel();
        let worker_release_rx = Arc::new(Mutex::new(worker_release_rx));
        let (worker_done_tx, worker_done_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let runner = std::thread::spawn(move || {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap();
            let limits = PersistBatchTargets {
                max_blobs: 1,
                ..PersistBatchTargets::PRODUCTION
            };
            let result = run_bounded_pipeline_on_pool(
                &pool,
                &GATE,
                &flight,
                [(0, 1024), (1, 1024)].into(),
                limits,
                "overlap test",
                tracker,
                move |item, _| {
                    if item == 1 {
                        worker_release_rx.lock().unwrap().recv().unwrap();
                    }
                    Ok(item)
                },
                |_| 1024,
                move |item| {
                    if item == 1 {
                        worker_done_tx.send(()).unwrap();
                    }
                    Ok(PipelineItem::Prepared(item, 1, 1024))
                },
                move |_, _| {
                    publisher_started_tx.send(()).unwrap();
                    publisher_release_rx.recv().unwrap();
                    Ok(None)
                },
            );
            finished_tx.send(()).unwrap();
            result
        });
        publisher_started_rx
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
        worker_release_tx.send(()).unwrap();
        worker_done_rx
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
        cancel.cancel();
        assert!(
            finished_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "cancellation must join the blocked publisher"
        );
        publisher_release_tx.send(()).unwrap();
        assert!(runner.join().unwrap().unwrap().is_some());
        assert_eq!(reserved.load(Ordering::SeqCst), 0);
        assert_eq!(*GATE.current.lock().unwrap(), 0);
    }

    #[test]
    fn backfill_publisher_error_releases_reservations() {
        static GATE: PendingBytesGate = PendingBytesGate::new(4096);
        let flight = new_flight::<Outcome>(1);
        let reserved = Arc::new(AtomicUsize::new(0));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let result = run_bounded_pipeline_on_pool(
            &pool,
            &GATE,
            &flight,
            [(0, 1024)].into(),
            PersistBatchTargets::PRODUCTION,
            "publisher error test",
            ReservationTracker {
                bytes: Some(reserved.clone()),
            },
            |item, _| Ok(item),
            |_| 1024,
            |item| Ok(PipelineItem::Prepared(item, 1, 1024)),
            |_, _| Err(StoreError::new("publisher error test")),
        );
        assert!(result.is_err());
        assert_eq!(reserved.load(Ordering::SeqCst), 0);
        assert_eq!(*GATE.current.lock().unwrap(), 0);
    }

    #[test]
    fn worker_error_cancels_and_joins_publisher() {
        static GATE: PendingBytesGate = PendingBytesGate::new(4096);
        let flight = new_flight::<Outcome>(2);
        let reserved = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = cancelled.clone();
        let (publisher_started, worker_wait) = mpsc::channel();
        let worker_wait = Arc::new(Mutex::new(worker_wait));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let limits = PersistBatchTargets {
            max_blobs: 1,
            ..PersistBatchTargets::PRODUCTION
        };
        let result = run_bounded_pipeline_on_pool(
            &pool,
            &GATE,
            &flight,
            [(0, 1024), (1, 1024)].into(),
            limits,
            "worker error test",
            ReservationTracker {
                bytes: Some(reserved.clone()),
            },
            move |item, _| {
                if item == 1 {
                    worker_wait.lock().unwrap().recv().unwrap();
                    Err(StoreError::new("worker error sentinel"))
                } else {
                    Ok(item)
                }
            },
            |_| 1024,
            |item| Ok(PipelineItem::Prepared(item, 1, 1024)),
            move |_, cancel| {
                publisher_started.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while !cancel.is_cancelled() && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(2));
                }
                observed.store(cancel.is_cancelled(), Ordering::SeqCst);
                Ok(None)
            },
        );
        assert!(
            format!("{:?}", result.expect_err("worker error")).contains("worker error sentinel")
        );
        assert!(
            cancelled.load(Ordering::SeqCst),
            "publisher was not cancelled"
        );
        assert_eq!(reserved.load(Ordering::SeqCst), 0);
        assert_eq!(*GATE.current.lock().unwrap(), 0);
    }

    #[test]
    fn a_panic_after_a_store_error_still_reaches_the_flight_thread() {
        static GATE: PendingBytesGate = PendingBytesGate::new(4096);
        let flight = new_flight::<Outcome>(2);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        let panicking_started = Arc::new(std::sync::Barrier::new(2));
        let payload = catch_unwind(AssertUnwindSafe(|| {
            run_bounded_pipeline_on_pool::<_, _, usize, usize, _, _, _, _>(
                &pool,
                &GATE,
                &flight,
                [(0, 1024), (1, 1024)].into(),
                PersistBatchTargets::PRODUCTION,
                "late panic test",
                ReservationTracker::default(),
                move |item, stop| {
                    panicking_started.wait();
                    if item == 0 {
                        return Err(StoreError::new("worker error sentinel"));
                    }
                    // The stop proves that the error already ended the loop.
                    let deadline = std::time::Instant::now() + Duration::from_secs(30);
                    while !stop.is_cancelled() && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    assert!(stop.is_cancelled(), "the error must stop this worker");
                    panic!("late panic");
                },
                |_| 1024,
                |item| Ok(PipelineItem::Prepared(item, 1, 1024)),
                |_, _| Ok(None),
            )
        }))
        .expect_err("the panic must win over the store error");
        assert_eq!(AttributedPanic::from_payload(payload).message, "late panic");
        assert_eq!(*GATE.current.lock().unwrap(), 0);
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

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: backfill_flight::sync held flight mutex across is_cancelled() on an expired deadline, re-entering sync via cancel wake"
    )]
    fn sync_does_not_deadlock_on_expired_caller_deadline_and_preserves_live_owner() {
        static CANCELS: AtomicUsize = AtomicUsize::new(0);
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestOutcome {
            Cancelled,
            Preparing(usize, usize),
        }
        impl FlightOutcome for TestOutcome {
            fn cancelled() -> Self {
                Self::Cancelled
            }
            fn preparing(completed: usize, total: usize) -> Self {
                Self::Preparing(completed, total)
            }
            fn on_cancel() {
                CANCELS.fetch_add(1, Ordering::SeqCst);
            }
        }

        // Case 1: sole owner with an expired hard deadline (unobserved until sync).
        // Also register a wake on flight_cancellation that locks flight.0 to prove
        // sync drops flight.0 before calling flight_cancellation.cancel().
        let flight = new_flight::<TestOutcome>(1);
        let expired = CancellationToken::default().with_timeout(Duration::ZERO);
        assert!(join(&flight, &expired));
        let flight_cancel = flight.0.lock().unwrap().flight_cancellation.clone();
        let wake_flight = Arc::clone(&flight);
        let (wake_tx, wake_rx) = mpsc::channel();
        let _flight_wake = flight_cancel.register_cancel_wake(move || {
            let _guard = wake_flight.0.lock().unwrap();
            wake_tx.send(()).unwrap();
        });
        let before = CANCELS.load(Ordering::SeqCst);
        let worker_flight = Arc::clone(&flight);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            sync(&worker_flight);
            let _ = done_tx.send(());
        });
        assert!(
            done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "sync deadlocked observing an expired caller deadline"
        );
        assert!(
            wake_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "flight_cancellation wake did not run without deadlocking on flight mutex"
        );
        assert!(flight_cancel.is_cancelled());
        assert_eq!(CANCELS.load(Ordering::SeqCst) - before, 1);

        // Case 2: first caller expires while a second caller remains live.
        // sync must neither deadlock nor cancel the flight.
        let shared = new_flight::<TestOutcome>(1);
        let expiring = CancellationToken::timeout_after_checks_for_test(2);
        let live = CancellationToken::new();
        assert!(join(&shared, &expiring));
        assert!(join(&shared, &live));
        let shared_cancel = shared.0.lock().unwrap().flight_cancellation.clone();
        let before_shared = CANCELS.load(Ordering::SeqCst);
        let worker_shared = Arc::clone(&shared);
        let (shared_tx, shared_rx) = mpsc::channel();
        std::thread::spawn(move || {
            sync(&worker_shared);
            let _ = shared_tx.send(());
        });
        assert!(
            shared_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "sync deadlocked with one expired owner and one live owner"
        );
        assert!(
            !shared_cancel.is_cancelled(),
            "live second owner must preserve the flight"
        );
        assert_eq!(CANCELS.load(Ordering::SeqCst), before_shared);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: backfill_flight::join held flight mutex across existing caller is_cancelled() on an expired deadline, re-entering sync via cancel wake"
    )]
    fn join_does_not_deadlock_on_expired_existing_caller_deadline() {
        static CANCELS: AtomicUsize = AtomicUsize::new(0);
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestOutcome {
            Cancelled,
            Preparing(usize, usize),
        }
        impl FlightOutcome for TestOutcome {
            fn cancelled() -> Self {
                Self::Cancelled
            }
            fn preparing(completed: usize, total: usize) -> Self {
                Self::Preparing(completed, total)
            }
            fn on_cancel() {
                CANCELS.fetch_add(1, Ordering::SeqCst);
            }
        }

        let flight = new_flight::<TestOutcome>(1);
        let expired = CancellationToken::default().with_timeout(Duration::ZERO);
        assert!(join(&flight, &expired));
        let flight_cancel = flight.0.lock().unwrap().flight_cancellation.clone();
        let before = CANCELS.load(Ordering::SeqCst);
        let worker_flight = Arc::clone(&flight);
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let joined = join(&worker_flight, &CancellationToken::new());
            let _ = done_tx.send(joined);
        });
        let joined = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("join deadlocked observing an expired existing caller deadline");
        assert!(
            !joined,
            "new caller must not coalesce onto a flight whose owners all expired"
        );
        assert!(flight_cancel.is_cancelled());
        assert_eq!(CANCELS.load(Ordering::SeqCst) - before, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: backfill_flight::wait held flight mutex across wait.is_cancelled(), deadlocking when wait shares an expiring build token"
    )]
    fn wait_does_not_deadlock_when_shared_wait_token_expires() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestOutcome {
            Cancelled,
            Preparing(usize, usize),
        }
        impl FlightOutcome for TestOutcome {
            fn cancelled() -> Self {
                Self::Cancelled
            }
            fn preparing(completed: usize, total: usize) -> Self {
                Self::Preparing(completed, total)
            }
        }

        let flight = new_flight::<TestOutcome>(1);
        // Check 1: sync() -> false; Check 2: build.is_cancelled() -> false;
        // Check 3: wait.is_cancelled() -> fires timeout -> cancel() -> sync().
        let token = CancellationToken::timeout_after_checks_for_test(3);
        assert!(join(&flight, &token));
        let worker_flight = Arc::clone(&flight);
        let worker_token = token.clone();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = wait(&worker_flight, &worker_token, &worker_token);
            let _ = done_tx.send(outcome);
        });
        let outcome = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("wait deadlocked observing an expired shared wait/build token")
            .expect("wait must not error");
        assert_eq!(outcome, TestOutcome::Cancelled);
        assert!(flight.0.lock().unwrap().flight_cancellation.is_cancelled());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: scanning many unobserved expired owners recursively re-entered sync via each wake, growing stack depth O(N) and allocations O(N^2)"
    )]
    fn sync_and_join_scan_many_expired_owners_without_recursion() {
        static SYNC_CANCELS: AtomicUsize = AtomicUsize::new(0);
        static JOIN_CANCELS: AtomicUsize = AtomicUsize::new(0);
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct SyncOutcome;
        impl FlightOutcome for SyncOutcome {
            fn cancelled() -> Self {
                Self
            }
            fn preparing(_: usize, _: usize) -> Self {
                Self
            }
            fn on_cancel() {
                SYNC_CANCELS.fetch_add(1, Ordering::SeqCst);
            }
        }
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct JoinOutcome;
        impl FlightOutcome for JoinOutcome {
            fn cancelled() -> Self {
                Self
            }
            fn preparing(_: usize, _: usize) -> Self {
                Self
            }
            fn on_cancel() {
                JOIN_CANCELS.fetch_add(1, Ordering::SeqCst);
            }
        }

        const EXPIRED_OWNERS: usize = 2_000;

        // 1. Live head owner hides 2,000 expired owners behind it; once the
        // head owner cancels, sync runs on a small 512 KiB stack (2,000 nested
        // sync frames would overflow the stack) and must cancel once.
        let flight = new_flight::<SyncOutcome>(1);
        let head = CancellationToken::new();
        assert!(join(&flight, &head));
        let tail_wakes = Arc::new(AtomicUsize::new(0));
        let mut tail_wake_guard = None;
        for index in 0..EXPIRED_OWNERS {
            let expired = CancellationToken::default().with_timeout(Duration::ZERO);
            if index == 0 {
                let wakes = Arc::clone(&tail_wakes);
                tail_wake_guard = Some(expired.register_cancel_wake(move || {
                    wakes.fetch_add(1, Ordering::SeqCst);
                }));
            }
            assert!(join(&flight, &expired));
        }
        assert_eq!(
            tail_wakes.load(Ordering::SeqCst),
            0,
            "joining behind a live head owner must short-circuit without polling later owners"
        );
        assert_eq!(flight.0.lock().unwrap().cancelled_prefix, 0);
        let flight_cancel = flight.0.lock().unwrap().flight_cancellation.clone();
        let before_sync = SYNC_CANCELS.load(Ordering::SeqCst);
        let (sync_tx, sync_rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("backfill-sync-small-stack".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                head.cancel();
                let _ = sync_tx.send(());
            })
            .unwrap();
        assert!(
            sync_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "sync across 2,000 expired owners timed out or deadlocked"
        );
        assert_eq!(tail_wakes.load(Ordering::SeqCst), 1);
        drop(tail_wake_guard);
        assert!(flight_cancel.is_cancelled());
        assert_eq!(SYNC_CANCELS.load(Ordering::SeqCst) - before_sync, 1);

        // 2. Same setup triggered via join() after the head owner's deadline
        // expires unobserved (with 2,000 expired owners queued behind it).
        let join_flight = new_flight::<JoinOutcome>(1);
        let join_head = CancellationToken::timeout_after_checks_for_test(EXPIRED_OWNERS + 1);
        assert!(join(&join_flight, &join_head));
        for _ in 0..EXPIRED_OWNERS {
            let expired = CancellationToken::default().with_timeout(Duration::ZERO);
            assert!(join(&join_flight, &expired));
        }
        let join_cancel = join_flight.0.lock().unwrap().flight_cancellation.clone();
        let before_join = JOIN_CANCELS.load(Ordering::SeqCst);
        let worker_flight = Arc::clone(&join_flight);
        let (join_tx, join_rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("backfill-join-small-stack".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let joined = join(&worker_flight, &CancellationToken::new());
                let _ = join_tx.send(joined);
            })
            .unwrap();
        let joined = join_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("join across 2,000 expired owners timed out or deadlocked");
        assert!(!joined);
        assert!(join_cancel.is_cancelled());
        assert_eq!(JOIN_CANCELS.load(Ordering::SeqCst) - before_join, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: backfill_flight::wait polled wait.is_cancelled() before returning a finished flight, recording a timeout on a completed result"
    )]
    fn wait_returns_finished_flight_without_polling_expired_wait_deadline() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestOutcome {
            Ready,
            Cancelled,
            Preparing(usize, usize),
        }
        impl FlightOutcome for TestOutcome {
            fn cancelled() -> Self {
                Self::Cancelled
            }
            fn preparing(completed: usize, total: usize) -> Self {
                Self::Preparing(completed, total)
            }
        }

        let flight = new_flight::<TestOutcome>(1);
        let build = CancellationToken::new();
        assert!(join(&flight, &build));
        finish(&flight, Ok(TestOutcome::Ready));

        let expired_wait = CancellationToken::default().with_timeout(Duration::ZERO);
        let outcome = wait(&flight, &build, &expired_wait).unwrap();
        assert_eq!(outcome, TestOutcome::Ready);
        assert!(
            !expired_wait.cancellation_acknowledged(),
            "finished flight must not poll or acknowledge an expired wait deadline"
        );
        assert!(
            !expired_wait.is_timed_out(),
            "finished flight must not record a timeout on the wait token"
        );

        // A cancelled build token still takes precedence over a stored result.
        let cancelled_build = CancellationToken::new();
        cancelled_build.cancel();
        let cancelled_outcome = wait(&flight, &cancelled_build, &CancellationToken::new()).unwrap();
        assert_eq!(cancelled_outcome, TestOutcome::Cancelled);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21436: backfill_flight::wait returned a finished result after observing a wait timeout during the unlocked poll"
    )]
    fn wait_returns_preparing_when_flight_finishes_during_observed_wait_timeout() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum TestOutcome {
            Ready,
            Cancelled,
            Preparing(usize, usize),
        }
        impl FlightOutcome for TestOutcome {
            fn cancelled() -> Self {
                Self::Cancelled
            }
            fn preparing(completed: usize, total: usize) -> Self {
                Self::Preparing(completed, total)
            }
        }

        let flight = new_flight::<TestOutcome>(2);
        let build = CancellationToken::new();
        assert!(join(&flight, &build));

        // Deterministic interleaving: flight is unfinished at the first check,
        // then completes synchronously during the unlocked wait.is_cancelled()
        // timeout observation before the second lock acquisition.
        let expired_wait = CancellationToken::default().with_timeout(Duration::ZERO);
        let wake_flight = Arc::clone(&flight);
        let _wake_guard = expired_wait.register_cancel_wake(move || {
            finish(&wake_flight, Ok(TestOutcome::Ready));
        });

        let outcome = wait(&flight, &build, &expired_wait).unwrap();
        assert_eq!(outcome, TestOutcome::Preparing(0, 2));
        assert!(expired_wait.is_timed_out());
        assert!(expired_wait.cancellation_acknowledged());
        assert!(
            matches!(
                flight.0.lock().unwrap().finished,
                Some(Ok(TestOutcome::Ready))
            ),
            "flight must have finished during the unlocked wait poll"
        );
    }

    #[test]
    fn a_panic_during_an_observed_wait_timeout_reaches_every_caller() {
        let flight = new_flight::<Outcome>(1);
        let build = CancellationToken::new();
        assert!(join(&flight, &build));
        let expired_wait = CancellationToken::default().with_timeout(Duration::ZERO);
        let wake_flight = Arc::clone(&flight);
        let _wake_guard = expired_wait.register_cancel_wake(move || {
            run_to_finish(&wake_flight, "wait test", || panic!("flight panic"));
        });

        // The first caller's expired wait is what runs the flight. The second
        // proves that raising the panic did not poison the flight.
        for caller in 0..2 {
            let payload = catch_unwind(AssertUnwindSafe(|| wait(&flight, &build, &expired_wait)))
                .expect_err("the flight's panic must reach the caller");
            assert_eq!(
                AttributedPanic::from_payload(payload).message,
                "flight panic",
                "caller {caller}"
            );
        }
    }
}
