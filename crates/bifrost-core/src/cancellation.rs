#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use std::time::Instant;

#[doc(hidden)]
#[track_caller]
pub fn optional_is_cancelled(cancellation: Option<&CancellationToken>) -> bool {
    cancellation.is_some_and(|token| token.is_cancelled())
}

/// Return whether cancellation is observed at this 256-unit polling checkpoint.
#[doc(hidden)]
#[track_caller]
pub fn is_cancelled_at_checkpoint(cancellation: Option<&CancellationToken>, index: usize) -> bool {
    index.is_multiple_of(256) && optional_is_cancelled(cancellation)
}

#[cfg(test)]
thread_local! {
    /// Runs where a concurrent host could act after a check returned and
    /// before its caller used the answer. Lets a test force that interleaving.
    static AFTER_CHECK_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_check_hook_for_test() {
    AFTER_CHECK_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            hook();
        }
    });
}

/// Cloneable cooperative-cancellation flag for bounded in-process work.
///
/// Cancellation is advisory: callers set the shared flag and long-running
/// loops stop at explicit checkpoints. The token does not forcibly terminate
/// threads or encode a domain-specific error.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    cancel_wakes: Arc<Mutex<Vec<Weak<CancellationWake>>>>,
    observed: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    deadline: Option<Instant>,
    soft_deadline: Option<Instant>,
    /// Reads as cancelled, on this token's own flag, once a parent's soft
    /// deadline has passed. See [`CancellationToken::child_stopping_at_soft_deadline`].
    soft_deadline_stops: bool,
    parent: Option<Arc<CancellationToken>>,
    additional_parent: Option<Arc<CancellationToken>>,
    /// What the work under this token is doing right now. See
    /// [`CancellationToken::enter_phase`].
    phase: Arc<Mutex<Option<String>>>,
    /// The phase that was current when this token's deadline was first
    /// observed. Work that stops on its deadline unwinds its phase guards
    /// before the host reads the phase, so the host needs the phase the
    /// deadline interrupted, not the one restored afterwards (#13577).
    timeout_phase: Arc<Mutex<Option<String>>>,
    /// Where each phase change is published as it happens, for a host that
    /// reports the request's progress while it runs. See
    /// [`CancellationToken::with_phase_sink`].
    phase_sink: Option<PhaseSink>,
    /// Where a finished part of the request's result is published before the
    /// whole result is ready. See [`CancellationToken::with_result_sink`].
    result_sink: Option<ResultSink>,
    #[cfg(any(test, feature = "test-support"))]
    cancel_after_checks: Option<Arc<AtomicUsize>>,
    #[cfg(any(test, feature = "test-support"))]
    cancel_after_checks_tripped: Arc<AtomicBool>,
    #[cfg(any(test, feature = "test-support"))]
    timeout_after_checks: Option<Arc<AtomicUsize>>,
    #[cfg(any(test, feature = "test-support"))]
    soft_deadline_after_checks: Option<Arc<AtomicUsize>>,
}

struct CancellationWake(Arc<dyn Fn() + Send + Sync>);
impl std::fmt::Debug for CancellationWake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CancellationWake")
    }
}

/// Scoped explicit-cancellation notification. Dropping it unregisters from
/// every existing parent signal; it never changes cancellation propagation.
#[must_use]
pub struct CancellationWakeRegistration {
    wake: Arc<CancellationWake>,
    signals: Vec<Arc<Mutex<Vec<Weak<CancellationWake>>>>>,
}
impl Drop for CancellationWakeRegistration {
    fn drop(&mut self) {
        for signal in &self.signals {
            signal
                .lock()
                .expect("cancellation wake mutex poisoned")
                .retain(|entry| {
                    entry
                        .upgrade()
                        .is_some_and(|wake| !Arc::ptr_eq(&wake, &self.wake))
                });
        }
    }
}

/// Restores the phase that was current when it was entered.
///
/// Returned by [`CancellationToken::enter_phase`]; see it for what the phase
/// is for.
#[must_use = "the phase ends when this guard is dropped"]
pub struct PhaseGuard {
    phase: Arc<Mutex<Option<String>>>,
    previous: Option<String>,
    sink: Option<PhaseSink>,
}

impl PhaseGuard {
    /// Describe this guard's phase anew, for a wait whose description changes
    /// as it goes on, such as its elapsed time. A host reads the phase when the
    /// request's budget runs out, so a description fixed at entry would report
    /// how long the wait had lasted then, not how long it lasted.
    ///
    /// Call it only while this guard's phase is the current one, that is, with
    /// no phase entered inside it still open.
    pub fn update(&self, phase: impl Into<String>) {
        let phase = phase.into();
        if let Some(sink) = &self.sink {
            sink.publish(&phase);
        }
        *self.phase.lock().expect("cancellation phase lock poisoned") = Some(phase);
    }
}

impl Drop for PhaseGuard {
    fn drop(&mut self) {
        let restored = self.previous.take();
        // The outer phase is current again, so a host reporting this request's
        // phases has to hear it. There is nothing to report when the work goes
        // back to having no phase at all: the request is between phases, not in
        // a new one.
        if let (Some(sink), Some(restored)) = (&self.sink, &restored) {
            sink.publish(restored);
        }
        *self.phase.lock().expect("cancellation phase lock poisoned") = restored;
    }
}

/// Delivers each phase a token enters to the host that owns the request.
///
/// A callback rather than a channel, so the core crate stays independent of the
/// host's async runtime: the MCP host installs a sink that hands the phase to
/// its own task, which turns it into a progress notification (issue #3170).
#[derive(Clone)]
struct PhaseSink(Arc<dyn Fn(&str) + Send + Sync>);

impl PhaseSink {
    fn publish(&self, phase: &str) {
        (self.0)(phase);
    }
}

/// Delivers a finished part of a request's result to the host that owns the
/// request, such as one policy's run while the rest of its batch still runs
/// (#7557). Like [`PhaseSink`], a callback keeps this crate independent of the
/// host's runtime.
#[derive(Clone)]
struct ResultSink(Arc<PublishResult>);

type PublishResult = dyn Fn(&str, serde_json::Value) + Send + Sync;

impl std::fmt::Debug for ResultSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResultSink")
    }
}

impl std::fmt::Debug for PhaseSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PhaseSink")
    }
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        let wakes = {
            let mut registered = self
                .cancel_wakes
                .lock()
                .expect("cancellation wake mutex poisoned");
            let wakes = registered
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>();
            registered.retain(|wake| wake.strong_count() != 0);
            wakes
        };
        // Subscribers may take their own condition mutex. Never invoke one
        // while holding the token's registry (including during parent cancel).
        for wake in wakes {
            (wake.0)();
        }
    }

    /// Register before checking cancellation and a condition under its mutex.
    /// The callback must serialize notification on that same condition mutex.
    /// Hard deadlines remain the waiter's one deadline, not a timer here.
    pub fn register_cancel_wake(
        &self,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> CancellationWakeRegistration {
        let wake = Arc::new(CancellationWake(Arc::new(wake)));
        let mut signals = Vec::<Arc<Mutex<Vec<Weak<CancellationWake>>>>>::new();
        let mut pending = vec![self];
        while let Some(token) = pending.pop() {
            if !signals
                .iter()
                .any(|signal| Arc::ptr_eq(signal, &token.cancel_wakes))
            {
                token
                    .cancel_wakes
                    .lock()
                    .expect("cancellation wake mutex poisoned")
                    .push(Arc::downgrade(&wake));
                signals.push(Arc::clone(&token.cancel_wakes));
                if let Some(parent) = &token.parent {
                    pending.push(parent);
                }
                if let Some(parent) = &token.additional_parent {
                    pending.push(parent);
                }
            }
        }
        CancellationWakeRegistration { wake, signals }
    }

    /// Whether work has acknowledged this token's own cancellation by
    /// observing it, directly or through a descendant. Cancelling a token alone
    /// does not count as observing it, and neither does a descendant stopping
    /// on its own deadline or local cancellation while this token was still
    /// live. Distinct from [`Self::cancellation_observed`], which reports
    /// whether a signal is present without saying that work saw it.
    pub fn cancellation_acknowledged(&self) -> bool {
        self.observed.load(Ordering::Acquire)
    }

    /// Exercise host delivery after the service's last cancellation check.
    /// Read the explicit flag directly so the rendezvous does not acknowledge
    /// cancellation on behalf of work that already finished.
    #[cfg(all(unix, feature = "test-support"))]
    #[doc(hidden)]
    pub fn signal_after_work_for_test(&self) {
        if let Ok(signal) = std::env::var("BIFROST_TEST_QUERY_POLLED_AFTER_WORK") {
            let signal = match signal.as_str() {
                "SIGINT" => libc::SIGINT,
                "SIGTERM" => libc::SIGTERM,
                _ => panic!("invalid test signal"),
            };
            assert_eq!(unsafe { libc::raise(signal) }, 0);
            while !self.cancelled.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!self.cancellation_acknowledged());
        }
    }

    /// Identity shared by a token and its children, for isolating test probes.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn identity(&self) -> usize {
        let mut root = self;
        while let Some(parent) = &root.parent {
            root = parent;
        }
        Arc::as_ptr(&root.cancelled) as usize
    }

    /// Return a token with operation-local cancellation that still observes
    /// cancellation and deadlines from this token.
    #[doc(hidden)]
    pub fn child(&self) -> Self {
        Self {
            parent: Some(Arc::new(self.clone())),
            phase: Arc::clone(&self.phase),
            timeout_phase: Arc::clone(&self.timeout_phase),
            phase_sink: self.phase_sink.clone(),
            result_sink: self.result_sink.clone(),
            ..Self::default()
        }
    }

    /// A [`Self::child`] that also reads as cancelled once this token's soft
    /// deadline has passed, for optional work that must not outlive the soft
    /// budget. The stop is the child's own: it never cancels this token, never
    /// records a timeout or deadline phase on it, and a hard cancellation or
    /// deadline of this token still reaches the child.
    #[doc(hidden)]
    pub fn child_stopping_at_soft_deadline(&self) -> Self {
        Self {
            soft_deadline_stops: true,
            ..self.child()
        }
    }

    /// Observe both independent cancellation chains for one operation.
    pub fn combined_with(&self, other: &Self) -> Self {
        // Clones share a signal, but may carry different deadlines. Retain
        // both chains in that case; duplicate identical chains need only one
        // parent. The combined token still owns its local cancellation flag.
        let same_signal = Arc::ptr_eq(&self.cancelled, &other.cancelled)
            && self.deadline == other.deadline
            && self.soft_deadline == other.soft_deadline;
        Self {
            parent: Some(Arc::new(self.clone())),
            additional_parent: (!same_signal).then(|| Arc::new(other.clone())),
            ..Self::default()
        }
    }

    /// Observe both cancellation chains while reporting this operation's
    /// phases and partial results through the first token's observers.
    /// An identical cancellation chain needs no combined token.
    pub fn combined_with_observing_self(&self, other: &Self) -> Self {
        if Arc::ptr_eq(&self.cancelled, &other.cancelled)
            && self.deadline == other.deadline
            && self.soft_deadline == other.soft_deadline
        {
            return self.clone();
        }
        let mut combined = self.combined_with(other);
        combined.phase = Arc::clone(&self.phase);
        combined.timeout_phase = Arc::clone(&self.timeout_phase);
        combined.phase_sink = self.phase_sink.clone();
        combined.result_sink = self.result_sink.clone();
        combined
    }

    /// Record what this token's work is doing, until the guard is dropped.
    ///
    /// A budgeted host cancels the work it is waiting for and then has to say
    /// why the budget went. Without this it can only name the tool: every wait
    /// inside the request, however specific, was reported as "exhausted its
    /// 60s request budget" with nothing to distinguish a slow analysis from a
    /// thread parked on a file lock (issue #3170). The token is what already
    /// spans both ends -- the host holds it while the synchronous analyzer
    /// polls it -- so a long wait publishes its phase here and the host reads
    /// it back when the deadline fires.
    ///
    /// Phases nest: the guard restores the phase that was current when it was
    /// entered, so a request goes back to describing its tool when a wait
    /// inside it ends. Enter one only for work whose duration a person would
    /// want named; this is a diagnostic channel, not a trace.
    pub fn enter_phase(&self, phase: impl Into<String>) -> PhaseGuard {
        let phase = phase.into();
        // Published before it is recorded, so the string can then move into the
        // token instead of being cloned. Nothing observes the gap: the sink and
        // `phase()` are two views of one diagnostic, and publishing outside the
        // lock keeps a host's callback off the token's mutex.
        if let Some(sink) = &self.phase_sink {
            sink.publish(&phase);
        }
        let previous = self
            .phase
            .lock()
            .expect("cancellation phase lock poisoned")
            .replace(phase);
        PhaseGuard {
            phase: Arc::clone(&self.phase),
            previous,
            sink: self.phase_sink.clone(),
        }
    }

    /// Also deliver every phase entered under this token to `sink`, so a host
    /// can report what a request is doing while it runs instead of only when
    /// its budget expires.
    ///
    /// `sink` runs on whatever thread enters the phase, which is a synchronous
    /// analyzer thread, so it must not block: hand the phase to another task
    /// and return. Clones taken after this carry the sink, exactly as they
    /// carry the phase.
    pub fn with_phase_sink(mut self, sink: impl Fn(&str) + Send + Sync + 'static) -> Self {
        debug_assert!(
            self.phase_sink.is_none(),
            "a token reports its phases to one host, so a second sink would silence the first"
        );
        self.phase_sink = Some(PhaseSink(Arc::new(sink)));
        self
    }

    /// Also deliver every partial result published under this token to
    /// `sink`, as `(kind, value)`, so a host can hand a finished part of the
    /// result to its caller before the whole result is ready.
    ///
    /// `sink` runs on the analyzer thread that publishes, so it must not
    /// block, and it must not drop a value: unlike a phase, a partial result
    /// is not superseded by the next one. Clones and children carry it.
    pub fn with_result_sink(
        mut self,
        sink: impl Fn(&str, serde_json::Value) + Send + Sync + 'static,
    ) -> Self {
        debug_assert!(
            self.result_sink.is_none(),
            "a token reports its partial results to one host"
        );
        self.result_sink = Some(ResultSink(Arc::new(sink)));
        self
    }

    /// Whether a host listens for partial results, so work can skip building
    /// one nobody receives.
    pub fn delivers_results(&self) -> bool {
        self.result_sink.is_some()
    }

    /// Publish one finished part of the request's result, of kind `kind`.
    /// Nothing happens when no host listens.
    pub fn publish_result(&self, kind: &str, value: serde_json::Value) {
        if let Some(sink) = &self.result_sink {
            (sink.0)(kind, value);
        }
    }

    /// The phase this token's work last entered, if any.
    pub fn phase(&self) -> Option<String> {
        self.phase
            .lock()
            .expect("cancellation phase lock poisoned")
            .clone()
    }

    /// The phase the work was in when this request's deadline stopped it.
    ///
    /// Once some part of the work has observed the deadline, this is the phase
    /// that was current at that moment, even after the work's phase guards
    /// have restored an outer phase. Before that, it is the current phase:
    /// a host whose own timer fired first reads the phase the work is still in.
    pub fn deadline_phase(&self) -> Option<String> {
        self.recorded_timeout_phase().or_else(|| self.phase())
    }

    fn recorded_timeout_phase(&self) -> Option<String> {
        // Snapshot this token's record and drop its guard before walking the
        // parents: `child()` shares both phase mutexes with its parent, so a
        // recursion that held this lock would relock the same mutex on this
        // thread and deadlock `deadline_phase()` (#16558).
        let own = self
            .timeout_phase
            .lock()
            .expect("cancellation timeout phase lock poisoned")
            .clone();
        own.or_else(|| {
            self.parent
                .as_ref()
                .and_then(|parent| parent.recorded_timeout_phase())
        })
        .or_else(|| {
            self.additional_parent
                .as_ref()
                .and_then(|parent| parent.recorded_timeout_phase())
        })
    }

    /// Mark this token as stopped by its deadline. The first observer also
    /// records the current phase, under the phase lock, so no phase guard can
    /// restore an outer phase between the deadline and the record.
    ///
    /// This is the only place that holds one of the token's phase locks while
    /// taking the other, and it always takes `phase` then `timeout_phase`.
    /// Nothing may hold `timeout_phase` while taking `phase` or a parent's
    /// lock, or a thread can hold what another waits for in the reverse order.
    fn record_timeout(&self) {
        if self.timed_out.swap(true, Ordering::AcqRel) {
            return;
        }
        let phase = self.phase.lock().expect("cancellation phase lock poisoned");
        self.timeout_phase
            .lock()
            .expect("cancellation timeout phase lock poisoned")
            .clone_from(&phase);
    }

    /// Return a child token that cancels itself after `duration` while still
    /// sharing explicit cancellation with the original token and its clones.
    #[doc(hidden)]
    pub fn with_timeout(mut self, duration: Duration) -> Self {
        let deadline = Instant::now() + duration;
        self.deadline = Some(
            self.deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
        self
    }

    /// Remaining hard time allowance at the sampling instant, including parents.
    /// This observes the grant without polling cancellation or recording a read.
    pub fn remaining_time(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut deadline = None::<Instant>;
        let mut pending = vec![self];
        while let Some(token) = pending.pop() {
            if let Some(value) = token.deadline {
                deadline = Some(deadline.map_or(value, |current| current.min(value)));
            }
            pending.extend(token.parent.as_deref());
            pending.extend(token.additional_parent.as_deref());
        }
        deadline.map(|deadline| deadline.saturating_duration_since(now))
    }

    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(
            self.deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
        self
    }

    /// Return a token that can report a non-cancelling soft deadline.
    ///
    /// A soft deadline lets a caller stop starting bounded units of work and
    /// return an explicitly incomplete result before the hard request deadline
    /// cancels the operation. It never changes [`Self::is_cancelled`] or
    /// [`Self::is_timed_out`]. Repeated calls keep the earliest deadline.
    pub fn with_soft_deadline(mut self, deadline: Instant) -> Self {
        self.soft_deadline = Some(
            self.soft_deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
        self
    }

    /// Whether this token or one of its parents has passed its soft deadline.
    ///
    /// Unlike a hard deadline, observing this value never cancels the token.
    #[track_caller]
    pub fn soft_deadline_passed(&self) -> bool {
        let passed = self.soft_deadline_passed_unrecorded();
        if passed {
            crate::analyzer::execution_census::note_stop_observed();
            crate::analyzer::carried_context::mark_observed("token");
        }
        passed
    }

    /// Check admission to an optional cache without recording a stop in the
    /// enclosing request. Work that actually stops uses soft_deadline_passed.
    #[doc(hidden)]
    pub fn soft_deadline_passed_unrecorded(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(remaining) = &self.soft_deadline_after_checks {
            let previous = remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_sub(1)
                })
                .unwrap_or(0);
            if previous <= 1 {
                return true;
            }
        }
        self.soft_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
            || self
                .parent
                .as_ref()
                .is_some_and(|parent| parent.soft_deadline_passed_unrecorded())
            || self
                .additional_parent
                .as_ref()
                .is_some_and(|parent| parent.soft_deadline_passed_unrecorded())
    }

    /// Whether cancellation was triggered by this token's wall-clock deadline.
    #[track_caller]
    pub fn is_timed_out(&self) -> bool {
        let timed_out = self.timed_out.load(Ordering::Acquire)
            || self
                .parent
                .as_ref()
                .is_some_and(|parent| parent.is_timed_out())
            || self
                .additional_parent
                .as_ref()
                .is_some_and(|parent| parent.is_timed_out());
        if timed_out {
            crate::analyzer::execution_census::note_stop_observed();
            crate::analyzer::carried_context::mark_observed("token");
        }
        timed_out
    }

    /// Side-effect-free cancellation/deadline observation for condition predicates.
    /// Poll [`Self::is_cancelled`] before taking a condition mutex: polling may
    /// advance test failpoints, record a timeout, or invoke cancellation wakers.
    /// This accessor only reads the existing signal and deadline, including parents.
    pub fn cancellation_observed(&self) -> bool {
        self.cancellation_observed_at(Instant::now())
    }

    fn cancellation_observed_at(&self, now: Instant) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.deadline.is_some_and(|deadline| now >= deadline)
            || self
                .parent
                .as_ref()
                .is_some_and(|parent| parent.cancellation_observed_at(now))
            || self
                .additional_parent
                .as_ref()
                .is_some_and(|parent| parent.cancellation_observed_at(now))
    }

    #[track_caller]
    pub fn is_cancelled(&self) -> bool {
        let cancelled = self.check_cancelled_marking_observed();
        #[cfg(test)]
        after_check_hook_for_test();
        if cancelled {
            crate::analyzer::execution_census::note_stop_observed();
            crate::analyzer::carried_context::mark_observed("token");
        }
        cancelled
    }

    /// Check this token and its ancestors, and mark `observed` on every token
    /// whose flag (or deadline) this check read as set, in the same step that
    /// read it. The check owns the identity of the tokens that fired; nothing
    /// re-reads a flag after the check, so a token cancelled after the
    /// decision (a host signal landing after an operation-local stop) cannot
    /// be recorded as work that stopped on it. Each token's flag is read once
    /// and the walk covers every chain, so a host whose flag is set when the
    /// check runs is marked even when a nearer token also fires (#16036).
    fn check_cancelled_marking_observed(&self) -> bool {
        // Not short-circuited: every token in the chain is read exactly once.
        let own = self.check_own_marking_observed();
        let parent = self
            .parent
            .as_ref()
            .is_some_and(|parent| parent.check_cancelled_marking_observed());
        let additional = self
            .additional_parent
            .as_ref()
            .is_some_and(|parent| parent.check_cancelled_marking_observed());
        own | parent | additional
    }

    fn check_own_marking_observed(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(remaining) = &self.timeout_after_checks {
            let previous = remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_sub(1)
                })
                .unwrap_or(0);
            if previous <= 1 {
                self.record_timeout();
                self.cancel();
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(remaining) = &self.cancel_after_checks {
            let previous = remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                    value.checked_sub(1)
                })
                .unwrap_or(0);
            if previous <= 1 {
                self.cancel_after_checks_tripped
                    .store(true, Ordering::Release);
                self.cancel();
            }
        }
        // Check the deadline before the shared explicit-cancellation flag.
        // An MCP client can send `notifications/cancelled` at the same moment
        // its request-wide deadline expires. If the explicit flag wins this
        // race, the timeout is never recorded and policy evaluation turns a
        // canonical incomplete report into a transport error.
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.record_timeout();
            self.cancel();
            self.observed.store(true, Ordering::Release);
            return true;
        }
        if self.soft_deadline_stops && self.soft_deadline_passed_unrecorded() {
            self.cancel();
            self.observed.store(true, Ordering::Release);
            return true;
        }
        // An explicit caller cancellation that arrived before the deadline
        // remains distinguishable from a timeout in the public response.
        if self.cancelled.load(Ordering::Relaxed) {
            // Preserve publication of timeout/phase state on the slow path.
            // A live token still pays for only one relaxed flag load.
            std::sync::atomic::fence(Ordering::Acquire);
            self.observed.store(true, Ordering::Release);
            return true;
        }
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cancel_after_checks_for_test(checks: usize) -> Self {
        Self {
            cancel_after_checks: Some(Arc::new(AtomicUsize::new(checks))),
            ..Self::default()
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn cancel_after_checks_tripped_for_test(&self) -> bool {
        self.cancel_after_checks_tripped.load(Ordering::Acquire)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn timeout_after_checks_for_test(checks: usize) -> Self {
        Self {
            timeout_after_checks: Some(Arc::new(AtomicUsize::new(checks))),
            ..Self::default()
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn soft_deadline_after_checks_for_test(checks: usize) -> Self {
        Self {
            soft_deadline_after_checks: Some(Arc::new(AtomicUsize::new(checks))),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#14377: polling a clone's earlier deadline set the shared flag without waking unbounded subscribers"
    )]
    fn deadline_on_a_clone_notifies_the_shared_cancellation_signal() {
        let token = CancellationToken::default();
        let notifications = Arc::new(AtomicUsize::new(0));
        let notified = Arc::clone(&notifications);
        let _registration = token.register_cancel_wake(move || {
            notified.fetch_add(1, Ordering::AcqRel);
        });
        let expired = token.clone().with_timeout(Duration::ZERO);
        std::thread::scope(|threads| {
            threads
                .spawn(|| assert!(expired.is_cancelled()))
                .join()
                .unwrap();
        });
        assert!(token.cancellation_observed());
        assert!(token.is_timed_out());
        assert_eq!(notifications.load(Ordering::Acquire), 1);
        token.cancel();
        assert_eq!(notifications.load(Ordering::Acquire), 1);
    }

    #[test]
    #[hardwon(
        "#14377: a condition predicate must not advance failpoints, record timeouts or run cancellation callbacks"
    )]
    fn pure_cancellation_observation_has_no_polling_side_effects() {
        let token = CancellationToken {
            cancel_after_checks: Some(Arc::new(AtomicUsize::new(3))),
            timeout_after_checks: Some(Arc::new(AtomicUsize::new(4))),
            soft_deadline_after_checks: Some(Arc::new(AtomicUsize::new(5))),
            ..Default::default()
        };
        let notifications = Arc::new(AtomicUsize::new(0));
        let notified = Arc::clone(&notifications);
        let _registration = token.register_cancel_wake(move || {
            notified.fetch_add(1, Ordering::AcqRel);
        });
        for request in [
            token.clone(),
            token.child(),
            CancellationToken::default().combined_with(&token),
        ] {
            for _ in 0..20 {
                assert!(!request.cancellation_observed());
            }
            let expired = request.with_timeout(Duration::ZERO);
            assert!(expired.cancellation_observed());
            assert!(!expired.timed_out.load(Ordering::Acquire));
            assert!(!expired.cancelled.load(Ordering::Acquire));
        }
        assert_eq!(
            token
                .cancel_after_checks
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire),
            3
        );
        assert_eq!(
            token
                .timeout_after_checks
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire),
            4
        );
        assert_eq!(
            token
                .soft_deadline_after_checks
                .as_ref()
                .unwrap()
                .load(Ordering::Acquire),
            5
        );
        assert!(!token.timed_out.load(Ordering::Acquire));
        assert!(!token.cancelled.load(Ordering::Acquire));
        assert_eq!(notifications.load(Ordering::Acquire), 0);
    }

    #[test]
    fn scoped_cancel_wakes_unregister_and_run_outside_the_registry_lock() {
        let parent = CancellationToken::default();
        let child = parent.child();
        let (tx, rx) = std::sync::mpsc::channel();
        let callback_token = parent.clone();
        let registration = child.register_cancel_wake(move || {
            let _nested = callback_token.register_cancel_wake(|| {});
            tx.send(()).unwrap();
        });
        assert_eq!(parent.cancel_wakes.lock().unwrap().len(), 1);
        assert_eq!(child.cancel_wakes.lock().unwrap().len(), 1);
        parent.cancel();
        rx.recv().unwrap();
        drop(registration);
        assert!(parent.cancel_wakes.lock().unwrap().is_empty());
        assert!(child.cancel_wakes.lock().unwrap().is_empty());
    }

    #[test]
    fn cancellation_observation_requires_a_true_check_and_marks_the_cancelled_ancestor() {
        let first = CancellationToken::new();
        let second = CancellationToken::new();
        let child = first.combined_with(&second).child();
        assert!(!child.is_cancelled());
        assert!(!first.cancellation_acknowledged());
        second.cancel();
        assert!(!second.cancellation_acknowledged());
        assert!(!child.cancellation_acknowledged());
        assert!(is_cancelled_at_checkpoint(Some(&child), 256));
        assert!(!child.cancellation_acknowledged());
        assert!(!first.cancellation_acknowledged());
        assert!(second.cancellation_acknowledged());
        assert!(second.clone().cancellation_acknowledged());
    }

    #[test]
    fn a_check_marks_every_cancelled_token_in_the_chain() {
        let host = CancellationToken::new();
        let local = CancellationToken::new();
        let combined = local.combined_with(&host);
        local.cancel();
        host.cancel();
        assert!(combined.is_cancelled());
        assert!(local.cancellation_acknowledged());
        assert!(host.cancellation_acknowledged());
    }

    #[test]
    #[hardwon(
        "#16036: a host signal landing between a check and its observation walk was recorded as observed"
    )]
    fn host_cancelled_after_a_local_stop_is_not_marked_observed() {
        let host = CancellationToken::new();
        let local = host.child();
        local.cancel();
        // The signal watcher cancels the host after the check decided the stop
        // but before the check's caller continues, which is where the old
        // after-the-fact walk read the host's flag.
        let signalled = host.clone();
        AFTER_CHECK_HOOK
            .with(|hook| *hook.borrow_mut() = Some(Box::new(move || signalled.cancel())));
        assert!(local.is_cancelled());
        AFTER_CHECK_HOOK.with(|hook| *hook.borrow_mut() = None);
        assert!(!host.cancellation_acknowledged());
        assert!(host.is_cancelled());
        assert!(host.cancellation_acknowledged());
    }

    #[test]
    fn local_deadline_does_not_acknowledge_a_later_host_cancellation() {
        let host = CancellationToken::new();
        let local = host.child().with_timeout(Duration::ZERO);
        assert!(local.is_cancelled());
        assert!(!host.cancellation_acknowledged());
        host.cancel();
        assert!(!host.cancellation_acknowledged());
        assert!(host.is_cancelled());
        assert!(host.cancellation_acknowledged());
    }

    #[test]
    fn child_observes_parent_without_propagating_local_cancellation() {
        let parent = CancellationToken::new();
        let child = parent.child();
        {
            let _phase = child.enter_phase("native resolution");
            assert_eq!(parent.phase().as_deref(), Some("native resolution"));
        }
        assert_eq!(parent.phase(), None);

        child.cancel();
        assert!(child.is_cancelled());
        assert!(!parent.is_cancelled());

        let sibling = parent.child();
        parent.cancel();
        assert!(sibling.is_cancelled());
    }

    #[test]
    #[hardwon("#1228: a deadline must cancel clones and record timeout cause")]
    fn issue_1228_timeout_cancels_clones_and_records_its_cause() {
        let token = CancellationToken::default().with_timeout(Duration::ZERO);
        let clone = token.clone();

        assert!(clone.is_cancelled());
        assert!(token.is_timed_out());
    }

    #[test]
    #[hardwon(
        "#13577: a worker that stopped on its deadline reported the outer phase, not the one that was running"
    )]
    fn deadline_phase_names_the_phase_the_deadline_interrupted() {
        let token = CancellationToken::new().with_deadline(Instant::now());
        let outer = token.enter_phase("executing tool");
        let inner = token.enter_phase("waiting for the lock");
        // The worker observes the deadline through a child, as analyzer work
        // does, while it is inside the inner phase.
        assert!(token.child().is_cancelled());
        assert!(token.is_timed_out());
        drop(inner);
        assert_eq!(token.phase().as_deref(), Some("executing tool"));
        assert_eq!(
            token.deadline_phase().as_deref(),
            Some("waiting for the lock")
        );
        drop(outer);
        assert_eq!(
            token.deadline_phase().as_deref(),
            Some("waiting for the lock")
        );
    }

    #[test]
    #[hardwon("#1228: explicit cancellation was confused with a deadline timeout")]
    fn issue_1228_explicit_cancellation_is_not_reported_as_timeout() {
        let token = CancellationToken::default().with_timeout(Duration::from_secs(60));

        token.cancel();

        assert!(token.is_cancelled());
        assert!(!token.is_timed_out());
    }

    #[test]
    #[hardwon("#3170: nested phase restoration was not published to the progress sink")]
    fn issue_3170_a_phase_sink_hears_every_entry_and_every_restore() {
        let reported = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&reported);
        let token = CancellationToken::default().with_phase_sink(move |phase| {
            recorder
                .lock()
                .expect("recorded phases lock poisoned")
                .push(phase.to_string())
        });
        // The host installs the sink and the work runs under a clone, exactly
        // as a tool call reaches the analyzer.
        let worker = token.clone();

        let outer = worker.enter_phase("executing a tool");
        {
            let _inner = worker.enter_phase("waiting for a lock");
            assert_eq!(worker.phase().as_deref(), Some("waiting for a lock"));
        }
        assert_eq!(worker.phase().as_deref(), Some("executing a tool"));
        drop(outer);
        assert_eq!(worker.phase(), None);

        assert_eq!(
            *reported.lock().expect("recorded phases lock poisoned"),
            ["executing a tool", "waiting for a lock", "executing a tool"]
        );
    }

    #[test]
    #[hardwon("#1228: a later nested deadline replaced the earliest request deadline")]
    fn issue_1228_nested_timeouts_preserve_the_earliest_deadline() {
        let token = CancellationToken::default()
            .with_timeout(Duration::ZERO)
            .with_timeout(Duration::from_secs(60));

        assert!(token.is_cancelled());
        assert!(token.is_timed_out());
    }

    #[test]
    #[hardwon("#11970: combined tokens ignored an additional parent's soft deadline")]
    fn combined_token_observes_additional_soft_deadline() {
        let operation = CancellationToken::default();
        let request = CancellationToken::default().with_soft_deadline(Instant::now());
        let combined = operation.combined_with(&request);
        assert!(combined.soft_deadline_passed());
        assert!(!combined.is_cancelled());
    }

    #[test]
    #[hardwon("#11970: combining a token with its clone duplicated cancellation chains")]
    fn combined_token_deduplicates_identical_signals_without_cancelling_parent() {
        let parent = CancellationToken::default();
        let combined = parent.combined_with(&parent.clone());
        assert!(combined.additional_parent.is_none());
        combined.cancel();
        assert!(combined.is_cancelled());
        assert!(
            !parent.is_cancelled(),
            "combined cancellation stays operation-local"
        );
    }

    #[test]
    #[hardwon("#11970: a shared cancellation flag does not imply identical deadlines")]
    fn combined_token_keeps_differing_deadlines() {
        let parent = CancellationToken::default();
        let later = Instant::now() + Duration::from_secs(60);
        for other in [
            parent.clone().with_deadline(later),
            parent.clone().with_soft_deadline(later),
        ] {
            let combined = parent.combined_with(&other);
            assert!(combined.additional_parent.is_some());
        }
    }

    #[test]
    #[hardwon(
        "#16558: recorded_timeout_phase held a child's lock while locking its parents, so deadline_phase() could deadlock"
    )]
    fn recorded_timeout_phase_does_not_hold_a_childs_lock_while_walking_its_parents() {
        // `child()` shares the parent's `phase` and `timeout_phase` mutexes.
        // Looking for a recorded timeout phase must read this token's value,
        // release that lock, and only then walk the parents. Holding the lock
        // across the recursion would try to relock the shared mutex on the
        // same thread, which std::sync::Mutex never grants.
        let token = CancellationToken::new();
        let child = token.child();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender
                .send(child.deadline_phase())
                .expect("the test's receiver lives until after the join");
        });
        // The bounded receive is only a failure guard: on the fixed code the
        // phase arrives immediately, while a regression parks the child thread
        // on the mutex it already holds. Keep the handle so a panic in the
        // worker is reported as that panic: a disconnected channel means the
        // worker unwound before sending, not that it reacquired the lock.
        let phase = match receiver.recv_timeout(Duration::from_secs(10)) {
            Ok(phase) => {
                if let Err(panic) = worker.join() {
                    std::panic::resume_unwind(panic);
                }
                phase
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
                Ok(()) => {
                    panic!("the deadline phase worker exited without sending a phase or panicking")
                }
                Err(panic) => std::panic::resume_unwind(panic),
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Joining now would wait forever on the mutex the worker holds,
                // so report the regression instead of hanging the test.
                panic!(
                    "deadline_phase() on a child reacquired the timeout phase lock it already held"
                );
            }
        };
        assert_eq!(phase, None);

        // The parent walk itself still finds the nearest recorded phase: a
        // combined token has its own locks, so its parent's record is reached
        // only through `recorded_timeout_phase`.
        let parent = CancellationToken::new().with_deadline(Instant::now());
        let _parent_phase = parent.enter_phase("parent phase");
        assert!(parent.is_cancelled());
        let combined = parent.combined_with(&CancellationToken::new());
        assert_eq!(combined.deadline_phase().as_deref(), Some("parent phase"));
    }

    #[test]
    fn soft_deadline_is_inherited_and_never_cancels() {
        let token = CancellationToken::default().with_soft_deadline(Instant::now());
        let child = token.child();

        assert!(child.soft_deadline_passed());
        assert!(!child.is_cancelled());
        assert!(!child.is_timed_out());
        assert!(!token.is_cancelled());
    }

    #[test]
    #[hardwon("#19708: the combined frontier prefetch ignored the request's soft deadline")]
    fn soft_stopping_child_stops_alone_without_a_timeout_on_its_parent() {
        let parent = CancellationToken::default().with_soft_deadline(Instant::now());
        let phase = parent.enter_phase("serving the request");
        let child = parent.child_stopping_at_soft_deadline();

        assert!(child.is_cancelled(), "the soft deadline stops the child");
        assert!(!child.is_timed_out(), "a soft stop is not a timeout");
        assert!(!parent.is_cancelled());
        assert!(!parent.is_timed_out());
        assert_eq!(
            parent.deadline_phase().as_deref(),
            Some("serving the request")
        );
        assert!(parent.soft_deadline_passed(), "the parent still reports it");

        let hard = CancellationToken::default();
        let hard_child = hard.child_stopping_at_soft_deadline();
        assert!(!hard_child.is_cancelled(), "no soft deadline, no stop");
        hard.cancel();
        assert!(hard_child.is_cancelled(), "a hard cancel still reaches it");
        drop(phase);
    }
}
