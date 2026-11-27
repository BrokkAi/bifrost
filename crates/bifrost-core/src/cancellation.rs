#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

/// Cloneable cooperative-cancellation flag for bounded in-process work.
///
/// Cancellation is advisory: callers set the shared flag and long-running
/// loops stop at explicit checkpoints. The token does not forcibly terminate
/// threads or encode a domain-specific error.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    deadline: Option<Instant>,
    soft_deadline: Option<Instant>,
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
        self.cancelled.store(true, Ordering::Release);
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
        self.timeout_phase
            .lock()
            .expect("cancellation timeout phase lock poisoned")
            .clone()
            .or_else(|| {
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

    #[track_caller]
    pub fn is_cancelled(&self) -> bool {
        let cancelled = self.is_cancelled_unrecorded();
        if cancelled {
            crate::analyzer::execution_census::note_stop_observed();
            crate::analyzer::carried_context::mark_observed("token");
        }
        cancelled
    }

    fn is_cancelled_unrecorded(&self) -> bool {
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
            self.cancelled.store(true, Ordering::Release);
            return true;
        }
        // An explicit caller cancellation that arrived before the deadline
        // remains distinguishable from a timeout in the public response.
        if self.cancelled.load(Ordering::Relaxed) {
            // Preserve publication of timeout/phase state on the slow path.
            // A live token still pays for only one relaxed flag load.
            std::sync::atomic::fence(Ordering::Acquire);
            return true;
        }
        self.parent
            .as_ref()
            .is_some_and(|parent| parent.is_cancelled_unrecorded())
            || self
                .additional_parent
                .as_ref()
                .is_some_and(|parent| parent.is_cancelled_unrecorded())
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
    fn soft_deadline_is_inherited_and_never_cancels() {
        let token = CancellationToken::default().with_soft_deadline(Instant::now());
        let child = token.child();

        assert!(child.soft_deadline_passed());
        assert!(!child.is_cancelled());
        assert!(!child.is_timed_out());
        assert!(!token.is_cancelled());
    }
}
