//! Context follows work handed from one thread to another. Core does not
//! know what the attribution frame contains; callers provide its type.
//! Request state travels in an independent slot; neither payload interprets
//! the other. Project-read suppression follows work through nested fan-outs.

use std::any::Any;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::Mutex;

use super::reuse_verdict::{ExecutionCause, ReuseVerdict};

/// Request-only Rust producer work, separate from replayed semantic work.
///
/// SemanticWork is replayed so its budget outcomes agree cold and warm. These
/// counters are not replayed: a limit would make ExceededBudget depend on cache
/// state, since a cold request could exhaust where a warm replay does not.
/// This is harmless while they are unlimited. Before setting a measured limit,
/// persist these units deterministically in a versioned SemanticWork change
/// with the required identity levers. Never publish these counters in reusable
/// entries or receipts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RustProducerWork {
    pub rust_route_questions: usize,
    /// Candidate inspections during discovery, membership filtering and
    /// import-edge verification. Repeated inspections contribute each time.
    pub rust_importer_candidates: usize,
    pub rust_comparison_rows: usize,
    /// Statements at the named Rust route, package, local-glob, invocation,
    /// selected-comparison, hierarchy-source and Rust argument-attribute
    /// inventory producers, counted only when SQL actually executes.
    /// Topology proof hydration is outside this unit. Generic language-neutral
    /// store producers are not counted in rust_inventory_statements, including
    /// generic imports and unit maps. Cache hits count no SQL. Generic mount
    /// currentness is reported separately as SelectedAdmissionWork.
    pub rust_inventory_statements: usize,
    pub rust_route_memo_hits: usize,
}

impl RustProducerWork {
    /// Performed producer units inside one solve's measured interval.
    pub fn saturating_sub(self, before: Self) -> Self {
        Self {
            rust_route_questions: self
                .rust_route_questions
                .saturating_sub(before.rust_route_questions),
            rust_importer_candidates: self
                .rust_importer_candidates
                .saturating_sub(before.rust_importer_candidates),
            rust_comparison_rows: self
                .rust_comparison_rows
                .saturating_sub(before.rust_comparison_rows),
            rust_inventory_statements: self
                .rust_inventory_statements
                .saturating_sub(before.rust_inventory_statements),
            rust_route_memo_hits: self
                .rust_route_memo_hits
                .saturating_sub(before.rust_route_memo_hits),
        }
    }
}

/// Units counted at Rust producers, including work outside semantic providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustProducerDimension {
    RouteQuestions,
    ImporterCandidates,
    ComparisonRows,
    InventoryStatements,
    RouteMemoHits,
}

/// Unlimited selected-reader admission telemetry, distinct from logical Rust
/// producer work. Unrelated publications can change these physical currency
/// costs. Never serialize, replay, or use them for an answer or budget limit.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SelectedAdmissionWork {
    pub full_revalidations: usize,
    pub original_stamp_hits: usize,
    pub certified_stamp_hits: usize,
    pub certificate_invalidations: usize,
    pub scope_resets: usize,
    pub scope_narrows: usize,
    pub generic_temp_writes: usize,
}
impl SelectedAdmissionWork {
    pub fn saturating_sub(self, before: Self) -> Self {
        Self {
            full_revalidations: self
                .full_revalidations
                .saturating_sub(before.full_revalidations),
            original_stamp_hits: self
                .original_stamp_hits
                .saturating_sub(before.original_stamp_hits),
            certified_stamp_hits: self
                .certified_stamp_hits
                .saturating_sub(before.certified_stamp_hits),
            certificate_invalidations: self
                .certificate_invalidations
                .saturating_sub(before.certificate_invalidations),
            scope_resets: self.scope_resets.saturating_sub(before.scope_resets),
            scope_narrows: self.scope_narrows.saturating_sub(before.scope_narrows),
            generic_temp_writes: self
                .generic_temp_writes
                .saturating_sub(before.generic_temp_writes),
        }
    }
}

/// Performed counters, with no corresponding budget axes or finite limits.
#[derive(Debug, Clone, Copy)]
pub enum SelectedAdmissionCounter {
    FullRevalidations,
    OriginalStampHits,
    CertifiedStampHits,
    CertificateInvalidations,
    ScopeResets,
    ScopeNarrows,
    GenericTempWrites,
}

/// Unlimited request telemetry. No state from this meter is reusable.
#[derive(Debug, Default)]
pub struct RustProducerMeter {
    performed: Mutex<RustProducerWork>,
    admission: Mutex<SelectedAdmissionWork>,
}

impl RustProducerMeter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn performed(&self) -> RustProducerWork {
        *self.performed.lock().expect("Rust producer meter poisoned")
    }

    pub fn admission_performed(&self) -> SelectedAdmissionWork {
        *self
            .admission
            .lock()
            .expect("selected admission meter poisoned")
    }

    /// Install for this request and any work transported by CarriedContext.
    /// This independent slot does not create or mask an attribution frame.
    pub fn install(self: &Arc<Self>) -> RustProducerMeterGuard {
        push_rust_producer_meter(Some(self.clone()))
    }
}

/// The request meter currently installed on this thread, if any.
pub fn current_rust_producer_meter() -> Option<Arc<RustProducerMeter>> {
    RUST_PRODUCER_METER.with(|stack| stack.borrow().last().cloned().flatten())
}

/// Give a standalone request a meter without reinstalling an enclosing one.
pub fn install_rust_producer_meter_if_absent() -> Option<RustProducerMeterGuard> {
    let present =
        RUST_PRODUCER_METER.with(|stack| stack.borrow().last().is_some_and(Option::is_some));
    (!present).then(|| Arc::new(RustProducerMeter::new()).install())
}

fn push_rust_producer_meter(meter: Option<Arc<RustProducerMeter>>) -> RustProducerMeterGuard {
    let depth = RUST_PRODUCER_METER.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(meter);
        stack.len()
    });
    RustProducerMeterGuard {
        depth,
        _thread: PhantomData,
    }
}

/// Restores the independent producer meter on its installing thread.
pub struct RustProducerMeterGuard {
    depth: usize,
    _thread: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for RustProducerMeterGuard {
    fn drop(&mut self) {
        RUST_PRODUCER_METER.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.depth,
                "producer meters must close in stack order"
            );
            stack.pop().expect("producer meter stack underflow");
        });
    }
}

/// Count actual producer work. Outside a request meter this is a no-op.
/// The Boolean matches producer progress callbacks; these unlimited counters
/// never refuse. Cancellation remains owned by the caller's existing token.
pub fn charge_rust_producer_work(dimension: RustProducerDimension, n: usize) -> bool {
    RUST_PRODUCER_METER.with(|stack| {
        let stack = stack.borrow();
        if let Some(meter) = stack.last().and_then(Option::as_ref) {
            let mut work = meter
                .performed
                .lock()
                .expect("Rust producer meter poisoned");
            let count = match dimension {
                RustProducerDimension::RouteQuestions => &mut work.rust_route_questions,
                RustProducerDimension::ImporterCandidates => &mut work.rust_importer_candidates,
                RustProducerDimension::ComparisonRows => &mut work.rust_comparison_rows,
                RustProducerDimension::InventoryStatements => &mut work.rust_inventory_statements,
                RustProducerDimension::RouteMemoHits => &mut work.rust_route_memo_hits,
            };
            *count = count.saturating_add(n);
        }
    });
    true
}

/// Count physical admission at its producer in the caller's carried request.
pub fn record_selected_admission_work(counter: SelectedAdmissionCounter, n: usize) {
    RUST_PRODUCER_METER.with(|stack| {
        if let Some(Some(meter)) = stack.borrow().last() {
            let mut work = meter
                .admission
                .lock()
                .expect("selected admission meter poisoned");
            let count = match counter {
                SelectedAdmissionCounter::FullRevalidations => &mut work.full_revalidations,
                SelectedAdmissionCounter::OriginalStampHits => &mut work.original_stamp_hits,
                SelectedAdmissionCounter::CertifiedStampHits => &mut work.certified_stamp_hits,
                SelectedAdmissionCounter::CertificateInvalidations => {
                    &mut work.certificate_invalidations
                }
                SelectedAdmissionCounter::ScopeResets => &mut work.scope_resets,
                SelectedAdmissionCounter::ScopeNarrows => &mut work.scope_narrows,
                SelectedAdmissionCounter::GenericTempWrites => &mut work.generic_temp_writes,
            };
            *count = count.saturating_add(n);
        }
    });
}

/// Resident-pressure provenance owned by one capture, with parent forwarding.
/// Transport shares this scope; a sibling capture starts with an empty history.
#[derive(Default)]
pub struct ResidentRefusalScope {
    refused: std::sync::atomic::AtomicBool,
    parent: Option<Arc<Self>>,
}

impl ResidentRefusalScope {
    pub fn current() -> Option<Arc<Self>> {
        current_resident_refusal_scope()
    }

    fn child() -> Arc<Self> {
        Arc::new(Self {
            refused: std::sync::atomic::AtomicBool::new(false),
            parent: current_resident_refusal_scope(),
        })
    }

    pub fn record(&self) {
        let mut scope = Some(self);
        while let Some(current) = scope {
            current
                .refused
                .store(true, std::sync::atomic::Ordering::Relaxed);
            scope = current.parent.as_deref();
        }
    }

    pub fn refused(&self) -> bool {
        self.refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn install(self: &Arc<Self>) -> CarriedContextGuard {
        let mut slot = CONTEXT
            .with(|stack| stack.borrow().last().cloned())
            .unwrap_or_default();
        slot.resident_refusal_scope = Some(self.clone());
        push_slot(slot)
    }
}

fn current_resident_refusal_scope() -> Option<Arc<ResidentRefusalScope>> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.resident_refusal_scope.clone())
    })
}

pub fn resident_refused_in_capture() -> bool {
    current_resident_refusal_scope().is_some_and(|scope| scope.refused())
}

/// Deliver an actual resident refusal after admission has released its locks.
pub fn record_resident_refusal() {
    if let Some(scope) = current_resident_refusal_scope() {
        scope.record();
    }
    if let Some(evaluation) = current_evaluation() {
        evaluation.record_resident_refusal();
    }
}

/// Monotone evidence owned by one evaluation, including nested captures.
#[derive(Default)]
pub struct EvaluationExecution {
    verdict: Mutex<ReuseVerdict>,
    selection_reads: Mutex<Option<Payload>>,
    resident_refusals: std::sync::atomic::AtomicU64,
    reported_resident_refusals: std::sync::atomic::AtomicU64,
}

impl EvaluationExecution {
    /// The typed read vocabulary belongs to the analysis layer. Keep its
    /// evaluation-wide collector on this unshadowed slot without a core
    /// dependency on that vocabulary. One evaluation uses one collector type.
    pub fn selection_reads<T: Default + Send + Sync + 'static>(&self) -> Arc<T> {
        let mut slot = self
            .selection_reads
            .lock()
            .expect("selection reads poisoned");
        let payload = slot.get_or_insert_with(|| Arc::new(T::default()));
        Arc::clone(payload)
            .downcast::<T>()
            .unwrap_or_else(|_| panic!("evaluation selection collector type changed"))
    }

    /// Evaluation-wide telemetry only; capture scopes own operational history.
    pub fn resident_refusals(&self) -> u64 {
        self.resident_refusals
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn record_resident_refusal(&self) {
        self.resident_refusals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Claim newly observed refusals for telemetry across all semantic contexts.
    pub fn take_resident_refusal_delta(&self) -> u64 {
        let total = self.resident_refusals();
        let reported = self
            .reported_resident_refusals
            .fetch_max(total, std::sync::atomic::Ordering::Relaxed);
        total.saturating_sub(reported)
    }

    pub fn verdict(&self) -> ReuseVerdict {
        *self.verdict.lock().expect("evaluation verdict poisoned")
    }

    pub fn join(&self, verdict: ReuseVerdict) {
        self.verdict
            .lock()
            .expect("evaluation verdict poisoned")
            .join_in(verdict);
    }

    /// Start a fresh evaluation; nested read scopes inherit this collector.
    pub fn install(self: &Arc<Self>) -> CarriedContextGuard {
        let mut slot = CONTEXT
            .with(|stack| stack.borrow().last().cloned())
            .unwrap_or_default();
        slot.evaluation = Some(self.clone());
        slot.resident_refusal_scope
            .get_or_insert_with(Default::default);
        push_slot(slot)
    }
}

/// Access the evaluation independently of nested ledger attribution frames.
pub fn current_evaluation() -> Option<Arc<EvaluationExecution>> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.evaluation.clone())
    })
}

/// Install a policy-owned completion boundary independently of read capture.
/// The owner retains the payload until evaluation finishes; transported work
/// observes the same boundary even when it replaces its attribution frame.
pub fn push_completion<T: Any + Send + Sync>(completion: Arc<T>) -> CarriedContextGuard {
    let mut slot = CONTEXT
        .with(|stack| stack.borrow().last().cloned())
        .unwrap_or_default();
    slot.completion = Some(completion);
    push_slot(slot)
}

/// Install a typed hypothesis the work inside the returned scope answers
/// under, independently of read capture and completion. Like a completion
/// boundary it follows transported work; a task carrying another context,
/// including one stolen onto this thread, observes that context's hypothesis
/// instead. Its concrete type is owned by the layer that interprets it.
pub fn push_hypothesis<T: Any + Send + Sync>(hypothesis: Arc<T>) -> CarriedContextGuard {
    let mut slot = CONTEXT
        .with(|stack| stack.borrow().last().cloned())
        .unwrap_or_default();
    slot.hypothesis = Some(hypothesis);
    push_slot(slot)
}

/// Install tier-only request recipients independently of read attribution.
pub fn push_tier_attribution<T: Any + Send + Sync>(value: Arc<T>) -> CarriedContextGuard {
    let mut slot = CONTEXT
        .with(|stack| stack.borrow().last().cloned())
        .unwrap_or_default();
    slot.tier_attribution = Some(value);
    push_slot(slot)
}

fn current_tier_attribution_payload() -> Option<Payload> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.tier_attribution.clone())
    })
}

/// Read the typed tier-only recipients carried by the current work.
pub fn current_tier_attribution<T: Any + Send + Sync>() -> Option<Arc<T>> {
    current_tier_attribution_payload()?.downcast::<T>().ok()
}

/// Carry a store-owned candidate read capability into delegated work.
#[doc(hidden)]
pub fn push_candidate_publication<T: Any + Send + Sync>(owner: Arc<T>) -> CarriedContextGuard {
    let mut slot = CONTEXT
        .with(|stack| stack.borrow().last().cloned())
        .unwrap_or_default();
    slot.candidate_publication = Some(owner);
    push_slot(slot)
}

fn current_candidate_publication() -> Option<Payload> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.candidate_publication.clone())
    })
}

#[doc(hidden)]
pub fn candidate_publication<T: Any + Send + Sync>() -> Option<Arc<T>> {
    current_candidate_publication().and_then(|owner| owner.downcast().ok())
}

/// Whether the work in the current carried context holds a store-owned
/// candidate read/publication scope.
#[doc(hidden)]
pub fn has_candidate_publication() -> bool {
    current_candidate_publication().is_some()
}

fn current_hypothesis() -> Option<Payload> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.hypothesis.clone())
    })
}

/// The innermost hypothesis installed by [`push_hypothesis`], including on
/// transported work.
pub fn hypothesis<T: Any + Send + Sync>() -> Option<Arc<T>> {
    current_hypothesis().map(|payload| {
        payload
            .downcast()
            .unwrap_or_else(|_| panic!("unexpected carried hypothesis type"))
    })
}

fn current_completion() -> Option<Payload> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.completion.clone())
    })
}

/// The innermost policy completion boundary, including transported work.
/// Its concrete type is owned by the layer implementing policy completion.
pub fn completion<T: Any + Send + Sync>() -> Option<Arc<T>> {
    current_completion().map(|payload| {
        payload
            .downcast()
            .unwrap_or_else(|_| panic!("unexpected carried completion type"))
    })
}

/// Install the caller's typed refusal observer without replacing read or
/// completion attribution. Transported work carries this same observer.
pub fn push_refusal_observer<T: Any + Send + Sync>(observer: Arc<T>) -> CarriedContextGuard {
    let mut slot = CONTEXT
        .with(|stack| stack.borrow().last().cloned())
        .unwrap_or_default();
    slot.refusal_observer = Some(observer);
    slot.resident_refusal_scope = Some(ResidentRefusalScope::child());
    push_slot(slot)
}

fn current_refusal_observer() -> Option<Payload> {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.refusal_observer.clone())
    })
}

/// The current work's refusal observer, whose concrete type belongs to its
/// budget owner. An unrelated carried context masks this observer.
pub fn refusal_observer<T: Any + Send + Sync>() -> Option<Arc<T>> {
    current_refusal_observer().map(|observer| {
        observer
            .downcast()
            .unwrap_or_else(|_| panic!("unexpected carried refusal observer type"))
    })
}

/// Whether the current read frame explicitly masks capture propagation.
pub fn capture_verdict_is_masked() -> bool {
    CONTEXT.with(|stack| {
        stack.borrow().last().is_some_and(|slot| {
            slot.attribution == AttributionDisposition::Scoped
                && !slot
                    .frame
                    .as_ref()
                    .and_then(|frame| frame.execution.as_ref())
                    .is_some_and(|frame| frame.has_capture_verdict_sink())
        })
    })
}

/// Join evaluation and the destinations of the current read frame.
pub fn join_evaluation_verdict(verdict: ReuseVerdict) {
    if verdict.is_content() {
        return;
    }
    CONTEXT.with(|stack| {
        let stack = stack.borrow();
        if let Some(slot) = stack.last() {
            if let Some(evaluation) = &slot.evaluation {
                evaluation.join(verdict);
            }
            // #17774: analysis read-key fallback may over-attribute under raw empty frames.
            if let Some(frame) = slot
                .frame
                .as_ref()
                .and_then(|frame| frame.execution.as_ref())
            {
                frame.join_capture_verdict(verdict);
            }
        }
    });
    if verdict == ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal) {
        let completion = REQUEST_STATE.with(|stack| {
            stack
                .borrow()
                .last()
                .and_then(Option::as_ref)
                .and_then(|state| state.completion.clone())
        });
        if let Some(completion) = completion {
            completion.record_carried_budget_refusal();
        }
    }
}

/// Join only the live evaluation when a producer records its own ledger evidence.
pub fn join_evaluation_verdict_only(verdict: ReuseVerdict) {
    if let Some(evaluation) = current_evaluation() {
        evaluation.join(verdict);
    }
}

/// Join a ledger-owned verdict without creating carried-only evidence.
pub fn join_ledger_evaluation_verdict(verdict: ReuseVerdict) {
    if verdict.is_content() {
        return;
    }
    CONTEXT.with(|stack| {
        let stack = stack.borrow();
        if let Some(slot) = stack.last() {
            if let Some(evaluation) = &slot.evaluation {
                evaluation.join(verdict);
            }
            if let Some(frame) = slot
                .frame
                .as_ref()
                .and_then(|frame| frame.execution.as_ref())
            {
                frame.join_ledger_verdict(verdict);
            }
        }
    });
}

/// Cross-check typed operational failures before their provenance becomes text.
/// Outside a policy evaluation there is no aggregate collector to check.
#[track_caller]
pub fn debug_assert_evaluation_execution_dependent() {
    #[cfg(any(debug_assertions, feature = "test-support"))]
    CONTEXT.with(|stack| {
        if let Some(evaluation) = stack
            .borrow()
            .last()
            .and_then(|slot| slot.evaluation.as_ref())
        {
            debug_assert!(
                !evaluation.verdict().is_content(),
                "typed operational failure reached formatting with a Content evaluation verdict"
            );
        }
    });
}

/// Metadata scopes inherit this disposition; only an explicit read frame or
/// transported context establishes a boundary (including an empty one).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum AttributionDisposition {
    #[default]
    Unscoped,
    Scoped,
}

#[derive(Clone, Default)]
struct ContextSlot {
    frame: Option<Frame>,
    attribution: AttributionDisposition,
    evaluation: Option<Arc<EvaluationExecution>>,
    completion: Option<Payload>,
    refusal_observer: Option<Payload>,
    resident_refusal_scope: Option<Arc<ResidentRefusalScope>>,
    hypothesis: Option<Payload>,
    candidate_publication: Option<Payload>,
    tier_attribution: Option<Payload>,
}

type Payload = Arc<dyn Any + Send + Sync>;

/// Read the request owner's operational completion without copying its state.
pub trait RequestCompletion: Any + Send + Sync {
    fn store_failed(&self) -> bool;
    /// Record a carried budget stop on this request's completion owner.
    fn record_carried_budget_refusal(&self) {}
}

#[derive(Clone)]
struct RequestState {
    payload: Payload,
    completion: Option<Arc<dyn RequestCompletion>>,
}

/// The narrow operation core can perform on an opaque attribution frame.
pub trait ExecutionAttribution:
    Any + Send + Sync + super::memo_attribution::ReadReuseRefusal
{
    /// Record a mark and report whether a recipient owned its count.
    fn mark_execution_dependent(&self) -> bool;

    /// Record a verdict to the frame's read destinations without recursion.
    fn join_capture_verdict(&self, _verdict: ReuseVerdict) {}

    /// Record a verdict backed by the frame's own evidence.
    fn join_ledger_verdict(&self, _verdict: ReuseVerdict) {}

    /// Whether this scoped frame has a verdict destination.
    fn has_capture_verdict_sink(&self) -> bool {
        false
    }

    /// Whether this frame records reads into an evaluation's selection set.
    fn records_evaluation_selection_reads(&self) -> bool {
        true
    }

    /// An execution dependence caused by a refused budget charge. A recipient
    /// that does not tell the causes apart records an ordinary dependence.
    fn mark_budget_refusal(&self) -> bool {
        self.mark_execution_dependent()
    }
}

#[derive(Clone)]
struct Frame {
    payload: Payload,
    execution: Option<Arc<dyn ExecutionAttribution>>,
}

/// Refuse retention in the current consuming frame, including transported work.
/// This is missing read evidence, not an execution or budget observation.
/// Returns whether a scope handled delivery, including explicit suppression.
pub fn refuse_read_reuse() -> bool {
    let scoped = CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(attribution_slot)
            .map(|frame| frame.as_ref().and_then(|frame| frame.execution.clone()))
    });
    let Some(recipient) = scoped else {
        return false;
    };
    if let Some(recipient) = recipient {
        recipient.refuse_read_reuse();
    }
    // An explicitly empty/suppressed frame handles attribution too: it must
    // not fall through to another request or an attached analyzer registry.
    true
}

/// Whether the innermost read-attribution frame records evaluation selection
/// reads. An absent or explicitly empty frame records them.
pub fn records_evaluation_selection_reads() -> bool {
    CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.frame.as_ref())
            .and_then(|frame| frame.execution.as_ref())
            .is_none_or(|attribution| attribution.records_evaluation_selection_reads())
    })
}

/// Mark the observing thread's current capture, including transported work.
/// An absent or explicitly empty frame has no recipient.
#[track_caller]
pub fn mark_execution_dependent() {
    mark(std::panic::Location::caller(), "ambient", |attribution| {
        attribution.mark_execution_dependent()
    });
}

/// Mark the observing thread's current capture with an execution dependence
/// caused by a refused budget charge, so the capture can tell it from a
/// provider failure or a cancellation.
#[track_caller]
pub fn mark_budget_refusal() {
    let _verdict = record_budget_refusal();
}

/// Emit one ambient refusal and return that exact observation's classification.
#[track_caller]
pub fn record_budget_refusal() -> ReuseVerdict {
    if resident_refused_in_capture() {
        // A lane-paid fallback may have reached this stop only because another
        // request pinned resident space. It must not become a reusable stop.
        mark_execution_dependent();
        return ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
    }
    mark(
        std::panic::Location::caller(),
        "ambient_budget",
        |attribution| attribution.mark_budget_refusal(),
    );
    ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
}

/// Emit a refusal owned by the producer's returned verdict carrier.
#[track_caller]
pub fn record_owned_budget_refusal() -> ReuseVerdict {
    if resident_refused_in_capture() {
        let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
        // dual-write: verdict
        mark_execution_dependent();
        return verdict;
    }
    let _census =
        super::execution_census::mark_scope(std::panic::Location::caller(), "ambient_budget");
    let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal);
    // dual-write: verdict
    if deliver_mark(|attribution| attribution.mark_budget_refusal()) {
        join_ledger_evaluation_verdict(verdict);
    } else {
        join_evaluation_verdict_only(verdict);
    }
    verdict
}

/// [`mark_execution_dependent`] for a core observer (a cancellation token or
/// a limited counter), so the census can tell observations from hand marks.
#[track_caller]
pub(crate) fn mark_observed(route: &'static str) {
    mark(std::panic::Location::caller(), route, |attribution| {
        attribution.mark_execution_dependent()
    });
}

fn mark(
    origin: &'static std::panic::Location<'static>,
    route: &'static str,
    deliver: impl Fn(&dyn ExecutionAttribution) -> bool,
) {
    let _census = super::execution_census::mark_scope(origin, route);
    let verdict = ReuseVerdict::ExecutionDependent(if route == "ambient_budget" {
        ExecutionCause::BudgetRefusal
    } else {
        ExecutionCause::Other
    });
    if deliver_mark(deliver) {
        // The frame owns this count and its explicit admission evidence.
        join_ledger_evaluation_verdict(verdict);
    } else {
        join_evaluation_verdict(verdict);
    }
}

fn deliver_mark(deliver: impl Fn(&dyn ExecutionAttribution) -> bool) -> bool {
    let recipient = CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.frame.as_ref())
            .and_then(|frame| frame.execution.clone())
    });
    recipient
        .as_ref()
        .is_some_and(|attribution| deliver(attribution.as_ref()))
}

#[derive(Default)]
struct FileUsageGraphPrefetchPins(Mutex<crate::hash::HashMap<usize, Arc<dyn Any + Send + Sync>>>);

thread_local! {
    static CONTEXT: RefCell<Vec<ContextSlot>> = const { RefCell::new(Vec::new()) };
    static REQUEST_STATE: RefCell<Vec<Option<RequestState>>> = const { RefCell::new(Vec::new()) };
    static RUST_PRODUCER_METER: RefCell<Vec<Option<Arc<RustProducerMeter>>>> = const { RefCell::new(Vec::new()) };
    static REQUEST_LISTINGS: RefCell<Vec<Option<RequestListings>>> = const { RefCell::new(Vec::new()) };
    static QUIET_VERIFICATION_LISTINGS: RefCell<Vec<Option<RequestListings>>> = const { RefCell::new(Vec::new()) };
    static ACTIVE_SCAN_INPUTS: RefCell<Vec<Option<Arc<ActiveScanInputs>>>> = const { RefCell::new(Vec::new()) };
    static FILE_USAGE_GRAPH_PREFETCH: RefCell<Vec<Option<Arc<FileUsageGraphPrefetchPins>>>> = const { RefCell::new(Vec::new()) };
}

/// The private listing observations one request made, one per project view.
/// A project that cannot prove its retained rules reusable observes the
/// workspace privately; within one request every consumer, on any worker
/// thread the request's context reaches, shares the first observation, so the
/// request walks once. The holder lives exactly as long as the outermost
/// request-state scope that created it and is never retained past it.
pub(crate) type RequestListings = Arc<Mutex<RequestPrivate>>;

/// One view's reuse verdict and, when reused, the digest of the rules it
/// answered under.
type ViewReuseRow = ((u64, u64), bool, Option<[u8; 32]>);

/// What one request keeps per project view (the project and its walk
/// generation): the first private observation, and whether the view's
/// retained ignore rules still held when the request first asked.
#[derive(Default)]
pub(crate) struct RequestPrivate {
    listings: Vec<(
        (u64, u64),
        super::project::ObservedWorkspaceFileListing,
        super::project_reads::ProjectReadReceipt,
    )>,
    /// The reuse verdict per view and, when the retained matcher was reused,
    /// the digest of the rules it answered under: the request's rules basis.
    verdicts: Vec<ViewReuseRow>,
}

/// This request's verdict on whether `view`'s retained rules may be reused,
/// computed once: the first caller runs `compute` with the request's holder
/// locked, and every other worker of the request waits and reuses that answer,
/// so two workers never answer one request from opposite sides of an edit to
/// the ignore inputs. `None` means no request scope is installed; `Some(None)`
/// means `compute` declined (the view moved) and nothing was recorded. The
/// verdict is dropped with the request.
pub(crate) fn request_reuse_verdict(
    view: (u64, u64),
    compute: impl FnOnce() -> Option<(bool, Option<[u8; 32]>)>,
) -> Option<Option<bool>> {
    let holder = REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten())?;
    let mut held = holder.lock().expect("request listings poisoned");
    if let Some((_, verdict, _)) = held.verdicts.iter().find(|(id, _, _)| *id == view) {
        return Some(Some(*verdict));
    }
    // A listing worker already published this request's observation of the
    // view: the retained matcher must not answer a point lookup that lost the
    // race to it, so the request's own observation decides (not reusable).
    if held.listings.iter().any(|(id, _, _)| *id == view) {
        return Some(Some(false));
    }
    let (verdict, basis) = compute()?;
    held.verdicts.push((view, verdict, basis));
    Some(Some(verdict))
}

/// The digest of the rules this request already answered under from the
/// retained matcher of `view`, if it did; never computes.
pub(crate) fn request_reuse_basis(view: (u64, u64)) -> Option<[u8; 32]> {
    let holder = REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten())?;
    let held = holder.lock().expect("request listings poisoned");
    held.verdicts
        .iter()
        .find(|(id, verdict, _)| *id == view && *verdict)
        .and_then(|(_, _, basis)| *basis)
}

/// This request's shared private observation of project view `view` (the
/// project and its walk generation), made by `observe` on first use. `None` means no request scope is installed, so the
/// caller observes for itself. The lock is held across `observe`, so parallel
/// consumers wait for the one walk rather than repeating it.
pub(crate) fn request_private_listing(
    view: (u64, u64),
    observe: impl FnOnce(
        Option<[u8; 32]>,
    ) -> std::io::Result<(
        super::project::ObservedWorkspaceFileListing,
        super::project_reads::ProjectReadReceipt,
    )>,
) -> Option<
    std::io::Result<(
        super::project::ObservedWorkspaceFileListing,
        super::project_reads::ProjectReadReceipt,
    )>,
> {
    let holder = REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten())?;
    let mut held = holder.lock().expect("request listings poisoned");
    if let Some((_, listing, receipt)) = held.listings.iter().find(|(id, _, _)| *id == view) {
        return Some(Ok((listing.clone(), receipt.clone())));
    }
    // The request's reuse verdict is read under the same lock that makes the
    // observation, so a point worker cannot record it in between.
    let basis = held
        .verdicts
        .iter()
        .find(|(id, verdict, _)| *id == view && *verdict)
        .and_then(|(_, _, basis)| *basis);
    Some(observe(basis).map(|(listing, receipt)| {
        held.listings.push((view, listing.clone(), receipt.clone()));
        (listing, receipt)
    }))
}

/// Bind an owner capture to the same request slot as private observations.
/// The caller supplies the generation witnessed at publication, never a later
/// generation read after the walk.
pub(crate) fn bind_request_listing(
    view: (u64, u64),
    listing: super::project::ObservedWorkspaceFileListing,
    receipt: super::project_reads::ProjectReadReceipt,
) -> std::io::Result<(
    super::project::ObservedWorkspaceFileListing,
    super::project_reads::ProjectReadReceipt,
)> {
    let Some(holder) = REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten())
    else {
        return Ok((listing, receipt));
    };
    let mut held = holder.lock().expect("request listings poisoned");
    let stale = || {
        std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "request workspace listing changed during capture",
        )
    };
    if let Some((_, existing, existing_receipt)) =
        held.listings.iter_mut().find(|(id, _, _)| *id == view)
    {
        use super::project::CapturedWorkspaceSelection;
        let same_rules = matches!(
            (&existing.selection, &listing.selection),
            (
                CapturedWorkspaceSelection::Matcher { matcher: Ok(a), git_backed: a_git, .. },
                CapturedWorkspaceSelection::Matcher { matcher: Ok(b), git_backed: b_git, .. },
            ) if a_git == b_git && a.rules_digest() == b.rules_digest()
        );
        if !same_rules
            || existing.listing != listing.listing
            || existing_receipt.incomplete.is_some()
            || receipt.incomplete.is_some()
            || receipt.listing.is_none()
            || receipt.inventory.is_none()
            || receipt.ignore_rules.is_none()
            || existing_receipt.listing != receipt.listing
            || existing_receipt.inventory != receipt.inventory
            || existing_receipt.ignore_rules != receipt.ignore_rules
        {
            return Err(stale());
        }
        // The owner's retained rules bind to its published allocations, so the
        // request keeps the owner's outer handle: that is the handle
        // `bind_listing` recognizes. A witness is fixed on its own handle and
        // never moves, so this adoption alone promotes none.
        existing.ignore_observation = existing
            .ignore_observation
            .clone()
            .merge(listing.ignore_observation);
        // The owner's handle carries the witness its own capture earned. When
        // the request already held a listing whose witness is missing or
        // differs, this request's earlier reads were made under inputs the
        // owner's witness does not describe, so the request's observation
        // must not certify: downgrade it to `Unavailable`. Every consumer
        // that trusts a witness (update decisions) also requires an `Ok`
        // observation, so they fall back instead of refusing the handle.
        // Only a merged observation that would certify is downgraded: one
        // that is already non-Ok keeps its typed cause (an unconfirmed racy
        // input, a failure), which the update fence reports specifically.
        if !existing.listing.same_ignore_witness(&listing.listing)
            && listing.listing.witness().is_some()
            && matches!(
                existing.ignore_observation,
                super::project::RetainedIgnoreObservation::Ok
                    | super::project::RetainedIgnoreObservation::NoIgnoreInputs
            )
        {
            existing.ignore_observation = existing
                .ignore_observation
                .clone()
                .merge(super::project::RetainedIgnoreObservation::Unavailable);
        }
        existing.omission_digest = None;
        existing.listing = listing.listing;
        return Ok((existing.clone(), existing_receipt.clone()));
    }
    if held.verdicts.iter().any(|(id, verdict, basis)| {
        *id == view && *verdict && basis.is_some() && *basis != receipt.ignore_rules
    }) {
        return Err(stale());
    }
    held.listings.push((view, listing.clone(), receipt.clone()));
    Ok((listing, receipt))
}

/// The private observation this request already holds for `view`, if any.
/// A point lookup follows it so it agrees with a listing made in the same
/// request, even when the retained rules are still within their racy window.
pub(crate) fn request_held_listing(
    view: (u64, u64),
) -> Option<super::project::ObservedWorkspaceFileListing> {
    let holder = REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten())?;
    let held = holder.lock().expect("request listings poisoned");
    held.listings
        .iter()
        .find(|(id, _, _)| *id == view)
        .map(|(_, listing, _)| listing.clone())
}

/// The context of the thread handing work to another thread.
#[derive(Clone)]
pub struct CarriedContext {
    slot: ContextSlot,
    request_state: Option<RequestState>,
    rust_producer_meter: Option<Arc<RustProducerMeter>>,
    request_listings: Option<RequestListings>,
    quiet_verification_listings: Option<RequestListings>,
    file_usage_graph_prefetch: Option<Arc<FileUsageGraphPrefetchPins>>,
    active_scan_inputs: Option<Arc<ActiveScanInputs>>,
    project_reads_suppressed: bool,
    #[cfg(any(test, feature = "test-support"))]
    workspace_walk_measurement: Option<u64>,
    #[cfg(any(test, feature = "test-support"))]
    provider_not_prepared_for_test: bool,
    #[cfg(any(test, feature = "test-support"))]
    provider_stop_countdown_for_test: Option<Arc<std::sync::atomic::AtomicUsize>>,
    #[cfg(any(debug_assertions, feature = "test-support"))]
    model_reads_forbidden: Option<&'static str>,
}

impl CarriedContext {
    pub fn current() -> Self {
        let project_reads_suppressed = super::project_reads::project_reads_suppressed();
        debug_assert!(
            project_reads_suppressed || !super::project_reads::project_getter_in_progress(),
            "a project getter must not hand work to another thread"
        );
        let mut slot = CONTEXT
            .with(|stack| stack.borrow().last().cloned())
            .unwrap_or_default();
        slot.attribution = AttributionDisposition::Scoped;
        Self {
            slot,
            request_state: REQUEST_STATE.with(|stack| stack.borrow().last().cloned().flatten()),
            rust_producer_meter: current_rust_producer_meter(),
            request_listings: REQUEST_LISTINGS
                .with(|stack| stack.borrow().last().cloned().flatten()),
            quiet_verification_listings: QUIET_VERIFICATION_LISTINGS
                .with(|stack| stack.borrow().last().cloned().flatten()),
            file_usage_graph_prefetch: FILE_USAGE_GRAPH_PREFETCH
                .with(|stack| stack.borrow().last().cloned().flatten()),
            active_scan_inputs: ACTIVE_SCAN_INPUTS
                .with(|stack| stack.borrow().last().cloned().flatten()),
            project_reads_suppressed,
            #[cfg(any(test, feature = "test-support"))]
            workspace_walk_measurement: super::project_reads::current_workspace_walk_measurement(),
            #[cfg(any(test, feature = "test-support"))]
            provider_not_prepared_for_test: PROVIDER_NOT_PREPARED_FOR_TEST
                .with(std::cell::Cell::get),
            #[cfg(any(test, feature = "test-support"))]
            provider_stop_countdown_for_test: PROVIDER_STOP_COUNTDOWN_FOR_TEST
                .with(|slot| slot.borrow().clone()),
            #[cfg(any(debug_assertions, feature = "test-support"))]
            model_reads_forbidden: MODEL_READS_FORBIDDEN.with(std::cell::Cell::get),
        }
    }

    pub fn run<R>(&self, f: impl FnOnce() -> R) -> R {
        let run = || {
            let _guard = push_slot(self.slot.clone());
            // The worker shares the request's holder; it never starts its own.
            let _request_state = push_request_slot_with(
                self.request_state.clone(),
                Some(self.request_listings.clone()),
            );
            let _quiet_listings =
                push_quiet_verification_listings(self.quiet_verification_listings.clone());
            let _file_usage_graph_prefetch =
                push_file_usage_graph_prefetch(self.file_usage_graph_prefetch.clone());
            let _active_scan_inputs =
                push_active_scan_inputs(self.active_scan_inputs.clone(), false);
            let _meter = push_rust_producer_meter(self.rust_producer_meter.clone());
            #[cfg(any(debug_assertions, feature = "test-support"))]
            let _models = ModelReadsForbidden::install(self.model_reads_forbidden);
            #[cfg(any(test, feature = "test-support"))]
            let _provider =
                ProviderNotPreparedForTest::install(self.provider_not_prepared_for_test);
            #[cfg(any(test, feature = "test-support"))]
            let _countdown = ProviderStopCountdownForTest::install(
                self.provider_stop_countdown_for_test.clone(),
            );
            super::project_reads::with_project_read_suppression(self.project_reads_suppressed, f)
        };
        #[cfg(any(test, feature = "test-support"))]
        let run = || {
            super::project_reads::with_workspace_walk_measurement(
                self.workspace_walk_measurement,
                run,
            )
        };
        run()
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PROVIDER_NOT_PREPARED_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PROVIDER_STOP_COUNTDOWN_FOR_TEST: RefCell<Option<Arc<std::sync::atomic::AtomicUsize>>> = const { RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
struct ProviderStopCountdownForTest(Option<Arc<std::sync::atomic::AtomicUsize>>);

#[cfg(any(test, feature = "test-support"))]
impl ProviderStopCountdownForTest {
    fn install(value: Option<Arc<std::sync::atomic::AtomicUsize>>) -> Self {
        Self(PROVIDER_STOP_COUNTDOWN_FOR_TEST.with(|slot| slot.replace(value)))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ProviderStopCountdownForTest {
    fn drop(&mut self) {
        PROVIDER_STOP_COUNTDOWN_FOR_TEST.with(|slot| {
            slot.replace(self.0.take());
        });
    }
}

/// Stop at the nth real JVM external acquisition, across carried workers.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_nth_unprepared_provider_for_test<T>(nth: usize, run: impl FnOnce() -> T) -> T {
    assert!(nth > 0 && nth <= usize::MAX / 2);
    let _guard = ProviderStopCountdownForTest::install(Some(Arc::new(
        std::sync::atomic::AtomicUsize::new(nth),
    )));
    run()
}

/// Simulate a provider becoming unavailable after a real usage scan.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unprepared_after_usage_scan_for_test<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    let _guard = ProviderStopCountdownForTest::install(Some(Arc::clone(&count)));
    let result = run();
    (
        result,
        usize::MAX - count.load(std::sync::atomic::Ordering::SeqCst),
    )
}

/// Snapshot the shared injection count so an outer scan does not inject twice.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn usage_scan_stop_count_for_test() -> Option<usize> {
    PROVIDER_STOP_COUNTDOWN_FOR_TEST.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|count| count.load(std::sync::atomic::Ordering::SeqCst))
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn unprepared_after_usage_scan_for_test() -> bool {
    PROVIDER_STOP_COUNTDOWN_FOR_TEST.with(|slot| {
        slot.borrow().as_ref().is_some_and(|count| {
            count
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |remaining| {
                        if remaining > usize::MAX / 2 {
                            Some(remaining - 1)
                        } else {
                            None
                        }
                    },
                )
                .is_ok()
        })
    })
}

#[cfg(any(test, feature = "test-support"))]
struct ProviderNotPreparedForTest(bool);

#[cfg(any(test, feature = "test-support"))]
impl ProviderNotPreparedForTest {
    fn install(value: bool) -> Self {
        Self(PROVIDER_NOT_PREPARED_FOR_TEST.with(|slot| slot.replace(value)))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ProviderNotPreparedForTest {
    fn drop(&mut self) {
        PROVIDER_NOT_PREPARED_FOR_TEST.with(|slot| slot.set(self.0));
    }
}

/// Transport the acquisition-stop injection along the test's carried work.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn with_unprepared_provider_for_test<T>(run: impl FnOnce() -> T) -> T {
    let _guard = ProviderNotPreparedForTest::install(true);
    run()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn unprepared_provider_for_test() -> bool {
    PROVIDER_NOT_PREPARED_FOR_TEST.with(std::cell::Cell::get)
        || PROVIDER_STOP_COUNTDOWN_FOR_TEST.with(|slot| {
            slot.borrow().as_ref().is_some_and(|count| {
                count
                    .try_update(
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                        |remaining| {
                            if remaining <= usize::MAX / 2 {
                                remaining.checked_sub(1)
                            } else {
                                None
                            }
                        },
                    )
                    .ok()
                    == Some(1)
            })
        })
}

#[cfg(any(debug_assertions, feature = "test-support"))]
thread_local! {
    static MODEL_READS_FORBIDDEN: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// Restores the enclosing state, so a rayon worker that services an unrelated
/// task while a guarded job waits does not leak the guard into it.
#[cfg(any(debug_assertions, feature = "test-support"))]
struct ModelReadsForbidden(Option<&'static str>);

#[cfg(any(debug_assertions, feature = "test-support"))]
impl ModelReadsForbidden {
    fn install(memo: Option<&'static str>) -> Self {
        Self(MODEL_READS_FORBIDDEN.with(|state| state.replace(memo)))
    }
}

#[cfg(any(debug_assertions, feature = "test-support"))]
impl Drop for ModelReadsForbidden {
    fn drop(&mut self) {
        MODEL_READS_FORBIDDEN.with(|state| state.set(self.0));
    }
}

/// Run the fill of a memo whose key carries no semantic-model identity. Its
/// answer must not depend on the models, so in debug builds and in every
/// build with `test-support` (optimized test profiles included) any model
/// read inside `fill`, on this thread or on work it hands to another thread,
/// panics (#14951). Release builds run `fill` unchanged.
pub fn without_model_reads<R>(memo: &'static str, fill: impl FnOnce() -> R) -> R {
    #[cfg(any(debug_assertions, feature = "test-support"))]
    let _guard = ModelReadsForbidden::install(Some(memo));
    #[cfg(not(any(debug_assertions, feature = "test-support")))]
    let _ = memo;
    fill()
}

/// Called by every semantic-model accessor. Panics inside
/// `without_model_reads` wherever that guard is compiled in.
pub fn debug_assert_model_reads_allowed() {
    #[cfg(any(debug_assertions, feature = "test-support"))]
    if let Some(memo) = MODEL_READS_FORBIDDEN.with(std::cell::Cell::get) {
        panic!(
            "#14951: the {memo} memo is keyed without a semantic-model identity, but its fill read the models"
        );
    }
}

/// A scope on the thread that pushed the frame.
pub struct CarriedContextGuard {
    frame: Option<Frame>,
    depth: usize,
    // Like MutexGuard, this may be borrowed across threads but must be dropped
    // on the thread that installed it. The marker holds no actual lock.
    _thread: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

pub fn push(frame: Option<Payload>) -> CarriedContextGuard {
    push_frame(frame.map(|payload| Frame {
        payload,
        execution: None,
    }))
}

pub fn push_with_execution_attribution<T: ExecutionAttribution>(
    frame: Arc<T>,
) -> CarriedContextGuard {
    push_frame(Some(Frame {
        payload: frame.clone(),
        execution: Some(frame),
    }))
}

fn push_frame(frame: Option<Frame>) -> CarriedContextGuard {
    let evaluation = CONTEXT.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(|slot| slot.evaluation.clone())
    });
    push_slot(ContextSlot {
        frame,
        attribution: AttributionDisposition::Scoped,
        evaluation,
        completion: current_completion(),
        refusal_observer: current_refusal_observer(),
        resident_refusal_scope: Some(ResidentRefusalScope::child()),
        hypothesis: current_hypothesis(),
        candidate_publication: current_candidate_publication(),
        tier_attribution: current_tier_attribution_payload(),
    })
}

fn push_slot(slot: ContextSlot) -> CarriedContextGuard {
    let frame = slot.frame.clone();
    let depth = CONTEXT.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(slot);
        stack.len()
    });
    CarriedContextGuard {
        frame,
        depth,
        _thread: PhantomData,
    }
}

/// The innermost read-attribution slot, under the routing rule of
/// [`refuse_read_reuse`]: an explicit read frame or transported context is a
/// boundary even when it is empty, and a metadata scope without one is not.
fn attribution_slot(slot: &ContextSlot) -> Option<&Option<Frame>> {
    debug_assert!(
        slot.attribution == AttributionDisposition::Scoped || slot.frame.is_none(),
        "an unscoped metadata slot cannot hold a read frame"
    );
    (slot.attribution == AttributionDisposition::Scoped).then_some(&slot.frame)
}

/// None means no read-attribution scope, including metadata scopes outside
/// any frame; Some(None) is an explicitly empty frame (`push(None)`) or an
/// explicitly transported empty context. Like [`refuse_read_reuse`], callers
/// must not let Some(None) fall through to an attached analyzer registry.
/// A populated slot must hold the concrete frame type its consumer expects.
pub fn top<T: Any + Send + Sync>() -> Option<Option<Arc<T>>> {
    CONTEXT
        .with(|stack| stack.borrow().last().and_then(attribution_slot).cloned())
        .map(|slot| {
            slot.map(|frame| {
                frame
                    .payload
                    .downcast()
                    .unwrap_or_else(|_| panic!("#7116: unexpected carried context frame type"))
            })
        })
}

/// Borrow the current frame without cloning its Arc. The callback must not
/// push or pop context scopes while the stack is borrowed.
/// Slots mean the same as in [`top`].
pub fn with_top<T: Any + Send + Sync, R>(f: impl FnOnce(Option<Option<&T>>) -> R) -> R {
    CONTEXT.with(|stack| {
        let stack = stack.borrow();
        f(stack.last().and_then(attribution_slot).map(|frame| {
            frame.as_ref().map(|frame| {
                frame
                    .payload
                    .downcast_ref::<T>()
                    .expect("#7116: unexpected carried context frame type")
            })
        }))
    })
}

impl Drop for CarriedContextGuard {
    fn drop(&mut self) {
        CONTEXT.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.depth,
                "carried contexts must close in stack order"
            );
            let popped = stack.pop().expect("carried context stack underflow");
            assert!(
                match (&popped.frame, &self.frame) {
                    (Some(popped), Some(frame)) => Arc::ptr_eq(&popped.payload, &frame.payload),
                    (None, None) => true,
                    _ => false,
                },
                "carried context must pop its own frame"
            );
        });
    }
}

/// Request-owned state travels independently of read-attribution routing.
/// An empty slot masks any state already installed on the receiving thread.
pub fn push_request_state(state: Option<Payload>) -> RequestStateGuard {
    push_request_slot(state.map(|payload| RequestState {
        payload,
        completion: None,
    }))
}

/// Install the same allocation as opaque state and its completion observer.
pub fn push_request_state_with_completion<T: RequestCompletion>(
    state: Option<Arc<T>>,
) -> RequestStateGuard {
    push_request_slot(state.map(|state| RequestState {
        payload: state.clone(),
        completion: Some(state),
    }))
}

/// The request's private-listing holder, transported opaquely to a helper
/// thread so every worker of one request shares the request's single
/// observation instead of starting its own.
#[derive(Clone, Default)]
pub struct RequestListingsHandle(Option<RequestListings>);

impl std::fmt::Debug for RequestListingsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestListingsHandle")
            .field("held", &self.0.is_some())
            .finish()
    }
}

impl RequestListingsHandle {
    /// A holder of its own, for an independent request that must not serve the
    /// enclosing request's older observations.
    pub fn fresh() -> Self {
        Self(Some(RequestListings::default()))
    }

    pub fn current() -> Self {
        Self(REQUEST_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten()))
    }

    #[doc(hidden)]
    pub fn is_present(&self) -> bool {
        self.0.is_some()
    }
}

struct QuietVerificationListingsGuard(usize);

fn push_quiet_verification_listings(
    listings: Option<RequestListings>,
) -> QuietVerificationListingsGuard {
    let depth = QUIET_VERIFICATION_LISTINGS.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(listings);
        stack.len()
    });
    QuietVerificationListingsGuard(depth)
}

impl Drop for QuietVerificationListingsGuard {
    fn drop(&mut self) {
        QUIET_VERIFICATION_LISTINGS.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.0,
                "quiet listing scopes must close in stack order"
            );
            stack.pop().expect("quiet listing scope underflow");
        });
    }
}

/// Lend only the current listing holder to quiet verification during update
/// maintenance. CarriedContext transports this scoped opt-in to worker tasks.
#[doc(hidden)]
pub fn with_quiet_verification_listings<T>(work: impl FnOnce() -> T) -> T {
    let holder = RequestListingsHandle::current().0;
    let _guard = push_quiet_verification_listings(holder);
    work()
}

/// The explicitly lent holder, if the current operation has one.
#[doc(hidden)]
pub fn quiet_verification_listings() -> RequestListingsHandle {
    RequestListingsHandle(
        QUIET_VERIFICATION_LISTINGS.with(|stack| stack.borrow().last().cloned().flatten()),
    )
}

#[derive(Default)]
struct ActiveScanInputsState {
    closed: bool,
    bundles: crate::hash::HashMap<(u64, std::any::TypeId), Arc<dyn Any + Send + Sync>>,
}

#[derive(Default)]
struct ActiveScanInputs {
    state: Mutex<ActiveScanInputsState>,
}

/// Owns the request's prepared scan inputs and releases them on exit.
pub struct ActiveScanInputsGuard {
    depth: usize,
    inputs: Option<Arc<ActiveScanInputs>>,
    owns: bool,
    _thread: std::marker::PhantomData<std::sync::MutexGuard<'static, ()>>,
}

fn push_active_scan_inputs(
    inputs: Option<Arc<ActiveScanInputs>>,
    owns: bool,
) -> ActiveScanInputsGuard {
    let depth = ACTIVE_SCAN_INPUTS.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(inputs.clone());
        stack.len()
    });
    ActiveScanInputsGuard {
        depth,
        inputs,
        owns,
        _thread: std::marker::PhantomData,
    }
}

impl ActiveScanInputsGuard {
    pub fn enter() -> Self {
        let existing = ACTIVE_SCAN_INPUTS
            .with(|stack| stack.borrow().last().cloned().flatten())
            .filter(|inputs| !inputs.state.lock().expect("scan inputs poisoned").closed);
        let owns = existing.is_none();
        push_active_scan_inputs(Some(existing.unwrap_or_default()), owns)
    }
}

impl Drop for ActiveScanInputsGuard {
    fn drop(&mut self) {
        ACTIVE_SCAN_INPUTS.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.depth,
                "scan input scopes must close in stack order"
            );
            stack.pop().expect("scan input scope underflow");
        });
        if self.owns {
            let inputs = self.inputs.as_ref().expect("owned scan inputs");
            let bundles = {
                let mut state = inputs.state.lock().expect("scan inputs poisoned");
                state.closed = true;
                std::mem::take(&mut state.bundles)
            };
            drop(bundles);
        }
    }
}

/// Get the owner's fixed-slot bundle during an active scan.
pub fn active_scan_input_bundle<B: Default + Send + Sync + 'static>(
    owner_id: u64,
) -> Option<Arc<B>> {
    let inputs = ACTIVE_SCAN_INPUTS.with(|stack| stack.borrow().last().cloned().flatten())?;
    let mut state = inputs.state.lock().expect("scan inputs poisoned");
    if state.closed {
        return None;
    }
    let value = state
        .bundles
        .entry((owner_id, std::any::TypeId::of::<B>()))
        .or_insert_with(|| Arc::new(B::default()))
        .clone();
    Arc::downcast::<B>(value).ok()
}

struct FileUsageGraphPrefetchGuard(usize);

fn push_file_usage_graph_prefetch(
    pins: Option<Arc<FileUsageGraphPrefetchPins>>,
) -> FileUsageGraphPrefetchGuard {
    let depth = FILE_USAGE_GRAPH_PREFETCH.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(pins);
        stack.len()
    });
    FileUsageGraphPrefetchGuard(depth)
}

impl Drop for FileUsageGraphPrefetchGuard {
    fn drop(&mut self) {
        FILE_USAGE_GRAPH_PREFETCH.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.0,
                "file-usage-graph prefetch scopes must close in stack order"
            );
            stack
                .pop()
                .expect("file-usage-graph prefetch scope underflow");
        });
    }
}

/// Pin prefetched file-usage-graph indexes for the duration of one graph build
/// so budget refusal or mid-build eviction never drops edges, while releasing
/// all pins when the build exits.
#[doc(hidden)]
pub fn with_file_usage_graph_prefetch_scope<R>(work: impl FnOnce() -> R) -> R {
    let _guard =
        push_file_usage_graph_prefetch(Some(Arc::new(FileUsageGraphPrefetchPins::default())));
    work()
}

/// Pin a prefetched value inside the active file-usage-graph build scope.
#[doc(hidden)]
pub fn pin_file_usage_graph_prefetch<T: Send + Sync + 'static>(owner: usize, value: Arc<T>) {
    let Some(pins) =
        FILE_USAGE_GRAPH_PREFETCH.with(|stack| stack.borrow().last().cloned().flatten())
    else {
        return;
    };
    pins.0
        .lock()
        .expect("file-usage-graph prefetch pins poisoned")
        .insert(owner, value);
}

/// Retrieve a prefetched value pinned during the active file-usage-graph build.
#[doc(hidden)]
pub fn pinned_file_usage_graph_prefetch<T: Send + Sync + 'static>(owner: usize) -> Option<Arc<T>> {
    let pins = FILE_USAGE_GRAPH_PREFETCH.with(|stack| stack.borrow().last().cloned().flatten())?;
    let value = pins
        .0
        .lock()
        .expect("file-usage-graph prefetch pins poisoned")
        .get(&owner)
        .cloned()?;
    Arc::downcast::<T>(value).ok()
}

/// Install only listing ownership, masking request state and its completion.
/// Attribution must be masked independently by the caller.
#[doc(hidden)]
pub fn push_request_listings(listings: &RequestListingsHandle) -> RequestStateGuard {
    push_request_slot_with(None, Some(listings.0.clone()))
}

/// Keep the current local request state while borrowing only another
/// request's listing holder for a bounded operation.
#[doc(hidden)]
pub fn push_current_request_state_with_listings(
    listings: &RequestListingsHandle,
) -> RequestStateGuard {
    let state = REQUEST_STATE.with(|stack| stack.borrow().last().cloned().flatten());
    push_request_slot_with(state, Some(listings.0.clone()))
}

/// Install `state` and its completion observer together with the holder a
/// transporting request captured.
pub fn push_request_state_with_completion_and_listings<T: RequestCompletion>(
    state: Option<Arc<T>>,
    listings: &RequestListingsHandle,
) -> RequestStateGuard {
    push_request_slot_with(
        state.map(|state| RequestState {
            payload: state.clone(),
            completion: Some(state),
        }),
        Some(listings.0.clone()),
    )
}

fn push_request_slot(state: Option<RequestState>) -> RequestStateGuard {
    push_request_slot_with(state, None)
}

/// `listings` is the holder a transported scope was handed; `None` inherits
/// the enclosing request's holder, or starts one when this scope is the
/// outermost request state. An explicitly empty state masks the holder too.
fn push_request_slot_with(
    state: Option<RequestState>,
    listings: Option<Option<RequestListings>>,
) -> RequestStateGuard {
    let depth = REQUEST_STATE.with(|stack| {
        let mut stack = stack.borrow_mut();
        stack.push(state.clone());
        stack.len()
    });
    let holder = match listings {
        Some(holder) => holder,
        None if state.is_none() => None,
        None => REQUEST_LISTINGS
            .with(|stack| stack.borrow().last().cloned().flatten())
            .or_else(|| Some(RequestListings::default())),
    };
    REQUEST_LISTINGS.with(|stack| stack.borrow_mut().push(holder));
    RequestStateGuard {
        state,
        depth,
        _thread: PhantomData,
    }
}

/// Current request state, without interpreting its opaque payload.
pub fn request_state<T: Any + Send + Sync>() -> Option<Arc<T>> {
    REQUEST_STATE
        .with(|stack| stack.borrow().last().cloned().flatten())
        .map(|state| {
            state
                .payload
                .downcast()
                .unwrap_or_else(|_| panic!("unexpected carried request state type"))
        })
}

/// A store failure belongs to the current request, including transported work.
pub fn request_store_failed() -> bool {
    REQUEST_STATE.with(|stack| {
        stack
            .borrow()
            .last()
            .and_then(Option::as_ref)
            .and_then(|state| state.completion.as_ref())
            .is_some_and(|completion| completion.store_failed())
    })
}

/// Restores the request state on the thread that installed it.
pub struct RequestStateGuard {
    state: Option<RequestState>,
    depth: usize,
    _thread: PhantomData<std::sync::MutexGuard<'static, ()>>,
}

impl Drop for RequestStateGuard {
    fn drop(&mut self) {
        REQUEST_STATE.with(|stack| {
            let mut stack = stack.borrow_mut();
            assert_eq!(
                stack.len(),
                self.depth,
                "request states must close in stack order"
            );
            REQUEST_LISTINGS.with(|listings| {
                listings
                    .borrow_mut()
                    .pop()
                    .expect("request listings stack underflow");
            });
            let popped = stack.pop().expect("carried request state stack underflow");
            assert!(
                match (&popped, &self.state) {
                    (Some(popped), Some(state)) => Arc::ptr_eq(&popped.payload, &state.payload),
                    (None, None) => true,
                    _ => false,
                },
                "carried request state must pop its own frame"
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::project_reads::{project_reads_suppressed, without_project_reads};

    #[test]
    fn resident_refusal_provenance_is_capture_local_and_transported() {
        #[derive(Default)]
        struct Attribution(Mutex<ReuseVerdict>);
        impl crate::analyzer::memo_attribution::ReadReuseRefusal for Attribution {
            fn refuse_read_reuse(&self) {}
        }
        impl ExecutionAttribution for Attribution {
            fn mark_execution_dependent(&self) -> bool {
                self.0
                    .lock()
                    .unwrap()
                    .join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
                true
            }
            fn mark_budget_refusal(&self) -> bool {
                self.0
                    .lock()
                    .unwrap()
                    .join_in(ReuseVerdict::ExecutionDependent(
                        ExecutionCause::BudgetRefusal,
                    ));
                true
            }
        }
        let unrelated = CarriedContext::current();
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let first = Arc::new(Attribution::default());
        {
            let _first = push_with_execution_attribution(first.clone());
            let nested = Arc::new(Attribution::default());
            {
                let _nested = push_with_execution_attribution(nested.clone());
                let carried = CarriedContext::current();
                std::thread::spawn(move || {
                    carried.run(|| {
                        record_resident_refusal();
                        mark_budget_refusal();
                    })
                })
                .join()
                .unwrap();
            }
            assert!(
                resident_refused_in_capture(),
                "child refusal reaches parent"
            );
            unrelated.run(|| assert!(!resident_refused_in_capture()));
            mark_budget_refusal();
            assert_eq!(
                *nested.0.lock().unwrap(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            );
        }
        let second = Arc::new(Attribution::default());
        {
            let _second = push_with_execution_attribution(second.clone());
            assert!(!resident_refused_in_capture());
            mark_budget_refusal();
        }
        assert_eq!(
            *first.0.lock().unwrap(),
            ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
        );
        assert_eq!(
            *second.0.lock().unwrap(),
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
        assert_eq!(evaluation.resident_refusals(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14266: producer metering must follow transported work without leaking between requests"
    )]
    fn rust_producer_meter_follows_transport_and_masks_unrelated_work() {
        let outside = CarriedContext::current();
        let meter = Arc::new(RustProducerMeter::new());
        assert!(with_top::<usize, _>(|top| top.is_none()));
        let _meter = meter.install();
        assert!(with_top::<usize, _>(|top| top.is_none()));
        let _frame = push(None);
        let carried = CarriedContext::current();
        std::thread::spawn(move || {
            carried.run(|| {
                assert!(charge_rust_producer_work(
                    RustProducerDimension::RouteQuestions,
                    2
                ));
                record_selected_admission_work(SelectedAdmissionCounter::FullRevalidations, 2);
            });
        })
        .join()
        .expect("meter worker");
        outside.run(|| {
            assert!(charge_rust_producer_work(
                RustProducerDimension::RouteQuestions,
                100
            ));
            record_selected_admission_work(SelectedAdmissionCounter::FullRevalidations, 100);
        });
        assert_eq!(meter.performed().rust_route_questions, 2);
        assert_eq!(meter.admission_performed().full_revalidations, 2);
        let nested = Arc::new(RustProducerMeter::new());
        {
            let _nested = nested.install();
            assert!(charge_rust_producer_work(
                RustProducerDimension::InventoryStatements,
                3
            ));
        }
        assert_eq!(nested.performed().rust_inventory_statements, 3);
        assert_eq!(meter.performed().rust_inventory_statements, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11775: a transported independent answer lost its request's operational store failure"
    )]
    fn request_completion_follows_transport_and_request_masking() {
        struct Completion(std::sync::atomic::AtomicBool);
        impl RequestCompletion for Completion {
            fn store_failed(&self) -> bool {
                self.0.load(std::sync::atomic::Ordering::Relaxed)
            }
        }
        let completion = Arc::new(Completion(std::sync::atomic::AtomicBool::new(false)));
        let _request = push_request_state_with_completion(Some(completion.clone()));
        let carried = CarriedContext::current();
        assert!(!request_store_failed());
        completion
            .0
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(request_store_failed());
        {
            let _empty = push_request_state(None);
            assert!(!request_store_failed());
        }
        assert!(request_store_failed());
        std::thread::spawn(move || carried.run(|| assert!(request_store_failed())))
            .join()
            .expect("transported completion worker");
        let _fresh = push_request_state_with_completion(Some(Arc::new(Completion(
            std::sync::atomic::AtomicBool::new(false),
        ))));
        assert!(!request_store_failed());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11534: policy completion must follow worker captures without leaking to siblings"
    )]
    fn completion_follows_transport_and_restores_siblings() {
        let outside = CarriedContext::current();
        let failed = Arc::new(Mutex::new(Vec::<String>::new()));
        {
            let _completion = push_completion(failed.clone());
            let execution = Arc::new(EvaluationExecution::default());
            let _execution = execution.install();
            let _capture = push(None);
            let carried = CarriedContext::current();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    carried.run(|| {
                        completion::<Mutex<Vec<String>>>()
                            .unwrap()
                            .lock()
                            .unwrap()
                            .push("store failure".into());
                        outside.run(|| {
                            assert!(completion::<Mutex<Vec<String>>>().is_none());
                        });
                        assert!(Arc::ptr_eq(
                            &failed,
                            &completion::<Mutex<Vec<String>>>().unwrap()
                        ));
                    });
                });
            });
        }
        assert_eq!(*failed.lock().unwrap(), ["store failure"]);
        assert!(completion::<Mutex<Vec<String>>>().is_none());
        let healthy = Arc::new(Mutex::new(Vec::<String>::new()));
        let _completion = push_completion(healthy.clone());
        assert!(
            completion::<Mutex<Vec<String>>>()
                .unwrap()
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: evaluation metadata incorrectly suppressed operation-local read refusal"
    )]
    fn metadata_inherits_read_attribution_disposition() {
        assert!(top::<String>().is_none());
        let empty_transport = CarriedContext::current();
        let evaluation = Arc::new(EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let _completion = push_completion(Arc::new(17_u32));
        let _hypothesis = push_hypothesis(Arc::new(19_u32));
        let _observer = push_refusal_observer(Arc::new(23_u32));
        // Metadata outside any read frame is no attribution scope (#17774).
        assert!(top::<String>().is_none());
        with_top::<String, _>(|slot| assert!(slot.is_none()));
        assert!(!refuse_read_reuse());
        assert!(evaluation.verdict().is_content());
        {
            let _empty = push(None);
            let _nested = evaluation.install();
            let _metadata = push_completion(Arc::new(29_u32));
            assert!(matches!(top::<String>(), Some(None)));
            with_top::<String, _>(|slot| assert!(matches!(slot, Some(None))));
            assert!(refuse_read_reuse());
            CarriedContext::current().run(|| {
                let _metadata = push_hypothesis(Arc::new(31_u32));
                assert!(matches!(top::<String>(), Some(None)));
                assert!(refuse_read_reuse());
            });
        }
        assert!(!refuse_read_reuse());
        empty_transport.run(|| {
            let _metadata = evaluation.install();
            assert!(matches!(top::<String>(), Some(None)));
            assert!(
                refuse_read_reuse(),
                "explicitly transported absence remains a boundary"
            );
        });
        assert!(!refuse_read_reuse());
        assert_eq!(*completion::<u32>().unwrap(), 17);
        assert_eq!(*hypothesis::<u32>().unwrap(), 19);
        assert_eq!(*refusal_observer::<u32>().unwrap(), 23);
        assert!(evaluation.verdict().is_content());
    }

    #[test]
    fn evaluation_verdict_survives_empty_frames_and_isolates_transported_requests() {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let failed = Arc::new(EvaluationExecution::default());
        let healthy = Arc::new(EvaluationExecution::default());
        std::thread::scope(|scope| {
            for (evaluation, dependent) in [(failed.clone(), true), (healthy.clone(), false)] {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    let _evaluation = evaluation.install();
                    let _empty_capture = push(None);
                    let context = CarriedContext::current();
                    std::thread::scope(|worker| {
                        worker.spawn(|| {
                            context.run(|| {
                                barrier.wait();
                                if dependent {
                                    mark_execution_dependent();
                                }
                            })
                        });
                    });
                    assert_eq!(evaluation.verdict().is_content(), !dependent);
                });
            }
        });
        assert!(!failed.verdict().is_content());
        assert!(healthy.verdict().is_content());
        // Transporting no evaluation must mask a receiving worker's scope.
        let empty = CarriedContext::current();
        let _evaluation = healthy.install();
        empty.run(mark_execution_dependent);
        assert!(healthy.verdict().is_content());
    }

    #[test]
    fn unrelated_pool_work_does_not_inherit_project_read_suppression() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let context = CarriedContext::current();
        let state = Arc::new(String::from("receiving request"));
        let _state = push_request_state(Some(state.clone()));
        pool.install(|| {
            without_project_reads(|| {
                // A worker can service another request while a maintenance
                // task is suspended in Rayon. That request owns its state.
                let _state = push_request_state(Some(state.clone()));
                context.run(|| {
                    assert!(!project_reads_suppressed());
                    assert!(request_state::<String>().is_none());
                });
                assert!(Arc::ptr_eq(&state, &request_state::<String>().unwrap()));
                assert!(project_reads_suppressed());
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    context.run(|| panic!("injected transported task failure"));
                }));
                assert!(panic.is_err());
                assert!(Arc::ptr_eq(&state, &request_state::<String>().unwrap()));
                assert!(project_reads_suppressed());
            });
            assert!(!project_reads_suppressed());
        });
    }

    #[test]
    fn nested_pool_work_preserves_project_read_suppression() {
        let outer = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let inner = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        let _frame = push(Some(Arc::new(42usize)));
        let state = Arc::new(String::from("owner request"));
        let _state = push_request_state(Some(state.clone()));
        let context = without_project_reads(CarriedContext::current);
        assert!(!project_reads_suppressed());
        outer.install(|| {
            assert!(!project_reads_suppressed());
            context.run(|| {
                assert!(project_reads_suppressed());
                assert_eq!(*top::<usize>().flatten().unwrap(), 42);
                assert!(Arc::ptr_eq(&state, &request_state::<String>().unwrap()));
                let nested = CarriedContext::current();
                inner.install(|| {
                    assert!(!project_reads_suppressed());
                    nested.run(|| {
                        assert!(project_reads_suppressed());
                        assert_eq!(*top::<usize>().flatten().unwrap(), 42);
                        assert!(Arc::ptr_eq(&state, &request_state::<String>().unwrap()));
                    });
                    assert!(!project_reads_suppressed());
                });
                assert!(project_reads_suppressed());
            });
            assert!(!project_reads_suppressed());
        });
        assert!(!project_reads_suppressed());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13095: two request workers each missed the reuse-verdict memo and answered one request from opposite sides of an ignore-file edit"
    )]
    fn request_workers_share_one_reuse_verdict() {
        let handle = RequestListingsHandle::fresh();
        let (started, started_rx) = std::sync::mpsc::channel();
        let answers = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                let _request = push_request_state_with_completion_and_listings(
                    Some(Arc::new(NoCompletion)),
                    &handle,
                );
                request_reuse_verdict((1, 1), || {
                    started.send(()).unwrap();
                    // The ignore file is edited while the first worker is checking.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    Some((true, None))
                })
            });
            started_rx.recv().unwrap();
            let second = scope.spawn(|| {
                let _request = push_request_state_with_completion_and_listings(
                    Some(Arc::new(NoCompletion)),
                    &handle,
                );
                // Run after the edit: a second computation would see it.
                request_reuse_verdict((1, 1), || Some((false, None)))
            });
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(answers, (Some(Some(true)), Some(Some(true))));
    }

    struct NoCompletion;
    impl RequestCompletion for NoCompletion {
        fn store_failed(&self) -> bool {
            false
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13095: a listing worker read the request's reuse verdict before taking the lock a point worker records it under"
    )]
    fn a_private_observation_sees_the_verdict_recorded_before_it_runs() {
        let handle = RequestListingsHandle::fresh();
        let _request =
            push_request_state_with_completion_and_listings(Some(Arc::new(NoCompletion)), &handle);
        assert_eq!(
            request_reuse_verdict((7, 1), || Some((true, Some([9; 32])))),
            Some(Some(true))
        );
        let mut seen = None;
        request_private_listing((7, 1), |basis| {
            seen = Some(basis);
            Err(std::io::Error::other("stop"))
        })
        .expect("a request scope is installed")
        .err()
        .expect("the observation stopped");
        assert_eq!(seen, Some(Some([9; 32])));
        assert_eq!(request_reuse_basis((7, 1)), Some([9; 32]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13095: a point lookup that lost the holder lock to a listing worker still reused the retained matcher"
    )]
    fn a_published_request_listing_overrides_a_late_reuse_verdict() {
        use crate::analyzer::project::{ObservedWorkspaceFileListing, TestProject};
        let handle = RequestListingsHandle::fresh();
        let _request =
            push_request_state_with_completion_and_listings(Some(Arc::new(NoCompletion)), &handle);
        let project = TestProject::new(std::env::temp_dir(), crate::analyzer::Language::Rust);
        let observed = ObservedWorkspaceFileListing::from_uncertified_listing(
            &project,
            crate::analyzer::project::SharedWorkspaceFileListing::new(
                Arc::default(),
                Arc::default(),
            ),
            &Default::default(),
        );
        request_private_listing((3, 1), |_| Ok((observed, Default::default())))
            .expect("a request scope is installed")
            .expect("the listing was observed");
        let mut computed = false;
        let verdict = request_reuse_verdict((3, 1), || {
            computed = true;
            Some((true, None))
        });
        assert_eq!(verdict, Some(Some(false)));
        assert!(!computed, "the retained matcher was consulted");
    }

    /// A request-held listing observed with its own `witness`, certified.
    fn observed_with(
        root: &std::path::Path,
        witness: Option<[u8; 32]>,
    ) -> crate::analyzer::project::ObservedWorkspaceFileListing {
        use crate::analyzer::project::{
            BifrostIgnoreMatcher, CapturedWorkspaceSelection, ObservedWorkspaceFileListing,
            RetainedIgnoreObservation, SharedWorkspaceFileListing, TestProject,
        };
        let project = TestProject::new(root, crate::analyzer::Language::Rust);
        let mut observed = ObservedWorkspaceFileListing::from_uncertified_listing(
            &project,
            SharedWorkspaceFileListing::from_parts_witnessed(
                Arc::default(),
                Arc::default(),
                Arc::default(),
                witness,
            ),
            &Default::default(),
        );
        observed.selection = CapturedWorkspaceSelection::Matcher {
            matcher: Ok(Arc::new(
                BifrostIgnoreMatcher::build_with(root, &Default::default(), |_| Ok(None)).unwrap(),
            )),
            lineage: None,
            git_backed: false,
        };
        observed.ignore_observation = RetainedIgnoreObservation::Ok;
        observed
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19773: request binding promoted a witness the request's own listing never earned"
    )]
    fn request_binding_keeps_the_owner_handle_and_distrusts_unearned_witnesses() {
        use crate::analyzer::project::RetainedIgnoreObservation;
        use crate::analyzer::project_reads::ProjectReadReceipt;
        let root = std::env::temp_dir();
        let receipt = ProjectReadReceipt {
            listing: Some([1; 32]),
            inventory: Some([2; 32]),
            ignore_rules: Some([3; 32]),
            ..Default::default()
        };
        let is_ok = |observed: &crate::analyzer::project::ObservedWorkspaceFileListing| {
            matches!(observed.ignore_observation, RetainedIgnoreObservation::Ok)
        };
        // (held witness, owner witness, owner handle's witness is trusted)
        for (view, held, owner, trusted) in [
            (21, None, Some([5; 32]), false),
            (22, Some([4; 32]), Some([5; 32]), false),
            (23, Some([5; 32]), Some([5; 32]), true),
            (24, Some([5; 32]), None, true),
            (25, None, None, true),
        ] {
            let handle = RequestListingsHandle::fresh();
            let _request = push_request_state_with_completion_and_listings(
                Some(Arc::new(NoCompletion)),
                &handle,
            );
            bind_request_listing((view, 1), observed_with(&root, held), receipt.clone()).unwrap();
            let owner_observed = observed_with(&root, owner);
            let owner_handle = owner_observed.listing.clone();
            let (bound, _) =
                bind_request_listing((view, 1), owner_observed, receipt.clone()).unwrap();
            assert!(
                bound.listing.ptr_eq(&owner_handle),
                "{held:?} {owner:?}: the owner's own handle stays the request's"
            );
            assert_eq!(bound.listing.witness(), owner, "{held:?} {owner:?}");
            assert_eq!(is_ok(&bound), trusted, "{held:?} {owner:?}");
        }
        // A typed cause already held by the request survives an owner
        // listing with a witness the request's own listing never earned.
        let handle = RequestListingsHandle::fresh();
        let _request =
            push_request_state_with_completion_and_listings(Some(Arc::new(NoCompletion)), &handle);
        let mut unconfirmed = observed_with(&root, None);
        unconfirmed.ignore_observation = RetainedIgnoreObservation::InputsUnconfirmed(
            crate::analyzer::project::InputReceiptUnavailable::new(
                &root,
                std::io::Error::other("racy ignore input"),
            ),
        );
        bind_request_listing((31, 1), unconfirmed, receipt.clone()).unwrap();
        let (bound, _) = bind_request_listing(
            (31, 1),
            observed_with(&root, Some([5; 32])),
            receipt.clone(),
        )
        .unwrap();
        assert!(
            matches!(
                bound.ignore_observation,
                RetainedIgnoreObservation::InputsUnconfirmed(_)
            ),
            "{:?}",
            bound.ignore_observation
        );
    }
}

#[cfg(test)]
mod active_scan_input_tests {
    use super::*;

    #[derive(Default)]
    struct DropProbe {
        inputs: std::sync::OnceLock<std::sync::Weak<ActiveScanInputs>>,
    }
    impl Drop for DropProbe {
        fn drop(&mut self) {
            let inputs = self.inputs.get().unwrap().upgrade().unwrap();
            assert!(
                inputs.state.try_lock().is_ok(),
                "bundles must drop outside state lock"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: scan input scopes release bundles outside locks on unwind"
    )]
    fn scan_scope_drains_outside_mutex_even_on_unwind() {
        let result = std::panic::catch_unwind(|| {
            let guard = ActiveScanInputsGuard::enter();
            let probe = active_scan_input_bundle::<DropProbe>(1).unwrap();
            probe
                .inputs
                .set(Arc::downgrade(guard.inputs.as_ref().unwrap()))
                .unwrap();
            drop(probe);
            panic!("exercise unwind");
        });
        assert!(result.is_err());
        assert!(active_scan_input_bundle::<DropProbe>(1).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22182: scan input ownership must not escape the outer scan"
    )]
    fn active_scan_context_propagates_and_closes() {
        let guard = ActiveScanInputsGuard::enter();
        let first = active_scan_input_bundle::<Vec<u8>>(5).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &active_scan_input_bundle::<Vec<u8>>(5).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &active_scan_input_bundle::<Vec<u8>>(6).unwrap()
        ));
        assert!(active_scan_input_bundle::<String>(5).is_some());
        let context = CarriedContext::current();
        std::thread::scope(|scope| {
            let context = context.clone();
            let expected = first.clone();
            scope.spawn(move || {
                context.run(|| {
                    assert!(Arc::ptr_eq(
                        &expected,
                        &active_scan_input_bundle::<Vec<u8>>(5).unwrap()
                    ))
                })
            });
        });
        {
            let _nested = ActiveScanInputsGuard::enter();
            assert!(Arc::ptr_eq(
                &first,
                &active_scan_input_bundle::<Vec<u8>>(5).unwrap()
            ));
        }
        drop(guard);
        context.run(|| assert!(active_scan_input_bundle::<Vec<u8>>(5).is_none()));
    }
}
