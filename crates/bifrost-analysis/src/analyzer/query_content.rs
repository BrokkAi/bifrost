//! Domain-owned completion evidence. Ownership never changes public reasons.
use super::i_analyzer::{CapturedCause, CapturedSet};
use super::semantic::StableDigest;
use super::{IAnalyzer, QueryReadIncomplete, ReadKey};
use brokk_bifrost_store_api::cache_budget::RetainedHeap;
use std::fmt::Debug;
use std::sync::Arc;

/// Inputs of the actual bounded acquisition that produced a content gap.
/// Validation cannot build a missing acquisition or replace its registration.
#[doc(hidden)]
pub trait QueryContentInputs: Debug + Send + Sync {
    fn current(&self, analyzer: &dyn IAnalyzer) -> bool;
    /// Whether the acquisition is still the one its owner registered, with
    /// every live check of [`Self::current`] except re-reading the inputs
    /// themselves (for JVM gaps: selection, configuration and the shared
    /// inventory generation). Checked on every reuse of a verdict that
    /// [`Self::current`] already proved in this pass, so an acquisition
    /// evicted, replaced or overtaken by another provider's publication
    /// mid-pass is never reused. Inputs with no registration have nothing to
    /// lose.
    fn registration_current(&self, _analyzer: &dyn IAnalyzer) -> bool {
        true
    }
    /// Heap payload, excluding this object's inline Arc allocation.
    fn retained_heap(&self, heap: &mut RetainedHeap);
}

/// A language owner's immutable, typed emission from a checked acquisition.
#[doc(hidden)]
pub trait OwnedQueryContentGap: Debug + Send + Sync {
    fn reason(&self) -> &QueryReadIncomplete;
    fn semantic_key(&self) -> StableDigest;
    fn inputs(&self) -> &Arc<dyn QueryContentInputs>;
    /// Additional canonical inputs of this emission, used only for private coverage.
    fn emission_input_keys(&self) -> &[ReadKey];
    /// Validate this emission even when its shared acquisition was already checked.
    ///
    /// This result must be a function of [`Self::emission_input_keys`] and
    /// `analyzer` only: `CauseCoverage::inputs_current` deduplicates owners
    /// with equal `emission_input_keys()` slices within one coverage check and
    /// calls this method only once per distinct slice.
    fn emission_inputs_current(&self, analyzer: &dyn IAnalyzer) -> bool;
    /// Heap payload, excluding this object's inline Arc allocation.
    fn retained_heap(&self, heap: &mut RetainedHeap);
}

/// Record once through the ordinary completion and ledger channels.
#[doc(hidden)]
pub fn record_owned_query_content_gap(
    _analyzer: &dyn IAnalyzer,
    gap: Arc<dyn OwnedQueryContentGap>,
) {
    super::i_analyzer::record_cause_on_current_contexts(&CapturedCause::owned(gap));
}

/// Verdicts of [`QueryContentInputs::current`] within one verification pass,
/// keyed by acquisition identity. `Weak` keeps the allocation's address from
/// being reused while the entry lives, without keeping an evicted witness or
/// its captured read keys alive. Memory only, and it lives no longer than the
/// pass, so a later request re-verifies against the bytes it finds.
#[derive(Debug, Default)]
pub(crate) struct VerifiedInputs {
    verdicts: std::collections::HashMap<usize, (std::sync::Weak<dyn QueryContentInputs>, bool)>,
}

impl VerifiedInputs {
    fn key(inputs: &Arc<dyn QueryContentInputs>) -> usize {
        Arc::as_ptr(inputs) as *const () as usize
    }

    fn get(&self, inputs: &Arc<dyn QueryContentInputs>) -> Option<bool> {
        let (witness, current) = self.verdicts.get(&Self::key(inputs))?;
        (witness.strong_count() > 0 && std::sync::Weak::ptr_eq(witness, &Arc::downgrade(inputs)))
            .then_some(*current)
    }

    fn insert(&mut self, inputs: &Arc<dyn QueryContentInputs>, current: bool) {
        if self.verdicts.capacity() > 0 && self.verdicts.len() == self.verdicts.capacity() {
            self.verdicts
                .retain(|_, (witness, _)| witness.strong_count() > 0);
        }
        self.verdicts
            .insert(Self::key(inputs), (Arc::downgrade(inputs), current));
    }
}

/// Coverage is observed before presentation dedup. In particular an unowned
/// duplicate cannot disappear behind the first, owned presentation cause.
#[derive(Clone, Debug, Default)]
pub(crate) struct CauseCoverage {
    owned: Vec<Arc<CapturedCause>>,
    owned_by_key: std::collections::HashMap<StableDigest, Vec<usize>>,
    unowned: CapturedSet,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for CauseCoverage {
    fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::allocated();
        self.retained_heap(&mut heap);
        std::mem::size_of::<Self>().saturating_add(heap.bytes())
    }
}

impl CauseCoverage {
    pub(super) fn observe(&mut self, cause: &Arc<CapturedCause>) {
        let Some(owner) = cause.content_owner() else {
            self.unowned.insert(cause);
            return;
        };
        // Semantic keys separate distinct lookup spans. Confirm the full identity
        // inside a bucket, retaining first-seen order in `owned`.
        let bucket = self.owned_by_key.entry(owner.semantic_key()).or_default();
        if !bucket.iter().any(|&index| {
            let seen = &self.owned[index];
            let previous = seen.content_owner().expect("owned coverage");
            previous.semantic_key() == owner.semantic_key()
                && seen.reason() == cause.reason()
                && Arc::ptr_eq(previous.inputs(), owner.inputs())
                && previous.emission_input_keys() == owner.emission_input_keys()
        }) {
            bucket.push(self.owned.len());
            self.owned.push(Arc::clone(cause));
        }
    }

    pub(super) fn extend(&mut self, other: &Self) {
        for cause in other.events() {
            self.observe(cause);
        }
    }

    pub(super) fn events(&self) -> impl Iterator<Item = &Arc<CapturedCause>> {
        self.owned.iter().chain(self.unowned.items.iter())
    }

    pub(crate) fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.vec(&self.owned);
        heap.map(&self.owned_by_key);
        for bucket in self.owned_by_key.values() {
            heap.vec(bucket);
        }
        self.unowned.retained_heap(heap);
        for cause in &self.owned {
            CapturedCause::retained_heap(cause, heap);
        }
    }

    pub(crate) fn is_owned(&self) -> bool {
        self.unowned.items.is_empty()
    }

    /// Whether every owner's shared acquisition inputs and emission inputs
    /// still hold at the head. `verified` carries acquisition verdicts across
    /// the coverages of one verification pass: callers that share a fill share
    /// one acquisition, and checking it can re-hash every resolved archive.
    pub(crate) fn inputs_current(
        &self,
        analyzer: &dyn IAnalyzer,
        verified: &mut VerifiedInputs,
    ) -> bool {
        // A receipt or outgoing coverage entry may contain many unresolved-site
        // emissions sharing one acquisition and one model-input digest. Check
        // each distinct acquisition and each distinct canonical emission-input
        // slice once within this coverage check, preserving live registration
        // revalidation and quiet isolation without caching model inputs across
        // hits.
        let mut checked_inputs = std::collections::HashSet::new();
        let mut checked_emissions = std::collections::HashSet::new();
        for owner in self.owners() {
            let input_id = Arc::as_ptr(owner.inputs()) as *const () as usize;
            if checked_inputs.insert(input_id) {
                let current = match verified.get(owner.inputs()) {
                    Some(current) => current && owner.inputs().registration_current(analyzer),
                    None => {
                        let (current, admissible) =
                            super::i_analyzer::with_quiet_read_verification(analyzer, || {
                                owner.inputs().current(analyzer)
                            });
                        // An inadmissible check (cancelled, failed or incomplete)
                        // proved nothing, so it is never remembered as a verdict.
                        if !admissible {
                            return false;
                        }
                        verified.insert(owner.inputs(), current);
                        current
                    }
                };
                if !current {
                    return false;
                }
            }
            if checked_emissions.insert(owner.emission_input_keys()) {
                let (current, admissible) =
                    super::i_analyzer::with_quiet_read_verification(analyzer, || {
                        owner.emission_inputs_current(analyzer)
                    });
                if !current || !admissible {
                    return false;
                }
            }
        }
        true
    }

    pub(crate) fn owners(&self) -> impl Iterator<Item = &Arc<dyn OwnedQueryContentGap>> {
        self.owned
            .iter()
            .map(|cause| cause.content_owner().expect("owned coverage"))
    }
}

/// Store failures have two recording origins with different completion walks.
/// Retain the first event of each origin/reason, independently of presentation
/// dedup, so a raw failure cannot erase an explicitly typed equal cause.
#[derive(Clone, Debug)]
pub(super) enum StoreCompletionEvent {
    Raw(Arc<CapturedCause>),
    Typed(Arc<CapturedCause>),
}

impl StoreCompletionEvent {
    fn cause(&self) -> &Arc<CapturedCause> {
        match self {
            Self::Raw(cause) | Self::Typed(cause) => cause,
        }
    }

    pub(super) fn record_into(self, events: &mut Vec<Self>) {
        debug_assert!(matches!(
            self.cause().reason().base_cause(),
            QueryReadIncomplete::StoreFailure(_)
        ));
        if !events.iter().any(|seen| {
            std::mem::discriminant(seen) == std::mem::discriminant(&self)
                && seen.cause().reason() == self.cause().reason()
        }) {
            events.push(self);
        }
    }

    fn replay(&self) {
        match self {
            Self::Raw(cause) => {
                let QueryReadIncomplete::StoreFailure(error) = cause.reason() else {
                    unreachable!("raw store recording has no lookup annotation");
                };
                super::i_analyzer::replay_captured_store_cause(cause, error.clone());
            }
            Self::Typed(cause) => super::i_analyzer::replay_captured_cause(cause),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CapturedCompletion {
    pub(crate) causes: Vec<Arc<CapturedCause>>,
    pub(crate) coverage: CauseCoverage,
    pub(super) store_events: Vec<StoreCompletionEvent>,
}

impl CapturedCompletion {
    pub(crate) fn is_empty(&self) -> bool {
        self.causes.is_empty()
            && self.coverage.events().next().is_none()
            && self.store_events.is_empty()
    }

    pub(crate) fn reasons(&self) -> Vec<QueryReadIncomplete> {
        self.causes
            .iter()
            .map(|cause| cause.reason().clone())
            .collect()
    }

    pub(crate) fn extend(&mut self, other: &Self) {
        self.append_unfinalized(other);
        self.finalize();
    }

    pub(crate) fn append_unfinalized(&mut self, other: &Self) {
        self.causes.extend(other.causes.iter().cloned());
        self.coverage.extend(&other.coverage);
        for event in &other.store_events {
            event.clone().record_into(&mut self.store_events);
        }
    }

    pub(crate) fn finalize(&mut self) {
        let mut set = CapturedSet::default();
        for cause in &self.causes {
            set.insert(cause);
        }
        self.causes = set.items;
        self.causes.sort_by(|a, b| a.order_key().cmp(b.order_key()));
    }

    fn import_coverage(&self) {
        // Import coverage using exactly the same completion ancestry as each
        // original cause. This writes no ledger/error/evaluation channel.
        for cause in self.coverage.events() {
            super::i_analyzer::import_cause_coverage(cause);
        }
    }

    pub(crate) fn replay(&self) {
        self.import_coverage();
        super::common::replay_captured_causes(&self.causes);
    }

    /// Ordinary memo fills already forwarded operational effects and are never
    /// retained after them. Replay only stable causes, preserving their owners.
    pub(crate) fn replay_stable(&self) {
        self.import_coverage();
        for cause in &self.causes {
            if !cause.reason().is_execution_dependent() {
                super::i_analyzer::replay_captured_cause(cause);
            }
        }
    }

    pub(crate) fn replay_query_completion(&self) {
        self.import_coverage();
        // Preserve the original store-event order. A raw error followed by
        // an equal typed cause shares its side-channel identity; reversing the
        // events would create a second error. Neither origin enters reason
        // equality, presentation keys or ownership dedup.
        for event in &self.store_events {
            event.replay();
        }
        for cause in &self.causes {
            if matches!(
                cause.reason().base_cause(),
                QueryReadIncomplete::StoreFailure(_)
            ) {
                debug_assert!(
                    self.store_events
                        .iter()
                        .any(|event| event.cause().reason() == cause.reason())
                );
            } else {
                super::i_analyzer::replay_captured_cause(cause);
            }
        }
    }

    pub(crate) fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.vec(&self.causes);
        for cause in &self.causes {
            CapturedCause::retained_heap(cause, heap);
        }
        self.coverage.retained_heap(heap);
        heap.vec(&self.store_events);
        for event in &self.store_events {
            CapturedCause::retained_heap(event.cause(), heap);
        }
    }

    #[cfg(test)]
    pub(crate) fn unowned(reasons: &[QueryReadIncomplete]) -> Self {
        let causes: Vec<_> = reasons.iter().cloned().map(CapturedCause::new).collect();
        let mut coverage = CauseCoverage::default();
        for cause in &causes {
            coverage.observe(cause);
        }
        let mut store_events = Vec::new();
        for cause in &causes {
            if matches!(
                cause.reason().base_cause(),
                QueryReadIncomplete::StoreFailure(_)
            ) {
                StoreCompletionEvent::Typed(Arc::clone(cause)).record_into(&mut store_events);
            }
        }
        Self {
            causes,
            coverage,
            store_events,
        }
    }
}

pub(super) fn retained_reason(reason: &QueryReadIncomplete, heap: &mut RetainedHeap) {
    match reason {
        QueryReadIncomplete::Attributed(data) => heap.arc(data, |data, heap| {
            let lookup = data.lookup();
            retained_file(&lookup.file, heap);
            heap.add_allocation(lookup.name.len());
            retained_reason(data.cause(), heap);
        }),
        QueryReadIncomplete::StructureUnavailable(file) => retained_file(file, heap),
        QueryReadIncomplete::ArtifactUnavailable(text) => heap.add_allocation(text.len()),
        // Native reasons retain public evidence and typed fields beside their
        // identity text, so charge the whole reason rather than the text alone.
        QueryReadIncomplete::SemanticEvidenceGap(_)
        | QueryReadIncomplete::SemanticEvidenceUnavailable(_) => {
            heap.add_allocation(reason.retained_payload_bytes())
        }
        QueryReadIncomplete::RouteEvidenceGap(gap) => {
            heap.add_allocation(std::mem::size_of_val(gap.as_ref()));
            heap.add_allocation(gap.payload_bytes());
        }
        QueryReadIncomplete::StoreFailure(error) => {
            heap.add_allocation(error.retained_message_capacity())
        }
        QueryReadIncomplete::Cancelled
        | QueryReadIncomplete::ProviderNotPrepared
        | QueryReadIncomplete::BudgetRefusal
        | QueryReadIncomplete::InternalInvariant(_)
        | QueryReadIncomplete::SemanticModelsPending
        | QueryReadIncomplete::GapOrigin(_)
        | QueryReadIncomplete::ProofStopped { .. } => {}
    }
}

fn retained_file(file: &super::ProjectFile, heap: &mut RetainedHeap) {
    let (owner, root, capacity) = file.retained_parts();
    heap.arc(owner, |_, heap| {
        heap.add_allocation(capacity);
        heap.arc(root, |_, _| {});
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::analyzer::i_analyzer::{
        QueryReadReceipt, capture_current_query_reads, capture_memo_partition,
        record_current_query_incomplete, with_quiet_read_verification,
    };
    use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone, Copy, Debug)]
    enum RawFailure {
        Unattributed,
        Reuse,
        Persistence,
        Store,
        Execution,
        Budget,
        NonContent,
    }
    impl RawFailure {
        const ALL: [Self; 7] = [
            Self::Unattributed,
            Self::Reuse,
            Self::Persistence,
            Self::Store,
            Self::Execution,
            Self::Budget,
            Self::NonContent,
        ];
        fn emit(self, analyzer: &dyn IAnalyzer) {
            use crate::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
            match self {
                Self::Unattributed => analyzer.record_unattributed_read(),
                Self::Reuse => analyzer.refuse_read_reuse(),
                Self::Persistence => {
                    super::super::i_analyzer::record_persistence_refusals(analyzer, 1)
                }
                Self::Store => super::super::i_analyzer::record_store_failure(analyzer),
                Self::Execution => analyzer.mark_execution_dependent_reads(1),
                Self::Budget => {
                    analyzer.mark_execution_dependent_reads(1);
                    analyzer.record_budget_dependences(1);
                }
                Self::NonContent => {
                    analyzer.mark_execution_dependent_reads(1);
                    analyzer.join_reuse_verdict(ReuseVerdict::ExecutionDependent(
                        ExecutionCause::Other,
                    ));
                }
            }
        }
        fn assert_recorded(
            self,
            channels: brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
        ) {
            match self {
                Self::Unattributed => assert_eq!(channels.unattributed_reads, 1),
                Self::Reuse => assert!(channels.reuse_refused),
                Self::Persistence => assert_eq!(channels.persistence_refusals, 1),
                Self::Store => {
                    assert!(channels.store_failed);
                    assert!(channels.reuse_refused);
                }
                Self::Execution => assert_eq!(channels.execution_dependences, 1),
                Self::Budget => {
                    assert_eq!(channels.execution_dependences, 1);
                    assert_eq!(channels.budget_dependences, 1);
                }
                Self::NonContent => assert!(!channels.explicit_verdict.is_content()),
            }
        }
    }

    #[derive(Debug)]
    struct RawInputs {
        raw: RawFailure,
        nested: bool,
    }
    impl QueryContentInputs for RawInputs {
        fn current(&self, analyzer: &dyn IAnalyzer) -> bool {
            let work = || {
                analyzer.record_read(crate::analyzer::ReadKey::Configuration(
                    StableDigest::sha256(b"provisional input"),
                ));
                self.raw.emit(analyzer);
            };
            if self.nested {
                QueryReadReceipt::capture(analyzer, work);
            } else {
                work();
            }
            true
        }
        fn retained_heap(&self, _: &mut RetainedHeap) {}
    }

    #[derive(Debug)]
    struct RetainedRawInputs(QueryReadReceipt);
    impl QueryContentInputs for RetainedRawInputs {
        fn current(&self, analyzer: &dyn IAnalyzer) -> bool {
            self.0.replay(analyzer);
            true
        }
        fn retained_heap(&self, heap: &mut RetainedHeap) {
            self.0.retained_heap(heap);
        }
    }

    #[derive(Debug)]
    struct Inputs {
        retained: AtomicBool,
        dirty: bool,
    }
    impl QueryContentInputs for Inputs {
        fn current(&self, _: &dyn IAnalyzer) -> bool {
            if self.dirty {
                record_current_query_incomplete(QueryReadIncomplete::ArtifactUnavailable(
                    "unowned probe".into(),
                ));
            }
            self.retained.load(Ordering::Relaxed)
        }
        fn retained_heap(&self, _: &mut RetainedHeap) {}
    }
    #[derive(Debug)]
    struct Gap {
        key: StableDigest,
        reason: QueryReadIncomplete,
        inputs: Arc<dyn QueryContentInputs>,
    }
    impl OwnedQueryContentGap for Gap {
        fn reason(&self) -> &QueryReadIncomplete {
            &self.reason
        }
        fn semantic_key(&self) -> StableDigest {
            self.key
        }
        fn inputs(&self) -> &Arc<dyn QueryContentInputs> {
            &self.inputs
        }
        fn emission_input_keys(&self) -> &[ReadKey] {
            &[]
        }
        fn emission_inputs_current(&self, _: &dyn IAnalyzer) -> bool {
            true
        }
        fn retained_heap(&self, heap: &mut RetainedHeap) {
            retained_reason(&self.reason, heap);
        }
    }
    fn gap(inputs: Arc<dyn QueryContentInputs>) -> Arc<dyn OwnedQueryContentGap> {
        Arc::new(Gap {
            key: StableDigest::sha256(b"test-only acquired missing coordinate"),
            reason: QueryReadIncomplete::ArtifactUnavailable("missing test artifact".into())
                .attributed(super::super::i_analyzer::QueryLookupProvenance {
                    file: ProjectFile::new(std::env::current_dir().unwrap(), "Caller.java"),
                    byte_span: 10..16,
                    name: "Helper".into(),
                    tier: "same-package",
                }),
            inputs,
        })
    }

    pub(crate) fn owned_gap_for_test(
        reason: QueryReadIncomplete,
        key: StableDigest,
    ) -> Arc<dyn OwnedQueryContentGap> {
        Arc::new(Gap {
            key,
            reason,
            inputs: Arc::new(Inputs {
                retained: AtomicBool::new(true),
                dirty: false,
            }),
        })
    }

    #[derive(Debug)]
    struct EmissionGap {
        base: Arc<dyn OwnedQueryContentGap>,
        keys: [ReadKey; 1],
        raw: Option<RawFailure>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl OwnedQueryContentGap for EmissionGap {
        fn reason(&self) -> &QueryReadIncomplete {
            self.base.reason()
        }
        fn semantic_key(&self) -> StableDigest {
            self.base.semantic_key()
        }
        fn inputs(&self) -> &Arc<dyn QueryContentInputs> {
            self.base.inputs()
        }
        fn emission_input_keys(&self) -> &[ReadKey] {
            &self.keys
        }
        fn emission_inputs_current(&self, analyzer: &dyn IAnalyzer) -> bool {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if let Some(raw) = self.raw {
                raw.emit(analyzer);
            }
            true
        }
        fn retained_heap(&self, heap: &mut RetainedHeap) {
            heap.arc(&self.base, |base, heap| base.retained_heap(heap));
        }
    }

    #[test]
    #[hardwon("#10470: private emission proofs were deduplicated by shared artifact identity")]
    fn distinct_emission_inputs_survive_receipts_and_each_strict_check() {
        for family in ["query", "deferred", "cache", "memo", "partition", "current"] {
            for reversed in [false, true] {
                for raw in RawFailure::ALL {
                    let analyzer = MultiAnalyzer::default();
                    let base = gap(Arc::new(Inputs {
                        retained: AtomicBool::new(true),
                        dirty: false,
                    }));
                    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let good: Arc<dyn OwnedQueryContentGap> = Arc::new(EmissionGap {
                        base: Arc::clone(&base),
                        keys: [ReadKey::Models(StableDigest::sha256(
                            b"first model authority",
                        ))],
                        raw: None,
                        calls: Arc::clone(&calls),
                    });
                    let bad: Arc<dyn OwnedQueryContentGap> = Arc::new(EmissionGap {
                        base,
                        keys: [ReadKey::Models(StableDigest::sha256(
                            b"second model authority",
                        ))],
                        raw: Some(raw),
                        calls: Arc::clone(&calls),
                    });
                    let replay = {
                        let _isolate = AnalyzerQueryScope::for_advisory_read(&analyzer);
                        retained_replay(family, &analyzer, || {
                            let pair = if reversed {
                                [&bad, &good]
                            } else {
                                [&good, &bad]
                            };
                            for _ in 0..16 {
                                for item in pair {
                                    record_owned_query_content_gap(&analyzer, Arc::clone(item));
                                }
                            }
                        })
                    };
                    for _ in 0..2 {
                        let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, &replay);
                        assert_eq!(receipt.completion().causes.len(), 1);
                        assert_eq!(receipt.completion().coverage.owners().count(), 2);
                        let before = calls.load(Ordering::Relaxed);
                        assert!(
                            !receipt
                                .completion()
                                .coverage
                                .inputs_current(&analyzer, &mut VerifiedInputs::default())
                        );
                        assert_eq!(
                            calls.load(Ordering::Relaxed) - before,
                            if reversed { 1 } else { 2 }
                        );
                    }
                }
            }
        }
    }

    pub(crate) fn with_emission_key_for_test(
        base: Arc<dyn OwnedQueryContentGap>,
        key: ReadKey,
    ) -> Arc<dyn OwnedQueryContentGap> {
        Arc::new(EmissionGap {
            base,
            keys: [key],
            raw: None,
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    fn retained_replay<'a>(
        family: &str,
        analyzer: &'a MultiAnalyzer,
        emit: impl FnOnce(),
    ) -> Box<dyn Fn() + 'a> {
        match family {
            "query" => {
                let (_, receipt) = QueryReadReceipt::capture(analyzer, emit);
                Box::new(move || receipt.replay(analyzer))
            }
            "deferred" => {
                let (_, receipt) = QueryReadReceipt::capture_deferred(analyzer, emit);
                Box::new(move || receipt.replay(analyzer))
            }
            "cache" => {
                let (_, receipt) = super::super::common::capture_query_cache_build(analyzer, emit);
                Box::new(move || receipt.replay())
            }
            "memo" => {
                let (_, receipt) =
                    super::super::usages::common::MemoCompletionReceipt::capture(analyzer, emit);
                Box::new(move || receipt.replay())
            }
            "partition" => {
                let (_, receipt) =
                    QueryReadReceipt::capture(analyzer, || capture_memo_partition(analyzer, emit));
                Box::new(move || receipt.replay(analyzer))
            }
            "current" => {
                let (_, _, completion) = capture_current_query_reads(emit);
                Box::new(move || completion.replay())
            }
            _ => unreachable!(),
        }
    }

    #[test]
    #[hardwon("#10470: semantic dedup concealed an unowned duplicate behind a retained owned gap")]
    fn unowned_duplicates_survive_every_receipt_and_repeated_lower_hits() {
        for family in ["query", "deferred", "cache", "memo", "partition", "current"] {
            for owned_first in [false, true] {
                let analyzer = MultiAnalyzer::default();
                let owned = gap(Arc::new(Inputs {
                    retained: AtomicBool::new(true),
                    dirty: false,
                }));
                let replay = {
                    let _isolate = AnalyzerQueryScope::for_advisory_read(&analyzer);
                    retained_replay(family, &analyzer, || {
                        if owned_first {
                            record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
                        }
                        record_current_query_incomplete(owned.reason().clone());
                        if !owned_first {
                            record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
                        }
                    })
                };
                // The lower receipt exists before this consumer's capture.
                for _ in 0..2 {
                    let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, &replay);
                    assert_eq!(
                        receipt.incomplete_reasons(),
                        &[owned.reason().clone()],
                        "{family}"
                    );
                    assert!(
                        !receipt.completion().coverage.is_owned(),
                        "{family}, owned_first={owned_first}"
                    );
                    assert_eq!(receipt.completion().causes.len(), 1);
                    let lower = Arc::clone(&receipt.completion().causes[0]);
                    let (_, repeated) =
                        QueryReadReceipt::capture_deferred(&analyzer, || receipt.replay(&analyzer));
                    assert!(Arc::ptr_eq(&lower, &repeated.completion().causes[0]));
                    assert!(!repeated.completion().coverage.is_owned());
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#10470: a retained ownership witness could grow per repeated emission or certify a dirty probe"
    )]
    fn ownership_is_bounded_and_inputs_remain_strict() {
        let analyzer = MultiAnalyzer::default();
        let input = Arc::new(Inputs {
            retained: AtomicBool::new(true),
            dirty: false,
        });
        let owned = gap(input.clone());
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
        let charge = |completion: CapturedCompletion| {
            let mut heap = RetainedHeap::allocated();
            completion.retained_heap(&mut heap);
            heap.total()
        };
        let before = charge(scope.captured_completion());
        for _ in 0..10_000 {
            record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
        }
        let completion = scope.captured_completion();
        assert_eq!(completion.causes.len(), 1);
        assert_eq!(completion.coverage.owned.len(), 1);
        assert_eq!(charge(completion), before);
        assert!(with_quiet_read_verification(&analyzer, || owned.inputs().current(&analyzer)).1);
        input.retained.store(false, Ordering::Relaxed);
        assert!(
            !with_quiet_read_verification(&analyzer, || owned.inputs().current(&analyzer)).0,
            "strong cause/witness Arcs do not replace current registration"
        );
        let dirty = gap(Arc::new(Inputs {
            retained: AtomicBool::new(true),
            dirty: true,
        }));
        let (returned_true, admissible) =
            with_quiet_read_verification(&analyzer, || dirty.inputs().current(&analyzer));
        assert!(returned_true);
        assert!(!admissible);
    }

    #[test]
    #[hardwon(
        "#10470: imported ownership coverage crossed completion boundaries after presentation dedup"
    )]
    fn imported_coverage_follows_candidate_advisory_and_policy_boundaries() {
        let analyzer = MultiAnalyzer::default();
        let owned = gap(Arc::new(Inputs {
            retained: AtomicBool::new(true),
            dirty: false,
        }));
        let replay = {
            let _isolate = AnalyzerQueryScope::for_advisory_read(&analyzer);
            retained_replay("cache", &analyzer, || {
                record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
                record_current_query_incomplete(owned.reason().clone());
            })
        };
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        for boundary in ["candidate", "advisory", "policy"] {
            let _boundary = match boundary {
                "candidate" => AnalyzerQueryScope::capturing_candidate_classification(&analyzer),
                "advisory" => AnalyzerQueryScope::for_advisory_read(&analyzer),
                "policy" => AnalyzerQueryScope::for_policy_evaluation(&analyzer),
                _ => unreachable!(),
            };
            let consumer = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            replay();
            assert!(!consumer.captured_completion().coverage.is_owned());
        }
        assert!(outer.captured_completion().causes.is_empty());
        assert!(outer.captured_completion().coverage.is_owned());
        // The lower receipt is filled on this thread before worker capture.
        let (_, receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
            record_owned_query_content_gap(&analyzer, Arc::clone(&owned));
            record_current_query_incomplete(owned.reason().clone());
        });
        // A transported consumer must import the same sticky flag locally.
        let carried = crate::analyzer::CarriedContext::current();
        std::thread::scope(|threads| {
            threads
                .spawn(|| {
                    carried.run(|| {
                        let _isolate = AnalyzerQueryScope::for_advisory_read(&analyzer);
                        let completion =
                            AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                        receipt.replay(&analyzer);
                        assert!(!completion.captured_completion().coverage.is_owned());
                    })
                })
                .join()
                .unwrap();
        });
        assert!(outer.read_completion().is_ok());
    }
    use crate::analyzer::Language;
    use std::collections::BTreeSet;

    #[derive(Clone)]
    struct Opener {
        inner: crate::analyzer::packs_document::tests::CatalogWorkspace,
        before: bool,
        after: bool,
        starts: Arc<std::sync::atomic::AtomicUsize>,
        error: Option<brokk_bifrost_store_api::error::StoreError>,
        raw: Option<RawFailure>,
    }
    impl Opener {
        fn emit(&self) {
            if let Some(error) = &self.error {
                self.record_query_failure(error.clone());
            }
            // A real opener/teardown dependency outside the outgoing callback.
            super::super::i_analyzer::record_read_on_active_ledgers(
                &[],
                crate::analyzer::ReadKey::Configuration(StableDigest::sha256(
                    b"unavailable opener input",
                )),
            );
            if let Some(raw) = self.raw {
                raw.emit(self);
            } else {
                record_current_query_incomplete(QueryReadIncomplete::ArtifactUnavailable(
                    "unowned acquisition gap".into(),
                ));
            }
        }
    }
    impl crate::analyzer::CodeUnitIndex for Opener {
        fn project(&self) -> &dyn crate::Project {
            self.inner.project.as_ref()
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([self.inner.language])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            Box::new(self.inner.definitions.iter().cloned())
        }
        fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            let fq_name = fq_name.to_owned();
            Box::new(
                self.inner
                    .definitions
                    .iter()
                    .filter(move |unit| unit.fq_name() == fq_name)
                    .cloned(),
            )
        }
        fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<crate::CodeUnit> {
            self.inner
                .definitions
                .iter()
                .filter(|unit| unit.fq_name() == identifier)
                .cloned()
                .collect()
        }
        fn has_complete_symbol_lookup_index(&self) -> bool {
            self.inner.complete_symbol_index
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(
            &self,
            _: &crate::ProjectFile,
            _: &crate::Range,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &crate::ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &crate::CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }
    impl crate::analyzer::IAnalyzer for Opener {
        // Real recording funnels, not direct test mutation of a ledger.
        fn records_query_reads(&self) -> bool {
            true
        }
        fn record_unattributed_reads(&self, count: usize) {
            super::super::i_analyzer::record_unattributed_reads(count, || false, Vec::new);
        }
        fn refuse_read_reuse(&self) {
            super::super::i_analyzer::record_reuse_refusal(|| false, Vec::new);
        }
        fn mark_execution_dependent_reads(&self, count: usize) {
            super::super::i_analyzer::record_execution_dependence(count, || false, Vec::new);
        }
        fn record_attributed_dependences(
            &self,
            record: super::super::i_analyzer::AttributeDependences,
            count: usize,
        ) {
            super::super::i_analyzer::record_attributed_dependence(
                record,
                count,
                || false,
                Vec::new,
            );
        }
        fn join_reuse_verdict(&self, verdict: crate::analyzer::reuse_verdict::ReuseVerdict) {
            super::super::i_analyzer::record_reuse_verdict(verdict, || false, Vec::new);
        }

        fn begin_query(&self, _: &Arc<crate::analyzer::AnalyzerQueryContext>) {
            self.starts.fetch_add(1, Ordering::Relaxed);
            if self.before {
                self.emit();
            }
        }
        fn end_query(&self, _: &Arc<crate::analyzer::AnalyzerQueryContext>) {
            if self.after {
                self.emit();
            }
        }

        fn workspace_fact_indexes(
            &self,
        ) -> Vec<&dyn crate::analyzer::read_verification::WorkspaceFactIndex> {
            self.inner
                .index
                .iter()
                .map(|index| index.as_ref())
                .collect()
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<crate::ProjectFile>,
            _listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            self.clone()
        }
        fn update_all(&self) -> Self {
            self.clone()
        }
        fn is_access_expression(&self, _: &crate::ProjectFile, _: usize, _: usize) -> bool {
            unimplemented!()
        }
        fn find_nearest_declaration(
            &self,
            _: &crate::ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            unimplemented!()
        }
    }
    impl crate::analyzer::semantic::ProgramSemanticsProvider for Opener {
        fn current_artifact_source(
            &self,
            _: &crate::ProjectFile,
            _: usize,
        ) -> Result<
            crate::analyzer::semantic::SemanticArtifactSourceOutcome<
                crate::analyzer::semantic::SemanticArtifactSourceSnapshot,
            >,
            crate::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
        fn materialize(
            &self,
            _: &crate::ProjectFile,
            _: &mut crate::analyzer::semantic::SemanticRequest<'_>,
        ) -> Result<
            crate::analyzer::semantic::SemanticOutcome<
                std::sync::Arc<crate::analyzer::semantic::SemanticArtifact>,
            >,
            crate::analyzer::semantic::SemanticProviderError,
        > {
            unimplemented!()
        }
    }
    impl crate::analyzer::multi_analyzer::LanguageAnalyzer for Opener {
        fn analyzer(&self) -> &dyn crate::analyzer::IAnalyzer {
            self
        }
        fn program_semantics_provider(
            &self,
        ) -> &dyn crate::analyzer::semantic::ProgramSemanticsProvider {
            self
        }
        fn clone_with_project(
            &self,
            _: std::sync::Arc<dyn crate::Project>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn clone_for_index_warm(
            &self,
            _: std::sync::Arc<dyn crate::Project>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            unimplemented!()
        }
        fn import_analysis_provider(&self) -> Option<&dyn crate::analyzer::ImportAnalysisProvider> {
            None
        }
        fn type_hierarchy_provider(&self) -> Option<&dyn crate::analyzer::TypeHierarchyProvider> {
            None
        }
        fn type_alias_provider(&self) -> Option<&dyn crate::analyzer::TypeAliasProvider> {
            None
        }
        fn test_detection_provider(&self) -> Option<&dyn crate::analyzer::TestDetectionProvider> {
            None
        }
        fn update(
            &self,
            _: &BTreeSet<crate::ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn update_all_with_progress(
            &self,
            _: Option<crate::analyzer::BuildProgress>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn update_all_with_membership(
            &self,
            _: Option<crate::analyzer::BuildProgress>,
            _: std::sync::Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn with_generation_membership(
            &self,
            _: std::sync::Arc<crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>,
        ) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn clone_box(&self) -> Box<dyn crate::analyzer::multi_analyzer::LanguageAnalyzer> {
            Box::new(self.clone())
        }
    }

    #[test]
    #[hardwon(
        "#10470: a pre-callback or teardown gap escaped quiet replay admission or leaked into its caller"
    )]
    fn actual_openers_and_teardown_refuse_twice_without_caller_effects() {
        use crate::analyzer::i_analyzer::PolicyCompletionOwner;
        use crate::analyzer::multi_analyzer::AnalyzerDelegate;
        use crate::analyzer::read_verification::{
            LookupMemo, LookupReplayAnswer, LookupReplayLimits,
        };
        use crate::analyzer::{EvaluationExecution, ReadLedger, WorkspaceAnalyzer};
        let caller = MultiAnalyzer::default();
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let errors = Arc::new(PolicyCompletionOwner::default());
        let _errors = errors.install();
        let reads = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&caller, Arc::clone(&reads));
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let root = tempfile::tempdir().unwrap();
        let unit = crate::analyzer::CodeUnit::new(
            ProjectFile::new(root.path(), "missing.java"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "missing",
        );
        let question = crate::analyzer::LookupQuestion::declaration(&unit);
        for (before, after) in [(true, false), (false, true)] {
            let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let opener = Opener {
                inner: crate::analyzer::packs_document::tests::CatalogWorkspace {
                    project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                    language: Language::Java,
                    index: None,
                    definitions: Vec::new(),
                    complete_symbol_index: true,
                },
                before,
                after,
                starts: Arc::clone(&starts),
                error: None,
                raw: None,
            };
            let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
                std::collections::BTreeMap::from([(
                    Language::Java,
                    AnalyzerDelegate::new(opener.clone()),
                )]),
            )));
            let mut memo = LookupMemo::new();
            let channels = reads.channels();
            let keys = reads.keys();
            let verdict = execution.verdict();
            assert_eq!(
                memo.outgoing_answer_for_test(&workspace, &question, LookupReplayLimits::default()),
                LookupReplayAnswer::Unavailable
            );
            let acquisitions = starts.load(Ordering::Relaxed);
            assert!(acquisitions > 0, "the actual analyzer opener must run");
            assert_eq!(
                memo.outgoing_answer_for_test(&workspace, &question, LookupReplayLimits::default()),
                LookupReplayAnswer::Unavailable
            );
            assert_eq!(
                starts.load(Ordering::Relaxed),
                acquisitions,
                "Unavailable must remain memoized"
            );
            assert_eq!(reads.channels(), channels);
            assert_eq!(reads.keys(), keys);
            assert_eq!(execution.verdict(), verdict);
            assert!(errors.errors().is_empty());
            assert!(completion.read_completion().is_ok());
            assert!(completion.captured_completion().causes.is_empty());
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_quiet_read_verification(&opener, || panic!("probe unwind"));
            }));
            assert!(panic.is_err());
            assert!(completion.read_completion().is_ok());
            assert_eq!(reads.channels(), channels);
            assert_eq!(execution.verdict(), verdict);
        }
    }
    #[test]
    #[hardwon(
        "#10470: a fresh outgoing computation replayed its own receipt and duplicated normal failure effects"
    )]
    fn ordinary_capture_forwards_fresh_effects_once_and_quiet_capture_keeps_them_local() {
        use crate::analyzer::i_analyzer::PolicyCompletionOwner;
        let root = tempfile::tempdir().unwrap();
        let opener = Opener {
            inner: crate::analyzer::packs_document::tests::CatalogWorkspace {
                project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                language: Language::Java,
                index: None,
                definitions: Vec::new(),
                complete_symbol_index: true,
            },
            before: true,
            after: false,
            starts: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            raw: None,
            error: Some(brokk_bifrost_store_api::error::StoreError::new(
                "real opener failure",
            )),
        };
        let caller = MultiAnalyzer::default();
        let errors = Arc::new(PolicyCompletionOwner::default());
        let _errors = errors.install();
        let ordinary = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let (_, receipt) = QueryReadReceipt::capture(&opener, || ());
        assert_eq!(opener.starts.load(Ordering::Relaxed), 1);
        assert_eq!(
            errors.errors().len(),
            1,
            "fresh effects are forwarded, not replayed"
        );
        assert!(ordinary.read_completion().is_err());
        assert!(ordinary.store_error().is_some());
        assert!(!receipt.incomplete_reasons().is_empty());
        let ids = errors
            .errors()
            .iter()
            .map(|error| error.id())
            .collect::<Vec<_>>();
        drop(ordinary);
        let clean = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let teardown = Opener {
            before: false,
            after: true,
            ..opener.clone()
        };
        let (_, unused) = QueryReadReceipt::capture_deferred(&teardown, || ());
        assert!(
            !unused.incomplete_reasons().is_empty(),
            "deferred receipt includes actual teardown"
        );
        assert!(
            clean.read_completion().is_ok(),
            "an unconsumed component stays local"
        );
        assert!(clean.store_error().is_none());
        assert_eq!(
            errors
                .errors()
                .iter()
                .map(|error| error.id())
                .collect::<Vec<_>>(),
            ids
        );
        for _ in 0..2 {
            let (_, admissible) =
                with_quiet_read_verification(&opener, || QueryReadReceipt::capture(&opener, || ()));
            assert!(!admissible);
            assert!(clean.read_completion().is_ok());
            assert!(clean.store_error().is_none());
            assert_eq!(
                errors
                    .errors()
                    .iter()
                    .map(|error| error.id())
                    .collect::<Vec<_>>(),
                ids
            );
        }
    }
    #[test]
    #[hardwon(
        "#10470: true input checks silently discarded raw refusal channels under quiet verification"
    )]
    fn raw_only_input_checks_reject_without_forwarding_direct_nested_or_retained_reads() {
        use crate::analyzer::i_analyzer::{PolicyCompletionOwner, capture_quiet_read_verification};
        use crate::analyzer::{EvaluationExecution, ReadAttribution, ReadLedger};
        let analyzer = MultiAnalyzer::default();
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let errors = Arc::new(PolicyCompletionOwner::default());
        let _errors = errors.install();
        let reads = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&reads));
        let caller = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let channels = reads.channels();
        let keys = reads.keys();
        let verdict = execution.verdict();
        for raw in RawFailure::ALL {
            let retained = {
                let local = Arc::new(EvaluationExecution::default());
                let _local = local.install();
                let _isolation = ReadAttribution::for_receipt_verification().install();
                QueryReadReceipt::capture_deferred(&analyzer, || raw.emit(&analyzer)).1
            };
            let cases: [Box<dyn QueryContentInputs>; 3] = [
                Box::new(RawInputs { raw, nested: false }),
                Box::new(RawInputs { raw, nested: true }),
                Box::new(RetainedRawInputs(retained)),
            ];
            for inputs in cases {
                for _ in 0..2 {
                    let (current, evidence) =
                        capture_quiet_read_verification(&analyzer, || inputs.current(&analyzer));
                    assert!(current, "the actual checker returned true: {raw:?}");
                    assert!(
                        evidence.incomplete.is_empty(),
                        "no typed reason may mask {raw:?}"
                    );
                    assert_eq!(
                        evidence.is_safe(),
                        matches!(raw, RawFailure::Persistence),
                        "only completed-child persistence alone remains whole-safe: {raw:?}"
                    );
                    assert!(
                        !evidence.allows_owned_output(),
                        "raw {raw:?} cannot be owned output"
                    );
                    let (current, admissible) =
                        with_quiet_read_verification(&analyzer, || inputs.current(&analyzer));
                    assert!(current);
                    assert!(!admissible, "raw {raw:?} cannot be an input");
                    assert_eq!(reads.channels(), channels);
                    assert_eq!(reads.keys(), keys);
                    assert_eq!(execution.verdict(), verdict);
                    assert!(errors.errors().is_empty());
                    assert!(caller.read_completion().is_ok());
                    assert!(caller.store_error().is_none());
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#10470: raw-only analyzer setup and teardown refusals were admitted and cleaned by memo hits"
    )]
    fn raw_only_openers_and_teardown_stay_unavailable_on_repeated_memo_hits() {
        use crate::analyzer::i_analyzer::{PolicyCompletionOwner, capture_quiet_read_verification};
        use crate::analyzer::multi_analyzer::AnalyzerDelegate;
        use crate::analyzer::read_verification::{
            LookupMemo, LookupReplayAnswer, LookupReplayLimits,
        };
        use crate::analyzer::{
            EvaluationExecution, ReadAttribution, ReadLedger, WorkspaceAnalyzer,
            capture_query_reads,
        };
        let caller = MultiAnalyzer::default();
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let errors = Arc::new(PolicyCompletionOwner::default());
        let _errors = errors.install();
        let reads = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&caller, Arc::clone(&reads));
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let root = tempfile::tempdir().unwrap();
        let unit = crate::analyzer::CodeUnit::new(
            ProjectFile::new(root.path(), "missing.java"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "missing",
        );
        let question = crate::analyzer::LookupQuestion::declaration(&unit);
        let channels = reads.channels();
        let keys = reads.keys();
        let verdict = execution.verdict();
        for raw in RawFailure::ALL {
            for (before, after) in [(true, false), (false, true)] {
                let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let opener = Opener {
                    inner: crate::analyzer::packs_document::tests::CatalogWorkspace {
                        project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                        language: Language::Java,
                        index: None,
                        definitions: Vec::new(),
                        complete_symbol_index: true,
                    },
                    before,
                    after,
                    starts: Arc::clone(&starts),
                    error: None,
                    raw: Some(raw),
                };
                // The paired ordinary computation still records the original
                // raw mark once. Isolate its deliberate failure from this caller.
                let ordinary = {
                    let local = Arc::new(EvaluationExecution::default());
                    let _local = local.install();
                    let _isolation = ReadAttribution::for_receipt_verification().install();
                    capture_query_reads(&opener, || ()).1
                };
                raw.assert_recorded(ordinary.channels());
                assert_eq!(ordinary.keys().len(), 1, "normal key is retained");
                let (_, probe) = capture_quiet_read_verification(&opener, || ());
                assert!(
                    probe.incomplete.is_empty(),
                    "raw-only {raw:?} opener/teardown"
                );
                assert!(!probe.allows_owned_output());
                let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
                    std::collections::BTreeMap::from([(
                        Language::Java,
                        AnalyzerDelegate::new(opener.clone()),
                    )]),
                )));
                let mut memo = LookupMemo::new();
                assert_eq!(
                    memo.outgoing_answer_for_test(
                        &workspace,
                        &question,
                        LookupReplayLimits::default()
                    ),
                    LookupReplayAnswer::Unavailable,
                    "raw={raw:?}, before={before}"
                );
                let acquisitions = starts.load(Ordering::Relaxed);
                assert_eq!(
                    memo.outgoing_answer_for_test(
                        &workspace,
                        &question,
                        LookupReplayLimits::default()
                    ),
                    LookupReplayAnswer::Unavailable
                );
                assert_eq!(
                    starts.load(Ordering::Relaxed),
                    acquisitions,
                    "memo must retain raw failure"
                );
                // Also traverse the actual generic verifier entry under its
                // provisional ledger. A failed raw probe cannot prove cold
                // summary absence, on either pass through the same memo.
                let identity = StableDigest::sha256(b"raw-only summary absence");
                let input = crate::analyzer::read_verification::HeadInputs {
                    models: identity,
                    policy_semantic_hash: identity,
                    policy_source: identity,
                    configuration: identity,
                    epoch: identity,
                };
                let key = crate::analyzer::ReadKey::lookup(
                    crate::analyzer::LookupKind::ProcedureSummary,
                    crate::analyzer::LookupQuestion::Summary { identity },
                    identity,
                );
                for _ in 0..2 {
                    let verdict = crate::analyzer::read_verification::verify_read_set(
                        &workspace,
                        &crate::analyzer::read_verification::ChangedFacts::without_base(),
                        &input,
                        std::slice::from_ref(&key),
                        LookupReplayLimits::default(),
                        &crate::analyzer::read_verification::NoSummaryAnswers,
                        &mut memo,
                    );
                    assert!(
                        matches!(verdict, crate::analyzer::read_verification::ReadVerdict::Changed(ref changed)
                        if matches!(changed.reason, crate::analyzer::invalidation::InvalidationReason::VerificationUnavailable { .. })),
                        "raw-only {raw:?} must not prove absence: {verdict:?}"
                    );
                }
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    with_quiet_read_verification(&opener, || panic!("raw probe unwind"));
                }));
                assert!(panic.is_err());
                assert_eq!(reads.channels(), channels);
                assert_eq!(reads.keys(), keys);
                assert_eq!(execution.verdict(), verdict);
                assert!(errors.errors().is_empty());
                assert!(completion.read_completion().is_ok());
                assert!(completion.store_error().is_none());
                assert!(completion.captured_completion().causes.is_empty());
            }
        }
    }
    #[test]
    #[hardwon("#10470: a true input result could hide cancellation of its actual request token")]
    fn raw_input_cancellation_preserves_the_live_token_and_isolates_observation() {
        use crate::analyzer::i_analyzer::{PolicyCompletionOwner, capture_quiet_read_verification};
        use crate::analyzer::{EvaluationExecution, ReadLedger};
        #[derive(Debug)]
        struct CancellingInputs(crate::CancellationToken);
        impl QueryContentInputs for CancellingInputs {
            fn current(&self, _: &dyn IAnalyzer) -> bool {
                self.0.cancel();
                true
            }
            fn retained_heap(&self, _: &mut RetainedHeap) {}
        }
        let analyzer = MultiAnalyzer::default();
        let token = crate::CancellationToken::default();
        let inputs = CancellingInputs(token.clone());
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let errors = Arc::new(PolicyCompletionOwner::default());
        let _errors = errors.install();
        let reads = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&reads));
        let _request = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
        let caller = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let channels = reads.channels();
        let keys = reads.keys();
        let verdict = execution.verdict();
        for _ in 0..2 {
            let (current, evidence) =
                capture_quiet_read_verification(&analyzer, || inputs.current(&analyzer));
            assert!(current);
            assert!(!evidence.is_safe());
            assert!(!evidence.allows_owned_output());
            assert!(
                evidence
                    .incomplete
                    .iter()
                    .all(|reason| matches!(reason, QueryReadIncomplete::Cancelled))
            );
            let (current, admissible) =
                with_quiet_read_verification(&analyzer, || inputs.current(&analyzer));
            assert!(current);
            assert!(!admissible);
            assert_eq!(reads.channels(), channels);
            assert_eq!(reads.keys(), keys);
            assert_eq!(execution.verdict(), verdict);
            assert!(errors.errors().is_empty());
            assert!(caller.read_completion().is_ok());
            assert!(caller.store_error().is_none());
        }
        let (still_cancelled, _) =
            capture_quiet_read_verification(&analyzer, || token.is_cancelled());
        assert!(
            still_cancelled,
            "isolation does not replace or reset the request token"
        );
        assert!(caller.read_completion().is_ok());
    }

    #[test]
    #[hardwon(
        "#12820: Callees memo hits ran a quiet query registration per unresolved site for one shared model input"
    )]
    fn coverage_hit_checks_each_distinct_emission_input_and_acquisition_once() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct CountingInputs {
            current_calls: AtomicUsize,
            registration_calls: AtomicUsize,
            registered: AtomicBool,
        }
        impl QueryContentInputs for CountingInputs {
            fn current(&self, _: &dyn IAnalyzer) -> bool {
                self.current_calls.fetch_add(1, Ordering::Relaxed);
                self.registered.load(Ordering::Relaxed)
            }
            fn registration_current(&self, _: &dyn IAnalyzer) -> bool {
                self.registration_calls.fetch_add(1, Ordering::Relaxed);
                self.registered.load(Ordering::Relaxed)
            }
            fn retained_heap(&self, _: &mut RetainedHeap) {}
        }

        #[derive(Debug)]
        struct ToggleEmissionGap {
            base: Arc<dyn OwnedQueryContentGap>,
            keys: [ReadKey; 1],
            current: Arc<AtomicBool>,
            calls: Arc<AtomicUsize>,
        }
        impl OwnedQueryContentGap for ToggleEmissionGap {
            fn reason(&self) -> &QueryReadIncomplete {
                self.base.reason()
            }
            fn semantic_key(&self) -> StableDigest {
                self.base.semantic_key()
            }
            fn inputs(&self) -> &Arc<dyn QueryContentInputs> {
                self.base.inputs()
            }
            fn emission_input_keys(&self) -> &[ReadKey] {
                &self.keys
            }
            fn emission_inputs_current(&self, _: &dyn IAnalyzer) -> bool {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.current.load(Ordering::Relaxed)
            }
            fn retained_heap(&self, heap: &mut RetainedHeap) {
                heap.arc(&self.base, |base, heap| base.retained_heap(heap));
            }
        }

        let root = tempfile::tempdir().unwrap();
        let starts = Arc::new(AtomicUsize::new(0));
        let opener = Opener {
            inner: crate::analyzer::packs_document::tests::CatalogWorkspace {
                project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                language: Language::Java,
                index: None,
                definitions: Vec::new(),
                complete_symbol_index: true,
            },
            before: false,
            after: false,
            starts: Arc::clone(&starts),
            error: None,
            raw: None,
        };
        let inputs = Arc::new(CountingInputs {
            current_calls: AtomicUsize::new(0),
            registration_calls: AtomicUsize::new(0),
            registered: AtomicBool::new(true),
        });
        let inputs_dyn: Arc<dyn QueryContentInputs> = inputs.clone();
        let shared_model = ReadKey::Models(StableDigest::sha256(b"shared model set"));
        let emission_current = Arc::new(AtomicBool::new(true));
        let emission_calls = Arc::new(AtomicUsize::new(0));
        let (_, receipt) = QueryReadReceipt::capture_deferred(&opener, || {
            for site in 0..16usize {
                let base: Arc<dyn OwnedQueryContentGap> = Arc::new(Gap {
                    key: StableDigest::sha256(format!("site-{site}").as_bytes()),
                    reason: QueryReadIncomplete::ArtifactUnavailable("missing jar".into())
                        .attributed(super::super::i_analyzer::QueryLookupProvenance {
                            file: ProjectFile::new(root.path(), "Caller.java"),
                            byte_span: (site * 10)..(site * 10 + 6),
                            name: format!("Helper{site}").into(),
                            tier: "same-package",
                        }),
                    inputs: Arc::clone(&inputs_dyn),
                });
                let gap: Arc<dyn OwnedQueryContentGap> = Arc::new(ToggleEmissionGap {
                    base,
                    keys: [shared_model.clone()],
                    current: Arc::clone(&emission_current),
                    calls: Arc::clone(&emission_calls),
                });
                record_owned_query_content_gap(&opener, gap);
            }
        });
        assert_eq!(receipt.completion().coverage.owners().count(), 16);

        let mut verified = VerifiedInputs::default();
        let before_fill_starts = starts.load(Ordering::Relaxed);
        let (current, admissible) = with_quiet_read_verification(&opener, || {
            receipt
                .completion()
                .coverage
                .inputs_current(&opener, &mut verified)
        });
        assert!(current && admissible);
        assert_eq!(inputs.current_calls.load(Ordering::Relaxed), 1);
        assert_eq!(inputs.registration_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            emission_calls.load(Ordering::Relaxed),
            1,
            "16 unresolved sites sharing one model input must check it once per coverage"
        );
        assert_eq!(
            starts.load(Ordering::Relaxed) - before_fill_starts,
            3,
            "quiet registrations must be O(distinct inputs), not O(sites)"
        );

        let before_hit_starts = starts.load(Ordering::Relaxed);
        let (current, admissible) = with_quiet_read_verification(&opener, || {
            receipt
                .completion()
                .coverage
                .inputs_current(&opener, &mut verified)
        });
        assert!(current && admissible);
        assert_eq!(inputs.current_calls.load(Ordering::Relaxed), 1);
        assert_eq!(inputs.registration_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            emission_calls.load(Ordering::Relaxed),
            2,
            "Callees memo hit must check the shared model input once, not once per site"
        );
        assert_eq!(
            starts.load(Ordering::Relaxed) - before_hit_starts,
            2,
            "Callees memo hit must not run a quiet query registration per unresolved site"
        );

        // No cross-hit caching of model inputs or live registration: a later
        // hit must immediately observe either moving.
        emission_current.store(false, Ordering::Relaxed);
        let (current, admissible) = with_quiet_read_verification(&opener, || {
            receipt
                .completion()
                .coverage
                .inputs_current(&opener, &mut verified)
        });
        assert!(!current && admissible);
        assert_eq!(emission_calls.load(Ordering::Relaxed), 3);

        emission_current.store(true, Ordering::Relaxed);
        inputs.registered.store(false, Ordering::Relaxed);
        let (current, admissible) = with_quiet_read_verification(&opener, || {
            receipt
                .completion()
                .coverage
                .inputs_current(&opener, &mut verified)
        });
        assert!(!current && admissible);
        assert_eq!(inputs.registration_calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    #[hardwon(
        "#12820: a nested child scope's registration store error in a quiet probe bypassed admission while returning a digest"
    )]
    fn quiet_probe_refuses_child_scope_registration_store_error_without_caller_leak() {
        use crate::analyzer::i_analyzer::{PolicyCompletionOwner, capture_quiet_read_verification};
        use crate::analyzer::{EvaluationExecution, ReadLedger};

        let caller = MultiAnalyzer::default();
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let owner = Arc::new(PolicyCompletionOwner::default());
        let _owner = owner.install();
        let ledger = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&caller, Arc::clone(&ledger));
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let existing_error =
            brokk_bifrost_store_api::error::StoreError::new("existing caller failure");
        caller.record_query_failure(existing_error.clone());

        let caller_reasons = outer.captured_read_incompleteness();
        let caller_channels = ledger.channels();
        let caller_error_ids = owner
            .errors()
            .iter()
            .map(|error| error.id())
            .collect::<Vec<_>>();
        let caller_verdict = execution.verdict();

        let root = tempfile::tempdir().unwrap();
        let failing_child = ContextErrorOpener {
            inner: crate::analyzer::packs_document::tests::CatalogWorkspace {
                project: Arc::new(crate::TestProject::new(root.path(), Language::Java)),
                language: Language::Java,
                index: None,
                definitions: Vec::new(),
                complete_symbol_index: true,
            },
            error: brokk_bifrost_store_api::error::StoreError::new(
                "nested child scope registration store error",
            ),
        };
        let clean_outer = MultiAnalyzer::default();

        // A nested AnalyzerQueryScope::new has no ReadLedger, so begin_query's
        // context.record_store_error records on the child context and on the
        // probe's private PolicyCompletionOwner, never on the outer probe context.
        let expected_digest = StableDigest::sha256(b"returned-digest");
        let (digest, evidence) = capture_quiet_read_verification(&clean_outer, || {
            let _child = AnalyzerQueryScope::new(&failing_child);
            expected_digest
        });
        assert_eq!(digest, expected_digest);
        assert!(
            !evidence.is_safe(),
            "quiet probe must veto when a nested child registration records a store error on the private owner"
        );
        assert!(
            !evidence.allows_owned_output(),
            "quiet probe must refuse owned output when a nested child registration records a store error"
        );

        let (digest, admissible) = with_quiet_read_verification(&clean_outer, || {
            let _child = AnalyzerQueryScope::new(&failing_child);
            expected_digest
        });
        assert_eq!(digest, expected_digest);
        assert!(
            !admissible,
            "with_quiet_read_verification must refuse admission when a nested child registration records a store error"
        );

        // Even when an inner EvaluationExecution shadows the probe's carried
        // verdict, the private PolicyCompletionOwner still recorded the child's
        // store error and must veto admission directly.
        let (digest, admissible_shadowed) = with_quiet_read_verification(&clean_outer, || {
            let inner_eval = Arc::new(EvaluationExecution::default());
            let _inner_eval = inner_eval.install();
            let _child = AnalyzerQueryScope::new(&failing_child);
            expected_digest
        });
        assert_eq!(digest, expected_digest);
        assert!(
            !admissible_shadowed,
            "with_quiet_read_verification must veto from private PolicyCompletionOwner errors even if an inner EvaluationExecution shadows the verdict"
        );

        // Caller isolation remains completely unchanged.
        assert_eq!(outer.captured_read_incompleteness(), caller_reasons);
        assert_eq!(outer.store_error(), Some(existing_error));
        assert_eq!(ledger.channels(), caller_channels);
        assert!(ledger.keys().is_empty());
        assert_eq!(
            owner
                .errors()
                .iter()
                .map(|error| error.id())
                .collect::<Vec<_>>(),
            caller_error_ids
        );
        assert_eq!(execution.verdict(), caller_verdict);
    }

    #[derive(Clone)]
    struct ContextErrorOpener {
        inner: crate::analyzer::packs_document::tests::CatalogWorkspace,
        error: brokk_bifrost_store_api::error::StoreError,
    }

    impl crate::analyzer::CodeUnitIndex for ContextErrorOpener {
        fn project(&self) -> &dyn crate::Project {
            self.inner.project.as_ref()
        }
        fn languages(&self) -> BTreeSet<Language> {
            BTreeSet::from([self.inner.language])
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            Box::new(self.inner.definitions.iter().cloned())
        }
        fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = crate::CodeUnit> + '_> {
            let fq_name = fq_name.to_owned();
            Box::new(
                self.inner
                    .definitions
                    .iter()
                    .filter(move |unit| unit.fq_name() == fq_name)
                    .cloned(),
            )
        }
        fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<crate::CodeUnit> {
            self.inner
                .definitions
                .iter()
                .filter(|unit| unit.fq_name() == identifier)
                .cloned()
                .collect()
        }
        fn has_complete_symbol_lookup_index(&self) -> bool {
            self.inner.complete_symbol_index
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(
            &self,
            _: &crate::ProjectFile,
            _: &crate::Range,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &crate::ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<crate::CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &crate::CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &crate::CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }

    impl crate::analyzer::IAnalyzer for ContextErrorOpener {
        fn begin_query(&self, context: &Arc<crate::analyzer::AnalyzerQueryContext>) {
            // Mirrors real analyzers (e.g. TreeSitterAnalyzer / C# decision inventory)
            // that report registration failures directly on the child query context.
            context.record_store_error(self.error.clone());
        }
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            self.clone()
        }
        fn update_all(&self) -> Self {
            self.clone()
        }
        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            unimplemented!()
        }
        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<crate::analyzer::DeclarationInfo> {
            unimplemented!()
        }
    }

    #[test]
    fn native_reason_metadata_is_charged_to_retained_heap() {
        use brokk_bifrost_core::analyzer::query_read_incomplete::{
            NativeReason, NativeReasonMetadata, SemanticEvidenceGap,
        };
        let evidence = "retained evidence\n".repeat(256);
        let reason = QueryReadIncomplete::SemanticEvidenceGap(SemanticEvidenceGap::native_reason(
            NativeReason {
                json: "{}".into(),
                metadata: NativeReasonMetadata {
                    determinism: "unaudited",
                    request_cause: None,
                    operation: None,
                    operands: Box::new([]),
                    producer: None,
                    evidence: Some(evidence.clone().into()),
                    lowering: None,
                    type_transfer: None,
                    snapshot_inputs: None,
                },
            },
        ));
        let mut heap = RetainedHeap::default();
        retained_reason(&reason, &mut heap);
        assert!(
            heap.bytes() >= evidence.len(),
            "native evidence is retained but was charged {} bytes",
            heap.bytes()
        );
    }
}
