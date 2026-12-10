//! Memo access requires an explicit read-attribution capability.
use std::ops::Deref;
use std::sync::Arc;
use std::sync::Mutex;

/// Identity of one capture, independent of allocator address reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureIdentity(pub u64);

#[derive(Debug, Clone)]
pub struct CapturedMemoReads<K> {
    /// Transient eligibility evidence; never part of a persisted receipt.
    pub runtime_cache_touched: bool,
    keys: MemoReadKeys<K>,
    pub channels: ReadChannels,
    pub first_refusal: Option<crate::profiling::ReadRefusal>,
    pub first_execution_refusal: Option<crate::profiling::ReadRefusal>,
}

#[derive(Debug)]
enum MemoReadKeys<K> {
    Flat(Arc<[K]>),
    Detached(Arc<dyn DetachedMemoReads<K>>),
}

impl<K> Clone for MemoReadKeys<K> {
    fn clone(&self) -> Self {
        match self {
            Self::Flat(keys) => Self::Flat(Arc::clone(keys)),
            Self::Detached(receipt) => Self::Detached(Arc::clone(receipt)),
        }
    }
}

/// Allocation census for attribution-owned immutable receipts.
pub trait DetachedMemoCensusSink<K> {
    fn visit_arc_owner(
        &mut self,
        identity: usize,
        bytes: usize,
        charge: &mut dyn FnMut(&mut dyn DetachedMemoCensusSink<K>),
    ) -> bool;
    fn add_allocation(&mut self, bytes: usize);
    fn add_entries(&mut self, entries: usize);
    fn visit_key(&mut self, key: &K);
    fn reserve_scratch(&mut self, bytes: usize) -> bool;
    fn release_scratch(&mut self, bytes: usize);
    fn is_bounded_allocated(&self) -> bool;
    fn is_refused(&self) -> bool;
    fn refuse(&mut self);
}

/// An immutable receipt owned by the attribution layer. Replay can downcast
/// the receipt without walking or materializing its keys.
pub trait DetachedMemoReads<K>: std::fmt::Debug + Send + Sync {
    fn retained_heap(&self, sink: &mut dyn DetachedMemoCensusSink<K>);
    fn as_any(&self) -> &dyn std::any::Any;
    fn materialize(&self) -> Arc<[K]>;
    fn named_read_count(&self) -> usize;
    /// Heap retained by the receipt, including its own allocation.
    fn retained_bytes(&self) -> usize;
    /// Allocator-rounded heap retained by the receipt.
    fn allocated_bytes(&self) -> usize;
}

impl<K> CapturedMemoReads<K> {
    pub fn flat(
        keys: Arc<[K]>,
        runtime_cache_touched: bool,
        channels: ReadChannels,
        first_refusal: Option<crate::profiling::ReadRefusal>,
        first_execution_refusal: Option<crate::profiling::ReadRefusal>,
    ) -> Self {
        Self {
            keys: MemoReadKeys::Flat(keys),
            runtime_cache_touched,
            channels,
            first_refusal,
            first_execution_refusal,
        }
    }

    /// Retain attribution-owned immutable backing without flattening its keys.
    pub fn detached(
        receipt: Arc<dyn DetachedMemoReads<K>>,
        runtime_cache_touched: bool,
        channels: ReadChannels,
        first_refusal: Option<crate::profiling::ReadRefusal>,
        first_execution_refusal: Option<crate::profiling::ReadRefusal>,
    ) -> Self {
        Self {
            keys: MemoReadKeys::Detached(receipt),
            runtime_cache_touched,
            channels,
            first_refusal,
            first_execution_refusal,
        }
    }

    /// Replay without flattening a detached receipt. The caller owns the
    /// attribution-specific interpretation of each representation.
    pub fn replay<R>(
        &self,
        flat: impl FnOnce(&Arc<[K]>) -> R,
        detached: impl FnOnce(&Arc<dyn DetachedMemoReads<K>>) -> R,
    ) -> R {
        match &self.keys {
            MemoReadKeys::Detached(receipt) => detached(receipt),
            MemoReadKeys::Flat(keys) => flat(keys),
        }
    }

    /// Retained key bytes, excluding refusal metadata and the receipt object.
    pub fn retained_key_bytes(&self, key_heap_bytes: impl FnMut(&K) -> usize) -> usize {
        self.replay(
            |keys| {
                std::mem::size_of_val(keys.as_ref())
                    .saturating_add(keys.iter().map(key_heap_bytes).sum::<usize>())
            },
            |receipt| receipt.retained_bytes(),
        )
    }

    /// Allocated key bytes, including the flat Arc allocation overhead.
    pub fn allocated_key_bytes(&self, key_heap_bytes: impl FnMut(&K) -> usize) -> usize {
        self.replay(
            |keys| {
                crate::allocation_size::allocation_size(
                    std::mem::size_of_val(keys.as_ref()) + 2 * std::mem::size_of::<usize>(),
                )
                .saturating_add(keys.iter().map(key_heap_bytes).sum::<usize>())
            },
            |receipt| receipt.allocated_bytes(),
        )
    }

    /// Explicitly flatten a receipt for consumers that require individual keys.
    pub fn materialize_keys(&self) -> Arc<[K]> {
        match &self.keys {
            MemoReadKeys::Detached(receipt) => receipt.materialize(),
            MemoReadKeys::Flat(keys) => Arc::clone(keys),
        }
    }

    pub fn named_read_count(&self) -> usize {
        match &self.keys {
            MemoReadKeys::Detached(receipt) => receipt.named_read_count(),
            MemoReadKeys::Flat(keys) => keys.len(),
        }
    }
}

/// Why a capture is execution dependent, as far as its ledger can tell.
///
/// A sticky state joined by `max` through every forward, replay and merge:
/// a mark that carried a typed incomplete reason (`Explained`) never hides a
/// mark that did not (`Unexplained`), and no arithmetic can turn one into the
/// other. Every ordinary mark is `Unexplained`; only the typed-reason route of
/// the ledger writes `Explained` (#13024).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecutionDependenceProvenance {
    /// No execution dependence other than request-pinned inputs.
    #[default]
    None,
    /// Every unpinned execution dependence was recorded together with a typed
    /// `QueryReadIncomplete` reason that is in the capture's receipt.
    Explained,
    /// Some execution dependence was marked with no typed reason: a bare
    /// `mark_execution_dependent`, a budget mark, an ambient mark from a
    /// cancellation token, or a count whose origin was not carried.
    Unexplained,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadChannels {
    pub unattributed_reads: usize,
    pub execution_dependences: usize,
    /// How many of the execution dependences were semantic budget refusals.
    /// Never more than `execution_dependences`; the rest are of another cause (a
    /// provider failure, a cancellation, and so on), which a rerun may not
    /// repeat. A merge that cannot keep the two counts together leaves this at
    /// zero, which reads as "not a budget refusal".
    pub budget_dependences: usize,
    /// How many of the execution dependences were request-pinned inputs
    /// ([`super::reuse_verdict::ExecutionCause::RequestPinned`]). Never more
    /// than `execution_dependences` less `budget_dependences`; a merge that
    /// cannot keep it with its count leaves it at zero, which reads as another
    /// cause.
    pub request_pinned_dependences: usize,
    /// Execution dependences attributable solely to refused read reuse.
    pub refused_dependences: usize,
    pub reuse_refused: bool,
    /// When `reuse_refused` is true, whether EVERY reuse refusal observed in
    /// this capture came exclusively from verifiable not-retained derivation
    /// kinds (`DerivationKind::VERIFIABLE_NOT_RETAINED`, e.g.
    /// `RustLocalGlobNameAbsence`). Defaults to `false` (fail-closed): any
    /// ordinary refusal clears this flag permanently so unexplained refusals
    /// are never masked. Durable/cross-request reuse still checks
    /// `reuse_refused`; only request-local receipt verification admits this
    /// flag when every recorded derivation key is verified live.
    pub named_not_retained_reuse_only: bool,
    /// A store read failed under the capture (#11534). Implies `reuse_refused`;
    /// carried apart because a publisher with no read receipt of its own asks
    /// the consuming ledger whether a failure reached it.
    pub store_failed: bool,
    pub persistence_refusals: usize,
    /// Whether the execution dependences were all recorded with a typed reason.
    /// A merge that cannot keep it with the counts leaves it at `None`, which
    /// [`Self::has_unexplained_execution_dependence`] reads as unexplained
    /// whenever an unpinned execution dependence exists.
    pub execution_provenance: ExecutionDependenceProvenance,
    /// The verdict producers returned explicitly. Shadows the two counts above
    /// until every producer returns one; decisions still read the counts.
    pub explicit_verdict: super::reuse_verdict::ReuseVerdict,
    /// Independently observed verdict causes, including those hidden by the join order.
    pub verdict_causes: u8,
}

/// A budget refusal delivered without a ledger-owned count or completion reason.
pub const CARRIED_ONLY_BUDGET_BIT: u8 = 0x10;

impl ReadChannels {
    /// Whether budget refusal arrived without ledger-owned evidence.
    pub fn has_carried_budget_refusal(&self) -> bool {
        let carried = self.verdict_causes & CARRIED_ONLY_BUDGET_BIT != 0;
        assert!(
            !carried || self.verdict_causes & 2 != 0,
            "carried budget requires budget cause"
        );
        carried
    }

    /// Whether this cause was observed, including when a later cause won the join.
    pub fn has_verdict_cause(&self, cause: super::reuse_verdict::ExecutionCause) -> bool {
        let verdict = super::reuse_verdict::ReuseVerdict::ExecutionDependent(cause);
        (self.verdict_causes & !CARRIED_ONLY_BUDGET_BIT) & verdict.cause_bit() != 0
            || self.explicit_verdict == verdict
    }

    /// Whether any explicit or independently observed cause is non-content.
    pub fn has_noncontent_verdict(&self) -> bool {
        !self.explicit_verdict.is_content() || self.verdict_causes != 0
    }

    /// Replay all observed causes, including ones hidden by the lattice maximum.
    pub fn observed_verdicts(
        &self,
    ) -> impl Iterator<Item = super::reuse_verdict::ReuseVerdict> + use<> {
        use super::reuse_verdict::{ExecutionCause, ReuseVerdict};
        let _ = self.has_carried_budget_refusal();
        let mask = self.verdict_causes & !CARRIED_ONLY_BUDGET_BIT;
        [
            ExecutionCause::ConfiguredCap,
            ExecutionCause::BudgetRefusal,
            ExecutionCause::RequestPinned,
            ExecutionCause::ReuseRefused,
            ExecutionCause::Other,
        ]
        .into_iter()
        .map(ReuseVerdict::ExecutionDependent)
        .filter(move |verdict| mask & verdict.cause_bit() != 0)
    }

    /// Whether the capture depended on its execution by either channel: a
    /// legacy execution-dependence count or an explicit verdict or cause bit.
    /// A configured cap and a carried-only verdict have no count, so a gate
    /// that reads only the counts admits them.
    pub fn has_execution_evidence(&self) -> bool {
        self.execution_dependences > 0 || self.has_noncontent_verdict()
    }

    /// Join the explicit verdict and every observed cause of `source`. A merge
    /// that forwards counts must forward these too: counts are not derived
    /// from verdicts, so a verdict-only source would otherwise be lost.
    pub fn join_execution_evidence(&mut self, source: &Self) {
        self.execution_dependences = self
            .execution_dependences
            .saturating_add(source.execution_dependences);
        self.budget_dependences = self
            .budget_dependences
            .saturating_add(source.budget_dependences);
        self.request_pinned_dependences = self
            .request_pinned_dependences
            .saturating_add(source.request_pinned_dependences);
        self.refused_dependences = self
            .refused_dependences
            .saturating_add(source.refused_dependences);
        self.execution_provenance = self
            .execution_provenance
            .max(source.joinable_execution_provenance());
        self.explicit_verdict.join_in(source.explicit_verdict);
        self.verdict_causes |= source.verdict_causes;
    }

    /// The one definition of whether captured read channels are bounded.
    pub fn is_bounded(&self) -> bool {
        self.unattributed_reads == 0 && !self.reuse_refused && !self.has_execution_evidence()
    }

    /// True when `reuse_refused` was set by anything other than a verifiable
    /// not-retained derivation kind (fail-closed default when
    /// `named_not_retained_reuse_only` is `false`).
    pub fn has_unexplained_reuse_refusal(&self) -> bool {
        self.reuse_refused && !self.named_not_retained_reuse_only
    }

    /// Merge the 3-state refusal lattice (`None` < `NamedOnly` < `Unexplained`)
    /// from `source` into `self` symmetrically (order-independent).
    pub fn join_reuse_refusal(&mut self, source: Self) {
        if !source.reuse_refused {
            return;
        }
        let unexplained =
            self.has_unexplained_reuse_refusal() || source.has_unexplained_reuse_refusal();
        self.reuse_refused = true;
        self.named_not_retained_reuse_only = !unexplained;
    }

    /// Whether the capture depended on its execution in a way that makes its
    /// answer wrong even for its own request: an execution dependence other
    /// than a request-pinned input, or a store failure. A reuse refusal or a
    /// request-pinned input says only that a later request cannot verify the
    /// inputs, so the request that computed the answer may still use it.
    pub fn bound_to_execution(&self) -> bool {
        self.unpinned_execution_dependences() > 0
            || (self.verdict_causes & !CARRIED_ONLY_BUDGET_BIT)
                & !super::reuse_verdict::ReuseVerdict::ExecutionDependent(
                    super::reuse_verdict::ExecutionCause::RequestPinned,
                )
                .cause_bit()
                != 0
            || self.store_failed
            || !self.explicit_verdict.holds_for_request()
    }

    /// Whether some execution dependence was recorded with no typed reason, or
    /// with an origin that was not carried. Request-pinned inputs have their own
    /// channel and never count here.
    pub fn has_unexplained_execution_dependence(&self) -> bool {
        match self.execution_provenance {
            ExecutionDependenceProvenance::Unexplained => true,
            ExecutionDependenceProvenance::None => {
                self.unpinned_execution_dependences()
                    .saturating_sub(self.refused_dependences)
                    > 0
            }
            ExecutionDependenceProvenance::Explained => false,
        }
    }

    /// The provenance a merge must join for this source: a source with unpinned
    /// execution dependences and no provenance is unexplained on its own, and
    /// must not be hidden by an explained sibling.
    pub fn joinable_execution_provenance(&self) -> ExecutionDependenceProvenance {
        if self.has_unexplained_execution_dependence() {
            ExecutionDependenceProvenance::Unexplained
        } else {
            self.execution_provenance
        }
    }

    /// The execution dependences of every cause but a request-pinned input.
    pub fn unpinned_execution_dependences(&self) -> usize {
        debug_assert!(
            self.request_pinned_dependences <= self.execution_dependences,
            "{self:?}"
        );
        self.execution_dependences
            .saturating_sub(self.request_pinned_dependences)
    }
}

/// Refuse retained reuse in the current consuming capture. This capability
/// certifies no source, model, profile, mount, or semantic identity.
pub trait ReadReuseRefusal: Send + Sync {
    fn refuse_read_reuse(&self);

    /// Record the completed Python parent-write answer, or refuse reuse.
    fn record_python_parent_write_opens(&self, _answer: (bool, bool)) {
        self.refuse_read_reuse();
    }

    /// Certify the whole selected language content, or refuse reuse.
    fn record_language_scope_read(&self, _language: crate::analyzer::Language) {
        self.refuse_read_reuse();
    }
}

/// Supplied by the analysis layer; core does not know the key vocabulary.
pub trait MemoAttribution {
    type Key: Send + Sync + 'static;
    /// Heap bytes owned by one captured read key.
    fn key_retained_bytes(key: &Self::Key) -> usize;
    fn is_capturing(&self) -> bool;
    /// Authorities also feed evaluation evidence without an ordinary capture.
    fn is_recording_authorities(&self) -> bool {
        self.is_capturing()
    }
    fn capture_identity(&self) -> Option<CaptureIdentity>;
    #[track_caller]
    fn record_unattributed(&self);
    fn capture<T>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (T, CapturedMemoReads<Self::Key>, Option<CaptureIdentity>);
    fn replay(&self, reads: &CapturedMemoReads<Self::Key>);

    /// [`Self::capture`] for a build that returns its own reuse verdict. The
    /// verdict joins the capture's own ledger before that ledger closes, so
    /// the ledger's decision, its shadow comparison and its forward to the
    /// enclosing capture all see it.
    fn capture_judged<T: super::reuse_verdict::CarriesReuseVerdict>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (T, CapturedMemoReads<Self::Key>, Option<CaptureIdentity>) {
        let (value, mut reads, forwarded_to) = self.capture(|| {
            let value = build();
            let verdict = value.reuse_verdict();
            if !verdict.is_content() {
                self.replay(&CapturedMemoReads {
                    runtime_cache_touched: false,
                    keys: MemoReadKeys::Flat(Arc::from(Vec::new())),
                    channels: ReadChannels {
                        explicit_verdict: verdict,
                        ..ReadChannels::default()
                    },
                    first_refusal: None,
                    first_execution_refusal: None,
                });
            }
            value
        });
        // A capability whose captured channels do not come from the reads it
        // replayed still returns the verdict with the entry.
        reads
            .channels
            .explicit_verdict
            .join_in(value.reuse_verdict());
        reads.channels.verdict_causes |= value.reuse_verdict().cause_bit();
        (value, reads, forwarded_to)
    }

    fn capture_authority<T>(&self, build: impl FnOnce() -> T) -> (T, CapturedMemoReads<Self::Key>);
}

/// Only the analysis layer constructs capabilities. The source gate enforces
/// that boundary across crates; adapters receive a capability at their read.
pub struct MemoCapability<A: MemoAttribution> {
    attribution: A,
}
impl<A: MemoAttribution> MemoCapability<A> {
    pub const fn new(attribution: A) -> Self {
        Self { attribution }
    }
    pub fn is_capturing(&self) -> bool {
        self.attribution.is_capturing()
    }
    /// Whether an authority read made now has a consumer: an ordinary capture
    /// or an evaluation's selection evidence.
    pub fn is_recording_authorities(&self) -> bool {
        self.attribution.is_recording_authorities()
    }
    pub fn capture_identity(&self) -> Option<CaptureIdentity> {
        self.attribution.capture_identity()
    }
    #[track_caller]
    pub fn record_unattributed(&self) {
        self.attribution.record_unattributed();
    }
    fn capture<T>(
        &self,
        build: impl FnOnce() -> T,
    ) -> (T, CapturedMemoReads<A::Key>, Option<CaptureIdentity>) {
        self.attribution.capture(build)
    }
    fn capture_judged<T>(
        &self,
        build: impl FnOnce() -> super::reuse_verdict::Judged<T>,
    ) -> (T, CapturedMemoReads<A::Key>) {
        let (judged, reads, _) = self.attribution.capture_judged(build);
        (judged.value, reads)
    }
    fn replay(&self, reads: &CapturedMemoReads<A::Key>) {
        self.attribution.replay(reads);
    }
    fn record_detached_read(&self) {
        if self.is_capturing() && self.capture_identity().is_none() {
            self.record_unattributed();
        }
    }
    fn read_authority<F, I, R>(
        &self,
        family: &F,
        read: impl FnOnce() -> R,
        inputs: impl FnOnce(&R) -> I,
    ) -> R
    where
        A: AuthorityRecorder<F, I>,
    {
        self.record_detached_read();
        if !self.attribution.is_recording_authorities() {
            return read();
        }
        let (answer, reads) = self.attribution.capture_authority(read);
        self.attribution
            .record_authority(family, inputs(&answer), reads);
        answer
    }
}

pub trait AuthorityRecorder<F, I>: MemoAttribution {
    fn record_authority(&self, family: &F, inputs: I, reads: CapturedMemoReads<Self::Key>);
}

/// A memo store whose whole value can be replaced without reading it. See
/// [`WorkspaceAuthorityMemo::overwrite`].
///
/// `overwrite` must replace the whole value with the one given. It must not
/// merge with, or otherwise depend on, the previous value: that would be a
/// read-modify-write that records nothing.
pub trait OverwriteMemo {
    type Value;
    fn overwrite(&self, value: Self::Value);
}

/// An authority read records a covering certificate on both hits and misses.
#[derive(Clone, Debug, Default)]
pub struct WorkspaceAuthorityMemo<M, F> {
    family: F,
    memo: M,
}
impl<M, F> WorkspaceAuthorityMemo<M, F> {
    pub const fn new(family: F, memo: M) -> Self {
        Self { family, memo }
    }
    pub fn read<'a, A, R, I>(
        &'a self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&'a M) -> R,
        inputs: impl FnOnce(&R) -> I,
    ) -> R
    where
        A: AuthorityRecorder<F, I>,
    {
        attribution.read_authority(&self.family, || read(&self.memo), inputs)
    }
    pub fn read_mut<A, R, I>(
        &mut self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&mut M) -> R,
        inputs: impl FnOnce(&R) -> I,
    ) -> R
    where
        A: AuthorityRecorder<F, I>,
    {
        attribution.read_authority(&self.family, || read(&mut self.memo), inputs)
    }

    /// Replaces the memo's whole value with `value`, which the caller computed
    /// before the call. The memo is not read and nothing leaves it, so the
    /// write is not an input of any capture and records no read. A value that
    /// depends on what the memo holds must be read through [`Self::read`]
    /// first, which records that read.
    pub fn overwrite(&self, value: M::Value)
    where
        M: OverwriteMemo,
    {
        self.memo.overwrite(value);
    }

    /// Byte/weight accounting only; this projection cannot return an answer.
    pub fn account(&self, account: impl FnOnce(&M) -> usize) -> usize {
        account(&self.memo)
    }

    /// Retirement only: `retire` empties the store and returns nothing.
    pub fn retire_with(&self, retire: impl FnOnce(&M)) {
        retire(&self.memo);
    }
}

/// Unconverted memo reads refuse publication while a capture is attached.
#[derive(Clone, Debug, Default)]
pub struct PendingMemo<M> {
    memo: M,
}
impl<M> PendingMemo<M> {
    pub const fn new(memo: M) -> Self {
        Self { memo }
    }
    pub fn read<A: MemoAttribution, R>(
        &self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&M) -> R,
    ) -> R {
        if attribution.is_capturing() {
            attribution.record_unattributed();
        }
        read(&self.memo)
    }
    pub fn read_mut<A: MemoAttribution, R>(
        &mut self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&mut M) -> R,
    ) -> R {
        if attribution.is_capturing() {
            attribution.record_unattributed();
        }
        read(&mut self.memo)
    }

    /// Byte/weight accounting only; this projection cannot return an answer.
    pub fn account(&self, account: impl FnOnce(&M) -> usize) -> usize {
        account(&self.memo)
    }
}

/// A fresh memo whose answer-bearing accesses stay inside one capture.
/// Construction and accounting leave it unbound. Any access without a capture
/// taints it, even if the accessor happens to leave the memo empty: a generic
/// wrapper cannot prove that it recorded no inputs. Tainted memos refuse reuse.
#[derive(Debug, Default)]
pub struct CaptureScopedMemo<M> {
    binding: Mutex<CaptureBinding>,
    memo: M,
}
#[derive(Debug, Clone, Copy, Default)]
enum CaptureBinding {
    #[default]
    Unbound,
    Bound(CaptureIdentity),
    Tainted,
}
impl<M: Clone> Clone for CaptureScopedMemo<M> {
    fn clone(&self) -> Self {
        Self {
            binding: Mutex::new(*self.binding.lock().expect("capture binding poisoned")),
            memo: self.memo.clone(),
        }
    }
}
impl<M> CaptureScopedMemo<M> {
    /// Wrap a fresh memo, before any answer-bearing use of its contents.
    pub const fn new(memo: M) -> Self {
        Self {
            binding: Mutex::new(CaptureBinding::Unbound),
            memo,
        }
    }
    fn record_access<A: MemoAttribution>(&self, attribution: &MemoCapability<A>) {
        attribution.record_detached_read();
        let current = attribution
            .is_capturing()
            .then(|| attribution.capture_identity())
            .flatten();
        let mut binding = self.binding.lock().expect("capture binding poisoned");
        let previous = *binding;
        let (unattributed, wrong_capture) = match (previous, current) {
            (CaptureBinding::Unbound, Some(identity)) => {
                *binding = CaptureBinding::Bound(identity);
                (false, false)
            }
            (CaptureBinding::Bound(expected), Some(actual)) if expected == actual => (false, false),
            (CaptureBinding::Bound(_), Some(_)) => {
                // In release, a foreign capture may fill entries before returning.
                // Refuse subsequent reuse in the original capture as well.
                *binding = CaptureBinding::Tainted;
                (true, true)
            }
            (CaptureBinding::Tainted, Some(_)) => (true, false),
            (_, None) => {
                *binding = CaptureBinding::Tainted;
                (false, false)
            }
        };
        drop(binding);
        if unattributed {
            attribution.record_unattributed();
        }
        debug_assert!(
            !wrong_capture,
            "a capture-scoped memo cannot cross capture boundaries: {previous:?} -> {current:?}"
        );
    }
    pub fn read<'a, A: MemoAttribution, R>(
        &'a self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&'a M) -> R,
    ) -> R {
        self.record_access(attribution);
        read(&self.memo)
    }
    pub fn read_mut<A: MemoAttribution, R>(
        &mut self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&mut M) -> R,
    ) -> R {
        self.record_access(attribution);
        read(&mut self.memo)
    }
    /// Byte/weight accounting only. Accounting does not bind or taint a memo.
    pub fn account(&self, account: impl FnOnce(&M) -> usize) -> usize {
        account(&self.memo)
    }
}

#[derive(Debug)]
pub struct ReplayingMemoEntry<T, K> {
    value: T,
    reads: CapturedMemoReads<K>,
    value_bytes: usize,
    charge: crate::retention_budget::AllocationCharge,
}

impl<T: crate::retention_budget::RetainedBytes, K: crate::retention_budget::RetainedBytes>
    crate::retention_budget::RetainedBytes for ReplayingMemoEntry<T, K>
{
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(
                self.value
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<T>()),
            )
            .saturating_add(self.allocated_read_bytes(|key| {
                key.retained_bytes()
                    .saturating_sub(std::mem::size_of::<K>())
            }))
    }
}
impl<T, K> ReplayingMemoEntry<T, K> {
    /// Capture a value for a cache that performs its own admission and replay.
    pub fn capture<A: MemoAttribution<Key = K>>(
        attribution: &MemoCapability<A>,
        build: impl FnOnce() -> T,
    ) -> Self {
        let (value, reads, _) = attribution.capture(build);
        Self {
            value,
            reads,
            value_bytes: std::mem::size_of::<T>(),
            charge: Default::default(),
        }
    }

    /// [`Self::capture`] for a build that returns its own reuse verdict, which
    /// joins the entry's captured channels and the enclosing capture's.
    pub fn capture_judged<A: MemoAttribution<Key = K>>(
        attribution: &MemoCapability<A>,
        build: impl FnOnce() -> super::reuse_verdict::Judged<T>,
    ) -> Self {
        let (value, reads) = attribution.capture_judged(build);
        Self::from_parts(value, reads)
    }

    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn into_parts(self) -> (T, CapturedMemoReads<K>) {
        (self.value, self.reads)
    }

    pub fn from_parts(value: T, reads: CapturedMemoReads<K>) -> Self {
        Self {
            value,
            reads,
            value_bytes: std::mem::size_of::<T>(),
            charge: Default::default(),
        }
    }

    /// `from_parts` for a heap-owned value whose weight the cache already
    /// knows, so `charge` covers the value as well as its receipt.
    pub fn from_parts_weighted(value: T, reads: CapturedMemoReads<K>, value_bytes: usize) -> Self {
        Self {
            value,
            reads,
            value_bytes,
            charge: Default::default(),
        }
    }

    pub fn replay<A: MemoAttribution<Key = K>>(&self, attribution: &MemoCapability<A>) {
        attribution.replay(&self.reads);
    }

    pub fn reuse_refused(&self) -> bool {
        self.reads.channels.reuse_refused
    }

    /// Whether the build that produced this entry depended on its execution:
    /// it recorded an execution dependence, refused reuse, or hit an execution
    /// refusal. Such an entry's value describes this run, not the recorded
    /// inputs, so a consumer must not treat a verdict inside it as content.
    pub fn execution_dependent(&self) -> bool {
        self.reads.channels.has_execution_evidence()
            || self.reads.channels.reuse_refused
            || self.reads.first_execution_refusal.is_some()
    }

    /// [`ReadChannels::bound_to_execution`] for the build of this entry.
    pub fn bound_to_execution(&self) -> bool {
        self.reads.channels.bound_to_execution()
    }

    pub fn named_read_count(&self) -> usize {
        self.reads.named_read_count()
    }

    /// Complete entry weight for the owning bounded cache. Heap-owned values
    /// use build_weighted; the key callback accounts for each key's heap data.
    pub fn retained_bytes(&self, key_heap_bytes: impl Fn(&K) -> usize) -> usize {
        self.value_bytes
            .saturating_add(self.retained_read_bytes(key_heap_bytes))
    }

    /// Add this to the owning cache's weight, including each key's heap data.
    pub fn retained_read_bytes(&self, key_heap_bytes: impl FnMut(&K) -> usize) -> usize {
        self.reads
            .retained_key_bytes(key_heap_bytes)
            .saturating_add(
                self.reads
                    .first_refusal
                    .as_ref()
                    .map_or(0, |refusal| refusal.reason.len()),
            )
            .saturating_add(
                self.reads
                    .first_execution_refusal
                    .as_ref()
                    .map_or(0, |refusal| refusal.reason.len()),
            )
    }

    /// Borrow the actual captured read owner for a joint retained census.
    /// No read replay, cloning or semantic authority is introduced.
    pub fn captured_reads(&self) -> &CapturedMemoReads<K> {
        &self.reads
    }

    /// Charge this entry's bytes to the owner's budget before it is shared, so
    /// every `Arc` of it, including the one a replayed hit holds, keeps them
    /// charged. An entry the budget cannot take stays uncharged and
    /// request-only.
    pub fn charge(
        &mut self,
        budget: &crate::retention_budget::RetentionBudget,
        key_heap_bytes: impl Fn(&K) -> usize,
    ) {
        let bytes = self.retained_bytes(key_heap_bytes);
        self.charge = crate::retention_budget::AllocationCharge::acquire(budget, bytes);
    }

    /// Owned receipt allocations for a pure cache. The raw census above is
    /// retained for refusing callers and source-admission limits.
    pub fn allocated_read_bytes(&self, key_heap_bytes: impl Fn(&K) -> usize) -> usize {
        use crate::allocation_size::allocation_size;
        self.reads
            .allocated_key_bytes(key_heap_bytes)
            .saturating_add(
                [
                    &self.reads.first_refusal,
                    &self.reads.first_execution_refusal,
                ]
                .into_iter()
                .flatten()
                .map(|r| allocation_size(r.reason.capacity()))
                .sum::<usize>(),
            )
    }

    pub fn allocated_retained_bytes(&self, key_heap_bytes: impl Fn(&K) -> usize) -> usize {
        self.value_bytes
            .saturating_add(self.allocated_read_bytes(key_heap_bytes))
    }

    /// Fund an Arc-owned pure cache entry by its allocated storage. Refusing
    /// consumers retain the original raw `charge` and read-byte computation.
    pub fn charge_allocated(
        &mut self,
        budget: &crate::retention_budget::RetentionBudget,
        key_heap_bytes: impl Fn(&K) -> usize,
    ) {
        use crate::allocation_size::allocation_size;
        use std::mem::size_of;
        let bytes = allocation_size(size_of::<Self>() + 2 * size_of::<usize>())
            .saturating_add(self.value_bytes.saturating_sub(size_of::<T>()))
            .saturating_add(self.allocated_read_bytes(key_heap_bytes));
        self.charge = crate::retention_budget::AllocationCharge::acquire(budget, bytes);
    }

    /// Drop an over-budget receipt while making future memo hits fail closed.
    /// The first build has already forwarded its reads to the active capture;
    /// later hits see the unattributed marker and cannot reuse the value.
    pub fn refuse_replay(&mut self) {
        self.reads.keys = MemoReadKeys::Flat(Arc::from([]));
        self.reads.channels.unattributed_reads = self.reads.channels.unattributed_reads.max(1);
    }
}

impl<T, K> ReplayingMemoEntry<T, K> {
    /// The one retention predicate for every memo store: whether a store of
    /// `scope` may keep this entry. A store that may not returns the built
    /// entry to its caller without retaining it; the build already forwarded
    /// its reads to the live capture. Operational stops a value encodes
    /// (cancellation, provider stops) are the caller's to add.
    pub fn retainable_in(&self, scope: super::reuse_verdict::MemoRetentionScope) -> bool {
        match scope {
            super::reuse_verdict::MemoRetentionScope::Process => !self.execution_dependent(),
            scope => self.reads.channels.retainable_in_scope(scope),
        }
    }
}

impl<T, K> crate::retention_budget::SelfCharged for ReplayingMemoEntry<T, K> {
    fn allocation_charge(&self) -> &crate::retention_budget::AllocationCharge {
        &self.charge
    }
}

/// Build context valid only during one memo accessor. Capturing forwards the
/// build's reads already; identify its returned entry to avoid double-counting.
struct BuiltMemoReads<K> {
    reads: CapturedMemoReads<K>,
    forwarded_to: Option<CaptureIdentity>,
}

pub struct MemoReadCapture<'a, A: MemoAttribution> {
    attribution: &'a MemoCapability<A>,
    built: Mutex<Vec<BuiltMemoReads<A::Key>>>,
}
impl<A: MemoAttribution> MemoReadCapture<'_, A> {
    pub fn build<T>(&self, build: impl FnOnce() -> T) -> ReplayingMemoEntry<T, A::Key> {
        let (value, reads, forwarded_to) = self.attribution.capture(build);
        self.built
            .lock()
            .expect("memo build capture poisoned")
            .push(BuiltMemoReads {
                reads: CapturedMemoReads {
                    runtime_cache_touched: reads.runtime_cache_touched,
                    keys: reads.keys.clone(),
                    channels: reads.channels,
                    first_refusal: reads.first_refusal.clone(),
                    first_execution_refusal: reads.first_execution_refusal.clone(),
                },
                forwarded_to,
            });
        ReplayingMemoEntry {
            value,
            reads,
            value_bytes: std::mem::size_of::<T>(),
            charge: Default::default(),
        }
    }
    pub fn try_build<T, E>(
        &self,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<ReplayingMemoEntry<T, A::Key>, E> {
        let entry = self.build(build);
        Ok(ReplayingMemoEntry {
            value: entry.value?,
            reads: entry.reads,
            value_bytes: std::mem::size_of::<T>(),
            charge: Default::default(),
        })
    }

    /// The builder returns the value and its existing cache weight together,
    /// without exposing a second accessor to the retained value.
    pub fn build_weighted<T>(
        &self,
        build: impl FnOnce() -> (T, usize),
    ) -> ReplayingMemoEntry<T, A::Key> {
        let entry = self.build(build);
        let (value, value_bytes) = entry.value;
        ReplayingMemoEntry {
            value,
            reads: entry.reads,
            value_bytes,
            charge: Default::default(),
        }
    }

    pub fn try_build_weighted<T, E>(
        &self,
        build: impl FnOnce() -> Result<(T, usize), E>,
    ) -> Result<ReplayingMemoEntry<T, A::Key>, E> {
        let entry = self.try_build(build)?;
        let (value, value_bytes) = entry.value;
        Ok(ReplayingMemoEntry {
            value,
            reads: entry.reads,
            value_bytes,
            charge: Default::default(),
        })
    }
}

/// Access handle retaining the chosen entry; its construction replays reads.
pub struct ReplayedMemoValue<T, K>(Arc<ReplayingMemoEntry<T, K>>);
impl<T, K> ReplayedMemoValue<T, K> {
    /// The entry, so a holder keeps its charge alive.
    pub fn into_entry(self) -> Arc<ReplayingMemoEntry<T, K>> {
        self.0
    }
}
impl<T, K> Deref for ReplayedMemoValue<T, K> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0.value
    }
}

#[derive(Clone, Debug, Default)]
pub struct ReplayingMemo<M> {
    memo: M,
}
impl<M> ReplayingMemo<M> {
    pub const fn new(memo: M) -> Self {
        Self { memo }
    }

    /// `read` selects an entry, using `capture.build` for any build. A losing
    /// concurrent build does not suppress replay of the entry actually chosen.
    pub fn read<A: MemoAttribution, T, E>(
        &self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(&M, &MemoReadCapture<'_, A>) -> Result<Arc<ReplayingMemoEntry<T, A::Key>>, E>,
    ) -> Result<ReplayedMemoValue<T, A::Key>, E> {
        attribution.record_detached_read();
        let capture = MemoReadCapture {
            attribution,
            built: Mutex::new(Vec::new()),
        };
        let entry = read(&self.memo, &capture)?;
        Ok(capture.finish(entry))
    }
    pub fn read_mut<A: MemoAttribution, T, E>(
        &mut self,
        attribution: &MemoCapability<A>,
        read: impl FnOnce(
            &mut M,
            &MemoReadCapture<'_, A>,
        ) -> Result<Arc<ReplayingMemoEntry<T, A::Key>>, E>,
    ) -> Result<ReplayedMemoValue<T, A::Key>, E> {
        attribution.record_detached_read();
        let capture = MemoReadCapture {
            attribution,
            built: Mutex::new(Vec::new()),
        };
        let entry = read(&mut self.memo, &capture)?;
        Ok(capture.finish(entry))
    }
    /// Byte/weight accounting only; this projection cannot return an answer.
    pub fn account(&self, account: impl FnOnce(&M) -> usize) -> usize {
        account(&self.memo)
    }

    /// Find an existing allocation for residency accounting only. This does
    /// not replay reads: the caller must already have paid for and observed
    /// the exact allocation before using it as a dependency, never as an answer.
    pub fn peek_resident<T: ?Sized>(
        &self,
        peek: impl FnOnce(&M) -> Option<std::sync::Weak<T>>,
    ) -> Option<std::sync::Weak<T>> {
        peek(&self.memo)
    }

    /// Retirement only: `retire` empties the store and returns nothing.
    pub fn retire_with(&self, retire: impl FnOnce(&M)) {
        retire(&self.memo);
    }
}

impl<K, V> ReplayingMemo<crate::retention_budget::BudgetRegion<K, V>>
where
    K: Eq
        + std::hash::Hash
        + Clone
        + Send
        + Sync
        + crate::retention_budget::RetainedBytes
        + 'static,
    V: Send + Sync + crate::retention_budget::RetainedBytes + 'static,
{
    /// Invalidate every entry owned by this memo's budget region.
    ///
    /// A value still held by a caller keeps its charge until that holder drops.
    pub fn invalidate_all(&self) {
        self.memo.invalidate_all();
    }
}

impl<K, V> ReplayingMemo<std::cell::RefCell<std::collections::HashMap<K, V>>> {
    /// Drop every entry of a query-local memo, for an owner that must leave
    /// nothing retained after a rejected fill.
    pub fn clear(&self) {
        self.memo.borrow_mut().clear();
    }
}

impl<A: MemoAttribution> MemoReadCapture<'_, A> {
    fn finish<T>(&self, entry: Arc<ReplayingMemoEntry<T, A::Key>>) -> ReplayedMemoValue<T, A::Key> {
        if self.attribution.is_capturing()
            && !self
                .built
                .lock()
                .expect("memo build capture poisoned")
                .iter()
                .any(|built| {
                    built.forwarded_to.is_some()
                        && built.forwarded_to == self.attribution.capture_identity()
                        && match (&built.reads.keys, &entry.reads.keys) {
                            (MemoReadKeys::Detached(a), MemoReadKeys::Detached(b)) => {
                                Arc::ptr_eq(a, b)
                            }
                            (MemoReadKeys::Flat(a), MemoReadKeys::Flat(b)) => Arc::ptr_eq(a, b),
                            _ => false,
                        }
                        && built.reads.channels == entry.reads.channels
                })
        {
            self.attribution.replay(&entry.reads);
        }
        ReplayedMemoValue(entry)
    }
}

impl MemoCapability<super::project_reads::ErasedMemoAttribution> {
    /// An erased capability can be adapted, never manufactured from a recorder.
    pub fn from_erased(capability: super::project_reads::ReadCapability) -> Self {
        Self {
            attribution: super::project_reads::ErasedMemoAttribution(capability),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    struct AttributionState {
        active: CaptureIdentity,
        delivered: Vec<(CaptureIdentity, ReadChannels)>,
    }

    #[derive(Clone)]
    struct TestAttribution(Arc<Mutex<AttributionState>>);

    impl MemoAttribution for TestAttribution {
        type Key = ();
        fn key_retained_bytes(_: &()) -> usize {
            0
        }

        fn is_capturing(&self) -> bool {
            true
        }

        fn capture_identity(&self) -> Option<CaptureIdentity> {
            Some(self.0.lock().expect("attribution state poisoned").active)
        }

        fn record_unattributed(&self) {
            panic!("this test has no unattributed reads")
        }

        fn capture<T>(
            &self,
            build: impl FnOnce() -> T,
        ) -> (T, CapturedMemoReads<Self::Key>, Option<CaptureIdentity>) {
            let value = build();
            let identity = self.capture_identity().expect("active capture");
            let reads = CapturedMemoReads {
                runtime_cache_touched: false,
                keys: MemoReadKeys::Flat(Arc::from([])),
                channels: ReadChannels {
                    reuse_refused: true,
                    ..Default::default()
                },
                first_refusal: None,
                first_execution_refusal: None,
            };
            self.replay(&reads);
            (value, reads, Some(identity))
        }

        fn replay(&self, reads: &CapturedMemoReads<Self::Key>) {
            let mut state = self.0.lock().expect("attribution state poisoned");
            let identity = state.active;
            state.delivered.push((identity, reads.channels));
        }

        fn capture_authority<T>(
            &self,
            _build: impl FnOnce() -> T,
        ) -> (T, CapturedMemoReads<Self::Key>) {
            unimplemented!("this test does not read authority")
        }
    }

    #[test]
    fn entry_is_execution_dependent_when_its_build_was() {
        let entry = |channels, first_execution_refusal| {
            ReplayingMemoEntry::from_parts(
                0u8,
                CapturedMemoReads::<()> {
                    keys: MemoReadKeys::Flat(Arc::from([])),
                    channels,
                    first_refusal: None,
                    first_execution_refusal,
                    runtime_cache_touched: false,
                },
            )
        };
        assert!(!entry(ReadChannels::default(), None).execution_dependent());
        // Reads left unattributed or unpersistable are the consumer's to
        // refuse; they do not make the entry's value describe its execution.
        assert!(
            !entry(
                ReadChannels {
                    unattributed_reads: 1,
                    persistence_refusals: 1,
                    ..ReadChannels::default()
                },
                None
            )
            .execution_dependent()
        );
        assert!(
            entry(
                ReadChannels {
                    execution_dependences: 1,
                    ..ReadChannels::default()
                },
                None
            )
            .execution_dependent()
        );
        assert!(
            entry(
                ReadChannels {
                    reuse_refused: true,
                    ..ReadChannels::default()
                },
                None
            )
            .execution_dependent()
        );
        assert!(
            entry(
                ReadChannels::default(),
                Some(crate::profiling::ReadRefusal {
                    kind: "test",
                    reason: "execution".to_owned(),
                    origin: std::panic::Location::caller(),
                })
            )
            .execution_dependent()
        );
    }

    #[test]
    #[hardwon("#16912: verdict-only stops cannot pass shared memo admission")]
    fn verdict_only_memo_entry_is_execution_dependent() {
        use super::super::reuse_verdict::{ExecutionCause, ReuseVerdict};
        for cause in [ExecutionCause::ConfiguredCap, ExecutionCause::BudgetRefusal] {
            let verdict = ReuseVerdict::ExecutionDependent(cause);
            for channels in [
                ReadChannels {
                    explicit_verdict: verdict,
                    ..Default::default()
                },
                ReadChannels {
                    verdict_causes: verdict.cause_bit(),
                    ..Default::default()
                },
            ] {
                let entry = ReplayingMemoEntry::from_parts(
                    (),
                    CapturedMemoReads::<()> {
                        keys: MemoReadKeys::Flat(Arc::from([])),
                        channels,
                        first_refusal: None,
                        first_execution_refusal: None,
                        runtime_cache_touched: false,
                    },
                );
                assert!(entry.execution_dependent());
            }
        }
    }

    // Each scope keeps exactly the causes that cannot differ between the
    // builder and a later reader; counts, explicit verdicts and observed cause
    // bits must agree, or a verdict-only stop slips past a run-local store.
    #[test]
    fn retention_scope_keeps_only_causes_constant_for_its_readers() {
        use super::super::reuse_verdict::{ExecutionCause, MemoRetentionScope, ReuseVerdict};
        let retained = |channels: ReadChannels| {
            let entry = ReplayingMemoEntry::from_parts(
                (),
                CapturedMemoReads::<()> {
                    keys: MemoReadKeys::Flat(Arc::from([])),
                    channels,
                    first_refusal: None,
                    first_execution_refusal: None,
                    runtime_cache_touched: false,
                },
            );
            [
                MemoRetentionScope::Unit,
                MemoRetentionScope::Run,
                MemoRetentionScope::Process,
            ]
            .map(|scope| entry.retainable_in(scope))
        };
        let verdict = |cause| ReadChannels {
            explicit_verdict: ReuseVerdict::ExecutionDependent(cause),
            ..ReadChannels::default()
        };
        let bit = |cause| ReadChannels {
            verdict_causes: ReuseVerdict::ExecutionDependent(cause).cause_bit(),
            ..ReadChannels::default()
        };
        let all = [true, true, true];
        let run = [true, true, false];
        let unit = [true, false, false];
        let none = [false, false, false];
        assert_eq!(retained(ReadChannels::default()), all);
        // A reuse refusal says only that a later request cannot verify.
        let refused = ReadChannels {
            reuse_refused: true,
            ..ReadChannels::default()
        };
        assert_eq!(retained(refused), run);
        let store_failed = ReadChannels {
            store_failed: true,
            ..refused
        };
        assert_eq!(retained(store_failed), none);
        for (cause, expected) in [
            (ExecutionCause::ConfiguredCap, run),
            (ExecutionCause::RequestPinned, run),
            (ExecutionCause::BudgetRefusal, unit),
            (ExecutionCause::Other, run),
        ] {
            assert_eq!(retained(verdict(cause)), expected, "{cause:?} verdict");
            assert_eq!(retained(bit(cause)), expected, "{cause:?} bit");
        }
        let carried = ReadChannels {
            verdict_causes: bit(ExecutionCause::BudgetRefusal).verdict_causes
                | CARRIED_ONLY_BUDGET_BIT,
            ..ReadChannels::default()
        };
        assert_eq!(retained(carried), unit);
        let counts = |budget, pinned| ReadChannels {
            execution_dependences: 2,
            budget_dependences: budget,
            request_pinned_dependences: pinned,
            ..ReadChannels::default()
        };
        assert_eq!(retained(counts(0, 2)), run);
        assert_eq!(retained(counts(1, 1)), unit);
        assert_eq!(retained(counts(2, 0)), unit);
        assert_eq!(retained(counts(1, 0)), unit);
        assert_eq!(retained(counts(0, 1)), run);
    }

    #[test]
    #[hardwon(
        "#9575: replayable memo must retain explicit refusal while deduplicating a cold build"
    )]
    fn replaying_memo_refusal_cold_forwarded_once_and_warm_replayed_to_other_capture() {
        let state = Arc::new(Mutex::new(AttributionState {
            active: CaptureIdentity(1),
            delivered: Vec::new(),
        }));
        let capability = MemoCapability::new(TestAttribution(Arc::clone(&state)));
        let memo = ReplayingMemo::new(Mutex::new(None::<Arc<ReplayingMemoEntry<u8, ()>>>));
        let cold = memo
            .read(&capability, |slot, capture| {
                let mut slot = slot.lock().expect("memo slot poisoned");
                Ok::<_, ()>(Arc::clone(
                    slot.get_or_insert_with(|| Arc::new(capture.build(|| 7))),
                ))
            })
            .expect("cold read");
        assert_eq!(*cold, 7);
        {
            let state = state.lock().expect("attribution state poisoned");
            assert_eq!(
                state.delivered.len(),
                1,
                "cold build already forwarded its receipt"
            );
            assert_eq!(state.delivered[0].0, CaptureIdentity(1));
            assert!(state.delivered[0].1.reuse_refused);
            assert_eq!(state.delivered[0].1.unattributed_reads, 0);
            assert_eq!(state.delivered[0].1.execution_dependences, 0);
        }
        state.lock().expect("attribution state poisoned").active = CaptureIdentity(2);
        let warm = memo
            .read(&capability, |slot, _| {
                Ok::<_, ()>(Arc::clone(
                    slot.lock()
                        .expect("memo slot poisoned")
                        .as_ref()
                        .expect("saved receipt"),
                ))
            })
            .expect("warm read");
        assert_eq!(*warm, 7);
        let state = state.lock().expect("attribution state poisoned");
        assert_eq!(state.delivered.len(), 2);
        assert_eq!(state.delivered[1].0, CaptureIdentity(2));
        assert!(state.delivered[1].1.reuse_refused);
        assert_eq!(state.delivered[1].1.unattributed_reads, 0);
        assert_eq!(state.delivered[1].1.execution_dependences, 0);
    }
}
